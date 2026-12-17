"""Black-box checks. SG_SCANNER selects a built executable."""
import hashlib
import json
import os
import re
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "crates/scanner/fixtures"
BINARY = os.environ.get("SG_SCANNER")
if not BINARY:
    target = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target"))
    BINARY = target / "debug" / ("sg-scan.exe" if os.name == "nt" else "sg-scan")
BINARY = Path(BINARY).resolve()


class Scanner(unittest.TestCase):
    def setUp(self):
        work = ROOT / ".local/test-work"
        work.mkdir(parents=True, exist_ok=True)
        self.temp = tempfile.TemporaryDirectory(dir=work)
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def scan(self, target, code, demo=False):
        args = [BINARY] + (["--demo-rules"] if demo else []) + ["--", target]
        proc = subprocess.run(args,capture_output=True,timeout=20)
        self.assertEqual(proc.returncode,code,proc.stdout + proc.stderr)
        report = json.loads(proc.stdout)
        self.assertEqual(sum(report["summary"].values()),len(report["items"]))
        self.assertEqual(report["schema_version"],1)
        return report

    def test_hash_without_rules(self):
        path = self.root / "file"
        path.write_bytes(b"abc")
        r = self.scan(path, 2)
        self.assertIsNone(r["rule_pack"])
        self.assertEqual(r["summary"],{"Unsupported":1})
        self.assertEqual(r["items"][0]["reason"],"no_detection_rules")
        self.assertEqual(r["items"][0]["sha256"],hashlib.sha256(b"abc").hexdigest())

    def test_nested_demo_and_summary(self):
        sub = self.root / "nested"
        sub.mkdir()
        (sub / "empty").touch()
        for filename in ["known.txt","review.txt"]:
            shutil.copyfile(FIXTURES / filename, sub / filename)
        r = self.scan(self.root, 1, True)
        self.assertEqual(r["rule_pack"],"test-only/1")
        self.assertEqual(r["summary"],{"Clean":1,"Malicious":1,"Suspicious":1})
        items = {Path(i["path"]).name:i for i in r["items"]}
        self.assertEqual(items["known.txt"]["rule_id"],"SG-DEMO-KNOWN")
        self.assertEqual(items["review.txt"]["rule_id"],"SG-DEMO-REVIEW")
        self.assertEqual(items["empty"]["sha256"],hashlib.sha256(b"").hexdigest())

    def test_yara_matches_changed_content_across_read_boundaries(self):
        sample = (FIXTURES / "pattern.txt").read_bytes()
        (self.root / "original.txt").write_bytes(sample)
        (self.root / "boundary.txt").write_bytes(b"x" * (65536 - 9) + sample)
        shutil.copyfile(FIXTURES / "variant.txt", self.root / "variant.txt")
        (self.root / "one-marker.txt").write_bytes(b"lesson=pattern-matching")
        report = self.scan(self.root, 1, True)
        self.assertEqual(report["summary"], {"Clean": 1, "Suspicious": 3})
        hits = [i for i in report["items"] if i["verdict"] == "Suspicious"]
        self.assertEqual(len({i["sha256"] for i in hits}), 3)
        source_hash = hashlib.sha256((FIXTURES / "demo.yar").read_bytes()).hexdigest()
        for hit in hits:
            self.assertEqual(hit["reason"], "yara_pattern_match")
            self.assertEqual(hit["rule_id"], "SG_Demo_Training_Pattern")
            self.assertEqual(hit["yara"]["matches"], [hit["rule_id"]])
            self.assertEqual(hit["yara"]["rules_sha256"], source_hash)
            self.assertIsNone(hit["yara"]["error"])
        plain = self.scan(self.root / "original.txt", 2)
        self.assertEqual(plain["items"][0]["verdict"], "Unsupported")
        self.assertNotIn("yara", plain["items"][0])

    def test_large_and_oversize(self):
        p = self.root / "large"
        content = b"abc12345" * (1024*1024)
        p.write_bytes(content)
        self.assertEqual(self.scan(p,0,True)["items"][0]["sha256"],hashlib.sha256(content).hexdigest())
        with p.open("wb") as f:
            f.truncate(64*1024*1024+1)
        item = self.scan(p,2,True)["items"][0]
        self.assertEqual((item["verdict"],item["reason"],item["sha256"]),("Skipped","file_size_limit",None))

    def test_missing_and_empty_scope(self):
        self.assertEqual(self.scan(self.root / "absent",2)["items"][0]["reason"],"not_found")
        self.assertEqual(self.scan(self.root,2,True)["items"][0]["reason"],"no_files")

    @unittest.skipUnless(os.name == "posix" and getattr(os,"geteuid",lambda:0)() != 0,"requires POSIX unprivileged user")
    def test_permission_denied(self):
        p = self.root / "private"
        p.touch()
        p.chmod(0)
        self.addCleanup(p.chmod,0o600)
        item = self.scan(p,2,True)["items"][0]
        self.assertEqual((item["verdict"],item["reason"],item["sha256"]),("Error","permission_denied",None))

    @unittest.skipUnless(os.name == "nt","requires a Windows file ACL")
    def test_ntfs_read_denied(self):
        p = self.root / "denied"
        p.touch()
        identity = subprocess.check_output(["whoami","/user","/fo","csv","/nh"])
        sid = "*" + re.search(rb"S-1-[0-9-]+",identity).group().decode("ascii")
        subprocess.run(["icacls",p,"/deny",f"{sid}:(RD)"],check=True,capture_output=True)
        self.addCleanup(subprocess.run,["icacls",p,"/remove:d",sid],check=True,capture_output=True)
        item = self.scan(p,2,True)["items"][0]
        self.assertEqual((item["verdict"],item["reason"]),("Error","permission_denied"))

    def test_link_and_linked_ancestor(self):
        outside = self.root / "other"
        outside.mkdir()
        (outside / "child").touch()
        link = self.root / "link"
        if os.name == "nt":
            subprocess.run(["cmd","/d","/c","mklink","/J",str(link),str(outside)],check=True,capture_output=True)
            self.addCleanup(os.rmdir,link)
        else:
            link.symlink_to(outside,target_is_directory=True)
        for target in [link,link / "child"]:
            item = self.scan(target,2,True)["items"][0]
            self.assertEqual((item["verdict"],item["reason"]),("Skipped","link_or_reparse_point"))

    @unittest.skipUnless(os.name == "posix","POSIX special file")
    def test_fifo_and_mixed_exit_status(self):
        os.mkfifo(self.root / "fifo")
        shutil.copyfile(FIXTURES / "known.txt",self.root / "known")
        self.assertEqual(self.scan(self.root,3,True)["summary"],{"Unsupported":1,"Malicious":1})

    def test_depth_budget(self):
        deep = self.root
        for _ in range(34):
            deep = deep / "d"
            deep.mkdir()
        (deep / "unseen").touch()
        r = self.scan(self.root,2,True)
        self.assertEqual(r["items"][0]["reason"],"depth_limit")

    def test_cli_misuse(self):
        proc = subprocess.run([BINARY,"--unknown"],capture_output=True,timeout=5)
        self.assertEqual(proc.returncode,64)
        self.assertFalse(proc.stdout)

if __name__ == "__main__":
    unittest.main()
