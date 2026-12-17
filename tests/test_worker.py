"""Exercise the operable worker and its on-disk contract under ordinary user privileges."""
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
TARGET = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target"))
WORKER = (TARGET / "debug" / ("sg-worker.exe" if os.name == "nt" else "sg-worker")).resolve()
FIXTURES = ROOT / "crates/scanner/fixtures"


class Worker(unittest.TestCase):
    def setUp(self):
        work = ROOT / ".local/test-work"
        work.mkdir(parents=True, exist_ok=True)
        self.temp = tempfile.TemporaryDirectory(dir=work)
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.state = self.base / "state"
        self.db = self.state / "jobs.sqlite3"

    def run_worker(self, *args, code=0):
        proc = subprocess.run([WORKER, self.state, *args], capture_output=True, timeout=30)
        self.assertEqual(proc.returncode, code, (proc.stderr, proc.stdout))
        if code == 64:
            self.assertFalse(proc.stdout)
            return proc.stderr.decode().strip()
        return json.loads(proc.stdout)

    def test_persists_results_and_keeps_last_verified_pack(self):
        sample = FIXTURES / "known.txt"
        before = self.run_worker("scan", sample, code=2)
        self.assertEqual(before["report"]["summary"], {"Unsupported": 1})
        self.run_worker("init-demo")
        self.run_worker("activate", FIXTURES)
        bad = self.base / "invalid"
        shutil.copytree(FIXTURES, bad)
        with (bad / "rules.json").open("ab") as f:
            f.write(b" ")
        self.assertIn("payload_mismatch", self.run_worker("activate", bad, code=64))
        after = self.run_worker("scan", sample, code=1)
        self.assertEqual(after["report"]["summary"], {"Malicious": 1})
        status = self.run_worker("status", str(after["job_id"]))
        self.assertEqual((status["state"], status["finding_count"], status["rule_pack"]),
                         ("completed", 1, "test-only/1"))
        conn = sqlite3.connect(self.db)
        self.addCleanup(conn.close)
        row = conn.execute("SELECT verdict,sha256,rule_id FROM finding WHERE job_id=?",
                           (after["job_id"],)).fetchone()
        self.assertEqual(row, ("Malicious", after["report"]["items"][0]["sha256"], "SG-DEMO-KNOWN"))
        conn.execute("UPDATE active_pack SET payload=?", (b"[]",))
        conn.commit()
        self.assertIn("payload_mismatch", self.run_worker("scan", sample, code=64))
        self.assertEqual(conn.execute("SELECT count(*) FROM scan_job").fetchone()[0], 2)

    def test_v1_migration_preserves_jobs_with_both_line_endings(self):
        schema = (ROOT / "migrations/001_foundation.sql").read_text(encoding="utf-8")
        for name, newline in [("LF", "\n"), ("CRLF", "\r\n")]:
            with self.subTest(line_endings=name):
                self.state = self.base / name
                self.state.mkdir(mode=0o700)
                db = self.state / "jobs.sqlite3"
                conn = sqlite3.connect(db)
                try:
                    conn.executescript(schema.replace("\n", newline))
                    conn.execute("INSERT INTO scan_job(id,state) VALUES (8,'completed'),(9,'running')")
                    conn.execute("""INSERT INTO finding
                        (job_id,relative_path,verdict,reason,detector_version)
                        VALUES (8,'old.txt','Skipped','size_limit','legacy')""")
                    conn.commit()
                finally:
                    conn.close()
                self.assertEqual(self.run_worker("status", "9")["state"], "interrupted")
                saved = self.run_worker("status", "8")
                self.assertEqual((saved["state"], saved["finding_count"]), ("completed", 1))
                conn = sqlite3.connect(db)
                try:
                    self.assertEqual(conn.execute("PRAGMA user_version").fetchone(), (3,))
                    self.assertEqual(conn.execute("PRAGMA foreign_key_check").fetchall(), [])
                finally:
                    conn.close()

    def test_foreign_v1_database_is_unchanged(self):
        self.state.mkdir(mode=0o700)
        conn = sqlite3.connect(self.db)
        conn.executescript("CREATE TABLE unrelated(a); PRAGMA user_version=1;")
        conn.close()
        previous = self.db.read_bytes()
        self.assertIn("unknown_database_schema", self.run_worker("init-demo", code=64))
        self.assertEqual(self.db.read_bytes(), previous)

    def test_v2_history_and_new_yara_evidence_survive_restart(self):
        self.state.mkdir(mode=0o700)
        conn = sqlite3.connect(self.db)
        try:
            for script in ("001_foundation.sql", "002_worker.sql"):
                conn.executescript((ROOT / "migrations" / script).read_text(encoding="utf-8"))
            conn.execute("INSERT INTO scan_job(id,state,rule_pack) VALUES (1,'completed','test-only/1')")
            conn.execute("""INSERT INTO finding
                (job_id,relative_path,verdict,reason,detector_version,sha256)
                VALUES (1,'old.txt','Clean','no_match_in_demo_hash_set','sha256/0.1.0',?)""",
                         ("0" * 64,))
            conn.commit()
        finally:
            conn.close()
        before = self.run_worker("report", "1")
        self.assertNotIn("yara", before["items"][0])
        self.run_worker("init-demo")
        self.run_worker("activate", FIXTURES)
        result = self.run_worker("scan", FIXTURES / "variant.txt", code=1)
        stored = self.run_worker("report", str(result["job_id"]))
        evidence = stored["items"][0]["yara"]
        self.assertEqual(evidence, result["report"]["items"][0]["yara"])
        self.assertEqual(evidence["matches"], ["SG_Demo_Training_Pattern"])
        self.assertEqual(self.run_worker("report", "1"), before)

    def test_saved_report_survives_input_and_rule_changes(self):
        source = self.base / "samples"
        source.mkdir()
        for name in ("known.txt", "review.txt"):
            shutil.copyfile(FIXTURES / name, source / name)
        (source / "notes.txt").write_bytes(b"ordinary text")
        previous = self.run_worker("scan", source, code=2)
        self.run_worker("init-demo")
        self.run_worker("activate", FIXTURES)
        scanned = self.run_worker("scan", source, code=1)
        shutil.rmtree(source)
        history = self.run_worker("history")["jobs"]
        self.assertEqual([job["job_id"] for job in history],
                         [scanned["job_id"], previous["job_id"]])
        old = self.run_worker("report", str(previous["job_id"]))
        self.assertIsNone(old["job"]["rule_pack"])
        self.assertEqual(old["summary"], {"Unsupported": 3})
        report = self.run_worker("report", str(scanned["job_id"]))
        self.assertEqual(report["job"], history[0])
        self.assertEqual(report["summary"], {"Clean": 1, "Malicious": 1, "Suspicious": 1})
        self.assertEqual(report["items"], [
            dict(item, detector=scanned["report"]["detector"]) for item in scanned["report"]["items"]
        ])
        self.assertIn("job_not_found", self.run_worker("report", "999", code=64))
        self.assertIn("invalid_job_id", self.run_worker("report", "bad", code=64))

    def test_html_preserves_untrusted_text_as_data(self):
        job = self.run_worker("scan", FIXTURES / "known.txt", code=2)
        job_id = str(job["job_id"])
        # Exercise stored text even on filesystems that forbid angle brackets.
        path = "测试</script><b>text & quotes</b>"
        conn = sqlite3.connect(self.db)
        conn.execute("UPDATE finding SET relative_path=?", (path,))
        conn.commit()
        conn.close()
        page = subprocess.check_output([WORKER, self.state, "report", job_id, "--html"],
                                       timeout=10).decode("utf-8")
        self.assertNotIn(path, page)
        embedded = re.search(r'<script type="application/json" id="data">(.*?)</script>', page)
        self.assertIsNotNone(embedded)
        self.assertEqual(json.loads(embedded.group(1)), self.run_worker("report", job_id))
        self.assertEqual(json.loads(embedded.group(1))["items"][0]["path"], path)

    def test_killed_worker_recovers_without_partial_findings(self):
        # The durable start event precedes hashing. Four bounded sparse files keep
        # the worker busy while the parent terminates this particular child.
        samples = self.base / "samples"
        samples.mkdir()
        for i in range(4):
            with (samples / str(i)).open("wb") as f:
                f.truncate(64 * 1024 * 1024)
        with subprocess.Popen([WORKER, self.state, "scan", samples],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
            try:
                event = json.loads(child.stderr.readline())
                self.assertEqual(event["event"], "job_started")
                child.kill()
                child.communicate(timeout=10)
            finally:
                if child.poll() is None:
                    child.kill()
                    child.communicate()
        status = self.run_worker("status", str(event["job_id"]))
        self.assertEqual((status["state"], status["finding_count"]), ("interrupted", 0))
        self.assertIn("job_not_completed",
                      self.run_worker("report", str(event["job_id"]), "--html", code=64))
        scanned = self.run_worker("scan", FIXTURES / "known.txt", code=2)
        self.assertGreater(scanned["job_id"], event["job_id"])

    def test_rejects_overlapping_scope_and_untrusted_pack(self):
        self.assertIn("scan_scope_overlaps", self.run_worker("scan", self.base, code=64))
        self.assertFalse(self.db.exists())
        self.assertIn("initialize_trust_first", self.run_worker("activate", FIXTURES, code=64))
        self.run_worker("init-demo")
        self.assertIn("scan_scope_overlaps", self.run_worker("scan", self.db, code=64))
        bad = self.base / "oversize"
        shutil.copytree(FIXTURES, bad)
        with (bad / "manifest.json").open("wb") as f:
            f.truncate(16385)
        self.assertIn("invalid_pack_member", self.run_worker("activate", bad, code=64))
