"""Rehearse the initial schema with a real SQLite file and a stopped writer."""
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SQL = (ROOT / "migrations/001_foundation.sql").read_text(encoding="utf-8")


class Storage(unittest.TestCase):
    def setUp(self):
        work = ROOT / ".local/test-work"
        work.mkdir(parents=True, exist_ok=True)
        self.temp = tempfile.TemporaryDirectory(dir=work)
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "probe.sqlite"
        self.conn = sqlite3.connect(self.path)
        self.addCleanup(self.conn.close)
        self.conn.execute("PRAGMA foreign_keys=ON")
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.executescript(SQL)

    def test_constraints(self):
        self.assertEqual(self.conn.execute("PRAGMA user_version").fetchone(), (1,))
        self.conn.execute("INSERT INTO scan_job(id,state) VALUES (1,'running')")
        stmt = "INSERT INTO finding(job_id,relative_path,verdict,reason,detector_version,sha256,rule_id) VALUES (?,'.',?,'example','sha256/0.1.0',?,?)"
        for row in [(1,"Uncertain",None,None),(1,"Clean",None,None),
                    (1,"Malicious","a"*64,None),(1,"Clean","x"*64,None),(2,"Error",None,None)]:
            with self.subTest(row=row), self.assertRaises(sqlite3.IntegrityError):
                self.conn.execute(stmt,row)
        self.conn.execute(stmt,(1,"Error",None,None))
        self.conn.execute(stmt,(1,"Suspicious","a"*64,"SG-DEMO"))
        self.conn.commit()

    def test_interrupted_transaction(self):
        child = """
import os,sqlite3,sys
c=sqlite3.connect(sys.argv[1])
c.execute("INSERT INTO scan_job(id,state) VALUES (7,'running')")
c.commit()
c.execute("UPDATE scan_job SET state='completed' WHERE id=7")
os._exit(29)
"""
        self.assertEqual(subprocess.run([sys.executable,"-c",child,str(self.path)]).returncode,29)
        self.assertEqual(self.conn.execute("SELECT state FROM scan_job WHERE id=7").fetchone(),("running",))
        # The service may reconcile only at exclusive startup, before starting new jobs.
        self.conn.execute("UPDATE scan_job SET state='interrupted' WHERE state='running'")
        self.conn.commit()
        self.assertEqual(self.conn.execute("SELECT state FROM scan_job WHERE id=7").fetchone(),("interrupted",))
        self.assertEqual(self.conn.execute("PRAGMA integrity_check").fetchone(),("ok",))

if __name__ == "__main__":
    unittest.main()
