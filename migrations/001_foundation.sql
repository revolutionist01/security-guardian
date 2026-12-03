-- Foundation schema. The future service owns this database.
BEGIN IMMEDIATE;
CREATE TABLE scan_job (
    id INTEGER PRIMARY KEY,
    started_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    state TEXT NOT NULL CHECK (state IN ('running','completed','interrupted')),
    rule_pack TEXT
);
CREATE TABLE finding (
    id INTEGER PRIMARY KEY,
    job_id INTEGER NOT NULL REFERENCES scan_job(id),
    relative_path TEXT NOT NULL,
    verdict TEXT NOT NULL CHECK (verdict IN ('Clean','Malicious','Suspicious','Unsupported','Error','Skipped')),
    reason TEXT NOT NULL,
    detector_version TEXT NOT NULL,
    sha256 TEXT CHECK (sha256 IS NULL OR (length(sha256) = 64 AND sha256 NOT GLOB '*[^0-9a-f]*')),
    rule_id TEXT,
    CHECK (verdict NOT IN ('Clean','Malicious','Suspicious') OR sha256 IS NOT NULL),
    CHECK (verdict NOT IN ('Malicious','Suspicious') OR rule_id IS NOT NULL)
);
CREATE INDEX finding_job ON finding(job_id);
PRAGMA user_version=1;
COMMIT;
