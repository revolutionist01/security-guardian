BEGIN IMMEDIATE;
ALTER TABLE scan_job ADD COLUMN finished_at TEXT;
CREATE TABLE trust_config (
    singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
    channel TEXT NOT NULL CHECK(channel IN ('test-only', 'development')),
    public_key TEXT NOT NULL CHECK(length(public_key) = 64)
);
-- Signed bytes and the high-water mark commit together.
CREATE TABLE active_pack (
    singleton INTEGER PRIMARY KEY REFERENCES trust_config(singleton) CHECK(singleton = 1),
    version INTEGER NOT NULL CHECK(version > 0),
    manifest BLOB NOT NULL CHECK(length(manifest) <= 16384),
    signature TEXT NOT NULL CHECK(length(signature) <= 256),
    payload BLOB NOT NULL CHECK(length(payload) <= 4194304)
);
PRAGMA application_id = 0x53474731;
PRAGMA user_version = 2;
COMMIT;
