use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use serde_json::{Value, json};
use sg_scanner::{
    Report, YaraEvidence,
    rules::{Channel, SignedPack, VerifiedPack, validate_root},
    unix_time,
};
use std::fs::{self, File, OpenOptions};
use std::{io, path::Path, time::Duration};

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const FOUNDATION: &str = include_str!("../../../migrations/001_foundation.sql");
const WORKER: &str = include_str!("../../../migrations/002_worker.sql");
const YARA: &str = include_str!("../../../migrations/003_yara.sql");
const APP_ID: i64 = 0x53474731;
const JOB_QUERY: &str = "SELECT id, state, started_at, finished_at, rule_pack,
    (SELECT count(*) FROM finding WHERE job_id = scan_job.id) FROM scan_job";

fn job_record(row: &rusqlite::Row<'_>) -> rusqlite::Result<Value> {
    Ok(json!({
        "job_id": row.get::<_, i64>(0)?,
        "state": row.get::<_, String>(1)?,
        "started_at": row.get::<_, String>(2)?,
        "finished_at": row.get::<_, Option<String>>(3)?,
        "rule_pack": row.get::<_, Option<String>>(4)?,
        "finding_count": row.get::<_, i64>(5)?
    }))
}

pub struct Store {
    conn: Connection,
    _lock: File,
}

impl Store {
    pub fn open(dir: &Path) -> Result<Self> {
        #[cfg(unix)]
        let created = {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new().mode(0o700).create(dir)
        };
        #[cfg(not(unix))]
        let created = fs::create_dir(dir);
        match created {
            Ok(()) => (),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
            Err(e) => return Err(e.into()),
        }
        let meta = fs::symlink_metadata(dir)?;
        if !meta.is_dir() || linked(&meta) {
            return Err("invalid_state_directory".into());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o077 != 0 {
                return Err("state_directory_requires_private_permissions".into());
            }
        }
        for name in [
            "worker.lock",
            "jobs.sqlite3",
            "jobs.sqlite3-wal",
            "jobs.sqlite3-shm",
            "jobs.sqlite3-journal",
        ] {
            match fs::symlink_metadata(dir.join(name)) {
                Ok(m) if !m.is_file() || linked(&m) => return Err("invalid_state_file".into()),
                Ok(_) => (),
                Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                Err(e) => return Err(e.into()),
            }
        }
        // Never unlink the lock file: every process must lock the same inode.
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(dir.join("worker.lock"))?;
        lock.try_lock()
            .map_err(|e| format!("state_lock_unavailable: {e}"))?;
        let conn = Connection::open_with_flags(
            dir.join("jobs.sqlite3"),
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        conn.busy_timeout(Duration::from_secs(2))?;
        conn.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA foreign_keys=ON;")?;
        migrate(&conn)?;
        let mode: String = conn.query_row("PRAGMA journal_mode=WAL", [], |row| row.get(0))?;
        if !mode.eq_ignore_ascii_case("wal") {
            return Err("wal_unavailable".into());
        }
        conn.execute_batch("PRAGMA synchronous=FULL;")?;
        conn.execute("UPDATE scan_job SET state='interrupted',finished_at=CURRENT_TIMESTAMP WHERE state='running'",[])?;
        Ok(Self { conn, _lock: lock })
    }

    pub fn pin(&self, channel: Channel, key: &str) -> Result<()> {
        validate_root(key)?;
        let key = key.trim().to_ascii_lowercase();
        let changed = self.conn.execute(
            "INSERT INTO trust_config(singleton,channel,public_key) VALUES (1,?1,?2) ON CONFLICT(singleton) DO NOTHING",
            params![channel.name(),key])?;
        if changed == 0 {
            let (current, pinned) = self.trust()?;
            if current != channel || pinned != key {
                return Err("trust_root_already_pinned".into());
            }
        }
        Ok(())
    }

    fn trust(&self) -> Result<(Channel, String)> {
        let row: Option<(String, String)> = self
            .conn
            .query_row(
                "SELECT channel,public_key FROM trust_config WHERE singleton=1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let (name, key) = row.ok_or("initialize_trust_first")?;
        let channel = match name.as_str() {
            "test-only" => Channel::Demo,
            "development" => Channel::Development,
            _ => return Err("unknown_trust_channel".into()),
        };
        Ok((channel, key))
    }

    pub fn activate(&mut self, candidate: &SignedPack) -> Result<String> {
        let (channel, root) = self.trust()?;
        let verified = candidate.verify(&root, channel, unix_time()?)?;
        let tx = self.conn.transaction()?;
        let previous: Option<(i64, Vec<u8>)> = tx
            .query_row(
                "SELECT version,manifest FROM active_pack WHERE singleton=1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((highest, manifest)) = previous {
            if verified.version() < highest {
                return Err("rollback_rejected".into());
            }
            if verified.version() == highest && manifest != candidate.manifest {
                return Err("version_conflict".into());
            }
        }
        tx.execute("INSERT INTO active_pack(singleton,version,manifest,signature,payload) VALUES(1,?1,?2,?3,?4)
                    ON CONFLICT(singleton) DO UPDATE SET version=excluded.version,manifest=excluded.manifest,
                      signature=excluded.signature,payload=excluded.payload",
                   params![verified.version(),candidate.manifest,candidate.signature,candidate.payload])?;
        tx.commit()?;
        Ok(verified.label())
    }

    pub fn active(&self) -> Result<Option<VerifiedPack>> {
        let row = self
            .conn
            .query_row(
                "SELECT version,manifest,signature,payload FROM active_pack WHERE singleton=1",
                [],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        SignedPack {
                            manifest: r.get(1)?,
                            signature: r.get(2)?,
                            payload: r.get(3)?,
                        },
                    ))
                },
            )
            .optional()?;
        let Some((version, pack)) = row else {
            return Ok(None);
        };
        let (channel, root) = self.trust()?;
        let verified = pack.verify(&root, channel, unix_time()?)?;
        if verified.version() != version {
            return Err("stored_version_mismatch".into());
        }
        Ok(Some(verified))
    }

    pub fn start(&self, pack: Option<&VerifiedPack>) -> Result<i64> {
        self.conn.execute(
            "INSERT INTO scan_job(state,rule_pack) VALUES('running',?1)",
            [pack.map(VerifiedPack::label)],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn finish(&mut self, job: i64, report: &Report) -> Result<()> {
        let tx = self.conn.transaction()?;
        if tx.execute("UPDATE scan_job SET state='completed',finished_at=CURRENT_TIMESTAMP WHERE id=?1 AND state='running' AND rule_pack IS ?2",params![job,report.rule_pack])? != 1 {
            return Err("job_state_conflict".into());
        }
        {
            let mut stmt = tx.prepare(
                "INSERT INTO finding(job_id,relative_path,verdict,reason,detector_version,sha256,rule_id,yara_json)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
            )?;
            for i in &report.items {
                stmt.execute(params![
                    job,
                    i.path,
                    i.verdict.as_str(),
                    i.reason,
                    report.detector,
                    i.sha256,
                    i.rule_id,
                    i.yara.as_ref().map(serde_json::to_string).transpose()?
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn status(&self, job: i64) -> Result<Value> {
        let query = format!("{JOB_QUERY} WHERE id = ?1");
        self.conn
            .query_row(&query, [job], job_record)
            .optional()?
            .ok_or_else(|| "job_not_found".into())
    }

    pub fn history(&self) -> Result<Value> {
        let query = format!("{JOB_QUERY} ORDER BY id DESC LIMIT 20");
        let mut stmt = self.conn.prepare(&query)?;
        let jobs = stmt
            .query_map([], job_record)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(json!({"jobs": jobs}))
    }

    pub fn report(&self, id: i64) -> Result<Value> {
        // Read the evidence recorded for this job, even if the original files
        // or the currently active rule pack have changed since the scan.
        let job = self.status(id)?;
        if job["state"] != "completed" {
            return Err("job_not_completed".into());
        }
        let mut stmt = self.conn.prepare(
            "SELECT relative_path, verdict, reason, detector_version, sha256, rule_id, yara_json
             FROM finding WHERE job_id = ?1 ORDER BY id",
        )?;
        let mut rows = stmt.query([id])?;
        let mut summary = std::collections::BTreeMap::<String, usize>::new();
        let mut items = Vec::new();
        while let Some(row) = rows.next()? {
            let verdict: String = row.get(1)?;
            let mut item = json!({
                "path": row.get::<_, String>(0)?,
                "verdict": verdict,
                "reason": row.get::<_, String>(2)?,
                "detector": row.get::<_, String>(3)?,
                "sha256": row.get::<_, Option<String>>(4)?,
                "rule_id": row.get::<_, Option<String>>(5)?
            });
            if let Some(data) = row.get::<_, Option<String>>(6)? {
                let evidence: YaraEvidence = serde_json::from_str(&data)?;
                item["yara"] = serde_json::to_value(evidence)?;
            }
            items.push(item);
            *summary.entry(verdict).or_default() += 1;
        }
        Ok(json!({"schema_version": 1, "job": job, "summary": summary, "items": items}))
    }
}

fn linked(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_attributes() & 0x400 != 0
    }
    #[cfg(unix)]
    {
        meta.is_symlink()
    }
}

fn schema(conn: &Connection) -> rusqlite::Result<Vec<String>> {
    // SQLite retains line endings in CREATE statements. Older Windows builds
    // embedded CRLF, while text-mode importers typically produced LF.
    conn.prepare("SELECT sql FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*' ORDER BY name")?
        .query_map([], |r| Ok(r.get::<_, String>(0)?.replace("\r\n", "\n")))?
        .collect()
}

fn migrate(conn: &Connection) -> Result<()> {
    let ver: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    let owner: i64 = conn.query_row("PRAGMA application_id", [], |r| r.get(0))?;
    match (owner, ver) {
        (APP_ID, 3) => return Ok(()),
        (APP_ID, 2) => (),
        (0, 0) if schema(conn)?.is_empty() => conn.execute_batch(FOUNDATION)?,
        (0, 1) => {
            let reference = Connection::open_in_memory()?;
            reference.execute_batch(FOUNDATION)?;
            if schema(conn)? != schema(&reference)? {
                return Err("unknown_database_schema".into());
            }
        }
        _ => return Err("unknown_database_schema".into()),
    }
    if ver < 2 {
        conn.execute_batch(WORKER)?;
    }
    conn.execute_batch(YARA)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use sha2::{Digest, Sha256};

    fn signed(key: &SigningKey, version: i64, id: &str) -> SignedPack {
        let hash = hex::encode(Sha256::digest(b"worker-test"));
        let payload =
            serde_json::to_vec(&json!([{"id":id,"verdict":"Suspicious","sha256":hash}])).unwrap();
        sign_payload(key, version, 1, payload)
    }

    fn sign_payload(key: &SigningKey, version: i64, schema: u32, payload: Vec<u8>) -> SignedPack {
        let now = unix_time().unwrap();
        let manifest=serde_json::to_vec(&json!({"schema":schema,"channel":"development","version":version,"valid_from":now-60,
            "expires_at":now+86400,"length":payload.len(),"sha256":hex::encode(Sha256::digest(&payload))})).unwrap();
        let signature = hex::encode(key.sign(&manifest).to_bytes());
        SignedPack {
            manifest,
            signature,
            payload,
        }
    }

    #[test]
    fn reopens_trust_and_rejects_downgrade_and_equivocation() {
        let mut seed = [0u8; 32];
        getrandom::getrandom(&mut seed).unwrap();
        let key = SigningKey::from_bytes(&seed);
        let root = hex::encode(key.verifying_key().as_bytes());
        let work = Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(2)
            .unwrap()
            .join(".local/test-work");
        fs::create_dir_all(&work).unwrap();
        let dir = work.join(format!("pack-{}", &root[..16]));
        let first = signed(&key, 1, "DEV-A");
        let second = signed(&key, 2, "DEV-B");
        {
            let mut store = Store::open(&dir).unwrap();
            store.pin(Channel::Development, &root).unwrap();
            assert!(Store::open(&dir).is_err());
            store.activate(&first).unwrap();
            store.activate(&second).unwrap();
        }
        let mut store = Store::open(&dir).unwrap();
        assert_eq!(store.activate(&second).unwrap(), "development/2");
        assert_eq!(
            store.activate(&first).unwrap_err().to_string(),
            "rollback_rejected"
        );
        assert_eq!(
            store
                .activate(&signed(&key, 2, "DEV-C"))
                .unwrap_err()
                .to_string(),
            "version_conflict"
        );
        assert!(
            store
                .pin(Channel::Demo, sg_scanner::rules::DEMO_ROOT)
                .is_err()
        );
        let mut bad = signed(&key, 3, "DEV-C");
        bad.payload.push(b' ');
        assert!(store.activate(&bad).is_err());
        let pack = store.active().unwrap().unwrap();
        let target = work.join(format!("sample-{}", &root[..16]));
        fs::write(&target, b"worker-test").unwrap();
        let report = sg_scanner::scan_with_pack(&target, Some(&pack)).unwrap();
        assert_eq!(report.rule_pack.as_deref(), Some("development/2"));
        assert_eq!(report.items[0].reason, "exact_hash_match");
        assert_eq!(report.items[0].rule_id.as_deref(), Some("DEV-B"));
        assert!(report.items[0].yara.is_none());
        let payload = serde_json::to_vec(&json!({
            "hashes": [{"id":"DEV-C", "sha256":hex::encode(Sha256::digest(b"worker-test")), "verdict":"Malicious"}],
            "yara": r#"rule First { strings: $a = "worker-test" condition: $a }
                       rule Second { strings: $a = "worker" condition: $a }"#
        })).unwrap();
        let combined = sign_payload(&key, 3, 2, payload);
        assert_eq!(store.activate(&combined).unwrap(), "development/3");
        let mut changed = combined;
        changed.payload.push(b' ');
        assert_eq!(
            store.activate(&changed).unwrap_err().to_string(),
            "payload_mismatch"
        );
        let invalid = sign_payload(
            &key,
            4,
            2,
            br#"{"hashes":[],"yara":"rule Broken {"}"#.to_vec(),
        );
        assert_eq!(
            store.activate(&invalid).unwrap_err().to_string(),
            "invalid_yara_source"
        );
        let active = store.active().unwrap().unwrap();
        assert_eq!(active.version(), 3);
        let report = sg_scanner::scan_with_pack(&target, Some(&active)).unwrap();
        let item = &report.items[0];
        assert_eq!(item.verdict, sg_scanner::Verdict::Malicious);
        assert_eq!(item.rule_id.as_deref(), Some("DEV-C"));
        assert_eq!(item.yara.as_ref().unwrap().matches, ["First", "Second"]);
        drop(store);
        fs::remove_file(target).unwrap();
        fs::remove_dir_all(dir).unwrap();
    }
}
