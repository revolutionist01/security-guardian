use cap_std::fs::{Dir, File, Metadata};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    ffi::OsStr,
    io::Read,
    path::Path,
    time::{Duration, Instant},
};

use crate::{
    Failure, Verdict, YaraEvidence,
    fs_guard::{self, Stamp},
    patterns::PatternScanner,
    rules::{Channel, VerifiedPack},
};

const MAX_FILE: u64 = 64 * 1024 * 1024;
const MAX_JOB: u64 = 256 * 1024 * 1024;
const MAX_ENTRIES: usize = 4096;
const MAX_DEPTH: usize = 32;

#[derive(Serialize)]
pub struct Item {
    pub path: String,
    pub verdict: Verdict,
    pub reason: &'static str,
    pub sha256: Option<String>,
    pub rule_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub yara: Option<YaraEvidence>,
}

struct Scan<'a> {
    root: &'a Path,
    rules: Option<&'a VerifiedPack>,
    patterns: Option<PatternScanner<'a>>,
    items: Vec<Item>,
    read_left: u64,
    visited: usize,
    halted: bool,
    deadline: Instant,
}

pub fn run(root: &Path, rules: Option<&VerifiedPack>) -> Vec<Item> {
    let mut scan = Scan {
        root,
        rules,
        patterns: rules
            .and_then(|pack| pack.patterns.as_ref())
            .map(|p| p.scanner()),
        items: Vec::new(),
        read_left: MAX_JOB,
        visited: 0,
        halted: false,
        deadline: Instant::now() + Duration::from_secs(60),
    };
    let display = Path::new(".");
    let result = fs_guard::parent_of(root).and_then(|(dir, leaf)| match leaf {
        Some(name) => scan.visit(&dir, name, display, 0),
        None => scan.walk(&dir, display, 0),
    });
    if let Err(failure) = result {
        scan.record(display, failure);
    }
    if scan.items.is_empty() {
        scan.record(display, Failure(Verdict::Skipped, "no_files"));
    }
    scan.items
}

fn resolve_current(path: &Path) -> Result<Metadata, Failure> {
    let (parent, leaf) = fs_guard::parent_of(path)?;
    match leaf {
        Some(name) => fs_guard::inspect(&parent, name),
        None => Ok(parent.dir_metadata()?),
    }
}

impl Scan<'_> {
    fn current(&self, display: &Path) -> Result<Metadata, Failure> {
        if display == Path::new(".") {
            resolve_current(self.root)
        } else {
            resolve_current(&self.root.join(display))
        }
    }

    fn record(&mut self, display: &Path, Failure(verdict, reason): Failure) {
        self.items.push(Item {
            path: display.to_string_lossy().into_owned(),
            verdict,
            reason,
            sha256: None,
            rule_id: None,
            yara: None,
        });
    }

    fn walk(&mut self, dir: &Dir, display: &Path, depth: usize) -> Result<(), Failure> {
        if depth >= MAX_DEPTH {
            return Err(Failure(Verdict::Skipped, "depth_limit"));
        }
        let opened = Stamp::from(&dir.dir_metadata()?)?;
        for entry in dir.entries()? {
            if self.halted {
                break;
            }
            if self.visited >= MAX_ENTRIES || Instant::now() >= self.deadline {
                self.halted = true;
                return Err(Failure(Verdict::Skipped, "job_limit_remaining_scope"));
            }
            self.visited += 1;
            let name = match entry {
                Ok(entry) => entry.file_name(),
                Err(e) => {
                    self.record(display, e.into());
                    continue;
                }
            };
            let relative = display.join(&name);
            if let Err(e) = self.visit(dir, &name, &relative, depth + 1) {
                self.record(&relative, e);
            }
        }
        let current = self
            .current(display)
            .map_err(|_| Failure(Verdict::Error, "directory_recheck_failed"))?;
        opened
            .verify(&current)
            .map_err(|_| Failure(Verdict::Error, "directory_changed"))
    }

    fn visit(
        &mut self,
        dir: &Dir,
        name: &OsStr,
        display: &Path,
        depth: usize,
    ) -> Result<(), Failure> {
        if name.to_str().is_none() {
            return Err(Failure(Verdict::Unsupported, "non_unicode_name"));
        }
        let meta = fs_guard::inspect(dir, name)?;
        if meta.is_dir() {
            return self.walk(&fs_guard::open_directory(dir, name, &meta)?, display, depth);
        }
        if !meta.is_file() {
            return Err(Failure(Verdict::Unsupported, "not_regular_file"));
        }
        if meta.len() > MAX_FILE {
            return Err(Failure(Verdict::Skipped, "file_size_limit"));
        }
        if meta.len() > self.read_left {
            return Err(Failure(Verdict::Skipped, "job_byte_limit"));
        }
        let stamp = Stamp::from(&meta)?;
        let mut file = fs_guard::open_regular(dir, name, &stamp)?;
        // Hash and match the very same bytes from the guarded handle. Retain
        // at most one file and only for jobs with a pattern detector.
        let mut content = self.patterns.as_ref().map(|_| Vec::new());
        let digest = hash(
            &mut file,
            meta.len(),
            &mut self.read_left,
            self.deadline,
            content.as_mut(),
        )?;
        let yara = self
            .patterns
            .as_mut()
            .zip(content.as_deref())
            .map(|(scanner, bytes)| scanner.inspect(bytes, self.deadline));
        validate_end(&stamp, &file, || self.current(display))?;
        let matched = self.rules.and_then(|rules| rules.rules.get(&digest));
        let first_pattern = yara.as_ref().and_then(|y| y.matches.first());
        let (verdict, reason) = match (self.rules.map(|p| p.channel), matched) {
            (Some(Channel::Demo), Some(rule)) => (rule.verdict, "demo_exact_hash_match"),
            (_, Some(rule)) => (rule.verdict, "exact_hash_match"),
            (_, None) if yara.as_ref().is_some_and(|y| y.error.is_some()) => {
                (Verdict::Error, "yara_scan_incomplete")
            }
            (_, None) if first_pattern.is_some() => (Verdict::Suspicious, "yara_pattern_match"),
            (_, None) if yara.is_some() => (Verdict::Clean, "no_enabled_rule_matched"),
            (Some(Channel::Demo), None) => (Verdict::Clean, "no_match_in_demo_hash_set"),
            (Some(Channel::Development), None) => (Verdict::Clean, "no_match_in_hash_set"),
            (None, _) => (Verdict::Unsupported, "no_detection_rules"),
        };
        self.items.push(Item {
            path: display.to_string_lossy().into_owned(),
            verdict,
            reason,
            sha256: Some(digest),
            rule_id: matched
                .map(|r| r.id.clone())
                .or_else(|| first_pattern.cloned()),
            yara,
        });
        Ok(())
    }
}

fn hash(
    reader: &mut impl Read,
    expected: u64,
    job_left: &mut u64,
    deadline: Instant,
    mut content: Option<&mut Vec<u8>>,
) -> Result<String, Failure> {
    if let Some(bytes) = content.as_mut() {
        bytes
            .try_reserve_exact(expected as usize)
            .map_err(|_| Failure(Verdict::Skipped, "pattern_buffer_unavailable"))?;
    }
    let end = deadline.min(Instant::now() + Duration::from_secs(5));
    let mut digest = Sha256::new();
    let mut remaining = expected;
    let mut buf = [0u8; 64 * 1024];
    while remaining > 0 {
        if Instant::now() >= end {
            return Err(Failure(Verdict::Skipped, "read_timeout"));
        }
        let limit = remaining.min(buf.len() as u64) as usize;
        let n = reader.read(&mut buf[..limit])?;
        if n == 0 {
            return Err(Failure(Verdict::Error, "changed_during_scan"));
        }
        digest.update(&buf[..n]);
        if let Some(bytes) = content.as_mut() {
            bytes.extend_from_slice(&buf[..n]);
        }
        remaining -= n as u64;
        *job_left -= n as u64;
    }
    if Instant::now() >= end {
        return Err(Failure(Verdict::Skipped, "read_timeout"));
    }
    // A regular-looking virtual file can advertise zero bytes yet still yield data.
    if reader.read(&mut buf[..1])? != 0 {
        return Err(Failure(Verdict::Error, "changed_during_scan"));
    }
    Ok(hex::encode(digest.finalize()))
}

fn validate_end(
    stamp: &Stamp,
    file: &File,
    current: impl FnOnce() -> Result<Metadata, Failure>,
) -> Result<(), Failure> {
    stamp.verify(&file.metadata()?)?;
    let current = current().map_err(|_| Failure(Verdict::Error, "path_recheck_failed"))?;
    stamp.verify(&current)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, path::PathBuf};

    fn test_directory(name: &str) -> PathBuf {
        let workspace = Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(2)
            .expect("scanner crate under workspace/crates");
        let root = workspace.join(".local/test-work");
        fs::create_dir_all(&root).unwrap();
        let p = root.join(format!(
            "{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&p).unwrap();
        p
    }

    #[test]
    fn rechecks_content_and_path_before_reporting() {
        let workspace = test_directory("stale");
        let p = workspace.join("data");
        let name = OsStr::new("data");
        let dir = Dir::open_ambient_dir(&workspace, cap_std::ambient_authority()).unwrap();
        for replace in [false, true] {
            fs::write(&p, b"hello").unwrap();
            let stamp = Stamp::from(&fs_guard::inspect(&dir, name).unwrap()).unwrap();
            let mut file = fs_guard::open_regular(&dir, name, &stamp).unwrap();
            hash(
                &mut file,
                5,
                &mut 5,
                Instant::now() + Duration::from_secs(1),
                None,
            )
            .unwrap();
            if replace {
                fs::rename(&p, workspace.join("old")).unwrap();
            }
            fs::write(
                &p,
                if replace {
                    &b"hello"[..]
                } else {
                    &b"longer"[..]
                },
            )
            .unwrap();
            assert!(matches!(
                validate_end(&stamp, &file, || resolve_current(&p)),
                Err(Failure(Verdict::Error, "changed_during_scan"))
            ));
        }
        drop(dir);
        fs::remove_dir_all(workspace).unwrap();
    }
    #[cfg(unix)]
    #[test]
    fn rechecks_renamed_parent() {
        let workspace = test_directory("parent");
        let parent = workspace.join("folder");
        let p = parent.join("file");
        fs::create_dir(&parent).unwrap();
        fs::write(&p, b"old").unwrap();
        let name = OsStr::new("file");
        let dir = Dir::open_ambient_dir(&parent, cap_std::ambient_authority()).unwrap();
        let stamp = Stamp::from(&fs_guard::inspect(&dir, name).unwrap()).unwrap();
        let file = fs_guard::open_regular(&dir, name, &stamp).unwrap();
        fs::rename(&parent, workspace.join("moved")).unwrap();
        fs::create_dir(&parent).unwrap();
        fs::write(&p, b"new").unwrap();
        assert!(matches!(
            validate_end(&stamp, &file, || resolve_current(&p)),
            Err(Failure(Verdict::Error, "changed_during_scan"))
        ));
        fs::remove_dir_all(workspace).unwrap();
    }
    #[test]
    fn advertised_zero_size_with_data_discards_digest() {
        assert!(matches!(
            hash(
                &mut &b"x"[..],
                0,
                &mut 1,
                Instant::now() + Duration::from_secs(1),
                None
            ),
            Err(Failure(Verdict::Error, "changed_during_scan"))
        ));
    }
    #[test]
    fn truncation_and_timeout_discard_digest() {
        let mut empty = &b""[..];
        assert!(matches!(
            hash(
                &mut empty,
                10,
                &mut 10,
                Instant::now() + Duration::from_secs(1),
                None
            ),
            Err(Failure(Verdict::Error, "changed_during_scan"))
        ));
        assert!(matches!(
            hash(&mut empty, 10, &mut 10, Instant::now(), None),
            Err(Failure(Verdict::Skipped, "read_timeout"))
        ));
    }
}
