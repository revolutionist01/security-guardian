//! Read-only, on-demand scanning for Security Guardian.
mod fs_guard;
mod rules;
mod scan;

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub enum Verdict {
    Clean,
    Malicious,
    Suspicious,
    Unsupported,
    Error,
    Skipped,
}

#[derive(Clone, Copy, Debug)]
struct Failure(Verdict, &'static str);

#[derive(Serialize)]
pub struct Report {
    schema_version: u32,
    detector: &'static str,
    rule_pack: Option<&'static str>,
    coverage: &'static str,
    pub summary: BTreeMap<Verdict, usize>,
    items: Vec<scan::Item>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RuleMode {
    FingerprintOnly,
    Demo,
}

/// A pack or clock error prevents a scan. Per-file failures appear in the report.
pub fn scan_path(target: &Path, mode: RuleMode) -> Result<Report, &'static str> {
    let pack = if mode == RuleMode::Demo {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| "invalid_clock")?
            .as_secs();
        Some(rules::bundled(now)?)
    } else {
        None
    };
    let items = scan::run(target, pack.as_ref());
    let mut summary = BTreeMap::new();
    for item in &items {
        *summary.entry(item.verdict).or_insert(0) += 1;
    }
    Ok(Report {
        schema_version: 1,
        detector: concat!("sha256/", env!("CARGO_PKG_VERSION")),
        rule_pack: (mode == RuleMode::Demo).then_some("test-only/1"),
        coverage: if mode == RuleMode::Demo {
            "Two harmless fixture hashes only. Findings are simulations."
        } else {
            "Fingerprint only. No detection rules enabled."
        },
        summary,
        items,
    })
}
