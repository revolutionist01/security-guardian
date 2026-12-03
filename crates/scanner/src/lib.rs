//! Read-only, on-demand scanning for Security Guardian.
mod fs_guard;
pub use fs_guard::scopes_overlap;
pub mod rules;
pub use scan::Item;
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
    pub detector: &'static str,
    pub rule_pack: Option<String>,
    coverage: &'static str,
    pub summary: BTreeMap<Verdict, usize>,
    pub items: Vec<Item>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RuleMode {
    FingerprintOnly,
    Demo,
}

/// A pack or clock error prevents a scan. Per-file failures appear in the report.
pub fn scan_path(target: &Path, mode: RuleMode) -> Result<Report, &'static str> {
    let pack = match mode {
        RuleMode::FingerprintOnly => None,
        RuleMode::Demo => Some(rules::SignedPack::demo().verify(
            rules::DEMO_ROOT,
            rules::Channel::Demo,
            unix_time()?,
        )?),
    };
    scan_with_pack(target, pack.as_ref())
}

pub fn unix_time() -> Result<u64, &'static str> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| "invalid_clock")
}

pub fn scan_with_pack(
    target: &Path,
    pack: Option<&rules::VerifiedPack>,
) -> Result<Report, &'static str> {
    if let Some(p) = pack {
        p.check_time(unix_time()?)?;
    }
    let items = scan::run(target, pack);
    let mut summary = BTreeMap::new();
    for item in &items {
        *summary.entry(item.verdict).or_insert(0) += 1;
    }
    Ok(Report {
        summary,
        schema_version: 1,
        detector: concat!("sha256/", env!("CARGO_PKG_VERSION")),
        rule_pack: pack.map(rules::VerifiedPack::label),
        coverage: match pack.map(|p| p.channel) {
            Some(rules::Channel::Demo) => {
                "Two harmless fixture hashes only. Findings are simulations."
            }
            Some(rules::Channel::Development) => {
                "Exact SHA-256 matches against the pinned development rule pack only."
            }
            None => "Fingerprint only. No detection rules enabled.",
        },
        items,
    })
}

impl Report {
    pub fn exit_code(&self) -> u8 {
        self.summary.keys().fold(0, |code, verdict| {
            code | match verdict {
                Verdict::Clean => 0,
                Verdict::Malicious | Verdict::Suspicious => 1,
                Verdict::Error | Verdict::Skipped | Verdict::Unsupported => 2,
            }
        })
    }
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Clean => "Clean",
            Self::Malicious => "Malicious",
            Self::Suspicious => "Suspicious",
            Self::Unsupported => "Unsupported",
            Self::Error => "Error",
            Self::Skipped => "Skipped",
        }
    }
}
