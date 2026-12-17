//! Read-only, on-demand scanning for Security Guardian.
mod fs_guard;
mod patterns;
pub use fs_guard::scopes_overlap;
pub use patterns::YaraEvidence;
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
    pub detector: String,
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
        detector: if pack.is_some_and(|p| p.patterns.is_some()) {
            format!(
                "sha256/{} + yara-x/{}",
                env!("CARGO_PKG_VERSION"),
                yara_x::VERSION
            )
        } else {
            concat!("sha256/", env!("CARGO_PKG_VERSION")).to_owned()
        },
        rule_pack: pack.map(rules::VerifiedPack::label),
        coverage: match pack {
            Some(p) if p.channel == rules::Channel::Demo => {
                "Two signed demo hashes and one built-in YARA-X pattern. Matches are simulations."
            }
            Some(p) if p.patterns.is_some() => {
                "Exact hashes and YARA-X patterns from the signed development pack."
            }
            Some(_) => "Exact SHA-256 matches against the pinned development rule pack only.",
            None => "Fingerprint only. No detection rules enabled.",
        },
        items,
    })
}

impl Report {
    pub fn exit_code(&self) -> u8 {
        let incomplete = self
            .items
            .iter()
            .any(|item| item.yara.as_ref().is_some_and(|e| e.error.is_some()));
        self.summary
            .keys()
            .fold(if incomplete { 2 } else { 0 }, |code, verdict| {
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
