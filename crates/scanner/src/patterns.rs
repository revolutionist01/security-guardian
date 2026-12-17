use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::{Duration, Instant};
use yara_x::{Compiler, Rules, ScanError, Scanner};

const MAX_SOURCE: usize = 64 * 1024;
const MAX_RULES: usize = 64;
const SCAN_TIMEOUT: Duration = Duration::from_secs(2);

pub(crate) struct Patterns {
    rules: Rules,
    fingerprint: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct YaraEvidence {
    pub engine: String,
    pub rules_sha256: String,
    pub matches: Vec<String>,
    pub error: Option<String>,
}

impl Patterns {
    pub fn compile(source: &str) -> Result<Self, &'static str> {
        if source.len() > MAX_SOURCE {
            return Err("yara_source_too_large");
        }
        let mut compiler = Compiler::new();
        compiler
            .enable_includes(false)
            .error_on_slow_pattern(true)
            .error_on_slow_loop(true);
        compiler
            .add_source(source)
            .map_err(|_| "invalid_yara_source")?;
        let rules = compiler.build();
        if rules.iter().count() > MAX_RULES || !rules.iter().any(|rule| !rule.is_private()) {
            return Err("invalid_yara_rule_count");
        }
        if rules.iter().any(|rule| rule.identifier().len() > 96) {
            return Err("invalid_yara_identifier");
        }
        Ok(Self {
            rules,
            fingerprint: hex::encode(Sha256::digest(source.as_bytes())),
        })
    }

    pub fn scanner(&self) -> PatternScanner<'_> {
        let mut scanner = Scanner::new(&self.rules);
        scanner.fast_scan(true);
        PatternScanner {
            scanner,
            fingerprint: &self.fingerprint,
        }
    }
}

pub(crate) struct PatternScanner<'a> {
    scanner: Scanner<'a>,
    fingerprint: &'a str,
}

impl PatternScanner<'_> {
    pub fn inspect(&mut self, bytes: &[u8], deadline: Instant) -> YaraEvidence {
        let result = self.match_ids(bytes, deadline);
        let (matches, error) = match result {
            Ok(matches) => (matches, None),
            Err(reason) => (Vec::new(), Some(reason.to_owned())),
        };
        YaraEvidence {
            engine: format!("yara-x/{}", yara_x::VERSION),
            rules_sha256: self.fingerprint.to_owned(),
            matches,
            error,
        }
    }

    fn match_ids(&mut self, bytes: &[u8], deadline: Instant) -> Result<Vec<String>, &'static str> {
        let start = Instant::now();
        let budget = deadline.saturating_duration_since(start).min(SCAN_TIMEOUT);
        if budget.is_zero() {
            return Err("yara_timeout");
        }
        self.scanner.set_timeout(budget);
        let results = self.scanner.scan(bytes).map_err(|err| match err {
            ScanError::Timeout => "yara_timeout",
            _ => "yara_scan_failed",
        })?;
        // The engine timeout is cooperative. Reject late results as well.
        if start.elapsed() >= budget {
            return Err("yara_timeout");
        }
        Ok(results
            .matching_rules()
            .map(|rule| rule.identifier().to_owned())
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_empty_invalid_and_external_sources() {
        for source in [
            "",
            "rule broken {",
            "include \"demo.yar\"",
            "private rule Hidden { condition: true }",
        ] {
            assert!(Patterns::compile(source).is_err());
        }
        assert!(Patterns::compile(&" ".repeat(MAX_SOURCE + 1)).is_err());
    }

    #[test]
    fn timeout_is_visible_and_scanner_is_reusable() {
        let patterns = Patterns::compile(include_str!("../fixtures/demo.yar")).unwrap();
        let mut scanner = patterns.scanner();
        let fixture = include_bytes!("../fixtures/pattern.txt");
        let late = scanner.inspect(fixture, Instant::now());
        assert_eq!(late.error.as_deref(), Some("yara_timeout"));
        let on_time = scanner.inspect(fixture, Instant::now() + SCAN_TIMEOUT);
        assert_eq!(on_time.matches, ["SG_Demo_Training_Pattern"]);
    }
}
