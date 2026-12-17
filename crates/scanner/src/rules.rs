use cap_std::fs::Dir;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::io::Read;
use std::path::Path;

use crate::{Verdict, fs_guard, patterns::Patterns};

/// Public verification key for the two harmless bundled signatures.
pub const DEMO_ROOT: &str = include_str!("../fixtures/test-root.pub.hex");

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Channel {
    Demo,
    Development,
}

impl Channel {
    pub fn name(self) -> &'static str {
        match self {
            Self::Demo => "test-only",
            Self::Development => "development",
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    schema: u32,
    channel: String,
    version: i64,
    valid_from: u64,
    expires_at: u64,
    length: usize,
    sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Rule {
    pub(crate) id: String,
    pub(crate) verdict: Verdict,
    sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CombinedRules {
    hashes: Vec<Rule>,
    yara: String,
}

pub struct VerifiedPack {
    pub(crate) rules: BTreeMap<String, Rule>,
    pub(crate) patterns: Option<Patterns>,
    pub(crate) channel: Channel,
    version: i64,
    valid_from: u64,
    expires_at: u64,
}

impl VerifiedPack {
    pub fn version(&self) -> i64 {
        self.version
    }
    pub fn label(&self) -> String {
        format!("{}/{}", self.channel.name(), self.version)
    }
    pub(crate) fn check_time(&self, now: u64) -> Result<(), &'static str> {
        if (self.valid_from..self.expires_at).contains(&now) {
            Ok(())
        } else {
            Err("outside_validity_period")
        }
    }
}

pub struct SignedPack {
    pub manifest: Vec<u8>,
    pub signature: String,
    pub payload: Vec<u8>,
}

const MANIFEST_LIMIT: usize = 16 * 1024;
const SIGNATURE_LIMIT: usize = 256;
const RULES_LIMIT: usize = 4 * 1024 * 1024;

pub fn validate_root(root: &str) -> Result<VerifyingKey, &'static str> {
    let mut bytes = [0; 32];
    hex::decode_to_slice(root.trim(), &mut bytes).map_err(|_| "invalid_root")?;
    let key = VerifyingKey::from_bytes(&bytes).map_err(|_| "invalid_root")?;
    if key.is_weak() {
        return Err("invalid_root");
    }
    Ok(key)
}

impl SignedPack {
    pub fn demo() -> Self {
        Self {
            manifest: include_bytes!("../fixtures/manifest.json").to_vec(),
            signature: include_str!("../fixtures/manifest.sig.hex").to_owned(),
            payload: include_bytes!("../fixtures/rules.json").to_vec(),
        }
    }

    pub fn read(path: &Path) -> Result<Self, &'static str> {
        let (parent, name) = fs_guard::parent_of(path).map_err(|_| "invalid_pack_path")?;
        let dir = if let Some(name) = name {
            let meta = fs_guard::inspect(&parent, name).map_err(|_| "invalid_pack_directory")?;
            fs_guard::open_directory(&parent, name, &meta).map_err(|_| "invalid_pack_directory")?
        } else {
            parent
        };
        Ok(Self {
            manifest: read_member(&dir, "manifest.json", MANIFEST_LIMIT)?,
            signature: String::from_utf8(read_member(&dir, "manifest.sig.hex", SIGNATURE_LIMIT)?)
                .map_err(|_| "invalid_signature")?,
            payload: read_member(&dir, "rules.json", RULES_LIMIT)?,
        })
    }

    pub fn verify(
        &self,
        root: &str,
        channel: Channel,
        now: u64,
    ) -> Result<VerifiedPack, &'static str> {
        if self.manifest.len() > MANIFEST_LIMIT
            || self.payload.len() > RULES_LIMIT
            || self.signature.len() > SIGNATURE_LIMIT
        {
            return Err("pack_too_large");
        }
        let bytes = hex::decode(self.signature.trim()).map_err(|_| "invalid_signature")?;
        let sig = Signature::from_slice(&bytes).map_err(|_| "invalid_signature")?;
        validate_root(root)?
            .verify_strict(&self.manifest, &sig)
            .map_err(|_| "invalid_signature")?;
        let m: Manifest = serde_json::from_slice(&self.manifest).map_err(|_| "invalid_manifest")?;
        if m.channel != channel.name() || m.version <= 0 {
            return Err("untrusted_pack_version");
        }
        if !(m.valid_from..m.expires_at).contains(&now) {
            return Err("outside_validity_period");
        }
        if self.payload.len() != m.length || hex::encode(Sha256::digest(&self.payload)) != m.sha256
        {
            return Err("payload_mismatch");
        }
        // The v1 demo signature covers hashes only. Its companion rule is
        // embedded in the executable, never read from the pack directory.
        let (entries, source) = match (m.schema, channel) {
            (1, channel) => {
                let hashes = serde_json::from_slice(&self.payload).map_err(|_| "invalid_rules")?;
                let source = (channel == Channel::Demo)
                    .then(|| include_str!("../fixtures/demo.yar").to_owned());
                (hashes, source)
            }
            (2, Channel::Development) => {
                let pack: CombinedRules =
                    serde_json::from_slice(&self.payload).map_err(|_| "invalid_rules")?;
                (pack.hashes, Some(pack.yara))
            }
            _ => return Err("untrusted_pack_version"),
        };
        if (entries.is_empty() && m.schema == 1) || entries.len() > 16384 {
            return Err("invalid_rule_count");
        }
        let mut rules = BTreeMap::new();
        let mut ids = BTreeSet::new();
        for r in entries {
            if r.id.is_empty()
                || r.id.len() > 96
                || !r
                    .id
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
                || !ids.insert(r.id.clone())
                || r.sha256.len() != 64
                || !r
                    .sha256
                    .bytes()
                    .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
                || !matches!(r.verdict, Verdict::Malicious | Verdict::Suspicious)
                || rules.insert(r.sha256.clone(), r).is_some()
            {
                return Err("invalid_rule");
            }
        }
        Ok(VerifiedPack {
            rules,
            patterns: source.as_deref().map(Patterns::compile).transpose()?,
            channel,
            version: m.version,
            valid_from: m.valid_from,
            expires_at: m.expires_at,
        })
    }
}

fn read_member(dir: &Dir, name: &str, limit: usize) -> Result<Vec<u8>, &'static str> {
    let name = OsStr::new(name);
    let meta = fs_guard::inspect(dir, name).map_err(|_| "invalid_pack_member")?;
    if !meta.is_file() || meta.len() > limit as u64 {
        return Err("invalid_pack_member");
    }
    let stamp = fs_guard::Stamp::from(&meta).map_err(|_| "invalid_pack_member")?;
    let mut f = fs_guard::open_regular(dir, name, &stamp).map_err(|_| "invalid_pack_member")?;
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    (&mut f)
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "pack_read_failed")?;
    if bytes.len() as u64 != meta.len() {
        return Err("pack_member_changed");
    }
    stamp
        .verify(&f.metadata().map_err(|_| "pack_read_failed")?)
        .map_err(|_| "pack_member_changed")?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    const T: u64 = 1800000000;
    #[test]
    fn verifies_offline_demo() {
        assert_eq!(
            SignedPack::demo()
                .verify(DEMO_ROOT, Channel::Demo, T)
                .unwrap()
                .rules
                .len(),
            2
        );
    }
    #[test]
    fn rejects_changed_manifest_and_signature() {
        let mut p = SignedPack::demo();
        p.manifest.push(b' ');
        assert_eq!(
            p.verify(DEMO_ROOT, Channel::Demo, T).err(),
            Some("invalid_signature")
        );
        let mut p = SignedPack::demo();
        p.signature = "00".repeat(64);
        assert_eq!(
            p.verify(DEMO_ROOT, Channel::Demo, T).err(),
            Some("invalid_signature")
        );
    }
    #[test]
    fn rejects_payload_changes_and_truncation() {
        let mut p = SignedPack::demo();
        p.payload[0] ^= 1;
        assert_eq!(
            p.verify(DEMO_ROOT, Channel::Demo, T).err(),
            Some("payload_mismatch")
        );
        p.payload.pop();
        assert_eq!(
            p.verify(DEMO_ROOT, Channel::Demo, T).err(),
            Some("payload_mismatch")
        );
    }
    #[test]
    fn rejects_early_and_expired() {
        for now in [1767225599, 1893456000] {
            assert_eq!(
                SignedPack::demo()
                    .verify(DEMO_ROOT, Channel::Demo, now)
                    .err(),
                Some("outside_validity_period")
            );
        }
    }
    #[test]
    fn rejects_wrong_channel() {
        assert_eq!(
            SignedPack::demo()
                .verify(DEMO_ROOT, Channel::Development, T)
                .err(),
            Some("untrusted_pack_version")
        );
    }
}
