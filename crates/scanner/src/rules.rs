use ed25519_dalek::{Signature, VerifyingKey};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

use crate::Verdict;

const MANIFEST: &[u8] = include_bytes!("../fixtures/manifest.json");
const PAYLOAD: &[u8] = include_bytes!("../fixtures/rules.json");
const SIGNATURE: &str = include_str!("../fixtures/manifest.sig.hex");
const ROOT: &str = include_str!("../fixtures/test-root.pub.hex");

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    schema: u32,
    channel: String,
    version: u32,
    valid_from: u64,
    expires_at: u64,
    length: usize,
    sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub id: String,
    pub verdict: Verdict,
    sha256: String,
}

pub type Rules = BTreeMap<String, Rule>;

pub fn bundled(now: u64) -> Result<Rules, &'static str> {
    verify(MANIFEST, SIGNATURE, PAYLOAD, now)
}

fn verify(
    manifest: &[u8],
    signature: &str,
    payload: &[u8],
    now: u64,
) -> Result<Rules, &'static str> {
    let key_bytes = hex::decode(ROOT.trim()).map_err(|_| "invalid_test_root")?;
    let key = VerifyingKey::from_bytes(&key_bytes.try_into().map_err(|_| "invalid_test_root")?)
        .map_err(|_| "invalid_test_root")?;
    let bytes = hex::decode(signature.trim()).map_err(|_| "invalid_signature")?;
    let sig = Signature::from_slice(&bytes).map_err(|_| "invalid_signature")?;
    key.verify_strict(manifest, &sig)
        .map_err(|_| "invalid_signature")?;
    let m: Manifest = serde_json::from_slice(manifest).map_err(|_| "invalid_manifest")?;
    if m.schema != 1 || m.channel != "test-only" || m.version != 1 {
        return Err("untrusted_pack_version");
    }
    if !(m.valid_from..m.expires_at).contains(&now) {
        return Err("outside_validity_period");
    }
    if payload.len() != m.length || hex::encode(Sha256::digest(payload)) != m.sha256 {
        return Err("payload_mismatch");
    }
    let entries: Vec<Rule> = serde_json::from_slice(payload).map_err(|_| "invalid_rules")?;
    let mut rules = Rules::new();
    for r in entries {
        if r.id.is_empty()
            || r.sha256.len() != 64
            || hex::decode(&r.sha256).is_err()
            || !matches!(r.verdict, Verdict::Malicious | Verdict::Suspicious)
            || rules.insert(r.sha256.clone(), r).is_some()
        {
            return Err("invalid_rule");
        }
    }
    if rules.is_empty() {
        return Err("empty_pack");
    }
    Ok(rules)
}

#[cfg(test)]
mod tests {
    use super::*;
    const T: u64 = 1800000000;
    #[test]
    fn verifies_offline_demo() {
        assert_eq!(bundled(T).unwrap().len(), 2);
    }
    #[test]
    fn rejects_changed_manifest_and_signature() {
        let mut altered = MANIFEST.to_vec();
        altered.push(b' ');
        assert_eq!(
            verify(&altered, SIGNATURE, PAYLOAD, T).err(),
            Some("invalid_signature")
        );
        assert_eq!(
            verify(MANIFEST, &"00".repeat(64), PAYLOAD, T).err(),
            Some("invalid_signature")
        );
    }
    #[test]
    fn rejects_payload_changes_and_truncation() {
        let mut altered = PAYLOAD.to_vec();
        altered[0] ^= 1;
        for data in [altered.as_slice(), &PAYLOAD[..PAYLOAD.len() - 1]] {
            assert_eq!(
                verify(MANIFEST, SIGNATURE, data, T).err(),
                Some("payload_mismatch")
            );
        }
    }
    #[test]
    fn rejects_early_and_expired() {
        for t in [1767225599, 1893456000] {
            assert_eq!(bundled(t).err(), Some("outside_validity_period"));
        }
    }
}
