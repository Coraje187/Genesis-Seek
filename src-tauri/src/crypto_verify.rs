//! Cryptographic Ed25519 verification for Genesis Seek updates and live CVE rule packs.
//!
//! Public key is embedded in the compiled binary so even a compromised GitHub host
//! cannot serve forged rule packs or tampered release manifests.

use ed25519_dalek::{Signature, Verifier, VerifyingKey};

/// Official Genesis Seek release & rule-pack Ed25519 verifying key (32-byte raw hex).
pub const GENESIS_SEEK_ED25519_PUBKEY_HEX: &str =
    "3a30478e95f43d546b7d95bc86e220d76f70822bcba1978f52e919ee9add5060";

/// Verify a detached 64-byte hex-encoded Ed25519 signature against `payload` using
/// the embedded Genesis Seek public key.
pub fn verify_ed25519_signature(payload: &[u8], sig_hex: &str) -> Result<(), String> {
    verify_ed25519_with_pubkey(payload, sig_hex, GENESIS_SEEK_ED25519_PUBKEY_HEX)
}

/// Verify a detached Ed25519 signature over a UTF-8 text document (normalizing CRLF -> LF
/// so Windows checkouts and LF-signed GitHub raw files verify identically).
pub fn verify_ed25519_text_signature(text: &str, sig_hex: &str) -> Result<(), String> {
    let normalized = text.replace("\r\n", "\n");
    verify_ed25519_signature(normalized.as_bytes(), sig_hex)
}

/// Verify a detached 64-byte hex-encoded Ed25519 signature against `payload` using
/// an explicit 32-byte hex public key.
pub fn verify_ed25519_with_pubkey(
    payload: &[u8],
    sig_hex: &str,
    pubkey_hex: &str,
) -> Result<(), String> {
    let pub_bytes = hex::decode(pubkey_hex.trim())
        .map_err(|e| format!("Invalid Ed25519 public key hex: {}", e))?;
    let pub_arr: [u8; 32] = pub_bytes
        .try_into()
        .map_err(|_| "Ed25519 public key must be exactly 32 bytes".to_string())?;
    let verifying_key = VerifyingKey::from_bytes(&pub_arr)
        .map_err(|e| format!("Invalid Ed25519 public key: {}", e))?;

    let sig_bytes = hex::decode(sig_hex.trim())
        .map_err(|e| format!("Invalid Ed25519 signature hex: {}", e))?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| "Ed25519 signature must be exactly 64 bytes".to_string())?;
    let signature = Signature::from_bytes(&sig_arr);

    verifying_key
        .verify(payload, &signature)
        .map_err(|_| "Ed25519 cryptographic signature verification FAILED (possible tampering)".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_bundled_cve_rules_and_rejects_tampering() {
        let yara_text = include_str!("../../rules/cve_sentinel_heuristics.yar");
        let yara_sig = include_str!("../../rules/cve_sentinel_heuristics.yar.ed25519");
        assert!(
            verify_ed25519_text_signature(yara_text, yara_sig).is_ok(),
            "Bundled cve_sentinel_heuristics.yar must verify against embedded Ed25519 key"
        );

        let profile_text = include_str!("../../sentinel_profile.json");
        let profile_sig = include_str!("../../sentinel_profile.json.ed25519");
        assert!(
            verify_ed25519_text_signature(profile_text, profile_sig).is_ok(),
            "Bundled sentinel_profile.json must verify against embedded Ed25519 key"
        );

        let tampered = format!("{} ", yara_text);
        assert!(
            verify_ed25519_text_signature(&tampered, yara_sig).is_err(),
            "Tampered payload must fail Ed25519 verification"
        );
    }
}
