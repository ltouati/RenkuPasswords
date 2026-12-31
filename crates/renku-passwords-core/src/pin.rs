// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

//! Fast Desktop PIN wrapper for **RenkuPasswords** KDBX 4 vaults (Windows Hello / Touch ID style).
//!
//! Wraps the user's KDBX 4 master password inside `<settings_dir>/quick_pin.json` (`0o600`)
//! using Argon2id key derivation + ChaCha20 encryption + HMAC-SHA256 (Encrypt-then-MAC)
//! with a strict 5-attempt lockout that wipes the PIN file on exhaustion, falling back to
//! the full master password. The plaintext master password is never written to disk.

use crate::fs_util::{
    atomic_write_file, read_private_text_bounded, secure_wipe_and_remove_file,
};
use crate::secret::{SecretString, fill_random};
use argon2::{Algorithm as Argon2Algo, Argon2, Params as Argon2Params, Version as Argon2Version};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use chacha20::ChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::path::{Path, PathBuf};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub const DEFAULT_MAX_PIN_ATTEMPTS: u8 = 5;
const QUICK_PIN_FILE: &str = "quick_pin.json";
const MAX_PIN_FILE_BYTES: usize = 16 * 1024;
const MAC_DOMAIN: &[u8] = b"renku-quick-pin-v2\0";

type HmacSha256 = Hmac<Sha256>;
type Key32 = Zeroizing<[u8; 32]>;

/// Argon2id parameters for wrapping a Quick PIN.
#[derive(Debug, Clone, Copy)]
pub struct PinWrapParams {
    pub mem_kib: u32,
    pub iters: u32,
    pub lanes: u32,
    pub max_attempts: u8,
}

impl Default for PinWrapParams {
    fn default() -> Self {
        Self {
            mem_kib: 65_536,
            iters: 3,
            lanes: 1,
            max_attempts: DEFAULT_MAX_PIN_ATTEMPTS,
        }
    }
}

impl PinWrapParams {
    /// Lightweight Argon2id settings strictly for deterministic unit tests and CI E2E.
    pub fn fast_for_tests() -> Self {
        Self {
            mem_kib: 4_096,
            iters: 1,
            lanes: 1,
            max_attempts: DEFAULT_MAX_PIN_ATTEMPTS,
        }
    }
}

/// Non-secret Quick PIN configuration summary.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinStatus {
    pub configured: bool,
    pub vault_name: String,
    pub remaining_attempts: u8,
    pub max_attempts: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct QuickPinRecord {
    version: u32,
    vault_name: String,
    salt_b64: String,
    nonce_b64: String,
    ciphertext_b64: String,
    mac_b64: String,
    failed_attempts: u8,
    max_attempts: u8,
    argon2_mem_kib: u32,
    argon2_iters: u32,
    argon2_lanes: u32,
}

pub fn quick_pin_path(state_dir: &Path) -> PathBuf {
    state_dir.join(QUICK_PIN_FILE)
}

/// Validates that a Quick PIN is 4 to 8 ASCII digits.
pub fn validate_pin_format(pin: &str) -> Result<(), String> {
    let p = pin.trim();
    if !(4..=8).contains(&p.len()) || !p.bytes().all(|b| b.is_ascii_digit()) {
        return Err("Quick PIN must be 4 to 8 digits (e.g. 6 digits).".to_string());
    }
    Ok(())
}

fn derive_pin_keys(
    pin: &str,
    salt: &[u8],
    mem_kib: u32,
    iters: u32,
    lanes: u32,
) -> Result<(Key32, Key32), String> {
    let clamped_mem = mem_kib.clamp(4_096, 262_144);
    let clamped_iters = iters.clamp(1, 10);
    let clamped_lanes = lanes.clamp(1, 4);
    let params = Argon2Params::new(clamped_mem, clamped_iters, clamped_lanes, Some(64))
        .map_err(|e| format!("Argon2id params invalid: {e}"))?;
    let a2 = Argon2::new(Argon2Algo::Argon2id, Argon2Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; 64]);
    a2.hash_password_into(pin.trim().as_bytes(), salt, &mut *out)
        .map_err(|e| format!("Argon2id PIN derivation failed: {e}"))?;
    let mut enc_key = Zeroizing::new([0u8; 32]);
    let mut mac_key = Zeroizing::new([0u8; 32]);
    enc_key.copy_from_slice(&out[..32]);
    mac_key.copy_from_slice(&out[32..64]);
    Ok((enc_key, mac_key))
}

#[allow(clippy::too_many_arguments)]
fn compute_record_mac(
    mac_key: &[u8; 32],
    version: u32,
    vault_name: &str,
    max_attempts: u8,
    argon2_mem_kib: u32,
    argon2_iters: u32,
    argon2_lanes: u32,
    salt: &[u8],
    nonce: &[u8],
    ciphertext: &[u8],
) -> Result<[u8; 32], String> {
    let mut mac = HmacSha256::new_from_slice(mac_key).map_err(|_| "HMAC init failed".to_string())?;
    mac.update(MAC_DOMAIN);
    mac.update(&version.to_le_bytes());
    mac.update(&[max_attempts]);
    mac.update(&argon2_mem_kib.to_le_bytes());
    mac.update(&argon2_iters.to_le_bytes());
    mac.update(&argon2_lanes.to_le_bytes());
    mac.update(&(vault_name.len() as u32).to_le_bytes());
    mac.update(vault_name.as_bytes());
    mac.update(salt);
    mac.update(nonce);
    mac.update(ciphertext);
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn write_record(path: &Path, rec: &QuickPinRecord) -> Result<(), String> {
    let json = serde_json::to_string_pretty(rec)
        .map_err(|e| format!("serialize quick_pin.json failed: {e}"))?;
    atomic_write_file(path, json.as_bytes(), 0o600, true)
}

fn load_record(path: &Path) -> Result<Option<QuickPinRecord>, String> {
    if !path.exists() {
        return Ok(None);
    }
    let raw = read_private_text_bounded(path, MAX_PIN_FILE_BYTES)?;
    let rec: QuickPinRecord =
        serde_json::from_str(&raw).map_err(|e| format!("corrupt quick_pin.json: {e}"))?;
    if rec.version != 1 {
        return Err("unsupported quick_pin.json version".to_string());
    }
    Ok(Some(rec))
}

/// Overwrites `quick_pin.json` with zeros and removes it from disk.
pub fn remove_quick_pin(state_dir: &Path) {
    secure_wipe_and_remove_file(&quick_pin_path(state_dir), MAX_PIN_FILE_BYTES);
}

/// Returns whether a Quick PIN is configured and how many attempts remain.
pub fn quick_pin_status(state_dir: &Path) -> PinStatus {
    let path = quick_pin_path(state_dir);
    match load_record(&path) {
        Ok(Some(rec)) => {
            let max = rec.max_attempts.max(1);
            let remaining = max.saturating_sub(rec.failed_attempts);
            PinStatus {
                configured: remaining > 0,
                vault_name: rec.vault_name,
                remaining_attempts: remaining,
                max_attempts: max,
            }
        }
        _ => PinStatus::default(),
    }
}

/// Wraps `master_password` with `pin` and saves `<state_dir>/quick_pin.json` (`0o600`).
pub fn save_quick_pin(
    state_dir: &Path,
    vault_name: &str,
    pin: &str,
    master_password: &SecretString,
    params: PinWrapParams,
) -> Result<(), String> {
    validate_pin_format(pin)?;
    if master_password.is_empty() {
        return Err("Master password cannot be empty when configuring Quick PIN.".to_string());
    }
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 12];
    fill_random(&mut salt)?;
    fill_random(&mut nonce)?;

    let max_attempts = params.max_attempts.clamp(1, 10);
    let mem_kib = params.mem_kib.clamp(4_096, 262_144);
    let iters = params.iters.clamp(1, 10);
    let lanes = params.lanes.clamp(1, 4);
    let (enc_key, mac_key) = derive_pin_keys(pin, &salt, mem_kib, iters, lanes)?;
    let mut ciphertext = Zeroizing::new(master_password.expose().as_bytes().to_vec());
    let mut cipher = ChaCha20::new((&*enc_key).into(), (&nonce).into());
    cipher.apply_keystream(&mut ciphertext);

    let mac = compute_record_mac(
        &mac_key,
        1,
        vault_name,
        max_attempts,
        mem_kib,
        iters,
        lanes,
        &salt,
        &nonce,
        &ciphertext,
    )?;
    let rec = QuickPinRecord {
        version: 1,
        vault_name: vault_name.to_string(),
        salt_b64: B64.encode(salt),
        nonce_b64: B64.encode(nonce),
        ciphertext_b64: B64.encode(&*ciphertext),
        mac_b64: B64.encode(mac),
        failed_attempts: 0,
        max_attempts,
        argon2_mem_kib: mem_kib,
        argon2_iters: iters,
        argon2_lanes: lanes,
    };
    write_record(&quick_pin_path(state_dir), &rec)
}

/// Verifies `pin`, enforces the 5-attempt lockout (failing closed and wiping `quick_pin.json` on
/// exhaustion or attempt-counter persistence error), binds verification to `expected_vault_name`
/// when provided, and returns the unwrapped KDBX 4 master password strictly in memory.
pub fn verify_and_unwrap_pin(
    state_dir: &Path,
    pin: &str,
    expected_vault_name: Option<&str>,
) -> Result<SecretString, String> {
    validate_pin_format(pin)?;
    let path = quick_pin_path(state_dir);
    let mut rec = load_record(&path)?
        .ok_or_else(|| "Quick PIN is not configured. Unlock with your master password.".to_string())?;
    if let Some(expected) = expected_vault_name
        && rec.vault_name != expected
    {
        return Err(format!(
            "Quick PIN is configured for vault '{}', not '{expected}'. Unlock with your master password.",
            rec.vault_name
        ));
    }
    let max_attempts = rec.max_attempts.max(1);
    if rec.failed_attempts >= max_attempts {
        remove_quick_pin(state_dir);
        return Err(
            "Quick PIN disabled after too many wrong attempts. Unlock with your master password."
                .to_string(),
        );
    }

    let salt = B64
        .decode(&rec.salt_b64)
        .map_err(|_| "corrupt quick_pin.json salt".to_string())?;
    let nonce = B64
        .decode(&rec.nonce_b64)
        .map_err(|_| "corrupt quick_pin.json nonce".to_string())?;
    let ciphertext = B64
        .decode(&rec.ciphertext_b64)
        .map_err(|_| "corrupt quick_pin.json ciphertext".to_string())?;
    let stored_mac = B64
        .decode(&rec.mac_b64)
        .map_err(|_| "corrupt quick_pin.json MAC".to_string())?;
    if salt.len() != 16 || nonce.len() != 12 || stored_mac.len() != 32 {
        return Err("corrupt quick_pin.json field lengths".to_string());
    }

    let (enc_key, mac_key) = derive_pin_keys(
        pin,
        &salt,
        rec.argon2_mem_kib,
        rec.argon2_iters,
        rec.argon2_lanes,
    )?;
    let expected_mac = compute_record_mac(
        &mac_key,
        rec.version,
        &rec.vault_name,
        rec.max_attempts,
        rec.argon2_mem_kib,
        rec.argon2_iters,
        rec.argon2_lanes,
        &salt,
        &nonce,
        &ciphertext,
    )?;
    let mac_ok: bool = expected_mac.ct_eq(&stored_mac).into();

    if !mac_ok {
        rec.failed_attempts = rec.failed_attempts.saturating_add(1);
        if rec.failed_attempts >= max_attempts {
            remove_quick_pin(state_dir);
            return Err(format!(
                "Quick PIN disabled after {max_attempts} failed attempts. Unlock with your master password."
            ));
        }
        // Fail closed: if we cannot persist the incremented failure counter, wipe Quick PIN
        // immediately so read-only / failing storage can never bypass the 5-attempt lockout.
        if write_record(&path, &rec).is_err() {
            remove_quick_pin(state_dir);
            return Err(
                "Quick PIN disabled because failed attempt state could not be recorded. Unlock with your master password."
                    .to_string(),
            );
        }
        let left = max_attempts.saturating_sub(rec.failed_attempts);
        return Err(format!(
            "Incorrect PIN ({left} attempt{} remaining).",
            if left == 1 { "" } else { "s" }
        ));
    }

    if rec.failed_attempts > 0 {
        rec.failed_attempts = 0;
        let _ = write_record(&path, &rec);
    }

    let mut plain = Zeroizing::new(ciphertext);
    let mut nonce_arr = [0u8; 12];
    nonce_arr.copy_from_slice(&nonce);
    let mut cipher = ChaCha20::new((&*enc_key).into(), (&nonce_arr).into());
    cipher.apply_keystream(&mut plain);
    let text = Zeroizing::new(
        String::from_utf8(plain.to_vec())
            .map_err(|_| "decrypted Quick PIN payload is not valid UTF-8".to_string())?,
    );
    Ok(SecretString::from_zeroizing(text))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quick_pin_round_trips_and_enforces_five_attempt_lockout() {
        let dir = std::env::temp_dir().join(format!("renku_pw_pin_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let master = SecretString::new("UltraStrong-KDBX4-Master!2026");
        assert!(save_quick_pin(&dir, "Personal", "12a4", &master, PinWrapParams::fast_for_tests()).is_err());
        save_quick_pin(&dir, "Personal", "482917", &master, PinWrapParams::fast_for_tests()).unwrap();

        // Plaintext master password must NEVER appear on disk
        let raw_json = std::fs::read_to_string(quick_pin_path(&dir)).unwrap();
        assert!(!raw_json.contains("UltraStrong"));

        // Valid PIN unwraps master password & rejects cross-vault mismatch
        let unwrapped = verify_and_unwrap_pin(&dir, "482917", Some("Personal")).unwrap();
        assert_eq!(unwrapped.expose(), master.expose());
        assert!(verify_and_unwrap_pin(&dir, "482917", Some("Work")).is_err());

        // Tampering with authenticated policy/KDF params (e.g. max_attempts) must fail MAC!
        let orig_json = std::fs::read_to_string(quick_pin_path(&dir)).unwrap();
        let tampered_json = orig_json.replace("\"max_attempts\": 5", "\"max_attempts\": 99");
        std::fs::write(quick_pin_path(&dir), tampered_json).unwrap();
        assert!(verify_and_unwrap_pin(&dir, "482917", Some("Personal")).is_err());
        // Restore authentic record and verify insecure 0644 permissions are rejected!
        std::fs::write(quick_pin_path(&dir), &orig_json).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(quick_pin_path(&dir), std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(verify_and_unwrap_pin(&dir, "482917", Some("Personal")).is_err());
        std::fs::set_permissions(quick_pin_path(&dir), std::fs::Permissions::from_mode(0o600)).unwrap();

        // 4 wrong attempts decrement remaining counter; valid PIN resets it
        for expected_left in [4u8, 3, 2, 1] {
            let err = verify_and_unwrap_pin(&dir, "000000", Some("Personal")).unwrap_err();
            assert!(err.contains(&expected_left.to_string()), "got: {err}");
            assert_eq!(quick_pin_status(&dir).remaining_attempts, expected_left);
        }
        assert_eq!(
            verify_and_unwrap_pin(&dir, "482917", Some("Personal")).unwrap().expose(),
            master.expose()
        );
        assert_eq!(quick_pin_status(&dir).remaining_attempts, 5);

        // 5 consecutive wrong attempts wipe quick_pin.json completely
        for _ in 0..5 {
            assert!(verify_and_unwrap_pin(&dir, "999999", Some("Personal")).is_err());
        }
        assert!(!quick_pin_path(&dir).exists());
        assert!(!quick_pin_status(&dir).configured);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
