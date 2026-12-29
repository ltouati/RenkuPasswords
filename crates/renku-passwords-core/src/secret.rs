// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

//! Zeroize-on-drop secret string wrapper with constant-time equality and redacted Debug.

use sha2::{Digest, Sha256};
use std::fmt;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

/// Heap-allocated secret string that zeroes its memory on drop and never leaks
/// plaintext in `Debug` output.
#[derive(Clone, Default)]
pub struct SecretString(Zeroizing<String>);

impl SecretString {
    pub fn new(value: impl Into<String>) -> Self {
        Self(Zeroizing::new(value.into()))
    }

    pub fn from_zeroizing(value: Zeroizing<String>) -> Self {
        Self(value)
    }

    pub fn expose(&self) -> &str {
        self.0.as_str()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn clear(&mut self) {
        self.0.zeroize();
    }

    /// Appends `s` without leaving unzeroized prior prefixes on the heap when
    /// the underlying buffer has to grow.
    pub fn push_str(&mut self, s: &str) {
        if s.is_empty() {
            return;
        }
        let needed = self.0.len().saturating_add(s.len());
        if self.0.capacity() < needed {
            let new_cap = needed.max(128).next_power_of_two();
            let mut next = Zeroizing::new(String::with_capacity(new_cap));
            next.push_str(&self.0);
            next.push_str(s);
            let mut old = std::mem::replace(&mut self.0, next);
            old.zeroize();
        } else {
            self.0.push_str(s);
        }
    }

    /// Removes the last Unicode scalar value in place without reallocating.
    pub fn pop(&mut self) -> Option<char> {
        self.0.pop()
    }
}

impl From<&str> for SecretString {
    fn from(s: &str) -> Self {
        Self::new(s)
    }
}

impl From<String> for SecretString {
    fn from(s: String) -> Self {
        Self::new(s)
    }
}

impl PartialEq for SecretString {
    fn eq(&self, other: &Self) -> bool {
        self.0.as_bytes().ct_eq(other.0.as_bytes()).into()
    }
}

impl Eq for SecretString {}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString([REDACTED])")
    }
}

/// Returns SHA-256 digest of a secret string (used for clipboard auto-clear
/// comparison without retaining plaintext secrets in timer state).
pub fn secret_sha256(s: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&Sha256::digest(s.as_bytes()));
    out
}

/// Constant-time equality comparison for fixed-size hashes or MACs.
pub fn constant_time_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}

/// Fills `buf` with cryptographically secure random bytes from the OS CSPRNG.
pub fn fill_random(buf: &mut [u8]) -> Result<(), String> {
    getrandom::getrandom(buf).map_err(|e| format!("CSPRNG failed: {e}"))
}

/// Returns `n` cryptographically secure random bytes.
pub fn random_bytes(n: usize) -> Result<Vec<u8>, String> {
    let mut out = vec![0u8; n];
    fill_random(&mut out)?;
    Ok(out)
}

/// Returns a random 16-byte UUID formatted as lowercase hex (32 chars).
pub fn random_uuid_bytes() -> Result<[u8; 16], String> {
    let mut bytes = [0u8; 16];
    fill_random(&mut bytes)?;
    // RFC 4122 v4 variant bits
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_string_redacts_debug_and_compares_constant_time() {
        let a = SecretString::new("super-secret-pass");
        let b = SecretString::new("super-secret-pass");
        let c = SecretString::new("super-secret-DIFF");
        assert_eq!(a, b);
        assert_ne!(a, c);
        let dbg = format!("{a:?}");
        assert!(!dbg.contains("super-secret"));
        assert!(dbg.contains("REDACTED"));
    }
}
