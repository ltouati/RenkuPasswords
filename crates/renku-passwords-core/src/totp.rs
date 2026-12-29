// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

//! RFC 6238 TOTP / RFC 4226 HOTP generator, RFC 4648 Base32 codec, and `otpauth://` parser.

use crate::secret::SecretString;
use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TotpAlgorithm {
    #[default]
    Sha1,
    Sha256,
    Sha512,
}

impl TotpAlgorithm {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sha1 => "SHA1",
            Self::Sha256 => "SHA256",
            Self::Sha512 => "SHA512",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "SHA1" | "SHA-1" => Ok(Self::Sha1),
            "SHA256" | "SHA-256" => Ok(Self::Sha256),
            "SHA512" | "SHA-512" => Ok(Self::Sha512),
            other => Err(format!("unsupported TOTP algorithm '{other}'")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TotpConfig {
    pub secret_base32: SecretString,
    pub issuer: String,
    pub account: String,
    pub algorithm: TotpAlgorithm,
    pub digits: u32,
    pub period: u64,
}

impl TotpConfig {
    pub fn new_default(secret_base32: impl Into<String>) -> Result<Self, String> {
        let raw = Zeroizing::new(secret_base32.into());
        let cleaned = normalize_base32(&raw)?;
        Ok(Self {
            secret_base32: cleaned,
            issuer: String::new(),
            account: String::new(),
            algorithm: TotpAlgorithm::Sha1,
            digits: 6,
            period: 30,
        })
    }

    /// Parses either a standard `otpauth://totp/...` URI or a raw Base32 secret.
    pub fn parse(input: &str) -> Result<Self, String> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err("empty TOTP configuration".to_string());
        }
        if !trimmed.to_ascii_lowercase().starts_with("otpauth://") {
            return Self::new_default(trimmed);
        }
        let rest = &trimmed["otpauth://".len()..];
        let Some((kind, after_kind)) = rest.split_once('/') else {
            return Err("malformed otpauth URI: missing path".to_string());
        };
        if !kind.eq_ignore_ascii_case("totp") {
            return Err(format!("unsupported otpauth type '{kind}' (only totp is supported)"));
        }
        let (raw_label, query) = after_kind
            .split_once('?')
            .ok_or_else(|| "malformed otpauth URI: missing query parameters".to_string())?;
        // RFC 3986 path preserves literal '+' (e.g. user+work@example.com)
        let label = percent_decode(raw_label, false)?;
        let (mut issuer, account) = if let Some((iss, acc)) = label.split_once(':') {
            (iss.trim().to_string(), acc.trim().to_string())
        } else {
            (String::new(), label.trim().to_string())
        };

        let mut secret: Option<SecretString> = None;
        let mut algorithm = TotpAlgorithm::Sha1;
        let mut digits = 6u32;
        let mut period = 30u64;

        for pair in query.split('&') {
            if pair.is_empty() {
                continue;
            }
            let Some((k, v)) = pair.split_once('=') else {
                continue;
            };
            let val = Zeroizing::new(percent_decode(v, false)?);
            match k.to_ascii_lowercase().as_str() {
                "secret" => secret = Some(normalize_base32(&val)?),
                "issuer" => {
                    if !val.trim().is_empty() {
                        issuer = val.trim().to_string();
                    }
                }
                "algorithm" => algorithm = TotpAlgorithm::parse(&val)?,
                "digits" => {
                    let d: u32 = val
                        .parse()
                        .map_err(|_| format!("invalid TOTP digits '{}'", val.as_str()))?;
                    if !(6..=8).contains(&d) {
                        return Err(format!("TOTP digits must be 6..=8, got {d}"));
                    }
                    digits = d;
                }
                "period" => {
                    let p: u64 = val
                        .parse()
                        .map_err(|_| format!("invalid TOTP period '{}'", val.as_str()))?;
                    if !(5..=300).contains(&p) {
                        return Err(format!("TOTP period must be 5..=300s, got {p}"));
                    }
                    period = p;
                }
                _ => {}
            }
        }

        let secret_b32 = secret.ok_or_else(|| "otpauth URI missing secret parameter".to_string())?;
        Ok(Self {
            secret_base32: secret_b32,
            issuer,
            account,
            algorithm,
            digits,
            period,
        })
    }

    pub fn to_otpauth_uri(&self) -> SecretString {
        let label = if !self.issuer.is_empty() && !self.account.is_empty() {
            format!(
                "{}:{}",
                percent_encode(&self.issuer),
                percent_encode(&self.account)
            )
        } else if !self.account.is_empty() {
            percent_encode(&self.account)
        } else if !self.issuer.is_empty() {
            percent_encode(&self.issuer)
        } else {
            "Account".to_string()
        };
        let mut uri = Zeroizing::new(format!(
            "otpauth://totp/{label}?secret={}&algorithm={}&digits={}&period={}",
            self.secret_base32.expose(),
            self.algorithm.as_str(),
            self.digits,
            self.period
        ));
        if !self.issuer.is_empty() {
            uri.push_str("&issuer=");
            uri.push_str(&percent_encode(&self.issuer));
        }
        SecretString::from_zeroizing(uri)
    }

    /// Generates the numeric TOTP code at Unix timestamp `unix_secs` and the
    /// remaining validity seconds in the current window (`1..=period`).
    pub fn generate_at(&self, unix_secs: u64) -> Result<TotpCode, String> {
        let key = Zeroizing::new(base32_decode(self.secret_base32.expose())?);
        let period = self.period.max(1);
        let counter = unix_secs / period;
        let remaining = period - (unix_secs % period);
        let code_num = hotp(&key, counter, self.algorithm, self.digits)?;
        let raw = format!("{:0width$}", code_num, width = self.digits as usize);
        Ok(TotpCode {
            raw,
            remaining_secs: remaining,
            period_secs: period,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TotpCode {
    pub raw: String,
    pub remaining_secs: u64,
    pub period_secs: u64,
}

impl TotpCode {
    /// Formats a 6-digit code as `"482 917"` (or 8-digit as `"4829 1704"`).
    pub fn formatted(&self) -> String {
        let mid = self.raw.len() / 2;
        if mid > 0 && self.raw.len() >= 6 {
            format!("{} {}", &self.raw[..mid], &self.raw[mid..])
        } else {
            self.raw.clone()
        }
    }

    /// Fraction of the TOTP window remaining (`0.0..=1.0`) for countdown rings.
    pub fn progress_fraction(&self) -> f32 {
        (self.remaining_secs as f32 / self.period_secs.max(1) as f32).clamp(0.0, 1.0)
    }
}

pub fn hotp(
    secret: &[u8],
    counter: u64,
    algorithm: TotpAlgorithm,
    digits: u32,
) -> Result<u32, String> {
    if secret.is_empty() {
        return Err("TOTP secret key is empty".to_string());
    }
    if !(6..=8).contains(&digits) {
        return Err(format!("invalid digits {digits}"));
    }
    let msg = counter.to_be_bytes();
    let digest = Zeroizing::new(match algorithm {
        TotpAlgorithm::Sha1 => {
            let mut mac = Hmac::<Sha1>::new_from_slice(secret)
                .map_err(|e| format!("HMAC-SHA1 init failed: {e}"))?;
            mac.update(&msg);
            mac.finalize().into_bytes().to_vec()
        }
        TotpAlgorithm::Sha256 => {
            let mut mac = Hmac::<Sha256>::new_from_slice(secret)
                .map_err(|e| format!("HMAC-SHA256 init failed: {e}"))?;
            mac.update(&msg);
            mac.finalize().into_bytes().to_vec()
        }
        TotpAlgorithm::Sha512 => {
            let mut mac = Hmac::<Sha512>::new_from_slice(secret)
                .map_err(|e| format!("HMAC-SHA512 init failed: {e}"))?;
            mac.update(&msg);
            mac.finalize().into_bytes().to_vec()
        }
    });
    let offset = (digest[digest.len() - 1] & 0x0f) as usize;
    if offset + 4 > digest.len() {
        return Err("HMAC digest truncated".to_string());
    }
    let binary = ((u32::from(digest[offset] & 0x7f)) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]);
    let modulo = 10u32.pow(digits);
    Ok(binary % modulo)
}

pub fn normalize_base32(raw: &str) -> Result<SecretString, String> {
    let mut cleaned = Zeroizing::new(String::with_capacity(raw.len()));
    let mut seen_pad = false;
    for ch in raw.chars() {
        if ch.is_ascii_whitespace() || ch == '-' {
            continue;
        }
        if ch == '=' {
            seen_pad = true;
            continue;
        }
        if seen_pad {
            return Err("unexpected Base32 character after '=' padding".to_string());
        }
        let up = ch.to_ascii_uppercase();
        if !matches!(up, 'A'..='Z' | '2'..='7') {
            return Err(format!("invalid Base32 character '{ch}'"));
        }
        cleaned.push(up);
    }
    if cleaned.len() < 8 {
        return Err("Base32 TOTP secret is too short (minimum 8 characters)".to_string());
    }
    // Validate decodability and zeroize decoded key immediately
    let _decoded = Zeroizing::new(base32_decode(&cleaned)?);
    Ok(SecretString::from_zeroizing(cleaned))
}

pub fn base32_decode(input: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity((input.len() * 5) / 8);
    let mut buffer: u32 = 0;
    let mut bits_left: u32 = 0;
    let mut seen_pad = false;
    for ch in input.chars() {
        if ch.is_ascii_whitespace() || ch == '-' {
            continue;
        }
        if ch == '=' {
            seen_pad = true;
            continue;
        }
        if seen_pad {
            return Err("unexpected Base32 character after '=' padding".to_string());
        }
        let val: u32 = match ch.to_ascii_uppercase() {
            c @ 'A'..='Z' => (c as u32) - ('A' as u32),
            c @ '2'..='7' => (c as u32) - ('2' as u32) + 26,
            other => return Err(format!("invalid Base32 character '{other}'")),
        };
        buffer = (buffer << 5) | val;
        bits_left += 5;
        if bits_left >= 8 {
            bits_left -= 8;
            out.push(((buffer >> bits_left) & 0xff) as u8);
        }
    }
    if out.is_empty() {
        return Err("Base32 decoded to empty key".to_string());
    }
    Ok(out)
}

pub fn base32_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::with_capacity((bytes.len() * 8).div_ceil(5));
    let mut buffer: u32 = 0;
    let mut bits_left: u32 = 0;
    for &b in bytes {
        buffer = (buffer << 8) | u32::from(b);
        bits_left += 8;
        while bits_left >= 5 {
            bits_left -= 5;
            let idx = ((buffer >> bits_left) & 0x1f) as usize;
            out.push(ALPHABET[idx] as char);
        }
    }
    if bits_left > 0 {
        let idx = ((buffer << (5 - bits_left)) & 0x1f) as usize;
        out.push(ALPHABET[idx] as char);
    }
    out
}

fn percent_decode(s: &str, plus_as_space: bool) -> Result<String, String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err("truncated percent-encoding in otpauth URI".to_string());
            }
            let hi = hex_nibble(bytes[i + 1])?;
            let lo = hex_nibble(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else if plus_as_space && bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "invalid UTF-8 in otpauth URI".to_string())
}

fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err("invalid hex escape in otpauth URI".to_string()),
    }
}

fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6238_test_vectors_sha1_sha256_sha512() {
        // RFC 6238 Appendix B official test vectors (8 digits, T0=0, X=30)
        let seed20 = b"12345678901234567890";
        let seed32 = b"12345678901234567890123456789012";
        let seed64 = b"1234567890123456789012345678901234567890123456789012345678901234";

        let cfg1 = TotpConfig {
            secret_base32: SecretString::new(base32_encode(seed20)),
            issuer: "Test".into(),
            account: "rfc".into(),
            algorithm: TotpAlgorithm::Sha1,
            digits: 8,
            period: 30,
        };
        assert_eq!(cfg1.generate_at(59).unwrap().raw, "94287082");
        assert_eq!(cfg1.generate_at(1_111_111_109).unwrap().raw, "07081804");
        assert_eq!(cfg1.generate_at(1_234_567_890).unwrap().raw, "89005924");

        let cfg256 = TotpConfig {
            secret_base32: SecretString::new(base32_encode(seed32)),
            issuer: String::new(),
            account: String::new(),
            algorithm: TotpAlgorithm::Sha256,
            digits: 8,
            period: 30,
        };
        assert_eq!(cfg256.generate_at(59).unwrap().raw, "46119246");
        assert_eq!(cfg256.generate_at(1_234_567_890).unwrap().raw, "91819424");

        let cfg512 = TotpConfig {
            secret_base32: SecretString::new(base32_encode(seed64)),
            issuer: String::new(),
            account: String::new(),
            algorithm: TotpAlgorithm::Sha512,
            digits: 8,
            period: 30,
        };
        assert_eq!(cfg512.generate_at(59).unwrap().raw, "90693936");
        assert_eq!(cfg512.generate_at(1_234_567_890).unwrap().raw, "93441116");
    }

    #[test]
    fn otpauth_uri_round_trips_and_formats_code() {
        let uri = "otpauth://totp/GitHub:ltouati?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&algorithm=SHA1&digits=6&period=30";
        let parsed = TotpConfig::parse(uri).unwrap();
        assert_eq!(parsed.issuer, "GitHub");
        assert_eq!(parsed.account, "ltouati");
        assert_eq!(parsed.digits, 6);
        assert_eq!(parsed.period, 30);
        let code = parsed.generate_at(1_700_000_018).unwrap();
        assert_eq!(code.raw.len(), 6);
        assert_eq!(code.remaining_secs, 22);
        assert_eq!(code.formatted().len(), 7);
        assert!(code.formatted().contains(' '));

        let rebuilt = TotpConfig::parse(parsed.to_otpauth_uri().expose()).unwrap();
        assert_eq!(rebuilt, parsed);
    }

    #[test]
    fn preserves_plus_in_email_label_and_rejects_mid_padding() {
        let uri = "otpauth://totp/Acme:user+work@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Acme";
        let parsed = TotpConfig::parse(uri).unwrap();
        assert_eq!(parsed.account, "user+work@example.com");
        assert!(normalize_base32("JBSW=Y3DPEHPK3PXP").is_err());
        assert!(normalize_base32("JBSWY3DPEHPK3PXP===").is_ok());
    }

    #[test]
    fn rejects_invalid_base32_and_bad_periods() {
        assert!(TotpConfig::parse("otpauth://hotp/a:b?secret=JBSWY3DPEHPK3PXP").is_err());
        assert!(TotpConfig::parse("otpauth://totp/a:b?secret=JBSWY3DPEHPK3PXP&digits=4").is_err());
        assert!(TotpConfig::parse("otpauth://totp/a:b?secret=JBSWY3DPEHPK3PXP&period=1").is_err());
        assert!(TotpConfig::parse("not-valid-base32!@#").is_err());
    }
}
