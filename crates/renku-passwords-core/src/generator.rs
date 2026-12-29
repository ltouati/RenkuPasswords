// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

//! CSPRNG password & Diceware passphrase generator, strength estimator, and vault security auditor.

use crate::secret::{SecretString, fill_random};
use crate::wordlist::DICEWARE_WORDLIST;
use std::collections::HashMap;
use zeroize::Zeroizing;

const LOWER: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
const UPPER: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &[u8] = b"0123456789";
const SYMBOLS: &[u8] = b"!@#$%^&*()-_=+[]{}|;:,.<>?";

const LOWER_NO_AMBIG: &[u8] = b"abcdefghijkmnopqrstuvwxyz";
const UPPER_NO_AMBIG: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
const DIGITS_NO_AMBIG: &[u8] = b"23456789";

const COMMON_WEAK_PASSWORDS: &[&str] = &[
    "password", "123456", "12345678", "123456789", "qwerty", "abc123",
    "letmein", "welcome", "admin", "root", "iloveyou", "monkey", "dragon",
    "baseball", "football", "shadow", "master", "sunshine", "princess",
    "passw0rd", "p@ssword", "changeme", "default", "renkuos", "haiku",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswordOptions {
    pub length: usize,
    pub lowercase: bool,
    pub uppercase: bool,
    pub digits: bool,
    pub symbols: bool,
    pub exclude_ambiguous: bool,
}

impl Default for PasswordOptions {
    fn default() -> Self {
        Self {
            length: 20,
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols: true,
            exclude_ambiguous: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PassphraseOptions {
    pub words: usize,
    pub separator: char,
    pub capitalize: bool,
    pub include_number: bool,
}

impl Default for PassphraseOptions {
    fn default() -> Self {
        Self {
            words: 5,
            separator: '-',
            capitalize: true,
            include_number: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum StrengthLevel {
    Weak,
    Fair,
    Good,
    Strong,
}

impl StrengthLevel {
    pub fn label_key(self) -> &'static str {
        match self {
            Self::Weak => "Weak Password",
            Self::Fair => "Fair Password",
            Self::Good => "Good Password",
            Self::Strong => "Strong Password",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct PasswordStrength {
    pub level: StrengthLevel,
    pub entropy_bits: f32,
    pub score: u8, // 0..=100
    pub warnings: Vec<&'static str>,
}

fn rand_index(bound: usize) -> Result<usize, String> {
    if bound <= 1 {
        return Ok(0);
    }
    let limit = u32::MAX - (u32::MAX % (bound as u32));
    let mut bytes = [0u8; 4];
    loop {
        fill_random(&mut bytes)?;
        let val = u32::from_le_bytes(bytes);
        if val < limit {
            return Ok((val as usize) % bound);
        }
    }
}

pub fn generate_password(opts: &PasswordOptions) -> Result<SecretString, String> {
    let length = opts.length.clamp(8, 128);
    let mut pools: Vec<&[u8]> = Vec::new();
    if opts.lowercase {
        pools.push(if opts.exclude_ambiguous {
            LOWER_NO_AMBIG
        } else {
            LOWER
        });
    }
    if opts.uppercase {
        pools.push(if opts.exclude_ambiguous {
            UPPER_NO_AMBIG
        } else {
            UPPER
        });
    }
    if opts.digits {
        pools.push(if opts.exclude_ambiguous {
            DIGITS_NO_AMBIG
        } else {
            DIGITS
        });
    }
    if opts.symbols {
        pools.push(SYMBOLS);
    }
    if pools.is_empty() {
        return Err("at least one character class must be enabled".to_string());
    }

    let combined: Vec<u8> = pools.iter().flat_map(|p| p.iter().copied()).collect();
    let mut chars: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::with_capacity(length));
    // Guarantee at least one character from each enabled pool
    for pool in &pools {
        if chars.len() < length {
            chars.push(pool[rand_index(pool.len())?]);
        }
    }
    while chars.len() < length {
        chars.push(combined[rand_index(combined.len())?]);
    }
    // Fisher-Yates unbiased shuffle
    for i in (1..chars.len()).rev() {
        let j = rand_index(i + 1)?;
        chars.swap(i, j);
    }
    let mut out = Zeroizing::new(String::with_capacity(chars.len()));
    for &b in chars.iter() {
        out.push(b as char);
    }
    Ok(SecretString::from_zeroizing(out))
}

pub fn generate_passphrase(opts: &PassphraseOptions) -> Result<SecretString, String> {
    let count = opts.words.clamp(3, 12);
    let num_slot = if opts.include_number {
        Some(rand_index(count)?)
    } else {
        None
    };
    let mut out = Zeroizing::new(String::with_capacity(count * 10));
    for i in 0..count {
        if i > 0 {
            out.push(opts.separator);
        }
        let word = DICEWARE_WORDLIST[rand_index(DICEWARE_WORDLIST.len())?];
        if opts.capitalize {
            let mut ch = word.chars();
            if let Some(first) = ch.next() {
                out.push(first.to_ascii_uppercase());
                out.push_str(ch.as_str());
            }
        } else {
            out.push_str(word);
        }
        if num_slot == Some(i) {
            let digit = rand_index(90)? + 10; // 10..=99
            use std::fmt::Write;
            let _ = write!(out, "{digit}");
        }
    }
    Ok(SecretString::from_zeroizing(out))
}

/// Computes exact information-theoretic Diceware entropy (bits) for a generated
/// passphrase from [`DICEWARE_WORDLIST`] (2,048 words = 11.0 bits/word) so the
/// UI never overstates wordlist entropy using character-level heuristics.
pub fn passphrase_entropy_bits(opts: &PassphraseOptions) -> f32 {
    let count = opts.words.clamp(3, 12) as f32;
    let word_bits = count * (DICEWARE_WORDLIST.len() as f32).log2();
    let num_bits = if opts.include_number {
        (count * 90.0).log2()
    } else {
        0.0
    };
    word_bits + num_bits
}

pub fn evaluate_passphrase_strength(opts: &PassphraseOptions) -> PasswordStrength {
    let bits = passphrase_entropy_bits(opts);
    let score = ((bits / 90.0) * 100.0).clamp(0.0, 100.0).round() as u8;
    let level = if bits < 40.0 {
        StrengthLevel::Weak
    } else if bits < 56.0 {
        StrengthLevel::Fair
    } else if bits < 72.0 {
        StrengthLevel::Good
    } else {
        StrengthLevel::Strong
    };
    PasswordStrength {
        level,
        entropy_bits: bits,
        score,
        warnings: Vec::new(),
    }
}

/// Evaluates password strength with zxcvbn-style heuristics: character-class
/// pool entropy minus penalties for common words, repeats, and keyboard/alpha sequences.
pub fn evaluate_strength(password: &str) -> PasswordStrength {
    if password.is_empty() {
        return PasswordStrength {
            level: StrengthLevel::Weak,
            entropy_bits: 0.0,
            score: 0,
            warnings: vec!["Password is empty"],
        };
    }

    let mut warnings = Vec::new();
    let lower = password.to_ascii_lowercase();
    let has_lower = password.chars().any(|c| c.is_ascii_lowercase());
    let has_upper = password.chars().any(|c| c.is_ascii_uppercase());
    let has_digit = password.chars().any(|c| c.is_ascii_digit());
    let has_sym = password.chars().any(|c| !c.is_ascii_alphanumeric());

    let mut pool = 0u32;
    if has_lower {
        pool += 26;
    }
    if has_upper {
        pool += 26;
    }
    if has_digit {
        pool += 10;
    }
    if has_sym {
        pool += 32;
    }
    if pool == 0 {
        pool = 26;
    }

    let len = password.chars().count();
    let unique_chars = {
        let mut seen = std::collections::HashSet::new();
        password.chars().filter(|c| seen.insert(*c)).count()
    };
    let effective_len = (len as f32) * (0.4 + 0.6 * (unique_chars as f32 / len as f32));
    let mut bits = effective_len * (pool as f32).log2();

    // Penalty for common weak passwords or substrings
    if COMMON_WEAK_PASSWORDS.iter().any(|&w| lower == w || (w.len() >= 6 && lower.contains(w))) {
        bits *= 0.35;
        warnings.push("Contains a common dictionary password");
    }

    // Penalty for sequential runs (abc, 123, qwe, etc.)
    if has_long_sequence(&lower) {
        bits -= 14.0;
        warnings.push("Contains predictable character sequence");
    }

    // Penalty for 3+ repeated identical chars
    if has_triple_repeat(password) {
        bits -= 10.0;
        warnings.push("Contains repeated characters");
    }

    if len < 10 {
        warnings.push("Short password (use 14+ characters)");
    }

    let bits = bits.max(0.0);
    let score = ((bits / 90.0) * 100.0).clamp(0.0, 100.0).round() as u8;
    let level = if bits < 36.0 || len < 8 {
        StrengthLevel::Weak
    } else if bits < 56.0 {
        StrengthLevel::Fair
    } else if bits < 76.0 {
        StrengthLevel::Good
    } else {
        StrengthLevel::Strong
    };

    PasswordStrength {
        level,
        entropy_bits: bits,
        score,
        warnings,
    }
}

fn has_triple_repeat(s: &str) -> bool {
    let chars: Vec<char> = s.chars().collect();
    chars.windows(3).any(|w| w[0] == w[1] && w[1] == w[2])
}

fn has_long_sequence(lower: &str) -> bool {
    const ROWS: &[&str] = &[
        "abcdefghijklmnopqrstuvwxyz",
        "01234567890",
        "qwertyuiop",
        "asdfghjkl",
        "zxcvbnm",
    ];
    let bytes = lower.as_bytes();
    if bytes.len() < 4 {
        return false;
    }
    for win in bytes.windows(4) {
        if let Ok(sub) = std::str::from_utf8(win) {
            let rev: String = sub.chars().rev().collect();
            if ROWS.iter().any(|row| row.contains(sub) || row.contains(&rev)) {
                return true;
            }
        }
    }
    false
}

/// Summary of security issues across all non-deleted entries in a vault.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VaultAuditReport {
    pub total_checked: usize,
    pub weak_entry_ids: Vec<String>,
    pub reused_entry_ids: Vec<String>,
    pub missing_totp_ids: Vec<String>,
}

impl VaultAuditReport {
    pub fn issue_count(&self) -> usize {
        self.weak_entry_ids.len() + self.reused_entry_ids.len()
    }
}

/// Audits `(id, password, has_totp)` tuples for weak and reused passwords.
pub fn audit_entries<'a>(items: impl IntoIterator<Item = (&'a str, &'a str, bool)>) -> VaultAuditReport {
    let mut report = VaultAuditReport::default();
    let mut by_password: HashMap<&'a str, Vec<String>> = HashMap::new();

    for (id, password, has_totp) in items {
        if password.is_empty() {
            continue;
        }
        report.total_checked += 1;
        let strength = evaluate_strength(password);
        if strength.level <= StrengthLevel::Fair {
            report.weak_entry_ids.push(id.to_string());
        }
        if !has_totp {
            report.missing_totp_ids.push(id.to_string());
        }
        by_password.entry(password).or_default().push(id.to_string());
    }

    for ids in by_password.values() {
        if ids.len() > 1 {
            report.reused_entry_ids.extend(ids.iter().cloned());
        }
    }
    report.reused_entry_ids.sort();
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_strong_password_with_all_requested_classes() {
        let opts = PasswordOptions {
            length: 24,
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols: true,
            exclude_ambiguous: true,
        };
        let pw = generate_password(&opts).unwrap();
        let s = pw.expose();
        assert_eq!(s.len(), 24);
        assert!(s.chars().any(|c| c.is_ascii_lowercase()));
        assert!(s.chars().any(|c| c.is_ascii_uppercase()));
        assert!(s.chars().any(|c| c.is_ascii_digit()));
        assert!(s.chars().any(|c| !c.is_ascii_alphanumeric()));
        for amb in ['0', '1', 'O', 'I', 'l'] {
            assert!(!s.contains(amb), "ambiguous char {amb} found in {s}");
        }
        let st = evaluate_strength(s);
        assert_eq!(st.level, StrengthLevel::Strong);
    }

    #[test]
    fn generates_diceware_passphrase_and_audits_weak_and_reused() {
        let phrase = generate_passphrase(&PassphraseOptions::default()).unwrap();
        let parts: Vec<&str> = phrase.expose().split('-').collect();
        assert_eq!(parts.len(), 5);
        assert!(phrase.expose().chars().any(|c| c.is_ascii_digit()));
        // Verify exact 2,048-word list uniqueness and realistic Diceware entropy (~63.8 bits)
        let unique: std::collections::HashSet<&str> = DICEWARE_WORDLIST.iter().copied().collect();
        assert_eq!(unique.len(), 2048);
        let pp_bits = passphrase_entropy_bits(&PassphraseOptions::default());
        assert!((63.0..65.0).contains(&pp_bits), "got {pp_bits}");
        assert_eq!(
            evaluate_passphrase_strength(&PassphraseOptions::default()).level,
            StrengthLevel::Good
        );

        assert_eq!(evaluate_strength("password123").level, StrengthLevel::Weak);
        assert_eq!(evaluate_strength("qwerty1234").level, StrengthLevel::Weak);

        let audit = audit_entries([
            ("e1", "password", false),
            ("e2", "Correct-Horse-99!Battery-Staple", true),
            ("e3", "Reused-Unique-Secret-77!", false),
            ("e4", "Reused-Unique-Secret-77!", true),
        ]);
        assert_eq!(audit.total_checked, 4);
        assert_eq!(audit.weak_entry_ids, vec!["e1"]);
        assert_eq!(audit.reused_entry_ids, vec!["e3", "e4"]);
        assert_eq!(audit.missing_totp_ids, vec!["e1", "e3"]);
    }
}
