// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

//! 5-locale `.catkeys` catalog loader for RenkuPasswords (`en`, `fr`, `de`, `es`, `ja`).
//!
//! All five `.catkeys` catalogs are embedded directly into the binary via `include_str!`
//! so localization works out of the box even without external catalog files on disk,
//! while still allowing on-disk system/user `.catkeys` overlays.

use crate::fs_util::{haiku_user_home_dir, read_regular_file_bounded, read_regular_text_bounded};
use crate::model::APP_SIGNATURE;
use std::collections::HashMap;
use std::path::PathBuf;

const MAX_CATALOG_BYTES: usize = 512 * 1024;
const MAX_LOCALE_SETTINGS_BYTES: usize = 16 * 1024;

const EMBEDDED_EN: &str = include_str!("../../../data/catalogs/en.catkeys");
const EMBEDDED_FR: &str = include_str!("../../../data/catalogs/fr.catkeys");
const EMBEDDED_DE: &str = include_str!("../../../data/catalogs/de.catkeys");
const EMBEDDED_ES: &str = include_str!("../../../data/catalogs/es.catkeys");
const EMBEDDED_JA: &str = include_str!("../../../data/catalogs/ja.catkeys");

fn embedded_catkeys(locale: &str) -> &'static str {
    match locale {
        "fr" => EMBEDDED_FR,
        "de" => EMBEDDED_DE,
        "es" => EMBEDDED_ES,
        "ja" => EMBEDDED_JA,
        _ => EMBEDDED_EN,
    }
}

pub struct Catalog {
    locale: String,
    entries: HashMap<String, String>,
}

impl Catalog {
    pub fn load_for_locale(override_locale: Option<&str>) -> Self {
        let locale = detect_system_locale(override_locale);
        let mut entries = HashMap::new();
        // Always load the embedded catalog first so translations never degrade to raw English
        // when launched from a different working directory or without installed data files.
        parse_catkeys(embedded_catkeys(&locale), &mut entries);
        // Overlay on-disk catalogs if present so system/user overrides take precedence.
        for dir in candidate_catalog_dirs() {
            let path = dir.join(format!("{locale}.catkeys"));
            if let Ok(text) = read_regular_text_bounded(&path, MAX_CATALOG_BYTES) {
                parse_catkeys(&text, &mut entries);
                break;
            }
        }
        Self { locale, entries }
    }

    pub fn locale(&self) -> &str {
        &self.locale
    }

    pub fn tr<'a>(&'a self, key: &'a str) -> &'a str {
        self.entries.get(key).map(String::as_str).unwrap_or(key)
    }

    /// Translates `key` and substitutes placeholder pairs in a single left-to-right pass
    /// (e.g. `("{n}", "15")`) so substituted values are never re-scanned for later placeholders.
    pub fn tr_fmt(&self, key: &str, replacements: &[(&str, &str)]) -> String {
        let template = self.tr(key);
        let mut out = String::with_capacity(template.len());
        let mut idx = 0usize;
        while idx < template.len() {
            let rest = &template[idx..];
            let mut matched = None;
            for &(needle, value) in replacements {
                if !needle.is_empty() && rest.starts_with(needle) {
                    matched = Some((needle.len(), value));
                    break;
                }
            }
            if let Some((nlen, value)) = matched {
                out.push_str(value);
                idx += nlen;
            } else if let Some(ch) = rest.chars().next() {
                out.push(ch);
                idx += ch.len_utf8();
            } else {
                break;
            }
        }
        out
    }
}

fn normalize_supported_locale(raw: &str) -> String {
    let primary = raw
        .split(['_', '-', '.', '@'])
        .next()
        .unwrap_or("en")
        .trim()
        .to_ascii_lowercase();
    match primary.as_str() {
        "en" | "fr" | "de" | "es" | "ja" => primary,
        _ => "en".to_string(),
    }
}

/// Parses Haiku's flattened `BMessage` (`HMF1`) `Locale settings` file for the
/// `"language"` entry (e.g. `fr_FR`, `de-DE`, `ja_JP`) and returns the normalized
/// supported language code (`en`/`fr`/`de`/`es`/`ja`).
pub fn parse_haiku_locale_settings(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 16 || &bytes[0..4] != b"HMF1" {
        return None;
    }
    let needle = b"language\0";
    let pos = bytes.windows(needle.len()).position(|w| w == needle)?;
    let tail = &bytes[pos + needle.len()..];
    for start in 0..tail.len().min(32) {
        let slice = &tail[start..];
        let end = slice
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(slice.len().min(32));
        if (2..=16).contains(&end)
            && slice[..end]
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
            && slice[0].is_ascii_lowercase()
            && slice[1].is_ascii_lowercase()
        {
            let tag = std::str::from_utf8(&slice[..end]).ok()?;
            return Some(normalize_supported_locale(tag));
        }
    }
    None
}

/// Detects the active UI locale in canonical RenkuOS priority order:
/// 1. Explicit `override_locale` (if non-empty),
/// 2. `LC_ALL`, `LC_MESSAGES`, then `LANG` environment variables,
/// 3. Haiku flattened `BMessage` (`HMF1`) `Locale settings` under `$HOME` or `/boot/home`,
/// 4. Fallback `"en"`.
pub fn detect_system_locale(override_locale: Option<&str>) -> String {
    if let Some(raw) = override_locale
        && !raw.trim().is_empty()
    {
        return normalize_supported_locale(raw);
    }
    for key in ["LC_ALL", "LC_MESSAGES", "LANG"] {
        if let Ok(val) = std::env::var(key)
            && !val.trim().is_empty()
        {
            return normalize_supported_locale(&val);
        }
    }
    let home_settings = haiku_user_home_dir().join("config/settings/Locale settings");
    let boot_settings = PathBuf::from("/boot/home/config/settings/Locale settings");
    for path in [&home_settings, &boot_settings] {
        if let Ok(raw) = read_regular_file_bounded(path, MAX_LOCALE_SETTINGS_BYTES)
            && let Some(lang) = parse_haiku_locale_settings(&raw)
        {
            return lang;
        }
    }
    "en".to_string()
}

fn candidate_catalog_dirs() -> Vec<PathBuf> {
    let mut dirs = vec![
        PathBuf::from(format!("/boot/system/data/locale/catalogs/{APP_SIGNATURE}")),
        PathBuf::from(format!(
            "/boot/home/config/data/locale/catalogs/{APP_SIGNATURE}"
        )),
    ];
    if let Ok(exe) = std::env::current_exe()
        && let Some(parent) = exe.parent()
    {
        dirs.push(parent.join("data/catalogs"));
    }
    #[cfg(debug_assertions)]
    {
        dirs.push(PathBuf::from("data/catalogs"));
    }
    dirs
}

fn parse_catkeys(text: &str, out: &mut HashMap<String, String>) {
    for line in text.lines().skip(1) {
        let mut parts = line.split('\t');
        let Some(key) = parts.next() else { continue };
        let Some(_ctx) = parts.next() else { continue };
        let Some(_comment) = parts.next() else { continue };
        let Some(val) = parts.next() else { continue };
        if !key.is_empty() && !val.is_empty() {
            out.insert(key.to_string(), val.to_string());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_supported_locales() {
        assert_eq!(detect_system_locale(Some("fr_FR.UTF-8")), "fr");
        assert_eq!(detect_system_locale(Some("ja-JP")), "ja");
        assert_eq!(detect_system_locale(Some("de")), "de");
        assert_eq!(detect_system_locale(Some("es_ES")), "es");
        assert_eq!(detect_system_locale(Some("unknown")), "en");
        assert_eq!(detect_system_locale(Some("../../etc/passwd")), "en");
    }

    #[test]
    fn parses_haiku_hmf1_locale_settings_for_all_five_locales() {
        for (tag, expected) in [
            ("en_US", "en"),
            ("fr_FR", "fr"),
            ("de-DE", "de"),
            ("es_ES", "es"),
            ("ja_JP", "ja"),
            ("it_IT", "en"),
        ] {
            let mut hmf = b"HMF1\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00".to_vec();
            hmf.extend_from_slice(b"language\0\x00\x00");
            hmf.extend_from_slice(tag.as_bytes());
            hmf.push(0);
            assert_eq!(
                parse_haiku_locale_settings(&hmf).as_deref(),
                Some(expected),
                "HMF1 tag {tag} must resolve to {expected}"
            );
        }
        assert_eq!(parse_haiku_locale_settings(b"BAD!language\0fr_FR\0"), None);
        assert_eq!(parse_haiku_locale_settings(b"HMF1"), None);
    }

    #[test]
    fn embeds_all_five_locales_with_zero_jargon_strings() {
        let cases = [
            ("en", "Unlock Passwords", "Enter your master password to unlock your vault."),
            ("fr", "Déverrouiller Mots de passe", "Saisissez votre mot de passe maître pour déverrouiller votre coffre."),
            ("de", "Passwörter entsperren", "Geben Sie Ihr Master-Passwort ein, um Ihren Tresor zu entsperren."),
            ("es", "Desbloquear Contraseñas", "Introduzca su contraseña maestra para desbloquear su bóveda."),
            ("ja", "パスワードをロック解除", "マスターパスワードを入力してボールトのロックを解除します。"),
        ];
        for (loc, unlock_title, unlock_sub) in cases {
            let cat = Catalog::load_for_locale(Some(loc));
            assert_eq!(cat.locale(), loc);
            assert_eq!(cat.tr("Unlock Passwords"), unlock_title);
            assert_eq!(
                cat.tr("Enter your master password to unlock your vault."),
                unlock_sub
            );
            assert!(!cat.tr("Unlocking…").is_empty());
            assert!(!cat.tr("Saving…").is_empty());
            assert_ne!(
                cat.tr("{label} (Secret key or setup link)"),
                "{label} (otpauth:// or Base32)"
            );
            assert!(
                !cat.tr("Lock {vault} vault and clear secrets from memory")
                    .contains("zeroize")
            );
        }
    }

    #[test]
    fn tr_fmt_uses_single_pass_substitution_preventing_placeholder_injection() {
        let cat = Catalog::load_for_locale(Some("en"));
        let res = cat.tr_fmt(
            "{vault} ({n} vaults)",
            &[("{vault}", "My {n} Vault"), ("{n}", "3")],
        );
        assert_eq!(res, "My {n} Vault (3 vaults)");

        let fr = Catalog::load_for_locale(Some("fr"));
        let res_fr = fr.tr_fmt(
            "Lock {vault} vault and clear secrets from memory",
            &[("{vault}", "Équipe {vault}")],
        );
        assert_eq!(
            res_fr,
            "Verrouiller le coffre Équipe {vault} et effacer les secrets de la mémoire"
        );
    }
}
