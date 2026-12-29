// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

//! 5-locale `.catkeys` catalog loader for RenkuPasswords (`en`, `fr`, `de`, `es`, `ja`).

use crate::fs_util::read_regular_text_bounded;
use crate::model::APP_SIGNATURE;
use std::collections::HashMap;
use std::path::PathBuf;

const MAX_CATALOG_BYTES: usize = 512 * 1024;

pub struct Catalog {
    locale: String,
    entries: HashMap<String, String>,
}

impl Catalog {
    pub fn load_for_locale(override_locale: Option<&str>) -> Self {
        let locale = detect_system_locale(override_locale);
        let mut entries = HashMap::new();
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

    /// Translates `key` and substitutes placeholder pairs such as `("{n}", "15")`.
    pub fn tr_fmt(&self, key: &str, replacements: &[(&str, &str)]) -> String {
        let mut out = self.tr(key).to_string();
        for (needle, val) in replacements {
            out = out.replace(needle, val);
        }
        out
    }
}

pub fn detect_system_locale(override_locale: Option<&str>) -> String {
    let raw = override_locale
        .map(str::to_string)
        .or_else(|| std::env::var("LC_ALL").ok().filter(|s| !s.is_empty()))
        .or_else(|| std::env::var("LC_MESSAGES").ok().filter(|s| !s.is_empty()))
        .or_else(|| std::env::var("LANG").ok().filter(|s| !s.is_empty()))
        .unwrap_or_else(|| "en".to_string());
    let primary = raw
        .split(['_', '-', '.', '@'])
        .next()
        .unwrap_or("en")
        .to_ascii_lowercase();
    match primary.as_str() {
        "en" | "fr" | "de" | "es" | "ja" => primary,
        _ => "en".to_string(),
    }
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
    }
}
