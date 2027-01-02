// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

//! RenkuSpotLight runtime capability plugin for RenkuPasswords.
//!
//! Installed at `/boot/system/add-ons/RenkuSpotLight/renku-passwords-plugin`.
//! Supports quick actions directly from Spotlight (`lock passwords`, `generate password`,
//! `generate passphrase`, `passwords`, `vault`) localized via `.catkeys` without ever
//! exposing vault secrets.

#![forbid(unsafe_code)]

use renku_passwords_core::generator::{
    PassphraseOptions, PasswordOptions, generate_passphrase, generate_password,
};
use renku_passwords_core::i18n::Catalog;
use renku_passwords_core::state::{LockState, default_state_dir};
use std::path::{Component, Path, PathBuf};

fn emit_items(state_dir: &Path, query: &str, catalog: &Catalog) -> Vec<String> {
    let q = query.trim().to_ascii_lowercase();
    if q.is_empty() {
        return Vec::new();
    }
    let state = LockState::load_from_dir(state_dir);
    let mut out = Vec::new();

    if matches_any(&q, &["lock", "verrou", "sperr", "bloq", "ロック"])
        && (q.contains("pass") || q.contains("vault") || q.contains("mot") || q == "lock")
    {
        let sub = if state.unlocked {
            catalog.tr_fmt(
                "Lock {vault} vault and clear secrets from memory",
                &[("{vault}", &state.active_vault)],
            )
        } else {
            catalog.tr("Vaults are already locked").to_string()
        };
        out.push(
            serde_json::json!({
                "title": catalog.tr("Lock Passwords Vault"),
                "subtitle": sub,
                "score": 9200,
                "badges": [catalog.tr("Passwords"), catalog.tr("Security")],
                "detail_lines": [
                    catalog.tr("Clears all decrypted secrets from memory and locks open vaults.")
                ],
                "execute_action": "lock-vault"
            })
            .to_string(),
        );
    }

    if matches_any(&q, &["gen", "pw", "pass", "phrase", "secret", "mdp"]) {
        if let Ok(pw) = generate_password(&PasswordOptions::default()) {
            out.push(
                serde_json::json!({
                    "title": catalog.tr("Generate Strong Password (20 chars)"),
                    "subtitle": catalog.tr("Press Enter to copy password to clipboard"),
                    "score": 8400,
                    "badges": [catalog.tr("Passwords"), catalog.tr("Generator")],
                    "detail_lines": [
                        catalog.tr("20-character random password (upper, lower, digits, symbols)")
                    ],
                    "copy_value": pw.expose(),
                    "copy_ephemeral_secs": 30
                })
                .to_string(),
            );
        }
        if let Ok(phrase) = generate_passphrase(&PassphraseOptions::default()) {
            out.push(
                serde_json::json!({
                    "title": catalog.tr("Generate Passphrase (5 words)"),
                    "subtitle": catalog.tr("Press Enter to copy memorable passphrase to clipboard"),
                    "score": 8200,
                    "badges": [catalog.tr("Passwords"), catalog.tr("Generator")],
                    "detail_lines": [
                        catalog.tr("5-word Diceware passphrase with random 2-digit suffix")
                    ],
                    "copy_value": phrase.expose(),
                    "copy_ephemeral_secs": 30
                })
                .to_string(),
            );
        }
    }

    if matches_any(&q, &["pass", "vault", "kdbx", "totp", "2fa", "ssh"]) {
        let status = if state.unlocked {
            let cnt = state.item_count.to_string();
            catalog.tr_fmt(
                "Unlocked · {vault} ({n} items)",
                &[("{vault}", &state.active_vault), ("{n}", &cnt)],
            )
        } else {
            catalog
                .tr("Locked · Open Passwords to unlock your vault")
                .to_string()
        };
        out.push(
            serde_json::json!({
                "title": catalog.tr("Passwords"),
                "subtitle": status,
                "score": 8600,
                "badges": [catalog.tr("Passwords"), "KDBX 4"],
                "detail_lines": [
                    catalog.tr("KeePass KDBX 4 vault, 2FA verification codes, SSH keys & audit")
                ],
                "open_path": "/boot/system/apps/Passwords"
            })
            .to_string(),
        );
    }

    out
}

fn execute_action(state_dir: &Path, action: &str, catalog: &Catalog) -> Result<String, String> {
    match action {
        "lock-vault" => {
            LockState::request_lock(state_dir)?;
            Ok(catalog.tr("Passwords vault locked.").to_string())
        }
        other => Err(format!("unknown action: {other}")),
    }
}

fn matches_any(haystack: &str, needles: &[&str]) -> bool {
    needles.iter().any(|n| haystack.contains(n))
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let state_dir = args
        .windows(2)
        .find(|w| w[0] == "--settings-dir")
        .map(|w| PathBuf::from(&w[1]))
        .filter(|p| p.is_absolute() && !p.components().any(|c| matches!(c, Component::ParentDir)))
        .unwrap_or_else(default_state_dir);
    let catalog = Catalog::load_for_locale(None);

    let mut i = 0;
    while i < args.len() {
        if args[i] == "--execute" && i + 1 < args.len() {
            match execute_action(&state_dir, &args[i + 1], &catalog) {
                Ok(msg) => {
                    println!("{msg}");
                    return;
                }
                Err(e) => {
                    eprintln!("{e}");
                    std::process::exit(1);
                }
            }
        }
        if args[i] == "--query" && i + 1 < args.len() {
            for line in emit_items(&state_dir, &args[i + 1], &catalog) {
                println!("{line}");
            }
            return;
        }
        i += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spotlight_plugin_generates_passwords_and_executes_quick_lock() {
        let dir = std::env::temp_dir().join("renku_pw_spotlight_test");
        let _ = std::fs::remove_dir_all(&dir);
        LockState::mark_unlocked(&dir, "Personal", 48).unwrap();
        let catalog = Catalog::load_for_locale(Some("en"));

        let lock_hits = emit_items(&dir, "lock passwords", &catalog);
        assert!(lock_hits.iter().any(|l| l.contains("\"execute_action\":\"lock-vault\"")));
        assert!(lock_hits.iter().any(|l| l.contains("\"copy_value\":")));

        let msg = execute_action(&dir, "lock-vault", &catalog).unwrap();
        assert!(msg.contains("locked"));
        assert!(!LockState::load_from_dir(&dir).unlocked);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
