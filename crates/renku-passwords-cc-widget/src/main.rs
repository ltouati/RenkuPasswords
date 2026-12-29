// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

//! RenkuShell Control Center quick-lock widget for RenkuPasswords.
//!
//! Installed at `/boot/system/add-ons/RenkuShell/ControlCenter/renku-passwords-widget`.
//! Shows live vault lock status (`Unlocked` / `Locked`) localized via `.catkeys`
//! and immediately locks all open Passwords vaults on toggle (or launches Passwords).

#![forbid(unsafe_code)]

use renku_passwords_core::i18n::Catalog;
use renku_passwords_core::state::{LockState, default_state_dir, is_regular_file_nofollow};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

fn render_widget_json(state: &LockState, catalog: &Catalog) -> String {
    let title = catalog.tr("Passwords");
    let subtitle = if state.unlocked {
        catalog.tr("Unlocked")
    } else {
        catalog.tr("Locked")
    };
    let accent = if state.unlocked { "#22a055" } else { "#2f7cf6" };
    serde_json::json!({
        "id": "renku-passwords",
        "kind": "toggle",
        "title": title,
        "subtitle": subtitle,
        "icon": "lock",
        "active": state.unlocked,
        "accent": accent,
        "order": 28
    })
    .to_string()
}

fn launch_passwords_if_present() {
    if std::env::var_os("RENKU_PASSWORDS_NO_LAUNCH").is_some() {
        return;
    }
    let app = Path::new("/boot/system/apps/Passwords");
    if !is_regular_file_nofollow(app) {
        return;
    }
    let _ = Command::new(app)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
}

fn handle_invocation(
    state_dir: &Path,
    args: &[String],
    locale_override: Option<&str>,
) -> Result<String, String> {
    let mut is_toggle = false;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--action"
            && args
                .get(i + 1)
                .is_some_and(|a| a == "toggle" || a == "trigger")
        {
            is_toggle = true;
            i += 2;
            continue;
        }
        i += 1;
    }

    let state = if is_toggle {
        let current = LockState::load_from_dir(state_dir);
        if current.unlocked {
            LockState::request_lock(state_dir)?
        } else {
            launch_passwords_if_present();
            current
        }
    } else {
        LockState::load_from_dir(state_dir)
    };

    let catalog = Catalog::load_for_locale(locale_override);
    Ok(render_widget_json(&state, &catalog))
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let state_dir = args
        .windows(2)
        .find(|w| w[0] == "--settings-dir")
        .map(|w| PathBuf::from(&w[1]))
        .filter(|p| p.is_absolute() && !p.components().any(|c| matches!(c, Component::ParentDir)))
        .unwrap_or_else(default_state_dir);

    match handle_invocation(&state_dir, &args, None) {
        Ok(json) => println!("{json}"),
        Err(e) => {
            eprintln!("renku-passwords-widget error: {e}");
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn widget_renders_localized_status_and_quick_locks_unlocked_vault() {
        let dir = std::env::temp_dir().join("renku_pw_cc_widget_test");
        let _ = std::fs::remove_dir_all(&dir);
        LockState::mark_unlocked(&dir, "Personal", 12).unwrap();

        let en = handle_invocation(&dir, &["--render".into()], Some("en")).unwrap();
        let v: serde_json::Value = serde_json::from_str(&en).unwrap();
        assert_eq!(v["id"], "renku-passwords");
        assert_eq!(v["active"], true);
        assert_eq!(v["subtitle"], "Unlocked");

        // Toggling while unlocked requests immediate lock
        let toggled =
            handle_invocation(&dir, &["--action".into(), "toggle".into()], Some("en")).unwrap();
        let vt: serde_json::Value = serde_json::from_str(&toggled).unwrap();
        assert_eq!(vt["active"], false);
        assert_eq!(vt["subtitle"], "Locked");
        assert!(!LockState::load_from_dir(&dir).unlocked);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
