// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

//! Shared lock-state & settings coordination between Passwords GUI/CLI,
//! RenkuShell Control Center widget, and RenkuSpotLight plugin.
//!
//! Security invariant: NEVER store passwords, secrets, TOTP seeds, or private keys
//! in `settings.json` or `lock_state.json`. Only non-sensitive metadata (vault name,
//! lock boolean, auto-lock minutes, item counts) is written.

use crate::fs_util::{atomic_write_file, read_regular_text_bounded};
use crate::model::{default_config_dir, now_unix_secs};
use serde::{Deserialize, Serialize};
use std::path::Path;

pub const MIN_AUTO_LOCK_MINUTES: u32 = 1;
pub const MAX_AUTO_LOCK_MINUTES: u32 = 240;
pub const MIN_CLIPBOARD_CLEAR_SECS: u32 = 5;
pub const MAX_CLIPBOARD_CLEAR_SECS: u32 = 300;
const MAX_STATE_JSON_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PasswordSettings {
    pub auto_lock_minutes: u32,
    pub clipboard_clear_secs: u32,
    pub active_vault_name: String,
}

impl Default for PasswordSettings {
    fn default() -> Self {
        Self {
            auto_lock_minutes: 15,
            clipboard_clear_secs: 30,
            active_vault_name: "Personal".to_string(),
        }
    }
}

impl PasswordSettings {
    pub fn clamped(mut self) -> Self {
        self.auto_lock_minutes = self
            .auto_lock_minutes
            .clamp(MIN_AUTO_LOCK_MINUTES, MAX_AUTO_LOCK_MINUTES);
        self.clipboard_clear_secs = self
            .clipboard_clear_secs
            .clamp(MIN_CLIPBOARD_CLEAR_SECS, MAX_CLIPBOARD_CLEAR_SECS);
        if self.active_vault_name.trim().is_empty() || self.active_vault_name.len() > 128 {
            self.active_vault_name = "Personal".to_string();
        }
        self
    }

    pub fn load_from_dir(dir: &Path) -> Self {
        let p = dir.join("settings.json");
        read_regular_text_bounded(&p, MAX_STATE_JSON_BYTES)
            .ok()
            .and_then(|s| serde_json::from_str::<Self>(&s).ok())
            .unwrap_or_default()
            .clamped()
    }

    pub fn save_to_dir(&self, dir: &Path) -> Result<(), String> {
        let sanitized = self.clone().clamped();
        let raw = serde_json::to_string_pretty(&sanitized)
            .map_err(|e| format!("serialize settings failed: {e}"))?;
        atomic_write_file(&dir.join("settings.json"), raw.as_bytes(), 0o600, true)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct LockState {
    pub unlocked: bool,
    pub active_vault: String,
    pub item_count: usize,
    pub lock_requested_at: u64,
    #[serde(default)]
    pub lock_seq: u64,
    pub updated_at: u64,
}

impl LockState {
    pub fn load_from_dir(dir: &Path) -> Self {
        let p = dir.join("lock_state.json");
        read_regular_text_bounded(&p, MAX_STATE_JSON_BYTES)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    pub fn save_to_dir(&self, dir: &Path) -> Result<(), String> {
        let raw = serde_json::to_string_pretty(self)
            .map_err(|e| format!("serialize lock_state failed: {e}"))?;
        atomic_write_file(&dir.join("lock_state.json"), raw.as_bytes(), 0o600, true)
    }

    /// Signals any running `Passwords` GUI/agent instance to immediately lock
    /// and zeroize all in-memory secrets using a monotonic `lock_seq`.
    pub fn request_lock(dir: &Path) -> Result<Self, String> {
        let mut st = Self::load_from_dir(dir);
        let now = now_unix_secs();
        st.unlocked = false;
        st.lock_requested_at = now;
        st.lock_seq = st.lock_seq.saturating_add(1);
        st.updated_at = now;
        st.save_to_dir(dir)?;
        Ok(st)
    }

    pub fn mark_unlocked(dir: &Path, vault_name: &str, item_count: usize) -> Result<Self, String> {
        let prev = Self::load_from_dir(dir);
        let now = now_unix_secs();
        let st = Self {
            unlocked: true,
            active_vault: vault_name.to_string(),
            item_count,
            lock_requested_at: prev.lock_requested_at,
            lock_seq: prev.lock_seq,
            updated_at: now,
        };
        st.save_to_dir(dir)?;
        Ok(st)
    }
}

pub fn default_state_dir() -> std::path::PathBuf {
    default_config_dir()
}

pub fn is_regular_file_nofollow(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .map(|m| !m.file_type().is_symlink() && m.is_file())
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lock_state_and_settings_round_trip_and_clamp_bounds() {
        let dir = std::env::temp_dir().join("renku_pw_state_test");
        let _ = std::fs::remove_dir_all(&dir);

        let cfg = PasswordSettings {
            auto_lock_minutes: u32::MAX,
            clipboard_clear_secs: 0,
            active_vault_name: "Personal".to_string(),
        };
        cfg.save_to_dir(&dir).unwrap();
        let loaded_cfg = PasswordSettings::load_from_dir(&dir);
        assert_eq!(loaded_cfg.auto_lock_minutes, MAX_AUTO_LOCK_MINUTES);
        assert_eq!(loaded_cfg.clipboard_clear_secs, MIN_CLIPBOARD_CLEAR_SECS);

        let st = LockState::mark_unlocked(&dir, "Personal", 48).unwrap();
        assert!(st.unlocked);
        let seq0 = st.lock_seq;
        assert_eq!(LockState::load_from_dir(&dir).item_count, 48);

        let locked = LockState::request_lock(&dir).unwrap();
        assert!(!locked.unlocked);
        assert_eq!(locked.lock_seq, seq0 + 1);
        assert!(locked.lock_requested_at > 0);

        // Unlocking preserves monotonic lock_seq so the next lock increments again
        let st2 = LockState::mark_unlocked(&dir, "Personal", 48).unwrap();
        assert_eq!(st2.lock_seq, seq0 + 1);
        let locked2 = LockState::request_lock(&dir).unwrap();
        assert_eq!(locked2.lock_seq, seq0 + 2);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
