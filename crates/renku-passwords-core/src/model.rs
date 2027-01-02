// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

//! Domain models for RenkuPasswords vaults, entries, categories, and multi-vault storage.

use crate::generator::{VaultAuditReport, audit_entries};
use crate::i18n::Catalog;
use crate::kdbx4::KdbxSaveOptions;
use crate::secret::{SecretString, random_uuid_bytes};
use crate::ssh::generate_ed25519_keypair;
use crate::totp::TotpConfig;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroize;

pub const APP_SIGNATURE: &str = "application/x-vnd.RenkuOS-Passwords";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EntryKind {
    #[default]
    Login,
    SshKey,
    ApiToken,
    Note,
}

impl EntryKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Login => "login",
            Self::SshKey => "ssh_key",
            Self::ApiToken => "api_token",
            Self::Note => "note",
        }
    }

    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "ssh_key" | "ssh" => Self::SshKey,
            "api_token" | "api" | "token" => Self::ApiToken,
            "note" | "secure_note" => Self::Note,
            _ => Self::Login,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CategoryFilter {
    #[default]
    All,
    Totp,
    SshKeys,
    ApiTokens,
    RecentlyDeleted,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultEntry {
    pub uuid: [u8; 16],
    pub title: String,
    pub username: String,
    pub password: SecretString,
    pub url: String,
    pub notes: String,
    pub totp_uri: SecretString,
    pub ssh_public_key: String,
    pub ssh_private_key: SecretString,
    pub ssh_fingerprint: String,
    pub ssh_key_name: String,
    pub api_token: SecretString,
    pub kind: EntryKind,
    pub vault_group: String,
    pub deleted: bool,
    pub created_unix: u64,
    pub modified_unix: u64,
}

impl VaultEntry {
    pub fn new(title: impl Into<String>) -> Result<Self, String> {
        let now = now_unix_secs();
        Ok(Self {
            uuid: random_uuid_bytes()?,
            title: title.into(),
            username: String::new(),
            password: SecretString::default(),
            url: String::new(),
            notes: String::new(),
            totp_uri: SecretString::default(),
            ssh_public_key: String::new(),
            ssh_private_key: SecretString::default(),
            ssh_fingerprint: String::new(),
            ssh_key_name: String::new(),
            api_token: SecretString::default(),
            kind: EntryKind::Login,
            vault_group: "Personal".to_string(),
            deleted: false,
            created_unix: now,
            modified_unix: now,
        })
    }

    pub fn id_hex(&self) -> String {
        let mut s = String::with_capacity(32);
        for b in self.uuid {
            use std::fmt::Write;
            let _ = write!(s, "{b:02x}");
        }
        s
    }

    pub fn has_totp(&self) -> bool {
        !self.totp_uri.is_empty()
    }

    pub fn parsed_totp(&self) -> Option<TotpConfig> {
        if self.totp_uri.is_empty() {
            return None;
        }
        TotpConfig::parse(self.totp_uri.expose()).ok()
    }

    pub fn has_ssh_key(&self) -> bool {
        self.kind == EntryKind::SshKey
            || !self.ssh_public_key.is_empty()
            || !self.ssh_key_name.is_empty()
    }

    pub fn is_api_token(&self) -> bool {
        self.kind == EntryKind::ApiToken || !self.api_token.is_empty()
    }

    pub fn subtitle(&self) -> &str {
        if !self.username.is_empty() {
            &self.username
        } else if !self.ssh_key_name.is_empty() {
            &self.ssh_key_name
        } else if !self.url.is_empty() {
            &self.url
        } else {
            &self.vault_group
        }
    }

    pub fn domain_display(&self) -> String {
        let raw = self.url.trim();
        let stripped = raw
            .strip_prefix("https://")
            .or_else(|| raw.strip_prefix("http://"))
            .unwrap_or(raw);
        let host = stripped.split('/').next().unwrap_or(stripped);
        host.strip_prefix("www.").unwrap_or(host).to_string()
    }

    pub fn matches_filter(
        &self,
        category: CategoryFilter,
        vault_group: Option<&str>,
        query: &str,
    ) -> bool {
        if category == CategoryFilter::RecentlyDeleted {
            if !self.deleted {
                return false;
            }
        } else {
            if self.deleted {
                return false;
            }
            if let Some(vg) = vault_group
                && !self.vault_group.eq_ignore_ascii_case(vg)
            {
                return false;
            }
            match category {
                CategoryFilter::All => {}
                CategoryFilter::Totp => {
                    if !self.has_totp() {
                        return false;
                    }
                }
                CategoryFilter::SshKeys => {
                    if !self.has_ssh_key() {
                        return false;
                    }
                }
                CategoryFilter::ApiTokens => {
                    if !self.is_api_token() {
                        return false;
                    }
                }
                CategoryFilter::RecentlyDeleted => {}
            }
        }

        let q = query.trim().to_ascii_lowercase();
        if q.is_empty() {
            return true;
        }
        self.title.to_ascii_lowercase().contains(&q)
            || self.username.to_ascii_lowercase().contains(&q)
            || self.url.to_ascii_lowercase().contains(&q)
            || self.notes.to_ascii_lowercase().contains(&q)
            || self.ssh_key_name.to_ascii_lowercase().contains(&q)
            || self.vault_group.to_ascii_lowercase().contains(&q)
    }

    pub fn zeroize_secrets(&mut self) {
        self.password.clear();
        self.totp_uri.clear();
        self.ssh_private_key.clear();
        self.api_token.clear();
        self.notes.zeroize();
    }
}

impl Drop for VaultEntry {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

#[derive(Debug, Clone)]
pub struct Vault {
    pub name: String,
    pub path: Option<PathBuf>,
    pub groups: Vec<String>,
    pub entries: Vec<VaultEntry>,
    /// Preserves the KDF/cipher parameters of a loaded KDBX 4 vault so saving
    /// never silently downgrades KDF strength.
    pub save_options: Option<KdbxSaveOptions>,
}

impl Vault {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            path: None,
            groups: vec![
                "Personal".to_string(),
                "Work".to_string(),
                "RenkuOS Infra".to_string(),
            ],
            entries: Vec::new(),
            save_options: None,
        }
    }

    pub fn active_count(&self) -> usize {
        self.entries.iter().filter(|e| !e.deleted).count()
    }

    pub fn totp_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|e| !e.deleted && e.has_totp())
            .count()
    }

    pub fn ssh_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|e| !e.deleted && e.has_ssh_key())
            .count()
    }

    pub fn api_token_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|e| !e.deleted && e.is_api_token())
            .count()
    }

    pub fn deleted_count(&self) -> usize {
        self.entries.iter().filter(|e| e.deleted).count()
    }

    pub fn group_count(&self, group: &str) -> usize {
        self.entries
            .iter()
            .filter(|e| !e.deleted && e.vault_group.eq_ignore_ascii_case(group))
            .count()
    }

    pub fn ensure_group(&mut self, group: &str) {
        let trimmed = group.trim();
        if trimmed.is_empty() {
            return;
        }
        if !self.groups.iter().any(|g| g.eq_ignore_ascii_case(trimmed)) {
            self.groups.push(trimmed.to_string());
        }
    }

    pub fn add_entry(&mut self, entry: VaultEntry) {
        self.ensure_group(&entry.vault_group);
        self.entries.push(entry);
    }

    pub fn find_by_id(&self, id_hex: &str) -> Option<&VaultEntry> {
        self.entries.iter().find(|e| e.id_hex() == id_hex)
    }

    pub fn find_by_id_mut(&mut self, id_hex: &str) -> Option<&mut VaultEntry> {
        self.entries.iter_mut().find(|e| e.id_hex() == id_hex)
    }

    pub fn soft_delete(&mut self, id_hex: &str) -> bool {
        if let Some(e) = self.find_by_id_mut(id_hex) {
            e.deleted = true;
            e.modified_unix = now_unix_secs();
            true
        } else {
            false
        }
    }

    pub fn restore(&mut self, id_hex: &str) -> bool {
        if let Some(e) = self.find_by_id_mut(id_hex) {
            e.deleted = false;
            e.modified_unix = now_unix_secs();
            true
        } else {
            false
        }
    }

    pub fn purge_deleted(&mut self, id_hex: &str) -> bool {
        let before = self.entries.len();
        self.entries.retain(|e| !(e.deleted && e.id_hex() == id_hex));
        self.entries.len() != before
    }

    pub fn audit(&self) -> VaultAuditReport {
        let pairs: Vec<(String, &str, bool)> = self
            .entries
            .iter()
            .filter(|e| !e.deleted)
            .map(|e| (e.id_hex(), e.password.expose(), e.has_totp()))
            .collect();
        audit_entries(
            pairs
                .iter()
                .map(|(id, pw, totp)| (id.as_str(), *pw, *totp)),
        )
    }

    pub fn zeroize_all(&mut self) {
        for e in &mut self.entries {
            e.zeroize_secrets();
        }
        self.entries.clear();
    }

    /// Creates a realistic demo vault matching the BeOS × Apple Passwords showcase
    /// (used exclusively when `--demo` is passed for screenshots/UX previews).
    pub fn build_demo_vault() -> Self {
        let now = now_unix_secs();
        let two_days_ago = now.saturating_sub(2 * 86_400);
        let mut vault = Self::new("Personal");
        vault.path = Some(PathBuf::from("Personal.kdbx"));

        let ssh_pair = generate_ed25519_keypair("alex@renkuos").ok();
        let (pub_k, priv_k, fp) = match ssh_pair {
            Some(p) => (p.public_key_openssh, p.private_key_pem, p.fingerprint_sha256),
            None => (
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIRenkuDemoKey alex@renkuos".to_string(),
                SecretString::default(),
                "SHA256:RenkuDemoFingerprint".to_string(),
            ),
        };

        let mut gh = VaultEntry::new("GitHub").unwrap();
        gh.username = "alexdev".to_string();
        gh.password = SecretString::new("Renku#Orbit-94!Quartz-Harbor");
        gh.url = "https://github.com".to_string();
        gh.totp_uri = SecretString::new(
            "otpauth://totp/GitHub:alexdev?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&algorithm=SHA1&digits=6&period=30",
        );
        gh.ssh_key_name = "id_ed25519_renku.pub".to_string();
        gh.ssh_public_key = pub_k.clone();
        gh.ssh_private_key = priv_k.clone();
        gh.ssh_fingerprint = fp.clone();
        gh.notes = "Primary maintainer account for RenkuOS and GPUI repositories.".to_string();
        gh.vault_group = "Personal".to_string();
        gh.modified_unix = two_days_ago;
        vault.add_entry(gh);

        let mut cf = VaultEntry::new("Cloudflare").unwrap();
        cf.username = "admin@renkuos.org".to_string();
        cf.password = SecretString::new("Cedar!Beacon-71@Fjord-Matrix");
        cf.url = "https://dash.cloudflare.com".to_string();
        cf.totp_uri = SecretString::new(
            "otpauth://totp/Cloudflare:admin@renkuos.org?secret=KRSXG5CTMVRXEZLU&issuer=Cloudflare",
        );
        cf.api_token = SecretString::new("cf_live_renku_dns_edit_9f82a1e4c0b7");
        cf.kind = EntryKind::ApiToken;
        cf.notes = "DNS zones and R2 mirror credentials for renkuos.org.".to_string();
        cf.vault_group = "RenkuOS Infra".to_string();
        vault.add_entry(cf);

        let mut fm = VaultEntry::new("Fastmail").unwrap();
        fm.username = "alex@fastmail.example".to_string();
        fm.password = SecretString::new("Amber-48$Kestrel-Lagoon-7");
        fm.url = "https://app.fastmail.com".to_string();
        fm.totp_uri = SecretString::new(
            "otpauth://totp/Fastmail:alex@fastmail.example?secret=MZXW6YTBOI64333N&issuer=Fastmail",
        );
        fm.notes = "Personal mail, CalDAV, and app-specific IMAP passwords.".to_string();
        fm.vault_group = "Personal".to_string();
        vault.add_entry(fm);

        let mut ap = VaultEntry::new("Apple Account").unwrap();
        ap.username = "alex@example.com".to_string();
        ap.password = SecretString::new("Osprey#62-Glacier-Cobalt!");
        ap.url = "https://account.apple.com".to_string();
        ap.notes = "Apple ID for AirPlay & iCloud testing devices.".to_string();
        ap.vault_group = "Personal".to_string();
        vault.add_entry(ap);

        let mut aws = VaultEntry::new("AWS Production").unwrap();
        aws.username = "renku-ci-deploy".to_string();
        aws.password = SecretString::new("Granite!93-Horizon-Prism@");
        aws.url = "https://console.aws.amazon.com".to_string();
        aws.api_token = SecretString::new("AKIAIOSFODNN7RENKUCI");
        aws.kind = EntryKind::ApiToken;
        aws.totp_uri = SecretString::new(
            "otpauth://totp/AWS:renku-ci-deploy?secret=GEZDGNBVGY3TQOJQ&issuer=AWS",
        );
        aws.notes = "Release artifact CDN sync role (read/write dist bucket).".to_string();
        aws.vault_group = "Work".to_string();
        vault.add_entry(aws);

        let mut mac = VaultEntry::new("Build Server SSH").unwrap();
        mac.username = "dev@192.0.2.10".to_string();
        mac.ssh_key_name = "id_ed25519_renku".to_string();
        mac.ssh_public_key = pub_k;
        mac.ssh_private_key = priv_k;
        mac.ssh_fingerprint = fp;
        mac.kind = EntryKind::SshKey;
        mac.notes = "Hardware test deployment key for RenkuOS x86_64.".to_string();
        mac.vault_group = "RenkuOS Infra".to_string();
        vault.add_entry(mac);

        let mut old = VaultEntry::new("Legacy Buildbot").unwrap();
        old.username = "ci-legacy".to_string();
        old.password = SecretString::new("OldRunner-2024!");
        old.vault_group = "Work".to_string();
        old.deleted = true;
        vault.add_entry(old);

        vault
    }
}

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Returns the default config directory (`/boot/home/config/settings/RenkuPasswords`
/// on Haiku, or `$XDG_CONFIG_HOME/renku-passwords` / `$HOME/.config/renku-passwords` on Linux).
pub fn default_config_dir() -> PathBuf {
    #[cfg(target_os = "haiku")]
    {
        crate::fs_util::haiku_user_home_dir()
            .join("config")
            .join("settings")
            .join("RenkuPasswords")
    }
    #[cfg(not(target_os = "haiku"))]
    {
        if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME")
            && !xdg.trim().is_empty()
        {
            return PathBuf::from(xdg).join("renku-passwords");
        }
        if let Ok(home) = std::env::var("HOME")
            && !home.trim().is_empty()
        {
            return PathBuf::from(home).join(".config").join("renku-passwords");
        }
        // Fail closed rather than using predictable shared /tmp/renku-passwords
        PathBuf::from(".renku-passwords-unconfigured")
    }
}

pub fn default_vaults_dir() -> PathBuf {
    default_config_dir().join("vaults")
}

pub fn default_vault_path() -> PathBuf {
    default_vaults_dir().join("Personal.kdbx")
}

pub fn discover_kdbx_files(dir: &Path) -> Vec<PathBuf> {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in rd.flatten() {
        let path = entry.path();
        if let Ok(meta) = std::fs::symlink_metadata(&path)
            && !meta.file_type().is_symlink()
            && meta.is_file()
            && path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("kdbx"))
        {
            out.push(path);
        }
    }
    out.sort();
    out
}

pub fn format_relative_age(modified_unix: u64, now_unix: u64, catalog: &Catalog) -> String {
    let diff = now_unix.saturating_sub(modified_unix);
    if diff < 60 {
        catalog.tr("just now").to_string()
    } else if diff < 3600 {
        let m = (diff / 60).to_string();
        catalog.tr_fmt("{n} min ago", &[("{n}", &m)])
    } else if diff < 86_400 {
        let h = diff / 3600;
        if h == 1 {
            catalog.tr("1 hour ago").to_string()
        } else {
            let hs = h.to_string();
            catalog.tr_fmt("{n} hours ago", &[("{n}", &hs)])
        }
    } else {
        let d = diff / 86_400;
        if d == 1 {
            catalog.tr("1 day ago").to_string()
        } else {
            let ds = d.to_string();
            catalog.tr_fmt("{n} days ago", &[("{n}", &ds)])
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn demo_vault_filters_categories_and_search_cleanly() {
        let v = Vault::build_demo_vault();
        assert_eq!(v.active_count(), 6);
        assert_eq!(v.deleted_count(), 1);
        assert_eq!(v.totp_count(), 4);
        assert_eq!(v.ssh_count(), 2);
        assert_eq!(v.api_token_count(), 2);
        assert_eq!(v.group_count("Personal"), 3);
        assert_eq!(v.group_count("Work"), 1);
        assert_eq!(v.group_count("RenkuOS Infra"), 2);

        let gh_hits: Vec<_> = v
            .entries
            .iter()
            .filter(|e| e.matches_filter(CategoryFilter::All, None, "github"))
            .collect();
        assert_eq!(gh_hits.len(), 1);
        assert_eq!(gh_hits[0].domain_display(), "github.com");

        assert_eq!(EntryKind::parse(EntryKind::Login.as_str()), EntryKind::Login);
        assert_eq!(EntryKind::parse(EntryKind::SshKey.as_str()), EntryKind::SshKey);
        assert_eq!(EntryKind::parse(EntryKind::ApiToken.as_str()), EntryKind::ApiToken);
        assert_eq!(EntryKind::parse(EntryKind::Note.as_str()), EntryKind::Note);
        assert_eq!(EntryKind::parse("secure_note"), EntryKind::Note);
    }
}
