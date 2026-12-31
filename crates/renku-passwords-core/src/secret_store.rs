// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

//! System Secret Store IPC server & client backed by **RenkuPasswords** KDBX 4 vaults.
//!
//! Allows native RenkuOS applications (e.g. **Calendar**, **Tasks**) to store and retrieve
//! account passwords, App-Specific Passwords, and OAuth tokens inside the user's encrypted
//! KDBX 4 vault (`Personal.kdbx`) over a private (`0o600`) Unix domain socket:
//! - Haiku: `/boot/home/config/var/run/renku/passwords-secrets.sock`
//! - Non-Haiku: `$XDG_RUNTIME_DIR/renku/passwords-secrets.sock` (or `/tmp/renku-passwords-run/passwords-secrets.sock`)
//!
//! Security invariants:
//! - Zero `unsafe`, lock-free channel-based request dispatch.
//! - Socket parent directory enforced `0o700`, socket file `0o600`, refusing symlinks/regular files.
//! - Primary secrets (`secret`) and secondary secrets (`secondary_secret`, e.g. OAuth `refresh_token`)
//!   are stored exclusively in KDBX 4 `Protected="True"` fields (`Password` and `APIToken`).
//! - Bounded line reads (64 KiB) and 5-second socket I/O timeouts.
//! - When the vault is locked (or `LockState::request_lock` increments `lock_seq`), requests are
//!   rejected immediately and all in-memory secrets are zeroized.

use crate::fs_util::{atomic_write_file, ensure_private_dir, read_regular_text_bounded};
use crate::kdbx4::{KdbxSaveOptions, load_vault_file, save_vault_file};
use crate::model::{EntryKind, Vault, VaultEntry, now_unix_secs};
use crate::pin::{quick_pin_status, verify_and_unwrap_pin};
use crate::secret::SecretString;
use crate::state::{LockState, PasswordSettings};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

pub const APP_GROUP_NAME: &str = "RenkuOS Apps";
const KEY_MARKER_PREFIX: &str = "renku-secret-key: ";
const APP_PERMISSIONS_FILE: &str = "app_permissions.json";
const MAX_IPC_LINE_BYTES: usize = 64 * 1024;
const IPC_IO_TIMEOUT: Duration = Duration::from_secs(5);

/// Per-app "Always Allow" namespace grant stored in `<settings_dir>/app_permissions.json`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AppGrant {
    pub allowed: bool,
    pub granted_at_unix: u64,
}

/// Manages per-app access approvals so each app can only ever access its own `<app>/*` namespace.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AppPermissions {
    pub version: u32,
    #[serde(default)]
    pub apps: BTreeMap<String, AppGrant>,
}

impl AppPermissions {
    pub fn load_from_dir(state_dir: &Path) -> Self {
        let path = state_dir.join(APP_PERMISSIONS_FILE);
        read_regular_text_bounded(&path, MAX_IPC_LINE_BYTES)
            .ok()
            .and_then(|s| serde_json::from_str::<Self>(&s).ok())
            .unwrap_or(Self {
                version: 1,
                apps: BTreeMap::new(),
            })
    }

    pub fn save_to_dir(&self, state_dir: &Path) -> Result<(), String> {
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| format!("serialize app_permissions.json failed: {e}"))?;
        atomic_write_file(&state_dir.join(APP_PERMISSIONS_FILE), json.as_bytes(), 0o600, true)
    }

    pub fn is_allowed(&self, app: &str) -> bool {
        self.apps.get(app).is_some_and(|g| g.allowed)
    }

    pub fn grant(&mut self, app: &str) {
        self.version = 1;
        self.apps.insert(
            app.to_string(),
            AppGrant {
                allowed: true,
                granted_at_unix: now_unix_secs(),
            },
        );
    }

    pub fn revoke(&mut self, app: &str) -> bool {
        self.apps.remove(app).is_some()
    }
}

/// Returns the default Unix socket path for the RenkuPasswords System Secret Store.
pub fn default_secret_socket_path() -> PathBuf {
    if let Ok(over) = std::env::var("RENKU_PASSWORDS_SOCKET")
        && !over.trim().is_empty()
    {
        return PathBuf::from(over.trim());
    }
    #[cfg(target_os = "haiku")]
    {
        PathBuf::from("/boot/home/config/var/run/renku/passwords-secrets.sock")
    }
    #[cfg(not(target_os = "haiku"))]
    {
        if let Ok(dir) = std::env::var("XDG_RUNTIME_DIR")
            && !dir.trim().is_empty()
        {
            return PathBuf::from(dir)
                .join("renku")
                .join("passwords-secrets.sock");
        }
        std::env::temp_dir()
            .join("renku-passwords-run")
            .join("passwords-secrets.sock")
    }
}

mod secret_serde {
    use crate::secret::SecretString;
    use serde::{Deserialize, Deserializer, Serializer};
    use zeroize::Zeroizing;

    pub fn serialize<S: Serializer>(val: &SecretString, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(val.expose())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<SecretString, D::Error> {
        let raw = Zeroizing::new(String::deserialize(d)?);
        Ok(SecretString::from_zeroizing(raw))
    }
}

/// Wire request sent over `passwords-secrets.sock` (one JSON line per request).
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum SecretRequest {
    Status,
    Unlock {
        #[serde(with = "secret_serde")]
        password: SecretString,
    },
    UnlockPin {
        #[serde(with = "secret_serde")]
        pin: SecretString,
    },
    Lock,
    ApproveApp {
        app: String,
    },
    Get {
        app: String,
        key: String,
    },
    Set {
        app: String,
        key: String,
        #[serde(default)]
        title: String,
        #[serde(default)]
        username: String,
        #[serde(default)]
        url: String,
        #[serde(default, with = "secret_serde")]
        secret: SecretString,
        #[serde(default, with = "secret_serde")]
        secondary_secret: SecretString,
        #[serde(default)]
        metadata: BTreeMap<String, String>,
    },
    Delete {
        app: String,
        key: String,
    },
    List {
        app: String,
    },
}

impl fmt::Debug for SecretRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Status => f.write_str("Status"),
            Self::Unlock { .. } => f.write_str("Unlock([REDACTED])"),
            Self::UnlockPin { .. } => f.write_str("UnlockPin([REDACTED])"),
            Self::Lock => f.write_str("Lock"),
            Self::ApproveApp { app } => f.debug_struct("ApproveApp").field("app", app).finish(),
            Self::Get { app, key } => f.debug_struct("Get").field("app", app).field("key", key).finish(),
            Self::Set { app, key, title, .. } => f
                .debug_struct("Set")
                .field("app", app)
                .field("key", key)
                .field("title", title)
                .field("secret", &"[REDACTED]")
                .finish(),
            Self::Delete { app, key } => {
                f.debug_struct("Delete").field("app", app).field("key", key).finish()
            }
            Self::List { app } => f.debug_struct("List").field("app", app).finish(),
        }
    }
}

/// Summary item returned by `SecretRequest::List` (never contains secrets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretListItem {
    pub key: String,
    pub title: String,
    pub username: String,
}

/// Wire response returned over `passwords-secrets.sock`.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct SecretResponse {
    pub ok: bool,
    #[serde(default)]
    pub unlocked: bool,
    #[serde(default)]
    pub approval_required: bool,
    #[serde(default)]
    pub pin_configured: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub vault: String,
    #[serde(default)]
    pub found: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub title: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub username: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub url: String,
    #[serde(default, with = "secret_serde")]
    pub secret: SecretString,
    #[serde(default, with = "secret_serde")]
    pub secondary_secret: SecretString,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub metadata: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub items: Vec<SecretListItem>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl fmt::Debug for SecretResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretResponse")
            .field("ok", &self.ok)
            .field("unlocked", &self.unlocked)
            .field("approval_required", &self.approval_required)
            .field("pin_configured", &self.pin_configured)
            .field("vault", &self.vault)
            .field("found", &self.found)
            .field("title", &self.title)
            .field("username", &self.username)
            .field("secret", &"[REDACTED]")
            .field("error", &self.error)
            .finish()
    }
}

impl SecretResponse {
    pub fn err(msg: impl Into<String>) -> Self {
        Self {
            ok: false,
            error: Some(msg.into()),
            ..Self::default()
        }
    }

    pub fn locked(vault_name: &str) -> Self {
        Self {
            ok: false,
            unlocked: false,
            vault: vault_name.to_string(),
            error: Some("Passwords vault is locked. Unlock Passwords to access saved secrets.".to_string()),
            ..Self::default()
        }
    }

    pub fn approval_required(app: &str, vault_name: &str, unlocked: bool) -> Self {
        Self {
            ok: false,
            unlocked,
            approval_required: true,
            vault: vault_name.to_string(),
            error: Some(format!(
                "App '{app}' has not been approved to access your Passwords vault yet."
            )),
            ..Self::default()
        }
    }
}

fn is_valid_ident(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/' | b':' | b'@')
        })
}

fn format_secret_tag(app: &str, key: &str) -> String {
    format!("{KEY_MARKER_PREFIX}{app}/{key}")
}

fn parse_secret_tag(notes: &str) -> Option<(&str, &str)> {
    let first = notes.lines().next()?.strip_prefix(KEY_MARKER_PREFIX)?;
    first.split_once('/')
}

fn parse_metadata_from_notes(notes: &str) -> BTreeMap<String, String> {
    let rest = notes
        .split_once('\n')
        .map_or("", |(_, r)| r)
        .trim();
    if rest.is_empty() {
        return BTreeMap::new();
    }
    serde_json::from_str(rest).unwrap_or_default()
}

fn encode_notes(app: &str, key: &str, metadata: &BTreeMap<String, String>) -> String {
    let header = format_secret_tag(app, key);
    if metadata.is_empty() {
        header
    } else {
        let json = serde_json::to_string(metadata).unwrap_or_default();
        format!("{header}\n{json}")
    }
}

/// Applies a [`SecretRequest`] directly to an unlocked [`Vault`], returning `(response, mutated)`.
pub fn handle_vault_secret_request(
    vault: Option<&mut Vault>,
    vault_name_hint: &str,
    req: SecretRequest,
) -> (SecretResponse, bool) {
    match req {
        SecretRequest::Status => {
            if let Some(v) = vault {
                (
                    SecretResponse {
                        ok: true,
                        unlocked: true,
                        vault: v.name.clone(),
                        ..SecretResponse::default()
                    },
                    false,
                )
            } else {
                (
                    SecretResponse {
                        ok: true,
                        unlocked: false,
                        vault: vault_name_hint.to_string(),
                        ..SecretResponse::default()
                    },
                    false,
                )
            }
        }
        SecretRequest::Unlock { .. }
        | SecretRequest::UnlockPin { .. }
        | SecretRequest::Lock
        | SecretRequest::ApproveApp { .. } => (
            SecretResponse::err("operation only supported by persistent daemon"),
            false,
        ),
        SecretRequest::Get { app, key } => {
            if !is_valid_ident(&app) || !is_valid_ident(&key) {
                return (SecretResponse::err("invalid secret app or key"), false);
            }
            let Some(v) = vault else {
                return (SecretResponse::locked(vault_name_hint), false);
            };
            let target = format_secret_tag(&app, &key);
            if let Some(e) = v
                .entries
                .iter()
                .find(|e| !e.deleted && e.notes.lines().next() == Some(target.as_str()))
            {
                (
                    SecretResponse {
                        ok: true,
                        unlocked: true,
                        vault: v.name.clone(),
                        found: true,
                        title: e.title.clone(),
                        username: e.username.clone(),
                        url: e.url.clone(),
                        secret: e.password.clone(),
                        secondary_secret: e.api_token.clone(),
                        metadata: parse_metadata_from_notes(&e.notes),
                        ..SecretResponse::default()
                    },
                    false,
                )
            } else {
                (
                    SecretResponse {
                        ok: true,
                        unlocked: true,
                        vault: v.name.clone(),
                        found: false,
                        ..SecretResponse::default()
                    },
                    false,
                )
            }
        }
        SecretRequest::Set {
            app,
            key,
            title,
            username,
            url,
            secret,
            secondary_secret,
            metadata,
        } => {
            if !is_valid_ident(&app) || !is_valid_ident(&key) {
                return (SecretResponse::err("invalid secret app or key"), false);
            }
            let Some(v) = vault else {
                return (SecretResponse::locked(vault_name_hint), false);
            };
            let target = format_secret_tag(&app, &key);
            let display_title = if title.trim().is_empty() {
                format!("{app} — {key}")
            } else {
                title.trim().chars().take(128).collect()
            };
            let kind = if !secondary_secret.is_empty() || username.trim().is_empty() {
                EntryKind::ApiToken
            } else {
                EntryKind::Login
            };
            let notes = encode_notes(&app, &key, &metadata);
            v.ensure_group(APP_GROUP_NAME);

            if let Some(existing) = v
                .entries
                .iter_mut()
                .find(|e| !e.deleted && e.notes.lines().next() == Some(target.as_str()))
            {
                existing.title = display_title;
                existing.username = username;
                existing.url = url;
                existing.password = secret;
                existing.api_token = secondary_secret;
                existing.kind = kind;
                existing.notes = notes;
                existing.vault_group = APP_GROUP_NAME.to_string();
                existing.modified_unix = now_unix_secs();
            } else {
                let mut entry = match VaultEntry::new(display_title) {
                    Ok(e) => e,
                    Err(err) => return (SecretResponse::err(err), false),
                };
                entry.username = username;
                entry.url = url;
                entry.password = secret;
                entry.api_token = secondary_secret;
                entry.kind = kind;
                entry.notes = notes;
                entry.vault_group = APP_GROUP_NAME.to_string();
                v.add_entry(entry);
            }
            (
                SecretResponse {
                    ok: true,
                    unlocked: true,
                    vault: v.name.clone(),
                    found: true,
                    ..SecretResponse::default()
                },
                true,
            )
        }
        SecretRequest::Delete { app, key } => {
            if !is_valid_ident(&app) || !is_valid_ident(&key) {
                return (SecretResponse::err("invalid secret app or key"), false);
            }
            let Some(v) = vault else {
                return (SecretResponse::locked(vault_name_hint), false);
            };
            let target = format_secret_tag(&app, &key);
            let before = v.entries.len();
            v.entries.retain_mut(|e| {
                if !e.deleted && e.notes.lines().next() == Some(target.as_str()) {
                    e.zeroize_secrets();
                    false
                } else {
                    true
                }
            });
            let removed = v.entries.len() != before;
            (
                SecretResponse {
                    ok: true,
                    unlocked: true,
                    vault: v.name.clone(),
                    found: removed,
                    ..SecretResponse::default()
                },
                removed,
            )
        }
        SecretRequest::List { app } => {
            if !is_valid_ident(&app) {
                return (SecretResponse::err("invalid secret app"), false);
            }
            let Some(v) = vault else {
                return (SecretResponse::locked(vault_name_hint), false);
            };
            let items: Vec<SecretListItem> = v
                .entries
                .iter()
                .filter(|e| !e.deleted)
                .filter_map(|e| {
                    let (a, k) = parse_secret_tag(&e.notes)?;
                    if a == app {
                        Some(SecretListItem {
                            key: k.to_string(),
                            title: e.title.clone(),
                            username: e.username.clone(),
                        })
                    } else {
                        None
                    }
                })
                .collect();
            (
                SecretResponse {
                    ok: true,
                    unlocked: true,
                    vault: v.name.clone(),
                    items,
                    ..SecretResponse::default()
                },
                false,
            )
        }
    }
}

fn bind_private_unix_listener(socket_path: &Path) -> Result<UnixListener, String> {
    if let Some(parent) = socket_path.parent() {
        ensure_private_dir(parent)?;
    }
    if let Ok(meta) = std::fs::symlink_metadata(socket_path) {
        if meta.file_type().is_socket() {
            let _ = std::fs::remove_file(socket_path);
        } else {
            return Err(format!(
                "refusing to overwrite non-socket path {}",
                socket_path.display()
            ));
        }
    }
    let listener = UnixListener::bind(socket_path)
        .map_err(|e| format!("failed binding secret socket {}: {e}", socket_path.display()))?;
    let _ = std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600));
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("set_nonblocking failed: {e}"))?;
    Ok(listener)
}

fn read_request_line(stream: &UnixStream) -> Result<SecretRequest, String> {
    let mut reader = BufReader::new(stream);
    let mut raw = Zeroizing::new(Vec::new());
    let n = reader
        .by_ref()
        .take((MAX_IPC_LINE_BYTES as u64) + 1)
        .read_until(b'\n', &mut raw)
        .map_err(|e| format!("IPC read failed: {e}"))?;
    if n == 0 {
        return Err("empty IPC request".to_string());
    }
    if raw.len() > MAX_IPC_LINE_BYTES {
        return Err("IPC request exceeds 64 KiB limit".to_string());
    }
    serde_json::from_slice(&raw).map_err(|e| format!("invalid IPC request JSON: {e}"))
}

fn write_response_line(stream: &mut UnixStream, resp: &SecretResponse) {
    if let Ok(mut json) = serde_json::to_string(resp).map(Zeroizing::new) {
        json.push('\n');
        let _ = stream.write_all(json.as_bytes());
        let _ = stream.flush();
    }
}

/// Non-blocking channel bridge used by the `Passwords` GUI.
pub struct SecretStoreBridge {
    socket_path: PathBuf,
    stop: Arc<AtomicBool>,
    rx: Receiver<(SecretRequest, Sender<SecretResponse>)>,
    handle: Option<thread::JoinHandle<()>>,
}

impl SecretStoreBridge {
    /// Spawns a background Unix-socket listener forwarding requests over an `mpsc` channel.
    pub fn start(socket_path: PathBuf) -> Result<Self, String> {
        let listener = bind_private_unix_listener(&socket_path)?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let (tx, rx) = mpsc::channel::<(SecretRequest, Sender<SecretResponse>)>();

        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(IPC_IO_TIMEOUT));
                        let _ = stream.set_write_timeout(Some(IPC_IO_TIMEOUT));
                        let resp = match read_request_line(&stream) {
                            Ok(req) => {
                                let (rtx, rrx) = mpsc::channel();
                                if tx.send((req, rtx)).is_ok() {
                                    rrx.recv_timeout(IPC_IO_TIMEOUT).unwrap_or_else(|_| {
                                        SecretResponse::err("Passwords GUI timed out")
                                    })
                                } else {
                                    SecretResponse::err("Passwords GUI closed")
                                }
                            }
                            Err(err) => SecretResponse::err(err),
                        };
                        write_response_line(&mut stream, &resp);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(25));
                    }
                    Err(_) => break,
                }
            }
        });

        Ok(Self {
            socket_path,
            stop,
            rx,
            handle: Some(handle),
        })
    }

    pub fn try_recv(&self) -> Option<(SecretRequest, Sender<SecretResponse>)> {
        self.rx.try_recv().ok()
    }
}

impl Drop for SecretStoreBridge {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        if let Ok(meta) = std::fs::symlink_metadata(&self.socket_path)
            && meta.file_type().is_socket()
        {
            let _ = std::fs::remove_file(&self.socket_path);
        }
    }
}

/// Runs a headless KDBX 4 Secret Store daemon (`renku-passwords secret-daemon`) until `stop`
/// is set or `LockState::request_lock` increments `lock_seq`.
pub fn run_secret_daemon(
    socket_path: &Path,
    vault_path: &Path,
    mut master_password: SecretString,
    state_dir: Option<&Path>,
    stop: Arc<AtomicBool>,
) -> Result<(), String> {
    let mut vault = load_vault_file(vault_path, &master_password)?;
    let listener = bind_private_unix_listener(socket_path)?;

    let baseline_lock_seq = if let Some(dir) = state_dir {
        let _ = LockState::mark_unlocked(dir, &vault.name, vault.active_count());
        LockState::load_from_dir(dir).lock_seq
    } else {
        0
    };

    while !stop.load(Ordering::Acquire) {
        if let Some(dir) = state_dir {
            let st = LockState::load_from_dir(dir);
            if st.lock_seq != baseline_lock_seq {
                break;
            }
        }
        match listener.accept() {
            Ok((mut stream, _)) => {
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(IPC_IO_TIMEOUT));
                let _ = stream.set_write_timeout(Some(IPC_IO_TIMEOUT));
                let resp = match read_request_line(&stream) {
                    Ok(req) => {
                        let vname = vault.name.clone();
                        let (mut resp, mutated) =
                            handle_vault_secret_request(Some(&mut vault), &vname, req);
                        if mutated {
                            let opts = vault.save_options.unwrap_or_else(KdbxSaveOptions::default);
                            if let Err(err) =
                                save_vault_file(vault_path, &vault, &master_password, opts)
                            {
                                resp = SecretResponse::err(format!("failed saving KDBX vault: {err}"));
                            } else if let Some(dir) = state_dir {
                                let _ = LockState::mark_unlocked(
                                    dir,
                                    &vault.name,
                                    vault.active_count(),
                                );
                            }
                        }
                        resp
                    }
                    Err(err) => SecretResponse::err(err),
                };
                write_response_line(&mut stream, &resp);
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(25));
            }
            Err(_) => break,
        }
    }

    vault.zeroize_all();
    master_password.clear();
    if let Ok(meta) = std::fs::symlink_metadata(socket_path)
        && meta.file_type().is_socket()
    {
        let _ = std::fs::remove_file(socket_path);
    }
    Ok(())
}

/// Runs the always-on background System Secret Store daemon (`renku-passwords secret-daemon --persistent`).
///
/// Starts in the **Locked** state (zero secrets in RAM), stays alive across lock/unlock cycles,
/// supports Master Password and 6-digit Quick PIN unlock, enforces per-app "Always Allow" namespace
/// isolation (`app_permissions.json`), and automatically zeroizes RAM on idle timeout or
/// `LockState::request_lock`.
pub fn run_persistent_secret_daemon(
    socket_path: &Path,
    vault_path: &Path,
    state_dir: &Path,
    enforce_app_approval: bool,
    stop: Arc<AtomicBool>,
) -> Result<(), String> {
    let listener = bind_private_unix_listener(socket_path)?;
    let mut vault: Option<Vault> = None;
    let mut master_password: Option<SecretString> = None;
    let mut last_activity = Instant::now();
    let mut last_lock_seq = LockState::load_from_dir(state_dir).lock_seq;
    let default_vault_name = vault_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("Personal")
        .to_string();

    while !stop.load(Ordering::Acquire) {
        let cur_lock = LockState::load_from_dir(state_dir);
        if cur_lock.lock_seq != last_lock_seq {
            last_lock_seq = cur_lock.lock_seq;
            zeroize_daemon_session(&mut vault, &mut master_password);
        }
        if vault.is_some() {
            let mins = PasswordSettings::load_from_dir(state_dir).auto_lock_minutes;
            if last_activity.elapsed() >= Duration::from_secs(u64::from(mins) * 60) {
                zeroize_daemon_session(&mut vault, &mut master_password);
                let _ = LockState::request_lock(state_dir);
                last_lock_seq = LockState::load_from_dir(state_dir).lock_seq;
            }
        }

        match listener.accept() {
            Ok((mut stream, _)) => {
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(IPC_IO_TIMEOUT));
                let _ = stream.set_write_timeout(Some(IPC_IO_TIMEOUT));
                let resp = match read_request_line(&stream) {
                    Ok(req) => handle_persistent_daemon_request(
                        req,
                        vault_path,
                        state_dir,
                        &default_vault_name,
                        enforce_app_approval,
                        &mut vault,
                        &mut master_password,
                        &mut last_activity,
                        &mut last_lock_seq,
                    ),
                    Err(err) => SecretResponse::err(err),
                };
                write_response_line(&mut stream, &resp);
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(25));
            }
            Err(_) => break,
        }
    }

    zeroize_daemon_session(&mut vault, &mut master_password);
    if let Ok(meta) = std::fs::symlink_metadata(socket_path)
        && meta.file_type().is_socket()
    {
        let _ = std::fs::remove_file(socket_path);
    }
    Ok(())
}

fn zeroize_daemon_session(vault: &mut Option<Vault>, master_password: &mut Option<SecretString>) {
    if let Some(mut v) = vault.take() {
        v.zeroize_all();
    }
    if let Some(mut mp) = master_password.take() {
        mp.clear();
    }
}

fn req_app_name(req: &SecretRequest) -> Option<&str> {
    match req {
        SecretRequest::Get { app, .. }
        | SecretRequest::Set { app, .. }
        | SecretRequest::Delete { app, .. }
        | SecretRequest::List { app } => Some(app.as_str()),
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_persistent_daemon_request(
    req: SecretRequest,
    vault_path: &Path,
    state_dir: &Path,
    default_vault_name: &str,
    enforce_app_approval: bool,
    vault: &mut Option<Vault>,
    master_password: &mut Option<SecretString>,
    last_activity: &mut Instant,
    last_lock_seq: &mut u64,
) -> SecretResponse {
    let pin_configured = quick_pin_status(state_dir).configured;
    match req {
        SecretRequest::Status => {
            let mut resp = SecretResponse {
                ok: true,
                unlocked: vault.is_some(),
                pin_configured,
                vault: vault
                    .as_ref()
                    .map_or_else(|| default_vault_name.to_string(), |v| v.name.clone()),
                ..SecretResponse::default()
            };
            resp.pin_configured = pin_configured;
            resp
        }
        SecretRequest::Lock => {
            zeroize_daemon_session(vault, master_password);
            let _ = LockState::request_lock(state_dir);
            *last_lock_seq = LockState::load_from_dir(state_dir).lock_seq;
            SecretResponse {
                ok: true,
                unlocked: false,
                pin_configured,
                vault: default_vault_name.to_string(),
                ..SecretResponse::default()
            }
        }
        SecretRequest::Unlock { password } => {
            match load_vault_file(vault_path, &password) {
                Ok(v) => {
                    let vname = v.name.clone();
                    let _ = LockState::mark_unlocked(state_dir, &vname, v.active_count());
                    *last_lock_seq = LockState::load_from_dir(state_dir).lock_seq;
                    zeroize_daemon_session(vault, master_password);
                    *vault = Some(v);
                    *master_password = Some(password);
                    *last_activity = Instant::now();
                    SecretResponse {
                        ok: true,
                        unlocked: true,
                        pin_configured,
                        vault: vname,
                        ..SecretResponse::default()
                    }
                }
                Err(err) => SecretResponse::err(err),
            }
        }
        SecretRequest::UnlockPin { pin } => {
            let unwrapped = match verify_and_unwrap_pin(state_dir, pin.expose()) {
                Ok(pw) => pw,
                Err(err) => {
                    let mut resp = SecretResponse::err(err);
                    resp.pin_configured = quick_pin_status(state_dir).configured;
                    return resp;
                }
            };
            match load_vault_file(vault_path, &unwrapped) {
                Ok(v) => {
                    let vname = v.name.clone();
                    let _ = LockState::mark_unlocked(state_dir, &vname, v.active_count());
                    *last_lock_seq = LockState::load_from_dir(state_dir).lock_seq;
                    zeroize_daemon_session(vault, master_password);
                    *vault = Some(v);
                    *master_password = Some(unwrapped);
                    *last_activity = Instant::now();
                    SecretResponse {
                        ok: true,
                        unlocked: true,
                        pin_configured: true,
                        vault: vname,
                        ..SecretResponse::default()
                    }
                }
                Err(err) => SecretResponse::err(err),
            }
        }
        SecretRequest::ApproveApp { app } => {
            if !is_valid_ident(&app) {
                return SecretResponse::err("invalid app identifier");
            }
            if vault.is_none() {
                let mut resp = SecretResponse::locked(default_vault_name);
                resp.pin_configured = pin_configured;
                return resp;
            }
            let mut perms = AppPermissions::load_from_dir(state_dir);
            perms.grant(&app);
            if let Err(err) = perms.save_to_dir(state_dir) {
                return SecretResponse::err(err);
            }
            *last_activity = Instant::now();
            SecretResponse {
                ok: true,
                unlocked: true,
                pin_configured,
                vault: vault
                    .as_ref()
                    .map_or_else(|| default_vault_name.to_string(), |v| v.name.clone()),
                ..SecretResponse::default()
            }
        }
        other => {
            if let Some(app_name) = req_app_name(&other) {
                if !is_valid_ident(app_name) {
                    return SecretResponse::err("invalid secret app identifier");
                }
                if vault.is_none() {
                    let mut resp = SecretResponse::locked(default_vault_name);
                    resp.pin_configured = pin_configured;
                    return resp;
                }
                if enforce_app_approval {
                    let perms = AppPermissions::load_from_dir(state_dir);
                    if !perms.is_allowed(app_name) {
                        let vname = vault
                            .as_ref()
                            .map_or(default_vault_name, |v| v.name.as_str());
                        let mut resp = SecretResponse::approval_required(app_name, vname, true);
                        resp.pin_configured = pin_configured;
                        return resp;
                    }
                }
            }
            let vname = vault
                .as_ref()
                .map_or_else(|| default_vault_name.to_string(), |v| v.name.clone());
            let (mut resp, mutated) = handle_vault_secret_request(vault.as_mut(), &vname, other);
            resp.pin_configured = pin_configured;
            if vault.is_some() {
                *last_activity = Instant::now();
            }
            if mutated
                && let (Some(v), Some(mp)) = (vault.as_ref(), master_password.as_ref())
            {
                let opts = v.save_options.unwrap_or_default();
                if let Err(err) = save_vault_file(vault_path, v, mp, opts) {
                    return SecretResponse::err(format!("failed saving KDBX vault: {err}"));
                }
                let _ = LockState::mark_unlocked(state_dir, &v.name, v.active_count());
                *last_lock_seq = LockState::load_from_dir(state_dir).lock_seq;
            }
            resp
        }
    }
}

/// Sends a single [`SecretRequest`] to a running Secret Store socket and reads the reply.
pub fn send_secret_request(
    socket_path: &Path,
    req: &SecretRequest,
) -> Result<SecretResponse, String> {
    let mut stream = UnixStream::connect(socket_path)
        .map_err(|e| format!("failed connecting to {}: {e}", socket_path.display()))?;
    let _ = stream.set_read_timeout(Some(IPC_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IPC_IO_TIMEOUT));
    let mut payload = Zeroizing::new(
        serde_json::to_string(req).map_err(|e| format!("serialize request failed: {e}"))?,
    );
    payload.push('\n');
    stream
        .write_all(payload.as_bytes())
        .and_then(|()| stream.flush())
        .map_err(|e| format!("IPC write failed: {e}"))?;

    let mut reader = BufReader::new(stream);
    let mut raw = Zeroizing::new(Vec::new());
    let n = reader
        .by_ref()
        .take((MAX_IPC_LINE_BYTES as u64) + 1)
        .read_until(b'\n', &mut raw)
        .map_err(|e| format!("IPC response read failed: {e}"))?;
    if n == 0 || raw.len() > MAX_IPC_LINE_BYTES {
        return Err("empty or oversized IPC response".to_string());
    }
    serde_json::from_slice(&raw).map_err(|e| format!("invalid IPC response JSON: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_daemon_stores_reads_lists_deletes_in_kdbx4_and_stops_on_quick_lock() {
        let dir = std::env::temp_dir().join(format!("renku_pw_secret_daemon_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let vault_path = dir.join("Test.kdbx");
        let state_dir = dir.join("state");
        let sock_path = dir.join("secrets.sock");
        let master = SecretString::new("master-vault-pw");
        let vault = Vault::new("Personal");
        save_vault_file(&vault_path, &vault, &master, KdbxSaveOptions::fast_for_tests()).unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let sock_bg = sock_path.clone();
        let vp_bg = vault_path.clone();
        let sd_bg = state_dir.clone();
        let mp_bg = master.clone();

        let handle = thread::spawn(move || {
            run_secret_daemon(&sock_bg, &vp_bg, mp_bg, Some(&sd_bg), stop_bg).unwrap();
        });

        // Wait up to 2s for socket to appear
        for _ in 0..80 {
            if sock_path.exists() {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }

        let st = send_secret_request(&sock_path, &SecretRequest::Status).unwrap();
        assert!(st.ok && st.unlocked && st.vault == "Personal");

        // Store Google OAuth tokens (primary + refresh token + metadata)
        let mut meta = BTreeMap::new();
        meta.insert("expires_at_unix".to_string(), "2000000000".to_string());
        let set_r = send_secret_request(
            &sock_path,
            &SecretRequest::Set {
                app: "RenkuCalendar".to_string(),
                key: "google/tokens".to_string(),
                title: "Calendar — Google OAuth".to_string(),
                username: "alex@gmail.com".to_string(),
                url: "https://www.googleapis.com/calendar/v3".to_string(),
                secret: SecretString::new("ya29.access"),
                secondary_secret: SecretString::new("1//refresh"),
                metadata: meta,
            },
        )
        .unwrap();
        assert!(set_r.ok);

        // Read back over IPC
        let get_r = send_secret_request(
            &sock_path,
            &SecretRequest::Get {
                app: "RenkuCalendar".to_string(),
                key: "google/tokens".to_string(),
            },
        )
        .unwrap();
        assert!(get_r.ok && get_r.found);
        assert_eq!(get_r.secret.expose(), "ya29.access");
        assert_eq!(get_r.secondary_secret.expose(), "1//refresh");
        assert_eq!(get_r.metadata.get("expires_at_unix").map(String::as_str), Some("2000000000"));

        // Verify persisted inside the real encrypted KDBX 4 file!
        let reloaded = load_vault_file(&vault_path, &master).unwrap();
        let entry = reloaded
            .entries
            .iter()
            .find(|e| e.title == "Calendar — Google OAuth")
            .expect("entry saved in KDBX 4");
        assert_eq!(entry.vault_group, APP_GROUP_NAME);
        assert_eq!(entry.password.expose(), "ya29.access");
        assert_eq!(entry.api_token.expose(), "1//refresh");

        // List & Delete
        let list_r = send_secret_request(
            &sock_path,
            &SecretRequest::List {
                app: "RenkuCalendar".to_string(),
            },
        )
        .unwrap();
        assert_eq!(list_r.items.len(), 1);
        assert_eq!(list_r.items[0].key, "google/tokens");

        let del_r = send_secret_request(
            &sock_path,
            &SecretRequest::Delete {
                app: "RenkuCalendar".to_string(),
                key: "google/tokens".to_string(),
            },
        )
        .unwrap();
        assert!(del_r.ok && del_r.found);

        // Quick-Lock shuts down the daemon and removes socket
        LockState::request_lock(&state_dir).unwrap();
        handle.join().unwrap();
        assert!(!sock_path.exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn locked_vault_refuses_get_and_set_requests() {
        let (resp, mutated) = handle_vault_secret_request(
            None,
            "Personal",
            SecretRequest::Get {
                app: "RenkuCalendar".to_string(),
                key: "icloud".to_string(),
            },
        );
        assert!(!resp.ok && !resp.unlocked && !mutated);
        assert!(resp.error.unwrap_or_default().contains("locked"));
    }

    #[test]
    fn persistent_daemon_supports_pin_unlock_per_app_approval_and_relock_in_place() {
        let dir = std::env::temp_dir().join(format!(
            "renku_pw_persist_daemon_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let vault_path = dir.join("Personal.kdbx");
        let state_dir = dir.join("state");
        let sock_path = dir.join("passwords-secrets.sock");
        let master = SecretString::new("strong-master-2026");
        let vault = Vault::new("Personal");
        save_vault_file(&vault_path, &vault, &master, KdbxSaveOptions::fast_for_tests()).unwrap();
        crate::pin::save_quick_pin(
            &state_dir,
            "Personal",
            "654321",
            &master,
            crate::pin::PinWrapParams::fast_for_tests(),
        )
        .unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let sock_bg = sock_path.clone();
        let vp_bg = vault_path.clone();
        let sd_bg = state_dir.clone();
        let handle = thread::spawn(move || {
            run_persistent_secret_daemon(&sock_bg, &vp_bg, &sd_bg, true, stop_bg).unwrap();
        });
        for _ in 0..80 {
            if sock_path.exists() {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }

        // 1. Starts locked with pin_configured = true
        let st = send_secret_request(&sock_path, &SecretRequest::Status).unwrap();
        assert!(st.ok && !st.unlocked && st.pin_configured);

        // 2. Unlock via 6-digit Quick PIN
        let un = send_secret_request(
            &sock_path,
            &SecretRequest::UnlockPin {
                pin: SecretString::new("654321"),
            },
        )
        .unwrap();
        assert!(un.ok && un.unlocked);

        // 3. Unapproved app gets approval_required = true
        let blocked = send_secret_request(
            &sock_path,
            &SecretRequest::Get {
                app: "RenkuCalendar".to_string(),
                key: "icloud/primary".to_string(),
            },
        )
        .unwrap();
        assert!(!blocked.ok && blocked.approval_required);

        // 4. Approve RenkuCalendar -> can set & get its own namespace, while OtherApp stays blocked
        let app_ok = send_secret_request(
            &sock_path,
            &SecretRequest::ApproveApp {
                app: "RenkuCalendar".to_string(),
            },
        )
        .unwrap();
        assert!(app_ok.ok);

        let set_r = send_secret_request(
            &sock_path,
            &SecretRequest::Set {
                app: "RenkuCalendar".to_string(),
                key: "icloud/primary".to_string(),
                title: "Calendar — iCloud".to_string(),
                username: "alex@icloud.com".to_string(),
                url: "https://caldav.icloud.com/".to_string(),
                secret: SecretString::new("aaaa-bbbb-cccc-dddd"),
                secondary_secret: SecretString::default(),
                metadata: BTreeMap::new(),
            },
        )
        .unwrap();
        assert!(set_r.ok);

        let other_blocked = send_secret_request(
            &sock_path,
            &SecretRequest::Get {
                app: "OtherApp".to_string(),
                key: "icloud/primary".to_string(),
            },
        )
        .unwrap();
        assert!(!other_blocked.ok && other_blocked.approval_required);

        // 5. Lock via LockState::request_lock -> daemon stays alive in locked state!
        LockState::request_lock(&state_dir).unwrap();
        thread::sleep(Duration::from_millis(80));
        let st_locked = send_secret_request(&sock_path, &SecretRequest::Status).unwrap();
        assert!(st_locked.ok && !st_locked.unlocked);

        // 6. Re-unlock via PIN and read secret back seamlessly
        assert!(
            send_secret_request(
                &sock_path,
                &SecretRequest::UnlockPin {
                    pin: SecretString::new("654321"),
                },
            )
            .unwrap()
            .unlocked
        );
        let got = send_secret_request(
            &sock_path,
            &SecretRequest::Get {
                app: "RenkuCalendar".to_string(),
                key: "icloud/primary".to_string(),
            },
        )
        .unwrap();
        assert!(got.ok && got.found && got.secret.expose() == "aaaa-bbbb-cccc-dddd");

        stop.store(true, Ordering::Release);
        handle.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
