// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

//! BeOS × Apple Passwords 3-pane GPUI interface for RenkuPasswords.
//!
//! Layout:
//! - Native Haiku `File | Edit | Vault | View` menu bar (`renku_menu_bar_interactive`)
//! - Icon-free top toolbar (`Search passwords…`, `+ New Item`, `Generate`, `● Unlocked`, `Lock`)
//! - Left sidebar: 2×2 category tiles (`All`, `2FA Codes`, `SSH Keys`, `API Tokens`),
//!   BeOS-folder `VAULTS` list, and bottom `Recently Deleted`
//! - Middle list: scannable entries with service badges & soft-blue active highlight
//! - Right inspector: floating grouped cards with hairline dividers, one-click `Copy`,
//!   eye reveal toggle, live tabular TOTP + countdown ring, strength pill, SSH key & notes
//! - Beveled bottom status bar with vault file, auto-lock countdown, item count & clipboard timer

#![forbid(unsafe_code)]

use crate::icons::{PwIcon, ServiceBrand, pw_icon_image};
use gpui::{
    ClipboardItem, Context, FocusHandle, Focusable, FontWeight, InteractiveElement, IntoElement,
    KeyDownEvent, MouseButton, MouseDownEvent, ParentElement, Render, SharedString,
    StatefulInteractiveElement, Styled, Window, div, img, prelude::FluentBuilder, px, rgb,
};
use renku_kit::menu_bar::{MenuBarState, TopMenu};
use renku_kit::theme::lerp_color;
use renku_kit::{
    CaretBlinkState, HaikuTheme, MenuItem, drain_evicted_aa_images, renku_menu_bar_backdrop,
    renku_menu_bar_interactive, renku_popup_menu_items,
};
use renku_passwords_core::fs_util::{atomic_write_file, read_regular_text_bounded};
use renku_passwords_core::generator::{
    PassphraseOptions, PasswordOptions, StrengthLevel, evaluate_passphrase_strength,
    evaluate_strength, generate_passphrase, generate_password,
};
use renku_passwords_core::i18n::Catalog;
use renku_passwords_core::kdbx4::{KdbxSaveOptions, load_vault_file, save_vault_file};
use renku_passwords_core::model::{
    CategoryFilter, EntryKind, Vault, VaultEntry, default_vault_path, discover_kdbx_files,
    format_relative_age, now_unix_secs,
};
use renku_passwords_core::pin::{
    PinWrapParams, quick_pin_status, remove_quick_pin, save_quick_pin, validate_pin_format,
    verify_and_unwrap_pin,
};
use renku_passwords_core::secret::{SecretString, constant_time_eq_bytes, secret_sha256};
use renku_passwords_core::secret_store::{
    APP_GROUP_NAME, SecretRequest, SecretStoreBridge, default_secret_socket_path,
    handle_vault_secret_request, kdbx_file_stamp, send_secret_request,
};
use renku_passwords_core::ssh::{SshKeyPair, export_keypair_to_ssh_dir, generate_ed25519_keypair};
use renku_passwords_core::state::{LockState, PasswordSettings, default_state_dir};
use renku_passwords_core::totp::TotpConfig;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context as TaskContext, Poll, Waker};
use std::time::{Duration, Instant, SystemTime};
use zeroize::{Zeroize, Zeroizing};

/// Coarse cadence for background external-lock (`lock_state.json`) & idle auto-lock checks
/// while unlocked without a live 1-second countdown visible (never triggers a repaint unless
/// the vault actually locks).
const COARSE_LOCK_CHECK_INTERVAL: Duration = Duration::from_secs(3);

/// Zero-dependency event-driven async wakeup signal bridging the blocking `SecretStoreBridge`
/// listener thread to a GPUI foreground task at 0 Hz when idle.
#[derive(Default)]
struct WakeSlot {
    pending: bool,
    closed: bool,
    waker: Option<Waker>,
}

#[derive(Clone, Default)]
struct AsyncSignal(Arc<Mutex<WakeSlot>>);

impl AsyncSignal {
    fn notify(&self) {
        if let Ok(mut guard) = self.0.lock() {
            guard.pending = true;
            if let Some(w) = guard.waker.take() {
                w.wake();
            }
        }
    }

    fn close(&self) {
        if let Ok(mut guard) = self.0.lock() {
            guard.closed = true;
            if let Some(w) = guard.waker.take() {
                w.wake();
            }
        }
    }

    fn wait(&self) -> WaitSignal {
        WaitSignal(Arc::clone(&self.0))
    }
}

struct WaitSignal(Arc<Mutex<WakeSlot>>);

impl Future for WaitSignal {
    type Output = bool;

    fn poll(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Self::Output> {
        let Ok(mut guard) = self.0.lock() else {
            return Poll::Ready(false);
        };
        if guard.pending {
            guard.pending = false;
            return Poll::Ready(true);
        }
        if guard.closed {
            return Poll::Ready(false);
        }
        guard.waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

/// Formats masked password bullets using Unicode character count (never UTF-8 byte length).
pub(crate) fn masked_bullets(secret: &SecretString) -> String {
    "•".repeat(secret.expose().chars().count())
}

/// Formats masked password bullets clamped to `[min_chars, max_chars]` using Unicode char count.
pub(crate) fn masked_bullets_clamped(
    secret: &SecretString,
    min_chars: usize,
    max_chars: usize,
) -> String {
    "•".repeat(secret.expose().chars().count().clamp(min_chars, max_chars))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PwCmd {
    NewItem,
    SaveVault,
    ExportSsh,
    LockVault,
    Quit,
    CopyUser,
    CopyPass,
    CopyTotp,
    CopyUrl,
    CopyApiToken,
    CopySshPub,
    EditSelected,
    DeleteOrRestore,
    PurgeSelected,
    OpenAudit,
    OpenGenerator,
    SetQuickPin,
    RemoveQuickPin,
    FilterAll,
    FilterTotp,
    FilterSsh,
    FilterApi,
    FilterDeleted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveField {
    None,
    Search,
    MasterPassword,
    EditTitle,
    EditUser,
    EditPassword,
    EditUrl,
    EditTotp,
    EditApiToken,
    EditNotes,
    QuickPinInput,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AuditFilter {
    Weak,
    Reused,
    MissingTotp,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ActiveModal {
    None,
    Generator,
    Audit,
    EditItem { editing_id: Option<String> },
    ConfirmPurge { entry_id: String, title: String },
    SetQuickPin,
}

#[derive(Debug, Clone, Default)]
struct EditDraft {
    title: String,
    username: String,
    password: SecretString,
    url: String,
    totp_uri: SecretString,
    api_token: SecretString,
    ssh_key_name: String,
    ssh_public_key: String,
    ssh_private_key: SecretString,
    ssh_fingerprint: String,
    notes: String,
    vault_group: String,
    kind: EntryKind,
}

struct ContextMenuState {
    entry_id: String,
    x: f32,
    y: f32,
}

struct ClipboardTimer {
    secret_hash: [u8; 32],
    expires_at: Instant,
    last_displayed_secs: u64,
}

impl EditDraft {
    fn clear_secrets(&mut self) {
        self.password.clear();
        self.totp_uri.clear();
        self.api_token.clear();
        self.ssh_private_key.clear();
        self.notes.zeroize();
        *self = Self::default();
    }
}

pub struct PasswordsView {
    theme: HaikuTheme,
    catalog: Catalog,
    focus_handle: FocusHandle,
    menu_state: MenuBarState,
    menu_commands: Vec<Vec<Option<PwCmd>>>,

    // Vault & security state
    demo_mode: bool,
    vault_path: PathBuf,
    vault_exists_cached: bool,
    discovered_vault_count: usize,
    state_dir: PathBuf,
    settings: PasswordSettings,
    unlocked: bool,
    vault: Option<Vault>,
    master_password: Option<SecretString>,
    master_input: SecretString,
    unlock_error: Option<String>,
    unlock_busy: bool,
    save_busy: bool,
    save_pending: bool,
    save_notify_pending: bool,
    pin_busy: bool,
    session_epoch: u64,
    last_activity: Instant,
    last_lock_check: Instant,
    last_known_lock_seq: u64,
    tick_deadline: Option<Instant>,
    tick_task: Option<gpui::Task<()>>,

    // Navigation & selection
    category: CategoryFilter,
    selected_group: Option<String>,
    audit_filter: Option<AuditFilter>,
    search_query: String,
    selected_entry_id: Option<String>,
    reveal_password: bool,
    reveal_api_token: bool,
    reveal_edit_secrets: bool,
    active_field: ActiveField,

    // Modals, generator & context menu
    modal: ActiveModal,
    draft: EditDraft,
    gen_passphrase_mode: bool,
    gen_pw_opts: PasswordOptions,
    gen_phrase_opts: PassphraseOptions,
    gen_preview: SecretString,
    context_menu: Option<ContextMenuState>,

    // Feedback & live timers
    clipboard_timer: Option<ClipboardTimer>,
    toast_msg: Option<(String, Instant)>,
    now_unix: u64,
    secret_socket_path: PathBuf,
    secret_wake: Option<AsyncSignal>,
    secret_bridge: Option<SecretStoreBridge>,
    daemon_external: bool,
    vault_file_stamp: Option<(SystemTime, u64)>,
    pin_configured: bool,
    use_pin_unlock: bool,
    pin_draft: SecretString,
    pin_error: Option<String>,
    caret_blink: CaretBlinkState,
}

impl Drop for PasswordsView {
    fn drop(&mut self) {
        if let Some(ref wake) = self.secret_wake {
            wake.close();
        }
        self.secret_bridge = None;
        if let Some(mut v) = self.vault.take() {
            v.zeroize_all();
        }
        if let Some(mut mp) = self.master_password.take() {
            mp.clear();
        }
        self.master_input.clear();
        self.vault_file_stamp = None;
        self.pin_draft.clear();
        self.draft.clear_secrets();
        self.gen_preview.clear();
        if !self.demo_mode && self.unlocked && !self.daemon_external {
            let _ = LockState::request_lock(&self.state_dir);
        }
    }
}

/// Launch configuration passed from `main` into [`PasswordsView::new`].
#[derive(Debug, Clone, Default)]
pub struct PasswordsLaunchConfig {
    pub vault_path: Option<PathBuf>,
    pub settings_dir: Option<PathBuf>,
    pub secret_socket_path: Option<PathBuf>,
    pub e2e_actions_path: Option<PathBuf>,
    pub demo_mode: bool,
    pub start_locked: bool,
}

impl PasswordsView {
    pub fn new(
        theme: HaikuTheme,
        catalog: Catalog,
        config: PasswordsLaunchConfig,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let PasswordsLaunchConfig {
            vault_path,
            settings_dir,
            secret_socket_path,
            e2e_actions_path,
            demo_mode,
            start_locked,
        } = config;
        let focus_handle = cx.focus_handle();
        window.focus(&focus_handle, cx);

        let state_dir = settings_dir.unwrap_or_else(default_state_dir);
        let settings = PasswordSettings::load_from_dir(&state_dir);
        let resolved_path = vault_path.unwrap_or_else(default_vault_path);
        let vault_exists_cached = resolved_path.exists() || demo_mode;
        let discovered_vault_count = discover_kdbx_files(
            resolved_path
                .parent()
                .unwrap_or_else(|| std::path::Path::new(".")),
        )
        .len()
        .max(1);

        let (unlocked, vault, selected_entry_id, active_field) = if demo_mode && !start_locked {
            let v = Vault::build_demo_vault();
            let first = v.entries.iter().find(|e| !e.deleted).map(VaultEntry::id_hex);
            // Demo mode never modifies real user lock_state.json
            (true, Some(v), first, ActiveField::None)
        } else {
            (false, None, None, ActiveField::MasterPassword)
        };

        let gen_pw_opts = PasswordOptions::default();
        let gen_preview =
            generate_password(&gen_pw_opts).unwrap_or_else(|_| SecretString::new("RenkuOS-Pass-2026!"));
        let last_known_lock_seq = if demo_mode {
            0
        } else {
            LockState::load_from_dir(&state_dir).lock_seq
        };

        let secret_sock = secret_socket_path.unwrap_or_else(default_secret_socket_path);
        let daemon_external = !demo_mode
            && secret_sock.exists()
            && send_secret_request(&secret_sock, &SecretRequest::Status).is_ok();
        let (secret_wake, secret_bridge) = if demo_mode || daemon_external {
            (None, None)
        } else {
            let wake = AsyncSignal::default();
            let wake_cb = wake.clone();
            match SecretStoreBridge::start_with_wake(secret_sock.clone(), move || wake_cb.notify()) {
                Ok(bridge) => (Some(wake), Some(bridge)),
                Err(_) => (None, None),
            }
        };
        let pin_configured = !demo_mode && quick_pin_status(&state_dir).configured;
        let use_pin_unlock = pin_configured && vault_exists_cached;

        let now_inst = Instant::now();
        let mut view = Self {
            theme,
            catalog,
            focus_handle,
            menu_state: MenuBarState::new(Vec::new()),
            menu_commands: Vec::new(),
            demo_mode,
            vault_path: resolved_path,
            vault_exists_cached,
            discovered_vault_count,
            state_dir,
            settings,
            unlocked,
            vault,
            master_password: None,
            master_input: SecretString::default(),
            unlock_error: None,
            unlock_busy: false,
            save_busy: false,
            save_pending: false,
            save_notify_pending: false,
            pin_busy: false,
            session_epoch: 0,
            last_activity: now_inst,
            last_lock_check: now_inst,
            last_known_lock_seq,
            tick_deadline: None,
            tick_task: None,
            category: CategoryFilter::All,
            selected_group: None,
            audit_filter: None,
            search_query: String::new(),
            selected_entry_id,
            reveal_password: false,
            reveal_api_token: false,
            reveal_edit_secrets: false,
            active_field,
            modal: ActiveModal::None,
            draft: EditDraft::default(),
            gen_passphrase_mode: false,
            gen_pw_opts,
            gen_phrase_opts: PassphraseOptions::default(),
            gen_preview,
            context_menu: None,
            clipboard_timer: None,
            toast_msg: None,
            now_unix: now_unix_secs(),
            secret_socket_path: secret_sock,
            secret_wake: secret_wake.clone(),
            secret_bridge,
            daemon_external,
            vault_file_stamp: None,
            pin_configured,
            use_pin_unlock,
            pin_draft: SecretString::default(),
            pin_error: None,
            caret_blink: CaretBlinkState::new(),
        };
        view.rebuild_menus();

        // Event-driven wakeup for incoming System Secret Store IPC requests (0 Hz when idle!).
        if let Some(wake) = secret_wake {
            cx.spawn(async move |this, cx| {
                while wake.wait().await {
                    let keep = this.update(cx, |v, cx| v.poll_secret_store(cx)).is_ok();
                    if !keep {
                        break;
                    }
                }
            })
            .detach();
        }

        // Demand-driven background ticker (0 Hz while locked/idle; 1 Hz only when a live
        // TOTP countdown or clipboard auto-clear timer is active; coarse non-repainting check
        // for external/idle auto-lock while unlocked).
        view.ensure_tick_timer(cx);

        // Strictly opt-in deterministic E2E action runner (only when --e2e-actions is passed).
        if let Some(script_path) = e2e_actions_path
            && let Ok(script_text) = read_regular_text_bounded(&script_path, 16 * 1024)
        {
            let steps = parse_e2e_actions(&script_text);
            cx.spawn(async move |this, cx| {
                for step in steps {
                    // Wait for any in-flight async KDF unlock/save to settle before the next step.
                    let mut busy_waited = 0u64;
                    while busy_waited < 15_000 {
                        let busy = this
                            .update(cx, |v, _cx| v.unlock_busy || v.save_busy || v.pin_busy)
                            .unwrap_or(false);
                        if !busy {
                            break;
                        }
                        cx.background_executor()
                            .timer(Duration::from_millis(25))
                            .await;
                        busy_waited += 25;
                    }
                    match step {
                        E2eAction::SleepMs(ms) => {
                            cx.background_executor()
                                .timer(Duration::from_millis(ms))
                                .await;
                        }
                        E2eAction::WaitLocked(timeout_ms) => {
                            let mut waited = 0u64;
                            while waited < timeout_ms {
                                let is_locked = this
                                    .update(cx, |v, _cx| !v.unlocked)
                                    .unwrap_or(true);
                                if is_locked {
                                    break;
                                }
                                cx.background_executor()
                                    .timer(Duration::from_millis(100))
                                    .await;
                                waited += 100;
                            }
                        }
                        other => {
                            if this
                                .update(cx, |v, cx| v.run_e2e_action(other, cx))
                                .is_err()
                            {
                                break;
                            }
                        }
                    }
                }
            })
            .detach();
        }

        view
    }

    fn run_e2e_action(&mut self, action: E2eAction, cx: &mut Context<Self>) {
        match action {
            E2eAction::SleepMs(_) | E2eAction::WaitLocked(_) => {}
            E2eAction::TypeText(txt) => {
                self.insert_into_active_field(&txt);
                if self.active_field == ActiveField::Search {
                    self.ensure_valid_selection();
                }
                cx.notify();
            }
            E2eAction::ClearField => {
                match self.active_field {
                    ActiveField::MasterPassword => self.master_input.clear(),
                    ActiveField::Search => {
                        self.search_query.clear();
                        self.ensure_valid_selection();
                    }
                    ActiveField::EditTitle => self.draft.title.clear(),
                    ActiveField::EditUser => self.draft.username.clear(),
                    ActiveField::EditPassword => self.draft.password.clear(),
                    ActiveField::EditUrl => self.draft.url.clear(),
                    ActiveField::EditTotp => self.draft.totp_uri.clear(),
                    ActiveField::EditApiToken => self.draft.api_token.clear(),
                    ActiveField::EditNotes => self.draft.notes.clear(),
                    ActiveField::QuickPinInput => self.pin_draft.clear(),
                    ActiveField::None => {}
                }
                cx.notify();
            }
            E2eAction::TypeEnv(var) => {
                if let Ok(val) = std::env::var(&var) {
                    let secret = Zeroizing::new(val);
                    self.insert_into_active_field(&secret);
                    cx.notify();
                }
            }
            E2eAction::Key(name) => {
                self.handle_named_key(&name, false, cx);
            }
            E2eAction::Cmd(cmd) => {
                self.dispatch_cmd(cmd, cx);
            }
            E2eAction::Marker(path) => {
                let p = PathBuf::from(&path);
                let allowed = path.starts_with("/tmp/")
                    || path.starts_with("/boot/system/cache/tmp/");
                if allowed
                    && !p
                        .components()
                        .any(|c| matches!(c, std::path::Component::ParentDir))
                {
                    let modal_name = match &self.modal {
                        ActiveModal::None => "none",
                        ActiveModal::Generator => "generator",
                        ActiveModal::Audit => "audit",
                        ActiveModal::EditItem { .. } => "edit_item",
                        ActiveModal::ConfirmPurge { .. } => "confirm_purge",
                        ActiveModal::SetQuickPin => "set_quick_pin",
                    };
                    let entries = self.vault.as_ref().map_or(0, Vault::active_count);
                    let deleted = self.vault.as_ref().map_or(0, Vault::deleted_count);
                    let visible = self.filtered_entries().len();
                    let content = format!(
                        "unlocked={} entries={} deleted={} visible={} modal={} err={}\n",
                        self.unlocked,
                        entries,
                        deleted,
                        visible,
                        modal_name,
                        self.unlock_error.is_some()
                    );
                    let _ = atomic_write_file(&p, content.as_bytes(), 0o600, true);
                }
            }
        }
    }

    fn handle_named_key(&mut self, key: &str, shift: bool, cx: &mut Context<Self>) {
        self.touch_activity();
        let in_modal = self.modal != ActiveModal::None;
        match key {
            "escape" => {
                if self.menu_state.open_menu.is_some() {
                    self.menu_state.close();
                } else if self.context_menu.is_some() {
                    self.context_menu = None;
                } else if in_modal {
                    if !(self.pin_busy && self.modal == ActiveModal::SetQuickPin) {
                        self.close_modal();
                    }
                } else if !self.search_query.is_empty() || self.active_field == ActiveField::Search {
                    self.search_query.clear();
                    self.active_field = ActiveField::None;
                    self.ensure_valid_selection();
                    self.rebuild_menus();
                } else if self.audit_filter.is_some() {
                    self.audit_filter = None;
                    self.ensure_valid_selection();
                    self.rebuild_menus();
                }
                cx.notify();
            }
            "tab" if matches!(self.modal, ActiveModal::EditItem { .. }) => {
                const EDIT_FIELDS: [ActiveField; 7] = [
                    ActiveField::EditTitle,
                    ActiveField::EditUser,
                    ActiveField::EditPassword,
                    ActiveField::EditUrl,
                    ActiveField::EditTotp,
                    ActiveField::EditApiToken,
                    ActiveField::EditNotes,
                ];
                let cur = EDIT_FIELDS
                    .iter()
                    .position(|&f| f == self.active_field)
                    .unwrap_or(0);
                let next = if shift {
                    (cur + EDIT_FIELDS.len() - 1) % EDIT_FIELDS.len()
                } else {
                    (cur + 1) % EDIT_FIELDS.len()
                };
                self.set_active_field(EDIT_FIELDS[next]);
                cx.notify();
            }
            "enter" | "return" => {
                if matches!(self.modal, ActiveModal::ConfirmPurge { .. }) {
                    self.confirm_purge_selected(cx);
                } else {
                    match self.active_field {
                        ActiveField::MasterPassword => self.unlock_vault(cx),
                        ActiveField::QuickPinInput => self.commit_quick_pin(cx),
                        ActiveField::EditTitle
                        | ActiveField::EditUser
                        | ActiveField::EditPassword
                        | ActiveField::EditUrl
                        | ActiveField::EditTotp
                        | ActiveField::EditApiToken => self.commit_edit_draft(cx),
                        ActiveField::EditNotes => {
                            self.insert_into_active_field("\n");
                            cx.notify();
                        }
                        _ => {}
                    }
                }
            }
            "backspace" => {
                self.backspace_active_field();
                if self.active_field == ActiveField::Search {
                    self.ensure_valid_selection();
                    self.rebuild_menus();
                }
                cx.notify();
            }
            "up" | "down"
                if matches!(self.active_field, ActiveField::None | ActiveField::Search)
                    && self.unlocked
                    && !in_modal =>
            {
                let ids: Vec<String> = self
                    .filtered_entries()
                    .into_iter()
                    .map(VaultEntry::id_hex)
                    .collect();
                if !ids.is_empty() {
                    let cur_idx = self
                        .selected_entry_id
                        .as_deref()
                        .and_then(|id| ids.iter().position(|x| x == id))
                        .unwrap_or(0);
                    let next_idx = if key == "down" {
                        (cur_idx + 1).min(ids.len() - 1)
                    } else {
                        cur_idx.saturating_sub(1)
                    };
                    self.selected_entry_id = Some(ids[next_idx].clone());
                    self.reveal_password = false;
                    self.reveal_api_token = false;
                    self.rebuild_menus();
                    cx.notify();
                }
            }
            _ => {}
        }
    }

    fn tr<'a>(&'a self, key: &'a str) -> &'a str {
        self.catalog.tr(key)
    }

    fn tr_fmt(&self, key: &str, replacements: &[(&str, &str)]) -> String {
        self.catalog.tr_fmt(key, replacements)
    }

    fn is_dark(&self) -> bool {
        let bg = self.theme.panel_bg;
        let lum = (((bg >> 16) & 0xff) * 299 + ((bg >> 8) & 0xff) * 587 + (bg & 0xff) * 114) / 1000;
        lum < 128
    }

    fn touch_activity(&mut self) {
        self.last_activity = Instant::now();
    }

    fn show_toast(&mut self, msg: impl Into<String>) {
        self.toast_msg = Some((msg.into(), Instant::now() + Duration::from_secs(3)));
    }

    pub(crate) fn show_unlocked_toolbar_controls(&self) -> bool {
        self.unlocked
    }

    pub(crate) fn unlock_heading(&self) -> &str {
        if self.vault_exists_cached {
            self.tr("Unlock Passwords")
        } else {
            self.tr("Create Vault")
        }
    }

    fn has_live_totp_visible(&self) -> bool {
        self.unlocked
            && self.modal == ActiveModal::None
            && self.current_entry().is_some_and(VaultEntry::has_totp)
    }

    fn next_tick_delay(&self) -> Option<Duration> {
        let mut delay: Option<Duration> = None;
        let mut min_delay = |d: Duration| {
            delay = Some(match delay {
                Some(cur) => cur.min(d),
                None => d,
            });
        };

        if self.has_live_totp_visible() || self.clipboard_timer.is_some() {
            min_delay(Duration::from_secs(1));
        }
        if let Some((_, until)) = &self.toast_msg {
            let rem = until
                .saturating_duration_since(Instant::now())
                .max(Duration::from_millis(50));
            min_delay(rem);
        }
        if self.unlocked && !self.demo_mode {
            min_delay(COARSE_LOCK_CHECK_INTERVAL);
        }
        delay
    }

    fn ensure_tick_timer(&mut self, cx: &mut Context<Self>) {
        let Some(delay) = self.next_tick_delay() else {
            self.tick_deadline = None;
            self.tick_task = None;
            return;
        };
        let desired_deadline = Instant::now() + delay;
        if let Some(armed_deadline) = self.tick_deadline
            && self.tick_task.is_some()
            && armed_deadline <= desired_deadline + Duration::from_millis(25)
        {
            return;
        }
        self.tick_deadline = Some(desired_deadline);
        self.tick_task = Some(cx.spawn(async move |this, cx| {
            cx.background_executor().timer(delay).await;
            let _ = this.update(cx, |v, cx| {
                v.tick_deadline = None;
                v.tick_task = None;
                v.on_tick(cx);
                v.ensure_tick_timer(cx);
            });
        }));
    }

    fn refresh_vault_discovery_cache(&mut self) {
        self.vault_exists_cached = self.vault_path.exists() || self.demo_mode;
        self.discovered_vault_count = discover_kdbx_files(
            self.vault_path
                .parent()
                .unwrap_or_else(|| std::path::Path::new(".")),
        )
        .len()
        .max(1);
    }

    fn close_modal(&mut self) {
        if self.pin_busy && self.modal == ActiveModal::SetQuickPin {
            return;
        }
        self.draft.clear_secrets();
        self.pin_draft.clear();
        self.pin_error = None;
        self.reveal_edit_secrets = false;
        self.modal = ActiveModal::None;
        self.active_field = if self.unlocked {
            ActiveField::None
        } else {
            ActiveField::MasterPassword
        };
    }

    /// Processes periodic timers and returns `true` only when a visible UI value changed
    /// and a repaint (`cx.notify()`) was triggered.
    fn on_tick(&mut self, cx: &mut Context<Self>) -> bool {
        let prev_unix = self.now_unix;
        let mut needs_redraw = false;

        if self.has_live_totp_visible() {
            let now = now_unix_secs();
            if now != prev_unix {
                self.now_unix = now;
                needs_redraw = true;
            }
        }

        // Clear expired toast (do not repaint while toast is unchanged).
        if let Some((_, until)) = &self.toast_msg
            && Instant::now() >= *until
        {
            self.toast_msg = None;
            needs_redraw = true;
        }

        // Auto-clear clipboard if our copied secret hash still matches clipboard text;
        // only repaint when the displayed remaining seconds actually changes.
        if let Some(ref mut ct) = self.clipboard_timer {
            let now = Instant::now();
            if now >= ct.expires_at {
                let hash = ct.secret_hash;
                if let Some(cur) = cx.read_from_clipboard()
                    && let Some(txt) = cur.text()
                    && constant_time_eq_bytes(&secret_sha256(&txt), &hash)
                {
                    cx.write_to_clipboard(ClipboardItem::new_string(String::new()));
                }
                self.clipboard_timer = None;
                needs_redraw = true;
            } else {
                let rem = ct.expires_at.saturating_duration_since(now).as_secs();
                if rem != ct.last_displayed_secs {
                    ct.last_displayed_secs = rem;
                    needs_redraw = true;
                }
            }
        }

        // Enforce auto-lock timeout & external quick-lock signals (Control Center / SpotLight)
        // on a coarse non-repainting cadence instead of reading `lock_state.json` every 1s.
        if self.unlocked
            && !self.demo_mode
            && self.last_lock_check.elapsed() >= COARSE_LOCK_CHECK_INTERVAL
        {
            self.last_lock_check = Instant::now();
            let idle_limit =
                Duration::from_secs(u64::from(self.settings.auto_lock_minutes.max(1)) * 60);
            let ext_lock = LockState::load_from_dir(&self.state_dir);
            let external_requested = !ext_lock.unlocked
                && (ext_lock.lock_seq > self.last_known_lock_seq
                    || (self.last_known_lock_seq == 0 && ext_lock.lock_requested_at > 0));
            if external_requested || self.last_activity.elapsed() >= idle_limit {
                self.last_known_lock_seq = ext_lock.lock_seq;
                self.lock_vault(cx);
                return true;
            }
        }

        if needs_redraw {
            cx.notify();
        }
        needs_redraw
    }

    fn rebuild_menus(&mut self) {
        let unlocked = self.unlocked;
        let has_sel = unlocked && self.current_entry().is_some();
        let has_totp = self.current_entry().is_some_and(VaultEntry::has_totp);
        let has_ssh = self
            .current_entry()
            .is_some_and(|e| !e.ssh_private_key.is_empty());
        let is_del = self.category == CategoryFilter::RecentlyDeleted;

        let file_items = vec![
            (
                MenuItem::action(self.tr("New Item…"))
                    .with_shortcut("Alt+N")
                    .with_enabled(unlocked),
                Some(PwCmd::NewItem),
            ),
            (
                MenuItem::action(self.tr("Save Vault"))
                    .with_shortcut("Alt+S")
                    .with_enabled(unlocked && !self.demo_mode),
                Some(PwCmd::SaveVault),
            ),
            (
                MenuItem::action(self.tr("Export SSH Key…")).with_enabled(has_ssh),
                Some(PwCmd::ExportSsh),
            ),
            (MenuItem::Separator, None),
            (
                MenuItem::action(self.tr("Lock Vault"))
                    .with_shortcut("Alt+L")
                    .with_enabled(unlocked),
                Some(PwCmd::LockVault),
            ),
            (
                MenuItem::action(self.tr("Quit")).with_shortcut("Alt+Q"),
                Some(PwCmd::Quit),
            ),
        ];

        let edit_items = vec![
            (
                MenuItem::action(self.tr("Copy Username")).with_enabled(has_sel),
                Some(PwCmd::CopyUser),
            ),
            (
                MenuItem::action(self.tr("Copy Password"))
                    .with_shortcut("Alt+C")
                    .with_enabled(has_sel),
                Some(PwCmd::CopyPass),
            ),
            (
                MenuItem::action(self.tr("Copy Verification Code"))
                    .with_shortcut("Alt+T")
                    .with_enabled(has_totp),
                Some(PwCmd::CopyTotp),
            ),
            (MenuItem::Separator, None),
            (
                MenuItem::action(self.tr("Edit Item…"))
                    .with_shortcut("Alt+E")
                    .with_enabled(has_sel),
                Some(PwCmd::EditSelected),
            ),
            (
                MenuItem::action(if is_del {
                    self.tr("Restore Item")
                } else {
                    self.tr("Delete Item")
                })
                .with_enabled(has_sel),
                Some(PwCmd::DeleteOrRestore),
            ),
        ];

        let vault_items = vec![
            (
                MenuItem::action(self.tr("Password Generator…"))
                    .with_shortcut("Alt+G")
                    .with_enabled(unlocked),
                Some(PwCmd::OpenGenerator),
            ),
            (
                MenuItem::action(self.tr("Security Audit…")).with_enabled(unlocked),
                Some(PwCmd::OpenAudit),
            ),
            (MenuItem::Separator, None),
            (
                MenuItem::action(self.tr("Set Quick PIN…"))
                    .with_enabled(unlocked && !self.demo_mode),
                Some(PwCmd::SetQuickPin),
            ),
            (
                MenuItem::action(self.tr("Remove Quick PIN"))
                    .with_enabled(unlocked && !self.demo_mode && self.pin_configured),
                Some(PwCmd::RemoveQuickPin),
            ),
            (MenuItem::Separator, None),
            (
                MenuItem::action(self.tr("Lock Vault"))
                    .with_shortcut("Alt+L")
                    .with_enabled(unlocked),
                Some(PwCmd::LockVault),
            ),
        ];

        let view_items = vec![
            (
                MenuItem::action(self.tr("All")).with_shortcut("Alt+1"),
                Some(PwCmd::FilterAll),
            ),
            (
                MenuItem::action(self.tr("2FA Codes")).with_shortcut("Alt+2"),
                Some(PwCmd::FilterTotp),
            ),
            (
                MenuItem::action(self.tr("SSH Keys")).with_shortcut("Alt+3"),
                Some(PwCmd::FilterSsh),
            ),
            (
                MenuItem::action(self.tr("API Tokens")).with_shortcut("Alt+4"),
                Some(PwCmd::FilterApi),
            ),
            (MenuItem::Separator, None),
            (
                MenuItem::action(self.tr("Recently Deleted")),
                Some(PwCmd::FilterDeleted),
            ),
        ];

        let groups = [
            (self.tr("File"), file_items),
            (self.tr("Edit"), edit_items),
            (self.tr("Vault"), vault_items),
            (self.tr("View"), view_items),
        ];
        let mut menus = Vec::with_capacity(groups.len());
        let mut cmds = Vec::with_capacity(groups.len());
        for (title, pairs) in groups {
            let (items, c): (Vec<_>, Vec<_>) = pairs.into_iter().unzip();
            menus.push(TopMenu::new(title, items));
            cmds.push(c);
        }
        let prev_open = self.menu_state.open_menu;
        self.menu_state = MenuBarState::new(menus);
        self.menu_state.open_menu = prev_open;
        self.menu_commands = cmds;
    }

    fn current_entry(&self) -> Option<&VaultEntry> {
        let vault = self.vault.as_ref()?;
        let id = self.selected_entry_id.as_deref()?;
        vault.find_by_id(id)
    }

    fn filtered_entries(&self) -> Vec<&VaultEntry> {
        let Some(vault) = self.vault.as_ref() else {
            return Vec::new();
        };
        let audit_ids: Option<Vec<String>> = self.audit_filter.map(|af| {
            let report = vault.audit();
            match af {
                AuditFilter::Weak => report.weak_entry_ids,
                AuditFilter::Reused => report.reused_entry_ids,
                AuditFilter::MissingTotp => report.missing_totp_ids,
            }
        });
        vault
            .entries
            .iter()
            .filter(|e| {
                if let Some(ref ids) = audit_ids {
                    let id = e.id_hex();
                    if !ids.iter().any(|x| x == &id) {
                        return false;
                    }
                }
                e.matches_filter(
                    self.category,
                    self.selected_group.as_deref(),
                    &self.search_query,
                )
            })
            .collect()
    }

    fn ensure_valid_selection(&mut self) {
        let visible_ids: Vec<String> = self
            .filtered_entries()
            .into_iter()
            .map(VaultEntry::id_hex)
            .collect();
        if let Some(ref cur) = self.selected_entry_id
            && visible_ids.iter().any(|id| id == cur)
        {
            return;
        }
        self.selected_entry_id = visible_ids.into_iter().next();
        self.reveal_password = false;
        self.reveal_api_token = false;
    }

    fn copy_secret(&mut self, value: &str, sensitive: bool, cx: &mut Context<Self>) {
        if value.is_empty() {
            return;
        }
        self.touch_activity();
        cx.write_to_clipboard(ClipboardItem::new_string(value.to_string()));
        if sensitive {
            let clear_secs = u64::from(self.settings.clipboard_clear_secs.max(5));
            self.clipboard_timer = Some(ClipboardTimer {
                secret_hash: secret_sha256(value),
                expires_at: Instant::now() + Duration::from_secs(clear_secs),
                last_displayed_secs: clear_secs,
            });
        }
        self.show_toast(self.tr("Copied!").to_string());
        self.ensure_tick_timer(cx);
        cx.notify();
    }

    fn unlock_vault(&mut self, cx: &mut Context<Self>) {
        if self.unlock_busy {
            return;
        }
        self.touch_activity();
        self.unlock_error = None;

        if self.demo_mode {
            let v = Vault::build_demo_vault();
            let first = v.entries.iter().find(|e| !e.deleted).map(VaultEntry::id_hex);
            // Demo mode never overwrites real user lock_state.json
            self.session_epoch = self.session_epoch.wrapping_add(1);
            self.vault = Some(v);
            self.unlocked = true;
            self.selected_entry_id = first;
            self.master_input.clear();
            self.active_field = ActiveField::None;
            self.now_unix = now_unix_secs();
            self.rebuild_menus();
            self.ensure_tick_timer(cx);
            cx.notify();
            return;
        }

        if self.master_input.is_empty() {
            self.unlock_error = Some(self.tr("Master password cannot be empty.").to_string());
            cx.notify();
            return;
        }

        // Enter busy state, disarm caret blink, and offload Argon2id KDF + disk I/O
        // to the background executor so the UI stays responsive and never double-submits.
        self.unlock_busy = true;
        self.caret_blink.disarm();
        cx.notify();

        let vault_path = self.vault_path.clone();
        let state_dir = self.state_dir.clone();
        let input = self.master_input.clone();
        let use_pin = self.use_pin_unlock && self.pin_configured;
        let epoch = self.session_epoch;

        cx.spawn(async move |this, cx| {
            let result = cx
                .background_executor()
                .spawn(async move {
                    let vault_exists = vault_path.exists();
                    let expected_vname = vault_path
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or("Personal");
                    let mut input = input;
                    let mut pw = if use_pin && vault_exists {
                        match verify_and_unwrap_pin(
                            &state_dir,
                            input.expose(),
                            Some(expected_vname),
                        ) {
                            Ok(unwrapped) => {
                                input.clear();
                                unwrapped
                            }
                            Err(err) => {
                                input.clear();
                                let pin_still_configured =
                                    quick_pin_status(&state_dir).configured;
                                return Err((err, true, pin_still_configured));
                            }
                        }
                    } else {
                        input
                    };

                    // Always load if the vault file already exists; never silently overwrite!
                    let loaded = if vault_exists {
                        load_vault_file(&vault_path, &pw)
                    } else {
                        let name = vault_path
                            .file_stem()
                            .and_then(|s| s.to_str())
                            .unwrap_or("Personal")
                            .to_string();
                        let mut v = Vault::new(name);
                        v.path = Some(vault_path.clone());
                        save_vault_file(&vault_path, &v, &pw, KdbxSaveOptions::default())
                            .map(|()| v)
                    };

                    match loaded {
                        Ok(v) => {
                            let stamp = kdbx_file_stamp(&vault_path);
                            Ok((v, pw, stamp))
                        }
                        Err(err) => {
                            pw.clear();
                            let pin_still_configured = quick_pin_status(&state_dir).configured;
                            Err((err, false, pin_still_configured))
                        }
                    }
                })
                .await;

            let _ = this.update(cx, |v, cx| {
                v.unlock_busy = false;
                if v.session_epoch != epoch {
                    if let Ok((mut vault, mut pw, _)) = result {
                        vault.zeroize_all();
                        pw.clear();
                    }
                    cx.notify();
                    return;
                }
                match result {
                    Ok((vault, pw, stamp)) => {
                        v.session_epoch = v.session_epoch.wrapping_add(1);
                        let first = vault
                            .entries
                            .iter()
                            .find(|e| !e.deleted)
                            .map(VaultEntry::id_hex);
                        // Commit external lock_state & daemon unlock side effects only AFTER
                        // confirming session_epoch still matches.
                        let _ = LockState::mark_unlocked(
                            &v.state_dir,
                            &vault.name,
                            vault.active_count(),
                        );
                        v.last_known_lock_seq = LockState::load_from_dir(&v.state_dir).lock_seq;
                        if v.daemon_external {
                            let daemon_sock = v.secret_socket_path.clone();
                            let mut daemon_pw = pw.clone();
                            cx.background_executor()
                                .spawn(async move {
                                    let _ = send_secret_request(
                                        &daemon_sock,
                                        &SecretRequest::Unlock {
                                            password: daemon_pw.clone(),
                                        },
                                    );
                                    daemon_pw.clear();
                                })
                                .detach();
                        }
                        v.last_lock_check = Instant::now();
                        v.vault = Some(vault);
                        v.vault_file_stamp = stamp;
                        v.master_password = Some(pw);
                        v.master_input.clear();
                        v.unlocked = true;
                        v.selected_entry_id = first;
                        v.active_field = ActiveField::None;
                        v.now_unix = now_unix_secs();
                        v.refresh_vault_discovery_cache();
                        v.rebuild_menus();
                        v.ensure_tick_timer(cx);
                    }
                    Err((err, from_pin, pin_still_configured)) => {
                        if from_pin {
                            v.master_input.clear();
                            v.pin_configured = pin_still_configured;
                            if !v.pin_configured {
                                v.use_pin_unlock = false;
                            }
                        }
                        v.unlock_error = Some(err);
                        v.set_active_field(ActiveField::MasterPassword);
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn lock_vault(&mut self, cx: &mut Context<Self>) {
        self.session_epoch = self.session_epoch.wrapping_add(1);
        self.save_pending = false;
        self.save_notify_pending = false;
        self.pin_busy = false;
        if let Some(mut v) = self.vault.take() {
            v.zeroize_all();
        }
        if let Some(mut mp) = self.master_password.take() {
            mp.clear();
        }
        self.master_input.clear();
        self.vault_file_stamp = None;
        self.pin_draft.clear();
        self.pin_error = None;
        self.draft.clear_secrets();
        self.gen_preview.clear();
        self.unlocked = false;
        self.selected_entry_id = None;
        self.audit_filter = None;
        self.reveal_password = false;
        self.reveal_api_token = false;
        self.reveal_edit_secrets = false;
        self.modal = ActiveModal::None;
        self.context_menu = None;
        self.set_active_field(ActiveField::MasterPassword);
        if let Some(ref ct) = self.clipboard_timer
            && let Some(cur) = cx.read_from_clipboard()
            && let Some(txt) = cur.text()
            && constant_time_eq_bytes(&secret_sha256(&txt), &ct.secret_hash)
        {
            cx.write_to_clipboard(ClipboardItem::new_string(String::new()));
        }
        self.clipboard_timer = None;
        if !self.demo_mode {
            let _ = LockState::request_lock(&self.state_dir);
            if self.daemon_external {
                let _ = send_secret_request(&self.secret_socket_path, &SecretRequest::Lock);
            }
            self.last_known_lock_seq = LockState::load_from_dir(&self.state_dir).lock_seq;
            self.pin_configured = quick_pin_status(&self.state_dir).configured;
            self.use_pin_unlock = self.pin_configured && self.vault_exists_cached;
        }
        self.refresh_vault_discovery_cache();
        self.rebuild_menus();
        self.ensure_tick_timer(cx);
        cx.notify();
    }

    fn poll_secret_store(&mut self, cx: &mut Context<Self>) {
        let mut drained = Vec::new();
        if let Some(ref bridge) = self.secret_bridge {
            while let Some(item) = bridge.try_recv() {
                drained.push(item);
            }
        }
        if drained.is_empty() {
            return;
        }
        let mut any_mutated = false;
        for (req, reply_tx) in drained {
            let vname = self.settings.active_vault_name.clone();
            let (resp, mutated) =
                handle_vault_secret_request(self.vault.as_mut(), &vname, req);
            if mutated {
                any_mutated = true;
            }
            let _ = reply_tx.send(resp);
        }
        if any_mutated {
            self.persist_vault_if_writable(false, cx);
            self.rebuild_menus();
            cx.notify();
        }
    }

    fn persist_vault_if_writable(&mut self, notify_on_success: bool, cx: &mut Context<Self>) {
        if self.demo_mode {
            return;
        }
        if self.save_busy {
            self.save_pending = true;
            if notify_on_success {
                self.save_notify_pending = true;
            }
            return;
        }
        let Some(pw) = self.master_password.clone() else {
            return;
        };
        let Some(vault_snapshot) = self.vault.clone() else {
            return;
        };
        let path = vault_snapshot
            .path
            .clone()
            .unwrap_or_else(|| self.vault_path.clone());
        let expected_stamp = self.vault_file_stamp;
        let state_dir = self.state_dir.clone();
        let epoch = self.session_epoch;

        self.save_busy = true;
        cx.notify();

        cx.spawn(async move |this, cx| {
            let result = cx
                .background_executor()
                .spawn(async move {
                    let mut vault_snapshot = vault_snapshot;
                    let mut pw = pw;
                    let mut merged_app_entries: Vec<VaultEntry> = Vec::new();
                    // If renku-secretsd updated the KDBX 4 file externally (e.g. Calendar refreshed
                    // an OAuth token), merge newer RenkuOS Apps entries from disk before saving.
                    let disk_stamp = kdbx_file_stamp(&path);
                    if disk_stamp.is_some()
                        && disk_stamp != expected_stamp
                        && let Ok(mut disk_vault) = load_vault_file(&path, &pw)
                    {
                        for disk_entry in disk_vault.entries.iter().filter(|e| {
                            !e.deleted && e.vault_group == APP_GROUP_NAME
                        }) {
                            let tag = disk_entry.notes.lines().next();
                            if let Some(existing) = vault_snapshot.entries.iter_mut().find(|e| {
                                !e.deleted
                                    && e.vault_group == APP_GROUP_NAME
                                    && tag.is_some()
                                    && e.notes.lines().next() == tag
                            }) {
                                if disk_entry.modified_unix > existing.modified_unix {
                                    *existing = disk_entry.clone();
                                    merged_app_entries.push(disk_entry.clone());
                                }
                            } else {
                                vault_snapshot.ensure_group(APP_GROUP_NAME);
                                vault_snapshot.add_entry(disk_entry.clone());
                                merged_app_entries.push(disk_entry.clone());
                            }
                        }
                        disk_vault.zeroize_all();
                    }

                    // Preserve loaded KDF parameters so saving never downgrades a stronger vault.
                    let opts = vault_snapshot.save_options.unwrap_or_default();
                    let save_res = save_vault_file(&path, &vault_snapshot, &pw, opts);
                    let out = match save_res {
                        Ok(()) => {
                            let new_stamp = kdbx_file_stamp(&path);
                            let _ = LockState::mark_unlocked(
                                &state_dir,
                                &vault_snapshot.name,
                                vault_snapshot.active_count(),
                            );
                            Ok((new_stamp, merged_app_entries))
                        }
                        Err(err) => {
                            for e in &mut merged_app_entries {
                                e.zeroize_secrets();
                            }
                            Err(err)
                        }
                    };
                    vault_snapshot.zeroize_all();
                    pw.clear();
                    out
                })
                .await;

            let _ = this.update(cx, |v, cx| {
                v.save_busy = false;
                if v.session_epoch != epoch || !v.unlocked {
                    if let Ok((_, mut entries)) = result {
                        for e in &mut entries {
                            e.zeroize_secrets();
                        }
                    }
                    cx.notify();
                    return;
                }
                match result {
                    Ok((new_stamp, merged_entries)) => {
                        v.vault_file_stamp = new_stamp;
                        if let Some(local_vault) = v.vault.as_mut() {
                            for disk_entry in merged_entries {
                                let tag = disk_entry.notes.lines().next();
                                if let Some(existing) =
                                    local_vault.entries.iter_mut().find(|e| {
                                        !e.deleted
                                            && e.vault_group == APP_GROUP_NAME
                                            && tag.is_some()
                                            && e.notes.lines().next() == tag
                                    })
                                {
                                    if disk_entry.modified_unix > existing.modified_unix {
                                        *existing = disk_entry;
                                    }
                                } else {
                                    local_vault.ensure_group(APP_GROUP_NAME);
                                    local_vault.add_entry(disk_entry);
                                }
                            }
                        }
                        if notify_on_success {
                            let msg = v.tr("Vault saved.").to_string();
                            v.show_toast(msg);
                        }
                    }
                    Err(err) => {
                        let msg = v.tr_fmt("Save error: {err}", &[("{err}", &err)]);
                        v.show_toast(msg);
                    }
                }
                if v.save_pending {
                    let notify_next = v.save_notify_pending;
                    v.save_pending = false;
                    v.save_notify_pending = false;
                    v.persist_vault_if_writable(notify_next, cx);
                }
                v.ensure_tick_timer(cx);
                cx.notify();
            });
        })
        .detach();
    }

    fn open_new_item_modal(&mut self, cx: &mut Context<Self>) {
        if !self.unlocked {
            return;
        }
        self.touch_activity();
        self.draft = EditDraft {
            vault_group: self
                .selected_group
                .clone()
                .unwrap_or_else(|| "Personal".to_string()),
            password: generate_password(&self.gen_pw_opts).unwrap_or_default(),
            kind: match self.category {
                CategoryFilter::SshKeys => EntryKind::SshKey,
                CategoryFilter::ApiTokens => EntryKind::ApiToken,
                _ => EntryKind::Login,
            },
            ..EditDraft::default()
        };
        self.modal = ActiveModal::EditItem { editing_id: None };
        self.set_active_field(ActiveField::EditTitle);
        self.context_menu = None;
        cx.notify();
    }

    fn open_edit_item_modal(&mut self, cx: &mut Context<Self>) {
        let Some(entry) = self.current_entry().cloned() else {
            return;
        };
        self.touch_activity();
        self.draft = EditDraft {
            title: entry.title.clone(),
            username: entry.username.clone(),
            password: entry.password.clone(),
            url: entry.url.clone(),
            totp_uri: entry.totp_uri.clone(),
            api_token: entry.api_token.clone(),
            ssh_key_name: entry.ssh_key_name.clone(),
            ssh_public_key: entry.ssh_public_key.clone(),
            ssh_private_key: entry.ssh_private_key.clone(),
            ssh_fingerprint: entry.ssh_fingerprint.clone(),
            notes: entry.notes.clone(),
            vault_group: entry.vault_group.clone(),
            kind: entry.kind,
        };
        self.modal = ActiveModal::EditItem {
            editing_id: Some(entry.id_hex()),
        };
        self.set_active_field(ActiveField::EditTitle);
        self.context_menu = None;
        cx.notify();
    }

    fn apply_draft_to_entry(draft: &EditDraft, title: String, totp_clean: SecretString, e: &mut VaultEntry) {
        e.title = title;
        e.username = draft.username.trim().to_string();
        e.password = draft.password.clone();
        e.url = draft.url.trim().to_string();
        e.totp_uri = totp_clean;
        e.api_token = draft.api_token.clone();
        e.ssh_key_name = draft.ssh_key_name.clone();
        e.ssh_public_key = draft.ssh_public_key.clone();
        e.ssh_private_key = draft.ssh_private_key.clone();
        e.ssh_fingerprint = draft.ssh_fingerprint.clone();
        e.notes = draft.notes.clone();
        e.vault_group = if draft.vault_group.trim().is_empty() {
            "Personal".to_string()
        } else {
            draft.vault_group.trim().to_string()
        };
        e.kind = draft.kind;
        e.modified_unix = now_unix_secs();
    }

    fn commit_edit_draft(&mut self, cx: &mut Context<Self>) {
        let ActiveModal::EditItem { editing_id } = self.modal.clone() else {
            return;
        };
        let title = self.draft.title.trim().to_string();
        if title.is_empty() {
            let msg = self.tr("Title is required.").to_string();
            self.show_toast(msg);
            cx.notify();
            return;
        }
        let totp_clean = if self.draft.totp_uri.is_empty() {
            SecretString::default()
        } else {
            match TotpConfig::parse(self.draft.totp_uri.expose()) {
                Ok(cfg) => cfg.to_otpauth_uri(),
                Err(err) => {
                    let msg = self.tr_fmt("Invalid TOTP: {err}", &[("{err}", &err)]);
                    self.show_toast(msg);
                    cx.notify();
                    return;
                }
            }
        };

        let mut new_sel_id: Option<String> = None;
        if let Some(vault) = self.vault.as_mut() {
            if let Some(id) = editing_id {
                if let Some(e) = vault.find_by_id_mut(&id) {
                    Self::apply_draft_to_entry(&self.draft, title, totp_clean, e);
                    new_sel_id = Some(id);
                }
            } else if let Ok(mut e) = VaultEntry::new(&title) {
                Self::apply_draft_to_entry(&self.draft, title, totp_clean, &mut e);
                new_sel_id = Some(e.id_hex());
                vault.add_entry(e);
            }
        }
        if let Some(id) = new_sel_id {
            self.selected_entry_id = Some(id);
        }
        self.close_modal();
        self.persist_vault_if_writable(false, cx);
        self.rebuild_menus();
        self.ensure_tick_timer(cx);
        cx.notify();
    }

    fn export_selected_ssh_key(&mut self, cx: &mut Context<Self>) {
        let Some((name, pair)) = self.current_entry().and_then(|entry| {
            if entry.ssh_private_key.is_empty() || entry.ssh_public_key.is_empty() {
                return None;
            }
            let name = if entry.ssh_key_name.is_empty() {
                "id_ed25519_renku".to_string()
            } else {
                entry.ssh_key_name.trim_end_matches(".pub").to_string()
            };
            Some((
                name,
                SshKeyPair {
                    comment: entry.username.clone(),
                    public_key_openssh: entry.ssh_public_key.clone(),
                    private_key_pem: entry.ssh_private_key.clone(),
                    fingerprint_sha256: entry.ssh_fingerprint.clone(),
                },
            ))
        }) else {
            return;
        };
        let home = std::env::var("HOME")
            .ok()
            .filter(|h| !h.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/boot/home"));
        let ssh_dir = home.join(".ssh");
        match export_keypair_to_ssh_dir(&ssh_dir, &name, &pair) {
            Ok(_) => self.show_toast(self.tr("Exported to ~/.ssh").to_string()),
            Err(err) => {
                let msg = self.tr_fmt("SSH export error: {err}", &[("{err}", &err)]);
                self.show_toast(msg);
            }
        }
        cx.notify();
    }

    fn dispatch_cmd(&mut self, cmd: PwCmd, cx: &mut Context<Self>) {
        self.menu_state.close();
        self.context_menu = None;
        self.touch_activity();
        match cmd {
            PwCmd::NewItem => self.open_new_item_modal(cx),
            PwCmd::SaveVault => {
                self.persist_vault_if_writable(true, cx);
                cx.notify();
            }
            PwCmd::ExportSsh => self.export_selected_ssh_key(cx),
            PwCmd::LockVault => self.lock_vault(cx),
            PwCmd::Quit => {
                if !self.daemon_external {
                    self.lock_vault(cx);
                }
                cx.quit();
            }
            PwCmd::CopyUser => {
                if let Some(u) = self.current_entry().map(|e| e.username.clone()) {
                    self.copy_secret(&u, false, cx);
                }
            }
            PwCmd::CopyPass => {
                if let Some(p) = self.current_entry().map(|e| e.password.clone()) {
                    self.copy_secret(p.expose(), true, cx);
                }
            }
            PwCmd::CopyTotp => {
                self.now_unix = now_unix_secs();
                if let Some(code) = self
                    .current_entry()
                    .and_then(VaultEntry::parsed_totp)
                    .and_then(|c| c.generate_at(self.now_unix).ok())
                {
                    let raw = Zeroizing::new(code.raw);
                    self.copy_secret(&raw, true, cx);
                }
            }
            PwCmd::CopyUrl => {
                if let Some(u) = self.current_entry().map(|e| e.url.clone()) {
                    self.copy_secret(&u, false, cx);
                }
            }
            PwCmd::CopyApiToken => {
                if let Some(tok) = self.current_entry().map(|e| e.api_token.clone()) {
                    self.copy_secret(tok.expose(), true, cx);
                }
            }
            PwCmd::CopySshPub => {
                if let Some(s) = self.current_entry().map(|e| {
                    if !e.ssh_public_key.is_empty() {
                        e.ssh_public_key.clone()
                    } else {
                        e.ssh_key_name.clone()
                    }
                }) {
                    self.copy_secret(&s, false, cx);
                }
            }
            PwCmd::EditSelected => self.open_edit_item_modal(cx),
            PwCmd::DeleteOrRestore => {
                if let Some(id) = self.selected_entry_id.clone() {
                    let is_del = self.category == CategoryFilter::RecentlyDeleted;
                    if let Some(vault) = self.vault.as_mut() {
                        if is_del {
                            vault.restore(&id);
                        } else {
                            vault.soft_delete(&id);
                        }
                    }
                    self.persist_vault_if_writable(false, cx);
                    self.ensure_valid_selection();
                    self.rebuild_menus();
                    self.ensure_tick_timer(cx);
                    cx.notify();
                }
            }
            PwCmd::PurgeSelected => {
                if let Some(id) = self.selected_entry_id.clone()
                    && let Some(title) = self
                        .vault
                        .as_ref()
                        .and_then(|v| v.find_by_id(&id))
                        .filter(|e| e.deleted)
                        .map(|e| e.title.clone())
                {
                    self.modal = ActiveModal::ConfirmPurge {
                        entry_id: id,
                        title,
                    };
                    self.active_field = ActiveField::None;
                    cx.notify();
                }
            }
            PwCmd::OpenAudit => {
                if self.unlocked {
                    self.modal = ActiveModal::Audit;
                    cx.notify();
                }
            }
            PwCmd::OpenGenerator => {
                if self.unlocked {
                    self.regenerate_preview();
                    self.modal = ActiveModal::Generator;
                    cx.notify();
                }
            }
            PwCmd::SetQuickPin => {
                if self.unlocked && !self.demo_mode && !self.pin_busy {
                    self.pin_draft.clear();
                    self.pin_error = None;
                    self.modal = ActiveModal::SetQuickPin;
                    self.set_active_field(ActiveField::QuickPinInput);
                    cx.notify();
                }
            }
            PwCmd::RemoveQuickPin => {
                if self.unlocked && !self.demo_mode {
                    remove_quick_pin(&self.state_dir);
                    self.pin_configured = false;
                    self.use_pin_unlock = false;
                    let msg = self.tr("Quick PIN removed.").to_string();
                    self.show_toast(msg);
                    self.rebuild_menus();
                    cx.notify();
                }
            }
            PwCmd::FilterAll => self.set_category(CategoryFilter::All, cx),
            PwCmd::FilterTotp => self.set_category(CategoryFilter::Totp, cx),
            PwCmd::FilterSsh => self.set_category(CategoryFilter::SshKeys, cx),
            PwCmd::FilterApi => self.set_category(CategoryFilter::ApiTokens, cx),
            PwCmd::FilterDeleted => self.set_category(CategoryFilter::RecentlyDeleted, cx),
        }
    }

    fn confirm_purge_selected(&mut self, cx: &mut Context<Self>) {
        let ActiveModal::ConfirmPurge { entry_id, .. } = self.modal.clone() else {
            return;
        };
        if let Some(vault) = self.vault.as_mut() {
            if let Some(e) = vault.find_by_id_mut(&entry_id) {
                e.zeroize_secrets();
            }
            vault.purge_deleted(&entry_id);
        }
        self.close_modal();
        self.persist_vault_if_writable(false, cx);
        self.ensure_valid_selection();
        self.rebuild_menus();
        self.ensure_tick_timer(cx);
        cx.notify();
    }

    fn commit_quick_pin(&mut self, cx: &mut Context<Self>) {
        if self.pin_busy {
            return;
        }
        if let Err(err) = validate_pin_format(self.pin_draft.expose()) {
            self.pin_error = Some(err);
            cx.notify();
            return;
        }
        let Some(mp) = self.master_password.clone() else {
            self.pin_error = Some(self.tr("Master password cannot be empty.").to_string());
            cx.notify();
            return;
        };
        let vname = self
            .vault
            .as_ref()
            .map_or_else(|| self.settings.active_vault_name.clone(), |v| v.name.clone());
        let state_dir = self.state_dir.clone();
        let pin = self.pin_draft.clone();
        let epoch = self.session_epoch;

        self.pin_busy = true;
        self.pin_error = None;
        self.caret_blink.disarm();
        cx.notify();

        cx.spawn(async move |this, cx| {
            let res = cx
                .background_executor()
                .spawn(async move {
                    let mut pin = pin;
                    let mut mp = mp;
                    let out = save_quick_pin(
                        &state_dir,
                        &vname,
                        pin.expose(),
                        &mp,
                        PinWrapParams::default(),
                    );
                    pin.clear();
                    mp.clear();
                    out
                })
                .await;

            let _ = this.update(cx, |v, cx| {
                v.pin_busy = false;
                if v.session_epoch != epoch || !v.unlocked {
                    cx.notify();
                    return;
                }
                match res {
                    Ok(()) => {
                        v.pin_configured = true;
                        v.close_modal();
                        let msg = v.tr("Quick PIN saved.").to_string();
                        v.show_toast(msg);
                        v.rebuild_menus();
                        v.ensure_tick_timer(cx);
                    }
                    Err(err) => {
                        v.pin_error = Some(err);
                        v.set_active_field(ActiveField::QuickPinInput);
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn apply_audit_filter(&mut self, filter: AuditFilter, cx: &mut Context<Self>) {
        self.category = CategoryFilter::All;
        self.selected_group = None;
        self.search_query.clear();
        self.audit_filter = Some(filter);
        self.close_modal();
        self.ensure_valid_selection();
        self.rebuild_menus();
        cx.notify();
    }

    fn edit_modal_title(&self, editing_id: Option<&str>) -> String {
        if editing_id.is_some() {
            self.tr("Edit Item…").trim_end_matches('…').to_string()
        } else {
            self.tr("New Item…").trim_end_matches('…').to_string()
        }
    }

    fn set_category(&mut self, cat: CategoryFilter, cx: &mut Context<Self>) {
        self.category = cat;
        self.audit_filter = None;
        if cat == CategoryFilter::RecentlyDeleted {
            self.selected_group = None;
        }
        self.ensure_valid_selection();
        self.rebuild_menus();
        cx.notify();
    }

    fn regenerate_preview(&mut self) {
        let next = if self.gen_passphrase_mode {
            generate_passphrase(&self.gen_phrase_opts)
        } else {
            generate_password(&self.gen_pw_opts)
        };
        if let Ok(pw) = next {
            self.gen_preview = pw;
        }
    }

    fn handle_key_down(&mut self, event: &KeyDownEvent, _window: &mut Window, cx: &mut Context<Self>) {
        self.touch_activity();
        let mods = &event.keystroke.modifiers;
        // On Haiku, B_COMMAND_KEY (Alt) sets `platform = true`, while B_OPTION_KEY
        // (AltGr, needed on AZERTY for @#{}[]~|\€) sets `alt = true, platform = false`.
        #[cfg(target_os = "haiku")]
        let cmd_mod = mods.platform || mods.control;
        #[cfg(not(target_os = "haiku"))]
        let cmd_mod = mods.alt || mods.control || mods.platform;
        let key = event.keystroke.key.as_str();
        let in_modal = self.modal != ActiveModal::None;

        if key == "escape" {
            self.handle_named_key("escape", false, cx);
            return;
        }

        if cmd_mod {
            let nav_ready = self.unlocked && !in_modal && self.active_field == ActiveField::None;
            match key {
                "q" => self.dispatch_cmd(PwCmd::Quit, cx),
                "l" if self.unlocked => self.dispatch_cmd(PwCmd::LockVault, cx),
                "v" => {
                    if let Some(item) = cx.read_from_clipboard()
                        && let Some(text) = item.text()
                    {
                        let zero_text = Zeroizing::new(text);
                        self.insert_into_active_field(&zero_text);
                        if self.active_field == ActiveField::Search {
                            self.ensure_valid_selection();
                            self.rebuild_menus();
                        }
                        cx.notify();
                    }
                }
                "n" if nav_ready => self.dispatch_cmd(PwCmd::NewItem, cx),
                "g" if nav_ready => self.dispatch_cmd(PwCmd::OpenGenerator, cx),
                "s" if nav_ready => self.dispatch_cmd(PwCmd::SaveVault, cx),
                "e" if nav_ready => self.dispatch_cmd(PwCmd::EditSelected, cx),
                "c" if nav_ready => self.dispatch_cmd(PwCmd::CopyPass, cx),
                "t" if nav_ready => self.dispatch_cmd(PwCmd::CopyTotp, cx),
                "f" if self.unlocked && !in_modal => {
                    self.set_active_field(ActiveField::Search);
                    cx.notify();
                }
                "1" if nav_ready => self.dispatch_cmd(PwCmd::FilterAll, cx),
                "2" if nav_ready => self.dispatch_cmd(PwCmd::FilterTotp, cx),
                "3" if nav_ready => self.dispatch_cmd(PwCmd::FilterSsh, cx),
                "4" if nav_ready => self.dispatch_cmd(PwCmd::FilterApi, cx),
                _ => {}
            }
            // Never allow command chords to fall through and bleed characters into inputs!
            return;
        }

        if matches!(key, "tab" | "enter" | "return" | "backspace" | "up" | "down") {
            self.handle_named_key(key, mods.shift, cx);
            return;
        }

        if !mods.control
            && !mods.platform
            && let Some(ch) = event.keystroke.key_char.as_deref()
            && !ch.is_empty()
            && !ch.chars().any(char::is_control)
        {
            self.insert_into_active_field(ch);
            if self.active_field == ActiveField::Search {
                self.ensure_valid_selection();
            }
            cx.notify();
        }
    }

    fn set_active_field(&mut self, field: ActiveField) {
        self.active_field = field;
        self.caret_blink.reset();
    }

    fn has_active_text_input(&self) -> bool {
        if !self.unlocked {
            !self.unlock_busy && self.active_field == ActiveField::MasterPassword
        } else {
            match self.modal {
                ActiveModal::SetQuickPin => {
                    !self.pin_busy && self.active_field == ActiveField::QuickPinInput
                }
                ActiveModal::EditItem { .. } => matches!(
                    self.active_field,
                    ActiveField::EditTitle
                        | ActiveField::EditUser
                        | ActiveField::EditPassword
                        | ActiveField::EditUrl
                        | ActiveField::EditTotp
                        | ActiveField::EditApiToken
                        | ActiveField::EditNotes
                ),
                ActiveModal::None => self.active_field == ActiveField::Search,
                ActiveModal::Generator
                | ActiveModal::Audit
                | ActiveModal::ConfirmPurge { .. } => false,
            }
        }
    }

    fn insert_into_active_field(&mut self, text: &str) {
        if (self.active_field == ActiveField::MasterPassword && self.unlock_busy)
            || (self.active_field == ActiveField::QuickPinInput && self.pin_busy)
        {
            return;
        }
        self.caret_blink.reset();
        let mut clean = Zeroizing::new(String::with_capacity(text.len()));
        for c in text.chars() {
            if !c.is_control() || (c == '\n' && self.active_field == ActiveField::EditNotes) {
                clean.push(c);
            }
        }
        match self.active_field {
            ActiveField::None => {}
            ActiveField::Search => self.search_query.push_str(&clean),
            ActiveField::MasterPassword => {
                if self.use_pin_unlock && self.pin_configured && self.vault_exists_cached {
                    for c in clean.chars().filter(char::is_ascii_digit) {
                        if self.master_input.expose().chars().count() < 8 {
                            let mut buf = [0u8; 4];
                            self.master_input.push_str(c.encode_utf8(&mut buf));
                        }
                    }
                } else {
                    self.master_input.push_str(&clean);
                }
            }
            ActiveField::EditTitle => self.draft.title.push_str(&clean),
            ActiveField::EditUser => self.draft.username.push_str(&clean),
            ActiveField::EditPassword => self.draft.password.push_str(&clean),
            ActiveField::EditUrl => self.draft.url.push_str(&clean),
            ActiveField::EditTotp => self.draft.totp_uri.push_str(&clean),
            ActiveField::EditApiToken => self.draft.api_token.push_str(&clean),
            ActiveField::EditNotes => self.draft.notes.push_str(&clean),
            ActiveField::QuickPinInput => {
                for c in clean.chars().filter(char::is_ascii_digit) {
                    if self.pin_draft.expose().chars().count() < 8 {
                        let mut buf = [0u8; 4];
                        self.pin_draft.push_str(c.encode_utf8(&mut buf));
                    }
                }
            }
        }
    }

    fn backspace_active_field(&mut self) {
        if (self.active_field == ActiveField::MasterPassword && self.unlock_busy)
            || (self.active_field == ActiveField::QuickPinInput && self.pin_busy)
        {
            return;
        }
        self.caret_blink.reset();
        match self.active_field {
            ActiveField::None => {}
            ActiveField::Search => {
                self.search_query.pop();
            }
            ActiveField::MasterPassword => {
                self.master_input.pop();
            }
            ActiveField::EditTitle => {
                self.draft.title.pop();
            }
            ActiveField::EditUser => {
                self.draft.username.pop();
            }
            ActiveField::EditPassword => {
                self.draft.password.pop();
            }
            ActiveField::EditUrl => {
                self.draft.url.pop();
            }
            ActiveField::EditTotp => {
                self.draft.totp_uri.pop();
            }
            ActiveField::EditApiToken => {
                self.draft.api_token.pop();
            }
            ActiveField::EditNotes => {
                self.draft.notes.pop();
            }
            ActiveField::QuickPinInput => {
                self.pin_draft.pop();
            }
        }
    }
}

fn render_input_line_with_caret(
    value: Option<String>,
    placeholder: String,
    focused: bool,
    caret_visible: bool,
    font_sz: f32,
    fg: u32,
    muted: u32,
) -> gpui::Div {
    let caret_h = (font_sz * 1.15).round();
    let caret = div()
        .flex_shrink_0()
        .w(px(1.5))
        .h(px(caret_h))
        .when(caret_visible, |c| c.bg(rgb(fg)));
    match value {
        Some(text) => div()
            .flex_1()
            .min_w_0()
            .overflow_hidden()
            .flex()
            .items_center()
            .gap(px(1.0))
            .child(
                div()
                    .whitespace_nowrap()
                    .text_size(px(font_sz))
                    .text_color(rgb(fg))
                    .child(text),
            )
            .when(focused, |row| row.child(caret)),
        None => div()
            .flex_1()
            .min_w_0()
            .overflow_hidden()
            .flex()
            .items_center()
            .gap(px(2.0))
            .when(focused, |row| row.child(caret))
            .child(
                div()
                    .whitespace_nowrap()
                    .text_size(px(font_sz))
                    .text_color(rgb(muted))
                    .child(placeholder),
            ),
    }
}

impl Focusable for PasswordsView {
    fn focus_handle(&self, _cx: &gpui::App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl Render for PasswordsView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        for evicted in drain_evicted_aa_images() {
            let _ = window.drop_image(evicted);
        }

        let dark = self.is_dark();
        // Derive chrome, surfaces, text, and selection tones from HaikuTheme ui_colors
        let bg_chrome = self.theme.panel_bg;
        let bg_toolbar = lerp_color(self.theme.panel_bg, self.theme.doc_bg, 0.45);
        let bg_sidebar = lerp_color(self.theme.panel_bg, self.theme.doc_bg, 0.28);
        let bg_list = self.theme.doc_bg;
        let bg_inspector = lerp_color(self.theme.panel_bg, self.theme.doc_bg, if dark { 0.12 } else { 0.55 });
        let bg_card = if dark {
            lerp_color(self.theme.panel_bg, self.theme.doc_bg, 0.35)
        } else {
            self.theme.doc_bg
        };
        let border = self.theme.control_border;
        let hairline = lerp_color(border, bg_card, 0.48);
        let fg = self.theme.panel_text;
        let muted = lerp_color(fg, bg_card, 0.45);
        let accent_blue = self.theme.control_highlight;
        // Soft, luminous tinted selection surface derived from doc_bg + theme accent
        let sel_bg = lerp_color(bg_card, accent_blue, if dark { 0.32 } else { 0.13 });
        let sel_border = lerp_color(accent_blue, bg_card, if dark { 0.25 } else { 0.42 });
        let sel_muted = lerp_color(fg, sel_bg, 0.32);

        let font_sz = self.theme.plain_font_size.clamp(12.0, 24.0);
        let ui_scale = (font_sz / 12.0).clamp(1.0, 2.0);
        let s = |v: f32| (v * ui_scale).round();
        let small_sz = (font_sz * 0.88).round();
        let title_sz = (font_sz * 1.42).round();
        let caret_active = self.has_active_text_input();
        self.caret_blink.ensure(caret_active, cx);
        let caret_visible = caret_active && self.caret_blink.is_visible();
        self.ensure_tick_timer(cx);

        // 1. Native Haiku Menu Bar (`File | Edit | Vault | View`)
        let entity = cx.entity().clone();
        let entity_h = entity.clone();
        let entity_s = entity.clone();
        let menu_bar = renku_menu_bar_interactive(
            &self.theme,
            &self.menu_state,
            move |idx, _ev, _w, cx| {
                entity.update(cx, |v, cx| {
                    v.menu_state.toggle(idx);
                    cx.notify();
                });
            },
            move |idx, _w, cx| {
                entity_h.update(cx, |v, cx| {
                    if v.menu_state.open_menu.is_some() && v.menu_state.open_menu != Some(idx) {
                        v.menu_state.open_menu = Some(idx);
                        cx.notify();
                    }
                });
            },
            move |m_idx, i_idx, _ev, _w, cx| {
                entity_s.update(cx, |v, cx| {
                    if let Some(Some(cmd)) = v
                        .menu_commands
                        .get(m_idx)
                        .and_then(|m| m.get(i_idx))
                        .copied()
                    {
                        v.dispatch_cmd(cmd, cx);
                    }
                });
            },
        );

        // 2. Icon-free Top Toolbar (omit unlocked-only controls on the locked screen)
        let show_controls = self.show_unlocked_toolbar_controls();
        let search_focused = show_controls && self.active_field == ActiveField::Search;
        let search_box = div()
            .id("pw-search-box")
            .w(px(s(264.0)))
            .h(px(s(28.0)))
            .px(px(s(9.0)))
            .rounded(px(6.0))
            .bg(rgb(bg_card))
            .border_1()
            .border_color(rgb(if search_focused { accent_blue } else { border }))
            .flex()
            .items_center()
            .gap(px(6.0))
            .cursor_text()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _ev, _w, cx| {
                    if !this.unlocked {
                        return;
                    }
                    this.set_active_field(ActiveField::Search);
                    cx.notify();
                }),
            )
            .child(
                img(pw_icon_image(PwIcon::Search, s(14.0) as u32, muted))
                    .w(px(s(14.0)))
                    .h(px(s(14.0))),
            )
            .child(render_input_line_with_caret(
                (!self.search_query.is_empty()).then(|| self.search_query.clone()),
                self.tr("Search passwords…").to_string(),
                search_focused,
                search_focused && caret_visible,
                font_sz,
                fg,
                muted,
            ));

        let status_pill_bg = if self.unlocked {
            if dark { 0x1E3B2B } else { 0xE2F6EA }
        } else if dark {
            0x3E2E1D
        } else {
            0xFDF1E0
        };
        let status_pill_fg = if self.unlocked {
            if dark { 0x62D992 } else { 0x1B7F46 }
        } else if dark {
            0xF0B25A
        } else {
            0x9A5B13
        };
        let status_dot = if self.unlocked { 0x22A85B } else { 0xD9822B };

        let toolbar = div()
            .h(px(s(44.0)))
            .px(px(s(12.0)))
            .bg(rgb(bg_toolbar))
            .border_b_1()
            .border_color(rgb(border))
            .flex()
            .items_center()
            .justify_between()
            .child(
                div()
                    .flex()
                    .items_center()
                    .when(show_controls, |d| d.child(search_box)),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(s(8.0)))
                    .when(show_controls, |d| {
                        d.child(
                            div()
                                .id("pw-btn-new")
                                .h(px(s(28.0)))
                                .px(px(s(12.0)))
                                .rounded(px(6.0))
                                .bg(rgb(accent_blue))
                                .flex()
                                .items_center()
                                .text_size(px(font_sz))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgb(0xFFFFFF))
                                .cursor_pointer()
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(|this, _ev, _w, cx| {
                                        if this.unlocked {
                                            this.dispatch_cmd(PwCmd::NewItem, cx);
                                        }
                                    }),
                                )
                                .child(self.tr("+ New Item").to_string()),
                        )
                        .child(
                            div()
                                .id("pw-btn-gen")
                                .h(px(s(28.0)))
                                .px(px(s(11.0)))
                                .rounded(px(6.0))
                                .bg(rgb(bg_card))
                                .border_1()
                                .border_color(rgb(border))
                                .flex()
                                .items_center()
                                .text_size(px(font_sz))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(rgb(fg))
                                .cursor_pointer()
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(|this, _ev, _w, cx| {
                                        if this.unlocked {
                                            this.dispatch_cmd(PwCmd::OpenGenerator, cx);
                                        }
                                    }),
                                )
                                .child(self.tr("Generate").to_string()),
                        )
                    })
                    .child(
                        div()
                            .h(px(s(26.0)))
                            .px(px(s(10.0)))
                            .rounded(px(s(13.0)))
                            .bg(rgb(status_pill_bg))
                            .flex()
                            .items_center()
                            .gap(px(6.0))
                            .child(
                                div()
                                    .w(px(7.0))
                                    .h(px(7.0))
                                    .rounded(px(4.0))
                                    .bg(rgb(status_dot)),
                            )
                            .child(
                                div()
                                    .text_size(px(small_sz))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(rgb(status_pill_fg))
                                    .child(if self.unlocked {
                                        self.tr("Unlocked").to_string()
                                    } else {
                                        self.tr("Locked").to_string()
                                    }),
                            ),
                    )
                    .when(show_controls, |d| {
                        d.child(
                            div()
                                .id("pw-btn-lock")
                                .h(px(s(28.0)))
                                .px(px(s(11.0)))
                                .rounded(px(6.0))
                                .bg(rgb(bg_card))
                                .border_1()
                                .border_color(rgb(border))
                                .flex()
                                .items_center()
                                .text_size(px(font_sz))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(rgb(fg))
                                .cursor_pointer()
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(|this, _ev, _w, cx| {
                                        if this.unlocked {
                                            this.dispatch_cmd(PwCmd::LockVault, cx);
                                        }
                                    }),
                                )
                                .child(self.tr("Lock").to_string()),
                        )
                    }),
            );

        // 3. Three-Pane Body (or clean centered Unlock screen when locked — no hollow 0-count panes)
        let body = if !self.unlocked {
            div()
                .flex_1()
                .min_h_0()
                .flex()
                .flex_row()
                .child(self.render_unlock_pane(
                    bg_inspector,
                    bg_card,
                    border,
                    fg,
                    muted,
                    accent_blue,
                    font_sz,
                    small_sz,
                    title_sz,
                    ui_scale,
                    dark,
                    cx,
                ))
        } else {
            let sidebar = self.render_sidebar(
                bg_sidebar, bg_card, border, hairline, fg, muted, sel_bg, sel_border, sel_muted,
                font_sz, small_sz, ui_scale, cx,
            );
            let middle = self.render_entry_list(
                bg_list, border, hairline, fg, muted, sel_bg, sel_muted, font_sz, small_sz,
                ui_scale, cx,
            );
            let inspector = self.render_inspector(
                bg_inspector,
                bg_card,
                border,
                hairline,
                fg,
                muted,
                accent_blue,
                font_sz,
                small_sz,
                title_sz,
                ui_scale,
                dark,
                cx,
            );
            div()
                .flex_1()
                .min_h_0()
                .flex()
                .flex_row()
                .child(sidebar)
                .child(middle)
                .child(inspector)
        };

        // 4. Beveled Bottom Status Bar
        let vault_filename = self
            .vault
            .as_ref()
            .and_then(|v| v.path.as_ref())
            .or(Some(&self.vault_path))
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            .unwrap_or("Personal.kdbx")
            .to_string();
        let lock_mins = self.settings.auto_lock_minutes.to_string();
        let left_status = format!(
            "{}  ·  {}",
            vault_filename,
            self.tr_fmt("Auto-lock in {n} min", &[("{n}", &lock_mins)])
        );
        let item_count = self.vault.as_ref().map_or(0, Vault::active_count);
        let item_word = if item_count == 1 {
            self.tr("item")
        } else {
            self.tr("items")
        };
        let clip_status = if self.save_busy {
            self.tr("Saving…").to_string()
        } else if let Some((ref msg, _)) = self.toast_msg {
            msg.clone()
        } else if let Some(ref ct) = self.clipboard_timer {
            let rem = ct
                .expires_at
                .saturating_duration_since(Instant::now())
                .as_secs()
                .to_string();
            self.tr_fmt("Clipboard clears in {n}s", &[("{n}", &rem)])
        } else {
            let secs = self.settings.clipboard_clear_secs.to_string();
            self.tr_fmt("Clipboard clears in {n}s", &[("{n}", &secs)])
        };
        let right_status = format!("{item_count} {item_word}  ·  {clip_status}");

        let status_bar = div()
            .h(px(s(26.0)))
            .px(px(s(12.0)))
            .bg(rgb(bg_chrome))
            .border_t_1()
            .border_color(rgb(border))
            .flex()
            .items_center()
            .justify_between()
            .child(
                div()
                    .text_size(px(small_sz))
                    .text_color(rgb(muted))
                    .child(left_status),
            )
            .child(
                div()
                    .text_size(px(small_sz))
                    .text_color(rgb(muted))
                    .child(right_status),
            );

        let mut root = div()
            .relative()
            .size_full()
            .bg(rgb(bg_chrome))
            .flex()
            .flex_col()
            .track_focus(&self.focus_handle)
            .on_key_down(cx.listener(Self::handle_key_down))
            .child(menu_bar)
            .child(toolbar)
            .child(body)
            .child(status_bar);

        // Modal overlays (Generator / Audit / New-Edit Item / ConfirmPurge)
        if self.modal != ActiveModal::None {
            root = root.child(self.render_modal(
                bg_card, border, hairline, fg, muted, accent_blue, font_sz, small_sz, ui_scale,
                dark, cx,
            ));
        }

        // Floating status / validation toast rendered AFTER pw-modal-backdrop so
        // validation errors from commit_edit_draft remain visible above modals!
        if let Some((ref msg, _)) = self.toast_msg {
            let toast_bg = if dark { 0x262A34 } else { 0x1E2430 };
            let toast_border = if dark { 0x4A5568 } else { 0x334155 };
            root = root.child(
                div()
                    .id("pw-toast-banner")
                    .absolute()
                    .bottom(px(s(14.0)))
                    .left_0()
                    .right_0()
                    .flex()
                    .justify_center()
                    .child(
                        div()
                            .px(px(s(14.0)))
                            .py(px(s(7.0)))
                            .rounded(px(8.0))
                            .bg(rgb(toast_bg))
                            .border_1()
                            .border_color(rgb(toast_border))
                            .text_size(px(small_sz))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(rgb(0xFFFFFF))
                            .child(msg.clone()),
                    ),
            );
        }

        // Right-click context menu overlay (clamped to viewport bounds)
        if let Some(ref cm) = self.context_menu {
            let entry_id = cm.entry_id.clone();
            let vp = window.viewport_size();
            let menu_w = s(210.0);
            let menu_h = s(210.0);
            let cm_x = cm.x.clamp(8.0, (f32::from(vp.width) - menu_w - 8.0).max(8.0));
            let cm_y = cm.y.clamp(8.0, (f32::from(vp.height) - menu_h - 8.0).max(8.0));
            let is_del = self.category == CategoryFilter::RecentlyDeleted;
            let has_totp = self
                .vault
                .as_ref()
                .and_then(|v| v.find_by_id(&entry_id))
                .is_some_and(VaultEntry::has_totp);
            let mut ctx_items = vec![
                MenuItem::action(self.tr("Copy Username")),
                MenuItem::action(self.tr("Copy Password")),
                MenuItem::action(self.tr("Copy Verification Code")).with_enabled(has_totp),
                MenuItem::Separator,
                MenuItem::action(self.tr("Edit Item…")),
                MenuItem::action(if is_del {
                    self.tr("Restore Item")
                } else {
                    self.tr("Delete Item")
                }),
            ];
            if is_del {
                ctx_items.push(MenuItem::action(self.tr("Purge Permanently")));
            }
            let ctx_ent = cx.entity().clone();
            let dismiss_left = cx.entity().clone();
            let dismiss_right = cx.entity().clone();
            let dismiss_middle = cx.entity().clone();
            root = root
                .child(
                    div()
                        .id("pw-ctx-backdrop")
                        .absolute()
                        .inset_0()
                        .occlude()
                        .on_mouse_down(MouseButton::Left, move |_, _, cx| {
                            cx.stop_propagation();
                            dismiss_left.update(cx, |v, cx| {
                                v.context_menu = None;
                                cx.notify();
                            });
                        })
                        .on_mouse_down(MouseButton::Right, move |_, _, cx| {
                            cx.stop_propagation();
                            dismiss_right.update(cx, |v, cx| {
                                v.context_menu = None;
                                cx.notify();
                            });
                        })
                        .on_mouse_down(MouseButton::Middle, move |_, _, cx| {
                            cx.stop_propagation();
                            dismiss_middle.update(cx, |v, cx| {
                                v.context_menu = None;
                                cx.notify();
                            });
                        }),
                )
                .child(
                    div().absolute().left(px(cm_x)).top(px(cm_y)).child(
                        renku_popup_menu_items(
                            &self.theme,
                            &ctx_items,
                            None,
                            menu_w,
                            move |idx, _, _, cx| {
                                ctx_ent.update(cx, |v, cx| {
                                    v.selected_entry_id = Some(entry_id.clone());
                                    match idx {
                                        0 => v.dispatch_cmd(PwCmd::CopyUser, cx),
                                        1 => v.dispatch_cmd(PwCmd::CopyPass, cx),
                                        2 => v.dispatch_cmd(PwCmd::CopyTotp, cx),
                                        4 => v.dispatch_cmd(PwCmd::EditSelected, cx),
                                        5 => v.dispatch_cmd(PwCmd::DeleteOrRestore, cx),
                                        6 if is_del => v.dispatch_cmd(PwCmd::PurgeSelected, cx),
                                        _ => {
                                            v.context_menu = None;
                                            cx.notify();
                                        }
                                    }
                                });
                            },
                        ),
                    ),
                );
        }

        // Menu bar backdrop (must be last child so dropdowns dismiss cleanly)
        if let Some(bd) = renku_menu_bar_backdrop(
            &self.theme,
            self.menu_state.open_menu.is_some(),
            {
                let dismiss = cx.entity().clone();
                move |_ev, _w, cx| {
                    dismiss.update(cx, |v, cx| {
                        v.menu_state.close();
                        cx.notify();
                    });
                }
            },
        ) {
            root = root.child(bd);
        }

        root
    }
}

impl PasswordsView {
    #[allow(clippy::too_many_arguments)]
    fn render_sidebar(
        &self,
        bg_sidebar: u32,
        bg_card: u32,
        border: u32,
        hairline: u32,
        fg: u32,
        muted: u32,
        sel_bg: u32,
        sel_border: u32,
        sel_muted: u32,
        font_sz: f32,
        small_sz: f32,
        ui_scale: f32,
        cx: &mut Context<Self>,
    ) -> gpui::Div {
        let s = |v: f32| (v * ui_scale).round();
        let all_n = self.vault.as_ref().map_or(0, Vault::active_count);
        let totp_n = self.vault.as_ref().map_or(0, Vault::totp_count);
        let ssh_n = self.vault.as_ref().map_or(0, Vault::ssh_count);
        let api_n = self.vault.as_ref().map_or(0, Vault::api_token_count);
        let del_n = self.vault.as_ref().map_or(0, Vault::deleted_count);

        let tile = |id: &'static str,
                    icon: PwIcon,
                    label: String,
                    count: usize,
                    cat: CategoryFilter,
                    cx: &mut Context<Self>| {
            let active = self.category == cat && self.selected_group.is_none();
            div()
                .id(id)
                .flex_1()
                .p(px(10.0))
                .rounded(px(10.0))
                .bg(rgb(if active { sel_bg } else { bg_card }))
                .border_1()
                .border_color(rgb(if active { sel_border } else { hairline }))
                .flex()
                .flex_col()
                .gap(px(5.0))
                .cursor_pointer()
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, _ev, _w, cx| {
                        this.selected_group = None;
                        this.set_category(cat, cx);
                    }),
                )
                .child(img(pw_icon_image(icon, 26, fg)).w(px(26.0)).h(px(26.0)))
                .child(
                    div()
                        .text_size(px(font_sz))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgb(fg))
                        .child(label),
                )
                .child(
                    div()
                        .text_size(px(small_sz))
                        .text_color(rgb(if active { sel_muted } else { muted }))
                        .child(count.to_string()),
                )
        };

        let row1 = div()
            .flex()
            .gap(px(8.0))
            .child(tile(
                "cat-all",
                PwIcon::CategoryAll,
                self.tr("All").to_string(),
                all_n,
                CategoryFilter::All,
                cx,
            ))
            .child(tile(
                "cat-totp",
                PwIcon::CategoryTotp,
                self.tr("2FA Codes").to_string(),
                totp_n,
                CategoryFilter::Totp,
                cx,
            ));
        let row2 = div()
            .flex()
            .gap(px(8.0))
            .child(tile(
                "cat-ssh",
                PwIcon::CategorySsh,
                self.tr("SSH Keys").to_string(),
                ssh_n,
                CategoryFilter::SshKeys,
                cx,
            ))
            .child(tile(
                "cat-api",
                PwIcon::CategoryApi,
                self.tr("API Tokens").to_string(),
                api_n,
                CategoryFilter::ApiTokens,
                cx,
            ));

        let groups: Vec<(String, usize)> = self
            .vault
            .as_ref()
            .map(|v| {
                v.groups
                    .iter()
                    .map(|g| (g.clone(), v.group_count(g)))
                    .collect()
            })
            .unwrap_or_else(|| {
                vec![
                    ("Personal".to_string(), 0),
                    ("Work".to_string(), 0),
                    ("RenkuOS Infra".to_string(), 0),
                ]
            });

        let mut vault_list = div().flex().flex_col().gap(px(2.0)).child(
            div()
                .px(px(6.0))
                .pb(px(4.0))
                .text_size(px((small_sz * 0.92).round()))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(rgb(muted))
                .child(self.tr("VAULTS").to_string()),
        );
        for (idx, (gname, gcount)) in groups.into_iter().enumerate() {
            let active = self.selected_group.as_deref() == Some(gname.as_str())
                && self.category != CategoryFilter::RecentlyDeleted;
            let click_name = gname.clone();
            vault_list = vault_list.child(
                div()
                    .id(SharedString::from(format!("vault-grp-{idx}")))
                    .px(px(8.0))
                    .py(px(6.0))
                    .rounded(px(7.0))
                    .bg(rgb(if active { sel_bg } else { bg_sidebar }))
                    .flex()
                    .items_center()
                    .justify_between()
                    .cursor_pointer()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _ev, _w, cx| {
                            this.category = CategoryFilter::All;
                            this.audit_filter = None;
                            this.selected_group = Some(click_name.clone());
                            this.ensure_valid_selection();
                            this.rebuild_menus();
                            cx.notify();
                        }),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.0))
                            .child(
                                img(pw_icon_image(PwIcon::BeosFolder, 18, fg))
                                    .w(px(18.0))
                                    .h(px(18.0)),
                            )
                            .child(
                                div()
                                    .text_size(px(font_sz))
                                    .text_color(rgb(fg))
                                    .child(gname),
                            ),
                    )
                    .child(
                        div()
                            .text_size(px(small_sz))
                            .text_color(rgb(muted))
                            .child(gcount.to_string()),
                    ),
            );
        }

        let del_active = self.category == CategoryFilter::RecentlyDeleted;
        let deleted_row = div()
            .id("cat-deleted")
            .px(px(8.0))
            .py(px(7.0))
            .rounded(px(7.0))
            .bg(rgb(if del_active { sel_bg } else { bg_sidebar }))
            .flex()
            .items_center()
            .justify_between()
            .cursor_pointer()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _ev, _w, cx| {
                    this.set_category(CategoryFilter::RecentlyDeleted, cx);
                }),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.0))
                    .child(
                        img(pw_icon_image(PwIcon::Trash, 16, muted))
                            .w(px(16.0))
                            .h(px(16.0)),
                    )
                    .child(
                        div()
                            .text_size(px(font_sz))
                            .text_color(rgb(fg))
                            .child(self.tr("Recently Deleted").to_string()),
                    ),
            )
            .child(
                div()
                    .text_size(px(small_sz))
                    .text_color(rgb(muted))
                    .child(del_n.to_string()),
            );

        div()
            .w(px(s(222.0)))
            .flex_shrink_0()
            .bg(rgb(bg_sidebar))
            .border_r_1()
            .border_color(rgb(border))
            .p(px(s(10.0)))
            .flex()
            .flex_col()
            .justify_between()
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(s(14.0)))
                    .child(div().flex().flex_col().gap(px(s(8.0))).child(row1).child(row2))
                    .child(vault_list),
            )
            .child(
                div()
                    .pt(px(s(8.0)))
                    .border_t_1()
                    .border_color(rgb(hairline))
                    .child(deleted_row),
            )
    }

    #[allow(clippy::too_many_arguments)]
    fn render_entry_list(
        &self,
        bg_list: u32,
        border: u32,
        hairline: u32,
        fg: u32,
        muted: u32,
        sel_bg: u32,
        sel_muted: u32,
        font_sz: f32,
        small_sz: f32,
        ui_scale: f32,
        cx: &mut Context<Self>,
    ) -> gpui::Stateful<gpui::Div> {
        let s = |v: f32| (v * ui_scale).round();
        let entries: Vec<(String, String, String, ServiceBrand)> = self
            .filtered_entries()
            .into_iter()
            .map(|e| {
                let brand = ServiceBrand::classify(
                    &e.title,
                    &e.url,
                    e.has_ssh_key() && e.kind == EntryKind::SshKey,
                    e.is_api_token() && e.kind == EntryKind::ApiToken,
                );
                (e.id_hex(), e.title.clone(), e.subtitle().to_string(), brand)
            })
            .collect();

        let mut list = div()
            .id("pw-entry-list")
            .w(px(s(252.0)))
            .min_h_0()
            .flex_shrink_0()
            .bg(rgb(bg_list))
            .border_r_1()
            .border_color(rgb(border))
            .p(px(s(8.0)))
            .flex()
            .flex_col()
            .gap(px(1.0))
            .overflow_y_scroll();

        if let Some(af) = self.audit_filter {
            let af_label = match af {
                AuditFilter::Weak => self.tr("Weak Passwords"),
                AuditFilter::Reused => self.tr("Reused Passwords"),
                AuditFilter::MissingTotp => self.tr("Missing 2FA"),
            };
            list = list.child(
                div()
                    .id("pw-audit-filter-clear")
                    .mb(px(s(6.0)))
                    .px(px(s(10.0)))
                    .py(px(s(6.0)))
                    .rounded(px(7.0))
                    .bg(rgb(sel_bg))
                    .flex()
                    .items_center()
                    .justify_between()
                    .cursor_pointer()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _ev, _w, cx| {
                            this.audit_filter = None;
                            this.ensure_valid_selection();
                            this.rebuild_menus();
                            cx.notify();
                        }),
                    )
                    .child(
                        div()
                            .text_size(px(small_sz))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(fg))
                            .child(af_label.to_string()),
                    )
                    .child(
                        div()
                            .text_size(px(small_sz))
                            .text_color(rgb(sel_muted))
                            .child("×"),
                    ),
            );
        }

        if entries.is_empty() {
            list = list.child(
                div()
                    .p(px(16.0))
                    .text_size(px(small_sz))
                    .text_color(rgb(muted))
                    .child(self.tr("No items match your filter.").to_string()),
            );
            return list;
        }

        let total = entries.len();
        let selected_idx = self
            .selected_entry_id
            .as_deref()
            .and_then(|sel| entries.iter().position(|(id, _, _, _)| id == sel));

        for (idx, (id, title, subtitle, brand)) in entries.into_iter().enumerate() {
            let selected = selected_idx == Some(idx);
            let next_selected = selected_idx == Some(idx + 1);
            let click_id = id.clone();
            let ctx_id = id.clone();
            list = list.child(
                div()
                    .id(SharedString::from(format!("pw-entry-{idx}")))
                    .px(px(s(10.0)))
                    .py(px(s(9.0)))
                    .rounded(px(8.0))
                    .bg(rgb(if selected { sel_bg } else { bg_list }))
                    .flex()
                    .items_center()
                    .gap(px(s(10.0)))
                    .cursor_pointer()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _ev, _w, cx| {
                            this.selected_entry_id = Some(click_id.clone());
                            this.reveal_password = false;
                            this.reveal_api_token = false;
                            this.active_field = ActiveField::None;
                            this.context_menu = None;
                            this.rebuild_menus();
                            cx.notify();
                        }),
                    )
                    .on_mouse_down(
                        MouseButton::Right,
                        cx.listener(move |this, ev: &MouseDownEvent, _w, cx| {
                            let x = f32::from(ev.position.x);
                            let y = f32::from(ev.position.y);
                            if x.is_finite() && y.is_finite() {
                                this.selected_entry_id = Some(ctx_id.clone());
                                this.context_menu = Some(ContextMenuState {
                                    entry_id: ctx_id.clone(),
                                    x,
                                    y,
                                });
                                cx.notify();
                            }
                        }),
                    )
                    .child(
                        img(pw_icon_image(PwIcon::ServiceBadge { brand }, s(32.0) as u32, fg))
                            .w(px(s(32.0)))
                            .h(px(s(32.0)))
                            .flex_shrink_0(),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .flex()
                            .flex_col()
                            .gap(px(2.0))
                            .child(
                                div()
                                    .overflow_hidden()
                                    .text_size(px(font_sz))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgb(fg))
                                    .child(title),
                            )
                            .child(
                                div()
                                    .overflow_hidden()
                                    .text_size(px(small_sz))
                                    .text_color(rgb(if selected { sel_muted } else { muted }))
                                    .child(subtitle),
                            ),
                    ),
            );
            // Crisp hairline divider only between unselected adjacent rows
            if idx + 1 < total && !selected && !next_selected {
                list = list.child(div().h(px(1.0)).mx(px(s(10.0))).bg(rgb(hairline)));
            }
        }

        list
    }

    #[allow(clippy::too_many_arguments)]
    fn render_inspector(
        &self,
        bg_inspector: u32,
        bg_card: u32,
        border: u32,
        hairline: u32,
        fg: u32,
        muted: u32,
        accent_blue: u32,
        font_sz: f32,
        small_sz: f32,
        title_sz: f32,
        ui_scale: f32,
        dark: bool,
        cx: &mut Context<Self>,
    ) -> gpui::Stateful<gpui::Div> {
        let s = |v: f32| (v * ui_scale).round();
        if !self.unlocked {
            return self.render_unlock_pane(
                bg_inspector, bg_card, border, fg, muted, accent_blue, font_sz, small_sz, title_sz,
                ui_scale, dark, cx,
            );
        }

        let Some(entry) = self.current_entry().cloned() else {
            return div()
                .id("pw-inspector-pane")
                .flex_1()
                .min_h_0()
                .bg(rgb(bg_inspector))
                .flex()
                .items_center()
                .justify_center()
                .child(
                    div()
                        .text_size(px(font_sz))
                        .text_color(rgb(muted))
                        .child(self.tr("Select an item to view details.").to_string()),
                );
        };

        let brand = ServiceBrand::classify(
            &entry.title,
            &entry.url,
            entry.has_ssh_key() && entry.kind == EntryKind::SshKey,
            entry.is_api_token() && entry.kind == EntryKind::ApiToken,
        );
        let domain = entry.domain_display();
        let age = format_relative_age(entry.modified_unix, self.now_unix, &self.catalog);
        let meta_line = if domain.is_empty() {
            format!("{} {age}", self.tr("Updated"))
        } else {
            format!("{domain} · {} {age}", self.tr("Updated"))
        };

        let mut header_actions = div().flex().items_center().gap(px(s(8.0)));
        if self.category == CategoryFilter::RecentlyDeleted {
            header_actions = header_actions
                .child(
                    div()
                        .id("pw-btn-restore")
                        .h(px(s(28.0)))
                        .px(px(s(12.0)))
                        .rounded(px(6.0))
                        .bg(rgb(accent_blue))
                        .flex()
                        .items_center()
                        .text_size(px(font_sz))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(rgb(0xFFFFFF))
                        .cursor_pointer()
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, _ev, _w, cx| {
                                this.dispatch_cmd(PwCmd::DeleteOrRestore, cx);
                            }),
                        )
                        .child(self.tr("Restore Item").to_string()),
                )
                .child(
                    div()
                        .id("pw-btn-purge")
                        .h(px(s(28.0)))
                        .px(px(s(12.0)))
                        .rounded(px(6.0))
                        .bg(rgb(bg_card))
                        .border_1()
                        .border_color(rgb(border))
                        .flex()
                        .items_center()
                        .text_size(px(font_sz))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(rgb(if dark { 0xFF8585 } else { 0xB42318 }))
                        .cursor_pointer()
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, _ev, _w, cx| {
                                this.dispatch_cmd(PwCmd::PurgeSelected, cx);
                            }),
                        )
                        .child(self.tr("Purge Permanently").to_string()),
                );
        } else {
            header_actions = header_actions.child(
                div()
                    .id("pw-btn-edit")
                    .h(px(s(28.0)))
                    .px(px(s(14.0)))
                    .rounded(px(6.0))
                    .bg(rgb(bg_card))
                    .border_1()
                    .border_color(rgb(border))
                    .flex()
                    .items_center()
                    .text_size(px(font_sz))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(rgb(fg))
                    .cursor_pointer()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _ev, _w, cx| {
                            this.dispatch_cmd(PwCmd::EditSelected, cx);
                        }),
                    )
                    .child(self.tr("Edit…").to_string()),
            );
        }

        let header = div()
            .flex()
            .items_center()
            .justify_between()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(s(12.0)))
                    .child(
                        img(pw_icon_image(PwIcon::ServiceBadge { brand }, s(44.0) as u32, fg))
                            .w(px(s(44.0)))
                            .h(px(s(44.0))),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.0))
                            .child(
                                div()
                                    .text_size(px(title_sz))
                                    .font_weight(FontWeight::BOLD)
                                    .text_color(rgb(fg))
                                    .child(entry.title.clone()),
                            )
                            .child(
                                div()
                                    .text_size(px(small_sz))
                                    .text_color(rgb(muted))
                                    .child(meta_line),
                            ),
                    ),
            )
            .child(header_actions);

        // Command-dispatched Copy button: never captures plaintext secrets in render closures!
        let copy_cmd_btn = |id: &'static str, label: String, cmd: PwCmd, cx: &mut Context<Self>| {
            div()
                .id(id)
                .h(px(s(26.0)))
                .px(px(s(11.0)))
                .rounded(px(6.0))
                .bg(rgb(lerp_color(bg_card, border, 0.22)))
                .border_1()
                .border_color(rgb(border))
                .flex()
                .items_center()
                .text_size(px(small_sz))
                .font_weight(FontWeight::MEDIUM)
                .text_color(rgb(fg))
                .cursor_pointer()
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, _ev, _w, cx| {
                        this.dispatch_cmd(cmd, cx);
                    }),
                )
                .child(label)
        };

        let label_w = s(136.0);

        // Card 1: Credentials (User Name, Password, Verification Code, Website, API Token)
        let mut card1 = div()
            .rounded(px(10.0))
            .bg(rgb(bg_card))
            .border_1()
            .border_color(rgb(border))
            .flex()
            .flex_col();

        // User Name row
        card1 = card1.child(
            div()
                .px(px(s(16.0)))
                .py(px(s(12.0)))
                .flex()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(s(12.0)))
                        .child(
                            div()
                                .w(px(label_w))
                                .text_size(px(font_sz))
                                .text_color(rgb(muted))
                                .child(self.tr("User Name").to_string()),
                        )
                        .child(
                            div()
                                .text_size(px(font_sz))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(rgb(fg))
                                .child(entry.username.clone()),
                        ),
                )
                .child(copy_cmd_btn(
                    "pw-copy-user",
                    self.tr("Copy").to_string(),
                    PwCmd::CopyUser,
                    cx,
                )),
        );

        // Password row (if present or Login entry)
        if !entry.password.is_empty() || entry.kind == EntryKind::Login {
            let pw_display = if entry.password.is_empty() {
                "—".to_string()
            } else if self.reveal_password {
                entry.password.expose().to_string()
            } else {
                masked_bullets_clamped(&entry.password, 8, 18)
            };
            card1 = card1.child(div().h(px(1.0)).mx(px(s(16.0))).bg(rgb(hairline))).child(
                div()
                    .px(px(s(16.0)))
                    .py(px(s(12.0)))
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(s(12.0)))
                            .child(
                                div()
                                    .w(px(label_w))
                                    .text_size(px(font_sz))
                                    .text_color(rgb(muted))
                                    .child(self.tr("Password").to_string()),
                            )
                            .child(
                                div()
                                    .text_size(px(font_sz))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(rgb(fg))
                                    .child(pw_display),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(s(8.0)))
                            .child(
                                div()
                                    .id("pw-eye-toggle")
                                    .w(px(s(26.0)))
                                    .h(px(s(26.0)))
                                    .rounded(px(6.0))
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .cursor_pointer()
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _ev, _w, cx| {
                                            this.reveal_password = !this.reveal_password;
                                            cx.notify();
                                        }),
                                    )
                                    .child(
                                        img(pw_icon_image(
                                            if self.reveal_password {
                                                PwIcon::EyeClosed
                                            } else {
                                                PwIcon::EyeOpen
                                            },
                                            s(18.0) as u32,
                                            muted,
                                        ))
                                        .w(px(s(18.0)))
                                        .h(px(s(18.0))),
                                    ),
                            )
                            .child(copy_cmd_btn(
                                "pw-copy-pass",
                                self.tr("Copy").to_string(),
                                PwCmd::CopyPass,
                                cx,
                            )),
                    ),
            );
        }

        // Verification Code (TOTP) row with live countdown ring
        if let Some(totp_cfg) = entry.parsed_totp()
            && let Ok(code) = totp_cfg.generate_at(self.now_unix)
        {
            let ring_color = if code.remaining_secs <= 5 {
                0xD93838
            } else if code.remaining_secs <= 10 {
                0xD9822B
            } else {
                accent_blue
            };
            let track_color = lerp_color(border, bg_card, 0.35);
            let bucket = ((code.progress_fraction() * 30.0).round() as u8).clamp(1, 30);
            let ring_sz = s(28.0);
            let ring_txt_sz = (font_sz * 0.78).round();
            card1 = card1.child(div().h(px(1.0)).mx(px(s(16.0))).bg(rgb(hairline))).child(
                div()
                    .px(px(s(16.0)))
                    .py(px(s(12.0)))
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(s(12.0)))
                            .child(
                                div()
                                    .w(px(label_w))
                                    .text_size(px(font_sz))
                                    .text_color(rgb(muted))
                                    .child(self.tr("Verification Code").to_string()),
                            )
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(s(10.0)))
                                    .child(
                                        div()
                                            .text_size(px((font_sz * 1.45).round()))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(rgb(accent_blue))
                                            .child(code.formatted()),
                                    )
                                    .child(
                                        div()
                                            .relative()
                                            .w(px(ring_sz))
                                            .h(px(ring_sz))
                                            .flex()
                                            .items_center()
                                            .justify_center()
                                            .child(
                                                img(pw_icon_image(
                                                    PwIcon::TotpRing {
                                                        remaining_bucket: bucket,
                                                        color_rgb: ring_color,
                                                        track_rgb: track_color,
                                                    },
                                                    ring_sz as u32,
                                                    ring_color,
                                                ))
                                                .absolute()
                                                .inset_0()
                                                .w(px(ring_sz))
                                                .h(px(ring_sz)),
                                            )
                                            .child(
                                                div()
                                                    .text_size(px(ring_txt_sz))
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .text_color(rgb(ring_color))
                                                    .child(format!("{}s", code.remaining_secs)),
                                            ),
                                    ),
                            ),
                    )
                    .child(copy_cmd_btn(
                        "pw-copy-totp",
                        self.tr("Copy").to_string(),
                        PwCmd::CopyTotp,
                        cx,
                    )),
            );
        }

        // Website row
        if !entry.url.is_empty() {
            card1 = card1.child(div().h(px(1.0)).mx(px(s(16.0))).bg(rgb(hairline))).child(
                div()
                    .px(px(s(16.0)))
                    .py(px(s(12.0)))
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(s(12.0)))
                            .child(
                                div()
                                    .w(px(label_w))
                                    .text_size(px(font_sz))
                                    .text_color(rgb(muted))
                                    .child(self.tr("Website").to_string()),
                            )
                            .child(
                                div()
                                    .text_size(px(font_sz))
                                    .text_color(rgb(accent_blue))
                                    .child(entry.url.clone()),
                            ),
                    )
                    .child(copy_cmd_btn(
                        "pw-copy-url",
                        self.tr("Copy").to_string(),
                        PwCmd::CopyUrl,
                        cx,
                    )),
            );
        }

        // API Token row (with eye reveal toggle + command-dispatched copy)
        if !entry.api_token.is_empty() {
            let tok_disp = if self.reveal_api_token {
                entry.api_token.expose().to_string()
            } else {
                masked_bullets_clamped(&entry.api_token, 10, 20)
            };
            card1 = card1.child(div().h(px(1.0)).mx(px(s(16.0))).bg(rgb(hairline))).child(
                div()
                    .px(px(s(16.0)))
                    .py(px(s(12.0)))
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(s(12.0)))
                            .child(
                                div()
                                    .w(px(label_w))
                                    .text_size(px(font_sz))
                                    .text_color(rgb(muted))
                                    .child(self.tr("API Token").to_string()),
                            )
                            .child(
                                div()
                                    .text_size(px(font_sz))
                                    .text_color(rgb(fg))
                                    .child(tok_disp),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(s(8.0)))
                            .child(
                                div()
                                    .id("pw-token-eye-toggle")
                                    .w(px(s(26.0)))
                                    .h(px(s(26.0)))
                                    .rounded(px(6.0))
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .cursor_pointer()
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _ev, _w, cx| {
                                            this.reveal_api_token = !this.reveal_api_token;
                                            cx.notify();
                                        }),
                                    )
                                    .child(
                                        img(pw_icon_image(
                                            if self.reveal_api_token {
                                                PwIcon::EyeClosed
                                            } else {
                                                PwIcon::EyeOpen
                                            },
                                            s(18.0) as u32,
                                            muted,
                                        ))
                                        .w(px(s(18.0)))
                                        .h(px(s(18.0))),
                                    ),
                            )
                            .child(copy_cmd_btn(
                                "pw-copy-token",
                                self.tr("Copy").to_string(),
                                PwCmd::CopyApiToken,
                                cx,
                            )),
                    ),
            );
        }

        // Card 2: Security strength pill, SSH Key & Notes
        let mut card2 = div()
            .rounded(px(10.0))
            .bg(rgb(bg_card))
            .border_1()
            .border_color(rgb(border))
            .flex()
            .flex_col();

        let mut card2_has_row = false;
        if !entry.password.is_empty() {
            let st = evaluate_strength(entry.password.expose());
            let (pill_bg, pill_fg, dot) = match st.level {
                StrengthLevel::Strong => {
                    if dark {
                        (0x1E3B2B, 0x62D992, 0x22A85B)
                    } else {
                        (0xE2F6EA, 0x1B7F46, 0x22A85B)
                    }
                }
                StrengthLevel::Good => {
                    if dark {
                        (0x1F324E, 0x7AB4FF, 0x3D8BFF)
                    } else {
                        (0xE8F1FD, 0x1C5FB8, 0x1D75F2)
                    }
                }
                StrengthLevel::Fair => {
                    if dark {
                        (0x3E2E1D, 0xF0B25A, 0xD9822B)
                    } else {
                        (0xFDF1E0, 0x9A5B13, 0xD9822B)
                    }
                }
                StrengthLevel::Weak => {
                    if dark {
                        (0x452224, 0xFF8585, 0xE5484D)
                    } else {
                        (0xFDECEC, 0xB42318, 0xD92D20)
                    }
                }
            };
            card2 = card2.child(
                div()
                    .px(px(s(16.0)))
                    .py(px(s(12.0)))
                    .flex()
                    .items_center()
                    .gap(px(s(12.0)))
                    .child(
                        div()
                            .w(px(label_w))
                            .text_size(px(font_sz))
                            .text_color(rgb(muted))
                            .child(self.tr("Security").to_string()),
                    )
                    .child(
                        div()
                            .h(px(s(24.0)))
                            .px(px(s(10.0)))
                            .rounded(px(s(12.0)))
                            .bg(rgb(pill_bg))
                            .flex()
                            .items_center()
                            .gap(px(6.0))
                            .child(div().w(px(7.0)).h(px(7.0)).rounded(px(4.0)).bg(rgb(dot)))
                            .child(
                                div()
                                    .text_size(px(small_sz))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(rgb(pill_fg))
                                    .child(self.tr(st.level.label_key()).to_string()),
                            ),
                    ),
            );
            card2_has_row = true;
        }

        if entry.has_ssh_key() {
            if card2_has_row {
                card2 = card2.child(div().h(px(1.0)).mx(px(s(16.0))).bg(rgb(hairline)));
            }
            let ssh_label = if !entry.ssh_key_name.is_empty() {
                entry.ssh_key_name.clone()
            } else {
                entry.ssh_fingerprint.clone()
            };
            card2 = card2.child(
                div()
                    .px(px(s(16.0)))
                    .py(px(s(12.0)))
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(s(12.0)))
                            .child(
                                div()
                                    .w(px(label_w))
                                    .text_size(px(font_sz))
                                    .text_color(rgb(muted))
                                    .child(self.tr("SSH Key").to_string()),
                            )
                            .child(
                                div()
                                    .text_size(px(font_sz))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(rgb(fg))
                                    .child(ssh_label),
                            ),
                    )
                    .child(copy_cmd_btn(
                        "pw-copy-ssh",
                        self.tr("Copy").to_string(),
                        PwCmd::CopySshPub,
                        cx,
                    )),
            );
            card2_has_row = true;
        }

        if !entry.notes.is_empty() {
            if card2_has_row {
                card2 = card2.child(div().h(px(1.0)).mx(px(s(16.0))).bg(rgb(hairline)));
            }
            card2 = card2.child(
                div()
                    .px(px(s(16.0)))
                    .py(px(s(12.0)))
                    .flex()
                    .items_start()
                    .gap(px(s(12.0)))
                    .child(
                        div()
                            .w(px(label_w))
                            .flex_shrink_0()
                            .text_size(px(font_sz))
                            .text_color(rgb(muted))
                            .child(self.tr("Notes").to_string()),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .pr(px(s(8.0)))
                            .text_size(px(font_sz))
                            .text_color(rgb(fg))
                            .child(entry.notes.clone()),
                    ),
            );
            card2_has_row = true;
        }

        let mut pane = div()
            .id("pw-inspector-pane")
            .flex_1()
            .min_w_0()
            .min_h_0()
            .bg(rgb(bg_inspector))
            .p(px(s(20.0)))
            .flex()
            .flex_col()
            .gap(px(s(16.0)))
            .overflow_y_scroll()
            .child(header)
            .child(card1);
        if card2_has_row {
            pane = pane.child(card2);
        }
        pane
    }

    #[allow(clippy::too_many_arguments)]
    fn render_unlock_pane(
        &self,
        bg_inspector: u32,
        bg_card: u32,
        border: u32,
        fg: u32,
        muted: u32,
        accent_blue: u32,
        font_sz: f32,
        small_sz: f32,
        title_sz: f32,
        ui_scale: f32,
        dark: bool,
        cx: &mut Context<Self>,
    ) -> gpui::Stateful<gpui::Div> {
        let s = |v: f32| (v * ui_scale).round();
        let vault_exists = self.vault_exists_cached;
        let vault_label = self
            .vault_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("Personal.kdbx")
            .to_string();
        let v_cnt = self.discovered_vault_count.to_string();
        let vault_badge = if self.discovered_vault_count <= 1 {
            self.tr_fmt("{vault} ({n} vault)", &[("{vault}", &vault_label), ("{n}", &v_cnt)])
        } else {
            self.tr_fmt("{vault} ({n} vaults)", &[("{vault}", &vault_label), ("{n}", &v_cnt)])
        };
        let pin_mode = self.use_pin_unlock && self.pin_configured && vault_exists;
        let master_placeholder = if pin_mode {
            self.tr("Quick PIN").to_string()
        } else {
            self.tr("Master Password").to_string()
        };
        let master_masked = if self.master_input.is_empty() {
            None
        } else {
            Some(masked_bullets(&self.master_input))
        };
        let master_focused = !self.unlock_busy && self.active_field == ActiveField::MasterPassword;
        let master_caret_visible = master_focused && self.caret_blink.is_visible();
        let heading = self.unlock_heading().to_string();
        let subtitle = if vault_exists {
            self.tr("Enter your master password to unlock your vault.")
                .to_string()
        } else {
            self.tr("Choose a master password to protect your new vault.")
                .to_string()
        };
        let primary_label = if self.unlock_busy {
            if vault_exists {
                self.tr("Unlocking…").to_string()
            } else {
                self.tr("Saving…").to_string()
            }
        } else if vault_exists {
            self.tr("Unlock").to_string()
        } else {
            self.tr("Create Vault").to_string()
        };

        let mut card = div()
            .w(px(s(380.0)))
            .p(px(s(24.0)))
            .rounded(px(12.0))
            .bg(rgb(bg_card))
            .border_1()
            .border_color(rgb(border))
            .flex()
            .flex_col()
            .items_center()
            .gap(px(s(12.0)))
            .child(
                img(pw_icon_image(PwIcon::CategoryAll, s(48.0) as u32, fg))
                    .w(px(s(48.0)))
                    .h(px(s(48.0))),
            )
            .child(
                div()
                    .text_size(px(title_sz))
                    .font_weight(FontWeight::BOLD)
                    .text_color(rgb(fg))
                    .child(heading),
            )
            .child(
                div()
                    .text_size(px(small_sz))
                    .text_color(rgb(muted))
                    .child(subtitle),
            )
            .child(
                div()
                    .px(px(s(10.0)))
                    .py(px(s(4.0)))
                    .rounded(px(12.0))
                    .bg(rgb(lerp_color(bg_card, border, 0.25)))
                    .text_size(px(small_sz))
                    .text_color(rgb(muted))
                    .child(vault_badge),
            )
            .child(
                div()
                    .id("pw-master-input")
                    .w_full()
                    .h(px(s(34.0)))
                    .px(px(s(10.0)))
                    .rounded(px(7.0))
                    .bg(rgb(bg_inspector))
                    .border_1()
                    .border_color(rgb(if master_focused {
                        accent_blue
                    } else {
                        border
                    }))
                    .flex()
                    .items_center()
                    .when(!self.unlock_busy, |d| d.cursor_text())
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _ev, _w, cx| {
                            if this.unlock_busy {
                                return;
                            }
                            this.set_active_field(ActiveField::MasterPassword);
                            cx.notify();
                        }),
                    )
                    .child(render_input_line_with_caret(
                        master_masked,
                        master_placeholder,
                        master_focused,
                        master_caret_visible,
                        font_sz,
                        fg,
                        muted,
                    )),
            );

        if self.pin_configured && vault_exists && !self.unlock_busy {
            let toggle_text = if pin_mode {
                self.tr("Use Master Password").to_string()
            } else {
                self.tr("Use Quick PIN").to_string()
            };
            card = card.child(
                div()
                    .w_full()
                    .flex()
                    .justify_end()
                    .child(
                        div()
                            .id("pw-toggle-pin-mode")
                            .text_size(px(small_sz))
                            .text_color(rgb(accent_blue))
                            .cursor_pointer()
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _ev, _w, cx| {
                                    if this.unlock_busy {
                                        return;
                                    }
                                    this.use_pin_unlock = !this.use_pin_unlock;
                                    this.master_input.clear();
                                    this.unlock_error = None;
                                    this.set_active_field(ActiveField::MasterPassword);
                                    cx.notify();
                                }),
                            )
                            .child(toggle_text),
                    ),
            );
        }

        if let Some(ref err) = self.unlock_error {
            card = card.child(
                div()
                    .w_full()
                    .px(px(s(10.0)))
                    .py(px(s(6.0)))
                    .rounded(px(6.0))
                    .bg(rgb(if dark { 0x452224 } else { 0xFDECEC }))
                    .text_size(px(small_sz))
                    .text_color(rgb(if dark { 0xFF8585 } else { 0xB42318 }))
                    .child(err.clone()),
            );
        }

        card = card.child(
            div()
                .w_full()
                .flex()
                .gap(px(s(8.0)))
                .child(
                    div()
                        .id("pw-btn-unlock")
                        .flex_1()
                        .h(px(s(32.0)))
                        .rounded(px(7.0))
                        .bg(rgb(if self.unlock_busy { border } else { accent_blue }))
                        .flex()
                        .items_center()
                        .justify_center()
                        .text_size(px(font_sz))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgb(if self.unlock_busy { muted } else { 0xFFFFFF }))
                        .when(!self.unlock_busy, |d| d.cursor_pointer())
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, _ev, _w, cx| {
                                this.unlock_vault(cx);
                            }),
                        )
                        .child(primary_label),
                ),
        );

        div()
            .id("pw-inspector-pane")
            .flex_1()
            .min_h_0()
            .bg(rgb(bg_inspector))
            .flex()
            .items_center()
            .justify_center()
            .child(card)
    }

    #[allow(clippy::too_many_arguments)]
    fn render_modal(
        &self,
        bg_card: u32,
        border: u32,
        hairline: u32,
        fg: u32,
        muted: u32,
        accent_blue: u32,
        font_sz: f32,
        small_sz: f32,
        ui_scale: f32,
        dark: bool,
        cx: &mut Context<Self>,
    ) -> gpui::Stateful<gpui::Div> {
        let s = |v: f32| (v * ui_scale).round();
        let dialog_content: gpui::Div = match &self.modal {
            ActiveModal::Generator => {
                let st = if self.gen_passphrase_mode {
                    evaluate_passphrase_strength(&self.gen_phrase_opts)
                } else {
                    evaluate_strength(self.gen_preview.expose())
                };
                let strength_line = self.tr(st.level.label_key()).to_string();
                let chip_bg = lerp_color(bg_card, border, 0.28);
                let controls = if !self.gen_passphrase_mode {
                    let cur_len = self.gen_pw_opts.length;
                    let sym_on = self.gen_pw_opts.symbols;
                    let dig_on = self.gen_pw_opts.digits;
                    let no_ambig = self.gen_pw_opts.exclude_ambiguous;
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(s(8.0)))
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .justify_between()
                                .child(
                                    div()
                                        .text_size(px(small_sz))
                                        .text_color(rgb(muted))
                                        .child(self.tr("Length").to_string()),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap(px(s(8.0)))
                                        .child(
                                            div()
                                                .id("gen-len-dec")
                                                .w(px(s(26.0)))
                                                .h(px(s(24.0)))
                                                .rounded(px(5.0))
                                                .bg(rgb(chip_bg))
                                                .border_1()
                                                .border_color(rgb(border))
                                                .flex()
                                                .items_center()
                                                .justify_center()
                                                .text_size(px(font_sz))
                                                .font_weight(FontWeight::BOLD)
                                                .text_color(rgb(fg))
                                                .cursor_pointer()
                                                .on_mouse_down(
                                                    MouseButton::Left,
                                                    cx.listener(|this, _ev, _w, cx| {
                                                        this.gen_pw_opts.length = this
                                                            .gen_pw_opts
                                                            .length
                                                            .saturating_sub(1)
                                                            .max(8);
                                                        this.regenerate_preview();
                                                        cx.notify();
                                                    }),
                                                )
                                                .child("-"),
                                        )
                                        .child(
                                            div()
                                                .w(px(s(32.0)))
                                                .flex()
                                                .justify_center()
                                                .text_size(px(font_sz))
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .text_color(rgb(fg))
                                                .child(cur_len.to_string()),
                                        )
                                        .child(
                                            div()
                                                .id("gen-len-inc")
                                                .w(px(s(26.0)))
                                                .h(px(s(24.0)))
                                                .rounded(px(5.0))
                                                .bg(rgb(chip_bg))
                                                .border_1()
                                                .border_color(rgb(border))
                                                .flex()
                                                .items_center()
                                                .justify_center()
                                                .text_size(px(font_sz))
                                                .font_weight(FontWeight::BOLD)
                                                .text_color(rgb(fg))
                                                .cursor_pointer()
                                                .on_mouse_down(
                                                    MouseButton::Left,
                                                    cx.listener(|this, _ev, _w, cx| {
                                                        this.gen_pw_opts.length =
                                                            (this.gen_pw_opts.length + 1).min(128);
                                                        this.regenerate_preview();
                                                        cx.notify();
                                                    }),
                                                )
                                                .child("+"),
                                        ),
                                ),
                        )
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(s(6.0)))
                                .child(
                                    div()
                                        .id("gen-opt-symbols")
                                        .h(px(s(24.0)))
                                        .px(px(s(9.0)))
                                        .rounded(px(6.0))
                                        .bg(rgb(if sym_on { accent_blue } else { chip_bg }))
                                        .flex()
                                        .items_center()
                                        .text_size(px(small_sz))
                                        .text_color(rgb(if sym_on { 0xFFFFFF } else { fg }))
                                        .cursor_pointer()
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(|this, _ev, _w, cx| {
                                                let o = &mut this.gen_pw_opts;
                                                if !o.symbols
                                                    || o.lowercase
                                                    || o.uppercase
                                                    || o.digits
                                                {
                                                    o.symbols = !o.symbols;
                                                    this.regenerate_preview();
                                                    cx.notify();
                                                }
                                            }),
                                        )
                                        .child(self.tr("Symbols").to_string()),
                                )
                                .child(
                                    div()
                                        .id("gen-opt-digits")
                                        .h(px(s(24.0)))
                                        .px(px(s(9.0)))
                                        .rounded(px(6.0))
                                        .bg(rgb(if dig_on { accent_blue } else { chip_bg }))
                                        .flex()
                                        .items_center()
                                        .text_size(px(small_sz))
                                        .text_color(rgb(if dig_on { 0xFFFFFF } else { fg }))
                                        .cursor_pointer()
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(|this, _ev, _w, cx| {
                                                let o = &mut this.gen_pw_opts;
                                                if !o.digits
                                                    || o.lowercase
                                                    || o.uppercase
                                                    || o.symbols
                                                {
                                                    o.digits = !o.digits;
                                                    this.regenerate_preview();
                                                    cx.notify();
                                                }
                                            }),
                                        )
                                        .child(self.tr("Digits").to_string()),
                                )
                                .child(
                                    div()
                                        .id("gen-opt-no-ambig")
                                        .h(px(s(24.0)))
                                        .px(px(s(9.0)))
                                        .rounded(px(6.0))
                                        .bg(rgb(if no_ambig { accent_blue } else { chip_bg }))
                                        .flex()
                                        .items_center()
                                        .text_size(px(small_sz))
                                        .text_color(rgb(if no_ambig { 0xFFFFFF } else { fg }))
                                        .cursor_pointer()
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(|this, _ev, _w, cx| {
                                                this.gen_pw_opts.exclude_ambiguous =
                                                    !this.gen_pw_opts.exclude_ambiguous;
                                                this.regenerate_preview();
                                                cx.notify();
                                            }),
                                        )
                                        .child(self.tr("No Ambiguous").to_string()),
                                ),
                        )
                } else {
                    let cur_words = self.gen_phrase_opts.words;
                    let cap_on = self.gen_phrase_opts.capitalize;
                    let num_on = self.gen_phrase_opts.include_number;
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(s(8.0)))
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .justify_between()
                                .child(
                                    div()
                                        .text_size(px(small_sz))
                                        .text_color(rgb(muted))
                                        .child(self.tr("Words").to_string()),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap(px(s(8.0)))
                                        .child(
                                            div()
                                                .id("gen-words-dec")
                                                .w(px(s(26.0)))
                                                .h(px(s(24.0)))
                                                .rounded(px(5.0))
                                                .bg(rgb(chip_bg))
                                                .border_1()
                                                .border_color(rgb(border))
                                                .flex()
                                                .items_center()
                                                .justify_center()
                                                .text_size(px(font_sz))
                                                .font_weight(FontWeight::BOLD)
                                                .text_color(rgb(fg))
                                                .cursor_pointer()
                                                .on_mouse_down(
                                                    MouseButton::Left,
                                                    cx.listener(|this, _ev, _w, cx| {
                                                        this.gen_phrase_opts.words = this
                                                            .gen_phrase_opts
                                                            .words
                                                            .saturating_sub(1)
                                                            .max(3);
                                                        this.regenerate_preview();
                                                        cx.notify();
                                                    }),
                                                )
                                                .child("-"),
                                        )
                                        .child(
                                            div()
                                                .w(px(s(32.0)))
                                                .flex()
                                                .justify_center()
                                                .text_size(px(font_sz))
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .text_color(rgb(fg))
                                                .child(cur_words.to_string()),
                                        )
                                        .child(
                                            div()
                                                .id("gen-words-inc")
                                                .w(px(s(26.0)))
                                                .h(px(s(24.0)))
                                                .rounded(px(5.0))
                                                .bg(rgb(chip_bg))
                                                .border_1()
                                                .border_color(rgb(border))
                                                .flex()
                                                .items_center()
                                                .justify_center()
                                                .text_size(px(font_sz))
                                                .font_weight(FontWeight::BOLD)
                                                .text_color(rgb(fg))
                                                .cursor_pointer()
                                                .on_mouse_down(
                                                    MouseButton::Left,
                                                    cx.listener(|this, _ev, _w, cx| {
                                                        this.gen_phrase_opts.words =
                                                            (this.gen_phrase_opts.words + 1)
                                                                .min(12);
                                                        this.regenerate_preview();
                                                        cx.notify();
                                                    }),
                                                )
                                                .child("+"),
                                        ),
                                ),
                        )
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(s(6.0)))
                                .child(
                                    div()
                                        .id("gen-opt-cap")
                                        .h(px(s(24.0)))
                                        .px(px(s(9.0)))
                                        .rounded(px(6.0))
                                        .bg(rgb(if cap_on { accent_blue } else { chip_bg }))
                                        .flex()
                                        .items_center()
                                        .text_size(px(small_sz))
                                        .text_color(rgb(if cap_on { 0xFFFFFF } else { fg }))
                                        .cursor_pointer()
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(|this, _ev, _w, cx| {
                                                this.gen_phrase_opts.capitalize =
                                                    !this.gen_phrase_opts.capitalize;
                                                this.regenerate_preview();
                                                cx.notify();
                                            }),
                                        )
                                        .child(self.tr("Capitalize").to_string()),
                                )
                                .child(
                                    div()
                                        .id("gen-opt-num")
                                        .h(px(s(24.0)))
                                        .px(px(s(9.0)))
                                        .rounded(px(6.0))
                                        .bg(rgb(if num_on { accent_blue } else { chip_bg }))
                                        .flex()
                                        .items_center()
                                        .text_size(px(small_sz))
                                        .text_color(rgb(if num_on { 0xFFFFFF } else { fg }))
                                        .cursor_pointer()
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(|this, _ev, _w, cx| {
                                                this.gen_phrase_opts.include_number =
                                                    !this.gen_phrase_opts.include_number;
                                                this.regenerate_preview();
                                                cx.notify();
                                            }),
                                        )
                                        .child(self.tr("Include Number").to_string()),
                                ),
                        )
                };
                div()
                    .w(px(s(440.0)))
                    .p(px(s(20.0)))
                    .rounded(px(12.0))
                    .bg(rgb(bg_card))
                    .border_1()
                    .border_color(rgb(border))
                    .flex()
                    .flex_col()
                    .gap(px(s(12.0)))
                    .child(
                        div()
                            .text_size(px((font_sz * 1.2).round()))
                            .font_weight(FontWeight::BOLD)
                            .text_color(rgb(fg))
                            .child(self.tr("Password Generator…").trim_end_matches('…').to_string()),
                    )
                    .child(
                        div()
                            .flex()
                            .gap(px(s(8.0)))
                            .child(
                                div()
                                    .id("gen-mode-pw")
                                    .flex_1()
                                    .h(px(s(28.0)))
                                    .rounded(px(6.0))
                                    .bg(rgb(if !self.gen_passphrase_mode {
                                        accent_blue
                                    } else {
                                        chip_bg
                                    }))
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .text_size(px(small_sz))
                                    .text_color(rgb(if !self.gen_passphrase_mode {
                                        0xFFFFFF
                                    } else {
                                        fg
                                    }))
                                    .cursor_pointer()
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _ev, _w, cx| {
                                            this.gen_passphrase_mode = false;
                                            this.regenerate_preview();
                                            cx.notify();
                                        }),
                                    )
                                    .child(self.tr("Generate Password").to_string()),
                            )
                            .child(
                                div()
                                    .id("gen-mode-phrase")
                                    .flex_1()
                                    .h(px(s(28.0)))
                                    .rounded(px(6.0))
                                    .bg(rgb(if self.gen_passphrase_mode {
                                        accent_blue
                                    } else {
                                        chip_bg
                                    }))
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .text_size(px(small_sz))
                                    .text_color(rgb(if self.gen_passphrase_mode {
                                        0xFFFFFF
                                    } else {
                                        fg
                                    }))
                                    .cursor_pointer()
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _ev, _w, cx| {
                                            this.gen_passphrase_mode = true;
                                            this.regenerate_preview();
                                            cx.notify();
                                        }),
                                    )
                                    .child(self.tr("Generate Passphrase").to_string()),
                            ),
                    )
                    .child(
                        div()
                            .p(px(s(12.0)))
                            .rounded(px(8.0))
                            .bg(rgb(lerp_color(bg_card, self.theme.panel_bg, 0.55)))
                            .border_1()
                            .border_color(rgb(hairline))
                            .text_size(px((font_sz * 1.12).round()))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(fg))
                            .child(self.gen_preview.expose().to_string()),
                    )
                    .child(
                        div()
                            .text_size(px(small_sz))
                            .text_color(rgb(muted))
                            .child(strength_line),
                    )
                    .child(controls)
                    .child(
                        div()
                            .flex()
                            .justify_end()
                            .gap(px(s(8.0)))
                            .child(
                                div()
                                    .id("gen-regen")
                                    .h(px(s(28.0)))
                                    .px(px(s(12.0)))
                                    .rounded(px(6.0))
                                    .border_1()
                                    .border_color(rgb(border))
                                    .flex()
                                    .items_center()
                                    .text_size(px(small_sz))
                                    .text_color(rgb(fg))
                                    .cursor_pointer()
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _ev, _w, cx| {
                                            this.regenerate_preview();
                                            cx.notify();
                                        }),
                                    )
                                    .child(self.tr("Generate").to_string()),
                            )
                            .child(
                                div()
                                    .id("gen-copy")
                                    .h(px(s(28.0)))
                                    .px(px(s(12.0)))
                                    .rounded(px(6.0))
                                    .bg(rgb(accent_blue))
                                    .flex()
                                    .items_center()
                                    .text_size(px(small_sz))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgb(0xFFFFFF))
                                    .cursor_pointer()
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _ev, _w, cx| {
                                            let val = this.gen_preview.clone();
                                            this.copy_secret(val.expose(), true, cx);
                                        }),
                                    )
                                    .child(self.tr("Copy").to_string()),
                            )
                            .child(
                                div()
                                    .id("gen-close")
                                    .h(px(s(28.0)))
                                    .px(px(s(12.0)))
                                    .rounded(px(6.0))
                                    .border_1()
                                    .border_color(rgb(border))
                                    .flex()
                                    .items_center()
                                    .text_size(px(small_sz))
                                    .text_color(rgb(fg))
                                    .cursor_pointer()
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _ev, _w, cx| {
                                            this.close_modal();
                                            cx.notify();
                                        }),
                                    )
                                    .child(self.tr("Close").to_string()),
                            ),
                    )
            }
            ActiveModal::Audit => {
                let report = self
                    .vault
                    .as_ref()
                    .map(Vault::audit)
                    .unwrap_or_default();
                let row_bg = lerp_color(bg_card, self.theme.panel_bg, 0.45);
                let audit_row = |id: &'static str,
                                 label: String,
                                 count: usize,
                                 filter: AuditFilter,
                                 cx: &mut Context<Self>| {
                    let clickable = count > 0;
                    div()
                        .id(id)
                        .h(px(s(34.0)))
                        .px(px(s(12.0)))
                        .rounded(px(8.0))
                        .bg(rgb(row_bg))
                        .border_1()
                        .border_color(rgb(hairline))
                        .flex()
                        .items_center()
                        .justify_between()
                        .when(clickable, |d| d.cursor_pointer())
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, _ev, _w, cx| {
                                if clickable {
                                    this.apply_audit_filter(filter, cx);
                                }
                            }),
                        )
                        .child(
                            div()
                                .text_size(px(font_sz))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(rgb(if clickable { fg } else { muted }))
                                .child(label),
                        )
                        .child(
                            div()
                                .px(px(s(8.0)))
                                .py(px(s(2.0)))
                                .rounded(px(10.0))
                                .bg(rgb(if clickable {
                                    accent_blue
                                } else {
                                    lerp_color(bg_card, border, 0.25)
                                }))
                                .text_size(px(small_sz))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgb(if clickable { 0xFFFFFF } else { muted }))
                                .child(count.to_string()),
                        )
                };
                div()
                    .w(px(s(420.0)))
                    .p(px(s(20.0)))
                    .rounded(px(12.0))
                    .bg(rgb(bg_card))
                    .border_1()
                    .border_color(rgb(border))
                    .flex()
                    .flex_col()
                    .gap(px(s(12.0)))
                    .child(
                        div()
                            .text_size(px((font_sz * 1.2).round()))
                            .font_weight(FontWeight::BOLD)
                            .text_color(rgb(fg))
                            .child(self.tr("Security Audit").to_string()),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(s(8.0)))
                            .child(audit_row(
                                "audit-jump-weak",
                                self.tr("Weak Passwords").to_string(),
                                report.weak_entry_ids.len(),
                                AuditFilter::Weak,
                                cx,
                            ))
                            .child(audit_row(
                                "audit-jump-reused",
                                self.tr("Reused Passwords").to_string(),
                                report.reused_entry_ids.len(),
                                AuditFilter::Reused,
                                cx,
                            ))
                            .child(audit_row(
                                "audit-jump-missing-2fa",
                                self.tr("Missing 2FA").to_string(),
                                report.missing_totp_ids.len(),
                                AuditFilter::MissingTotp,
                                cx,
                            )),
                    )
                    .child(
                        div()
                            .flex()
                            .justify_end()
                            .child(
                                div()
                                    .id("audit-close")
                                    .h(px(s(28.0)))
                                    .px(px(s(14.0)))
                                    .rounded(px(6.0))
                                    .bg(rgb(accent_blue))
                                    .flex()
                                    .items_center()
                                    .text_size(px(small_sz))
                                    .text_color(rgb(0xFFFFFF))
                                    .cursor_pointer()
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _ev, _w, cx| {
                                            this.close_modal();
                                            cx.notify();
                                        }),
                                    )
                                    .child(self.tr("Close").to_string()),
                            ),
                    )
            }
            ActiveModal::EditItem { editing_id } => {
                let modal_title = self.edit_modal_title(editing_id.as_deref());
                let field_bg = lerp_color(bg_card, self.theme.panel_bg, if dark { 0.45 } else { 0.35 });
                let chip_bg = lerp_color(bg_card, border, 0.28);
                let mask_or_show = |sec: &SecretString| {
                    if self.reveal_edit_secrets || sec.is_empty() {
                        sec.expose().to_string()
                    } else {
                        masked_bullets_clamped(sec, 1, 24)
                    }
                };
                let caret_visible = self.caret_blink.is_visible();
                let field = |id: &'static str,
                             label: String,
                             val: String,
                             target: ActiveField,
                             cx: &mut Context<Self>| {
                    let focused = self.active_field == target;
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(2.0))
                        .child(
                            div()
                                .text_size(px(small_sz))
                                .text_color(rgb(muted))
                                .child(label),
                        )
                        .child(
                            div()
                                .id(id)
                                .h(px(s(28.0)))
                                .px(px(s(9.0)))
                                .rounded(px(6.0))
                                .bg(rgb(field_bg))
                                .border_1()
                                .border_color(rgb(if focused { accent_blue } else { border }))
                                .flex()
                                .items_center()
                                .cursor_text()
                                .on_mouse_down(
                                    MouseButton::Left,
                                    cx.listener(move |this, _ev, _w, cx| {
                                        this.set_active_field(target);
                                        cx.notify();
                                    }),
                                )
                                .child(render_input_line_with_caret(
                                    if val.is_empty() { None } else { Some(val) },
                                    String::new(),
                                    focused,
                                    focused && caret_visible,
                                    font_sz,
                                    fg,
                                    muted,
                                )),
                        )
                };

                let kind_specs = [
                    ("ed-kind-login", self.tr("Login").to_string(), EntryKind::Login),
                    ("ed-kind-api", self.tr("API Token").to_string(), EntryKind::ApiToken),
                    ("ed-kind-ssh", self.tr("SSH Key").to_string(), EntryKind::SshKey),
                    ("ed-kind-note", self.tr("Note").to_string(), EntryKind::Note),
                ];
                let mut kind_row = div()
                    .flex()
                    .items_center()
                    .gap(px(s(6.0)))
                    .child(
                        div()
                            .w(px(s(48.0)))
                            .text_size(px(small_sz))
                            .text_color(rgb(muted))
                            .child(self.tr("Type").to_string()),
                    );
                for (id, label, kind) in kind_specs {
                    let active = self.draft.kind == kind;
                    kind_row = kind_row.child(
                        div()
                            .id(id)
                            .h(px(s(24.0)))
                            .px(px(s(9.0)))
                            .rounded(px(6.0))
                            .bg(rgb(if active { accent_blue } else { chip_bg }))
                            .flex()
                            .items_center()
                            .text_size(px(small_sz))
                            .font_weight(if active {
                                FontWeight::SEMIBOLD
                            } else {
                                FontWeight::NORMAL
                            })
                            .text_color(rgb(if active { 0xFFFFFF } else { fg }))
                            .cursor_pointer()
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, _ev, _w, cx| {
                                    this.draft.kind = kind;
                                    cx.notify();
                                }),
                            )
                            .child(label),
                    );
                }

                let mut group_names: Vec<String> = self
                    .vault
                    .as_ref()
                    .map(|v| v.groups.clone())
                    .unwrap_or_else(|| vec!["Personal".to_string()]);
                if !self.draft.vault_group.trim().is_empty()
                    && !group_names
                        .iter()
                        .any(|g| g.eq_ignore_ascii_case(&self.draft.vault_group))
                {
                    group_names.push(self.draft.vault_group.clone());
                }
                let mut group_row = div()
                    .flex()
                    .items_center()
                    .gap(px(s(6.0)))
                    .child(
                        div()
                            .w(px(s(48.0)))
                            .text_size(px(small_sz))
                            .text_color(rgb(muted))
                            .child(self.tr("Vault").to_string()),
                    );
                for (idx, gname) in group_names.into_iter().enumerate() {
                    let active = self.draft.vault_group.eq_ignore_ascii_case(&gname);
                    let click_g = gname.clone();
                    group_row = group_row.child(
                        div()
                            .id(SharedString::from(format!("ed-group-{idx}")))
                            .h(px(s(24.0)))
                            .px(px(s(9.0)))
                            .rounded(px(6.0))
                            .bg(rgb(if active { accent_blue } else { chip_bg }))
                            .flex()
                            .items_center()
                            .text_size(px(small_sz))
                            .font_weight(if active {
                                FontWeight::SEMIBOLD
                            } else {
                                FontWeight::NORMAL
                            })
                            .text_color(rgb(if active { 0xFFFFFF } else { fg }))
                            .cursor_pointer()
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, _ev, _w, cx| {
                                    this.draft.vault_group = click_g.clone();
                                    cx.notify();
                                }),
                            )
                            .child(gname),
                    );
                }

                let totp_label = self.tr_fmt(
                    "{label} (Secret key or setup link)",
                    &[("{label}", self.tr("Verification Code"))],
                );
                div()
                    .w(px(s(460.0)))
                    .p(px(s(16.0)))
                    .rounded(px(12.0))
                    .bg(rgb(bg_card))
                    .border_1()
                    .border_color(rgb(border))
                    .flex()
                    .flex_col()
                    .gap(px(s(6.0)))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_size(px((font_sz * 1.2).round()))
                                    .font_weight(FontWeight::BOLD)
                                    .text_color(rgb(fg))
                                    .child(modal_title),
                            )
                            .child(
                                div()
                                    .id("ed-reveal-secrets")
                                    .h(px(s(24.0)))
                                    .px(px(s(10.0)))
                                    .rounded(px(6.0))
                                    .border_1()
                                    .border_color(rgb(border))
                                    .flex()
                                    .items_center()
                                    .text_size(px(small_sz))
                                    .text_color(rgb(fg))
                                    .cursor_pointer()
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _ev, _w, cx| {
                                            this.reveal_edit_secrets = !this.reveal_edit_secrets;
                                            cx.notify();
                                        }),
                                    )
                                    .child(if self.reveal_edit_secrets {
                                        self.tr("Hide").to_string()
                                    } else {
                                        self.tr("Show").to_string()
                                    }),
                            ),
                    )
                    .child(kind_row)
                    .child(group_row)
                    .child(field(
                        "ed-title",
                        self.tr("Title").to_string(),
                        self.draft.title.clone(),
                        ActiveField::EditTitle,
                        cx,
                    ))
                    .child(field(
                        "ed-user",
                        self.tr("User Name").to_string(),
                        self.draft.username.clone(),
                        ActiveField::EditUser,
                        cx,
                    ))
                    .child(field(
                        "ed-pass",
                        self.tr("Password").to_string(),
                        mask_or_show(&self.draft.password),
                        ActiveField::EditPassword,
                        cx,
                    ))
                    .child(field(
                        "ed-url",
                        self.tr("Website").to_string(),
                        self.draft.url.clone(),
                        ActiveField::EditUrl,
                        cx,
                    ))
                    .child(field(
                        "ed-totp",
                        totp_label,
                        mask_or_show(&self.draft.totp_uri),
                        ActiveField::EditTotp,
                        cx,
                    ))
                    .child(field(
                        "ed-api-token",
                        self.tr("API Token").to_string(),
                        mask_or_show(&self.draft.api_token),
                        ActiveField::EditApiToken,
                        cx,
                    ))
                    .child(field(
                        "ed-notes",
                        self.tr("Notes").to_string(),
                        self.draft.notes.clone(),
                        ActiveField::EditNotes,
                        cx,
                    ))
                    .child(
                        div()
                            .flex()
                            .justify_between()
                            .pt(px(s(4.0)))
                            .child(
                                div()
                                    .id("ed-gen-ssh")
                                    .h(px(s(28.0)))
                                    .px(px(s(10.0)))
                                    .rounded(px(6.0))
                                    .border_1()
                                    .border_color(rgb(border))
                                    .flex()
                                    .items_center()
                                    .text_size(px(small_sz))
                                    .text_color(rgb(fg))
                                    .cursor_pointer()
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _ev, _w, cx| {
                                            if let Ok(pair) =
                                                generate_ed25519_keypair(&this.draft.username)
                                            {
                                                let slug: String = this
                                                    .draft
                                                    .title
                                                    .chars()
                                                    .map(|c| {
                                                        if c.is_ascii_alphanumeric() {
                                                            c.to_ascii_lowercase()
                                                        } else {
                                                            '_'
                                                        }
                                                    })
                                                    .take(24)
                                                    .collect();
                                                let clean_slug = slug.trim_matches('_');
                                                let base = if clean_slug.is_empty() {
                                                    "renku".to_string()
                                                } else {
                                                    clean_slug.to_string()
                                                };
                                                this.draft.ssh_key_name =
                                                    format!("id_ed25519_{base}.pub");
                                                this.draft.ssh_public_key = pair.public_key_openssh;
                                                this.draft.ssh_private_key = pair.private_key_pem;
                                                this.draft.ssh_fingerprint = pair.fingerprint_sha256;
                                                if matches!(
                                                    this.draft.kind,
                                                    EntryKind::Login | EntryKind::Note
                                                ) {
                                                    this.draft.kind = EntryKind::SshKey;
                                                }
                                                let msg = this
                                                    .tr("Generated Ed25519 SSH keypair.")
                                                    .to_string();
                                                this.show_toast(msg);
                                                cx.notify();
                                            }
                                        }),
                                    )
                                    .child(self.tr("Generate SSH Key").to_string()),
                            )
                            .child(
                                div()
                                    .flex()
                                    .gap(px(s(8.0)))
                                    .child(
                                        div()
                                            .id("ed-cancel")
                                            .h(px(s(28.0)))
                                            .px(px(s(12.0)))
                                            .rounded(px(6.0))
                                            .border_1()
                                            .border_color(rgb(border))
                                            .flex()
                                            .items_center()
                                            .text_size(px(small_sz))
                                            .text_color(rgb(fg))
                                            .cursor_pointer()
                                            .on_mouse_down(
                                                MouseButton::Left,
                                                cx.listener(|this, _ev, _w, cx| {
                                                    this.close_modal();
                                                    cx.notify();
                                                }),
                                            )
                                            .child(self.tr("Cancel").to_string()),
                                    )
                                    .child(
                                        div()
                                            .id("ed-save")
                                            .h(px(s(28.0)))
                                            .px(px(s(14.0)))
                                            .rounded(px(6.0))
                                            .bg(rgb(accent_blue))
                                            .flex()
                                            .items_center()
                                            .text_size(px(small_sz))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(rgb(0xFFFFFF))
                                            .cursor_pointer()
                                            .on_mouse_down(
                                                MouseButton::Left,
                                                cx.listener(|this, _ev, _w, cx| {
                                                    this.commit_edit_draft(cx);
                                                }),
                                            )
                                            .child(self.tr("Save").to_string()),
                                    ),
                            ),
                    )
            }
            ActiveModal::ConfirmPurge { title, .. } => {
                let danger_bg = if dark { 0xB42318 } else { 0xD92D20 };
                let body_msg = self.tr_fmt(
                    "Permanently delete '{title}'? This cannot be undone.",
                    &[("{title}", title.as_str())],
                );
                div()
                    .w(px(s(400.0)))
                    .p(px(s(20.0)))
                    .rounded(px(12.0))
                    .bg(rgb(bg_card))
                    .border_1()
                    .border_color(rgb(border))
                    .flex()
                    .flex_col()
                    .gap(px(s(14.0)))
                    .child(
                        div()
                            .text_size(px((font_sz * 1.2).round()))
                            .font_weight(FontWeight::BOLD)
                            .text_color(rgb(fg))
                            .child(self.tr("Purge Permanently").to_string()),
                    )
                    .child(
                        div()
                            .text_size(px(font_sz))
                            .text_color(rgb(muted))
                            .child(body_msg),
                    )
                    .child(
                        div()
                            .flex()
                            .justify_end()
                            .gap(px(s(8.0)))
                            .child(
                                div()
                                    .id("purge-cancel")
                                    .h(px(s(28.0)))
                                    .px(px(s(12.0)))
                                    .rounded(px(6.0))
                                    .border_1()
                                    .border_color(rgb(border))
                                    .flex()
                                    .items_center()
                                    .text_size(px(small_sz))
                                    .text_color(rgb(fg))
                                    .cursor_pointer()
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _ev, _w, cx| {
                                            this.close_modal();
                                            cx.notify();
                                        }),
                                    )
                                    .child(self.tr("Cancel").to_string()),
                            )
                            .child(
                                div()
                                    .id("purge-confirm")
                                    .h(px(s(28.0)))
                                    .px(px(s(14.0)))
                                    .rounded(px(6.0))
                                    .bg(rgb(danger_bg))
                                    .flex()
                                    .items_center()
                                    .text_size(px(small_sz))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgb(0xFFFFFF))
                                    .cursor_pointer()
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _ev, _w, cx| {
                                            this.confirm_purge_selected(cx);
                                        }),
                                    )
                                    .child(self.tr("Purge Permanently").to_string()),
                            ),
                    )
            }
            ActiveModal::SetQuickPin => {
                let pin_placeholder = self.tr("Quick PIN").to_string();
                let masked_pin = if self.pin_draft.is_empty() {
                    None
                } else {
                    Some(masked_bullets(&self.pin_draft))
                };
                let pin_focused = !self.pin_busy && self.active_field == ActiveField::QuickPinInput;
                let caret_visible = self.caret_blink.is_visible();
                div()
                    .w(px(s(400.0)))
                    .p(px(s(20.0)))
                    .rounded(px(12.0))
                    .bg(rgb(bg_card))
                    .border_1()
                    .border_color(rgb(border))
                    .flex()
                    .flex_col()
                    .gap(px(s(12.0)))
                    .child(
                        div()
                            .text_size(px((font_sz * 1.2).round()))
                            .font_weight(FontWeight::BOLD)
                            .text_color(rgb(fg))
                            .child(self.tr("Set Quick PIN").to_string()),
                    )
                    .child(
                        div()
                            .text_size(px(small_sz))
                            .text_color(rgb(muted))
                            .child(
                                self.tr("Enter a 4–8 digit PIN to unlock your vault quickly (5-attempt lockout).")
                                    .to_string(),
                            ),
                    )
                    .child(
                        div()
                            .id("quick-pin-input")
                            .w_full()
                            .h(px(s(32.0)))
                            .px(px(s(10.0)))
                            .rounded(px(7.0))
                            .bg(rgb(if dark { 0x1E2024 } else { 0xF5F6F8 }))
                            .border_1()
                            .border_color(rgb(accent_blue))
                            .flex()
                            .items_center()
                            .child(render_input_line_with_caret(
                                masked_pin,
                                pin_placeholder,
                                pin_focused,
                                pin_focused && caret_visible,
                                font_sz,
                                fg,
                                muted,
                            )),
                    )
                    .when_some(self.pin_error.clone(), |el, err| {
                        el.child(
                            div()
                                .text_size(px(small_sz))
                                .text_color(rgb(if dark { 0xFF8585 } else { 0xB42318 }))
                                .child(err),
                        )
                    })
                    .child(
                        div()
                            .flex()
                            .justify_end()
                            .gap(px(s(8.0)))
                            .child(
                                div()
                                    .id("pin-cancel")
                                    .h(px(s(28.0)))
                                    .px(px(s(12.0)))
                                    .rounded(px(6.0))
                                    .border_1()
                                    .border_color(rgb(border))
                                    .flex()
                                    .items_center()
                                    .text_size(px(small_sz))
                                    .text_color(rgb(fg))
                                    .cursor_pointer()
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _ev, _w, cx| {
                                            this.close_modal();
                                            cx.notify();
                                        }),
                                    )
                                    .child(self.tr("Cancel").to_string()),
                            )
                            .child(
                                div()
                                    .id("pin-save")
                                    .h(px(s(28.0)))
                                    .px(px(s(14.0)))
                                    .rounded(px(6.0))
                                    .bg(rgb(if self.pin_busy {
                                        border
                                    } else {
                                        accent_blue
                                    }))
                                    .flex()
                                    .items_center()
                                    .text_size(px(small_sz))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgb(if self.pin_busy {
                                        muted
                                    } else {
                                        0xFFFFFF
                                    }))
                                    .when(!self.pin_busy, |d| d.cursor_pointer())
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(|this, _ev, _w, cx| {
                                            this.commit_quick_pin(cx);
                                        }),
                                    )
                                    .child(if self.pin_busy {
                                        self.tr("Saving…").to_string()
                                    } else {
                                        self.tr("Save").to_string()
                                    }),
                            ),
                    )
            }
            ActiveModal::None => div(),
        };

        div()
            .id("pw-modal-backdrop")
            .absolute()
            .inset_0()
            .occlude()
            .bg(gpui::rgba(0x0000_0055))
            .flex()
            .items_center()
            .justify_center()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _ev, _w, cx| {
                    this.close_modal();
                    cx.notify();
                }),
            )
            .child(
                div()
                    .on_mouse_down(MouseButton::Left, |_ev, _w, cx| {
                        cx.stop_propagation();
                    })
                    .child(dialog_content),
            )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum E2eAction {
    SleepMs(u64),
    WaitLocked(u64),
    ClearField,
    TypeText(String),
    TypeEnv(String),
    Key(String),
    Cmd(PwCmd),
    Marker(String),
}

fn parse_e2e_actions(script: &str) -> Vec<E2eAction> {
    let mut out = Vec::new();
    for line in script.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let (verb, rest) = match trimmed.split_once(char::is_whitespace) {
            Some((v, r)) => (v, r.trim()),
            None => (trimmed, ""),
        };
        match verb {
            "sleep" => {
                if let Ok(ms) = rest.parse::<u64>() {
                    out.push(E2eAction::SleepMs(ms.clamp(10, 10_000)));
                }
            }
            "wait_locked" => {
                if let Ok(ms) = rest.parse::<u64>() {
                    out.push(E2eAction::WaitLocked(ms.clamp(100, 15_000)));
                }
            }
            "clear" => out.push(E2eAction::ClearField),
            "type" if !rest.is_empty() => out.push(E2eAction::TypeText(rest.to_string())),
            "type_env" if !rest.is_empty() => out.push(E2eAction::TypeEnv(rest.to_string())),
            "key" if !rest.is_empty() => out.push(E2eAction::Key(rest.to_ascii_lowercase())),
            "marker" if !rest.is_empty() => out.push(E2eAction::Marker(rest.to_string())),
            "cmd" => {
                let cmd = match rest {
                    "new" => Some(PwCmd::NewItem),
                    "edit" => Some(PwCmd::EditSelected),
                    "save" => Some(PwCmd::SaveVault),
                    "gen" => Some(PwCmd::OpenGenerator),
                    "audit" => Some(PwCmd::OpenAudit),
                    "lock" => Some(PwCmd::LockVault),
                    "quit" => Some(PwCmd::Quit),
                    "copy-user" => Some(PwCmd::CopyUser),
                    "copy-pass" => Some(PwCmd::CopyPass),
                    "copy-totp" => Some(PwCmd::CopyTotp),
                    "delete" | "restore" => Some(PwCmd::DeleteOrRestore),
                    "purge" => Some(PwCmd::PurgeSelected),
                    "filter-all" => Some(PwCmd::FilterAll),
                    "filter-totp" => Some(PwCmd::FilterTotp),
                    "filter-ssh" => Some(PwCmd::FilterSsh),
                    "filter-api" => Some(PwCmd::FilterApi),
                    "filter-deleted" => Some(PwCmd::FilterDeleted),
                    _ => None,
                };
                if let Some(c) = cmd {
                    out.push(E2eAction::Cmd(c));
                }
            }
            _ => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use gpui::{
        AppContext, Application, Bounds, Keystroke, Modifiers, MouseMoveEvent, MouseUpEvent,
        PlatformInput, Point, WindowBounds, WindowOptions, size,
    };
    use gpui_renku::RenkuPlatform;
    use std::cell::Cell;
    use std::rc::Rc;

    fn mouse_down(button: MouseButton, x: f32, y: f32) -> PlatformInput {
        PlatformInput::MouseDown(MouseDownEvent {
            button,
            position: Point::new(px(x), px(y)),
            modifiers: Modifiers::default(),
            click_count: 1,
            first_mouse: false,
        })
    }

    #[allow(dead_code)]
    fn mouse_up(button: MouseButton, x: f32, y: f32) -> PlatformInput {
        PlatformInput::MouseUp(MouseUpEvent {
            button,
            position: Point::new(px(x), px(y)),
            modifiers: Modifiers::default(),
            click_count: 1,
        })
    }

    #[allow(dead_code)]
    fn mouse_move(pressed: Option<MouseButton>, x: f32, y: f32) -> PlatformInput {
        PlatformInput::MouseMove(MouseMoveEvent {
            position: Point::new(px(x), px(y)),
            pressed_button: pressed,
            modifiers: Modifiers::default(),
        })
    }

    fn key_down(key: &str) -> PlatformInput {
        PlatformInput::KeyDown(KeyDownEvent {
            keystroke: Keystroke {
                modifiers: Modifiers::default(),
                key: key.to_string(),
                key_char: None,
            },
            is_held: false,
            prefer_character_input: false,
        })
    }

    fn key_char(ch: &str) -> PlatformInput {
        PlatformInput::KeyDown(KeyDownEvent {
            keystroke: Keystroke {
                modifiers: Modifiers::default(),
                key: ch.to_ascii_lowercase(),
                key_char: Some(ch.to_string()),
            },
            is_held: false,
            prefer_character_input: true,
        })
    }

    fn key_cmd(key: &str) -> PlatformInput {
        PlatformInput::KeyDown(KeyDownEvent {
            keystroke: Keystroke {
                modifiers: Modifiers {
                    alt: true,
                    ..Modifiers::default()
                },
                key: key.to_string(),
                key_char: None,
            },
            is_held: false,
            prefer_character_input: false,
        })
    }

    fn create_test_kdbx_vault(tag: &str) -> (PathBuf, PathBuf, SecretString) {
        let tmp = std::env::temp_dir().join(format!(
            "renku_pw_ui_test_{}_{}",
            tag,
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let vault_path = tmp.join("TestVault.kdbx");
        let state_dir = tmp.join("state");
        std::fs::create_dir_all(&state_dir).unwrap();
        let master = SecretString::new("Master-Test-Pass!2026");

        let mut v = Vault::new("TestVault");
        v.path = Some(vault_path.clone());

        let mut gh = VaultEntry::new("GitHub").unwrap();
        gh.username = "alexdev".to_string();
        gh.password = SecretString::new("Strong#Pass-94!Harbor");
        gh.url = "https://github.com".to_string();
        gh.totp_uri = SecretString::new(
            "otpauth://totp/GitHub:alexdev?secret=JBSWY3DPEHPK3PXP&issuer=GitHub",
        );
        let pair = generate_ed25519_keypair("alex@renkuos").unwrap();
        gh.ssh_key_name = "id_ed25519_gh.pub".to_string();
        gh.ssh_public_key = pair.public_key_openssh;
        gh.ssh_private_key = pair.private_key_pem;
        gh.ssh_fingerprint = pair.fingerprint_sha256;
        gh.vault_group = "Personal".to_string();
        v.add_entry(gh);

        let mut cf = VaultEntry::new("Cloudflare").unwrap();
        cf.username = "ops@renkuos.org".to_string();
        cf.password = SecretString::new("password123"); // Weak!
        cf.url = "https://dash.cloudflare.com".to_string();
        cf.api_token = SecretString::new("cf_live_test_token_123456");
        cf.kind = EntryKind::ApiToken;
        cf.vault_group = "RenkuOS Infra".to_string();
        v.add_entry(cf);

        let mut dup1 = VaultEntry::new("Staging Web").unwrap();
        dup1.username = "staging".to_string();
        dup1.password = SecretString::new("Reused-Secret-Pass-99!");
        dup1.vault_group = "Work".to_string();
        v.add_entry(dup1);

        let mut dup2 = VaultEntry::new("Staging Admin").unwrap();
        dup2.username = "admin".to_string();
        dup2.password = SecretString::new("Reused-Secret-Pass-99!");
        dup2.vault_group = "Work".to_string();
        v.add_entry(dup2);

        save_vault_file(&vault_path, &v, &master, KdbxSaveOptions::fast_for_tests()).unwrap();
        (tmp, vault_path, master)
    }

    #[test]
    fn parses_e2e_action_script_safely() {
        let script = r#"
            # comment
            sleep 250
            type_env PW_MASTER
            key enter
            cmd gen
            cmd audit
            cmd new
            type Renku GUI Entry
            key tab
            wait_locked 5000
            marker /tmp/m1
        "#;
        let actions = parse_e2e_actions(script);
        assert_eq!(actions.len(), 10);
        assert_eq!(actions[0], E2eAction::SleepMs(250));
        assert_eq!(actions[1], E2eAction::TypeEnv("PW_MASTER".to_string()));
        assert_eq!(actions[2], E2eAction::Key("enter".to_string()));
        assert_eq!(actions[3], E2eAction::Cmd(PwCmd::OpenGenerator));
        assert_eq!(actions[4], E2eAction::Cmd(PwCmd::OpenAudit));
        assert_eq!(actions[5], E2eAction::Cmd(PwCmd::NewItem));
        assert_eq!(actions[6], E2eAction::TypeText("Renku GUI Entry".to_string()));
        assert_eq!(actions[7], E2eAction::Key("tab".to_string()));
        assert_eq!(actions[8], E2eAction::WaitLocked(5000));
        assert_eq!(actions[9], E2eAction::Marker("/tmp/m1".to_string()));
    }

    async fn wait_not_busy(
        handle: gpui::WindowHandle<PasswordsView>,
        cx: &mut gpui::AsyncApp,
    ) {
        for _ in 0..400 {
            let busy = handle
                .update(cx, |v, _, _| v.unlock_busy || v.save_busy || v.pin_busy)
                .unwrap_or(false);
            if !busy {
                return;
            }
            cx.background_executor()
                .timer(Duration::from_millis(5))
                .await;
        }
        panic!("timed out waiting for async KDF unlock/save to complete");
    }

    #[test]
    fn utf8_password_bullets_count_chars_not_bytes() {
        // "é🔑あ" has 3 Unicode chars (2 + 4 + 3 = 9 UTF-8 bytes).
        let multi = SecretString::new("é🔑あ");
        assert_eq!(multi.len(), 9);
        assert_eq!(masked_bullets(&multi), "•••");
        assert_eq!(masked_bullets(&multi).chars().count(), 3);
        assert_eq!(masked_bullets_clamped(&multi, 1, 24), "•••");
        assert_eq!(masked_bullets_clamped(&multi, 8, 18).chars().count(), 8);

        let long_utf8 = SecretString::new("é".repeat(30));
        assert_eq!(long_utf8.len(), 60);
        assert_eq!(masked_bullets(&long_utf8).chars().count(), 30);
        assert_eq!(masked_bullets_clamped(&long_utf8, 8, 18).chars().count(), 18);
    }

    #[test]
    fn locked_toolbar_guard_and_unlock_lock_lifecycle() {
        let (tmp, vault_path, master) = create_test_kdbx_vault("locked_guard");
        let state_dir = tmp.join("state");
        let platform = RenkuPlatform::new_headless_software(120);
        let passed = Rc::new(Cell::new(false));
        let passed_app = passed.clone();

        Application::with_platform(platform).run(move |cx| {
            let bounds = Bounds::centered(None, size(px(1040.0), px(640.0)), cx);
            let cfg = PasswordsLaunchConfig {
                vault_path: Some(vault_path),
                secret_socket_path: Some(state_dir.join("secrets.sock")),
                settings_dir: Some(state_dir),
                e2e_actions_path: None,
                demo_mode: false,
                start_locked: true,
            };
            let passed_win = passed_app.clone();
            let master_str = master.expose().to_string();
            let open_task = cx.open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(bounds)),
                    titlebar: None,
                    ..Default::default()
                },
                move |window, cx| {
                    let theme = HaikuTheme::light();
                    let catalog = Catalog::load_for_locale(Some("en"));
                    cx.new(|cx| PasswordsView::new(theme, catalog, cfg, window, cx))
                },
            );

            cx.spawn(async move |cx| {
                let handle = open_task.await.unwrap();
                let any_win: gpui::AnyWindowHandle = handle.into();
                let draw = |cx: &mut gpui::AsyncApp| {
                    let _ = cx.update_window(any_win, |_, window, cx| {
                        let _ = window.draw(cx);
                    });
                };
                let dispatch = |cx: &mut gpui::AsyncApp, ev: PlatformInput| {
                    let _ = cx.update_window(any_win, |_, window, cx| {
                        window.dispatch_event(ev, cx);
                    });
                };

                draw(cx);

                // Clicking pw-search-box, + New Item, Generate, and Lock while locked must be ignored
                dispatch(cx, mouse_down(MouseButton::Left, 140.0, 44.0));
                dispatch(cx, mouse_down(MouseButton::Left, 745.0, 44.0));
                dispatch(cx, mouse_down(MouseButton::Left, 840.0, 44.0));
                dispatch(cx, mouse_down(MouseButton::Left, 1000.0, 44.0));
                dispatch(cx, key_cmd("g"));
                dispatch(cx, key_cmd("n"));
                let _ = handle.update(cx, |view, _, _| {
                    assert!(!view.unlocked);
                    assert_eq!(view.modal, ActiveModal::None);
                    assert_eq!(
                        view.active_field,
                        ActiveField::MasterPassword,
                        "locked toolbar interactions must never steal MasterPassword focus"
                    );
                });

                // Wrong password produces unlock_error asynchronously & re-arms caret blink
                for ch in "wrong".chars() {
                    dispatch(cx, key_char(&ch.to_string()));
                }
                dispatch(cx, key_down("enter"));
                // Immediately after submit, busy state disarms caret blink & blocks double-submit
                let _ = handle.update(cx, |view, _, cx| {
                    if view.unlock_busy {
                        assert!(!view.has_active_text_input());
                        assert!(!view.caret_blink.is_timer_armed());
                        // Double-submit while busy is a no-op
                        view.unlock_vault(cx);
                    }
                });
                wait_not_busy(handle, cx).await;
                let _ = handle.update(cx, |view, _, _| {
                    assert!(!view.unlocked);
                    assert!(!view.unlock_busy);
                    assert!(view.unlock_error.is_some());
                    assert_eq!(view.active_field, ActiveField::MasterPassword);
                    assert!(view.has_active_text_input());
                    view.master_input.clear();
                });

                // Valid master password unlocks real KDBX 4 vault asynchronously
                for ch in master_str.chars() {
                    dispatch(cx, key_char(&ch.to_string()));
                }
                dispatch(cx, key_down("enter"));
                wait_not_busy(handle, cx).await;
                let _ = handle.update(cx, |view, _, _| {
                    assert!(view.unlocked);
                    assert!(!view.unlock_busy);
                    assert!(view.unlock_error.is_none());
                    assert_eq!(view.vault.as_ref().unwrap().active_count(), 4);
                });
                draw(cx);

                // Copy password to clipboard, then Lock -> wipes secrets & clipboard
                let _ = handle.update(cx, |view, _, cx| {
                    view.dispatch_cmd(PwCmd::CopyPass, cx);
                });
                let clip_before = cx
                    .update(|cx| cx.read_from_clipboard().and_then(|c| c.text()))
                    .unwrap_or_default();
                assert_eq!(clip_before, "Strong#Pass-94!Harbor");

                dispatch(cx, key_cmd("l"));
                let _ = handle.update(cx, |view, _, _| {
                    assert!(!view.unlocked);
                    assert!(view.vault.is_none());
                    assert!(view.master_password.is_none());
                    assert_eq!(view.active_field, ActiveField::MasterPassword);
                });
                let clip_after = cx
                    .update(|cx| cx.read_from_clipboard().and_then(|c| c.text()))
                    .unwrap_or_default();
                assert_eq!(clip_after, "");

                passed_win.set(true);
                cx.update(|cx| cx.quit());
            })
            .detach();
        });

        assert!(passed.get());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn full_crud_edit_modal_ssh_kind_validation_toast_and_confirm_purge_persistence() {
        let (tmp, vault_path, master) = create_test_kdbx_vault("full_crud");
        let state_dir = tmp.join("state");
        let vault_path_verify = vault_path.clone();
        let master_verify = master.clone();
        let platform = RenkuPlatform::new_headless_software(120);
        let passed = Rc::new(Cell::new(false));
        let passed_app = passed.clone();

        Application::with_platform(platform).run(move |cx| {
            let bounds = Bounds::centered(None, size(px(1040.0), px(640.0)), cx);
            let cfg = PasswordsLaunchConfig {
                vault_path: Some(vault_path),
                secret_socket_path: Some(state_dir.join("secrets.sock")),
                settings_dir: Some(state_dir),
                e2e_actions_path: None,
                demo_mode: false,
                start_locked: true,
            };
            let passed_win = passed_app.clone();
            let master_pw = master.clone();
            let open_task = cx.open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(bounds)),
                    titlebar: None,
                    ..Default::default()
                },
                move |window, cx| {
                    let theme = HaikuTheme::light();
                    let catalog = Catalog::load_for_locale(Some("en"));
                    cx.new(|cx| PasswordsView::new(theme, catalog, cfg, window, cx))
                },
            );

            cx.spawn(async move |cx| {
                let handle = open_task.await.unwrap();
                let any_win: gpui::AnyWindowHandle = handle.into();
                let draw = |cx: &mut gpui::AsyncApp| {
                    let _ = cx.update_window(any_win, |_, window, cx| {
                        let _ = window.draw(cx);
                    });
                };
                let dispatch = |cx: &mut gpui::AsyncApp, ev: PlatformInput| {
                    let _ = cx.update_window(any_win, |_, window, cx| {
                        window.dispatch_event(ev, cx);
                    });
                };

                // Unlock
                let _ = handle.update(cx, |view, _, cx| {
                    view.master_input = master_pw;
                    view.unlock_vault(cx);
                });
                wait_not_busy(handle, cx).await;
                draw(cx);

                // 1. Open New Item via Alt+N -> verify "New Item" title & empty title validation toast
                dispatch(cx, key_cmd("n"));
                draw(cx);
                let _ = handle.update(cx, |view, _, cx| {
                    assert_eq!(view.modal, ActiveModal::EditItem { editing_id: None });
                    assert_eq!(view.edit_modal_title(None), "New Item");
                    view.commit_edit_draft(cx);
                    assert_eq!(view.modal, ActiveModal::EditItem { editing_id: None });
                    assert_eq!(
                        view.toast_msg.as_ref().map(|(m, _)| m.as_str()),
                        Some("Title is required.")
                    );
                });
                draw(cx); // renders toast above pw-modal-backdrop

                // Type title, click Note kind chip & Work group chip, then click Generate SSH Key -> auto-classifies to SshKey!
                for ch in "Build Box".chars() {
                    dispatch(cx, key_char(&ch.to_string()));
                }
                let _ = handle.update(cx, |view, _, cx| {
                    view.draft.username = "deploy@renku".to_string();
                    cx.notify();
                });
                draw(cx);
                // Click ed-kind-note chip (top chip row inside Edit modal)
                for y in [105.0, 113.0, 121.0] {
                    dispatch(cx, mouse_down(MouseButton::Left, 585.0, y));
                    let k = handle.update(cx, |v, _, _| v.draft.kind).unwrap();
                    if k == EntryKind::Note {
                        break;
                    }
                }
                let _ = handle.update(cx, |view, _, _| {
                    assert_eq!(view.draft.kind, EntryKind::Note, "clicking Note kind chip must set EntryKind::Note");
                });
                // Click ed-group-1 ("Work") chip (second chip row inside Edit modal)
                for y in [135.0, 143.0, 151.0] {
                    dispatch(cx, mouse_down(MouseButton::Left, 445.0, y));
                    let g = handle.update(cx, |v, _, _| v.draft.vault_group.clone()).unwrap();
                    if g == "Work" {
                        break;
                    }
                }
                let _ = handle.update(cx, |view, _, _| {
                    assert_eq!(view.draft.vault_group, "Work", "clicking Work group chip must set vault_group");
                });
                draw(cx);

                // Click ed-gen-ssh button at bottom-left of Edit modal
                for y in [540.0, 548.0, 556.0, 564.0, 572.0, 532.0, 524.0] {
                    dispatch(cx, mouse_down(MouseButton::Left, 360.0, y));
                    let has_key = handle
                        .update(cx, |view, _, _| !view.draft.ssh_public_key.is_empty())
                        .unwrap();
                    if has_key {
                        break;
                    }
                }
                let _ = handle.update(cx, |view, _, _| {
                    assert!(
                        !view.draft.ssh_public_key.is_empty(),
                        "clicking ed-gen-ssh must generate Ed25519 keypair"
                    );
                    assert_eq!(
                        view.draft.kind,
                        EntryKind::SshKey,
                        "Generate SSH Key must auto-reclassify Login/Note draft to EntryKind::SshKey"
                    );
                });

                // Save New Item via Enter
                dispatch(cx, key_down("enter"));
                wait_not_busy(handle, cx).await;
                draw(cx);
                let created_id = handle
                    .update(cx, |view, _, _| {
                        assert_eq!(view.modal, ActiveModal::None);
                        let e = view.current_entry().expect("new item selected");
                        assert_eq!(e.title, "Build Box");
                        assert_eq!(e.kind, EntryKind::SshKey);
                        assert_eq!(e.vault_group, "Work");
                        e.id_hex()
                    })
                    .unwrap();

                // Verify KDBX 4 disk persistence for new SSH entry
                let disk_after_new = load_vault_file(&vault_path_verify, &master_verify).unwrap();
                let disk_entry = disk_after_new.find_by_id(&created_id).unwrap();
                assert_eq!(disk_entry.title, "Build Box");
                assert_eq!(disk_entry.kind, EntryKind::SshKey);
                assert_eq!(disk_entry.vault_group, "Work");
                assert!(!disk_entry.ssh_public_key.is_empty());

                // 2. Edit Item via pw-btn-edit click -> verify "Edit Item" title & Note kind persistence
                dispatch(cx, mouse_down(MouseButton::Left, 995.0, 108.0));
                let _ = handle.update(cx, |view, _, _| {
                    assert_eq!(
                        view.modal,
                        ActiveModal::EditItem {
                            editing_id: Some(created_id.clone())
                        }
                    );
                    assert_eq!(view.edit_modal_title(Some(&created_id)), "Edit Item");
                    view.draft.title = "Build Box Renamed".to_string();
                });
                dispatch(cx, key_down("enter"));
                draw(cx);

                // Also verify Alt+E opens Edit Item modal
                dispatch(cx, key_cmd("e"));
                let _ = handle.update(cx, |view, _, _| {
                    assert_eq!(
                        view.modal,
                        ActiveModal::EditItem {
                            editing_id: Some(created_id.clone())
                        }
                    );
                });
                dispatch(cx, key_down("escape"));
                draw(cx);

                // 3. Soft Delete -> Recently Deleted (cat-deleted) -> Restore -> Delete -> ConfirmPurge
                let _ = handle.update(cx, |view, _, cx| {
                    view.dispatch_cmd(PwCmd::DeleteOrRestore, cx);
                    assert_eq!(view.vault.as_ref().unwrap().deleted_count(), 1);
                });
                draw(cx);

                // Click cat-deleted in bottom of sidebar
                dispatch(cx, mouse_down(MouseButton::Left, 100.0, 588.0));
                draw(cx);
                let _ = handle.update(cx, |view, _, _| {
                    assert_eq!(view.category, CategoryFilter::RecentlyDeleted);
                    assert_eq!(view.selected_entry_id.as_deref(), Some(created_id.as_str()));
                });

                // Click Restore Item (pw-btn-restore)
                dispatch(cx, mouse_down(MouseButton::Left, 825.0, 108.0));
                draw(cx);
                let _ = handle.update(cx, |view, _, cx| {
                    assert_eq!(view.vault.as_ref().unwrap().deleted_count(), 0);
                    view.set_category(CategoryFilter::All, cx);
                    view.selected_entry_id = Some(created_id.clone());
                    view.dispatch_cmd(PwCmd::DeleteOrRestore, cx);
                    assert_eq!(view.vault.as_ref().unwrap().deleted_count(), 1);
                });
                draw(cx);

                // Switch back to Recently Deleted and click Purge Permanently (pw-btn-purge)
                dispatch(cx, mouse_down(MouseButton::Left, 100.0, 588.0));
                draw(cx);
                dispatch(cx, mouse_down(MouseButton::Left, 955.0, 108.0));
                draw(cx);
                let _ = handle.update(cx, |view, _, _| {
                    assert_eq!(
                        view.modal,
                        ActiveModal::ConfirmPurge {
                            entry_id: created_id.clone(),
                            title: "Build Box Renamed".to_string(),
                        }
                    );
                    assert_eq!(view.vault.as_ref().unwrap().deleted_count(), 1);
                });

                // Escape cancels ConfirmPurge -> entry stays in Recently Deleted
                dispatch(cx, key_down("escape"));
                draw(cx);
                let _ = handle.update(cx, |view, _, _| {
                    assert_eq!(view.modal, ActiveModal::None);
                    assert_eq!(view.vault.as_ref().unwrap().deleted_count(), 1);
                });

                // Open ConfirmPurge again and press Enter -> permanently removes & persists!
                dispatch(cx, mouse_down(MouseButton::Left, 955.0, 108.0));
                draw(cx);
                dispatch(cx, key_down("enter"));
                wait_not_busy(handle, cx).await;
                draw(cx);
                let _ = handle.update(cx, |view, _, _| {
                    assert_eq!(view.modal, ActiveModal::None);
                    assert_eq!(view.vault.as_ref().unwrap().deleted_count(), 0);
                    assert!(view.vault.as_ref().unwrap().find_by_id(&created_id).is_none());
                });

                let disk_after_purge = load_vault_file(&vault_path_verify, &master_verify).unwrap();
                assert!(disk_after_purge.find_by_id(&created_id).is_none());
                assert_eq!(disk_after_purge.active_count(), 4);

                passed_win.set(true);
                cx.update(|cx| cx.quit());
            })
            .detach();
        });

        assert!(passed.get());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn filters_category_tiles_vault_groups_search_paste_and_shortcut_guards() {
        let (tmp, vault_path, master) = create_test_kdbx_vault("filters_search");
        let state_dir = tmp.join("state");
        let platform = RenkuPlatform::new_headless_software(120);
        let passed = Rc::new(Cell::new(false));
        let passed_app = passed.clone();

        Application::with_platform(platform).run(move |cx| {
            let bounds = Bounds::centered(None, size(px(1040.0), px(640.0)), cx);
            let cfg = PasswordsLaunchConfig {
                vault_path: Some(vault_path),
                secret_socket_path: Some(state_dir.join("secrets.sock")),
                settings_dir: Some(state_dir),
                e2e_actions_path: None,
                demo_mode: false,
                start_locked: true,
            };
            let passed_win = passed_app.clone();
            let master_pw = master.clone();
            let open_task = cx.open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(bounds)),
                    titlebar: None,
                    ..Default::default()
                },
                move |window, cx| {
                    let theme = HaikuTheme::light();
                    let catalog = Catalog::load_for_locale(Some("en"));
                    cx.new(|cx| PasswordsView::new(theme, catalog, cfg, window, cx))
                },
            );

            cx.spawn(async move |cx| {
                let handle = open_task.await.unwrap();
                let any_win: gpui::AnyWindowHandle = handle.into();
                let draw = |cx: &mut gpui::AsyncApp| {
                    let _ = cx.update_window(any_win, |_, window, cx| {
                        let _ = window.draw(cx);
                    });
                };
                let dispatch = |cx: &mut gpui::AsyncApp, ev: PlatformInput| {
                    let _ = cx.update_window(any_win, |_, window, cx| {
                        window.dispatch_event(ev, cx);
                    });
                };

                // Unlock
                let _ = handle.update(cx, |view, _, cx| {
                    view.master_input = master_pw;
                    view.unlock_vault(cx);
                });
                wait_not_busy(handle, cx).await;
                draw(cx);

                // Category tiles via mouse clicks: 2FA, SSH, API, All
                dispatch(cx, mouse_down(MouseButton::Left, 164.0, 115.0));
                let _ = handle.update(cx, |view, _, _| {
                    assert_eq!(view.category, CategoryFilter::Totp);
                    assert_eq!(view.filtered_entries().len(), 1);
                });
                dispatch(cx, mouse_down(MouseButton::Left, 60.0, 200.0));
                let _ = handle.update(cx, |view, _, _| {
                    assert_eq!(view.category, CategoryFilter::SshKeys);
                    assert_eq!(view.filtered_entries().len(), 1);
                });
                dispatch(cx, mouse_down(MouseButton::Left, 164.0, 200.0));
                let _ = handle.update(cx, |view, _, _| {
                    assert_eq!(view.category, CategoryFilter::ApiTokens);
                    assert_eq!(view.filtered_entries().len(), 1);
                    assert_eq!(view.current_entry().map(|e| e.title.as_str()), Some("Cloudflare"));
                });
                dispatch(cx, mouse_down(MouseButton::Left, 60.0, 115.0));
                let _ = handle.update(cx, |view, _, _| {
                    assert_eq!(view.category, CategoryFilter::All);
                    assert_eq!(view.filtered_entries().len(), 4);
                });

                // Vault group filter click ("Work" = vault-grp-1)
                dispatch(cx, mouse_down(MouseButton::Left, 100.0, 356.0));
                let _ = handle.update(cx, |view, _, _| {
                    assert_eq!(view.selected_group.as_deref(), Some("Work"));
                    assert_eq!(view.filtered_entries().len(), 2);
                });
                dispatch(cx, mouse_down(MouseButton::Left, 60.0, 115.0));
                draw(cx);

                // Focus Search & Alt+V paste "Cloudflare" -> selection must sync to Cloudflare
                dispatch(cx, key_cmd("f"));
                cx.update(|cx| {
                    cx.write_to_clipboard(ClipboardItem::new_string("Cloudflare".to_string()));
                });
                dispatch(cx, key_cmd("v"));
                let _ = handle.update(cx, |view, _, _| {
                    assert_eq!(view.active_field, ActiveField::Search);
                    assert_eq!(view.search_query, "Cloudflare");
                    assert_eq!(
                        view.current_entry().map(|e| e.title.as_str()),
                        Some("Cloudflare"),
                        "Alt+V paste into Search must sync selected_entry_id"
                    );
                });

                // Shortcut guards while Search is focused
                for k in ["n", "g", "s", "e", "t", "1", "2", "3", "4"] {
                    dispatch(cx, key_cmd(k));
                }
                let _ = handle.update(cx, |view, _, _| {
                    assert_eq!(view.modal, ActiveModal::None);
                    assert_eq!(view.category, CategoryFilter::All);
                });

                // Escape clears search AND blurs Search field
                dispatch(cx, key_down("escape"));
                let _ = handle.update(cx, |view, _, _| {
                    assert!(view.search_query.is_empty());
                    assert_eq!(view.active_field, ActiveField::None);
                });

                // Focus Search, type "Staging", use Down/Up arrow navigation
                dispatch(cx, key_cmd("f"));
                for ch in "Staging".chars() {
                    dispatch(cx, key_char(&ch.to_string()));
                }
                let first_staging = handle
                    .update(cx, |view, _, _| view.selected_entry_id.clone())
                    .unwrap();
                dispatch(cx, key_down("down"));
                let second_staging = handle
                    .update(cx, |view, _, _| view.selected_entry_id.clone())
                    .unwrap();
                assert_ne!(
                    first_staging, second_staging,
                    "Down arrow must navigate filtered list while Search is focused"
                );
                dispatch(cx, key_down("up"));
                let back_first = handle
                    .update(cx, |view, _, _| view.selected_entry_id.clone())
                    .unwrap();
                assert_eq!(first_staging, back_first);
                dispatch(cx, key_down("escape"));

                passed_win.set(true);
                cx.update(|cx| cx.quit());
            })
            .detach();
        });

        assert!(passed.get());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn inspector_copy_eye_toggles_generator_audit_jump_and_context_menu() {
        let (tmp, vault_path, master) = create_test_kdbx_vault("inspector_modals");
        let state_dir = tmp.join("state");
        let platform = RenkuPlatform::new_headless_software(120);
        let passed = Rc::new(Cell::new(false));
        let passed_app = passed.clone();

        Application::with_platform(platform).run(move |cx| {
            let bounds = Bounds::centered(None, size(px(1040.0), px(640.0)), cx);
            let cfg = PasswordsLaunchConfig {
                vault_path: Some(vault_path),
                secret_socket_path: Some(state_dir.join("secrets.sock")),
                settings_dir: Some(state_dir),
                e2e_actions_path: None,
                demo_mode: false,
                start_locked: true,
            };
            let passed_win = passed_app.clone();
            let master_pw = master.clone();
            let open_task = cx.open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(bounds)),
                    titlebar: None,
                    ..Default::default()
                },
                move |window, cx| {
                    let theme = HaikuTheme::light();
                    let catalog = Catalog::load_for_locale(Some("en"));
                    cx.new(|cx| PasswordsView::new(theme, catalog, cfg, window, cx))
                },
            );

            cx.spawn(async move |cx| {
                let handle = open_task.await.unwrap();
                let any_win: gpui::AnyWindowHandle = handle.into();
                let draw = |cx: &mut gpui::AsyncApp| {
                    let _ = cx.update_window(any_win, |_, window, cx| {
                        let _ = window.draw(cx);
                    });
                };
                let dispatch = |cx: &mut gpui::AsyncApp, ev: PlatformInput| {
                    let _ = cx.update_window(any_win, |_, window, cx| {
                        window.dispatch_event(ev, cx);
                    });
                };
                let read_clip = |cx: &mut gpui::AsyncApp| {
                    cx.update(|cx| cx.read_from_clipboard().and_then(|c| c.text()))
                        .unwrap_or_default()
                };

                // Unlock (GitHub selected by default: has user, pass, totp, url, ssh)
                let _ = handle.update(cx, |view, _, cx| {
                    view.master_input = master_pw;
                    view.unlock_vault(cx);
                });
                wait_not_busy(handle, cx).await;
                draw(cx);

                // 1. Inspector Copy buttons & Eye toggle on GitHub
                dispatch(cx, mouse_down(MouseButton::Left, 980.0, 172.0)); // pw-copy-user
                assert_eq!(read_clip(cx), "alexdev");

                dispatch(cx, mouse_down(MouseButton::Left, 980.0, 223.0)); // pw-copy-pass
                assert_eq!(read_clip(cx), "Strong#Pass-94!Harbor");

                dispatch(cx, mouse_down(MouseButton::Left, 935.0, 223.0)); // pw-eye-toggle
                let _ = handle.update(cx, |view, _, _| {
                    assert!(view.reveal_password, "clicking pw-eye-toggle must reveal password");
                });
                dispatch(cx, mouse_down(MouseButton::Left, 935.0, 223.0)); // toggle back
                let _ = handle.update(cx, |view, _, _| {
                    assert!(!view.reveal_password);
                });

                dispatch(cx, mouse_down(MouseButton::Left, 980.0, 275.0)); // pw-copy-totp
                let totp_clip = read_clip(cx);
                assert_eq!(totp_clip.len(), 6);
                assert!(totp_clip.chars().all(|c| c.is_ascii_digit()));

                dispatch(cx, mouse_down(MouseButton::Left, 980.0, 327.0)); // pw-copy-url
                assert_eq!(read_clip(cx), "https://github.com");

                // Copy SSH public key from Card 2 (pw-copy-ssh)
                for y in [420.0, 430.0, 440.0, 450.0, 460.0] {
                    dispatch(cx, mouse_down(MouseButton::Left, 980.0, y));
                    if read_clip(cx).starts_with("ssh-ed25519 ") {
                        break;
                    }
                }
                assert!(
                    read_clip(cx).starts_with("ssh-ed25519 "),
                    "clicking pw-copy-ssh must copy OpenSSH public key"
                );

                // Select Cloudflare (entry 3 in KDBX group order: Personal -> Work -> RenkuOS Infra)
                dispatch(cx, mouse_down(MouseButton::Left, 340.0, 256.0));
                draw(cx);
                let _ = handle.update(cx, |view, _, _| {
                    assert_eq!(view.current_entry().map(|e| e.title.as_str()), Some("Cloudflare"));
                });
                dispatch(cx, mouse_down(MouseButton::Left, 935.0, 325.0)); // pw-token-eye-toggle
                let _ = handle.update(cx, |view, _, _| {
                    assert!(
                        view.reveal_api_token,
                        "clicking pw-token-eye-toggle must reveal API token"
                    );
                });
                dispatch(cx, mouse_down(MouseButton::Left, 980.0, 325.0)); // pw-copy-token
                assert_eq!(read_clip(cx), "cf_live_test_token_123456");

                // 2. Generator modal: length -/+, Symbols toggle, Passphrase toggle, words -/+, Copy
                dispatch(cx, key_cmd("g"));
                draw(cx);
                let _ = handle.update(cx, |view, _, _| {
                    assert_eq!(view.modal, ActiveModal::Generator);
                    assert_eq!(view.gen_pw_opts.length, 20);
                });
                // Click '+' (gen-len-inc) and '-' (gen-len-dec)
                for y in [345.0, 355.0, 365.0] {
                    dispatch(cx, mouse_down(MouseButton::Left, 707.0, y));
                    let len = handle.update(cx, |v, _, _| v.gen_pw_opts.length).unwrap();
                    if len == 21 {
                        dispatch(cx, mouse_down(MouseButton::Left, 633.0, y));
                        break;
                    }
                }
                let _ = handle.update(cx, |view, _, _| {
                    assert_eq!(view.gen_pw_opts.length, 20);
                    assert_eq!(view.gen_preview.len(), 20);
                });
                // Click Symbols toggle (gen-opt-symbols)
                for y in [380.0, 390.0, 400.0] {
                    dispatch(cx, mouse_down(MouseButton::Left, 350.0, y));
                    let sym = handle.update(cx, |v, _, _| v.gen_pw_opts.symbols).unwrap();
                    if !sym {
                        break;
                    }
                }
                let _ = handle.update(cx, |view, _, _| {
                    assert!(!view.gen_pw_opts.symbols, "clicking Symbols chip must toggle symbols off");
                });
                // Switch to Passphrase mode (gen-mode-phrase)
                for y in [225.0, 235.0, 245.0] {
                    dispatch(cx, mouse_down(MouseButton::Left, 620.0, y));
                    let pm = handle.update(cx, |v, _, _| v.gen_passphrase_mode).unwrap();
                    if pm {
                        break;
                    }
                }
                draw(cx);
                let _ = handle.update(cx, |view, _, _| {
                    assert!(view.gen_passphrase_mode);
                    assert_eq!(view.gen_phrase_opts.words, 5);
                });
                // Increment passphrase words (gen-words-inc)
                for y in [345.0, 355.0, 365.0] {
                    dispatch(cx, mouse_down(MouseButton::Left, 707.0, y));
                    let w = handle.update(cx, |v, _, _| v.gen_phrase_opts.words).unwrap();
                    if w == 6 {
                        break;
                    }
                }
                let expected_phrase = handle
                    .update(cx, |view, _, _| {
                        assert_eq!(view.gen_phrase_opts.words, 6);
                        assert_eq!(view.gen_preview.expose().split('-').count(), 6);
                        view.gen_preview.expose().to_string()
                    })
                    .unwrap();
                // Click Copy (gen-copy)
                for y in [420.0, 430.0, 440.0] {
                    dispatch(cx, mouse_down(MouseButton::Left, 620.0, y));
                    if read_clip(cx) == expected_phrase {
                        break;
                    }
                }
                assert_eq!(read_clip(cx), expected_phrase);
                dispatch(cx, key_down("escape"));
                draw(cx);

                // 3. Audit modal clickable filter jumps (Weak, Reused, Missing 2FA)
                let _ = handle.update(cx, |view, _, cx| {
                    view.dispatch_cmd(PwCmd::OpenAudit, cx);
                });
                draw(cx);
                dispatch(cx, mouse_down(MouseButton::Left, 520.0, 269.0)); // audit-jump-weak
                draw(cx);
                let _ = handle.update(cx, |view, _, _| {
                    assert_eq!(view.modal, ActiveModal::None);
                    assert_eq!(view.audit_filter, Some(AuditFilter::Weak));
                    assert_eq!(view.filtered_entries().len(), 1);
                    assert_eq!(view.current_entry().map(|e| e.title.as_str()), Some("Cloudflare"));
                });

                // Clear audit filter via banner click (pw-audit-filter-clear)
                dispatch(cx, mouse_down(MouseButton::Left, 340.0, 86.0));
                draw(cx);
                let _ = handle.update(cx, |view, _, cx| {
                    assert_eq!(view.audit_filter, None);
                    assert_eq!(view.filtered_entries().len(), 4);
                    view.dispatch_cmd(PwCmd::OpenAudit, cx);
                });
                draw(cx);
                dispatch(cx, mouse_down(MouseButton::Left, 520.0, 311.0)); // audit-jump-reused
                draw(cx);
                let _ = handle.update(cx, |view, _, cx| {
                    assert_eq!(view.audit_filter, Some(AuditFilter::Reused));
                    assert_eq!(view.filtered_entries().len(), 2);
                    view.dispatch_cmd(PwCmd::OpenAudit, cx);
                });
                draw(cx);
                dispatch(cx, mouse_down(MouseButton::Left, 520.0, 353.0)); // audit-jump-missing-2fa
                draw(cx);
                let _ = handle.update(cx, |view, _, _| {
                    assert_eq!(view.audit_filter, Some(AuditFilter::MissingTotp));
                    assert_eq!(view.filtered_entries().len(), 3);
                });
                dispatch(cx, key_down("escape"));
                draw(cx);

                // 4. Right-click context menu & Left/Right/Middle backdrop dismiss
                for btn in [MouseButton::Left, MouseButton::Right, MouseButton::Middle] {
                    dispatch(cx, mouse_down(MouseButton::Right, 340.0, 100.0));
                    draw(cx);
                    let _ = handle.update(cx, |view, _, _| {
                        assert!(view.context_menu.is_some());
                    });
                    dispatch(cx, mouse_down(btn, 900.0, 500.0));
                    let _ = handle.update(cx, |view, _, _| {
                        assert!(
                            view.context_menu.is_none(),
                            "context menu backdrop must dismiss on {btn:?}"
                        );
                    });
                    draw(cx);
                }

                passed_win.set(true);
                cx.update(|cx| cx.quit());
            })
            .detach();
        });

        assert!(passed.get());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn headless_password_caret_blinks_when_focused_and_disarms_when_idle() {
        let tmp = std::env::temp_dir().join(format!(
            "renku_pw_caret_{}_{}",
            std::process::id(),
            now_unix_secs()
        ));
        let _ = std::fs::create_dir_all(&tmp);
        let cfg = PasswordsLaunchConfig {
            vault_path: Some(tmp.join("test.kdbx")),
            settings_dir: Some(tmp.join("settings")),
            secret_socket_path: Some(tmp.join("secrets.sock")),
            e2e_actions_path: None,
            demo_mode: false,
            start_locked: true,
        };

        let platform = RenkuPlatform::new_headless_software(64);
        let passed = std::rc::Rc::new(std::cell::Cell::new(false));
        let passed_app = passed.clone();

        gpui::Application::with_platform(platform).run(move |cx| {
            let bounds = gpui::Bounds::new(
                gpui::point(gpui::px(0.0), gpui::px(0.0)),
                gpui::size(gpui::px(980.0), gpui::px(640.0)),
            );
            let open = cx.open_window(
                gpui::WindowOptions {
                    window_bounds: Some(gpui::WindowBounds::Windowed(bounds)),
                    ..Default::default()
                },
                move |window, cx| {
                    let theme = HaikuTheme::default();
                    let catalog = Catalog::load_for_locale(Some("en"));
                    cx.new(|cx| PasswordsView::new(theme, catalog, cfg, window, cx))
                },
            );
            let passed_win = passed_app.clone();
            cx.spawn(async move |cx| {
                let handle = open.await.expect("open window");
                let win: gpui::AnyWindowHandle = handle.into();
                let draw = |cx: &mut gpui::AsyncApp| {
                    let _ = cx.update_window(win, |_, window, cx| {
                        let _ = window.draw(cx);
                    });
                };

                // 1. Locked view focuses MasterPassword and arms the 500 ms blink timer.
                draw(cx);
                let _ = handle.update(cx, |view, _, _| {
                    assert!(!view.unlocked);
                    assert_eq!(view.active_field, ActiveField::MasterPassword);
                    assert!(view.has_active_text_input());
                    assert!(view.caret_blink.is_timer_armed());
                    assert!(view.caret_blink.is_visible());
                    assert!(view.caret_blink.is_visible_at(0));
                    assert!(!view.caret_blink.is_visible_at(500));
                });

                // 2. Typing keeps caret solid and single timer armed.
                let _ = handle.update(cx, |view, _, cx| {
                    view.insert_into_active_field("secret");
                    cx.notify();
                });
                draw(cx);
                let _ = handle.update(cx, |view, _, _| {
                    assert_eq!(view.master_input.len(), 6);
                    assert!(view.caret_blink.is_visible());
                    assert!(view.caret_blink.is_timer_armed());
                });

                // 3. Clearing focus disarms the blink timer (0 Hz idle).
                let _ = handle.update(cx, |view, _, cx| {
                    view.active_field = ActiveField::None;
                    cx.notify();
                });
                draw(cx);
                let _ = handle.update(cx, |view, _, _| {
                    assert!(!view.has_active_text_input());
                    assert!(!view.caret_blink.is_timer_armed());
                });

                passed_win.set(true);
                cx.update(|cx| cx.quit());
            })
            .detach();
        });

        assert!(passed.get());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn locked_create_vault_heading_hidden_toolbar_and_non_repainting_idle_tick() {
        let (tmp, vault_path, master) = create_test_kdbx_vault("idle_tick_and_locked_ux");
        let missing_vault_path = tmp.join("BrandNewVault.kdbx");
        let state_dir = tmp.join("state");
        let state_dir_ext = state_dir.clone();
        let platform = RenkuPlatform::new_headless_software(120);
        let passed = Rc::new(Cell::new(false));
        let passed_app = passed.clone();

        Application::with_platform(platform).run(move |cx| {
            let bounds = Bounds::centered(None, size(px(1040.0), px(640.0)), cx);
            // 1. Open with a non-existent vault path -> must show "Create Vault" heading & hide toolbar controls.
            let missing_cfg = PasswordsLaunchConfig {
                vault_path: Some(missing_vault_path),
                settings_dir: Some(state_dir.clone()),
                secret_socket_path: Some(state_dir.join("missing.sock")),
                e2e_actions_path: None,
                demo_mode: false,
                start_locked: true,
            };
            let existing_cfg = PasswordsLaunchConfig {
                vault_path: Some(vault_path),
                secret_socket_path: Some(state_dir.join("existing.sock")),
                settings_dir: Some(state_dir),
                e2e_actions_path: None,
                demo_mode: false,
                start_locked: true,
            };
            let open_missing = cx.open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(bounds)),
                    titlebar: None,
                    ..Default::default()
                },
                move |window, cx| {
                    let theme = HaikuTheme::light();
                    let catalog = Catalog::load_for_locale(Some("en"));
                    cx.new(|cx| PasswordsView::new(theme, catalog, missing_cfg, window, cx))
                },
            );
            let open_existing = cx.open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(bounds)),
                    titlebar: None,
                    ..Default::default()
                },
                move |window, cx| {
                    let theme = HaikuTheme::light();
                    let catalog = Catalog::load_for_locale(Some("en"));
                    cx.new(|cx| PasswordsView::new(theme, catalog, existing_cfg, window, cx))
                },
            );

            let passed_win = passed_app.clone();
            let master_pw = master.clone();
            cx.spawn(async move |cx| {
                let h_missing = open_missing.await.unwrap();
                let h_existing = open_existing.await.unwrap();

                // Non-existent vault: heading matches "Create Vault" button, toolbar controls hidden, 0 Hz idle tick.
                let _ = h_missing.update(cx, |view, _, cx| {
                    assert!(!view.vault_exists_cached);
                    assert_eq!(view.unlock_heading(), "Create Vault");
                    assert!(!view.show_unlocked_toolbar_controls());
                    assert_eq!(view.next_tick_delay(), None);
                    assert!(!view.on_tick(cx), "locked idle tick must not repaint");
                });

                // Existing vault: heading is "Unlock Passwords", toolbar controls hidden, 0 Hz idle tick.
                let _ = h_existing.update(cx, |view, _, cx| {
                    assert!(view.vault_exists_cached);
                    assert_eq!(view.unlock_heading(), "Unlock Passwords");
                    assert!(!view.show_unlocked_toolbar_controls());
                    assert_eq!(view.next_tick_delay(), None);
                    assert!(!view.on_tick(cx), "locked idle tick must not repaint");
                    view.master_input = master_pw;
                    view.unlock_vault(cx);
                });
                wait_not_busy(h_existing, cx).await;

                // Unlocked with GitHub (has TOTP) selected -> 1s tick active, toolbar controls visible.
                let _ = h_existing.update(cx, |view, _, _| {
                    assert!(view.unlocked);
                    assert!(view.show_unlocked_toolbar_controls());
                    assert!(view.has_live_totp_visible());
                    assert_eq!(view.next_tick_delay(), Some(Duration::from_secs(1)));
                });

                // Switch to Cloudflare (no TOTP, no clipboard timer, no toast) -> coarse 3s check, ZERO repaints on tick!
                let _ = h_existing.update(cx, |view, _, cx| {
                    let cf_id = view
                        .vault
                        .as_ref()
                        .unwrap()
                        .entries
                        .iter()
                        .find(|e| e.title == "Cloudflare")
                        .map(VaultEntry::id_hex)
                        .unwrap();
                    view.selected_entry_id = Some(cf_id);
                    view.toast_msg = None;
                    view.clipboard_timer = None;
                    assert!(!view.has_live_totp_visible());
                    assert_eq!(view.next_tick_delay(), Some(COARSE_LOCK_CHECK_INTERVAL));
                    assert!(
                        !view.on_tick(cx),
                        "unlocked idle tick without TOTP or clipboard timer must not repaint"
                    );
                    // Even when the coarse lock-check interval elapses with no external lock, still no repaint!
                    view.last_lock_check = Instant::now() - COARSE_LOCK_CHECK_INTERVAL - Duration::from_secs(1);
                    assert!(
                        !view.on_tick(cx),
                        "coarse lock check with unchanged lock_state must not repaint"
                    );
                });

                // Toast visible: repeated ensure_tick_timer calls (e.g. from repaints) must NOT
                // respawn a new timer task while the armed deadline is within 25ms.
                let _ = h_existing.update(cx, |view, _, cx| {
                    view.show_toast("Copied!".to_string());
                    view.ensure_tick_timer(cx);
                    let first_deadline = view.tick_deadline.expect("toast timer armed");
                    std::thread::sleep(Duration::from_millis(10));
                    view.ensure_tick_timer(cx);
                    assert_eq!(
                        view.tick_deadline,
                        Some(first_deadline),
                        "repaints during an active toast must reuse the existing tick timer"
                    );
                    view.toast_msg = None;
                });

                // External quick-lock request IS honored on the next coarse check and triggers repaint to locked screen.
                LockState::request_lock(&state_dir_ext).unwrap();
                let _ = h_existing.update(cx, |view, _, cx| {
                    view.last_lock_check = Instant::now() - COARSE_LOCK_CHECK_INTERVAL - Duration::from_secs(1);
                    assert!(view.on_tick(cx), "external lock request must lock and repaint");
                    assert!(!view.unlocked);
                    assert_eq!(view.next_tick_delay(), None);
                });

                passed_win.set(true);
                cx.update(|cx| cx.quit());
            })
            .detach();
        });

        assert!(passed.get());
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
