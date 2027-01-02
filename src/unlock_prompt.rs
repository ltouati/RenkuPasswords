// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

//! Compact on-demand Unlock & App-Approval prompt window (`Passwords --unlock-prompt [--for-app <APP>]`).
//!
//! Launched automatically when a RenkuOS app (such as Calendar) needs a secret from
//! `renku-passwords secret-daemon --persistent` while the vault is locked or the app
//! has not yet been granted "Always Allow".

#![forbid(unsafe_code)]

use crate::icons::{PwIcon, pw_icon_image};
use gpui::prelude::FluentBuilder;
use gpui::{
    Context, FocusHandle, Focusable, FontWeight, InteractiveElement, IntoElement, KeyDownEvent,
    MouseButton, ParentElement, Render, Styled, Window, div, img, px, rgb,
};
use renku_kit::{CaretBlinkState, HaikuTheme};
use renku_passwords_core::i18n::Catalog;
use renku_passwords_core::pin::quick_pin_status;
use renku_passwords_core::secret::SecretString;
use renku_passwords_core::secret_store::{
    AppPermissions, SecretRequest, default_secret_socket_path, is_valid_app_name,
    send_secret_request,
};
use renku_passwords_core::state::default_state_dir;
use std::cell::Cell;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::rc::Rc;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct UnlockPromptConfig {
    pub for_app: Option<String>,
    pub vault_path: Option<PathBuf>,
    pub settings_dir: Option<PathBuf>,
    pub socket_path: Option<PathBuf>,
}

/// Ensures the persistent background secret daemon is listening on `socket_path` (spawning it if absent).
pub fn ensure_persistent_daemon_running(
    socket_path: &std::path::Path,
    vault_path: Option<&std::path::Path>,
    settings_dir: Option<&std::path::Path>,
) -> Result<(), String> {
    if socket_path.exists() && send_secret_request(socket_path, &SecretRequest::Status).is_ok() {
        return Ok(());
    }
    let exe = std::env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
    let mut cmd = Command::new(exe);
    cmd.arg("secret-daemon")
        .arg("--persistent")
        .arg("--socket")
        .arg(socket_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if let Some(vp) = vault_path {
        cmd.arg("--vault").arg(vp);
    }
    if let Some(sd) = settings_dir {
        cmd.arg("--settings-dir").arg(sd);
    }
    cmd.spawn()
        .map_err(|e| format!("failed to launch background Passwords daemon: {e}"))?;
    for _ in 0..40 {
        std::thread::sleep(Duration::from_millis(50));
        if socket_path.exists() && send_secret_request(socket_path, &SecretRequest::Status).is_ok()
        {
            return Ok(());
        }
    }
    Err("Background Passwords daemon did not start in time.".to_string())
}

pub struct UnlockPromptView {
    theme: HaikuTheme,
    catalog: Catalog,
    focus_handle: FocusHandle,
    socket_path: PathBuf,
    state_dir: PathBuf,
    for_app: Option<String>,
    starting_daemon: bool,
    submitting: bool,
    vault_unlocked: bool,
    pin_available: bool,
    use_pin_mode: bool,
    remaining_attempts: u8,
    input: SecretString,
    error_msg: Option<String>,
    caret_blink: CaretBlinkState,
    succeeded: Rc<Cell<bool>>,
}

impl Drop for UnlockPromptView {
    fn drop(&mut self) {
        self.input.clear();
    }
}

/// Formats masked password bullets using Unicode scalar character count (never UTF-8 byte length).
pub(crate) fn masked_secret_bullets(secret: &SecretString, max_chars: Option<usize>) -> String {
    let count = secret.expose().chars().count();
    let clamped = match max_chars {
        Some(limit) => count.min(limit),
        None => count,
    };
    "•".repeat(clamped)
}

impl UnlockPromptView {
    pub fn new(
        theme: HaikuTheme,
        catalog: Catalog,
        config: UnlockPromptConfig,
        succeeded: Rc<Cell<bool>>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let focus_handle = cx.focus_handle();
        window.focus(&focus_handle, cx);

        let socket_path = config
            .socket_path
            .unwrap_or_else(default_secret_socket_path);
        let state_dir = config.settings_dir.unwrap_or_else(default_state_dir);
        let vault_path = config.vault_path;

        // Avoid blocking Frame 1 (up to 2s) on the UI thread: spawn daemon startup &
        // initial status check on the background executor and update the view cleanly.
        let bg_socket = socket_path.clone();
        let bg_state = state_dir.clone();
        cx.spawn(async move |this, cx| {
            let startup = cx
                .background_executor()
                .spawn(async move {
                    let daemon_err = ensure_persistent_daemon_running(
                        &bg_socket,
                        vault_path.as_deref(),
                        Some(&bg_state),
                    )
                    .err();
                    let st = if daemon_err.is_none() {
                        send_secret_request(&bg_socket, &SecretRequest::Status).ok()
                    } else {
                        None
                    };
                    let pin_st = quick_pin_status(&bg_state);
                    (daemon_err, st, pin_st)
                })
                .await;

            let _ = this.update(cx, |view, cx| {
                let (daemon_err, st, pin_st) = startup;
                view.starting_daemon = false;
                view.error_msg = daemon_err;
                view.vault_unlocked = st.as_ref().is_some_and(|r| r.ok && r.unlocked);
                view.pin_available =
                    pin_st.configured || st.as_ref().is_some_and(|r| r.pin_configured);
                view.use_pin_mode = view.pin_available;
                view.remaining_attempts = pin_st.remaining_attempts;
                if !view.vault_unlocked && view.error_msg.is_none() {
                    view.caret_blink.reset();
                } else {
                    view.caret_blink.disarm();
                }
                cx.notify();
            });
        })
        .detach();

        Self {
            theme,
            catalog,
            focus_handle,
            socket_path,
            state_dir,
            for_app: config.for_app,
            starting_daemon: true,
            submitting: false,
            vault_unlocked: false,
            pin_available: false,
            use_pin_mode: false,
            remaining_attempts: 0,
            input: SecretString::default(),
            error_msg: None,
            caret_blink: CaretBlinkState::new(),
            succeeded,
        }
    }

    fn tr<'a>(&'a self, key: &'a str) -> &'a str {
        self.catalog.tr(key)
    }

    fn tr_fmt(&self, key: &str, pairs: &[(&str, &str)]) -> String {
        self.catalog.tr_fmt(key, pairs)
    }

    fn is_busy(&self) -> bool {
        self.starting_daemon || self.submitting
    }

    fn finish_approval_and_quit(&mut self, cx: &mut Context<Self>) {
        if let Some(ref app) = self.for_app {
            if !is_valid_app_name(app) {
                self.error_msg = Some("Invalid application identifier.".to_string());
                cx.notify();
                return;
            }
            let mut perms = AppPermissions::load_from_dir(&self.state_dir);
            perms.grant(app);
            if let Err(err) = perms.save_to_dir(&self.state_dir) {
                self.error_msg = Some(err);
                cx.notify();
                return;
            }
        }

        self.succeeded.set(true);
        cx.quit();
    }

    fn submit(&mut self, cx: &mut Context<Self>) {
        if self.is_busy() {
            return;
        }
        self.error_msg = None;
        if self.vault_unlocked {
            self.finish_approval_and_quit(cx);
            return;
        }
        if self.input.is_empty() {
            self.error_msg = Some(self.tr("Master password cannot be empty.").to_string());
            cx.notify();
            return;
        }

        let req = if self.use_pin_mode && self.pin_available {
            SecretRequest::UnlockPin {
                pin: self.input.clone(),
            }
        } else {
            SecretRequest::Unlock {
                password: self.input.clone(),
            }
        };
        self.submitting = true;
        self.caret_blink.disarm();
        cx.notify();

        let socket_path = self.socket_path.clone();
        let state_dir = self.state_dir.clone();
        cx.spawn(async move |this, cx| {
            let outcome = cx
                .background_executor()
                .spawn(async move {
                    let res = send_secret_request(&socket_path, &req);
                    let pin_st = quick_pin_status(&state_dir);
                    (res, pin_st)
                })
                .await;

            let _ = this.update(cx, |view, cx| {
                view.submitting = false;
                let (res, pin_st) = outcome;
                match res {
                    Ok(resp) if resp.ok && resp.unlocked => {
                        view.input.clear();
                        view.vault_unlocked = true;
                        view.caret_blink.disarm();
                        view.finish_approval_and_quit(cx);
                    }
                    Ok(resp) => {
                        view.input.clear();
                        view.pin_available = pin_st.configured;
                        view.remaining_attempts = pin_st.remaining_attempts;
                        if !view.pin_available {
                            view.use_pin_mode = false;
                        }
                        view.error_msg = Some(
                            resp.error
                                .unwrap_or_else(|| "Unlock failed.".to_string()),
                        );
                        view.caret_blink.reset();
                        cx.notify();
                    }
                    Err(err) => {
                        view.error_msg = Some(err);
                        view.caret_blink.reset();
                        cx.notify();
                    }
                }
            });
        })
        .detach();
    }

    fn handle_key_down(&mut self, event: &KeyDownEvent, _w: &mut Window, cx: &mut Context<Self>) {
        let key = event.keystroke.key.as_str();
        let mods = &event.keystroke.modifiers;
        if key == "escape" {
            cx.quit();
            return;
        }
        if self.is_busy() {
            return;
        }
        match key {
            "enter" | "return" => self.submit(cx),
            "backspace" => {
                self.input.pop();
                self.caret_blink.reset();
                cx.notify();
            }
            "tab" if !self.vault_unlocked && self.pin_available => {
                self.use_pin_mode = !self.use_pin_mode;
                self.input.clear();
                self.error_msg = None;
                self.caret_blink.reset();
                cx.notify();
            }
            _ => {
                if !mods.control
                    && !mods.platform
                    && !self.vault_unlocked
                    && let Some(ch) = event.keystroke.key_char.as_deref()
                    && !ch.is_empty()
                    && !ch.chars().any(char::is_control)
                {
                    if self.use_pin_mode && self.pin_available {
                        for c in ch.chars().filter(char::is_ascii_digit) {
                            if self.input.expose().chars().count() < 8 {
                                let mut buf = [0u8; 4];
                                self.input.push_str(c.encode_utf8(&mut buf));
                            }
                        }
                    } else if self.input.expose().chars().count() < 256 {
                        self.input.push_str(ch);
                    }
                    self.caret_blink.reset();
                    cx.notify();
                }
            }
        }
    }
}

impl Focusable for UnlockPromptView {
    fn focus_handle(&self, _cx: &gpui::App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl Render for UnlockPromptView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let dark = self.theme.is_dark();
        let bg = if dark { 0x1E2024 } else { 0xF5F6F8 };
        let card = if dark { 0x262930 } else { 0xFFFFFF };
        let border = if dark { 0x3D424D } else { 0xD0D5DD };
        let fg = if dark { 0xF2F4F8 } else { 0x1D2430 };
        let muted = if dark { 0x9CA3AF } else { 0x5A6475 };
        let accent = 0x2B73E6;
        let danger = 0xD93838;
        let scale = (self.theme.plain_font_size / 12.0).clamp(1.0, 2.0);
        let s = |v: f32| (v * scale).round();

        let busy = self.is_busy();
        let app_label = self
            .for_app
            .as_deref()
            .map(|a| a.strip_prefix("Renku").unwrap_or(a))
            .unwrap_or("App");
        let subtitle = if self.for_app.is_some() {
            self.tr_fmt("{app} wants to access your saved secrets.", &[("{app}", app_label)])
        } else {
            self.tr("Enter your master password to unlock your vault.")
                .to_string()
        };
        let primary_label = if self.starting_daemon {
            self.tr("Starting…").to_string()
        } else if self.submitting {
            self.tr("Unlocking…").to_string()
        } else if self.vault_unlocked {
            self.tr("Always allow").to_string()
        } else if self.for_app.is_some() {
            self.tr("Allow & Unlock").to_string()
        } else {
            self.tr("Unlock").to_string()
        };
        let field_label = if self.use_pin_mode && self.pin_available {
            if self.remaining_attempts > 0 && self.remaining_attempts < 5 {
                format!("{} ({}/5)", self.tr("Quick PIN"), self.remaining_attempts)
            } else {
                self.tr("Quick PIN").to_string()
            }
        } else {
            self.tr("Master Password").to_string()
        };
        let masked = masked_secret_bullets(&self.input, Some(32));
        let caret_active = !self.vault_unlocked && !busy;
        self.caret_blink.ensure(caret_active, cx);
        let caret_visible = caret_active && self.caret_blink.is_visible();
        let caret_h = (s(13.0) * 1.15).round();

        div()
            .size_full()
            .bg(rgb(bg))
            .p(px(s(18.0)))
            .flex()
            .flex_col()
            .justify_between()
            .track_focus(&self.focus_handle)
            .on_key_down(cx.listener(Self::handle_key_down))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(s(12.0)))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(s(12.0)))
                            .child(
                                img(pw_icon_image(PwIcon::CategoryAll, s(32.0) as u32, accent))
                                    .w(px(s(32.0)))
                                    .h(px(s(32.0))),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .flex()
                                    .flex_col()
                                    .gap(px(2.0))
                                    .child(
                                        div()
                                            .text_size(px(s(15.0)))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(rgb(fg))
                                            .child(self.tr("Unlock Passwords").to_string()),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(s(11.5)))
                                            .text_color(rgb(muted))
                                            .child(subtitle),
                                    ),
                            ),
                    )
                    .when(!self.vault_unlocked, |el| {
                        el.child(
                            div()
                                .flex()
                                .flex_col()
                                .gap(px(s(5.0)))
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .justify_between()
                                        .child(
                                            div()
                                                .text_size(px(s(11.0)))
                                                .font_weight(FontWeight::MEDIUM)
                                                .text_color(rgb(muted))
                                                .child(field_label),
                                        )
                                        .when(self.pin_available && !busy, |row| {
                                            let toggle_lbl = if self.use_pin_mode {
                                                self.tr("Use Master Password").to_string()
                                            } else {
                                                self.tr("Use Quick PIN").to_string()
                                            };
                                            row.child(
                                                div()
                                                    .id("prompt-toggle-pin")
                                                    .text_size(px(s(11.0)))
                                                    .text_color(rgb(accent))
                                                    .cursor_pointer()
                                                    .on_mouse_down(
                                                        MouseButton::Left,
                                                        cx.listener(|this, _ev, _w, cx| {
                                                            if this.is_busy() {
                                                                return;
                                                            }
                                                            this.use_pin_mode = !this.use_pin_mode;
                                                            this.input.clear();
                                                            this.error_msg = None;
                                                            this.caret_blink.reset();
                                                            cx.notify();
                                                        }),
                                                    )
                                                    .child(toggle_lbl),
                                            )
                                        }),
                                )
                                .child(
                                    div()
                                        .h(px(s(32.0)))
                                        .px(px(s(10.0)))
                                        .rounded(px(6.0))
                                        .bg(rgb(card))
                                        .border_1()
                                        .border_color(rgb(if busy { border } else { accent }))
                                        .flex()
                                        .items_center()
                                        .gap(px(1.0))
                                        .when(!masked.is_empty(), |row| {
                                            row.child(
                                                div()
                                                    .whitespace_nowrap()
                                                    .text_size(px(s(13.0)))
                                                    .text_color(rgb(fg))
                                                    .child(masked),
                                            )
                                        })
                                        .child(
                                            div()
                                                .flex_shrink_0()
                                                .w(px(1.5))
                                                .h(px(caret_h))
                                                .when(caret_visible, |c| c.bg(rgb(fg))),
                                        ),
                                ),
                        )
                    })
                    .when_some(self.error_msg.clone(), |el, err| {
                        el.child(
                            div()
                                .text_size(px(s(11.0)))
                                .text_color(rgb(danger))
                                .child(err),
                        )
                    }),
            )
            .child(
                div()
                    .flex()
                    .justify_end()
                    .gap(px(s(8.0)))
                    .child(
                        div()
                            .id("prompt-cancel")
                            .h(px(s(28.0)))
                            .px(px(s(12.0)))
                            .rounded(px(6.0))
                            .border_1()
                            .border_color(rgb(border))
                            .flex()
                            .items_center()
                            .text_size(px(s(12.0)))
                            .text_color(rgb(fg))
                            .cursor_pointer()
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|_this, _ev, _w, cx| cx.quit()),
                            )
                            .child(self.tr("Cancel").to_string()),
                    )
                    .child(
                        div()
                            .id("prompt-submit")
                            .h(px(s(28.0)))
                            .px(px(s(14.0)))
                            .rounded(px(6.0))
                            .bg(rgb(if busy { border } else { accent }))
                            .flex()
                            .items_center()
                            .text_size(px(s(12.0)))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(if busy { muted } else { 0xFFFFFF }))
                            .when(!busy, |d| d.cursor_pointer())
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _ev, _w, cx| this.submit(cx)),
                            )
                            .child(primary_label),
                    ),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gpui::{AppContext, Application, Bounds, WindowBounds, WindowOptions, size};
    use gpui_renku::RenkuPlatform;
    use renku_passwords_core::fs_util::ensure_private_dir;
    use renku_passwords_core::secret_store::{SecretStoreBridge, handle_vault_secret_request};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Instant;

    #[test]
    fn masked_secret_bullets_counts_utf8_chars_not_bytes() {
        // "é🔑あ" is 3 Unicode scalar values (2 + 4 + 3 = 9 UTF-8 bytes).
        let s = SecretString::new("é🔑あ");
        assert_eq!(s.len(), 9);
        let bullets = masked_secret_bullets(&s, Some(32));
        assert_eq!(bullets.chars().count(), 3);
        assert_eq!(bullets, "•••");

        // Respects max_chars cap cleanly on multibyte input.
        let long = SecretString::new("é".repeat(40));
        assert_eq!(masked_secret_bullets(&long, Some(32)).chars().count(), 32);
    }

    #[test]
    fn unlock_prompt_boots_asynchronously_without_blocking_frame_one() {
        let tmp = std::env::temp_dir().join(format!(
            "renku_pw_unlock_prompt_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        ensure_private_dir(&tmp).unwrap();
        let sock_path = tmp.join("secrets.sock");
        let state_dir = tmp.join("state");
        ensure_private_dir(&state_dir).unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let bridge = SecretStoreBridge::start(sock_path.clone()).unwrap();
        let responder = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Acquire) {
                if let Some((req, reply_tx)) = bridge.try_recv() {
                    let (resp, _) = handle_vault_secret_request(None, "Personal", req);
                    let _ = reply_tx.send(resp);
                } else {
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
            drop(bridge);
        });

        let platform = RenkuPlatform::new_headless_software(120);
        let passed = Rc::new(Cell::new(false));
        let passed_app = passed.clone();

        Application::with_platform(platform).run(move |cx| {
            let bounds = Bounds::centered(None, size(px(440.0), px(250.0)), cx);
            let cfg = UnlockPromptConfig {
                for_app: Some("RenkuCalendar".to_string()),
                vault_path: None,
                settings_dir: Some(state_dir),
                socket_path: Some(sock_path),
            };
            let ok_flag = Rc::new(Cell::new(false));
            let create_start = Instant::now();
            let open_task = cx.open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(bounds)),
                    titlebar: None,
                    ..Default::default()
                },
                move |window, cx| {
                    let theme = HaikuTheme::light();
                    let catalog = Catalog::load_for_locale(Some("en"));
                    cx.new(|cx| UnlockPromptView::new(theme, catalog, cfg, ok_flag, window, cx))
                },
            );
            let passed_win = passed_app.clone();
            cx.spawn(async move |cx| {
                let handle = open_task.await.unwrap();
                assert!(
                    create_start.elapsed() < Duration::from_millis(500),
                    "UnlockPromptView::new() must not block UI thread for daemon startup"
                );
                let any_win: gpui::AnyWindowHandle = handle.into();
                // Frame 1 renders cleanly immediately while startup is in progress or settling.
                let _ = cx.update_window(any_win, |_, window, cx| {
                    let _ = window.draw(cx);
                });

                // Wait for background daemon status check to finish.
                for _ in 0..200 {
                    let starting = handle
                        .update(cx, |v, _, _| v.starting_daemon)
                        .unwrap_or(false);
                    if !starting {
                        break;
                    }
                    cx.background_executor()
                        .timer(Duration::from_millis(5))
                        .await;
                }
                let _ = cx.update_window(any_win, |_, window, cx| {
                    let _ = window.draw(cx);
                });
                let _ = handle.update(cx, |v, _, _| {
                    assert!(!v.starting_daemon);
                    assert!(!v.vault_unlocked);
                    assert!(v.error_msg.is_none());
                    assert!(v.caret_blink.is_timer_armed());
                });

                passed_win.set(true);
                cx.update(|cx| cx.quit());
            })
            .detach();
        });

        stop.store(true, Ordering::Release);
        responder.join().unwrap();
        assert!(passed.get());
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
