// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

#![forbid(unsafe_code)]

use gpui::{AppContext, Application, Bounds, TitlebarOptions, WindowBounds, WindowOptions, px, size};
use gpui_renku::RenkuPlatform;
use renku_kit::HaikuTheme;
use renku_passwords::cli::{is_cli_subcommand, print_help, run_cli};
use renku_passwords::ui::{PasswordsLaunchConfig, PasswordsView};
use renku_passwords::unlock_prompt::{UnlockPromptConfig, UnlockPromptView};
use renku_passwords_core::i18n::Catalog;
use renku_passwords_core::model::APP_SIGNATURE;
use renku_passwords_core::secret_store::is_valid_app_name;
use std::cell::Cell;
use std::path::{Component, PathBuf};
use std::process::ExitCode;
use std::rc::Rc;

fn main() -> ExitCode {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(first) = raw_args.first() {
        if first == "-h" || first == "--help" {
            print_help();
            return ExitCode::SUCCESS;
        }
        if is_cli_subcommand(first) {
            return match run_cli(first, &raw_args[1..]) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("[ERROR] {e}");
                    ExitCode::FAILURE
                }
            };
        }
    }

    let mut force_dark: Option<bool> = None;
    let mut locale_override: Option<String> = None;
    let mut vault_path: Option<PathBuf> = None;
    let mut settings_dir: Option<PathBuf> = None;
    let mut e2e_actions_path: Option<PathBuf> = None;
    let mut demo_mode = false;
    let mut start_locked = false;
    let mut unlock_prompt = false;
    let mut for_app: Option<String> = None;
    let mut headless_frames: Option<u32> = None;

    let mut i = 0;
    while i < raw_args.len() {
        match raw_args[i].as_str() {
            "-h" | "--help" => {
                print_help();
                return ExitCode::SUCCESS;
            }
            "--dark" => force_dark = Some(true),
            "--light" => force_dark = Some(false),
            "--demo" => demo_mode = true,
            "--locked" => start_locked = true,
            "--unlock-prompt" => unlock_prompt = true,
            "--for-app" => {
                let Some(v) = raw_args.get(i + 1) else {
                    eprintln!("[ERROR] missing value for --for-app");
                    return ExitCode::FAILURE;
                };
                if !is_valid_app_name(v) {
                    eprintln!("[ERROR] invalid --for-app identifier (expected ASCII [A-Za-z0-9._-])");
                    return ExitCode::FAILURE;
                }
                for_app = Some(v.clone());
                i += 1;
            }
            "--locale" => {
                let Some(v) = raw_args.get(i + 1) else {
                    eprintln!("[ERROR] missing value for --locale");
                    return ExitCode::FAILURE;
                };
                locale_override = Some(v.clone());
                i += 1;
            }
            "--vault" => {
                let Some(v) = raw_args.get(i + 1) else {
                    eprintln!("[ERROR] missing value for --vault");
                    return ExitCode::FAILURE;
                };
                vault_path = Some(PathBuf::from(v));
                i += 1;
            }
            "--settings-dir" => {
                let Some(v) = raw_args.get(i + 1) else {
                    eprintln!("[ERROR] missing value for --settings-dir");
                    return ExitCode::FAILURE;
                };
                let p = PathBuf::from(v);
                if !p.is_absolute() || p.components().any(|c| matches!(c, Component::ParentDir)) {
                    eprintln!("[ERROR] --settings-dir must be an absolute path without '..'");
                    return ExitCode::FAILURE;
                }
                settings_dir = Some(p);
                i += 1;
            }
            "--e2e-actions" => {
                let Some(v) = raw_args.get(i + 1) else {
                    eprintln!("[ERROR] missing value for --e2e-actions");
                    return ExitCode::FAILURE;
                };
                let p = PathBuf::from(v);
                if !p.is_absolute() || p.components().any(|c| matches!(c, Component::ParentDir)) {
                    eprintln!("[ERROR] --e2e-actions must be an absolute path without '..'");
                    return ExitCode::FAILURE;
                }
                e2e_actions_path = Some(p);
                i += 1;
            }
            "--headless-frames" => {
                let Some(v) = raw_args.get(i + 1) else {
                    eprintln!("[ERROR] missing value for --headless-frames");
                    return ExitCode::FAILURE;
                };
                let Ok(n) = v.parse::<u32>() else {
                    eprintln!("[ERROR] invalid value for --headless-frames: {v}");
                    return ExitCode::FAILURE;
                };
                headless_frames = Some(n.clamp(1, 300));
                i += 1;
            }
            other if !other.starts_with('-') && vault_path.is_none() => {
                vault_path = Some(PathBuf::from(other));
            }
            other => {
                eprintln!("[ERROR] unknown option '{other}' (run with --help)");
                return ExitCode::FAILURE;
            }
        }
        i += 1;
    }

    let detected_locale = renku_kit::detect_system_locale(locale_override.as_deref());
    let catalog = Catalog::load_for_locale(Some(&detected_locale));
    let platform = if let Some(frames) = headless_frames {
        RenkuPlatform::new_headless_software(frames)
    } else {
        match RenkuPlatform::new(APP_SIGNATURE) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("Failed to initialize RenkuPlatform: {e}");
                return ExitCode::FAILURE;
            }
        }
    };

    let prompt_succeeded = Rc::new(Cell::new(!unlock_prompt));
    let prompt_succeeded_app = Rc::clone(&prompt_succeeded);

    Application::with_platform(platform).run(move |cx| {
        let mut theme = match force_dark {
            Some(true) => HaikuTheme::dark(),
            Some(false) => HaikuTheme::light(),
            None if headless_frames.is_some() => HaikuTheme::light(),
            None => HaikuTheme::from_system(),
        };
        if headless_frames.is_none() && force_dark.is_some() {
            let sys = HaikuTheme::from_system();
            theme.plain_font_size = sys.plain_font_size;
            theme.bold_font_size = sys.bold_font_size;
        }

        let ui_scale = (theme.plain_font_size / 12.0).clamp(1.0, 2.0);
        if unlock_prompt {
            let win_w = (440.0 * ui_scale).round();
            let win_h = (250.0 * ui_scale).round();
            let bounds = Bounds::centered(None, size(px(win_w), px(win_h)), cx);
            let window_title = catalog.tr("Unlock Passwords").to_string();
            let options = WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                titlebar: Some(TitlebarOptions {
                    title: Some(window_title.into()),
                    ..Default::default()
                }),
                focus: true,
                show: true,
                ..Default::default()
            };
            let cfg = UnlockPromptConfig {
                for_app,
                vault_path,
                settings_dir,
                socket_path: None,
            };
            let ok_flag = Rc::clone(&prompt_succeeded_app);
            cx.open_window(options, move |window, cx| {
                window.set_rem_size(px(16.0 * ui_scale));
                cx.new(|cx| UnlockPromptView::new(theme, catalog, cfg, ok_flag, window, cx))
            })
            .detach();
            return;
        }

        let (max_w, max_h) = cx
            .primary_display()
            .map(|d| {
                let sz = d.bounds().size;
                (
                    (f32::from(sz.width) - 48.0).max(640.0),
                    (f32::from(sz.height) - 96.0).max(480.0),
                )
            })
            .unwrap_or((980.0, 640.0));
        let win_w = (1040.0 * ui_scale).round().min(max_w);
        let win_h = (640.0 * ui_scale).round().min(max_h);
        let bounds = Bounds::centered(None, size(px(win_w), px(win_h)), cx);

        let window_title = catalog.tr("Passwords").to_string();
        let options = WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            titlebar: Some(TitlebarOptions {
                title: Some(window_title.into()),
                ..Default::default()
            }),
            focus: true,
            show: true,
            ..Default::default()
        };

        let launch_cfg = PasswordsLaunchConfig {
            vault_path,
            settings_dir,
            secret_socket_path: None,
            e2e_actions_path,
            demo_mode,
            start_locked,
        };
        cx.open_window(options, move |window, cx| {
            window.set_rem_size(px(16.0 * ui_scale));
            cx.new(|cx| PasswordsView::new(theme, catalog, launch_cfg, window, cx))
        })
        .detach();
    });

    if prompt_succeeded.get() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
