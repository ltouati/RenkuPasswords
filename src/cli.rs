// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

//! Headless CLI subcommands for `renku-passwords` (`init`, `add`, `list`, `get`,
//! `totp`, `generate`, `audit`, `ssh-keygen`, `ssh-export`, `ssh-agent`, `lock`, `status`).
//!
//! Security invariant: master passwords, entry passwords, API tokens, and TOTP
//! shared secrets are NEVER accepted as raw CLI arguments (visible in `ps`).
//! Pass `--*-env <VAR>` or pipe via stdin.

#![forbid(unsafe_code)]

use renku_passwords_core::generator::{
    PassphraseOptions, PasswordOptions, evaluate_strength, generate_passphrase, generate_password,
};
use renku_passwords_core::kdbx4::{KdbxSaveOptions, load_vault_file, save_vault_file};
use renku_passwords_core::model::{
    EntryKind, Vault, VaultEntry, default_vault_path, now_unix_secs,
};
use renku_passwords_core::pin::{PinWrapParams, remove_quick_pin, save_quick_pin};
use renku_passwords_core::secret::SecretString;
use renku_passwords_core::secret_store::{
    AppPermissions, SecretRequest, default_secret_socket_path, is_valid_app_name,
    run_persistent_secret_daemon, run_secret_daemon, send_secret_request,
};
use renku_passwords_core::ssh::{
    AgentIdentity, SshKeyPair, export_keypair_to_ssh_dir_with_opts, generate_ed25519_keypair,
    run_ssh_agent_with_lock, verify_ssh_agent_socket,
};
use renku_passwords_core::state::{LockState, default_state_dir};
use renku_passwords_core::totp::TotpConfig;
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use zeroize::Zeroizing;

const MAX_STDIN_SECRET_BYTES: u64 = 4096;

pub fn print_help() {
    println!("Passwords — KeePass KDBX 4 Password Manager, TOTP & SSH Vault for RenkuOS");
    println!();
    println!("Usage: renku-passwords [gui-options] | <command> [options]");
    println!();
    println!("GUI Options:");
    println!("  --vault <path.kdbx>       Open a specific KDBX 4 vault file");
    println!("  --settings-dir <DIR>      Use an isolated settings/lock-state directory");
    println!("  --demo                    Launch with showcase sample entries (read-only)");
    println!("  --locked                  Start on the unlock screen");
    println!("  --unlock-prompt           Show compact on-demand Unlock / App-Approval dialog");
    println!("  --for-app <APP>           App name requesting vault access (with --unlock-prompt)");
    println!("  --dark / --light          Force Dark or Light theme");
    println!("  --locale <locale>         Override UI locale (en, fr, de, es, ja)");
    println!("  --headless-frames <N>     Render N frames headlessly for verification");
    println!();
    println!("CLI Commands:");
    println!("  init --vault <file> [--name <N>] [--password-env <VAR>] [--force] [--fast-kdf]");
    println!("  add  --vault <file> --title <T> [--user <U>] [--url <URL>] [--group <G>]");
    println!("       [--totp-env <VAR>] [--generate | --entry-password-env <VAR>]");
    println!("       [--api-token-env <VAR>] [--notes <N>] [--password-env <VAR>]");
    println!("  list --vault <file> [--password-env <VAR>] [--json]");
    println!("  get  --vault <file> --title <T> [--password-env <VAR>] [--show-password] [--json]");
    println!("  totp (--uri-env <VAR> | --vault <file> --title <T> [--password-env <VAR>])");
    println!("  generate [--length 20] [--no-symbols] [--no-ambiguous] | [--passphrase --words 5]");
    println!("  audit --vault <file> [--password-env <VAR>] [--json]");
    println!("  ssh-keygen --vault <file> --title <T> [--comment <C>] [--key-name <N>] [--group <G>] [--password-env <VAR>]");
    println!("  ssh-export --vault <file> --title <T> --ssh-dir <DIR> [--name <N>] [--overwrite] [--password-env <VAR>]");
    println!("  ssh-agent  --vault <file> --socket <PATH> [--settings-dir <DIR>] [--password-env <VAR>]");
    println!("  ssh-agent-verify --socket <PATH>");
    println!("  secret-daemon [--vault <file>] [--socket <PATH>] [--settings-dir <DIR>]");
    println!("                [--persistent] [--no-app-approval] [--password-env <VAR>]");
    println!("  secret-status [--socket <PATH>] [--json]");
    println!("  secret-unlock [--socket <PATH>] [--pin-env <VAR> | --password-env <VAR>]");
    println!("  secret-lock   [--socket <PATH>]");
    println!("  set-pin   [--vault <file>] [--settings-dir <DIR>] [--password-env <VAR>] [--pin-env <VAR>] [--fast-kdf]");
    println!("  remove-pin [--settings-dir <DIR>]");
    println!("  app-allow  --app <APP> [--settings-dir <DIR>]");
    println!("  app-revoke --app <APP> [--settings-dir <DIR>]");
    println!("  install-autostart");
    println!("  lock   [--settings-dir <DIR>]");
    println!("  status [--settings-dir <DIR>] [--json]");
    println!("  -h, --help                Show this help message");
}

pub fn is_cli_subcommand(arg: &str) -> bool {
    matches!(
        arg,
        "init"
            | "add"
            | "list"
            | "get"
            | "totp"
            | "generate"
            | "audit"
            | "ssh-keygen"
            | "ssh-export"
            | "ssh-agent"
            | "ssh-agent-verify"
            | "secret-daemon"
            | "secret-status"
            | "secret-unlock"
            | "secret-lock"
            | "set-pin"
            | "remove-pin"
            | "app-allow"
            | "app-revoke"
            | "install-autostart"
            | "lock"
            | "status"
    )
}

pub fn run_cli(cmd: &str, args: &[String]) -> Result<(), String> {
    match cmd {
        "init" => cmd_init(args),
        "add" => cmd_add(args),
        "list" => cmd_list(args),
        "get" => cmd_get(args),
        "totp" => cmd_totp(args),
        "generate" => cmd_generate(args),
        "audit" => cmd_audit(args),
        "ssh-keygen" => cmd_ssh_keygen(args),
        "ssh-export" => cmd_ssh_export(args),
        "ssh-agent" => cmd_ssh_agent(args),
        "ssh-agent-verify" => cmd_ssh_agent_verify(args),
        "secret-daemon" => cmd_secret_daemon(args),
        "secret-status" => cmd_secret_status(args),
        "secret-unlock" => cmd_secret_unlock(args),
        "secret-lock" => cmd_secret_lock(args),
        "set-pin" => cmd_set_pin(args),
        "remove-pin" => cmd_remove_pin(args),
        "app-allow" => cmd_app_allow(args),
        "app-revoke" => cmd_app_revoke(args),
        "install-autostart" => cmd_install_autostart(args),
        "lock" => cmd_lock(args),
        "status" => cmd_status(args),
        other => Err(format!("unknown subcommand '{other}'")),
    }
}

struct ParsedArgs {
    values: HashMap<String, String>,
    flags: HashSet<String>,
}

impl ParsedArgs {
    fn parse(args: &[String], value_flags: &[&str], bool_flags: &[&str]) -> Result<Self, String> {
        let mut values = HashMap::new();
        let mut flags = HashSet::new();
        let mut i = 0;
        while i < args.len() {
            let token = args[i].as_str();
            if token == "--totp" || token == "--uri" {
                return Err(format!(
                    "refusing secret value in raw CLI argument '{token}' (visible in ps); use '{token}-env <ENV_VAR>' instead"
                ));
            }
            if value_flags.contains(&token) {
                let Some(val) = args.get(i + 1) else {
                    return Err(format!("missing value for option '{token}'"));
                };
                values.insert(token.to_string(), val.clone());
                i += 2;
            } else if bool_flags.contains(&token) {
                flags.insert(token.to_string());
                i += 1;
            } else {
                return Err(format!("unknown or unexpected option '{token}'"));
            }
        }
        Ok(Self { values, flags })
    }

    fn val(&self, flag: &str) -> Option<&str> {
        self.values.get(flag).map(String::as_str)
    }

    fn has(&self, flag: &str) -> bool {
        self.flags.contains(flag)
    }

    fn vault_path(&self) -> PathBuf {
        self.val("--vault")
            .map(PathBuf::from)
            .unwrap_or_else(default_vault_path)
    }
}

fn read_secret_from_env_var(var_name: &str) -> Result<SecretString, String> {
    let val = Zeroizing::new(
        std::env::var(var_name)
            .map_err(|_| format!("environment variable '{var_name}' is not set"))?,
    );
    if val.is_empty() {
        return Err(format!("environment variable '{var_name}' is empty"));
    }
    Ok(SecretString::from_zeroizing(val))
}

fn read_secret_from_env_or_stdin(parsed: &ParsedArgs, flag: &str) -> Result<SecretString, String> {
    if let Some(var_name) = parsed.val(flag) {
        return read_secret_from_env_var(var_name);
    }
    let mut buf = Zeroizing::new(String::new());
    std::io::stdin()
        .take(MAX_STDIN_SECRET_BYTES)
        .read_to_string(&mut buf)
        .map_err(|e| format!("failed reading password from stdin: {e}"))?;
    while buf.ends_with(['\r', '\n']) {
        buf.pop();
    }
    if buf.is_empty() {
        return Err(format!(
            "master password required (pass {flag} <ENV_VAR> or pipe via stdin)"
        ));
    }
    Ok(SecretString::from_zeroizing(buf))
}

/// Preserves loaded KDBX 4 KDF parameters on save so editing an existing vault
/// never silently downgrades its offline brute-force resistance.
fn preserved_save_opts(vault: &Vault) -> KdbxSaveOptions {
    vault.save_options.unwrap_or_default()
}

fn cmd_init(args: &[String]) -> Result<(), String> {
    let parsed = ParsedArgs::parse(
        args,
        &["--vault", "--name", "--password-env"],
        &["--force", "--fast-kdf"],
    )?;
    let path = parsed.vault_path();
    if path.exists() && !parsed.has("--force") {
        return Err(format!(
            "vault already exists at {} (pass --force to overwrite)",
            path.display()
        ));
    }
    let name = parsed
        .val("--name")
        .map(str::to_string)
        .or_else(|| path.file_stem().and_then(|s| s.to_str()).map(str::to_string))
        .unwrap_or_else(|| "Personal".to_string());
    let master = read_secret_from_env_or_stdin(&parsed, "--password-env")?;
    let opts = if parsed.has("--fast-kdf") {
        eprintln!("[WARN] Using --fast-kdf (4 MiB / 1 iter) — intended for tests/CI only.");
        KdbxSaveOptions::fast_for_tests()
    } else {
        KdbxSaveOptions::default()
    };
    let vault = Vault::new(name);
    save_vault_file(&path, &vault, &master, opts)?;
    println!("[OK] Initialized KDBX 4 vault at {}", path.display());
    Ok(())
}

fn cmd_add(args: &[String]) -> Result<(), String> {
    let parsed = ParsedArgs::parse(
        args,
        &[
            "--vault",
            "--title",
            "--user",
            "--url",
            "--group",
            "--notes",
            "--totp-env",
            "--entry-password-env",
            "--api-token-env",
            "--password-env",
        ],
        &["--generate"],
    )?;
    let path = parsed.vault_path();
    let title = parsed.val("--title").ok_or("--title is required")?;
    let master = read_secret_from_env_or_stdin(&parsed, "--password-env")?;
    let mut vault = load_vault_file(&path, &master)?;

    let mut entry = VaultEntry::new(title)?;
    if let Some(u) = parsed.val("--user") {
        entry.username = u.to_string();
    }
    if let Some(url) = parsed.val("--url") {
        entry.url = url.to_string();
    }
    if let Some(g) = parsed.val("--group") {
        entry.vault_group = g.to_string();
    }
    if let Some(n) = parsed.val("--notes") {
        entry.notes = n.to_string();
    }
    if let Some(var) = parsed.val("--totp-env") {
        let totp_raw = read_secret_from_env_var(var)?;
        let parsed_totp = TotpConfig::parse(totp_raw.expose())?;
        entry.totp_uri = parsed_totp.to_otpauth_uri();
    }
    if parsed.has("--generate") {
        entry.password = generate_password(&PasswordOptions::default())?;
    } else if let Some(var) = parsed.val("--entry-password-env") {
        entry.password = read_secret_from_env_var(var)?;
    }
    if let Some(var) = parsed.val("--api-token-env") {
        entry.api_token = read_secret_from_env_var(var)?;
        entry.kind = EntryKind::ApiToken;
    }

    let id = entry.id_hex();
    let save_opts = preserved_save_opts(&vault);
    vault.add_entry(entry);
    save_vault_file(&path, &vault, &master, save_opts)?;
    println!("[OK] Added entry '{title}' (id={id})");
    Ok(())
}

fn cmd_list(args: &[String]) -> Result<(), String> {
    let parsed = ParsedArgs::parse(args, &["--vault", "--password-env"], &["--json"])?;
    let path = parsed.vault_path();
    let master = read_secret_from_env_or_stdin(&parsed, "--password-env")?;
    let vault = load_vault_file(&path, &master)?;
    if parsed.has("--json") {
        let items: Vec<_> = vault
            .entries
            .iter()
            .filter(|e| !e.deleted)
            .map(|e| {
                serde_json::json!({
                    "id": e.id_hex(),
                    "title": e.title,
                    "username": e.username,
                    "url": e.url,
                    "group": e.vault_group,
                    "kind": e.kind.as_str(),
                    "has_totp": e.has_totp(),
                    "has_ssh": e.has_ssh_key(),
                })
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&items).unwrap_or_default());
    } else {
        for e in vault.entries.iter().filter(|e| !e.deleted) {
            println!(
                "{} | {} | {} | group={}",
                e.title, e.username, e.url, e.vault_group
            );
        }
    }
    Ok(())
}

fn cmd_get(args: &[String]) -> Result<(), String> {
    let parsed = ParsedArgs::parse(
        args,
        &["--vault", "--title", "--password-env"],
        &["--show-password", "--json"],
    )?;
    let path = parsed.vault_path();
    let title = parsed.val("--title").ok_or("--title is required")?;
    let master = read_secret_from_env_or_stdin(&parsed, "--password-env")?;
    let vault = load_vault_file(&path, &master)?;
    let entry = vault
        .entries
        .iter()
        .find(|e| !e.deleted && e.title.eq_ignore_ascii_case(title))
        .ok_or_else(|| format!("entry '{title}' not found"))?;
    let show_pw = parsed.has("--show-password");
    let totp = entry
        .parsed_totp()
        .and_then(|cfg| cfg.generate_at(now_unix_secs()).ok());

    if parsed.has("--json") {
        let mut obj = serde_json::json!({
            "id": entry.id_hex(),
            "title": entry.title,
            "username": entry.username,
            "url": entry.url,
            "group": entry.vault_group,
            "notes": entry.notes,
            "ssh_key_name": entry.ssh_key_name,
            "ssh_fingerprint": entry.ssh_fingerprint,
            "strength": evaluate_strength(entry.password.expose()).level.label_key(),
        });
        if show_pw {
            obj["password"] = serde_json::Value::String(entry.password.expose().to_string());
            if !entry.api_token.is_empty() {
                obj["api_token"] = serde_json::Value::String(entry.api_token.expose().to_string());
            }
        }
        if let Some(code) = totp {
            obj["totp"] = serde_json::Value::String(code.raw);
            obj["totp_remaining_secs"] = serde_json::Value::from(code.remaining_secs);
        }
        println!("{}", serde_json::to_string_pretty(&obj).unwrap_or_default());
    } else {
        println!("Title:    {}", entry.title);
        println!("Username: {}", entry.username);
        if show_pw {
            println!("Password: {}", entry.password.expose());
        } else {
            println!("Password: [hidden — pass --show-password]");
        }
        if let Some(code) = totp {
            println!("TOTP:     {} ({}s)", code.formatted(), code.remaining_secs);
        }
        if !entry.url.is_empty() {
            println!("URL:      {}", entry.url);
        }
    }
    Ok(())
}

fn cmd_totp(args: &[String]) -> Result<(), String> {
    let parsed = ParsedArgs::parse(args, &["--uri-env", "--vault", "--title", "--password-env"], &[])?;
    let cfg = if let Some(var) = parsed.val("--uri-env") {
        let uri = read_secret_from_env_var(var)?;
        TotpConfig::parse(uri.expose())?
    } else {
        let path = parsed.vault_path();
        let title = parsed
            .val("--title")
            .ok_or("--title or --uri-env is required")?;
        let master = read_secret_from_env_or_stdin(&parsed, "--password-env")?;
        let vault = load_vault_file(&path, &master)?;
        let entry = vault
            .entries
            .iter()
            .find(|e| !e.deleted && e.title.eq_ignore_ascii_case(title))
            .ok_or_else(|| format!("entry '{title}' not found"))?;
        entry
            .parsed_totp()
            .ok_or_else(|| format!("entry '{title}' does not have a valid TOTP configuration"))?
    };
    let code = cfg.generate_at(now_unix_secs())?;
    println!("{} ({}s)", code.raw, code.remaining_secs);
    Ok(())
}

fn cmd_generate(args: &[String]) -> Result<(), String> {
    let parsed = ParsedArgs::parse(
        args,
        &["--length", "--words"],
        &["--passphrase", "--no-symbols", "--no-ambiguous"],
    )?;
    if parsed.has("--passphrase") {
        let words = parsed
            .val("--words")
            .map(|s| s.parse::<usize>().map_err(|_| format!("invalid --words '{s}'")))
            .transpose()?
            .unwrap_or(5);
        let phrase = generate_passphrase(&PassphraseOptions {
            words,
            ..PassphraseOptions::default()
        })?;
        println!("{}", phrase.expose());
    } else {
        let length = parsed
            .val("--length")
            .map(|s| s.parse::<usize>().map_err(|_| format!("invalid --length '{s}'")))
            .transpose()?
            .unwrap_or(20);
        let pw = generate_password(&PasswordOptions {
            length,
            symbols: !parsed.has("--no-symbols"),
            exclude_ambiguous: parsed.has("--no-ambiguous"),
            ..PasswordOptions::default()
        })?;
        println!("{}", pw.expose());
    }
    Ok(())
}

fn cmd_audit(args: &[String]) -> Result<(), String> {
    let parsed = ParsedArgs::parse(args, &["--vault", "--password-env"], &["--json"])?;
    let path = parsed.vault_path();
    let master = read_secret_from_env_or_stdin(&parsed, "--password-env")?;
    let vault = load_vault_file(&path, &master)?;
    let report = vault.audit();
    if parsed.has("--json") {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "total_checked": report.total_checked,
                "weak_count": report.weak_entry_ids.len(),
                "reused_count": report.reused_entry_ids.len(),
                "missing_totp_count": report.missing_totp_ids.len(),
                "weak_ids": report.weak_entry_ids,
                "reused_ids": report.reused_entry_ids,
            }))
            .unwrap_or_default()
        );
    } else {
        println!(
            "Audited {} entries: {} weak, {} reused, {} without 2FA",
            report.total_checked,
            report.weak_entry_ids.len(),
            report.reused_entry_ids.len(),
            report.missing_totp_ids.len()
        );
    }
    Ok(())
}

fn cmd_ssh_keygen(args: &[String]) -> Result<(), String> {
    let parsed = ParsedArgs::parse(
        args,
        &[
            "--vault",
            "--title",
            "--comment",
            "--key-name",
            "--group",
            "--password-env",
        ],
        &[],
    )?;
    let path = parsed.vault_path();
    let title = parsed.val("--title").ok_or("--title is required")?;
    let comment = parsed.val("--comment").unwrap_or("renkuos-passwords");
    let key_name = parsed.val("--key-name").unwrap_or("id_ed25519_renku");
    let master = read_secret_from_env_or_stdin(&parsed, "--password-env")?;
    let mut vault = load_vault_file(&path, &master)?;

    let pair = generate_ed25519_keypair(comment)?;
    let mut entry = VaultEntry::new(title)?;
    entry.kind = EntryKind::SshKey;
    entry.username = comment.to_string();
    entry.ssh_key_name = key_name.to_string();
    entry.ssh_public_key = pair.public_key_openssh.clone();
    entry.ssh_private_key = pair.private_key_pem;
    entry.ssh_fingerprint = pair.fingerprint_sha256.clone();
    entry.vault_group = parsed
        .val("--group")
        .unwrap_or("RenkuOS Infra")
        .to_string();

    let save_opts = preserved_save_opts(&vault);
    vault.add_entry(entry);
    save_vault_file(&path, &vault, &master, save_opts)?;
    println!(
        "[OK] Generated Ed25519 key '{title}' ({})",
        pair.fingerprint_sha256
    );
    println!("{}", pair.public_key_openssh);
    Ok(())
}

fn cmd_ssh_export(args: &[String]) -> Result<(), String> {
    let parsed = ParsedArgs::parse(
        args,
        &["--vault", "--title", "--ssh-dir", "--name", "--password-env"],
        &["--overwrite"],
    )?;
    let path = parsed.vault_path();
    let title = parsed.val("--title").ok_or("--title is required")?;
    let ssh_dir = parsed.val("--ssh-dir").ok_or("--ssh-dir is required")?;
    let master = read_secret_from_env_or_stdin(&parsed, "--password-env")?;
    let vault = load_vault_file(&path, &master)?;
    let entry = vault
        .entries
        .iter()
        .find(|e| !e.deleted && e.title.eq_ignore_ascii_case(title))
        .ok_or_else(|| format!("entry '{title}' not found"))?;
    if entry.ssh_private_key.is_empty() || entry.ssh_public_key.is_empty() {
        return Err(format!(
            "entry '{title}' does not contain an Ed25519 SSH keypair"
        ));
    }
    let key_name = parsed
        .val("--name")
        .or_else(|| {
            if entry.ssh_key_name.is_empty() {
                None
            } else {
                Some(entry.ssh_key_name.trim_end_matches(".pub"))
            }
        })
        .unwrap_or("id_ed25519_renku");
    let pair = SshKeyPair {
        comment: entry.username.clone(),
        public_key_openssh: entry.ssh_public_key.clone(),
        private_key_pem: entry.ssh_private_key.clone(),
        fingerprint_sha256: entry.ssh_fingerprint.clone(),
    };
    let (priv_p, pub_p) = export_keypair_to_ssh_dir_with_opts(
        Path::new(ssh_dir),
        key_name,
        &pair,
        parsed.has("--overwrite"),
    )?;
    println!(
        "[OK] Exported SSH keypair: {} (0600) and {} (0644)",
        priv_p.display(),
        pub_p.display()
    );
    Ok(())
}

fn cmd_ssh_agent(args: &[String]) -> Result<(), String> {
    let parsed = ParsedArgs::parse(
        args,
        &["--vault", "--socket", "--settings-dir", "--password-env"],
        &[],
    )?;
    let path = parsed.vault_path();
    let socket = parsed.val("--socket").ok_or("--socket is required")?;
    let state_dir = parsed
        .val("--settings-dir")
        .map(PathBuf::from)
        .unwrap_or_else(default_state_dir);

    let identities = {
        let master = read_secret_from_env_or_stdin(&parsed, "--password-env")?;
        let mut vault = load_vault_file(&path, &master)?;
        let mut ids = Vec::new();
        for e in vault.entries.iter().filter(|e| !e.deleted) {
            if !e.ssh_private_key.is_empty()
                && let Ok(id) = AgentIdentity::from_pem(e.ssh_private_key.expose(), &e.title)
            {
                ids.push(id);
            }
        }
        // Wipe entire vault & master password BEFORE entering long-running agent loop.
        vault.zeroize_all();
        drop(vault);
        drop(master);
        ids
    };

    println!(
        "[OK] Serving {} Ed25519 SSH identities on {}",
        identities.len(),
        socket
    );
    let stop = Arc::new(AtomicBool::new(false));
    run_ssh_agent_with_lock(Path::new(socket), identities, stop, Some(&state_dir))
}

fn cmd_ssh_agent_verify(args: &[String]) -> Result<(), String> {
    let parsed = ParsedArgs::parse(args, &["--socket"], &[])?;
    let socket = parsed.val("--socket").ok_or("--socket is required")?;
    let count = verify_ssh_agent_socket(Path::new(socket))?;
    println!("[OK] Verified {count} Ed25519 identity & live SIGN_REQUEST on {socket}");
    Ok(())
}

fn cmd_secret_daemon(args: &[String]) -> Result<(), String> {
    let parsed = ParsedArgs::parse(
        args,
        &["--vault", "--socket", "--settings-dir", "--password-env"],
        &["--persistent", "--no-app-approval"],
    )?;
    let path = parsed.vault_path();
    let socket = parsed
        .val("--socket")
        .map(PathBuf::from)
        .unwrap_or_else(default_secret_socket_path);
    let state_dir = parsed
        .val("--settings-dir")
        .map(PathBuf::from)
        .unwrap_or_else(default_state_dir);
    let stop = Arc::new(AtomicBool::new(false));
    if parsed.has("--persistent") || parsed.val("--password-env").is_none() {
        println!(
            "[OK] Serving persistent KDBX 4 Secret Store on {}",
            socket.display()
        );
        return run_persistent_secret_daemon(
            &socket,
            &path,
            &state_dir,
            !parsed.has("--no-app-approval"),
            stop,
        );
    }
    let master = read_secret_from_env_or_stdin(&parsed, "--password-env")?;
    println!(
        "[OK] Serving KDBX 4 Secret Store on {}",
        socket.display()
    );
    run_secret_daemon(&socket, &path, master, Some(&state_dir), stop)
}

fn cmd_set_pin(args: &[String]) -> Result<(), String> {
    let parsed = ParsedArgs::parse(
        args,
        &["--vault", "--settings-dir", "--password-env", "--pin-env"],
        &["--fast-kdf"],
    )?;
    let vault_path = parsed.vault_path();
    let state_dir = parsed
        .val("--settings-dir")
        .map(PathBuf::from)
        .unwrap_or_else(default_state_dir);
    let master = read_secret_from_env_or_stdin(&parsed, "--password-env")?;
    let pin_var = parsed
        .val("--pin-env")
        .ok_or("--pin-env <ENV_VAR> is required (4-8 digit Quick PIN)")?;
    let pin_raw = std::env::var(pin_var)
        .map_err(|_| format!("environment variable '{pin_var}' is not set"))?;
    let mut vault = load_vault_file(&vault_path, &master)?;
    let vname = vault.name.clone();
    vault.zeroize_all();
    let params = if parsed.has("--fast-kdf") {
        PinWrapParams::fast_for_tests()
    } else {
        PinWrapParams::default()
    };
    save_quick_pin(&state_dir, &vname, &pin_raw, &master, params)?;
    println!("[OK] Quick PIN configured for vault '{vname}' (5-attempt lockout).");
    Ok(())
}

fn cmd_remove_pin(args: &[String]) -> Result<(), String> {
    let parsed = ParsedArgs::parse(args, &["--settings-dir"], &[])?;
    let state_dir = parsed
        .val("--settings-dir")
        .map(PathBuf::from)
        .unwrap_or_else(default_state_dir);
    remove_quick_pin(&state_dir);
    println!("[OK] Quick PIN removed.");
    Ok(())
}

fn cmd_app_allow(args: &[String]) -> Result<(), String> {
    let parsed = ParsedArgs::parse(args, &["--app", "--settings-dir"], &[])?;
    let app = parsed.val("--app").ok_or("--app <NAME> is required")?;
    if !is_valid_app_name(app) {
        return Err("invalid --app identifier (expected ASCII [A-Za-z0-9._-])".to_string());
    }
    let state_dir = parsed
        .val("--settings-dir")
        .map(PathBuf::from)
        .unwrap_or_else(default_state_dir);
    let mut perms = AppPermissions::load_from_dir(&state_dir);
    perms.grant(app);
    perms.save_to_dir(&state_dir)?;
    println!("[OK] Always Allow granted for '{app}'.");
    Ok(())
}

fn cmd_app_revoke(args: &[String]) -> Result<(), String> {
    let parsed = ParsedArgs::parse(args, &["--app", "--settings-dir"], &[])?;
    let app = parsed.val("--app").ok_or("--app <NAME> is required")?;
    if !is_valid_app_name(app) {
        return Err("invalid --app identifier (expected ASCII [A-Za-z0-9._-])".to_string());
    }
    let state_dir = parsed
        .val("--settings-dir")
        .map(PathBuf::from)
        .unwrap_or_else(default_state_dir);
    let mut perms = AppPermissions::load_from_dir(&state_dir);
    perms.revoke(app);
    perms.save_to_dir(&state_dir)?;
    println!("[OK] Access revoked for '{app}'.");
    Ok(())
}

fn cmd_install_autostart(_args: &[String]) -> Result<(), String> {
    #[cfg(target_os = "haiku")]
    let launch_dir = renku_passwords_core::fs_util::haiku_user_home_dir()
        .join("config")
        .join("settings")
        .join("boot")
        .join("launch");
    #[cfg(not(target_os = "haiku"))]
    let launch_dir = std::env::temp_dir().join(format!(
        "renku-passwords-boot-launch-{}",
        renku_passwords_core::fs_util::current_effective_uid().unwrap_or(0)
    ));
    std::fs::create_dir_all(&launch_dir)
        .map_err(|e| format!("failed creating launch dir {}: {e}", launch_dir.display()))?;
    let script_path = launch_dir.join("renku-secretsd");
    let script = "#!/bin/sh\nexec /boot/system/bin/renku-passwords secret-daemon --persistent >/dev/null 2>&1 &\n";
    renku_passwords_core::fs_util::atomic_write_file(&script_path, script.as_bytes(), 0o700, true)?;
    println!("[OK] Installed boot autostart script: {}", script_path.display());
    Ok(())
}

fn cmd_secret_status(args: &[String]) -> Result<(), String> {
    let parsed = ParsedArgs::parse(args, &["--socket"], &["--json"])?;
    let socket = parsed
        .val("--socket")
        .map(PathBuf::from)
        .unwrap_or_else(default_secret_socket_path);
    let resp = send_secret_request(&socket, &SecretRequest::Status)?;
    if parsed.has("--json") {
        println!(
            "{}",
            serde_json::to_string_pretty(&resp).unwrap_or_default()
        );
    } else {
        println!(
            "Secret Store: {} (vault: {})",
            if resp.unlocked { "Unlocked" } else { "Locked" },
            resp.vault
        );
    }
    Ok(())
}

fn cmd_secret_unlock(args: &[String]) -> Result<(), String> {
    let parsed = ParsedArgs::parse(
        args,
        &["--socket", "--pin-env", "--password-env"],
        &[],
    )?;
    let socket = parsed
        .val("--socket")
        .map(PathBuf::from)
        .unwrap_or_else(default_secret_socket_path);
    let req = if let Some(pin_var) = parsed.val("--pin-env") {
        let pin = std::env::var(pin_var)
            .map_err(|_| format!("environment variable '{pin_var}' is not set"))?;
        SecretRequest::UnlockPin {
            pin: SecretString::new(pin),
        }
    } else {
        let password = read_secret_from_env_or_stdin(&parsed, "--password-env")?;
        SecretRequest::Unlock { password }
    };
    let resp = send_secret_request(&socket, &req)?;
    if !resp.ok || !resp.unlocked {
        return Err(resp.error.unwrap_or_else(|| "Secret store unlock failed".to_string()));
    }
    println!("[OK] Secret Store unlocked (vault: {})", resp.vault);
    Ok(())
}

fn cmd_secret_lock(args: &[String]) -> Result<(), String> {
    let parsed = ParsedArgs::parse(args, &["--socket"], &[])?;
    let socket = parsed
        .val("--socket")
        .map(PathBuf::from)
        .unwrap_or_else(default_secret_socket_path);
    let resp = send_secret_request(&socket, &SecretRequest::Lock)?;
    if !resp.ok {
        return Err(resp.error.unwrap_or_else(|| "Secret store lock failed".to_string()));
    }
    println!("[OK] Secret Store locked in place.");
    Ok(())
}

fn cmd_lock(args: &[String]) -> Result<(), String> {
    let parsed = ParsedArgs::parse(args, &["--settings-dir"], &[])?;
    let dir = parsed
        .val("--settings-dir")
        .map(PathBuf::from)
        .unwrap_or_else(default_state_dir);
    LockState::request_lock(&dir)?;
    println!("[OK] Passwords vault locked.");
    Ok(())
}

fn cmd_status(args: &[String]) -> Result<(), String> {
    let parsed = ParsedArgs::parse(args, &["--settings-dir"], &["--json"])?;
    let dir = parsed
        .val("--settings-dir")
        .map(PathBuf::from)
        .unwrap_or_else(default_state_dir);
    let st = LockState::load_from_dir(&dir);
    if parsed.has("--json") {
        println!("{}", serde_json::to_string_pretty(&st).unwrap_or_default());
    } else {
        println!(
            "state={} vault={} items={}",
            if st.unlocked { "unlocked" } else { "locked" },
            if st.active_vault.is_empty() { "-" } else { &st.active_vault },
            st.item_count
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_strictly_rejects_raw_secret_flags_and_runs_lifecycle() {
        assert!(is_cli_subcommand("init"));
        assert!(is_cli_subcommand("ssh-agent"));
        assert!(!is_cli_subcommand("--demo"));

        // Reject raw --uri / --totp on argv and unknown flags
        assert!(run_cli("totp", &["--uri".into(), "otpauth://totp/x".into()]).is_err());
        assert!(run_cli("add", &["--totp".into(), "JBSWY3DPEHPK3PXP".into()]).is_err());
        assert!(run_cli("generate", &["--unknown-flag".into()]).is_err());

        run_cli("generate", &["--length".into(), "20".into()]).unwrap();
        run_cli(
            "generate",
            &["--passphrase".into(), "--words".into(), "4".into()],
        )
        .unwrap();

        let dir = std::env::temp_dir().join("renku_pw_cli_lifecycle_test");
        let _ = std::fs::remove_dir_all(&dir);
        let vault = dir.join("Test.kdbx");
        let ssh_dir = dir.join("ssh");
        let state_dir = dir.join("state");

        // Use test-only env vars for master password & TOTP URI
        // (note: std::env::set_var is unsafe in Rust 2024; test without set_var by using direct core + CLI lock/status)
        save_vault_file(
            &vault,
            &Vault::new("Test"),
            &SecretString::new("Master-CLI-Test!99"),
            KdbxSaveOptions::fast_for_tests(),
        )
        .unwrap();
        // init refuses to overwrite without --force
        assert!(
            run_cli(
                "init",
                &[
                    "--vault".into(),
                    vault.display().to_string(),
                    "--password-env".into(),
                    "NONEXISTENT_VAR".into(),
                ]
            )
            .is_err()
        );
        // lock & status commands work end-to-end
        run_cli(
            "lock",
            &["--settings-dir".into(), state_dir.display().to_string()],
        )
        .unwrap();
        run_cli(
            "status",
            &[
                "--settings-dir".into(),
                state_dir.display().to_string(),
                "--json".into(),
            ],
        )
        .unwrap();

        let _ = ssh_dir;
        let _ = std::fs::remove_dir_all(&dir);
    }
}
