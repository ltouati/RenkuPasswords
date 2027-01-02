# RenkuPasswords

[![CI](https://github.com/ltouati/RenkuPasswords/actions/workflows/ci.yml/badge.svg)](https://github.com/ltouati/RenkuPasswords/actions/workflows/ci.yml)

A native password manager, 2FA authenticator, and SSH key vault for RenkuOS that works with standard KeePass vault files.

![RenkuPasswords 3-pane vault in Light Mode](docs/screenshots/passwords-demo-light.png)

| Dark Mode (French) | Locked Vault & Quick PIN |
| :---: | :---: |
| ![Dark Mode French](docs/screenshots/passwords-demo-dark-fr.png) | ![Locked Vault](docs/screenshots/passwords-locked-light.png) |

| Password & Passphrase Generator | Security Audit |
| :---: | :---: |
| ![Password Generator](docs/screenshots/passwords-generator.png) | ![Security Audit](docs/screenshots/passwords-audit.png) |

## What it does

- **KeePass-compatible vault**: Store logins, 2FA verification codes with a live countdown ring, SSH keys, and API tokens in standard `.kdbx` vaults compatible with KeePassXC, Strongbox, and KeePass.
- **Fast Quick PIN & smooth unlocking**: Unlock with your master password or an optional Quick PIN; vault unlocking and saving run asynchronously in the background so the window stays responsive.
- **Generator & security audit**: Create strong random passwords or memorable passphrases in one click, and audit your vault to spot weak, reused, or missing-2FA logins.
- **System-wide integration**: Shares secrets safely with approved apps through a background secret daemon, adds a quick-lock toggle to **Control Center**, and integrates with **Spotlight** (`lock passwords`, `generate password`).
- **Built-in SSH key vault & agent**: Generate and inspect SSH keys, export them safely to `~/.ssh`, or serve keys directly through a local `ssh-agent`.
- **Privacy by default**: Features blinking input cursors, automatic 15-minute idle lock, 30-second auto-clearing clipboard, and per-app access prompts.
- **Matches your system**: Automatically follows Light and Dark appearance and includes 5 built-in languages (English, French, German, Spanish, and Japanese).

## Quick Start

Install from RenkuOS packages:

```sh
pkgman install renku_passwords
```

- **Open Passwords**: Launch **Deskbar → Applications → Passwords**, or run `renku-passwords` (use `renku-passwords --demo` to explore with sample data).

### Keyboard Shortcuts

| Shortcut | Action |
| :--- | :--- |
| `Alt+N` / `Alt+E` | Add new item / Edit selected item |
| `Alt+C` / `Alt+T` | Copy password / Copy 2FA code |
| `Alt+G` | Open password & passphrase generator |
| `Alt+F` | Focus search |
| `Alt+1`–`Alt+4` | Filter by All, 2FA Codes, SSH Keys, or API Tokens |
| `Alt+S` / `Alt+L` | Save vault / Lock vault |
| `Up` / `Down` / `Enter` | Navigate items / Unlock or submit dialog |
| `Esc` | Close open dialog or clear focus |
| `Alt+Q` | Quit |

<details>
<summary><strong>Command-Line Options</strong></summary>

Secrets are never accepted as raw CLI flags (which would appear in `ps`); pass `--*-env <VAR>` or pipe via `stdin`.

```sh
# GUI launch options
renku-passwords [--vault <path.kdbx>] [--settings-dir <dir>] [--demo] [--locked]
                [--unlock-prompt --for-app <app>] [--dark | --light]
                [--locale <en|fr|de|es|ja>] [--headless-frames <N>]

# Vault & entry management
renku-passwords init --vault ~/Personal.kdbx --password-env MY_PASS
renku-passwords add  --vault ~/Personal.kdbx --password-env MY_PASS --title GitHub --user ltouati --generate
renku-passwords list --vault ~/Personal.kdbx --password-env MY_PASS [--json]
renku-passwords get  --vault ~/Personal.kdbx --password-env MY_PASS --title GitHub --show-password
renku-passwords totp --vault ~/Personal.kdbx --password-env MY_PASS --title GitHub
renku-passwords generate [--length 20] [--no-symbols] [--no-ambiguous] | [--passphrase --words 5]
renku-passwords audit --vault ~/Personal.kdbx --password-env MY_PASS [--json]

# SSH keys & agent
renku-passwords ssh-keygen --vault ~/Personal.kdbx --password-env MY_PASS --title "Work SSH"
renku-passwords ssh-export --vault ~/Personal.kdbx --password-env MY_PASS --title "Work SSH" --ssh-dir ~/.ssh
renku-passwords ssh-agent  --vault ~/Personal.kdbx --password-env MY_PASS --socket /boot/home/config/var/run/renku/ssh-agent.sock
renku-passwords ssh-agent-verify --socket /boot/home/config/var/run/renku/ssh-agent.sock

# Secret daemon, Quick PIN & app permissions
renku-passwords secret-daemon [--vault <file>] [--socket <path>] [--persistent] [--password-env <VAR>]
renku-passwords secret-status | secret-unlock | secret-lock [--socket <path>]
renku-passwords set-pin   [--vault <file>] [--password-env <VAR>] [--pin-env <VAR>]
renku-passwords remove-pin
renku-passwords app-allow  --app <APP>
renku-passwords app-revoke --app <APP>
renku-passwords install-autostart
renku-passwords lock | status [--json]
```

</details>

<details>
<summary><strong>Building from Source</strong></summary>

```sh
# Host unit tests & lint across the entire workspace (Linux)
cargo test --locked --workspace --target x86_64-unknown-linux-gnu
cargo clippy --locked --workspace --all-targets -- -D warnings

# Cross-compile & package .hpkg for RenkuOS x86_64
cargo build --locked --workspace -Z build-std=std,panic_unwind --release --target x86_64-unknown-haiku
VERSION=0.1.0 ./scripts/build-hpkg.sh
```

</details>

<details>
<summary><strong>Architecture &amp; Security</strong></summary>

- **Pure safe Rust workspace (`#![forbid(unsafe_code)]`)**:
  - `crates/renku-passwords-core`: Binary KDBX 4.0 reader/writer (Argon2id/Argon2d KDF, ChaCha20 & AES-256-CBC payload encryption, HMAC-SHA256 header/block verification, GZip, ChaCha20/Salsa20 inner stream protection), RFC 6238 TOTP (SHA-1/256/512 + `otpauth://`), CSPRNG password/Diceware generator, Ed25519 OpenSSH keypair/agent, Quick PIN wrapping, and Unix-socket secret daemon.
  - `src/`: GPUI desktop app (`ui.rs`, `unlock_prompt.rs`) and full headless CLI (`cli.rs`).
  - `crates/renku-passwords-cc-widget` & `crates/renku-passwords-spotlight`: Control Center quick-lock widget and Spotlight capability plugin.
- **Memory & IPC hygiene**: Secrets are wrapped in `ZeroizeOnDrop` / `Zeroizing` types with constant-time comparison, cleared on vault lock and entry drop. Background unlock, save, and secret-daemon wakeups run asynchronously with lock-free channels and 0 Hz idle standby.
- **Per-app access control**: Local apps requesting secrets via the Unix socket (`0600`) trigger an explicit on-demand unlock/approval prompt unless previously authorized with `app-allow`.

</details>

## License

MIT — see [LICENSE](LICENSE).
