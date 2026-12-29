# RenkuPasswords (`Passwords`)

[![CI](https://github.com/ltouati/RenkuPasswords/actions/workflows/ci.yml/badge.svg)](https://github.com/ltouati/RenkuPasswords/actions/workflows/ci.yml)

Native **KeePass KDBX 4 password manager, RFC 6238 TOTP authenticator, Ed25519 SSH key vault & agent, and security auditor** for **RenkuOS**, built in pure Rust (`#![forbid(unsafe_code)]`) on **GPUI** (`renku-gpui`).

## Screenshots

| 3-Pane Light (EN) | Dark Mode (FR) |
| :---: | :---: |
| [![Light EN](https://raw.githubusercontent.com/ltouati/RenkuPasswords/e2e-screenshots/screenshots/passwords_demo_light_en.png)](https://github.com/ltouati/RenkuPasswords/blob/e2e-screenshots/screenshots/passwords_demo_light_en.png) | [![Dark FR](https://raw.githubusercontent.com/ltouati/RenkuPasswords/e2e-screenshots/screenshots/passwords_demo_dark_fr.png)](https://github.com/ltouati/RenkuPasswords/blob/e2e-screenshots/screenshots/passwords_demo_dark_fr.png) |

## Features

- **KeePass KDBX 4 Interoperability:** Full binary KDBX 4.0 reader & writer with Argon2id/Argon2d KDF, ChaCha20 & AES-256-CBC payload encryption, HMAC-SHA256 header & per-block integrity verification, GZip compression, and ChaCha20/Salsa20 protected XML memory stream — compatible with KeePassXC, Strongbox, and KeePass.
- **RFC 6238 TOTP 2FA Authenticator:** SHA-1/SHA-256/SHA-512 TOTP codes with live animated countdown ring, formatted tabular codes (`482 917`), and `otpauth://` URI import/export.
- **Password & Passphrase Generator + Security Audit:** CSPRNG password & Diceware passphrase generator, zxcvbn-style strength meter, and vault-wide audit for weak, reused, and missing-2FA entries.
- **Memory & Clipboard Hygiene:** `ZeroizeOnDrop` `SecretString` with constant-time equality, configurable 15-minute idle auto-lock, and 30-second auto-clearing clipboard.
- **Ed25519 SSH Key Vault & Built-In `ssh-agent`:** Generate Ed25519 keypairs in OpenSSH `openssh-key-v1` format, inspect SHA-256 fingerprints, export safely to `~/.ssh` (`0600`/`0644`), or serve identities over a pure-Rust Unix-socket `ssh-agent`.
- **Desktop Integration:** Native Haiku `File | Edit | Vault | View` menu bar, 5-locale `.catkeys` (`en`, `fr`, `de`, `es`, `ja`), **RenkuShell Control Center** quick-lock toggle widget, **RenkuSpotLight** plugin (`lock passwords`, `generate password`), and full headless CLI (`renku-passwords`).

## CLI Usage

```bash
renku-passwords init --vault ~/Personal.kdbx --password-env MY_PASS
renku-passwords add  --vault ~/Personal.kdbx --password-env MY_PASS --title GitHub --user ltouati --generate
renku-passwords get  --vault ~/Personal.kdbx --password-env MY_PASS --title GitHub --show-password
renku-passwords totp --vault ~/Personal.kdbx --password-env MY_PASS --title GitHub
renku-passwords generate --passphrase --words 5
renku-passwords audit --vault ~/Personal.kdbx --password-env MY_PASS
renku-passwords ssh-keygen --vault ~/Personal.kdbx --password-env MY_PASS --title "MacBook Pro SSH"
renku-passwords ssh-export --vault ~/Personal.kdbx --password-env MY_PASS --title "MacBook Pro SSH" --ssh-dir ~/.ssh
renku-passwords ssh-agent --vault ~/Personal.kdbx --password-env MY_PASS --socket /boot/home/config/var/run/renku/ssh-agent.sock
```

## License

MIT — see [LICENSE](LICENSE).
