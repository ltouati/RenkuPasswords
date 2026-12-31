// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

//! Pure-Rust core engine for RenkuPasswords (`#![forbid(unsafe_code)]`):
//! - KeePass KDBX 4.0 binary reader & writer (Argon2id/Argon2d + ChaCha20/AES-256-CBC)
//! - RFC 6238 TOTP & `otpauth://` authenticator
//! - CSPRNG password & Diceware passphrase generator + security auditor
//! - Ed25519 SSH keypair generator, OpenSSH PEM/pub codec, `~/.ssh` exporter & `ssh-agent`
//! - Lock-state coordination & 5-locale `.catkeys` catalog loader

#![forbid(unsafe_code)]

pub mod fs_util;
pub mod generator;
pub mod i18n;
pub mod kdbx4;
pub mod model;
pub mod pin;
pub mod secret;
pub mod secret_store;
pub mod ssh;
pub mod state;
pub mod totp;
mod wordlist;
