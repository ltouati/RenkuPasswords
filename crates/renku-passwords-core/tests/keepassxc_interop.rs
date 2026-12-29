// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

//! Independent KeePassXC 2.7 KDBX 4.0 binary interoperability test.
//!
//! The fixture `tests/fixtures/keepassxc_interop.kdbx` was encrypted independently
//! using Python + OpenSSL (`cryptography` AES-256-CBC + PKCS7 + GZip + Argon2id +
//! ChaCha20 inner stream) with KeePassXC `<History>` protected values, `<CustomData>`,
//! `<AutoType>`, `<![CDATA[...]]>`, and a `Recycle Bin` subgroup.

#![forbid(unsafe_code)]

use renku_passwords_core::kdbx4::{KdbxCipher, load_vault_file};
use renku_passwords_core::secret::SecretString;
use std::path::PathBuf;

#[test]
fn decrypts_independent_keepassxc_kdbx4_fixture_with_history_cdata_and_recycle_bin() {
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/keepassxc_interop.kdbx");
    let master = SecretString::new("KeePassXC-Interop-Test!2026");

    let vault = load_vault_file(&fixture, &master).expect("must decrypt KeePassXC KDBX 4 fixture");
    assert_eq!(vault.name, "KeePassXC Interop Vault");
    assert_eq!(vault.active_count(), 2);
    assert_eq!(vault.deleted_count(), 1);

    // KDF & cipher parameters preserved from header
    let opts = vault.save_options.expect("save_options populated on load");
    assert_eq!(opts.cipher, KdbxCipher::Aes256Cbc);
    assert!(opts.compress_gzip);
    assert_eq!(opts.argon2_memory_kib, 8192);
    assert_eq!(opts.argon2_iterations, 2);
    assert_eq!(opts.argon2_parallelism, 1);

    // Entry 1: precedes 2 <History> Protected="True" entries
    let gl = vault
        .entries
        .iter()
        .find(|e| e.title == "GitLab Enterprise")
        .expect("GitLab Enterprise entry");
    assert!(!gl.deleted);
    assert_eq!(gl.vault_group, "Work");
    assert_eq!(gl.username, "alice+ops@example.org");
    assert_eq!(gl.password.expose(), r#"GitLab&Pass<2026>"Strong"!"#);
    assert_eq!(gl.notes, r#"Team notes with <tags> & "quotes""#);
    let gl_totp = gl.parsed_totp().expect("GitLab TOTP parsed");
    assert_eq!(gl_totp.account, "alice+ops@example.org");
    assert_eq!(gl_totp.generate_at(1_700_000_018).unwrap().raw.len(), 6);

    // Entry 2: follows 2 <History> Protected="True" entries — proves ChaCha20 inner stream stayed in sync!
    let db = vault
        .entries
        .iter()
        .find(|e| e.title == "Production DB")
        .expect("Production DB entry");
    assert!(!db.deleted);
    assert_eq!(db.vault_group, "Infrastructure");
    assert_eq!(db.username, "dba_admin");
    assert_eq!(db.password.expose(), "ProdDB#ChaCha-Sync-Verified!99");
    assert_eq!(db.api_token.expose(), "db_live_interop_token_771122");
    assert!(db.parsed_totp().is_some());

    // Entry 3: Recycle Bin entry
    let trash = vault
        .entries
        .iter()
        .find(|e| e.title == "Archived CI Token")
        .expect("Recycle Bin entry");
    assert!(trash.deleted);
    assert_eq!(trash.password.expose(), "Archived-Runner-Pass!2023");
}
