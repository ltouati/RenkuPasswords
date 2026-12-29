# RenkuPasswords Agent Guidelines

- License: **MIT** (`SPDX-License-Identifier: MIT` within first 5 lines of every `.rs`, `.sh`, `.py` file).
- Safety: `#![forbid(unsafe_code)]` at every crate root; zero `Arc<Mutex<...>>`; zeroize all secret material on drop (`SecretString` / `Zeroizing`).
- Security: Never log plaintext secrets, never accept master passwords as raw CLI arguments (use `--password-env` or stdin), refuse symlinks (`O_NOFOLLOW`) on vault/SSH/state writes, enforce `0600` on private keys and `.kdbx` files.
- Testing: Run `cargo test --locked --workspace --target x86_64-unknown-linux-gnu` and `cargo clippy --locked --workspace --target x86_64-unknown-linux-gnu --all-targets -- -D warnings`.
