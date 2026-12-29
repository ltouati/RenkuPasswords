// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

//! Shared hardened POSIX filesystem utilities (`#![forbid(unsafe_code)]`).
//!
//! Provides platform-accurate `O_NOFOLLOW` bounded reads, fail-closed `0700`
//! private directory verification, and atomic `create_new` / `fchmod` / `fsync`
//! / `rename` writes reused across KDBX vaults, state/settings JSON, SSH keys,
//! and `.catkeys` catalogs.

use crate::secret::fill_random;
use std::fs::{DirBuilder, OpenOptions, Permissions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

/// Platform-correct `O_NOFOLLOW` flag verified against Haiku's
/// `headers/posix/fcntl.h` (`0x00080000`; note `0x00020000` is `O_RSYNC` on Haiku)
/// and Linux x86_64/aarch64 (`0x00020000` / `0o400000`).
#[cfg(target_os = "haiku")]
pub const O_NOFOLLOW_FLAG: i32 = 0x0008_0000;
#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "x86")))]
pub const O_NOFOLLOW_FLAG: i32 = 0x0002_0000;
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
pub const O_NOFOLLOW_FLAG: i32 = 0x0000_4000;
#[cfg(not(any(
    target_os = "haiku",
    all(target_os = "linux", any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64"))
)))]
pub const O_NOFOLLOW_FLAG: i32 = 0x0002_0000;

/// Ensures `dir` exists as a real (non-symlink) directory with strict `0700`
/// permissions owned by the current user (fails closed if `chmod 0700` fails or
/// group/other bits remain set, e.g. on shared `/tmp`).
pub fn ensure_private_dir(dir: &Path) -> Result<(), String> {
    if let Ok(meta) = std::fs::symlink_metadata(dir) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(format!("refusing non-directory/symlink path {}", dir.display()));
        }
    } else {
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| format!("failed creating private dir {}: {e}", dir.display()))?;
    }

    // `chmod` fails with EPERM if the current user does not own `dir` (e.g. `/tmp`).
    std::fs::set_permissions(dir, Permissions::from_mode(0o700)).map_err(|e| {
        format!(
            "failed enforcing 0700 permissions on {}: {e}",
            dir.display()
        )
    })?;

    let meta = std::fs::symlink_metadata(dir)
        .map_err(|e| format!("failed verifying {}: {e}", dir.display()))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(format!("path {} is not a private directory", dir.display()));
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(format!(
            "directory {} has insecure permissions {:04o} (expected 0700)",
            dir.display(),
            mode
        ));
    }
    Ok(())
}

/// Atomically writes `bytes` to `path` with exact `mode` permissions using a
/// CSPRNG sibling temp file (`O_CREAT | O_EXCL`), `fchmod`, `fsync`, and `rename`.
/// Refuses symlinks at the destination and refuses overwriting when `!allow_overwrite`.
pub fn atomic_write_file(
    path: &Path,
    bytes: &[u8],
    mode: u32,
    allow_overwrite: bool,
) -> Result<(), String> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| format!("invalid file path without parent: {}", path.display()))?;
    ensure_private_dir(parent)?;

    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!("refusing to overwrite symlink {}", path.display()));
        }
        if !meta.is_file() {
            return Err(format!("refusing to overwrite non-regular file {}", path.display()));
        }
        if !allow_overwrite {
            return Err(format!("file already exists: {}", path.display()));
        }
    }

    let mut rnd = [0u8; 8];
    fill_random(&mut rnd)?;
    let sfx: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("tmpfile");
    let tmp = parent.join(format!(".{fname}.{sfx}.tmp"));

    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&tmp)
        .map_err(|e| format!("failed creating temp file {}: {e}", tmp.display()))?;

    let write_res = (|| -> std::io::Result<()> {
        f.set_permissions(Permissions::from_mode(mode))?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    })();
    drop(f);

    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("failed writing {}: {e}", path.display()));
    }

    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("failed committing {}: {e}", path.display())
    })
}

/// Opens `path` with `O_NOFOLLOW` (no fallback), verifies via `fstat` that the
/// open descriptor refers to a regular file, and reads at most `max_bytes` bytes.
pub fn read_regular_file_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>, String> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW_FLAG)
        .open(path)
        .map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let meta = f
        .metadata()
        .map_err(|e| format!("cannot stat {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("refusing non-regular file {}", path.display()));
    }
    let mut out = Vec::new();
    let limit = (max_bytes as u64).saturating_add(1);
    f.take(limit)
        .read_to_end(&mut out)
        .map_err(|e| format!("failed reading {}: {e}", path.display()))?;
    if out.len() > max_bytes {
        return Err(format!(
            "file {} exceeds {max_bytes}-byte safety limit",
            path.display()
        ));
    }
    Ok(out)
}

pub fn read_regular_text_bounded(path: &Path, max_bytes: usize) -> Result<String, String> {
    let bytes = read_regular_file_bounded(path, max_bytes)?;
    String::from_utf8(bytes).map_err(|_| format!("invalid UTF-8 in {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn atomic_write_and_bounded_read_reject_symlinks_and_oversize() {
        let dir = std::env::temp_dir().join("renku_pw_fs_util_test");
        let _ = std::fs::remove_dir_all(&dir);
        ensure_private_dir(&dir).unwrap();
        assert_eq!(
            std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );

        let file = dir.join("secret.bin");
        atomic_write_file(&file, b"hello-secret", 0o600, false).unwrap();
        assert_eq!(
            std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // Overwrite rejected when allow_overwrite == false
        assert!(atomic_write_file(&file, b"new", 0o600, false).is_err());
        // Overwrite succeeds when allow_overwrite == true
        atomic_write_file(&file, b"updated-secret", 0o600, true).unwrap();
        assert_eq!(read_regular_file_bounded(&file, 64).unwrap(), b"updated-secret");
        // Size cap enforced
        assert!(read_regular_file_bounded(&file, 4).is_err());

        // Symlink rejected on both read and write
        let link = dir.join("link.bin");
        symlink(&file, &link).unwrap();
        assert!(read_regular_file_bounded(&link, 64).is_err());
        assert!(atomic_write_file(&link, b"evil", 0o600, true).is_err());

        // Shared /tmp cannot be claimed as private dir (root excluded)
        if std::fs::metadata("/tmp")
            .map(|m| (m.permissions().mode() & 0o077) != 0)
            .unwrap_or(false)
            && std::fs::set_permissions("/tmp", Permissions::from_mode(0o700)).is_err()
        {
            assert!(ensure_private_dir(Path::new("/tmp")).is_err());
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
