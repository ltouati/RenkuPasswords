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
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;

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

static EFFECTIVE_UID: OnceLock<u32> = OnceLock::new();

/// Returns the kernel-verified effective UID of the current process in 100% safe Rust
/// (`#![forbid(unsafe_code)]`) for multi-user ownership verification.
pub fn current_effective_uid() -> Result<u32, String> {
    if let Some(&uid) = EFFECTIVE_UID.get() {
        return Ok(uid);
    }
    if let Ok(meta) = std::fs::metadata("/proc/self") {
        let uid = meta.uid();
        let _ = EFFECTIVE_UID.set(uid);
        return Ok(uid);
    }
    let mut rnd = [0u8; 8];
    fill_random(&mut rnd)?;
    let sfx: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
    let probe = std::env::temp_dir().join(format!(".renku-uid-probe-{sfx}"));
    let f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&probe)
        .map_err(|e| format!("failed creating UID probe file: {e}"))?;
    let uid_res = f.metadata().map(|m| m.uid());
    drop(f);
    let _ = std::fs::remove_file(&probe);
    let uid = uid_res.map_err(|e| format!("failed reading UID from probe file: {e}"))?;
    let _ = EFFECTIVE_UID.set(uid);
    Ok(uid)
}

/// Resolves the current user's home directory on Haiku/RenkuOS, honoring `$HOME` when set
/// to a clean absolute path (for multi-user isolation) and falling back to `/boot/home`.
pub fn haiku_user_home_dir() -> PathBuf {
    if let Ok(h) = std::env::var("HOME")
        && !h.trim().is_empty()
    {
        let p = PathBuf::from(h.trim());
        if p.is_absolute() && !p.components().any(|c| matches!(c, Component::ParentDir)) {
            return p;
        }
    }
    PathBuf::from("/boot/home")
}

/// Overwrites a regular (non-symlink) file with zero bytes, syncs, and removes it.
pub fn secure_wipe_and_remove_file(path: &Path, max_bytes: usize) {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return;
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return;
    }
    let len = (meta.len() as usize).min(max_bytes);
    if len > 0
        && let Ok(mut f) = OpenOptions::new()
            .write(true)
            .custom_flags(O_NOFOLLOW_FLAG)
            .open(path)
    {
        let zeros = vec![0u8; len];
        let _ = f.write_all(&zeros);
        let _ = f.sync_all();
    }
    let _ = std::fs::remove_file(path);
}

/// Ensures `dir` exists as a real (non-symlink) directory with strict `0700`
/// permissions owned by the current user (fails closed if `chmod 0700` fails,
/// another user owns `dir`, or group/other bits remain set, e.g. on shared `/tmp`).
pub fn ensure_private_dir(dir: &Path) -> Result<(), String> {
    let my_uid = current_effective_uid()?;
    if let Ok(meta) = std::fs::symlink_metadata(dir) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(format!("refusing non-directory/symlink path {}", dir.display()));
        }
        if meta.uid() != my_uid {
            return Err(format!(
                "refusing directory {} owned by uid {} (expected uid {my_uid})",
                dir.display(),
                meta.uid()
            ));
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
    if meta.uid() != my_uid {
        return Err(format!(
            "directory {} is owned by uid {} (expected uid {my_uid})",
            dir.display(),
            meta.uid()
        ));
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

/// Verifies before connecting that `socket_path` and its parent directory are real (non-symlink),
/// owned by the current effective UID, and strictly private (`0700` dir / `0600` socket).
pub fn verify_owned_private_socket(socket_path: &Path) -> Result<(), String> {
    let my_uid = current_effective_uid()?;
    let parent = socket_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| format!("socket path has no parent: {}", socket_path.display()))?;
    let pmeta = std::fs::symlink_metadata(parent)
        .map_err(|e| format!("cannot stat socket parent {}: {e}", parent.display()))?;
    if pmeta.file_type().is_symlink() || !pmeta.is_dir() {
        return Err(format!("socket parent {} is not a real directory", parent.display()));
    }
    if pmeta.uid() != my_uid {
        return Err(format!(
            "refusing socket in directory owned by uid {} (expected uid {my_uid})",
            pmeta.uid()
        ));
    }
    let pmode = pmeta.permissions().mode() & 0o777;
    if pmode & 0o077 != 0 {
        return Err(format!(
            "refusing socket in non-private directory {} (mode {:04o})",
            parent.display(),
            pmode
        ));
    }

    let smeta = std::fs::symlink_metadata(socket_path)
        .map_err(|e| format!("cannot stat socket {}: {e}", socket_path.display()))?;
    if smeta.file_type().is_symlink() || !smeta.file_type().is_socket() {
        return Err(format!("path {} is not a Unix domain socket", socket_path.display()));
    }
    if smeta.uid() != my_uid {
        return Err(format!(
            "refusing socket {} owned by uid {} (expected uid {my_uid})",
            socket_path.display(),
            smeta.uid()
        ));
    }
    let smode = smeta.permissions().mode() & 0o777;
    if smode & 0o077 != 0 {
        return Err(format!(
            "refusing socket {} with insecure permissions {:04o} (expected 0600)",
            socket_path.display(),
            smode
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

/// Opens `path` with `O_NOFOLLOW`, verifies via `fstat` that it is a regular file owned by
/// the current effective UID with zero group/other permission bits (`mode & 0o077 == 0`),
/// and reads at most `max_bytes` UTF-8 bytes.
pub fn read_private_text_bounded(path: &Path, max_bytes: usize) -> Result<String, String> {
    let my_uid = current_effective_uid()?;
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
    if meta.uid() != my_uid {
        return Err(format!(
            "refusing file {} owned by uid {} (expected uid {my_uid})",
            path.display(),
            meta.uid()
        ));
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(format!(
            "refusing private file {} with insecure permissions {:04o} (expected 0600)",
            path.display(),
            mode
        ));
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
    String::from_utf8(out).map_err(|_| format!("invalid UTF-8 in {}", path.display()))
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

        // Multi-user private file check rejects group/world-readable files (0644)
        assert!(read_private_text_bounded(&file, 64).is_ok());
        std::fs::set_permissions(&file, Permissions::from_mode(0o644)).unwrap();
        assert!(read_private_text_bounded(&file, 64).is_err());
        let _ = current_effective_uid().unwrap();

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
