// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

//! Pure-Rust Ed25519 SSH keypair generator, OpenSSH PEM/pub encoder & decoder,
//! SHA-256 fingerprint calculator, hardened `~/.ssh` exporter, and OpenSSH `ssh-agent`
//! Unix-socket server (`SSH_AGENTC_REQUEST_IDENTITIES` / `SSH_AGENTC_SIGN_REQUEST`).

use crate::fs_util::{atomic_write_file, ensure_private_dir};
use crate::secret::{SecretString, fill_random};
use crate::state::LockState;
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

const OPENSSH_KEY_MAGIC: &[u8] = b"openssh-key-v1\0";
const SSH_ED25519_ALGO: &str = "ssh-ed25519";

const SSH_AGENT_FAILURE: u8 = 5;
const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
const SSH_AGENT_SIGN_RESPONSE: u8 = 14;
const MAX_AGENT_PACKET_BYTES: usize = 256 * 1024;
const MAX_CONCURRENT_AGENT_CLIENTS: usize = 8;
const MAX_REQUESTS_PER_CONN: usize = 64;
const MAX_CONN_LIFETIME: Duration = Duration::from_secs(10);

const RESERVED_SSH_NAMES: &[&str] = &[
    "config",
    "authorized_keys",
    "authorized_keys2",
    "known_hosts",
    "known_hosts.old",
    "environment",
    "rc",
];

#[derive(Debug, Clone)]
pub struct SshKeyPair {
    pub comment: String,
    pub public_key_openssh: String,
    pub private_key_pem: SecretString,
    pub fingerprint_sha256: String,
}

/// Generates a fresh Ed25519 SSH keypair in standard OpenSSH format (`openssh-key-v1`).
pub fn generate_ed25519_keypair(comment: &str) -> Result<SshKeyPair, String> {
    let mut seed = Zeroizing::new([0u8; 32]);
    fill_random(&mut *seed)?;
    let signing = SigningKey::from_bytes(&seed);
    encode_ed25519_keypair(&signing, comment)
}

pub fn encode_ed25519_keypair(signing: &SigningKey, comment: &str) -> Result<SshKeyPair, String> {
    let clean_comment = sanitize_comment(comment);
    let verifying = signing.verifying_key();
    let pub_blob = encode_ed25519_public_blob(&verifying);
    let pub_b64 = B64.encode(&pub_blob);
    let public_key_openssh = if clean_comment.is_empty() {
        format!("{SSH_ED25519_ALGO} {pub_b64}")
    } else {
        format!("{SSH_ED25519_ALGO} {pub_b64} {clean_comment}")
    };

    let fp_digest = Sha256::digest(&pub_blob);
    let fp_b64 = B64.encode(fp_digest);
    let fingerprint_sha256 = format!("SHA256:{}", fp_b64.trim_end_matches('='));

    let mut check_bytes = [0u8; 4];
    fill_random(&mut check_bytes)?;
    let check_int = u32::from_be_bytes(check_bytes);

    let mut priv_section = Zeroizing::new(Vec::with_capacity(160));
    priv_section.extend_from_slice(&check_int.to_be_bytes());
    priv_section.extend_from_slice(&check_int.to_be_bytes());
    put_ssh_str(&mut priv_section, SSH_ED25519_ALGO.as_bytes());
    put_ssh_str(&mut priv_section, verifying.as_bytes());
    let mut key64 = Zeroizing::new([0u8; 64]);
    key64[..32].copy_from_slice(&signing.to_bytes());
    key64[32..].copy_from_slice(verifying.as_bytes());
    put_ssh_str(&mut priv_section, &*key64);
    put_ssh_str(&mut priv_section, clean_comment.as_bytes());
    let mut pad = 1u8;
    while priv_section.len() % 8 != 0 {
        priv_section.push(pad);
        pad = pad.wrapping_add(1);
    }

    let mut outer = Zeroizing::new(Vec::with_capacity(256));
    outer.extend_from_slice(OPENSSH_KEY_MAGIC);
    put_ssh_str(&mut outer, b"none"); // ciphername
    put_ssh_str(&mut outer, b"none"); // kdfname
    put_ssh_str(&mut outer, b""); // kdfoptions
    outer.extend_from_slice(&1u32.to_be_bytes()); // number of keys
    put_ssh_str(&mut outer, &pub_blob);
    put_ssh_str(&mut outer, &priv_section);

    let b64 = Zeroizing::new(B64.encode(&*outer));
    let mut pem = Zeroizing::new(String::with_capacity(b64.len() + 96));
    pem.push_str("-----BEGIN OPENSSH PRIVATE KEY-----\n");
    for chunk in b64.as_bytes().chunks(70) {
        pem.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        pem.push('\n');
    }
    pem.push_str("-----END OPENSSH PRIVATE KEY-----\n");

    Ok(SshKeyPair {
        comment: clean_comment,
        public_key_openssh,
        private_key_pem: SecretString::from_zeroizing(pem),
        fingerprint_sha256,
    })
}

/// Parses an unencrypted OpenSSH Ed25519 private key PEM into a `(SigningKey, comment)` pair.
pub fn decode_ed25519_private_pem(pem: &str) -> Result<(SigningKey, String), String> {
    let mut b64 = Zeroizing::new(String::new());
    let mut inside = false;
    for line in pem.lines() {
        let t = line.trim();
        if t == "-----BEGIN OPENSSH PRIVATE KEY-----" {
            inside = true;
            continue;
        }
        if t == "-----END OPENSSH PRIVATE KEY-----" {
            break;
        }
        if inside {
            b64.push_str(t);
        }
    }
    if b64.is_empty() {
        return Err("missing OPENSSH PRIVATE KEY PEM block".to_string());
    }
    let raw = Zeroizing::new(
        B64.decode(b64.as_bytes())
            .map_err(|e| format!("invalid Base64 in OpenSSH private key: {e}"))?,
    );
    if !raw.starts_with(OPENSSH_KEY_MAGIC) {
        return Err("invalid openssh-key-v1 magic".to_string());
    }
    let mut cur = &raw[OPENSSH_KEY_MAGIC.len()..];
    let cipher = take_ssh_str(&mut cur)?;
    let kdf = take_ssh_str(&mut cur)?;
    let _kdf_opts = take_ssh_str(&mut cur)?;
    if cipher != b"none" || kdf != b"none" {
        return Err(
            "encrypted OpenSSH private keys are not directly supported by agent loader".to_string(),
        );
    }
    let num_keys = take_u32(&mut cur)?;
    if num_keys != 1 {
        return Err(format!("expected 1 key in OpenSSH PEM, found {num_keys}"));
    }
    let _pub_blob = take_ssh_str(&mut cur)?;
    let mut priv_cur = take_ssh_str(&mut cur)?;
    let c1 = take_u32(&mut priv_cur)?;
    let c2 = take_u32(&mut priv_cur)?;
    if c1 != c2 {
        return Err("OpenSSH private key checkint mismatch".to_string());
    }
    let algo = take_ssh_str(&mut priv_cur)?;
    if algo != SSH_ED25519_ALGO.as_bytes() {
        return Err("only ssh-ed25519 keys are supported".to_string());
    }
    let pub_bytes = take_ssh_str(&mut priv_cur)?;
    let sk_bytes = take_ssh_str(&mut priv_cur)?;
    if sk_bytes.len() != 64 {
        return Err("invalid Ed25519 private key length".to_string());
    }
    let comment_bytes = take_ssh_str(&mut priv_cur)?;
    let comment = String::from_utf8_lossy(comment_bytes).into_owned();
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(&sk_bytes[..32]);
    let signing = SigningKey::from_bytes(&seed);
    let expected_pub = signing.verifying_key().to_bytes();
    if pub_bytes != expected_pub.as_slice() || &sk_bytes[32..64] != expected_pub.as_slice() {
        return Err("Ed25519 public key bytes do not match private seed".to_string());
    }
    Ok((signing, comment))
}

pub fn encode_ed25519_public_blob(verifying: &VerifyingKey) -> Vec<u8> {
    let mut blob = Vec::with_capacity(51);
    put_ssh_str(&mut blob, SSH_ED25519_ALGO.as_bytes());
    put_ssh_str(&mut blob, verifying.as_bytes());
    blob
}

pub fn fingerprint_from_openssh_pub(pub_line: &str) -> Result<String, String> {
    let mut parts = pub_line.split_whitespace();
    let algo = parts.next().ok_or("empty public key")?;
    let b64 = parts.next().ok_or("missing base64 public key blob")?;
    if algo != SSH_ED25519_ALGO {
        return Err(format!("unsupported SSH public key type '{algo}'"));
    }
    let blob = B64
        .decode(b64.as_bytes())
        .map_err(|e| format!("invalid base64 public key: {e}"))?;
    let digest = Sha256::digest(&blob);
    Ok(format!("SHA256:{}", B64.encode(digest).trim_end_matches('=')))
}

/// Safely exports an SSH keypair into `ssh_dir/<name>` (`0600`) and `<name>.pub` (`0644`),
/// refusing path traversal, reserved OpenSSH filenames, symlinks, and accidental overwrites.
pub fn export_keypair_to_ssh_dir(
    ssh_dir: &Path,
    key_name: &str,
    pair: &SshKeyPair,
) -> Result<(PathBuf, PathBuf), String> {
    export_keypair_to_ssh_dir_with_opts(ssh_dir, key_name, pair, false)
}

pub fn export_keypair_to_ssh_dir_with_opts(
    ssh_dir: &Path,
    key_name: &str,
    pair: &SshKeyPair,
    allow_overwrite: bool,
) -> Result<(PathBuf, PathBuf), String> {
    let base = key_name.strip_suffix(".pub").unwrap_or(key_name);
    if base.is_empty()
        || base.len() > 64
        || !base
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        || base.starts_with('.')
        || base.contains("..")
    {
        return Err(format!("invalid SSH key filename '{key_name}'"));
    }
    if RESERVED_SSH_NAMES
        .iter()
        .any(|reserved| base.eq_ignore_ascii_case(reserved))
    {
        return Err(format!(
            "refusing to export SSH key over reserved OpenSSH filename '{base}'"
        ));
    }

    ensure_private_dir(ssh_dir)?;
    let priv_path = ssh_dir.join(base);
    let pub_path = ssh_dir.join(format!("{base}.pub"));

    if !allow_overwrite && (priv_path.exists() || pub_path.exists()) {
        return Err(format!(
            "SSH key '{}' already exists (refusing to overwrite)",
            priv_path.display()
        ));
    }

    atomic_write_file(
        &priv_path,
        pair.private_key_pem.expose().as_bytes(),
        0o600,
        allow_overwrite,
    )?;
    let mut pub_content = pair.public_key_openssh.clone();
    if !pub_content.ends_with('\n') {
        pub_content.push('\n');
    }
    if let Err(e) = atomic_write_file(&pub_path, pub_content.as_bytes(), 0o644, allow_overwrite) {
        if !allow_overwrite {
            let _ = std::fs::remove_file(&priv_path);
        }
        return Err(e);
    }
    Ok((priv_path, pub_path))
}

/// Loaded Ed25519 identity served by the built-in `ssh-agent`.
pub struct AgentIdentity {
    pub comment: String,
    pub public_blob: Vec<u8>,
    pub signing_key: SigningKey,
}

impl AgentIdentity {
    pub fn from_pem(pem: &str, fallback_comment: &str) -> Result<Self, String> {
        let (signing_key, comment) = decode_ed25519_private_pem(pem)?;
        let public_blob = encode_ed25519_public_blob(&signing_key.verifying_key());
        Ok(Self {
            comment: if comment.is_empty() {
                fallback_comment.to_string()
            } else {
                comment
            },
            public_blob,
            signing_key,
        })
    }
}

/// Runs a pure-Rust OpenSSH `ssh-agent` Unix-socket listener until `stop` becomes `true`.
/// Socket permissions are locked to `0600` inside a strictly `0700` owner-verified directory.
pub fn run_ssh_agent(
    socket_path: &Path,
    identities: Vec<AgentIdentity>,
    stop: Arc<AtomicBool>,
) -> Result<(), String> {
    run_ssh_agent_with_lock(socket_path, identities, stop, None)
}

/// Runs the OpenSSH `ssh-agent` listener and optionally watches `lock_state_dir`
/// so Control Center / SpotLight / CLI quick-lock immediately terminates the agent
/// and zeroizes all `SigningKey`s.
pub fn run_ssh_agent_with_lock(
    socket_path: &Path,
    identities: Vec<AgentIdentity>,
    stop: Arc<AtomicBool>,
    lock_state_dir: Option<&Path>,
) -> Result<(), String> {
    let parent = socket_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| format!("SSH agent socket must have a private parent directory: {}", socket_path.display()))?;
    // Fail closed if parent is not an owner-verified 0700 directory (rejects shared /tmp).
    ensure_private_dir(parent)?;

    if let Ok(meta) = std::fs::symlink_metadata(socket_path) {
        if meta.file_type().is_symlink() {
            return Err("refusing symlink SSH agent socket path".to_string());
        }
        if !meta.file_type().is_socket() {
            return Err(format!(
                "refusing to unlink non-socket path {}",
                socket_path.display()
            ));
        }
        std::fs::remove_file(socket_path)
            .map_err(|e| format!("failed removing stale socket {}: {e}", socket_path.display()))?;
    }

    let listener = UnixListener::bind(socket_path)
        .map_err(|e| format!("failed to bind SSH agent socket {}: {e}", socket_path.display()))?;
    std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600)).map_err(|e| {
        let _ = std::fs::remove_file(socket_path);
        format!("failed setting 0600 on SSH agent socket: {e}")
    })?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("failed to set nonblocking on SSH agent socket: {e}"))?;

    let initial_lock_seq = lock_state_dir
        .map(|d| LockState::load_from_dir(d).lock_seq)
        .unwrap_or(0);
    let mut last_lock_poll = Instant::now();

    let shared_ids = Arc::new(identities);
    let active_clients = Arc::new(AtomicUsize::new(0));

    while !stop.load(Ordering::Acquire) {
        if let Some(dir) = lock_state_dir
            && last_lock_poll.elapsed() >= Duration::from_millis(100)
        {
            last_lock_poll = Instant::now();
            let st = LockState::load_from_dir(dir);
            if !st.unlocked && st.lock_seq > initial_lock_seq {
                stop.store(true, Ordering::Release);
                break;
            }
        }

        match listener.accept() {
            Ok((stream, _)) => {
                let prev = active_clients.fetch_add(1, Ordering::AcqRel);
                if prev >= MAX_CONCURRENT_AGENT_CLIENTS {
                    active_clients.fetch_sub(1, Ordering::AcqRel);
                    drop(stream);
                    continue;
                }
                let ids_clone = Arc::clone(&shared_ids);
                let stop_clone = Arc::clone(&stop);
                let counter_clone = Arc::clone(&active_clients);
                let spawn_res = std::thread::Builder::new()
                    .name("renku-ssh-agent-client".to_string())
                    .spawn(move || {
                        let mut stream = stream;
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                        handle_agent_client(&mut stream, &ids_clone, &stop_clone);
                        counter_clone.fetch_sub(1, Ordering::AcqRel);
                    });
                if spawn_res.is_err() {
                    active_clients.fetch_sub(1, Ordering::AcqRel);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(_) => {
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }

    let _ = std::fs::remove_file(socket_path);
    Ok(())
}

fn handle_agent_client(
    stream: &mut UnixStream,
    identities: &[AgentIdentity],
    stop: &AtomicBool,
) {
    let deadline = Instant::now() + MAX_CONN_LIFETIME;
    for _ in 0..MAX_REQUESTS_PER_CONN {
        if stop.load(Ordering::Acquire) || Instant::now() >= deadline {
            return;
        }
        let mut len_buf = [0u8; 4];
        if stream.read_exact(&mut len_buf).is_err() {
            return;
        }
        if stop.load(Ordering::Acquire) || Instant::now() >= deadline {
            return;
        }
        let pkt_len = u32::from_be_bytes(len_buf) as usize;
        if pkt_len == 0 || pkt_len > MAX_AGENT_PACKET_BYTES {
            let _ = write_agent_packet(stream, &[SSH_AGENT_FAILURE]);
            return;
        }
        let mut pkt = vec![0u8; pkt_len];
        if stream.read_exact(&mut pkt).is_err() {
            return;
        }
        let resp = dispatch_agent_request(&pkt, identities);
        if write_agent_packet(stream, &resp).is_err() {
            return;
        }
    }
}

pub fn dispatch_agent_request(pkt: &[u8], identities: &[AgentIdentity]) -> Vec<u8> {
    if pkt.is_empty() {
        return vec![SSH_AGENT_FAILURE];
    }
    match pkt[0] {
        SSH_AGENTC_REQUEST_IDENTITIES => {
            let mut out = Vec::new();
            out.push(SSH_AGENT_IDENTITIES_ANSWER);
            out.extend_from_slice(&(identities.len() as u32).to_be_bytes());
            for id in identities {
                put_ssh_str(&mut out, &id.public_blob);
                put_ssh_str(&mut out, id.comment.as_bytes());
            }
            out
        }
        SSH_AGENTC_SIGN_REQUEST => {
            let mut cur = &pkt[1..];
            let Ok(key_blob) = take_ssh_str(&mut cur) else {
                return vec![SSH_AGENT_FAILURE];
            };
            let Ok(data) = take_ssh_str(&mut cur) else {
                return vec![SSH_AGENT_FAILURE];
            };
            let _flags = take_u32(&mut cur).unwrap_or(0);
            let Some(found) = identities.iter().find(|id| id.public_blob == key_blob) else {
                return vec![SSH_AGENT_FAILURE];
            };
            let sig = found.signing_key.sign(data);
            let mut sig_blob = Vec::with_capacity(80);
            put_ssh_str(&mut sig_blob, SSH_ED25519_ALGO.as_bytes());
            put_ssh_str(&mut sig_blob, &sig.to_bytes());
            let mut out = Vec::with_capacity(sig_blob.len() + 8);
            out.push(SSH_AGENT_SIGN_RESPONSE);
            put_ssh_str(&mut out, &sig_blob);
            out
        }
        _ => vec![SSH_AGENT_FAILURE],
    }
}

fn write_agent_packet(stream: &mut UnixStream, payload: &[u8]) -> std::io::Result<()> {
    stream.write_all(&(payload.len() as u32).to_be_bytes())?;
    stream.write_all(payload)?;
    stream.flush()
}

fn read_agent_packet(stream: &mut UnixStream) -> Result<Vec<u8>, String> {
    let mut len_buf = [0u8; 4];
    stream
        .read_exact(&mut len_buf)
        .map_err(|e| format!("failed reading ssh-agent packet header: {e}"))?;
    let pkt_len = u32::from_be_bytes(len_buf) as usize;
    if pkt_len == 0 || pkt_len > MAX_AGENT_PACKET_BYTES {
        return Err(format!("invalid ssh-agent response packet length {pkt_len}"));
    }
    let mut body = vec![0u8; pkt_len];
    stream
        .read_exact(&mut body)
        .map_err(|e| format!("failed reading ssh-agent packet body: {e}"))?;
    Ok(body)
}

/// Connects to a live OpenSSH `ssh-agent` Unix socket, lists Ed25519 identities
/// (`SSH_AGENTC_REQUEST_IDENTITIES`), signs a CSPRNG challenge (`SSH_AGENTC_SIGN_REQUEST`),
/// and cryptographically verifies the returned Ed25519 signature.
pub fn verify_ssh_agent_socket(socket_path: &Path) -> Result<usize, String> {
    let mut stream = UnixStream::connect(socket_path)
        .map_err(|e| format!("failed connecting to {}: {e}", socket_path.display()))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    write_agent_packet(&mut stream, &[SSH_AGENTC_REQUEST_IDENTITIES])
        .map_err(|e| format!("REQUEST_IDENTITIES send failed: {e}"))?;
    let r1 = read_agent_packet(&mut stream)?;
    if r1.first().copied() != Some(SSH_AGENT_IDENTITIES_ANSWER) {
        return Err(format!("unexpected ssh-agent reply {:?}", r1.first()));
    }
    let mut cur = &r1[1..];
    let count = take_u32(&mut cur)? as usize;
    if count == 0 {
        return Err("ssh-agent returned 0 identities".to_string());
    }
    let key_blob = take_ssh_str(&mut cur)?;
    let _comment = take_ssh_str(&mut cur)?;
    let mut kcur = key_blob;
    let algo = take_ssh_str(&mut kcur)?;
    if algo != SSH_ED25519_ALGO.as_bytes() {
        return Err("first ssh-agent identity is not ssh-ed25519".to_string());
    }
    let pub_raw = take_ssh_str(&mut kcur)?;
    let pub_arr: [u8; 32] = pub_raw
        .try_into()
        .map_err(|_| "invalid Ed25519 public key length in ssh-agent reply".to_string())?;
    let verifying =
        VerifyingKey::from_bytes(&pub_arr).map_err(|e| format!("invalid Ed25519 public key: {e}"))?;

    let mut challenge = [0u8; 32];
    fill_random(&mut challenge)?;
    let mut req = Vec::with_capacity(key_blob.len() + 48);
    req.push(SSH_AGENTC_SIGN_REQUEST);
    put_ssh_str(&mut req, key_blob);
    put_ssh_str(&mut req, &challenge);
    req.extend_from_slice(&0u32.to_be_bytes());
    write_agent_packet(&mut stream, &req)
        .map_err(|e| format!("SIGN_REQUEST send failed: {e}"))?;

    let r2 = read_agent_packet(&mut stream)?;
    if r2.first().copied() != Some(SSH_AGENT_SIGN_RESPONSE) {
        return Err(format!("unexpected SIGN_REQUEST reply {:?}", r2.first()));
    }
    let mut scur = &r2[1..];
    let mut sig_blob = take_ssh_str(&mut scur)?;
    if take_ssh_str(&mut sig_blob)? != SSH_ED25519_ALGO.as_bytes() {
        return Err("unexpected signature algorithm in SIGN_RESPONSE".to_string());
    }
    let sig_raw = take_ssh_str(&mut sig_blob)?;
    let sig = Signature::from_slice(sig_raw)
        .map_err(|e| format!("invalid Ed25519 signature bytes: {e}"))?;
    verifying
        .verify(&challenge, &sig)
        .map_err(|e| format!("Ed25519 signature verification failed: {e}"))?;
    let mut tampered = challenge;
    tampered[0] ^= 0xFF;
    if verifying.verify(&tampered, &sig).is_ok() {
        return Err("tampered challenge unexpectedly verified".to_string());
    }
    Ok(count)
}

fn sanitize_comment(comment: &str) -> String {
    comment
        .chars()
        .filter(|c| !c.is_control() && *c != '\n' && *c != '\r')
        .take(128)
        .collect::<String>()
        .trim()
        .to_string()
}

fn put_ssh_str(buf: &mut Vec<u8>, data: &[u8]) {
    buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
    buf.extend_from_slice(data);
}

fn take_u32(cur: &mut &[u8]) -> Result<u32, String> {
    if cur.len() < 4 {
        return Err("truncated u32 in SSH wire buffer".to_string());
    }
    let v = u32::from_be_bytes([cur[0], cur[1], cur[2], cur[3]]);
    *cur = &cur[4..];
    Ok(v)
}

fn take_ssh_str<'a>(cur: &mut &'a [u8]) -> Result<&'a [u8], String> {
    let len = take_u32(cur)? as usize;
    if cur.len() < len {
        return Err("truncated string in SSH wire buffer".to_string());
    }
    let slice = &cur[..len];
    *cur = &cur[len..];
    Ok(slice)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signature, Verifier};

    #[test]
    fn ed25519_keypair_round_trips_fingerprint_and_hardened_export() {
        let pair = generate_ed25519_keypair("alex@renkuos").unwrap();
        assert!(pair.public_key_openssh.starts_with("ssh-ed25519 "));
        assert!(pair.public_key_openssh.ends_with(" alex@renkuos"));
        assert!(pair.fingerprint_sha256.starts_with("SHA256:"));
        assert_eq!(
            fingerprint_from_openssh_pub(&pair.public_key_openssh).unwrap(),
            pair.fingerprint_sha256
        );

        let (sk, comment) = decode_ed25519_private_pem(pair.private_key_pem.expose()).unwrap();
        assert_eq!(comment, "alex@renkuos");
        let re = encode_ed25519_keypair(&sk, &comment).unwrap();
        assert_eq!(re.public_key_openssh, pair.public_key_openssh);
        assert_eq!(re.fingerprint_sha256, pair.fingerprint_sha256);

        let dir = std::env::temp_dir().join("renku_pw_ssh_export_test");
        let _ = std::fs::remove_dir_all(&dir);
        let (priv_p, pub_p) = export_keypair_to_ssh_dir(&dir, "id_ed25519_renku", &pair).unwrap();
        assert_eq!(
            std::fs::metadata(&priv_p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(&pub_p).unwrap().permissions().mode() & 0o777,
            0o644
        );
        // Refuses path traversal, reserved filenames, and accidental overwrite
        assert!(export_keypair_to_ssh_dir(&dir, "../evil", &pair).is_err());
        assert!(export_keypair_to_ssh_dir(&dir, "config", &pair).is_err());
        assert!(export_keypair_to_ssh_dir(&dir, "authorized_keys", &pair).is_err());
        assert!(export_keypair_to_ssh_dir(&dir, "id_ed25519_renku", &pair).is_err());
        assert!(export_keypair_to_ssh_dir_with_opts(&dir, "id_ed25519_renku", &pair, true).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ssh_agent_serves_identities_signs_and_stops_on_quick_lock() {
        let pair = generate_ed25519_keypair("renku-ci").unwrap();
        let id = AgentIdentity::from_pem(pair.private_key_pem.expose(), "fallback").unwrap();
        let verifying = id.signing_key.verifying_key();
        let pub_blob = id.public_blob.clone();

        let dir = std::env::temp_dir().join("renku_pw_agent_test_dir");
        let _ = std::fs::remove_dir_all(&dir);
        ensure_private_dir(&dir).unwrap();

        // Refuses to unlink an existing regular file at socket path
        let reg_file = dir.join("not_a_socket");
        std::fs::write(&reg_file, b"keep-me").unwrap();
        let stop_bad = Arc::new(AtomicBool::new(false));
        assert!(run_ssh_agent(&reg_file, Vec::new(), stop_bad).is_err());
        assert_eq!(std::fs::read(&reg_file).unwrap(), b"keep-me");

        let state_dir = dir.join("state");
        LockState::mark_unlocked(&state_dir, "Personal", 1).unwrap();

        let sock = dir.join("agent.sock");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let sock_bg = sock.clone();
        let state_bg = state_dir.clone();
        let handle = std::thread::spawn(move || {
            run_ssh_agent_with_lock(&sock_bg, vec![id], stop_bg, Some(&state_bg))
        });
        for _ in 0..40 {
            if sock.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(15));
        }

        let mut client = UnixStream::connect(&sock).unwrap();
        // 1. Request identities
        write_agent_packet(&mut client, &[SSH_AGENTC_REQUEST_IDENTITIES]).unwrap();
        let mut lbuf = [0u8; 4];
        client.read_exact(&mut lbuf).unwrap();
        let mut r1 = vec![0u8; u32::from_be_bytes(lbuf) as usize];
        client.read_exact(&mut r1).unwrap();
        assert_eq!(r1[0], SSH_AGENT_IDENTITIES_ANSWER);
        let mut cur = &r1[1..];
        assert_eq!(take_u32(&mut cur).unwrap(), 1);
        let got_blob = take_ssh_str(&mut cur).unwrap();
        assert_eq!(got_blob, pub_blob.as_slice());

        // 2. Sign request
        let challenge = b"renkuos-ssh-agent-challenge-2026";
        let mut req = vec![SSH_AGENTC_SIGN_REQUEST];
        put_ssh_str(&mut req, &pub_blob);
        put_ssh_str(&mut req, challenge);
        req.extend_from_slice(&0u32.to_be_bytes());
        write_agent_packet(&mut client, &req).unwrap();
        client.read_exact(&mut lbuf).unwrap();
        let mut r2 = vec![0u8; u32::from_be_bytes(lbuf) as usize];
        client.read_exact(&mut r2).unwrap();
        assert_eq!(r2[0], SSH_AGENT_SIGN_RESPONSE);
        let mut scur = &r2[1..];
        let mut sig_blob = take_ssh_str(&mut scur).unwrap();
        assert_eq!(
            take_ssh_str(&mut sig_blob).unwrap(),
            SSH_ED25519_ALGO.as_bytes()
        );
        let raw_sig = take_ssh_str(&mut sig_blob).unwrap();
        let sig = Signature::from_slice(raw_sig).unwrap();
        verifying.verify(challenge, &sig).unwrap();

        // 2b. Verify high-level `verify_ssh_agent_socket` helper end-to-end
        assert_eq!(verify_ssh_agent_socket(&sock).unwrap(), 1);

        // 3. Quick-lock via LockState immediately shuts down agent & removes socket
        LockState::request_lock(&state_dir).unwrap();
        let res = handle.join().unwrap();
        assert!(res.is_ok());
        assert!(!sock.exists());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
