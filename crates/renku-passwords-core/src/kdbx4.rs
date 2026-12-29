// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

//! Spec-compliant pure-Rust KeePass KDBX 4.0 binary reader and writer.
//!
//! Interoperates with KeePassXC, Strongbox, and KeePass 2.x:
//! - Outer header TLV: CipherID (ChaCha20 & AES-256-CBC), Compression (None & GZip),
//!   MasterSeed, EncryptionIV, KdfParameters VariantDictionary (Argon2id & Argon2d).
//! - Constant-time SHA-256 outer header hash + HMAC-SHA256 outer header MAC.
//! - HMAC-block-stream payload framing (64 KiB blocks, per-block HMAC-SHA256).
//! - Inner header TLV: ChaCha20 & Salsa20 inner random stream for `Protected="True"`
//!   XML values, plus Recycle Bin (`Recently Deleted`) and custom fields (`otp`,
//!   `SSHKeyPublic`, `SSHKeyPrivate`, `SSHKeyFingerprint`, `SSHKeyName`, `APIToken`,
//!   `RenkuEntryKind`).

use crate::fs_util::{atomic_write_file, read_regular_file_bounded};
use crate::model::{EntryKind, Vault, VaultEntry, now_unix_secs};
use crate::secret::{SecretString, fill_random};
use aes::Aes256;
use argon2::{Algorithm as Argon2Algo, Argon2, Params as Argon2Params, Version as Argon2Version};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use cbc::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit, block_padding::Pkcs7};
use chacha20::ChaCha20;
use chacha20::cipher::StreamCipher;
use flate2::{Compression, read::GzDecoder, write::GzEncoder};
use hmac::{Hmac, Mac};
use quick_xml::events::{BytesDecl, BytesEnd, BytesStart, BytesText, Event};
use quick_xml::{Reader, Writer};
use salsa20::Salsa20;
use sha2::{Digest, Sha256, Sha512};
use std::io::{Cursor, Read, Write};
use std::path::Path;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

const KDBX_SIG1: u32 = 0x9AA2_D903;
const KDBX_SIG2: u32 = 0xB54B_FB67;
const KDBX_VERSION_4_0: u32 = 0x0004_0000;

// Outer header field IDs
const HDR_END: u8 = 0;
const HDR_CIPHER_ID: u8 = 2;
const HDR_COMPRESSION_FLAGS: u8 = 3;
const HDR_MASTER_SEED: u8 = 4;
const HDR_ENCRYPTION_IV: u8 = 7;
const HDR_KDF_PARAMS: u8 = 11;

// Inner header field IDs
const INNER_END: u8 = 0;
const INNER_RANDOM_STREAM_ID: u8 = 1;
const INNER_RANDOM_STREAM_KEY: u8 = 2;

const INNER_STREAM_NONE: u32 = 0;
const INNER_STREAM_SALSA20: u32 = 2;
const INNER_STREAM_CHACHA20: u32 = 3;

const SALSA20_FIXED_IV: [u8; 8] = [0xE8, 0x30, 0x09, 0x4B, 0x97, 0x20, 0x5D, 0x2A];

// Standard KDBX 4 cipher UUIDs
pub const CIPHER_AES256_CBC: [u8; 16] = [
    0x31, 0xC1, 0xF2, 0xE6, 0xBF, 0x71, 0x43, 0x50,
    0xBE, 0x58, 0x05, 0x21, 0x6A, 0xFC, 0x5A, 0xFF,
];
pub const CIPHER_CHACHA20: [u8; 16] = [
    0xD6, 0x03, 0x8A, 0x2B, 0x8B, 0x6F, 0x4C, 0xB5,
    0xA5, 0x24, 0x33, 0x9A, 0x31, 0xDB, 0xB5, 0x9A,
];

// Standard KDBX 4 KDF UUIDs
const KDF_ARGON2D: [u8; 16] = [
    0xEF, 0x63, 0x6D, 0xDF, 0x8C, 0x29, 0x44, 0x4B,
    0x91, 0xF7, 0xA9, 0xA4, 0x03, 0xE3, 0x0A, 0x0C,
];
const KDF_ARGON2ID: [u8; 16] = [
    0x9E, 0x29, 0x8B, 0x19, 0x56, 0xDB, 0x47, 0x73,
    0xB2, 0x3D, 0xFC, 0x3E, 0xC6, 0xF0, 0xA1, 0xE6,
];

const HMAC_BLOCK_SIZE: usize = 64 * 1024;
const MAX_KDBX_FILE_BYTES: usize = 64 * 1024 * 1024;
const MAX_KDF_MEM_BYTES: u64 = 512 * 1024 * 1024;
const MAX_KDF_ITERS: u64 = 128;
const MAX_KDF_PARALLELISM: u32 = 32;
/// Combined Argon2 work cap (~2 GiB-passes, e.g. 512 MiB × 4 or 64 MiB × 32)
/// to prevent single-threaded UI/CPU DoS from crafted KDBX headers.
const MAX_KDF_COST_KIB_ITERS: u64 = 2 * 1024 * 1024;
const MIN_KDF_SALT_BYTES: usize = 8;
const MAX_KDF_SALT_BYTES: usize = 1024;

// KeePass epoch: 0001-01-01T00:00:00Z -> Unix epoch offset in seconds
const KEEPASS_UNIX_EPOCH_OFFSET: i64 = 62_135_596_800;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KdbxCipher {
    ChaCha20,
    Aes256Cbc,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdbxSaveOptions {
    pub cipher: KdbxCipher,
    pub compress_gzip: bool,
    pub argon2_memory_kib: u32,
    pub argon2_iterations: u32,
    pub argon2_parallelism: u32,
}

impl Default for KdbxSaveOptions {
    fn default() -> Self {
        Self {
            cipher: KdbxCipher::ChaCha20,
            compress_gzip: true,
            argon2_memory_kib: 65_536, // 64 MiB (OWASP / KeePassXC recommended)
            argon2_iterations: 3,
            argon2_parallelism: 2,
        }
    }
}

impl KdbxSaveOptions {
    /// Fast Argon2id parameters for unit tests and ephemeral CI E2E vaults.
    pub fn fast_for_tests() -> Self {
        Self {
            cipher: KdbxCipher::ChaCha20,
            compress_gzip: true,
            argon2_memory_kib: 4096, // 4 MiB
            argon2_iterations: 1,
            argon2_parallelism: 1,
        }
    }
}

/// Encrypts `vault` into a complete KDBX 4.0 binary buffer.
pub fn serialize_kdbx4(
    vault: &Vault,
    master_password: &SecretString,
    opts: KdbxSaveOptions,
) -> Result<Vec<u8>, String> {
    let mut master_seed = Zeroizing::new([0u8; 32]);
    fill_random(&mut *master_seed)?;

    let mut kdf_salt = [0u8; 32];
    fill_random(&mut kdf_salt)?;

    let iv_len = match opts.cipher {
        KdbxCipher::ChaCha20 => 12,
        KdbxCipher::Aes256Cbc => 16,
    };
    let mut enc_iv = vec![0u8; iv_len];
    fill_random(&mut enc_iv)?;

    let mut inner_stream_key = Zeroizing::new([0u8; 64]);
    fill_random(&mut *inner_stream_key)?;

    // Build KDF VariantDictionary (Argon2id)
    let mem_bytes = u64::from(opts.argon2_memory_kib) * 1024;
    let kdf_vd = encode_argon2_vd(
        KDF_ARGON2ID,
        &kdf_salt,
        opts.argon2_parallelism,
        mem_bytes,
        u64::from(opts.argon2_iterations),
        0x13,
    );

    // Build outer header bytes
    let mut header = Vec::with_capacity(512);
    header.extend_from_slice(&KDBX_SIG1.to_le_bytes());
    header.extend_from_slice(&KDBX_SIG2.to_le_bytes());
    header.extend_from_slice(&KDBX_VERSION_4_0.to_le_bytes());

    let cipher_uuid = match opts.cipher {
        KdbxCipher::ChaCha20 => CIPHER_CHACHA20,
        KdbxCipher::Aes256Cbc => CIPHER_AES256_CBC,
    };
    write_tlv(&mut header, HDR_CIPHER_ID, &cipher_uuid);
    let comp_flag: u32 = if opts.compress_gzip { 1 } else { 0 };
    write_tlv(&mut header, HDR_COMPRESSION_FLAGS, &comp_flag.to_le_bytes());
    write_tlv(&mut header, HDR_MASTER_SEED, &*master_seed);
    write_tlv(&mut header, HDR_ENCRYPTION_IV, &enc_iv);
    write_tlv(&mut header, HDR_KDF_PARAMS, &kdf_vd);
    write_tlv(&mut header, HDR_END, b"\r\n\r\n");

    // Derive master key & HMAC key
    let composite = compute_composite_key(master_password);
    let transformed = derive_argon2(
        &composite,
        Argon2Algo::Argon2id,
        Argon2Version::V0x13,
        &kdf_salt,
        opts.argon2_memory_kib,
        opts.argon2_iterations,
        opts.argon2_parallelism,
    )?;
    let (master_key, hmac_key) = derive_master_and_hmac_keys(&*master_seed, &transformed);

    let header_sha256 = Sha256::digest(&header);
    let header_hmac = compute_header_hmac(&header, &hmac_key)?;

    // Build inner header + inner XML payload
    let mut inner_plain = Zeroizing::new(Vec::with_capacity(4096));
    write_tlv(
        &mut inner_plain,
        INNER_RANDOM_STREAM_ID,
        &INNER_STREAM_CHACHA20.to_le_bytes(),
    );
    write_tlv(&mut inner_plain, INNER_RANDOM_STREAM_KEY, &*inner_stream_key);
    write_tlv(&mut inner_plain, INNER_END, &[]);

    let mut inner_cipher = InnerStreamCipher::new(INNER_STREAM_CHACHA20, &*inner_stream_key)?;
    let xml_bytes = Zeroizing::new(encode_vault_xml(vault, &mut inner_cipher)?);
    inner_plain.extend_from_slice(&xml_bytes);

    let compressed = if opts.compress_gzip {
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(&inner_plain)
            .map_err(|e| format!("gzip compress failed: {e}"))?;
        Zeroizing::new(gz.finish().map_err(|e| format!("gzip finish failed: {e}"))?)
    } else {
        inner_plain
    };

    let ciphertext = match opts.cipher {
        KdbxCipher::ChaCha20 => {
            let mut out = compressed.to_vec();
            let mut cipher = ChaCha20::new((&*master_key).into(), enc_iv.as_slice().into());
            cipher.apply_keystream(&mut out);
            out
        }
        KdbxCipher::Aes256Cbc => {
            let enc = cbc::Encryptor::<Aes256>::new((&*master_key).into(), enc_iv.as_slice().into());
            enc.encrypt_padded_vec_mut::<Pkcs7>(&compressed)
        }
    };

    let framed = encode_hmac_blocks(&ciphertext, &hmac_key)?;

    let mut out = Vec::with_capacity(header.len() + 64 + framed.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&header_sha256);
    out.extend_from_slice(&header_hmac);
    out.extend_from_slice(&framed);
    Ok(out)
}

/// Decrypts and parses a KDBX 4.0/4.1 binary buffer into a [`Vault`].
pub fn deserialize_kdbx4(
    data: &[u8],
    master_password: &SecretString,
    fallback_name: &str,
) -> Result<Vault, String> {
    if data.len() < 12 + 64 {
        return Err("file is too small to be a valid KDBX 4 vault".to_string());
    }
    if data.len() > MAX_KDBX_FILE_BYTES {
        return Err("KDBX file exceeds 64 MiB safety cap".to_string());
    }
    let sig1 = u32::from_le_bytes(data[0..4].try_into().unwrap());
    let sig2 = u32::from_le_bytes(data[4..8].try_into().unwrap());
    let version = u32::from_le_bytes(data[8..12].try_into().unwrap());
    if sig1 != KDBX_SIG1 || sig2 != KDBX_SIG2 {
        return Err("invalid KDBX signature magic".to_string());
    }
    if (version >> 16) != 4 {
        return Err(format!(
            "unsupported KDBX major version {} (expected KDBX 4)",
            version >> 16
        ));
    }

    let mut pos = 12usize;
    let mut cipher_uuid: Option<[u8; 16]> = None;
    let mut compression: u32 = 0;
    let mut master_seed: Option<Vec<u8>> = None;
    let mut enc_iv: Option<Vec<u8>> = None;
    let mut kdf_vd_bytes: Option<Vec<u8>> = None;

    loop {
        let hdr_end = pos
            .checked_add(5)
            .filter(|&e| e <= data.len())
            .ok_or("truncated KDBX 4 outer header")?;
        let field_id = data[pos];
        let field_len = u32::from_le_bytes(data[pos + 1..hdr_end].try_into().unwrap()) as usize;
        pos = hdr_end;
        let val_end = pos
            .checked_add(field_len)
            .filter(|&e| e <= data.len())
            .ok_or("truncated KDBX 4 outer header field")?;
        let val = &data[pos..val_end];
        pos = val_end;
        match field_id {
            HDR_END => break,
            HDR_CIPHER_ID => {
                if val.len() != 16 {
                    return Err("invalid CipherID length".to_string());
                }
                cipher_uuid = Some(val.try_into().unwrap());
            }
            HDR_COMPRESSION_FLAGS => {
                if val.len() != 4 {
                    return Err("invalid CompressionFlags length".to_string());
                }
                compression = u32::from_le_bytes(val.try_into().unwrap());
            }
            HDR_MASTER_SEED => master_seed = Some(val.to_vec()),
            HDR_ENCRYPTION_IV => enc_iv = Some(val.to_vec()),
            HDR_KDF_PARAMS => kdf_vd_bytes = Some(val.to_vec()),
            _ => {}
        }
    }

    let header_bytes = &data[..pos];
    let macs_end = pos
        .checked_add(64)
        .filter(|&e| e <= data.len())
        .ok_or("truncated KDBX 4 header hash/HMAC")?;
    let stored_sha256 = &data[pos..pos + 32];
    let stored_hmac = &data[pos + 32..macs_end];
    pos = macs_end;

    let calc_sha256 = Sha256::digest(header_bytes);
    if !bool::from(calc_sha256.as_slice().ct_eq(stored_sha256)) {
        return Err("KDBX 4 outer header SHA-256 mismatch (corrupted file)".to_string());
    }

    let cipher = match cipher_uuid {
        Some(c) if c == CIPHER_CHACHA20 => KdbxCipher::ChaCha20,
        Some(c) if c == CIPHER_AES256_CBC => KdbxCipher::Aes256Cbc,
        _ => return Err("unsupported or missing KDBX 4 cipher UUID".to_string()),
    };
    let master_seed = master_seed.ok_or("missing KDBX 4 MasterSeed")?;
    if master_seed.len() != 32 {
        return Err("invalid KDBX 4 MasterSeed length (expected 32 bytes)".to_string());
    }
    let enc_iv = enc_iv.ok_or("missing KDBX 4 EncryptionIV")?;
    let kdf_vd = kdf_vd_bytes.ok_or("missing KDBX 4 KdfParameters")?;

    let kdf = decode_argon2_vd(&kdf_vd)?;
    let composite = compute_composite_key(master_password);
    let transformed = derive_argon2(
        &composite,
        kdf.algo,
        kdf.version,
        &kdf.salt,
        kdf.memory_kib,
        kdf.iterations,
        kdf.parallelism,
    )?;
    let (master_key, hmac_key) = derive_master_and_hmac_keys(&master_seed, &transformed);

    let calc_hmac = compute_header_hmac(header_bytes, &hmac_key)?;
    if !bool::from(calc_hmac.as_slice().ct_eq(stored_hmac)) {
        return Err("invalid master password or tampered KDBX header HMAC".to_string());
    }

    let ciphertext = decode_hmac_blocks(&data[pos..], &hmac_key)?;
    let decrypted = Zeroizing::new(match cipher {
        KdbxCipher::ChaCha20 => {
            if enc_iv.len() != 12 {
                return Err("ChaCha20 requires a 12-byte IV".to_string());
            }
            let mut out = ciphertext;
            let mut c = ChaCha20::new((&*master_key).into(), enc_iv.as_slice().into());
            c.apply_keystream(&mut out);
            out
        }
        KdbxCipher::Aes256Cbc => {
            if enc_iv.len() != 16 {
                return Err("AES-256-CBC requires a 16-byte IV".to_string());
            }
            let dec = cbc::Decryptor::<Aes256>::new((&*master_key).into(), enc_iv.as_slice().into());
            dec.decrypt_padded_vec_mut::<Pkcs7>(&ciphertext)
                .map_err(|_| "AES-256-CBC padding error (corrupted vault payload)".to_string())?
        }
    });

    let inner_plain = Zeroizing::new(match compression {
        0 => decrypted.to_vec(),
        1 => {
            let gz = GzDecoder::new(Cursor::new(&*decrypted));
            let mut out = Vec::new();
            gz.take((MAX_KDBX_FILE_BYTES as u64).saturating_add(1))
                .read_to_end(&mut out)
                .map_err(|e| format!("gzip decompress failed: {e}"))?;
            if out.len() > MAX_KDBX_FILE_BYTES {
                return Err("decompressed KDBX payload exceeds 64 MiB safety cap".to_string());
            }
            out
        }
        other => return Err(format!("unsupported KDBX compression flag {other}")),
    });

    // Parse inner header TLV
    let mut ipos = 0usize;
    let mut inner_stream_id = INNER_STREAM_NONE;
    let mut inner_stream_key = Zeroizing::new(Vec::new());
    loop {
        let hdr_end = ipos
            .checked_add(5)
            .filter(|&e| e <= inner_plain.len())
            .ok_or("truncated KDBX 4 inner header")?;
        let field_id = inner_plain[ipos];
        let field_len =
            u32::from_le_bytes(inner_plain[ipos + 1..hdr_end].try_into().unwrap()) as usize;
        ipos = hdr_end;
        let val_end = ipos
            .checked_add(field_len)
            .filter(|&e| e <= inner_plain.len())
            .ok_or("truncated KDBX 4 inner header field")?;
        let val = &inner_plain[ipos..val_end];
        ipos = val_end;
        match field_id {
            INNER_END => break,
            INNER_RANDOM_STREAM_ID => {
                if val.len() != 4 {
                    return Err("invalid InnerRandomStreamID length".to_string());
                }
                inner_stream_id = u32::from_le_bytes(val.try_into().unwrap());
            }
            INNER_RANDOM_STREAM_KEY => inner_stream_key = Zeroizing::new(val.to_vec()),
            _ => {}
        }
    }

    let mut inner_cipher = InnerStreamCipher::new(inner_stream_id, &inner_stream_key)?;
    let mut vault = decode_vault_xml(&inner_plain[ipos..], &mut inner_cipher, fallback_name)?;
    vault.save_options = Some(KdbxSaveOptions {
        cipher,
        compress_gzip: compression == 1,
        argon2_memory_kib: kdf.memory_kib,
        argon2_iterations: kdf.iterations,
        argon2_parallelism: kdf.parallelism,
    });
    Ok(vault)
}

/// Atomically saves a KDBX 4 vault to disk (`0600` private permissions, `O_NOFOLLOW`).
pub fn save_vault_file(
    path: &Path,
    vault: &Vault,
    master_password: &SecretString,
    opts: KdbxSaveOptions,
) -> Result<(), String> {
    let bytes = serialize_kdbx4(vault, master_password, opts)?;
    atomic_write_file(path, &bytes, 0o600, true)
}

/// Safely loads a KDBX 4 vault from disk (opens with `O_NOFOLLOW` and 64 MiB cap).
pub fn load_vault_file(path: &Path, master_password: &SecretString) -> Result<Vault, String> {
    let bytes = read_regular_file_bounded(path, MAX_KDBX_FILE_BYTES)?;
    let fallback_name = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("Personal");
    let mut vault = deserialize_kdbx4(&bytes, master_password, fallback_name)?;
    vault.path = Some(path.to_path_buf());
    Ok(vault)
}

// --- Crypto & Framing Helpers ---

fn compute_composite_key(password: &SecretString) -> Zeroizing<[u8; 32]> {
    let mut pw_hash = Zeroizing::new([0u8; 32]);
    pw_hash.copy_from_slice(&Sha256::digest(password.expose().as_bytes()));
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&Sha256::digest(*pw_hash));
    out
}

fn derive_argon2(
    composite: &[u8; 32],
    algo: Argon2Algo,
    version: Argon2Version,
    salt: &[u8],
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
) -> Result<Zeroizing<[u8; 32]>, String> {
    let params = Argon2Params::new(memory_kib, iterations, parallelism, Some(32))
        .map_err(|e| format!("invalid Argon2 parameters: {e}"))?;
    let hasher = Argon2::new(algo, version, params);
    let mut out = Zeroizing::new([0u8; 32]);
    hasher
        .hash_password_into(composite, salt, &mut *out)
        .map_err(|e| format!("Argon2 key derivation failed: {e}"))?;
    Ok(out)
}

fn derive_master_and_hmac_keys(
    master_seed: &[u8],
    transformed: &[u8; 32],
) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 64]>) {
    let mut m_hasher = Sha256::new();
    m_hasher.update(master_seed);
    m_hasher.update(transformed);
    let mut master = Zeroizing::new([0u8; 32]);
    master.copy_from_slice(&m_hasher.finalize());

    let mut h_hasher = Sha512::new();
    h_hasher.update(master_seed);
    h_hasher.update(transformed);
    h_hasher.update([0x01u8]);
    let mut hmac_key = Zeroizing::new([0u8; 64]);
    hmac_key.copy_from_slice(&h_hasher.finalize());

    (master, hmac_key)
}

fn block_hmac_key(block_index: u64, hmac_key: &[u8; 64]) -> Zeroizing<[u8; 64]> {
    let mut h = Sha512::new();
    h.update(block_index.to_le_bytes());
    h.update(hmac_key);
    let mut out = Zeroizing::new([0u8; 64]);
    out.copy_from_slice(&h.finalize());
    out
}

fn compute_header_hmac(header: &[u8], hmac_key: &[u8; 64]) -> Result<[u8; 32], String> {
    let key = block_hmac_key(u64::MAX, hmac_key);
    let mut mac =
        Hmac::<Sha256>::new_from_slice(&*key).map_err(|e| format!("HMAC init failed: {e}"))?;
    mac.update(header);
    let mut out = [0u8; 32];
    out.copy_from_slice(&mac.finalize().into_bytes());
    Ok(out)
}

fn encode_hmac_blocks(payload: &[u8], hmac_key: &[u8; 64]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(payload.len() + 256);
    let mut idx = 0u64;
    for chunk in payload.chunks(HMAC_BLOCK_SIZE) {
        append_hmac_block(&mut out, idx, chunk, hmac_key)?;
        idx += 1;
    }
    // Terminating empty block
    append_hmac_block(&mut out, idx, &[], hmac_key)?;
    Ok(out)
}

fn append_hmac_block(
    out: &mut Vec<u8>,
    idx: u64,
    block: &[u8],
    hmac_key: &[u8; 64],
) -> Result<(), String> {
    let bkey = block_hmac_key(idx, hmac_key);
    let len_le = (block.len() as u32).to_le_bytes();
    let mut mac =
        Hmac::<Sha256>::new_from_slice(&*bkey).map_err(|e| format!("block HMAC init: {e}"))?;
    mac.update(&idx.to_le_bytes());
    mac.update(&len_le);
    mac.update(block);
    out.extend_from_slice(&mac.finalize().into_bytes());
    out.extend_from_slice(&len_le);
    out.extend_from_slice(block);
    Ok(())
}

fn decode_hmac_blocks(framed: &[u8], hmac_key: &[u8; 64]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(framed.len());
    let mut pos = 0usize;
    let mut idx = 0u64;
    loop {
        let hdr_end = pos
            .checked_add(36)
            .filter(|&e| e <= framed.len())
            .ok_or("truncated KDBX 4 HMAC block header")?;
        let stored_mac = &framed[pos..pos + 32];
        let len_le = &framed[pos + 32..hdr_end];
        let block_len = u32::from_le_bytes(len_le.try_into().unwrap()) as usize;
        pos = hdr_end;
        let block_end = pos
            .checked_add(block_len)
            .filter(|&e| block_len <= MAX_KDBX_FILE_BYTES && e <= framed.len())
            .ok_or("truncated KDBX 4 HMAC block payload")?;
        let block = &framed[pos..block_end];
        pos = block_end;

        let bkey = block_hmac_key(idx, hmac_key);
        let mut mac =
            Hmac::<Sha256>::new_from_slice(&*bkey).map_err(|e| format!("block HMAC init: {e}"))?;
        mac.update(&idx.to_le_bytes());
        mac.update(len_le);
        mac.update(block);
        let calc = mac.finalize().into_bytes();
        if !bool::from(calc.as_slice().ct_eq(stored_mac)) {
            return Err(format!("KDBX 4 HMAC verification failed at block {idx}"));
        }
        if block_len == 0 {
            if pos != framed.len() {
                return Err("trailing unauthenticated bytes after KDBX 4 HMAC stream".to_string());
            }
            break;
        }
        out.extend_from_slice(block);
        idx += 1;
    }
    Ok(out)
}

fn write_tlv(buf: &mut Vec<u8>, field_id: u8, val: &[u8]) {
    buf.push(field_id);
    buf.extend_from_slice(&(val.len() as u32).to_le_bytes());
    buf.extend_from_slice(val);
}

// VariantDictionary types (KDBX 4 spec)
const VD_UINT32: u8 = 0x04;
const VD_UINT64: u8 = 0x05;
const VD_BYTES: u8 = 0x42;

fn encode_argon2_vd(
    uuid: [u8; 16],
    salt: &[u8; 32],
    parallelism: u32,
    memory_bytes: u64,
    iterations: u64,
    version: u32,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    out.extend_from_slice(&0x0100u16.to_le_bytes()); // VariantDictionary v1.0
    put_vd_item(&mut out, VD_BYTES, "$UUID", &uuid);
    put_vd_item(&mut out, VD_BYTES, "S", salt);
    put_vd_item(&mut out, VD_UINT32, "P", &parallelism.to_le_bytes());
    put_vd_item(&mut out, VD_UINT64, "M", &memory_bytes.to_le_bytes());
    put_vd_item(&mut out, VD_UINT64, "I", &iterations.to_le_bytes());
    put_vd_item(&mut out, VD_UINT32, "V", &version.to_le_bytes());
    out.push(0x00); // terminator
    out
}

fn put_vd_item(out: &mut Vec<u8>, vtype: u8, key: &str, val: &[u8]) {
    out.push(vtype);
    out.extend_from_slice(&(key.len() as u32).to_le_bytes());
    out.extend_from_slice(key.as_bytes());
    out.extend_from_slice(&(val.len() as u32).to_le_bytes());
    out.extend_from_slice(val);
}

struct DecodedArgon2Kdf {
    algo: Argon2Algo,
    version: Argon2Version,
    salt: Vec<u8>,
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
}

fn decode_argon2_vd(vd: &[u8]) -> Result<DecodedArgon2Kdf, String> {
    if vd.len() < 3 {
        return Err("truncated KdfParameters VariantDictionary".to_string());
    }
    let mut pos = 2usize; // skip u16 version
    let mut uuid: Option<[u8; 16]> = None;
    let mut salt: Option<Vec<u8>> = None;
    let mut mem_bytes: Option<u64> = None;
    let mut iters: Option<u64> = None;
    let mut parallelism: Option<u32> = None;
    let mut version_raw: Option<u32> = None;

    while pos < vd.len() {
        let vtype = vd[pos];
        pos += 1;
        if vtype == 0 {
            break;
        }
        let klen_end = pos
            .checked_add(4)
            .filter(|&e| e <= vd.len())
            .ok_or("truncated VariantDictionary key length")?;
        let klen = u32::from_le_bytes(vd[pos..klen_end].try_into().unwrap()) as usize;
        pos = klen_end;
        let key_end = pos
            .checked_add(klen)
            .filter(|&e| e <= vd.len())
            .ok_or("truncated VariantDictionary key")?;
        let key = std::str::from_utf8(&vd[pos..key_end]).unwrap_or("");
        pos = key_end;
        let vlen_end = pos
            .checked_add(4)
            .filter(|&e| e <= vd.len())
            .ok_or("truncated VariantDictionary value length")?;
        let vlen = u32::from_le_bytes(vd[pos..vlen_end].try_into().unwrap()) as usize;
        pos = vlen_end;
        let val_end = pos
            .checked_add(vlen)
            .filter(|&e| e <= vd.len())
            .ok_or("truncated VariantDictionary value")?;
        let val = &vd[pos..val_end];
        pos = val_end;

        match key {
            "$UUID" if vtype == VD_BYTES && val.len() == 16 => {
                uuid = Some(val.try_into().unwrap());
            }
            "S" if vtype == VD_BYTES => salt = Some(val.to_vec()),
            "M" if vtype == VD_UINT64 && val.len() == 8 => {
                mem_bytes = Some(u64::from_le_bytes(val.try_into().unwrap()));
            }
            "I" if vtype == VD_UINT64 && val.len() == 8 => {
                iters = Some(u64::from_le_bytes(val.try_into().unwrap()));
            }
            "P" if vtype == VD_UINT32 && val.len() == 4 => {
                parallelism = Some(u32::from_le_bytes(val.try_into().unwrap()));
            }
            "V" if vtype == VD_UINT32 && val.len() == 4 => {
                version_raw = Some(u32::from_le_bytes(val.try_into().unwrap()));
            }
            _ => {}
        }
    }

    let algo = match uuid {
        Some(u) if u == KDF_ARGON2ID => Argon2Algo::Argon2id,
        Some(u) if u == KDF_ARGON2D => Argon2Algo::Argon2d,
        _ => {
            return Err(
                "unsupported KDF UUID (only Argon2id and Argon2d are supported)".to_string(),
            );
        }
    };
    let version = match version_raw.unwrap_or(0x13) {
        0x10 => Argon2Version::V0x10,
        0x13 => Argon2Version::V0x13,
        other => return Err(format!("unsupported Argon2 version 0x{other:x}")),
    };
    let salt = salt.ok_or("KdfParameters missing salt 'S'")?;
    if !(MIN_KDF_SALT_BYTES..=MAX_KDF_SALT_BYTES).contains(&salt.len()) {
        return Err(format!("Argon2 salt length {} out of safe bounds", salt.len()));
    }
    let mem_b = mem_bytes.ok_or("KdfParameters missing memory 'M'")?;
    let it = iters.ok_or("KdfParameters missing iterations 'I'")?;
    let par = parallelism.ok_or("KdfParameters missing parallelism 'P'")?;

    if !(8192..=MAX_KDF_MEM_BYTES).contains(&mem_b) || mem_b % 1024 != 0 {
        return Err(format!("Argon2 memory {mem_b} out of safe bounds"));
    }
    if it == 0 || it > MAX_KDF_ITERS {
        return Err(format!("Argon2 iterations {it} out of safe bounds"));
    }
    if par == 0 || par > MAX_KDF_PARALLELISM {
        return Err(format!("Argon2 parallelism {par} out of safe bounds"));
    }
    let memory_kib = (mem_b / 1024) as u32;
    if u64::from(memory_kib).saturating_mul(it) > MAX_KDF_COST_KIB_ITERS {
        return Err("Argon2 combined memory × iterations exceeds safety work cap".to_string());
    }

    Ok(DecodedArgon2Kdf {
        algo,
        version,
        salt,
        memory_kib,
        iterations: it as u32,
        parallelism: par,
    })
}

// --- Inner Random Stream Cipher (Protected="True" XML values) ---

enum InnerStreamCipher {
    None,
    ChaCha20(ChaCha20),
    Salsa20(Salsa20),
}

impl InnerStreamCipher {
    fn new(stream_id: u32, key: &[u8]) -> Result<Self, String> {
        match stream_id {
            INNER_STREAM_NONE => Ok(Self::None),
            INNER_STREAM_CHACHA20 => {
                let mut h = Zeroizing::new([0u8; 64]);
                h.copy_from_slice(&Sha512::digest(key));
                let cipher = ChaCha20::new((&h[..32]).into(), (&h[32..44]).into());
                Ok(Self::ChaCha20(cipher))
            }
            INNER_STREAM_SALSA20 => {
                let mut h = Zeroizing::new([0u8; 32]);
                h.copy_from_slice(&Sha256::digest(key));
                let cipher = Salsa20::new((&h[..32]).into(), (&SALSA20_FIXED_IV).into());
                Ok(Self::Salsa20(cipher))
            }
            other => Err(format!("unsupported KDBX inner random stream ID {other}")),
        }
    }

    fn apply(&mut self, buf: &mut [u8]) {
        match self {
            Self::None => {}
            Self::ChaCha20(c) => c.apply_keystream(buf),
            Self::Salsa20(s) => s.apply_keystream(buf),
        }
    }
}

// --- Inner XML 2.0 Serializer & Parser ---

fn encode_vault_xml(vault: &Vault, stream: &mut InnerStreamCipher) -> Result<Vec<u8>, String> {
    let mut w = Writer::new(Vec::with_capacity(4096));
    w.write_event(Event::Decl(BytesDecl::new("1.0", Some("utf-8"), Some("yes"))))
        .map_err(|e| format!("xml decl: {e}"))?;

    let root_uuid = B64.encode([0x10u8; 16]);
    let recycle_uuid = B64.encode([0xFEu8; 16]);

    start_tag(&mut w, "KeePassFile")?;
    start_tag(&mut w, "Meta")?;
    write_text_elem(&mut w, "Generator", "RenkuPasswords")?;
    write_text_elem(&mut w, "DatabaseName", &vault.name)?;
    write_text_elem(&mut w, "RecycleBinEnabled", "True")?;
    write_text_elem(&mut w, "RecycleBinUUID", &recycle_uuid)?;
    end_tag(&mut w, "Meta")?;

    start_tag(&mut w, "Root")?;
    start_tag(&mut w, "Group")?;
    write_text_elem(&mut w, "UUID", &root_uuid)?;
    write_text_elem(&mut w, "Name", &vault.name)?;

    // Emit one KDBX subgroup per active vault_group
    let mut group_names = vault.groups.clone();
    for entry in &vault.entries {
        if !entry.deleted
            && !group_names
                .iter()
                .any(|g| g.eq_ignore_ascii_case(&entry.vault_group))
        {
            group_names.push(entry.vault_group.clone());
        }
    }
    for (idx, gname) in group_names.iter().enumerate() {
        start_tag(&mut w, "Group")?;
        let mut guuid = [0x20u8; 16];
        guuid[15] = (idx as u8).wrapping_add(1);
        write_text_elem(&mut w, "UUID", &B64.encode(guuid))?;
        write_text_elem(&mut w, "Name", gname)?;
        for entry in vault
            .entries
            .iter()
            .filter(|e| !e.deleted && e.vault_group.eq_ignore_ascii_case(gname))
        {
            write_entry_xml(&mut w, entry, stream)?;
        }
        end_tag(&mut w, "Group")?;
    }

    // Recycle Bin subgroup
    start_tag(&mut w, "Group")?;
    write_text_elem(&mut w, "UUID", &recycle_uuid)?;
    write_text_elem(&mut w, "Name", "Recycle Bin")?;
    for entry in vault.entries.iter().filter(|e| e.deleted) {
        write_entry_xml(&mut w, entry, stream)?;
    }
    end_tag(&mut w, "Group")?;

    end_tag(&mut w, "Group")?;
    end_tag(&mut w, "Root")?;
    end_tag(&mut w, "KeePassFile")?;
    Ok(w.into_inner())
}

fn write_entry_xml(
    w: &mut Writer<Vec<u8>>,
    entry: &VaultEntry,
    stream: &mut InnerStreamCipher,
) -> Result<(), String> {
    start_tag(w, "Entry")?;
    write_text_elem(w, "UUID", &B64.encode(entry.uuid))?;
    write_kv(w, "Title", &entry.title, false, stream)?;
    write_kv(w, "UserName", &entry.username, false, stream)?;
    write_kv(w, "Password", entry.password.expose(), true, stream)?;
    write_kv(w, "URL", &entry.url, false, stream)?;
    write_kv(w, "Notes", &entry.notes, false, stream)?;
    if !entry.totp_uri.is_empty() {
        write_kv(w, "otp", entry.totp_uri.expose(), true, stream)?;
    }
    if !entry.ssh_key_name.is_empty() {
        write_kv(w, "SSHKeyName", &entry.ssh_key_name, false, stream)?;
    }
    if !entry.ssh_public_key.is_empty() {
        write_kv(w, "SSHKeyPublic", &entry.ssh_public_key, false, stream)?;
    }
    if !entry.ssh_private_key.is_empty() {
        write_kv(w, "SSHKeyPrivate", entry.ssh_private_key.expose(), true, stream)?;
    }
    if !entry.ssh_fingerprint.is_empty() {
        write_kv(w, "SSHKeyFingerprint", &entry.ssh_fingerprint, false, stream)?;
    }
    if !entry.api_token.is_empty() {
        write_kv(w, "APIToken", entry.api_token.expose(), true, stream)?;
    }
    if entry.kind != EntryKind::Login {
        write_kv(w, "RenkuEntryKind", entry.kind.as_str(), false, stream)?;
    }
    if entry.deleted {
        write_kv(w, "RenkuOriginGroup", &entry.vault_group, false, stream)?;
    }
    start_tag(w, "Times")?;
    write_text_elem(w, "CreationTime", &encode_kdbx4_time(entry.created_unix))?;
    write_text_elem(
        w,
        "LastModificationTime",
        &encode_kdbx4_time(entry.modified_unix),
    )?;
    end_tag(w, "Times")?;
    end_tag(w, "Entry")?;
    Ok(())
}

fn write_kv(
    w: &mut Writer<Vec<u8>>,
    key: &str,
    val: &str,
    protected: bool,
    stream: &mut InnerStreamCipher,
) -> Result<(), String> {
    start_tag(w, "String")?;
    write_text_elem(w, "Key", key)?;
    if protected {
        let mut raw = Zeroizing::new(val.as_bytes().to_vec());
        stream.apply(&mut raw);
        let encoded = B64.encode(&*raw);
        let mut start = BytesStart::new("Value");
        start.push_attribute(("Protected", "True"));
        w.write_event(Event::Start(start))
            .map_err(|e| format!("xml start Value: {e}"))?;
        w.write_event(Event::Text(BytesText::new(&encoded)))
            .map_err(|e| format!("xml text Value: {e}"))?;
        end_tag(w, "Value")?;
    } else {
        write_text_elem(w, "Value", val)?;
    }
    end_tag(w, "String")?;
    Ok(())
}

fn start_tag(w: &mut Writer<Vec<u8>>, name: &str) -> Result<(), String> {
    w.write_event(Event::Start(BytesStart::new(name)))
        .map_err(|e| format!("xml start {name}: {e}"))
}

fn end_tag(w: &mut Writer<Vec<u8>>, name: &str) -> Result<(), String> {
    w.write_event(Event::End(BytesEnd::new(name)))
        .map_err(|e| format!("xml end {name}: {e}"))
}

fn write_text_elem(w: &mut Writer<Vec<u8>>, name: &str, text: &str) -> Result<(), String> {
    start_tag(w, name)?;
    w.write_event(Event::Text(BytesText::new(text)))
        .map_err(|e| format!("xml text {name}: {e}"))?;
    end_tag(w, name)
}

fn encode_kdbx4_time(unix_secs: u64) -> String {
    let kdbx_secs = (unix_secs as i64).saturating_add(KEEPASS_UNIX_EPOCH_OFFSET);
    B64.encode(kdbx_secs.to_le_bytes())
}

fn decode_kdbx4_time(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if let Ok(bytes) = B64.decode(trimmed.as_bytes())
        && bytes.len() == 8
    {
        let secs = i64::from_le_bytes(bytes.try_into().unwrap());
        let unix = secs.saturating_sub(KEEPASS_UNIX_EPOCH_OFFSET);
        if unix >= 0 {
            return Some(unix as u64);
        }
    }
    None
}

fn decode_vault_xml(
    xml: &[u8],
    stream: &mut InnerStreamCipher,
    fallback_name: &str,
) -> Result<Vault, String> {
    let mut reader = Reader::from_reader(xml);
    reader.config_mut().trim_text(false);

    let mut vault = Vault::new(fallback_name);
    vault.groups.clear();

    let mut recycle_bin_uuid = String::new();
    let mut group_stack: Vec<(String, String)> = Vec::new(); // (uuid_b64, name)
    let mut path_stack: Vec<String> = Vec::new();
    let mut history_depth: usize = 0;
    let mut current_entry: Option<VaultEntry> = None;
    let mut cur_key = String::new();
    let mut cur_val_protected = false;
    let mut cur_text = Zeroizing::new(String::new());

    let mut buf = Vec::new();
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                let tag = String::from_utf8_lossy(e.name().as_ref()).into_owned();
                let parent = path_stack.last().map(String::as_str).unwrap_or("");
                cur_text.clear();
                match tag.as_str() {
                    "History" => history_depth = history_depth.saturating_add(1),
                    "Group" if history_depth == 0 => {
                        group_stack.push((String::new(), String::new()));
                    }
                    "Entry" if history_depth == 0 => {
                        let mut entry = VaultEntry::new("")?;
                        let in_recycle = group_stack.iter().any(|(u, n)| {
                            (!recycle_bin_uuid.is_empty() && u == &recycle_bin_uuid)
                                || n.eq_ignore_ascii_case("Recycle Bin")
                        });
                        entry.deleted = in_recycle;
                        if let Some((_, gname)) = group_stack.last()
                            && !in_recycle
                            && !gname.is_empty()
                        {
                            entry.vault_group = gname.clone();
                        }
                        current_entry = Some(entry);
                    }
                    // KDBX 4 inner stream cipher advances across EVERY <Value Protected="True">
                    // in document order, including entries nested inside <History>.
                    "Value" if parent == "String" => {
                        cur_val_protected = e.attributes().flatten().any(|a| {
                            a.key.as_ref() == b"Protected"
                                && a.value.as_ref().eq_ignore_ascii_case(b"True")
                        });
                    }
                    _ => {}
                }
                path_stack.push(tag);
            }
            Ok(Event::Empty(e)) => {
                let tag = String::from_utf8_lossy(e.name().as_ref()).into_owned();
                let parent = path_stack.last().map(String::as_str).unwrap_or("");
                if tag == "Value"
                    && parent == "String"
                    && history_depth == 0
                    && let Some(entry) = current_entry.as_mut()
                {
                    apply_entry_kv(entry, &cur_key, Zeroizing::new(String::new()));
                }
            }
            Ok(Event::Text(t)) => {
                let unesc = t
                    .unescape()
                    .map_err(|e| format!("KDBX XML entity decode error: {e}"))?;
                cur_text.push_str(&unesc);
            }
            Ok(Event::CData(c)) => {
                let text = std::str::from_utf8(c.as_ref())
                    .map_err(|e| format!("KDBX XML CDATA UTF-8 error: {e}"))?;
                cur_text.push_str(text);
            }
            Ok(Event::End(e)) => {
                let tag = String::from_utf8_lossy(e.name().as_ref()).into_owned();
                let parent = path_stack
                    .len()
                    .checked_sub(2)
                    .and_then(|i| path_stack.get(i))
                    .map(String::as_str)
                    .unwrap_or("");

                if parent == "String" && tag == "Value" {
                    let decrypted_val = if cur_val_protected {
                        let mut raw = Zeroizing::new(
                            B64.decode(cur_text.trim().as_bytes()).map_err(|err| {
                                format!("invalid Base64 in Protected XML value: {err}")
                            })?,
                        );
                        // ALWAYS advance the continuous inner stream cipher, even in <History>!
                        stream.apply(&mut raw);
                        if history_depth == 0 {
                            let s = String::from_utf8(raw.to_vec())
                                .unwrap_or_else(|_| String::from_utf8_lossy(&raw).into_owned());
                            Some(Zeroizing::new(s))
                        } else {
                            None
                        }
                    } else if history_depth == 0 {
                        Some(Zeroizing::new(cur_text.as_str().to_string()))
                    } else {
                        None
                    };
                    cur_val_protected = false;
                    if let (Some(entry), Some(val)) = (current_entry.as_mut(), decrypted_val) {
                        apply_entry_kv(entry, &cur_key, val);
                    }
                } else if history_depth == 0 {
                    match (parent, tag.as_str()) {
                        ("Meta", "DatabaseName") if !cur_text.trim().is_empty() => {
                            vault.name = cur_text.trim().to_string();
                        }
                        ("Meta", "RecycleBinUUID") => {
                            recycle_bin_uuid = cur_text.trim().to_string();
                        }
                        ("Group", "UUID") => {
                            if let Some(top) = group_stack.last_mut() {
                                top.0 = cur_text.trim().to_string();
                            }
                        }
                        ("Group", "Name") => {
                            let name = cur_text.trim().to_string();
                            if let Some(top) = group_stack.last_mut() {
                                top.1 = name.clone();
                            }
                            let is_recycle = group_stack.last().is_some_and(|(u, n)| {
                                (!recycle_bin_uuid.is_empty() && u == &recycle_bin_uuid)
                                    || n.eq_ignore_ascii_case("Recycle Bin")
                            });
                            if group_stack.len() >= 2 && !is_recycle && !name.is_empty() {
                                vault.ensure_group(&name);
                            }
                        }
                        ("Entry", "UUID") => {
                            if let Some(entry) = current_entry.as_mut()
                                && let Ok(bytes) = B64.decode(cur_text.trim().as_bytes())
                                && bytes.len() == 16
                            {
                                entry.uuid.copy_from_slice(&bytes);
                            }
                        }
                        ("String", "Key") => {
                            cur_key = cur_text.as_str().to_string();
                        }
                        ("Times", "CreationTime") => {
                            if let Some(entry) = current_entry.as_mut()
                                && let Some(ts) = decode_kdbx4_time(&cur_text)
                            {
                                entry.created_unix = ts;
                            }
                        }
                        ("Times", "LastModificationTime") => {
                            if let Some(entry) = current_entry.as_mut()
                                && let Some(ts) = decode_kdbx4_time(&cur_text)
                            {
                                entry.modified_unix = ts;
                            }
                        }
                        (_, "Entry") => {
                            if let Some(entry) = current_entry.take() {
                                if !entry.deleted {
                                    vault.ensure_group(&entry.vault_group);
                                }
                                vault.entries.push(entry);
                            }
                        }
                        (_, "Group") => {
                            let _ = group_stack.pop();
                        }
                        _ => {}
                    }
                } else if tag == "History" {
                    history_depth = history_depth.saturating_sub(1);
                }
                let _ = path_stack.pop();
                cur_text.clear();
            }
            Ok(Event::Eof) => break,
            Err(e) => return Err(format!("KDBX XML parse error: {e}")),
            _ => {}
        }
        buf.clear();
    }

    if vault.groups.is_empty() {
        vault.groups.push("Personal".to_string());
    }
    Ok(vault)
}

fn apply_entry_kv(entry: &mut VaultEntry, key: &str, val: Zeroizing<String>) {
    match key {
        "Title" => entry.title = val.as_str().to_string(),
        "UserName" => entry.username = val.as_str().to_string(),
        "Password" => entry.password = SecretString::from_zeroizing(val),
        "URL" => entry.url = val.as_str().to_string(),
        "Notes" => entry.notes = val.as_str().to_string(),
        "otp" | "TOTP" | "TimeOtp-Secret-Base32" => {
            if !val.trim().is_empty() {
                entry.totp_uri = SecretString::from_zeroizing(val);
            }
        }
        "SSHKeyName" => entry.ssh_key_name = val.as_str().to_string(),
        "SSHKeyPublic" => entry.ssh_public_key = val.as_str().to_string(),
        "SSHKeyPrivate" => entry.ssh_private_key = SecretString::from_zeroizing(val),
        "SSHKeyFingerprint" => entry.ssh_fingerprint = val.as_str().to_string(),
        "APIToken" => entry.api_token = SecretString::from_zeroizing(val),
        "RenkuEntryKind" => entry.kind = EntryKind::parse(&val),
        "RenkuOriginGroup" if !val.trim().is_empty() => entry.vault_group = val.as_str().to_string(),
        _ => {}
    }
    if entry.created_unix == 0 {
        entry.created_unix = now_unix_secs();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kdbx4_round_trips_chacha20_and_aes256_with_protected_fields() {
        let vault = Vault::build_demo_vault();
        let pass = SecretString::new("Master-RenkuOS-Test-Pass!42");

        for cipher in [KdbxCipher::ChaCha20, KdbxCipher::Aes256Cbc] {
            let mut opts = KdbxSaveOptions::fast_for_tests();
            opts.cipher = cipher;
            let raw = serialize_kdbx4(&vault, &pass, opts).unwrap();
            assert_eq!(&raw[0..4], &KDBX_SIG1.to_le_bytes());
            assert_eq!(&raw[4..8], &KDBX_SIG2.to_le_bytes());

            let loaded = deserialize_kdbx4(&raw, &pass, "Fallback").unwrap();
            assert_eq!(loaded.name, "Personal");
            assert_eq!(loaded.entries.len(), vault.entries.len());
            assert_eq!(loaded.active_count(), 6);
            assert_eq!(loaded.deleted_count(), 1);

            let gh = loaded.entries.iter().find(|e| e.title == "GitHub").unwrap();
            assert_eq!(gh.username, "alexdev");
            assert_eq!(gh.password.expose(), "Renku#Orbit-94!Quartz-Harbor");
            assert!(gh.totp_uri.expose().contains("JBSWY3DPEHPK3PXP"));
            assert_eq!(gh.ssh_key_name, "id_ed25519_renku.pub");
            assert!(gh.ssh_private_key.expose().contains("OPENSSH PRIVATE KEY"));
            assert_eq!(loaded.save_options, Some(opts));
        }
    }

    #[test]
    fn kdbx4_advances_inner_stream_across_history_and_handles_cdata_and_salsa20() {
        let key = [0x42u8; 32];
        let mut enc = InnerStreamCipher::new(INNER_STREAM_SALSA20, &key).unwrap();
        let mut enc_val = |plain: &str| {
            let mut b = plain.as_bytes().to_vec();
            enc.apply(&mut b);
            B64.encode(b)
        };
        let p1 = enc_val("First-Pass-A&B<C>");
        let hist_p = enc_val("Old-History-Password-12345");
        let p2 = enc_val("Second-Entry-Must-Decrypt-Cleanly!");

        let xml = format!(
            r#"<?xml version="1.0" encoding="utf-8"?>
<KeePassFile>
  <Meta><DatabaseName>Interop</DatabaseName></Meta>
  <Root>
    <Group>
      <Name>Interop</Name>
      <Group>
        <Name>Personal</Name>
        <Entry>
          <String><Key>Title</Key><Value>EntryOne</Value></String>
          <String><Key>Password</Key><Value Protected="True">{p1}</Value></String>
          <String><Key>Notes</Key><Value><![CDATA[Raw <xml> & notes]]></Value></String>
          <CustomData><Item><Key>foo</Key><Value/></Item></CustomData>
          <History>
            <Entry>
              <String><Key>Title</Key><Value>EntryOne</Value></String>
              <String><Key>Password</Key><Value Protected="True">{hist_p}</Value></String>
            </Entry>
          </History>
        </Entry>
        <Entry>
          <String><Key>Title</Key><Value>EntryTwo</Value></String>
          <String><Key>Password</Key><Value Protected="True">{p2}</Value></String>
        </Entry>
      </Group>
    </Group>
  </Root>
</KeePassFile>"#
        );

        let mut dec = InnerStreamCipher::new(INNER_STREAM_SALSA20, &key).unwrap();
        let vault = decode_vault_xml(xml.as_bytes(), &mut dec, "Fallback").unwrap();
        assert_eq!(vault.entries.len(), 2);
        assert_eq!(vault.entries[0].password.expose(), "First-Pass-A&B<C>");
        assert_eq!(vault.entries[0].notes, "Raw <xml> & notes");
        assert_eq!(
            vault.entries[1].password.expose(),
            "Second-Entry-Must-Decrypt-Cleanly!"
        );
    }

    #[test]
    fn kdbx4_rejects_excessive_combined_argon2_cost_and_trailing_bytes() {
        let salt = [0x11u8; 32];
        // 512 MiB * 128 iters = 64 GiB-passes -> must be rejected
        let dos_vd = encode_argon2_vd(KDF_ARGON2ID, &salt, 2, 512 * 1024 * 1024, 128, 0x13);
        assert!(decode_argon2_vd(&dos_vd).is_err());

        // Argon2d v0x10 with valid parameters must succeed
        let ok_vd = encode_argon2_vd(KDF_ARGON2D, &salt, 2, 8 * 1024 * 1024, 2, 0x10);
        let parsed = decode_argon2_vd(&ok_vd).unwrap();
        assert_eq!(parsed.algo, Argon2Algo::Argon2d);
        assert_eq!(parsed.version, Argon2Version::V0x10);

        // Trailing unauthenticated bytes after HMAC stream must be rejected
        let vault = Vault::build_demo_vault();
        let pass = SecretString::new("Trailing-Test-Pass!77");
        let mut raw = serialize_kdbx4(&vault, &pass, KdbxSaveOptions::fast_for_tests()).unwrap();
        raw.extend_from_slice(b"junk");
        assert!(deserialize_kdbx4(&raw, &pass, "Personal").is_err());
    }

    #[test]
    fn kdbx4_rejects_wrong_password_and_tampered_payload() {
        let vault = Vault::build_demo_vault();
        let pass = SecretString::new("Correct-Master-Pass!99");
        let wrong = SecretString::new("Wrong-Master-Pass!00");
        let mut raw = serialize_kdbx4(&vault, &pass, KdbxSaveOptions::fast_for_tests()).unwrap();

        let err = deserialize_kdbx4(&raw, &wrong, "Personal").unwrap_err();
        assert!(err.contains("HMAC") || err.contains("password"), "got: {err}");

        // Flip 1 bit in the encrypted payload -> block HMAC must catch it
        let last = raw.len() - 10;
        raw[last] ^= 0x01;
        assert!(deserialize_kdbx4(&raw, &pass, "Personal").is_err());
    }

    #[test]
    fn save_and_load_vault_file_enforces_0600_atomic_and_rejects_symlinks() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let dir = std::env::temp_dir().join("renku_pw_kdbx_file_test");
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("Personal.kdbx");
        let vault = Vault::build_demo_vault();
        let pass = SecretString::new("File-Test-Master!77");

        save_vault_file(&path, &vault, &pass, KdbxSaveOptions::fast_for_tests()).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let loaded = load_vault_file(&path, &pass).unwrap();
        assert_eq!(loaded.active_count(), 6);

        let link = dir.join("Link.kdbx");
        symlink(&path, &link).unwrap();
        assert!(load_vault_file(&link, &pass).is_err());
        assert!(save_vault_file(&link, &vault, &pass, KdbxSaveOptions::fast_for_tests()).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
