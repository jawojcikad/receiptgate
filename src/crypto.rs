use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

const SECRET_PREFIX: &str = "RECEIPTGATE-ED25519-SECRET-V1:";
const PUBLIC_PREFIX: &str = "RECEIPTGATE-ED25519-PUBLIC-V1:";
pub const SIGNING_DOMAIN: &[u8] = b"receiptgate/v1:receipt:";

pub fn sha256_bytes(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

pub fn sha256_file(path: &Path) -> io::Result<String> {
    // Open with O_NONBLOCK and verify regular file so a FIFO/named pipe cannot hang forever
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("'{}' is not a regular file", path.display()),
        ));
    }
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

pub fn random_hex(num_bytes: usize) -> io::Result<String> {
    let mut buf = vec![0u8; num_bytes];
    let mut urandom = File::open("/dev/urandom")?;
    urandom.read_exact(&mut buf)?;
    Ok(hex::encode(buf))
}

/// Panic-free prefix slice safe for malformed or multi-byte UTF-8 input.
pub fn short_hex(s: &str, max_chars: usize) -> &str {
    match s.char_indices().nth(max_chars) {
        Some((idx, _)) => &s[..idx],
        None => s,
    }
}

pub fn generate_ephemeral_signing_key() -> io::Result<(SigningKey, String)> {
    let mut seed = [0u8; 32];
    let mut urandom = File::open("/dev/urandom")?;
    urandom.read_exact(&mut seed)?;
    let sk = SigningKey::from_bytes(&seed);
    let vk = sk.verifying_key();
    let pub_text = format!("{}{}\n", PUBLIC_PREFIX, hex::encode(vk.to_bytes()));
    Ok((sk, pub_text))
}

pub fn generate_keypair() -> io::Result<(String, String)> {
    let mut seed = [0u8; 32];
    let mut urandom = File::open("/dev/urandom")?;
    urandom.read_exact(&mut seed)?;
    let signing = SigningKey::from_bytes(&seed);
    let verifying = signing.verifying_key();
    let secret_text = format!("{}{}\n", SECRET_PREFIX, hex::encode(signing.to_bytes()));
    let public_text = format!("{}{}\n", PUBLIC_PREFIX, hex::encode(verifying.to_bytes()));
    Ok((secret_text, public_text))
}

pub fn load_signing_key(path: &Path) -> Result<SigningKey, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed to read signing key {}: {}", path.display(), e))?;
    let trimmed = raw.trim();
    let hex_part = trimmed.strip_prefix(SECRET_PREFIX).unwrap_or(trimmed);
    let bytes = hex::decode(hex_part)
        .map_err(|e| format!("invalid hex in signing key {}: {}", path.display(), e))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "signing key must be exactly 32 bytes".to_string())?;
    Ok(SigningKey::from_bytes(&arr))
}

pub fn load_verifying_key(path: &Path) -> Result<VerifyingKey, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed to read public key {}: {}", path.display(), e))?;
    parse_verifying_key_str(&raw)
}

pub fn parse_verifying_key_str(raw: &str) -> Result<VerifyingKey, String> {
    let trimmed = raw.trim();
    let hex_part = trimmed.strip_prefix(PUBLIC_PREFIX).unwrap_or(trimmed);
    let bytes = hex::decode(hex_part).map_err(|e| format!("invalid hex in public key: {}", e))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "public key must be exactly 32 bytes".to_string())?;
    let vk =
        VerifyingKey::from_bytes(&arr).map_err(|e| format!("invalid Ed25519 public key: {}", e))?;
    if vk.is_weak() {
        return Err("rejected weak/small-order Ed25519 public key".to_string());
    }
    Ok(vk)
}

pub fn sign_receipt_hash(key: &SigningKey, receipt_sha256: &str) -> (String, String) {
    let mut msg = Vec::with_capacity(SIGNING_DOMAIN.len() + receipt_sha256.len());
    msg.extend_from_slice(SIGNING_DOMAIN);
    msg.extend_from_slice(receipt_sha256.as_bytes());
    let sig = key.sign(&msg);
    let pub_hex = hex::encode(key.verifying_key().to_bytes());
    let sig_hex = hex::encode(sig.to_bytes());
    (pub_hex, sig_hex)
}

pub fn verify_receipt_signature(
    pub_hex: &str,
    sig_hex: &str,
    receipt_sha256: &str,
) -> Result<(), String> {
    let vk = parse_verifying_key_str(pub_hex)?;
    let sig_bytes =
        hex::decode(sig_hex.trim()).map_err(|e| format!("invalid signature hex: {}", e))?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| "signature must be exactly 64 bytes".to_string())?;
    let sig = Signature::from_bytes(&sig_arr);
    let mut msg = Vec::with_capacity(SIGNING_DOMAIN.len() + receipt_sha256.len());
    msg.extend_from_slice(SIGNING_DOMAIN);
    msg.extend_from_slice(receipt_sha256.as_bytes());
    vk.verify_strict(&msg, &sig)
        .map_err(|_| "Ed25519 strict signature verification failed".to_string())
}
