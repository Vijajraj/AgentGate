use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use hmac::{Hmac, Mac};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};

type HmacSha256 = Hmac<Sha256>;

pub fn now_unix_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
}

pub fn now_unix_i64() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

pub fn hash_secret(value: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(value.as_bytes());
    hex::encode(hasher.finalize())
}

pub fn random_urlsafe(bytes_len: usize) -> String {
    let mut buf = vec![0u8; bytes_len];
    rand::thread_rng().fill_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(buf)
}

pub fn generate_api_key(prefix: &str) -> (String, String, String) {
    let raw = format!("{}{}", prefix, random_urlsafe(24));
    let key_prefix = raw.chars().take(12).collect::<String>();
    let key_hash = hash_secret(&raw);
    (raw, key_prefix, key_hash)
}

fn derive_aes_key(master_key: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"agentgate:aes256gcm:v1:");
    h.update(master_key.as_bytes());
    h.finalize().into()
}

pub fn encrypt_secret(plaintext: &str, master_key: &str) -> Vec<u8> {
    let key = derive_aes_key(master_key);
    let cipher = Aes256Gcm::new_from_slice(&key).expect("32-byte AES-256 key");
    let mut nonce_bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(nonce, plaintext.as_bytes())
        .expect("AES-256-GCM encryption");

    let mut blob = Vec::with_capacity(12 + ciphertext.len());
    blob.extend_from_slice(&nonce_bytes);
    blob.extend_from_slice(&ciphertext);
    blob
}

pub fn decrypt_secret(blob: &[u8], master_key: &str) -> Result<String, &'static str> {
    if blob.len() < 12 + 16 {
        return Err("Invalid encrypted secret blob");
    }
    let (nonce_bytes, ciphertext) = blob.split_at(12);
    let key = derive_aes_key(master_key);
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| "Invalid key")?;
    let nonce = Nonce::from_slice(nonce_bytes);
    let plain = cipher
        .decrypt(nonce, ciphertext)
        .map_err(|_| "Secret authentication failed")?;
    String::from_utf8(plain).map_err(|_| "Invalid UTF-8 in decrypted secret")
}

#[derive(Debug, Serialize, Deserialize)]
struct ApprovalTokenPayload {
    aid: String,
    exp: i64,
    jti: String,
}

pub fn sign_approval_token(approval_id: &str, secret: &str, ttl_s: i64) -> String {
    let payload = ApprovalTokenPayload {
        aid: approval_id.to_string(),
        exp: now_unix_i64() + ttl_s,
        jti: random_urlsafe(8),
    };
    let json = serde_json::to_vec(&payload).expect("serialize token payload");
    let body = URL_SAFE_NO_PAD.encode(json);
    let mut mac = <HmacSha256 as Mac>::new_from_slice(secret.as_bytes()).expect("HMAC key");
    mac.update(body.as_bytes());
    let sig = hex::encode(mac.finalize().into_bytes());
    format!("{body}.{sig}")
}

pub fn verify_approval_token(token: &str, secret: &str) -> Option<String> {
    let (body, sig_hex) = token.split_once('.')?;
    let sig_bytes = hex::decode(sig_hex).ok()?;
    let mut mac = <HmacSha256 as Mac>::new_from_slice(secret.as_bytes()).ok()?;
    mac.update(body.as_bytes());
    mac.verify_slice(&sig_bytes).ok()?;
    let raw = URL_SAFE_NO_PAD.decode(body).ok()?;
    let payload: ApprovalTokenPayload = serde_json::from_slice(&raw).ok()?;
    if payload.exp < now_unix_i64() {
        return None;
    }
    Some(payload.aid)
}
