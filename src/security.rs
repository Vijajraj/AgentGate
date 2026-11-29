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

const MAGIC_V2: &[u8; 4] = b"AG2\x01";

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

    let mut blob = Vec::with_capacity(MAGIC_V2.len() + 12 + ciphertext.len());
    blob.extend_from_slice(MAGIC_V2);
    blob.extend_from_slice(&nonce_bytes);
    blob.extend_from_slice(&ciphertext);
    blob
}

pub fn is_v2_secret_blob(blob: &[u8]) -> bool {
    blob.starts_with(MAGIC_V2)
}

fn decrypt_aes_gcm(blob: &[u8], master_key: &str) -> Result<String, &'static str> {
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

fn decrypt_legacy_v1(blob: &[u8], master_key: &str) -> Result<String, &'static str> {
    if blob.len() < 48 {
        return Err("Invalid legacy secret blob");
    }
    let (nonce, rest) = blob.split_at(16);
    let (tag, ciphertext) = rest.split_at(32);

    let mut enc_h = Sha256::new();
    enc_h.update(master_key.as_bytes());
    enc_h.update(b":enc:");
    enc_h.update(nonce);
    let enc_key: [u8; 32] = enc_h.finalize().into();

    let mut mac_h = Sha256::new();
    mac_h.update(master_key.as_bytes());
    mac_h.update(b":mac:");
    mac_h.update(nonce);
    let mac_key: [u8; 32] = mac_h.finalize().into();

    let mut mac = <HmacSha256 as Mac>::new_from_slice(&mac_key).map_err(|_| "Invalid key")?;
    mac.update(nonce);
    mac.update(ciphertext);
    if mac.verify_slice(tag).is_err() {
        return Err("Secret authentication failed");
    }

    let mut plain = Vec::with_capacity(ciphertext.len());
    let mut counter: u32 = 0;
    let mut offset = 0;
    while offset < ciphertext.len() {
        let mut h = Sha256::new();
        h.update(enc_key);
        h.update(counter.to_be_bytes());
        let block = h.finalize();
        let take = (ciphertext.len() - offset).min(block.len());
        for i in 0..take {
            plain.push(ciphertext[offset + i] ^ block[i]);
        }
        offset += take;
        counter += 1;
    }
    String::from_utf8(plain).map_err(|_| "Invalid UTF-8 in decrypted secret")
}

pub fn decrypt_secret(blob: &[u8], master_key: &str) -> Result<String, &'static str> {
    if let Some(rest) = blob.strip_prefix(MAGIC_V2) {
        return decrypt_aes_gcm(rest, master_key);
    }
    if let Ok(s) = decrypt_aes_gcm(blob, master_key) {
        return Ok(s);
    }
    decrypt_legacy_v1(blob, master_key)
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
