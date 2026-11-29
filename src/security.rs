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

fn derive_keys(master_key: &str, nonce: &[u8]) -> ([u8; 32], [u8; 32]) {
    let mut enc_hasher = Sha256::new();
    enc_hasher.update(master_key.as_bytes());
    enc_hasher.update(b":enc:");
    enc_hasher.update(nonce);
    let enc_key: [u8; 32] = enc_hasher.finalize().into();

    let mut mac_hasher = Sha256::new();
    mac_hasher.update(master_key.as_bytes());
    mac_hasher.update(b":mac:");
    mac_hasher.update(nonce);
    let mac_key: [u8; 32] = mac_hasher.finalize().into();

    (enc_key, mac_key)
}

fn xor_keystream(enc_key: &[u8; 32], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut counter: u32 = 0;
    let mut offset = 0;
    while offset < data.len() {
        let mut h = Sha256::new();
        h.update(enc_key);
        h.update(counter.to_be_bytes());
        let block = h.finalize();
        let take = (data.len() - offset).min(block.len());
        for i in 0..take {
            out.push(data[offset + i] ^ block[i]);
        }
        offset += take;
        counter += 1;
    }
    out
}

pub fn encrypt_secret(plaintext: &str, master_key: &str) -> Vec<u8> {
    let mut nonce = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut nonce);
    let (enc_key, mac_key) = derive_keys(master_key, &nonce);
    let ciphertext = xor_keystream(&enc_key, plaintext.as_bytes());

    let mut mac = <HmacSha256 as Mac>::new_from_slice(&mac_key).expect("HMAC accepts any key size");
    mac.update(&nonce);
    mac.update(&ciphertext);
    let tag = mac.finalize().into_bytes();

    let mut blob = Vec::with_capacity(16 + 32 + ciphertext.len());
    blob.extend_from_slice(&nonce);
    blob.extend_from_slice(&tag);
    blob.extend_from_slice(&ciphertext);
    blob
}

pub fn decrypt_secret(blob: &[u8], master_key: &str) -> Result<String, &'static str> {
    if blob.len() < 48 {
        return Err("Invalid encrypted secret blob");
    }
    let (nonce, rest) = blob.split_at(16);
    let (tag, ciphertext) = rest.split_at(32);
    let (enc_key, mac_key) = derive_keys(master_key, nonce);

    let mut mac = <HmacSha256 as Mac>::new_from_slice(&mac_key).expect("HMAC accepts any key size");
    mac.update(nonce);
    mac.update(ciphertext);
    if mac.verify_slice(tag).is_err() {
        return Err("Secret authentication failed");
    }
    let plain = xor_keystream(&enc_key, ciphertext);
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
