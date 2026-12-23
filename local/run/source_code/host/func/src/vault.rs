//! 主密码加密保险库（Argon2id + AES-256-GCM 信封加密 + Zeroizing 自动擦除）。
//! 主密码绝不落盘，外置数据库仅保存盐值、KDF 参数与 KEK 包裹的 DEK；解锁窗口 30 分钟。

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use rand::RngCore;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

pub const SESSION_TTL: Duration = Duration::from_secs(30 * 60);
pub const ARGON_M_KIB: u32 = 64 * 1024;
pub const ARGON_T: u32 = 3;
pub const ARGON_P: u32 = 1;
const WRAP_AAD: &[u8] = b"easywallet/vault/dek/v1";
pub const ENC_TAG: &str = "enc1:";

type Key = Zeroizing<[u8; 32]>;
pub type WrappedDekPair = (Vec<u8>, Vec<u8>);

#[derive(Debug, Clone)]
pub struct KdfMeta {
    pub salt: Vec<u8>,
    pub m: u32,
    pub t: u32,
    pub p: u32,
    pub wrapped: Vec<u8>,
}

struct Session {
    dek: Key,
    expires: Instant,
}

struct Throttle {
    failures: u32,
    locked_until: Option<Instant>,
}

#[derive(Clone)]
pub struct Vault {
    session: Arc<Mutex<Option<Session>>>,
    throttle: Arc<Mutex<Throttle>>,
}

impl Default for Vault {
    fn default() -> Self {
        Self::new()
    }
}

impl Vault {
    pub fn new() -> Self {
        Self {
            session: Arc::new(Mutex::new(None)),
            throttle: Arc::new(Mutex::new(Throttle {
                failures: 0,
                locked_until: None,
            })),
        }
    }

    pub fn remaining(&self) -> Option<u64> {
        let mut s = self
            .session
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = Instant::now();
        match s.as_ref() {
            Some(sess) if sess.expires > now => Some(sess.expires.duration_since(now).as_secs()),
            Some(_) => {
                *s = None;
                None
            }
            None => None,
        }
    }

    pub fn lock(&self) -> bool {
        self.session
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
            .is_some()
    }

    fn start(&self, dek: Key) {
        *self
            .session
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Session {
            dek,
            expires: Instant::now() + SESSION_TTL,
        });
    }

    pub fn with_dek<T>(&self, f: impl FnOnce(&[u8; 32]) -> T) -> Option<T> {
        self.remaining()?;
        self.session
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map(|s| f(&s.dek))
    }

    pub fn retry_after(&self) -> Option<u64> {
        let t = self
            .throttle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = Instant::now();
        t.locked_until
            .filter(|u| *u > now)
            .map(|u| u.duration_since(now).as_secs() + 1)
    }

    fn record_failure(&self) {
        let mut t = self
            .throttle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        t.failures = t.failures.saturating_add(1);
        if t.failures >= 5 {
            let shift = (t.failures - 5).min(5);
            let secs = (30u64 << shift).min(900);
            t.locked_until = Some(Instant::now() + Duration::from_secs(secs));
        }
    }

    fn record_success(&self) {
        let mut t = self
            .throttle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        t.failures = 0;
        t.locked_until = None;
    }

    pub fn setup(&self, password: &str) -> Result<WrappedDekPair, String> {
        self.setup_with_params(password, ARGON_M_KIB, ARGON_T, ARGON_P)
    }

    pub fn setup_with_params(
        &self,
        password: &str,
        m: u32,
        t: u32,
        p: u32,
    ) -> Result<WrappedDekPair, String> {
        let mut salt = vec![0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut salt);
        let mut dek: Key = Zeroizing::new([0u8; 32]);
        rand::rngs::OsRng.fill_bytes(&mut *dek);
        let kek = derive_kek(password, &salt, m, t, p)?;
        let wrapped = seal(&kek, &*dek, WRAP_AAD)?;
        self.start(dek);
        Ok((salt, wrapped))
    }

    pub fn unlock(&self, password: &str, meta: &KdfMeta) -> Result<bool, String> {
        let dek = match unwrap_dek(password, meta)? {
            Some(k) => k,
            None => {
                self.record_failure();
                return Ok(false);
            }
        };
        self.record_success();
        self.start(dek);
        Ok(true)
    }

    pub fn rewrap(
        &self,
        old: &str,
        new: &str,
        meta: &KdfMeta,
    ) -> Result<Option<WrappedDekPair>, String> {
        let dek = match unwrap_dek(old, meta)? {
            Some(k) => k,
            None => {
                self.record_failure();
                return Ok(None);
            }
        };
        self.record_success();
        let mut new_salt = vec![0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut new_salt);
        let kek = derive_kek(new, &new_salt, ARGON_M_KIB, ARGON_T, ARGON_P)?;
        let new_wrapped = seal(&kek, &*dek, WRAP_AAD)?;
        self.start(dek);
        Ok(Some((new_salt, new_wrapped)))
    }
}

fn unwrap_dek(password: &str, meta: &KdfMeta) -> Result<Option<Key>, String> {
    let kek = derive_kek(password, &meta.salt, meta.m, meta.t, meta.p)?;
    let Ok(plain) = open(&kek, &meta.wrapped, WRAP_AAD) else {
        return Ok(None);
    };
    let plain = Zeroizing::new(plain);
    if plain.len() != 32 {
        return Ok(None);
    }
    let mut dek: Key = Zeroizing::new([0u8; 32]);
    dek.copy_from_slice(&plain);
    Ok(Some(dek))
}

fn derive_kek(password: &str, salt: &[u8], m: u32, t: u32, p: u32) -> Result<Key, String> {
    let params = Params::new(m, t, p, Some(32)).map_err(|e| format!("argon2 参数错误: {e}"))?;
    let mut out: Key = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password.as_bytes(), salt, &mut *out)
        .map_err(|e| format!("argon2 派生失败: {e}"))?;
    Ok(out)
}

pub fn seal(key: &[u8; 32], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, String> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| "无效加密密钥".to_string())?;
    let mut nonce = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| "AES-GCM 加密失败".to_string())?;
    let mut out = nonce.to_vec();
    out.extend_from_slice(&ct);
    Ok(out)
}

pub fn open(key: &[u8; 32], data: &[u8], aad: &[u8]) -> Result<Vec<u8>, String> {
    if data.len() < 12 + 16 {
        return Err("密文长度不足".to_string());
    }
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| "无效解密密钥".to_string())?;
    cipher
        .decrypt(
            Nonce::from_slice(&data[..12]),
            Payload {
                msg: &data[12..],
                aad,
            },
        )
        .map_err(|_| "AES-GCM 解密校验失败".to_string())
}

pub fn record_aad(tag: &str) -> Vec<u8> {
    format!("easywallet/record/{tag}").into_bytes()
}

pub fn encrypt_secret(dek: &[u8; 32], tag: &str, secret: &str) -> Result<String, String> {
    let sealed = seal(dek, secret.as_bytes(), &record_aad(tag))?;
    Ok(format!("{ENC_TAG}{}", hex::encode(sealed)))
}

pub fn decrypt_secret(dek: &[u8; 32], tag: &str, stored: &str) -> Result<Zeroizing<String>, String> {
    let Some(hex_body) = stored.strip_prefix(ENC_TAG) else {
        return Err("密文缺少有效加密信封标记".to_string());
    };
    let raw = hex::decode(hex_body).map_err(|_| "密文十六进制解码失败".to_string())?;
    let plain = Zeroizing::new(open(dek, &raw, &record_aad(tag))?);
    let text = String::from_utf8(plain.to_vec()).map_err(|_| "密文 UTF-8 解码失败".to_string())?;
    Ok(Zeroizing::new(text))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_envelope_encrypt_decrypt_roundtrip() {
        let vault = Vault::new();
        let (salt, wrapped) = vault.setup_with_params("VaultTestPass#2026", 4096, 1, 1).unwrap();
        assert!(vault.remaining().is_some());
        let placeholder = "word1 word2 word3 word4 word5 word6 word7 word8 word9 word10 word11 word12";
        let enc = vault
            .with_dek(|dek| encrypt_secret(dek, "wallet-1", placeholder))
            .unwrap()
            .unwrap();
        assert!(enc.starts_with(ENC_TAG));
        assert!(vault.lock());
        assert!(vault.remaining().is_none());
        let meta = KdfMeta {
            salt,
            m: 4096,
            t: 1,
            p: 1,
            wrapped,
        };
        assert!(!vault.unlock("wrong-pass", &meta).unwrap());
        assert!(vault.unlock("VaultTestPass#2026", &meta).unwrap());
        let dec = vault
            .with_dek(|dek| decrypt_secret(dek, "wallet-1", &enc))
            .unwrap()
            .unwrap();
        assert_eq!(dec.as_str(), placeholder);
    }
}
