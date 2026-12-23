//! 真实 BTC 密码学派生引擎（完整迁移原版 derive.rs）：
//! - BIP39 助记词解析 + PBKDF2-HMAC-SHA512 种子派生
//! - BIP32 HD 密钥派生 + secp256k1 椭圆曲线公钥
//! - BTC 三大主流路径：BIP44 P2PKH (1...) / BIP49 P2SH-P2WPKH (3...) / BIP84 P2WPKH (bc1q...)
//! - WIF / 64-HEX 原始私钥识别与派生

use bip39::Mnemonic;
use bitcoin::bip32::{ChildNumber, DerivationPath, Xpriv};
use bitcoin::secp256k1::{All, PublicKey as SecpPublicKey, Secp256k1, SecretKey};
use bitcoin::{Address, CompressedPublicKey, Network, PublicKey};
use easywallet_local_shared::ConvertDerivedItem;
use sha2::{Digest, Sha256};
use std::str::FromStr;

pub const PATHS_LABEL: &str = "BIP44 + BIP49 + BIP84";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineType {
    Mnemonic,
    PrivateKey,
    Invalid,
}

thread_local! {
    static SECP: Secp256k1<All> = Secp256k1::new();
    static BTC_PATHS: [Option<DerivationPath>; 3] = [
        DerivationPath::from_str("m/44'/0'/0'/0").ok(),
        DerivationPath::from_str("m/49'/0'/0'/0").ok(),
        DerivationPath::from_str("m/84'/0'/0'/0").ok(),
    ];
}

pub fn detect_line_type(line: &str) -> LineType {
    let s = line.trim();
    if s.is_empty() {
        return LineType::Invalid;
    }
    if s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return LineType::PrivateKey;
    }
    if (s.len() == 51 || s.len() == 52)
        && matches!(s.as_bytes().first(), Some(b'5' | b'K' | b'L'))
        && s.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return LineType::PrivateKey;
    }
    let words: Vec<&str> = s.split_whitespace().collect();
    if matches!(words.len(), 12 | 15 | 18 | 24)
        && words
            .iter()
            .all(|w| w.bytes().all(|b| b.is_ascii_lowercase()))
    {
        return LineType::Mnemonic;
    }
    LineType::Invalid
}

pub fn base58check_encode(payload: &[u8]) -> String {
    let h1 = Sha256::digest(payload);
    let h2 = Sha256::digest(h1);
    let mut full = Vec::with_capacity(payload.len() + 4);
    full.extend_from_slice(payload);
    full.extend_from_slice(&h2[..4]);
    bs58::encode(full).into_string()
}

pub fn wif_encode(privkey: &[u8; 32], compressed: bool) -> String {
    let mut payload = Vec::with_capacity(if compressed { 34 } else { 33 });
    payload.push(0x80);
    payload.extend_from_slice(privkey);
    if compressed {
        payload.push(0x01);
    }
    base58check_encode(&payload)
}

pub fn decode_privkey_bytes(raw: &str) -> Result<([u8; 32], bool), String> {
    let s = raw.trim();
    if s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        let bytes = hex::decode(s).map_err(|e| format!("十六进制私钥无效: {e}"))?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| "私钥长度必须为 32 字节".to_string())?;
        return Ok((arr, true));
    }
    let decoded = bs58::decode(s)
        .into_vec()
        .map_err(|e| format!("WIF Base58 解码失败: {e}"))?;
    if decoded.len() != 37 && decoded.len() != 38 {
        return Err("无效私钥格式（需 64 位十六进制或 51/52 位主网 WIF）".into());
    }
    if decoded[0] != 0x80 {
        return Err("仅支持主网 WIF (0x80 前缀)".into());
    }
    let payload_len = decoded.len() - 4;
    let h1 = Sha256::digest(&decoded[..payload_len]);
    let h2 = Sha256::digest(h1);
    if h2[..4] != decoded[payload_len..] {
        return Err("WIF 校验和验证失败".into());
    }
    let compressed = decoded.len() == 38 && decoded[33] == 0x01;
    let mut key = [0u8; 32];
    key.copy_from_slice(&decoded[1..33]);
    Ok((key, compressed))
}

/// 真实派生 BTC 三大路径地址（BIP44 / BIP49 / BIP84，深度 depth，默认 3 => 9 个地址）
pub fn derive_btc_addresses(mnemonic_str: &str, depth: u32) -> Result<Vec<(String, String)>, String> {
    let clamped_depth = depth.clamp(1, 20);
    let mnemonic =
        Mnemonic::parse(mnemonic_str.trim()).map_err(|e| format!("无效 BIP39 助记词: {e}"))?;
    let seed = mnemonic.to_seed("");
    derive_btc_addresses_from_seed(&seed, clamped_depth)
}

pub fn derive_btc_addresses_from_seed(
    seed: &[u8; 64],
    depth: u32,
) -> Result<Vec<(String, String)>, String> {
    let clamped_depth = depth.clamp(1, 20);
    let master = Xpriv::new_master(Network::Bitcoin, seed)
        .map_err(|e| format!("BIP32 主密钥派生失败: {e}"))?;

    SECP.with(|secp| {
        BTC_PATHS.with(|paths| {
            let mut results = Vec::with_capacity(3 * clamped_depth as usize);
            let labels = ["m/44'/0'/0'/0", "m/49'/0'/0'/0", "m/84'/0'/0'/0"];
            for (path_idx, path_opt) in paths.iter().enumerate() {
                let Some(path) = path_opt else {
                    continue;
                };
                let parent = master
                    .derive_priv(secp, path)
                    .map_err(|e| format!("BIP32 路径派生失败: {e}"))?;
                for idx in 0..clamped_depth {
                    let child_num = ChildNumber::from_normal_idx(idx)
                        .map_err(|e| format!("无效子索引 {idx}: {e}"))?;
                    let child = parent
                        .derive_priv(secp, &[child_num])
                        .map_err(|e| format!("子密钥派生失败: {e}"))?;
                    let pubkey = child.private_key.public_key(secp);
                    let addr = match path_idx {
                        0 => Address::p2pkh(PublicKey::new(pubkey), Network::Bitcoin).to_string(),
                        1 => Address::p2shwpkh(&CompressedPublicKey(pubkey), Network::Bitcoin)
                            .to_string(),
                        _ => Address::p2wpkh(&CompressedPublicKey(pubkey), Network::Bitcoin)
                            .to_string(),
                    };
                    results.push((format!("{}/{idx}", labels[path_idx]), addr));
                }
            }
            Ok(results)
        })
    })
}

/// 助记词完整转换（完整迁移原版 /api/convert -> path + WIF + HEX + address）
pub fn derive_privkeys_from_mnemonic(
    mnemonic_str: &str,
    depth: u32,
) -> Result<Vec<ConvertDerivedItem>, String> {
    let clamped_depth = depth.clamp(1, 20);
    let mnemonic =
        Mnemonic::parse(mnemonic_str.trim()).map_err(|e| format!("无效 BIP39 助记词: {e}"))?;
    let seed = mnemonic.to_seed("");
    let master = Xpriv::new_master(Network::Bitcoin, &seed)
        .map_err(|e| format!("BIP32 主密钥派生失败: {e}"))?;

    SECP.with(|secp| {
        BTC_PATHS.with(|paths| {
            let mut out = Vec::with_capacity(3 * clamped_depth as usize);
            let labels = ["m/44'/0'/0'/0", "m/49'/0'/0'/0", "m/84'/0'/0'/0"];
            let kinds = ["P2PKH", "P2SH-P2WPKH", "P2WPKH"];
            for (path_idx, path_opt) in paths.iter().enumerate() {
                let Some(path) = path_opt else {
                    continue;
                };
                let parent = master
                    .derive_priv(secp, path)
                    .map_err(|e| format!("BIP32 路径派生失败: {e}"))?;
                for idx in 0..clamped_depth {
                    let child_num = ChildNumber::from_normal_idx(idx)
                        .map_err(|e| format!("无效子索引 {idx}: {e}"))?;
                    let child = parent
                        .derive_priv(secp, &[child_num])
                        .map_err(|e| format!("子密钥派生失败: {e}"))?;
                    let raw_bytes = child.private_key.secret_bytes();
                    let pubkey = child.private_key.public_key(secp);
                    let address = match path_idx {
                        0 => Address::p2pkh(PublicKey::new(pubkey), Network::Bitcoin).to_string(),
                        1 => Address::p2shwpkh(&CompressedPublicKey(pubkey), Network::Bitcoin)
                            .to_string(),
                        _ => Address::p2wpkh(&CompressedPublicKey(pubkey), Network::Bitcoin)
                            .to_string(),
                    };
                    out.push(ConvertDerivedItem {
                        path: format!("{}/{idx}", labels[path_idx]),
                        addr_type: kinds[path_idx].to_string(),
                        privkey_wif: wif_encode(&raw_bytes, true),
                        privkey_hex: hex::encode(raw_bytes),
                        address,
                    });
                }
            }
            Ok(out)
        })
    })
}

/// 原始私钥（HEX / WIF）派生 BTC 地址
pub fn derive_from_private_key(privkey_str: &str) -> Result<Vec<ConvertDerivedItem>, String> {
    let (key_bytes, compressed) = decode_privkey_bytes(privkey_str)?;
    let secret = SecretKey::from_slice(&key_bytes).map_err(|e| format!("无效 secp256k1 私钥: {e}"))?;
    let wif = wif_encode(&key_bytes, compressed);
    let hex_str = hex::encode(key_bytes);

    SECP.with(|secp| {
        let pubkey = SecpPublicKey::from_secret_key(secp, &secret);
        let btc_pub = if compressed {
            PublicKey::new(pubkey)
        } else {
            PublicKey::new_uncompressed(pubkey)
        };
        let p2pkh = Address::p2pkh(btc_pub, Network::Bitcoin).to_string();
        let p2sh = Address::p2shwpkh(&CompressedPublicKey(pubkey), Network::Bitcoin).to_string();
        let p2wpkh = Address::p2wpkh(&CompressedPublicKey(pubkey), Network::Bitcoin).to_string();

        Ok(vec![
            ConvertDerivedItem {
                path: "raw/p2pkh".into(),
                addr_type: "P2PKH (1...)".into(),
                privkey_wif: wif.clone(),
                privkey_hex: hex_str.clone(),
                address: p2pkh,
            },
            ConvertDerivedItem {
                path: "raw/p2sh-p2wpkh".into(),
                addr_type: "P2SH-P2WPKH (3...)".into(),
                privkey_wif: wif.clone(),
                privkey_hex: hex_str.clone(),
                address: p2sh,
            },
            ConvertDerivedItem {
                path: "raw/p2wpkh".into(),
                addr_type: "P2WPKH (bc1q...)".into(),
                privkey_wif: wif,
                privkey_hex: hex_str,
                address: p2wpkh,
            },
        ])
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derives_real_bip39_and_privkey_addresses() {
        let mnemonic = Mnemonic::from_entropy(&[0x42u8; 16]).unwrap().to_string();
        assert_eq!(detect_line_type(&mnemonic), LineType::Mnemonic);

        let addrs = derive_btc_addresses(&mnemonic, 3).unwrap();
        assert_eq!(addrs.len(), 9);
        assert!(addrs[0].1.starts_with('1'));
        assert!(addrs[3].1.starts_with('3'));
        assert!(addrs[6].1.starts_with("bc1q"));

        let converted = derive_privkeys_from_mnemonic(&mnemonic, 2).unwrap();
        assert_eq!(converted.len(), 6);
        let first = &converted[0];
        let from_wif = derive_from_private_key(&first.privkey_wif).unwrap();
        assert_eq!(from_wif[0].address, first.address);

        let from_hex = derive_from_private_key(&first.privkey_hex).unwrap();
        assert_eq!(from_hex[0].address, first.address);
    }
}
