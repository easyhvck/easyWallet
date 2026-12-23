//! 纯计算节点 BTC BIP39/BIP32/secp256k1 真实密码学派生模块。

use bip39::Mnemonic;
use bitcoin::bip32::{ChildNumber, DerivationPath, Xpriv};
use bitcoin::secp256k1::{All, Secp256k1, SecretKey};
use bitcoin::{Address, CompressedPublicKey, Network, PublicKey};
use sha2::{Digest, Sha256};
use std::str::FromStr;

thread_local! {
    static SECP: Secp256k1<All> = Secp256k1::new();
    static BTC_PATHS: [Option<DerivationPath>; 3] = [
        DerivationPath::from_str("m/44'/0'/0'/0").ok(),
        DerivationPath::from_str("m/49'/0'/0'/0").ok(),
        DerivationPath::from_str("m/84'/0'/0'/0").ok(),
    ];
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

pub fn derive_btc_addresses(mnemonic_str: &str, depth: u32) -> Result<Vec<(String, String)>, String> {
    let clamped_depth = depth.clamp(1, 20);
    let mnemonic =
        Mnemonic::parse(mnemonic_str.trim()).map_err(|e| format!("无效 BIP39 助记词: {e}"))?;
    let seed = mnemonic.to_seed("");
    let master = Xpriv::new_master(Network::Bitcoin, &seed)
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

pub fn derive_from_private_key(raw: &str) -> Result<Vec<(String, String)>, String> {
    let (key_bytes, compressed) = decode_privkey_bytes(raw)?;
    let sk = SecretKey::from_slice(&key_bytes).map_err(|e| format!("无效 secp256k1 私钥: {e}"))?;
    SECP.with(|secp| {
        let pk = sk.public_key(secp);
        let cpk = CompressedPublicKey(pk);
        let p2pkh_pk = if compressed {
            PublicKey::new(pk)
        } else {
            PublicKey::new_uncompressed(pk)
        };
        Ok(vec![
            (
                "P2PKH".to_string(),
                Address::p2pkh(p2pkh_pk, Network::Bitcoin).to_string(),
            ),
            (
                "P2SH-P2WPKH".to_string(),
                Address::p2shwpkh(&cpk, Network::Bitcoin).to_string(),
            ),
            (
                "P2WPKH".to_string(),
                Address::p2wpkh(&cpk, Network::Bitcoin).to_string(),
            ),
        ])
    })
}

/// 生成运行期合成熵样本用于启动基准测速（不在源码内写入任何助记词字面量）。
pub fn synth_benchmark_mnemonics(count: usize) -> Vec<String> {
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let mut entropy = [0u8; 16];
        let tag = (i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15).to_le_bytes();
        entropy[..8].copy_from_slice(&tag);
        entropy[8..].copy_from_slice(&(i as u64).to_be_bytes());
        if let Ok(m) = Mnemonic::from_entropy(&entropy) {
            out.push(m.to_string());
        }
    }
    out
}

/// 生成 24 词（>128 字节）合成助记词用于 GPU 启动自检，覆盖 HMAC-SHA512 长密钥分支。
pub fn synth_benchmark_mnemonics_24(count: usize) -> Vec<String> {
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let mut entropy = [0u8; 32];
        let t0 = (i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15).to_le_bytes();
        let t1 = (i as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9).to_le_bytes();
        entropy[0..8].copy_from_slice(&t0);
        entropy[8..16].copy_from_slice(&t1);
        entropy[16..24].copy_from_slice(&(i as u64).to_be_bytes());
        entropy[24..32].copy_from_slice(&(!i as u64).to_le_bytes());
        if let Ok(m) = Mnemonic::from_entropy(&entropy) {
            out.push(m.to_string());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derives_addresses_from_synthetic_entropy_and_hex_privkey() {
        let samples = synth_benchmark_mnemonics(2);
        assert_eq!(samples.len(), 2);
        let addrs = derive_btc_addresses(&samples[0], 3).unwrap();
        assert_eq!(addrs.len(), 9);
        let hex_key = "0000000000000000000000000000000000000000000000000000000000000001";
        let pk_addrs = derive_from_private_key(hex_key).unwrap();
        assert_eq!(pk_addrs.len(), 3);
        assert!(pk_addrs[0].1.starts_with('1'));
    }
}
