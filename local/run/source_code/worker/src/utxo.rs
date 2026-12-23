//! 计算节点本地 UTXO 地址集过滤器（CPU SipHasher13 + GPU BinaryFuse16 + 紧凑 Hash160 精确校验）。

use bitcoin::Address;
use rayon::prelude::*;
use siphasher::sip::SipHasher13;
use std::collections::HashSet;
use std::fs::File;
use std::hash::Hasher;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::str::FromStr;
use std::time::Instant;
use xorf::{BinaryFuse16, BinaryFuse8, DmaSerializable, Filter};

pub struct GpuFuse16Data<'a> {
    pub seed: u64,
    pub segment_length: u32,
    pub segment_length_mask: u32,
    pub segment_count_length: u32,
    pub fingerprints_bytes: &'a [u8],
}

pub struct UtxoIndex {
    filter: BinaryFuse8,
    h160_filter: Option<BinaryFuse16>,
    h160_exact: HashSet<[u8; 20]>,
    other_exact: HashSet<String>,
    pub count: usize,
}

impl UtxoIndex {
    pub fn contains(&self, addr: &str) -> bool {
        let h = addr_to_hash(addr);
        if !self.filter.contains(&h) {
            return false;
        }
        if let Some(h160) = decode_address_to_h160(addr) {
            self.h160_exact.contains(&h160)
        } else {
            self.other_exact.contains(addr)
        }
    }

    pub fn gpu_fuse16(&self) -> Option<GpuFuse16Data<'_>> {
        let f = self.h160_filter.as_ref()?;
        let mut desc = [0u8; 20];
        f.dma_copy_descriptor_to(&mut desc);
        let seed = u64::from_le_bytes([
            desc[0], desc[1], desc[2], desc[3], desc[4], desc[5], desc[6], desc[7],
        ]);
        let segment_length = u32::from_le_bytes([desc[8], desc[9], desc[10], desc[11]]);
        let segment_length_mask = u32::from_le_bytes([desc[12], desc[13], desc[14], desc[15]]);
        let segment_count_length = u32::from_le_bytes([desc[16], desc[17], desc[18], desc[19]]);
        let fingerprints_bytes = f.dma_fingerprints();
        Some(GpuFuse16Data {
            seed,
            segment_length,
            segment_length_mask,
            segment_count_length,
            fingerprints_bytes,
        })
    }
}

#[inline]
pub fn h160_to_u64_le(h160: &[u8; 20]) -> u64 {
    u64::from_le_bytes([
        h160[0], h160[1], h160[2], h160[3], h160[4], h160[5], h160[6], h160[7],
    ])
}

pub fn load_utxo_index(path: &Path) -> Result<(UtxoIndex, u64), String> {
    let started = Instant::now();
    let file =
        File::open(path).map_err(|e| format!("打开 UTXO 文件失败 ({}): {e}", path.display()))?;
    let est_rows = file
        .metadata()
        .map(|m| usize::try_from(m.len() / 42).unwrap_or(0))
        .unwrap_or(0)
        .min(80_000_000);
    let mut reader = BufReader::with_capacity(8 * 1024 * 1024, file);

    let mut hashes: Vec<u64> = Vec::with_capacity(est_rows);
    let mut h160_exact: HashSet<[u8; 20]> = HashSet::with_capacity(est_rows);
    let mut other_exact: HashSet<String> = HashSet::new();
    let mut count = 0usize;

    const CHUNK_LINES: usize = 65_536;
    let mut chunk: Vec<String> = Vec::with_capacity(CHUNK_LINES);
    let mut line_buf = String::with_capacity(128);

    loop {
        chunk.clear();
        for _ in 0..CHUNK_LINES {
            line_buf.clear();
            match reader.read_line(&mut line_buf) {
                Ok(0) => break,
                Ok(_) => {
                    let trimmed = line_buf.trim();
                    if trimmed.is_empty() || trimmed.starts_with('#') {
                        continue;
                    }
                    let addr = trimmed.split_whitespace().next().unwrap_or(trimmed);
                    if addr.len() >= 20 && addr.len() <= 100 {
                        chunk.push(addr.to_string());
                    }
                }
                Err(_) => break,
            }
        }
        if chunk.is_empty() {
            break;
        }

        let decoded: Vec<(u64, Option<[u8; 20]>, Option<String>)> = chunk
            .par_iter()
            .map(|addr| {
                let h = addr_to_hash(addr);
                if let Some(h160) = decode_address_to_h160_fast(addr) {
                    (h, Some(h160), None)
                } else {
                    (h, None, Some(addr.clone()))
                }
            })
            .collect();

        for (h, h160_opt, other_opt) in decoded {
            hashes.push(h);
            if let Some(h160) = h160_opt {
                h160_exact.insert(h160);
            } else if let Some(other) = other_opt {
                other_exact.insert(other);
            }
            count += 1;
        }
    }

    if hashes.is_empty() {
        return Err(format!("UTXO 地址文件为空: {}", path.display()));
    }
    hashes.par_sort_unstable();
    hashes.dedup();
    let filter = BinaryFuse8::try_from(&hashes)
        .map_err(|e| format!("构建 BinaryFuse8 过滤器失败: {e}"))?;
    drop(hashes);

    let h160_filter = if !h160_exact.is_empty() {
        let mut h160_keys: Vec<u64> = h160_exact.iter().map(h160_to_u64_le).collect();
        h160_keys.par_sort_unstable();
        h160_keys.dedup();
        let f16 = BinaryFuse16::try_from(&h160_keys)
            .map_err(|e| format!("构建 GPU BinaryFuse16 过滤器失败: {e}"))?;
        Some(f16)
    } else {
        None
    };

    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(0);
    Ok((
        UtxoIndex {
            filter,
            h160_filter,
            h160_exact,
            other_exact,
            count,
        },
        elapsed_ms,
    ))
}

fn addr_to_hash(addr: &str) -> u64 {
    let mut hasher = SipHasher13::new_with_keys(0x0706_0504_0302_0100, 0x0F0E_0D0C_0B0A_0908);
    hasher.write(addr.as_bytes());
    hasher.finish()
}

/// Fast path for verified UTXO dump lines: decodes P2PKH (`1...`) / P2SH (`3...`) via Base58
/// without redundant double-SHA256 checksum overhead; falls back to full `Address::from_str`
/// for Bech32 (`bc1q...`) and any non-standard encodings.
fn decode_address_to_h160_fast(addr: &str) -> Option<[u8; 20]> {
    let first = addr.as_bytes().first().copied()?;
    if first == b'1' || first == b'3' {
        let mut raw = [0u8; 32];
        if let Ok(n) = bs58::decode(addr).onto(&mut raw) {
            if n == 25 && (raw[0] == 0x00 || raw[0] == 0x05) {
                let mut out = [0u8; 20];
                out.copy_from_slice(&raw[1..21]);
                return Some(out);
            }
        }
    }
    decode_address_to_h160(addr)
}

pub fn decode_address_to_h160(addr: &str) -> Option<[u8; 20]> {
    let parsed = Address::from_str(addr).ok()?.assume_checked();
    let script = parsed.script_pubkey();
    let bytes = script.as_bytes();
    if bytes.len() == 25 && bytes[0] == 0x76 && bytes[1] == 0xA9 && bytes[2] == 0x14 {
        let mut out = [0u8; 20];
        out.copy_from_slice(&bytes[3..23]);
        return Some(out);
    }
    if bytes.len() == 23 && bytes[0] == 0xA9 && bytes[1] == 0x14 && bytes[22] == 0x87 {
        let mut out = [0u8; 20];
        out.copy_from_slice(&bytes[2..22]);
        return Some(out);
    }
    if bytes.len() == 22 && bytes[0] == 0x00 && bytes[1] == 0x14 {
        let mut out = [0u8; 20];
        out.copy_from_slice(&bytes[2..22]);
        return Some(out);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::derive::derive_from_private_key;

    #[test]
    fn fast_decoder_matches_full_address_decoder_and_fuse16_dma() {
        let hex_key = "0000000000000000000000000000000000000000000000000000000000000001";
        let addrs = derive_from_private_key(hex_key).unwrap();
        let mut keys = Vec::new();
        for (_label, addr) in &addrs {
            let full = decode_address_to_h160(addr);
            let fast = decode_address_to_h160_fast(addr);
            assert_eq!(full, fast, "mismatch for {addr}");
            let h160 = full.unwrap();
            keys.push(h160_to_u64_le(&h160));
        }
        keys.sort_unstable();
        keys.dedup();
        let f16 = BinaryFuse16::try_from(&keys).unwrap();
        let mut desc = [0u8; 20];
        f16.dma_copy_descriptor_to(&mut desc);
        let seed = u64::from_le_bytes(desc[0..8].try_into().unwrap());
        let seg_len = u32::from_le_bytes(desc[8..12].try_into().unwrap());
        let seg_mask = u32::from_le_bytes(desc[12..16].try_into().unwrap());
        let seg_cnt_len = u32::from_le_bytes(desc[16..20].try_into().unwrap());
        let fp_bytes = f16.dma_fingerprints();
        let fp_u16: Vec<u16> = fp_bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();

        // Replicate GPU fuse16_contains formula in pure Rust to verify exact bit-for-bit parity.
        for &key in &keys {
            let mut h = key.wrapping_add(seed);
            h ^= h >> 33;
            h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
            h ^= h >> 33;
            h = h.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
            h ^= h >> 33;
            let mut f = u16::try_from((h ^ (h >> 32)) & 0xFFFF).unwrap();
            let h0 = u32::try_from((u128::from(h) * u128::from(seg_cnt_len)) >> 64).unwrap();
            let mut h1 = h0 + seg_len;
            let mut h2 = h1 + seg_len;
            h1 ^= u32::try_from((h >> 18) & 0xFFFF_FFFF).unwrap() & seg_mask;
            h2 ^= u32::try_from(h & 0xFFFF_FFFF).unwrap() & seg_mask;
            f ^= fp_u16[h0 as usize] ^ fp_u16[h1 as usize] ^ fp_u16[h2 as usize];
            assert_eq!(f, 0, "GPU BinaryFuse16 formula must match xorf 0.12");
        }
    }
}
