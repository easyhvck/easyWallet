//! UTXO 地址集加载与碰撞引擎（完整迁移原版 BinaryFuse8 + 零误报精确校验）：
//! - 自动探测 utxo_addresses.set（环境变量 / 外置数据目录 / 只读 backup/legacy_code/humanaction/addr/）
//! - 异步后台加载（spawn_blocking），绝不阻塞宿主主启动与 HTTP 响应
//! - 采用 SipHash13 + BinaryFuse8 高速预筛 + 紧凑 hash160 / 地址精确二次确认

use bitcoin::Address;
use easywallet_local_shared::UtxoStatusResp;
use siphasher::sip::SipHasher13;
use std::collections::HashSet;
use std::fs::File;
use std::hash::Hasher;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::{Arc, RwLock};
use std::time::Instant;
use xorf::{BinaryFuse8, Filter};

pub struct UtxoIndex {
    filter: BinaryFuse8,
    /// 对于 P2PKH(1...) / P2SH(3...) / P2WPKH(bc1q...) 紧凑存储 20 字节 hash160（比 String 省 60%+ 内存）
    h160_exact: HashSet<[u8; 20]>,
    /// 其它格式（如 bc1p Taproot）保留原始字符串精确校验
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
}

#[derive(Clone)]
pub struct UtxoEngine {
    path: Arc<RwLock<Option<PathBuf>>>,
    state: Arc<RwLock<UtxoLoadState>>,
    index: Arc<RwLock<Option<Arc<UtxoIndex>>>>,
}

struct UtxoLoadState {
    status: String,
    loaded_count: u64,
    file_size_bytes: u64,
    elapsed_ms: u64,
    error: Option<String>,
}

impl UtxoEngine {
    pub fn new(project_root: &Path, secrets_dir: &Path) -> Self {
        let found = discover_utxo_file(project_root, secrets_dir);
        let (status, file_size) = match &found {
            Some(p) => {
                let sz = std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
                ("idle".to_string(), sz)
            }
            None => ("missing".to_string(), 0),
        };
        Self {
            path: Arc::new(RwLock::new(found)),
            state: Arc::new(RwLock::new(UtxoLoadState {
                status,
                loaded_count: 0,
                file_size_bytes: file_size,
                elapsed_ms: 0,
                error: None,
            })),
            index: Arc::new(RwLock::new(None)),
        }
    }

    pub fn snapshot(&self) -> UtxoStatusResp {
        let p = self
            .path
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        let st = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        UtxoStatusResp {
            status: st.status.clone(),
            path: p,
            loaded_count: st.loaded_count,
            file_size_bytes: st.file_size_bytes,
            elapsed_ms: st.elapsed_ms,
            error: st.error.clone(),
        }
    }

    pub fn current_index(&self) -> Option<Arc<UtxoIndex>> {
        self.index
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub fn loaded_count(&self) -> u64 {
        self.state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .loaded_count
    }

    /// 启动异步后台加载（幂等：已在加载中或已就绪且非强制重载时直接返回）
    pub fn trigger_load(&self, force_reload: bool) -> Result<String, String> {
        let target = self
            .path
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
            .ok_or_else(|| {
                "未找到 utxo_addresses.set（请设置 EASYWALLET_UTXO_FILE 或放置于 backup/legacy_code/humanaction/addr/）".to_string()
            })?;

        {
            let mut st = self
                .state
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if st.status == "loading" {
                return Ok("UTXO 地址集正在后台加载中".into());
            }
            if st.status == "ready" && !force_reload {
                return Ok(format!("UTXO 地址集已就绪（{} 条地址）", st.loaded_count));
            }
            st.status = "loading".into();
            st.error = None;
            st.file_size_bytes = std::fs::metadata(&target).map(|m| m.len()).unwrap_or(0);
        }

        let engine = self.clone();
        tokio::spawn(async move {
            let res = tokio::task::spawn_blocking(move || load_utxo_index(&target)).await;
            match res {
                Ok(Ok((idx, elapsed_ms))) => {
                    let cnt = idx.count as u64;
                    *engine
                        .index
                        .write()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Arc::new(idx));
                    let mut st = engine
                        .state
                        .write()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    st.status = "ready".into();
                    st.loaded_count = cnt;
                    st.elapsed_ms = elapsed_ms;
                    st.error = None;
                }
                Ok(Err(e)) => {
                    let mut st = engine
                        .state
                        .write()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    st.status = "error".into();
                    st.error = Some(e);
                }
                Err(e) => {
                    let mut st = engine
                        .state
                        .write()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    st.status = "error".into();
                    st.error = Some(format!("UTXO 加载线程异常: {e}"));
                }
            }
        });
        Ok("已开始后台加载 utxo_addresses.set，请稍候查看状态".into())
    }
}

pub fn discover_utxo_file(project_root: &Path, secrets_dir: &Path) -> Option<PathBuf> {
    if let Ok(env_path) = std::env::var("EASYWALLET_UTXO_FILE") {
        let p = PathBuf::from(env_path.trim());
        if p.is_file() {
            return Some(p);
        }
    }
    let candidates = [
        secrets_dir.join("utxo_addresses.set"),
        project_root.join("backup/legacy_code/humanaction/addr/utxo_addresses.set"),
        project_root.join("humanaction/addr/utxo_addresses.set"),
    ];
    candidates.into_iter().find(|p| p.is_file())
}

#[inline]
pub fn addr_to_hash(addr: &str) -> u64 {
    let mut hasher = SipHasher13::new_with_keys(0x0B7C_5CA4, 0x00F1_17E3);
    hasher.write(addr.as_bytes());
    hasher.finish()
}

pub fn decode_address_to_h160(addr: &str) -> Option<[u8; 20]> {
    if addr.starts_with('1') || addr.starts_with('3') {
        let decoded = bs58::decode(addr).into_vec().ok()?;
        if decoded.len() == 25 {
            let mut h = [0u8; 20];
            h.copy_from_slice(&decoded[1..21]);
            return Some(h);
        }
        return None;
    }
    if addr.starts_with("bc1q") && addr.len() == 42 {
        let parsed = Address::from_str(addr).ok()?.assume_checked();
        let script = parsed.script_pubkey();
        let bytes = script.as_bytes();
        if bytes.len() == 22 && bytes[0] == 0x00 && bytes[1] == 0x14 {
            let mut h = [0u8; 20];
            h.copy_from_slice(&bytes[2..22]);
            return Some(h);
        }
    }
    None
}

pub fn load_utxo_index(path: &Path) -> Result<(UtxoIndex, u64), String> {
    let start = Instant::now();
    let file = File::open(path).map_err(|e| format!("打开 UTXO 地址集失败: {e}"))?;
    let reader = BufReader::with_capacity(8 * 1024 * 1024, file);

    let mut hashes: Vec<u64> = Vec::with_capacity(1_000_000);
    let mut h160_exact: HashSet<[u8; 20]> = HashSet::new();
    let mut other_exact: HashSet<String> = HashSet::new();

    for line_res in reader.lines() {
        let line = line_res.map_err(|e| format!("读取 UTXO 文件失败: {e}"))?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        hashes.push(addr_to_hash(trimmed));
        if let Some(h160) = decode_address_to_h160(trimmed) {
            h160_exact.insert(h160);
        } else {
            other_exact.insert(trimmed.to_string());
        }
    }

    let count = hashes.len();
    if count == 0 {
        return Err("UTXO 地址集文件为空".into());
    }
    let filter = BinaryFuse8::try_from(&hashes)
        .map_err(|e| format!("构建 BinaryFuse8 过滤器失败: {e}"))?;
    let elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(0);
    Ok((
        UtxoIndex {
            filter,
            h160_exact,
            other_exact,
            count,
        },
        elapsed_ms,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn builds_binary_fuse8_and_matches_exact() {
        let tmp = std::env::temp_dir().join(format!(
            "easywallet_utxo_test_{}.set",
            std::process::id()
        ));
        {
            let mut f = File::create(&tmp).unwrap();
            writeln!(f, "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa").unwrap();
            writeln!(f, "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4").unwrap();
        }
        let (idx, _) = load_utxo_index(&tmp).unwrap();
        let _ = std::fs::remove_file(&tmp);

        assert_eq!(idx.count, 2);
        assert!(idx.contains("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"));
        assert!(idx.contains("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"));
        assert!(!idx.contains("1BoatSLRHtKNngkdXEeobR76b53LETtpyT"));
    }
}
