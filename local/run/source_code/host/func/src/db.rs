use crate::egress::BUILTIN_EGRESS_DOMAINS;
use chrono::Utc;
use easywallet_local_shared::{
    BenchmarkRecord, ClusterOverview, EgressDomainItem, HitRecordItem, PocItem, ScannerNodeItem,
};
use std::path::Path;
use std::sync::Arc;
use tokio::sync::Mutex;
use turso::{params, Builder, Connection, Database, Row, Rows};

/// 消费单行查询结果并耗尽剩余游标，确保 Turso VDBE 执行到 Halt 释放 WAL 读事务锁。
pub(crate) async fn next_one_and_drain(mut rows: Rows) -> Result<Option<Row>, String> {
    let first = rows.next().await.map_err(|e| e.to_string())?;
    if first.is_some() {
        while let Ok(Some(_)) = rows.next().await {}
    }
    Ok(first)
}

/// 耗尽 PRAGMA 或查询结果集，确保 Turso 释放 WAL 读事务锁。
pub(crate) async fn drain_rows(mut rows: Rows) -> Result<(), String> {
    while rows.next().await.map_err(|e| e.to_string())?.is_some() {}
    Ok(())
}

#[derive(Debug, Clone, Default)]
pub struct PocProgressRow {
    pub current_index: i64,
    pub batch_num: i64,
    pub total_generated: i64,
    pub total_space: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone)]
pub struct VaultMetaRow {
    pub salt: Vec<u8>,
    pub kdf_m: u32,
    pub kdf_t: u32,
    pub kdf_p: u32,
    pub wrapped_dek: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct HitSecretRow {
    pub item: HitRecordItem,
    pub enc_source: String,
}

fn now_ts() -> i64 {
    Utc::now().timestamp()
}

fn req_str(row: &Row, idx: usize) -> String {
    row.get::<String>(idx).unwrap_or_default()
}

fn req_i64(row: &Row, idx: usize) -> i64 {
    row.get::<i64>(idx).unwrap_or(0)
}

fn req_f64(row: &Row, idx: usize) -> f64 {
    row.get::<f64>(idx).unwrap_or(0.0)
}

fn req_blob(row: &Row, idx: usize) -> Vec<u8> {
    row.get::<Vec<u8>>(idx).unwrap_or_default()
}

#[derive(Clone)]
pub struct HostDb {
    _db: Database,
    pub(crate) conn: Arc<Mutex<Connection>>,
}

impl HostDb {
    pub async fn open(db_path: &Path) -> Result<Self, String> {
        let path_str = db_path.to_string_lossy().to_string();
        let db = Builder::new_local(&path_str)
            .build()
            .await
            .map_err(|e| format!("打开 Turso 数据库失败: {e}"))?;
        let conn = db
            .connect()
            .map_err(|e| format!("连接 Turso 数据库失败: {e}"))?;

        for pragma in [
            "PRAGMA journal_mode = WAL;",
            "PRAGMA synchronous = NORMAL;",
            "PRAGMA busy_timeout = 5000;",
            "PRAGMA foreign_keys = ON;",
        ] {
            let rows = conn
                .query(pragma, ())
                .await
                .map_err(|e| format!("初始化 {pragma} 失败: {e}"))?;
            drain_rows(rows)
                .await
                .map_err(|e| format!("读取 {pragma} 结果失败: {e}"))?;
        }

        let instance = Self {
            _db: db,
            conn: Arc::new(Mutex::new(conn)),
        };
        instance.migrate().await?;
        Ok(instance)
    }

    pub async fn checkpoint_passive(&self) {
        let conn = self.conn.lock().await;
        match conn.query("PRAGMA wal_checkpoint(PASSIVE);", ()).await {
            Ok(rows) => {
                if let Err(e) = drain_rows(rows).await {
                    eprintln!("! [local-host] WAL PASSIVE checkpoint 读取失败: {e}");
                }
            }
            Err(e) => eprintln!("! [local-host] WAL PASSIVE checkpoint 执行失败: {e}"),
        }
    }

    async fn schema_version(&self) -> i64 {
        let conn = self.conn.lock().await;
        if let Ok(rows) = conn
            .query("SELECT COALESCE(MAX(version), 0) FROM schema_migrations", ())
            .await
        {
            if let Ok(Some(row)) = next_one_and_drain(rows).await {
                return req_i64(&row, 0);
            }
        }
        0
    }

    async fn migrate(&self) -> Result<(), String> {
        self.conn
            .lock()
            .await
            .execute(
                "CREATE TABLE IF NOT EXISTS schema_migrations (
                    version INTEGER PRIMARY KEY,
                    name TEXT NOT NULL,
                    applied_at INTEGER NOT NULL
                )",
                (),
            )
            .await
            .map_err(|e| format!("创建 schema_migrations 失败: {e}"))?;

        if self.schema_version().await < 1 {
            let ddl = [
                "CREATE TABLE IF NOT EXISTS vault_meta (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    salt BLOB NOT NULL,
                    kdf_m INTEGER NOT NULL,
                    kdf_t INTEGER NOT NULL,
                    kdf_p INTEGER NOT NULL,
                    wrapped_dek BLOB NOT NULL,
                    updated_at INTEGER NOT NULL
                )",
                "CREATE TABLE IF NOT EXISTS wallets (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    label TEXT NOT NULL,
                    wallet_kind TEXT NOT NULL,
                    primary_chain TEXT NOT NULL,
                    primary_address TEXT NOT NULL,
                    enc_secret TEXT NOT NULL DEFAULT '',
                    secret_masked TEXT NOT NULL DEFAULT '',
                    derivation_json TEXT NOT NULL DEFAULT '[]',
                    notes TEXT NOT NULL DEFAULT '',
                    created_at INTEGER NOT NULL
                )",
                "CREATE TABLE IF NOT EXISTS tx_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    wallet_id INTEGER NOT NULL,
                    chain TEXT NOT NULL,
                    from_addr TEXT NOT NULL,
                    to_addr TEXT NOT NULL,
                    amount TEXT NOT NULL,
                    fee TEXT NOT NULL DEFAULT '',
                    memo TEXT NOT NULL DEFAULT '',
                    sig_digest TEXT NOT NULL,
                    tx_hash TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at INTEGER NOT NULL
                )",
                "CREATE TABLE IF NOT EXISTS address_book (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    label TEXT NOT NULL,
                    chain TEXT NOT NULL,
                    address TEXT NOT NULL,
                    tag TEXT NOT NULL DEFAULT '',
                    notes TEXT NOT NULL DEFAULT '',
                    created_at INTEGER NOT NULL
                )",
                "CREATE TABLE IF NOT EXISTS pocs (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    vendor TEXT NOT NULL,
                    output_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    effective_entropy TEXT NOT NULL,
                    speed_hint TEXT NOT NULL,
                    coverage_range TEXT NOT NULL,
                    running INTEGER NOT NULL DEFAULT 0,
                    progress_pct REAL NOT NULL DEFAULT 0.0,
                    generated_count INTEGER NOT NULL DEFAULT 0
                )",
                "CREATE TABLE IF NOT EXISTS scanner_state (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    dispatch_enabled INTEGER NOT NULL DEFAULT 0,
                    queue_limit INTEGER NOT NULL DEFAULT 200,
                    node_limit INTEGER NOT NULL DEFAULT 64
                )",
                "CREATE TABLE IF NOT EXISTS scanner_nodes (
                    node_id TEXT PRIMARY KEY,
                    hostname TEXT NOT NULL,
                    gpu_name TEXT NOT NULL,
                    compute_mode TEXT NOT NULL DEFAULT 'cpu',
                    enabled INTEGER NOT NULL DEFAULT 0,
                    speed REAL NOT NULL DEFAULT 0.0,
                    total_scanned INTEGER NOT NULL DEFAULT 0,
                    total_hits INTEGER NOT NULL DEFAULT 0,
                    status TEXT NOT NULL DEFAULT 'online',
                    updated_at INTEGER NOT NULL
                )",
                "CREATE TABLE IF NOT EXISTS hit_records (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    poc_id TEXT NOT NULL,
                    chain TEXT NOT NULL,
                    address TEXT NOT NULL,
                    enc_source TEXT NOT NULL,
                    masked_source TEXT NOT NULL,
                    discovered_at INTEGER NOT NULL
                )",
                "CREATE TABLE IF NOT EXISTS benchmarks (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    node_id TEXT NOT NULL,
                    input_type TEXT NOT NULL,
                    address_preview TEXT NOT NULL,
                    matched INTEGER NOT NULL DEFAULT 0,
                    duration_ms INTEGER NOT NULL DEFAULT 0,
                    created_at INTEGER NOT NULL
                )",
                "CREATE TABLE IF NOT EXISTS rpc_nodes (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    chain TEXT NOT NULL,
                    name TEXT NOT NULL,
                    endpoint_url TEXT NOT NULL,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    is_builtin INTEGER NOT NULL DEFAULT 0
                )",
                "CREATE TABLE IF NOT EXISTS egress_domains (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    domain TEXT NOT NULL UNIQUE,
                    note TEXT NOT NULL DEFAULT '',
                    created_at INTEGER NOT NULL
                )",
                "CREATE TABLE IF NOT EXISTS audit_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_type TEXT NOT NULL,
                    detail TEXT NOT NULL,
                    created_at INTEGER NOT NULL
                )",
            ];
            for sql in ddl {
                self.conn
                    .lock()
                    .await
                    .execute(sql, ())
                    .await
                    .map_err(|e| format!("初始化表结构失败: {e}"))?;
            }

            self.conn
                .lock()
                .await
                .execute(
                    "INSERT OR IGNORE INTO scanner_state (id, dispatch_enabled, queue_limit, node_limit) VALUES (1, 0, 200, 64)",
                    (),
                )
                .await
                .map_err(|e| format!("初始化 scanner_state 失败: {e}"))?;

            self.seed_defaults().await?;

            self.conn
                .lock()
                .await
                .execute(
                    "INSERT INTO schema_migrations (version, name, applied_at) VALUES (1, 'init_easywallet_v1', ?1)",
                    params![now_ts()],
                )
                .await
                .map_err(|e| format!("写入迁移版本失败: {e}"))?;
        }

        if self.schema_version().await < 2 {
            let v2_ddl = [
                "CREATE TABLE IF NOT EXISTS poc_progress_v2 (
                    poc_id TEXT PRIMARY KEY,
                    current_index INTEGER NOT NULL DEFAULT 0,
                    batch_num INTEGER NOT NULL DEFAULT 0,
                    total_generated INTEGER NOT NULL DEFAULT 0,
                    total_space INTEGER NOT NULL DEFAULT 0,
                    updated_at INTEGER NOT NULL
                )",
                "CREATE TABLE IF NOT EXISTS poc_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    poc_id TEXT NOT NULL,
                    line TEXT NOT NULL,
                    created_at INTEGER NOT NULL
                )",
                "CREATE TABLE IF NOT EXISTS task_log (
                    task_id TEXT PRIMARY KEY,
                    poc_id TEXT NOT NULL,
                    node_id TEXT NOT NULL,
                    task_type TEXT NOT NULL DEFAULT 'mnemonic',
                    scanned_count INTEGER NOT NULL DEFAULT 0,
                    hit_count INTEGER NOT NULL DEFAULT 0,
                    completed_at INTEGER NOT NULL
                )",
                "CREATE TABLE IF NOT EXISTS upload_configs (
                    file_key TEXT PRIMARY KEY,
                    enabled INTEGER NOT NULL DEFAULT 0,
                    target_url TEXT NOT NULL DEFAULT '',
                    token TEXT NOT NULL DEFAULT '',
                    interval_secs INTEGER NOT NULL DEFAULT 300,
                    updated_at INTEGER NOT NULL
                )",
                "CREATE TABLE IF NOT EXISTS hit_nodes (
                    hit_id INTEGER PRIMARY KEY,
                    node_id TEXT NOT NULL DEFAULT ''
                )",
            ];
            let conn = self.conn.lock().await;
            for sql in v2_ddl {
                conn.execute(sql, ())
                    .await
                    .map_err(|e| format!("执行 v2 表迁移失败: {e}"))?;
            }
            conn.execute(
                "INSERT OR IGNORE INTO upload_configs (file_key, enabled, target_url, token, interval_secs, updated_at)
                 VALUES (?1, 0, '', '', 300, ?2)",
                params!["tuomin_all.json", now_ts()],
            )
            .await
            .map_err(|e| format!("初始化默认 upload_configs 失败: {e}"))?;
            conn.execute(
                "INSERT INTO schema_migrations (version, name, applied_at) VALUES (2, 'scanner_full_migration_v2', ?1)",
                params![now_ts()],
            )
            .await
            .map_err(|e| format!("写入 v2 迁移版本失败: {e}"))?;
        }
        let _ = self
            .conn
            .lock()
            .await
            .execute(
                "UPDATE upload_configs SET enabled = 0 WHERE file_key = 'all.json' AND enabled != 0",
                (),
            )
            .await;
        Ok(())
    }

    async fn seed_defaults(&self) -> Result<(), String> {
        let default_pocs = [
            ("dice_no_floor", "Coldcard 骰子路径无熵下限", "Coinkite", "mnemonic", "defense-in-depth failure", "2.585N bit", "~50,000/s", "2017 ~ present"),
            ("yasmarang_bypass", "Coldcard TRNG 错链 Yasmarang", "Coinkite", "mnemonic", "critical (~594 BTC)", "32 bit", "~40,000/s", "2019 ~ 2020"),
            ("tw_wasm_mt19937", "TrustWallet WASM MT19937 弱种子 (CVE-2023-31290)", "Trust Wallet", "mnemonic", "critical (32 bit)", "32 bit", "~8,000/s", "2022-11 ~ 2023-04"),
            ("tw_ios_minstd", "TrustWallet iOS minstd_rand0 LCG (CVE-2024-23660)", "Trust Wallet", "mnemonic", "critical (31 bit)", "31 bit", "~40,000/s", "2018-03 ~ 2018-12"),
            ("ill_bloom", "CryptoJS MWC PRNG (CVE-2026-71851)", "CryptoJS", "mnemonic", "critical (39-40 bit)", "~39 bit", "~8,000/s", "2012 ~ 2023"),
            ("mt19937_time_seed", "Python random.seed(time) 通用弱种子", "CPython", "privkey", "critical (27.7 bit)", "27.7 bit", "~50,000/s", "2009 ~ 2015"),
            ("milksad_bx_seed", "Libbitcoin bx seed MT19937 (Milk Sad CVE-2023-39910)", "Libbitcoin", "mnemonic", "critical (32 bit)", "32 bit", "~30,000/s", "2017 ~ 2023"),
            ("chosen_one", "天选之子 (2^256 全空间随机采样基准)", "BIP-39", "mnemonic", "none (unbreakable)", "256 bit", "~50,000/s", "all time"),
        ];
        let conn = self.conn.lock().await;
        for (id, name, vendor, out_t, sev, ent, spd, cov) in default_pocs {
            conn.execute(
                "INSERT OR IGNORE INTO pocs (id, name, vendor, output_type, severity, effective_entropy, speed_hint, coverage_range) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![id, name, vendor, out_t, sev, ent, spd, cov],
            )
            .await
            .map_err(|e| format!("初始化默认 POC 失败: {e}"))?;
        }

        let default_rpcs = [
            ("BTC", "Blockstream Public API", "https://blockstream.info/api"),
            ("ETH", "Ethereum PublicNode", "https://ethereum-rpc.publicnode.com"),
            ("ARB", "Arbitrum One Official", "https://arb1.arbitrum.io/rpc"),
            ("BSC", "BSC PublicNode", "https://bsc-rpc.publicnode.com"),
            ("POL", "Polygon PublicNode", "https://polygon-bor-rpc.publicnode.com"),
            ("BASE", "Base PublicNode", "https://base-rpc.publicnode.com"),
            ("OP", "Optimism PublicNode", "https://optimism-rpc.publicnode.com"),
            ("TRX", "TronGrid Mainnet", "https://api.trongrid.io"),
            ("SOL", "Solana Mainnet Beta", "https://api.mainnet-beta.solana.com"),
        ];
        for (chain, name, url) in default_rpcs {
            conn.execute(
                "INSERT INTO rpc_nodes (chain, name, endpoint_url, enabled, is_builtin)
                 SELECT ?1, ?2, ?3, 1, 1 WHERE NOT EXISTS (SELECT 1 FROM rpc_nodes WHERE chain = ?1 AND endpoint_url = ?3)",
                params![chain, name, url],
            )
            .await
            .map_err(|e| format!("初始化默认 RPC 失败: {e}"))?;
        }
        Ok(())
    }

    pub async fn record_audit(&self, event_type: &str, detail: &str) {
        if let Err(e) = self
            .conn
            .lock()
            .await
            .execute(
                "INSERT INTO audit_events (event_type, detail, created_at) VALUES (?1, ?2, ?3)",
                params![event_type, detail, now_ts()],
            )
            .await
        {
            eprintln!("! [local-host] 写入审计事件失败({event_type}): {e}");
        }
    }

    pub async fn get_vault_meta(&self) -> Result<Option<VaultMetaRow>, String> {
        let conn = self.conn.lock().await;
        let rows = conn
            .query(
                "SELECT salt, kdf_m, kdf_t, kdf_p, wrapped_dek FROM vault_meta WHERE id = 1",
                (),
            )
            .await
            .map_err(|e| format!("查询保险库元数据失败: {e}"))?;
        if let Some(row) = next_one_and_drain(rows)
            .await
            .map_err(|e| format!("读取保险库元数据失败: {e}"))?
        {
            let kdf_m = u32::try_from(req_i64(&row, 1).max(0)).unwrap_or(65536);
            let kdf_t = u32::try_from(req_i64(&row, 2).max(0)).unwrap_or(3);
            let kdf_p = u32::try_from(req_i64(&row, 3).max(0)).unwrap_or(1);
            return Ok(Some(VaultMetaRow {
                salt: req_blob(&row, 0),
                kdf_m,
                kdf_t,
                kdf_p,
                wrapped_dek: req_blob(&row, 4),
            }));
        }
        Ok(None)
    }

    pub async fn save_vault_meta(
        &self,
        salt: &[u8],
        kdf_m: u32,
        kdf_t: u32,
        kdf_p: u32,
        wrapped_dek: &[u8],
    ) -> Result<(), String> {
        self.conn
            .lock()
            .await
            .execute(
                "INSERT INTO vault_meta (id, salt, kdf_m, kdf_t, kdf_p, wrapped_dek, updated_at)
                 VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(id) DO UPDATE SET salt=?1, kdf_m=?2, kdf_t=?3, kdf_p=?4, wrapped_dek=?5, updated_at=?6",
                params![
                    salt.to_vec(),
                    i64::from(kdf_m),
                    i64::from(kdf_t),
                    i64::from(kdf_p),
                    wrapped_dek.to_vec(),
                    now_ts()
                ],
            )
            .await
            .map_err(|e| format!("保存保险库元数据失败: {e}"))?;
        Ok(())
    }

    pub async fn list_pocs(&self) -> Result<Vec<PocItem>, String> {
        let conn = self.conn.lock().await;
        let mut rows = conn
            .query(
                "SELECT id, name, vendor, output_type, severity, effective_entropy, speed_hint, coverage_range, running, progress_pct, generated_count
                 FROM pocs ORDER BY id ASC",
                (),
            )
            .await
            .map_err(|e| format!("查询 POC 列表失败: {e}"))?;
        let mut out = Vec::new();
        while let Ok(Some(row)) = rows.next().await {
            out.push(PocItem {
                id: req_str(&row, 0),
                name: req_str(&row, 1),
                vendor: req_str(&row, 2),
                product: req_str(&row, 2),
                output_type: req_str(&row, 3),
                public: true,
                is_fixed: false,
                severity: req_str(&row, 4),
                cve: String::new(),
                effective_entropy: req_str(&row, 5),
                speed_hint: req_str(&row, 6),
                coverage_range: req_str(&row, 7),
                affected_versions: String::new(),
                description: String::new(),
                note: String::new(),
                root_cause: String::new(),
                input_space: String::new(),
                source_reference: String::new(),
                disclosure_status: String::new(),
                has_generator: false,
                running: req_i64(&row, 8) != 0,
                started_at: 0,
                speed: 0.0,
                current_index: 0,
                batch_num: 0,
                total_space: 0,
                progress_pct: req_f64(&row, 9),
                generated_count: req_i64(&row, 10),
            });
        }
        Ok(out)
    }

    pub async fn toggle_poc(&self, id: &str, enabled: bool) -> Result<bool, String> {
        let n = self
            .conn
            .lock()
            .await
            .execute(
                "UPDATE pocs SET running = ?1 WHERE id = ?2",
                params![i64::from(enabled), id],
            )
            .await
            .map_err(|e| format!("切换 POC 状态失败: {e}"))?;
        Ok(n > 0)
    }

    pub async fn cluster_overview(&self) -> Result<ClusterOverview, String> {
        let (dispatch_enabled, queue_limit, node_limit, nodes) = {
            let conn = self.conn.lock().await;
            let srows = conn
                .query(
                    "SELECT dispatch_enabled, queue_limit, node_limit FROM scanner_state WHERE id = 1",
                    (),
                )
                .await
                .map_err(|e| format!("查询扫描器状态失败: {e}"))?;
            let (dispatch_enabled, queue_limit, node_limit) =
                if let Some(r) = next_one_and_drain(srows)
                    .await
                    .map_err(|e| format!("读取扫描器状态失败: {e}"))?
                {
                    (req_i64(&r, 0) != 0, req_i64(&r, 1), req_i64(&r, 2))
                } else {
                    (false, 200, 64)
                };

            let mut nrows = conn
                .query(
                    "SELECT node_id, hostname, gpu_name, compute_mode, enabled, speed, total_scanned, total_hits, status, updated_at
                     FROM scanner_nodes ORDER BY updated_at DESC",
                    (),
                )
                .await
                .map_err(|e| format!("查询扫描节点失败: {e}"))?;
            let mut nodes = Vec::new();
            while let Ok(Some(row)) = nrows.next().await {
                nodes.push(ScannerNodeItem {
                    node_id: req_str(&row, 0),
                    hostname: req_str(&row, 1),
                    cpu_name: String::new(),
                    gpu_name: req_str(&row, 2),
                    gpu_available: !req_str(&row, 2).trim().is_empty()
                        && !req_str(&row, 2).eq_ignore_ascii_case("cpu"),
                    compute_mode: req_str(&row, 3),
                    enabled: req_i64(&row, 4) != 0,
                    speed: req_f64(&row, 5),
                    total_scanned: req_i64(&row, 6),
                    total_hits: req_i64(&row, 7),
                    cpu_usage: 0.0,
                    memory_usage: 0.0,
                    gpu_utilization: 0.0,
                    gpu_memory_used_mb: 0,
                    gpu_memory_total_mb: 0,
                    gpu_temp_c: 0,
                    task_limit: 0,
                    current_task_id: None,
                    last_heartbeat_age_secs: 0,
                    status: req_str(&row, 8),
                    updated_at: req_i64(&row, 9),
                });
            }
            (dispatch_enabled, queue_limit, node_limit, nodes)
        };

        let hits_count = self.list_hits().await?.len();
        let active_nodes = nodes.iter().filter(|n| n.enabled).count();
        let total_speed = nodes.iter().filter(|n| n.enabled).map(|n| n.speed).sum();
        let total_scanned = nodes.iter().map(|n| n.total_scanned).sum();

        Ok(ClusterOverview {
            dispatch_enabled,
            queue_limit,
            node_limit,
            total_nodes: nodes.len(),
            active_nodes,
            total_speed,
            total_scanned,
            total_hits: hits_count,
            pending_tasks: 0,
            assigned_tasks: 0,
            completed_tasks: 0,
            local_worker_running: false,
            local_worker_speed: 0.0,
            local_worker_scanned: 0,
            depth: 3,
            utxo: Default::default(),
            cluster_listen: String::new(),
            cluster_token_hint: String::new(),
            last_export_at: String::new(),
            nodes,
        })
    }

    pub async fn set_dispatch(&self, enabled: bool) -> Result<(), String> {
        self.conn
            .lock()
            .await
            .execute(
                "UPDATE scanner_state SET dispatch_enabled = ?1 WHERE id = 1",
                params![i64::from(enabled)],
            )
            .await
            .map_err(|e| format!("切换分发开关失败: {e}"))?;
        Ok(())
    }

    pub async fn register_node(
        &self,
        node_id: &str,
        hostname: &str,
        gpu_name: &str,
        compute_mode: &str,
        speed: f64,
    ) -> Result<(), String> {
        self.conn
            .lock()
            .await
            .execute(
                "INSERT INTO scanner_nodes (node_id, hostname, gpu_name, compute_mode, enabled, speed, status, updated_at)
                 VALUES (?1, ?2, ?3, ?4, 0, ?5, 'online', ?6)
                 ON CONFLICT(node_id) DO UPDATE SET hostname=?2, gpu_name=?3, compute_mode=?4, speed=?5, status='online', updated_at=?6",
                params![node_id, hostname, gpu_name, compute_mode, speed.max(0.0), now_ts()],
            )
            .await
            .map_err(|e| format!("注册扫描节点失败: {e}"))?;
        Ok(())
    }

    pub async fn toggle_node(&self, node_id: &str, enabled: bool) -> Result<bool, String> {
        let n = self
            .conn
            .lock()
            .await
            .execute(
                "UPDATE scanner_nodes SET enabled = ?1, updated_at = ?2 WHERE node_id = ?3",
                params![i64::from(enabled), now_ts(), node_id],
            )
            .await
            .map_err(|e| format!("切换节点状态失败: {e}"))?;
        Ok(n > 0)
    }

    pub async fn switch_node_mode(&self, node_id: &str, mode: &str) -> Result<bool, String> {
        let n = self
            .conn
            .lock()
            .await
            .execute(
                "UPDATE scanner_nodes SET compute_mode = ?1, updated_at = ?2 WHERE node_id = ?3",
                params![mode, now_ts(), node_id],
            )
            .await
            .map_err(|e| format!("切换节点计算模式失败: {e}"))?;
        Ok(n > 0)
    }

    pub async fn list_hits(&self) -> Result<Vec<HitRecordItem>, String> {
        let conn = self.conn.lock().await;
        let mut rows = conn
            .query(
                "SELECT h.id, h.poc_id, COALESCE(n.node_id, ''), h.chain, h.address, h.masked_source, h.discovered_at
                 FROM hit_records h LEFT JOIN hit_nodes n ON n.hit_id = h.id ORDER BY h.id DESC",
                (),
            )
            .await
            .map_err(|e| format!("查询命中记录失败: {e}"))?;
        let mut out = Vec::new();
        while let Ok(Some(row)) = rows.next().await {
            out.push(HitRecordItem {
                id: req_i64(&row, 0),
                poc_id: req_str(&row, 1),
                node_id: req_str(&row, 2),
                chain: req_str(&row, 3),
                address: req_str(&row, 4),
                masked_source: req_str(&row, 5),
                discovered_at: req_i64(&row, 6),
            });
        }
        Ok(out)
    }

    pub async fn insert_hit(
        &self,
        poc_id: &str,
        chain: &str,
        address: &str,
        enc_source: &str,
        masked_source: &str,
    ) -> Result<HitRecordItem, String> {
        self.insert_hit_with_node(poc_id, "", chain, address, enc_source, masked_source)
            .await
    }

    pub async fn insert_hit_with_node(
        &self,
        poc_id: &str,
        node_id: &str,
        chain: &str,
        address: &str,
        enc_source: &str,
        masked_source: &str,
    ) -> Result<HitRecordItem, String> {
        let ts = now_ts();
        let conn = self.conn.lock().await;
        conn.execute(
            "INSERT INTO hit_records (poc_id, chain, address, enc_source, masked_source, discovered_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![poc_id, chain, address, enc_source, masked_source, ts],
        )
        .await
        .map_err(|e| format!("记录命中信息失败: {e}"))?;
        let rows = conn
            .query(
                "SELECT id, poc_id, chain, address, masked_source, discovered_at FROM hit_records ORDER BY id DESC LIMIT 1",
                (),
            )
            .await
            .map_err(|e| format!("读取新建命中记录失败: {e}"))?;
        if let Some(row) = next_one_and_drain(rows)
            .await
            .map_err(|e| format!("读取新建命中记录失败: {e}"))?
        {
            let id = req_i64(&row, 0);
            let item = HitRecordItem {
                id,
                poc_id: req_str(&row, 1),
                node_id: node_id.to_string(),
                chain: req_str(&row, 2),
                address: req_str(&row, 3),
                masked_source: req_str(&row, 4),
                discovered_at: req_i64(&row, 5),
            };
            if !node_id.is_empty() {
                let _ = conn
                    .execute(
                        "INSERT OR REPLACE INTO hit_nodes (hit_id, node_id) VALUES (?1, ?2)",
                        params![id, node_id],
                    )
                    .await;
            }
            return Ok(item);
        }
        Err("写入命中记录失败".into())
    }

    pub async fn get_hit_secret(&self, id: i64) -> Result<Option<HitSecretRow>, String> {
        let conn = self.conn.lock().await;
        let rows = conn
            .query(
                "SELECT h.id, h.poc_id, COALESCE(n.node_id, ''), h.chain, h.address, h.enc_source, h.masked_source, h.discovered_at
                 FROM hit_records h LEFT JOIN hit_nodes n ON n.hit_id = h.id WHERE h.id = ?1",
                params![id],
            )
            .await
            .map_err(|e| format!("查询命中详情失败: {e}"))?;
        if let Some(row) = next_one_and_drain(rows)
            .await
            .map_err(|e| format!("读取命中详情失败: {e}"))?
        {
            return Ok(Some(HitSecretRow {
                item: HitRecordItem {
                    id: req_i64(&row, 0),
                    poc_id: req_str(&row, 1),
                    node_id: req_str(&row, 2),
                    chain: req_str(&row, 3),
                    address: req_str(&row, 4),
                    masked_source: req_str(&row, 6),
                    discovered_at: req_i64(&row, 7),
                },
                enc_source: req_str(&row, 5),
            }));
        }
        Ok(None)
    }

    pub async fn list_benchmarks(&self) -> Result<Vec<BenchmarkRecord>, String> {
        let conn = self.conn.lock().await;
        let mut rows = conn
            .query(
                "SELECT id, node_id, input_type, address_preview, matched, duration_ms, created_at FROM benchmarks ORDER BY id DESC LIMIT 50",
                (),
            )
            .await
            .map_err(|e| format!("查询基准测试记录失败: {e}"))?;
        let mut out = Vec::new();
        while let Ok(Some(row)) = rows.next().await {
            out.push(BenchmarkRecord {
                id: req_i64(&row, 0),
                node_id: req_str(&row, 1),
                input_type: req_str(&row, 2),
                address_preview: req_str(&row, 3),
                matched: req_i64(&row, 4) != 0,
                duration_ms: req_i64(&row, 5),
                created_at: req_i64(&row, 6),
            });
        }
        Ok(out)
    }

    pub async fn insert_benchmark(
        &self,
        node_id: &str,
        input_type: &str,
        address_preview: &str,
        matched: bool,
        duration_ms: i64,
    ) -> Result<BenchmarkRecord, String> {
        let ts = now_ts();
        let conn = self.conn.lock().await;
        conn.execute(
            "INSERT INTO benchmarks (node_id, input_type, address_preview, matched, duration_ms, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![node_id, input_type, address_preview, i64::from(matched), duration_ms, ts],
        )
        .await
        .map_err(|e| format!("写入基准测试记录失败: {e}"))?;
        let rows = conn
            .query(
                "SELECT id, node_id, input_type, address_preview, matched, duration_ms, created_at FROM benchmarks ORDER BY id DESC LIMIT 1",
                (),
            )
            .await
            .map_err(|e| format!("查询新建基准记录失败: {e}"))?;
        if let Some(row) = next_one_and_drain(rows)
            .await
            .map_err(|e| format!("读取新建基准记录失败: {e}"))?
        {
            return Ok(BenchmarkRecord {
                id: req_i64(&row, 0),
                node_id: req_str(&row, 1),
                input_type: req_str(&row, 2),
                address_preview: req_str(&row, 3),
                matched: req_i64(&row, 4) != 0,
                duration_ms: req_i64(&row, 5),
                created_at: req_i64(&row, 6),
            });
        }
        Err("写入基准记录失败".into())
    }

    pub async fn list_extra_egress_domains(&self) -> Result<Vec<String>, String> {
        let conn = self.conn.lock().await;
        let mut rows = conn
            .query("SELECT domain FROM egress_domains ORDER BY id ASC", ())
            .await
            .map_err(|e| format!("查询出站域名白名单失败: {e}"))?;
        let mut out = Vec::new();
        while let Ok(Some(row)) = rows.next().await {
            out.push(req_str(&row, 0));
        }
        Ok(out)
    }

    pub async fn list_egress_domains(&self) -> Result<Vec<EgressDomainItem>, String> {
        let mut out = Vec::new();
        for (idx, d) in BUILTIN_EGRESS_DOMAINS.iter().enumerate() {
            let neg_id = -i64::try_from(idx + 1).unwrap_or(1);
            out.push(EgressDomainItem {
                id: neg_id,
                domain: (*d).to_string(),
                note: "内置主流链 RPC / 区块浏览器白名单".into(),
                builtin: true,
                created_at: 0,
            });
        }
        let conn = self.conn.lock().await;
        let mut rows = conn
            .query(
                "SELECT id, domain, note, created_at FROM egress_domains ORDER BY id DESC",
                (),
            )
            .await
            .map_err(|e| format!("查询自定义出站域名失败: {e}"))?;
        while let Ok(Some(row)) = rows.next().await {
            out.push(EgressDomainItem {
                id: req_i64(&row, 0),
                domain: req_str(&row, 1),
                note: req_str(&row, 2),
                builtin: false,
                created_at: req_i64(&row, 3),
            });
        }
        Ok(out)
    }

    pub async fn add_egress_domain(&self, domain: &str, note: &str) -> Result<EgressDomainItem, String> {
        let clean = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        let ts = now_ts();
        let conn = self.conn.lock().await;
        conn.execute(
            "INSERT INTO egress_domains (domain, note, created_at) VALUES (?1, ?2, ?3)",
            params![clean, note, ts],
        )
        .await
        .map_err(|e| format!("新增出站域名失败: {e}"))?;
        let rows = conn
            .query(
                "SELECT id, domain, note, created_at FROM egress_domains ORDER BY id DESC LIMIT 1",
                (),
            )
            .await
            .map_err(|e| format!("读取新建出站域名失败: {e}"))?;
        if let Some(row) = next_one_and_drain(rows)
            .await
            .map_err(|e| format!("读取新建出站域名失败: {e}"))?
        {
            return Ok(EgressDomainItem {
                id: req_i64(&row, 0),
                domain: req_str(&row, 1),
                note: req_str(&row, 2),
                builtin: false,
                created_at: req_i64(&row, 3),
            });
        }
        Err("新增出站域名失败".into())
    }

    pub async fn delete_egress_domain(&self, id: i64) -> Result<bool, String> {
        let n = self
            .conn
            .lock()
            .await
            .execute("DELETE FROM egress_domains WHERE id = ?1", params![id])
            .await
            .map_err(|e| format!("删除出站域名失败: {e}"))?;
        Ok(n > 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn host_db_drains_rows_and_survives_concurrent_queries() {
        let path = std::env::temp_dir().join(format!(
            "easywallet_hostdb_test_{}.db",
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let db = HostDb::open(&path).await.expect("open db");
        db.register_node("n1", "host1", "RTX", "gpu", 1000.0)
            .await
            .expect("register");
        db.toggle_node("n1", true).await.expect("enable");

        let mut handles = Vec::new();
        for i in 0..8 {
            let db_c = db.clone();
            handles.push(tokio::spawn(async move {
                for j in 0..25 {
                    let _ = db_c.get_scanner_state().await.expect("state");
                    let enabled = db_c.is_node_enabled("n1").await.expect("node enabled");
                    assert!(enabled);
                    let _ = db_c.cluster_overview().await.expect("overview");
                    let _ = db_c.count_completed_tasks().await.expect("count");
                    db_c
                        .record_task_log(
                            &format!("t-{i}-{j}"),
                            "chosen_one",
                            "n1",
                            "mnemonic",
                            1000,
                            0,
                        )
                        .await
                        .expect("task_log");
                    if j % 5 == 0 {
                        db_c.checkpoint_passive().await;
                    }
                }
            }));
        }
        for h in handles {
            h.await.expect("task join");
        }
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{}-wal", path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", path.display()));
    }
}
