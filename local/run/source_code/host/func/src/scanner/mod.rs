//! 完整迁移原版 btc-cuda-scanner Master/Node 调度、本地 CPU Worker、真实 Benchmark/Convert、
//! Sysinfo、DirStats、2m 自动导出与后台定时受控 HTTPS 上报引擎。

pub mod poc_runner;
mod upload;

use crate::crypto_derive::{
    derive_btc_addresses, derive_from_private_key, derive_privkeys_from_mnemonic,
    detect_line_type, LineType, PATHS_LABEL,
};
use crate::db::HostDb;
use crate::egress::EgressClient;
use crate::scanner::poc_runner::PocRunner;
use crate::scanner::upload::{
    build_tuomin_dashboard_json, collect_txt_files, load_or_create_cluster_token,
    load_or_create_spool_key, mask_secret_brief, recover_processing_files,
};
use crate::utxo::UtxoEngine;
use crate::vault::{decrypt_secret, encrypt_secret, Vault};
use chrono::Utc;
use easywallet_local_shared::{
    BenchLogResp, BenchmarkRecord, BenchmarkReq, ClusterJoinInfoResp, ClusterOverview, ConvertReq,
    ConvertResp, DirStatsResp, EnqueueManualReq, EnqueueManualResp, ExportNowResp, SysInfoResp,
    UploadLogItem, UtxoStatusResp, WorkerBatchResultsReq, WorkerBenchResultReq, WorkerBenchTask,
    WorkerHeartbeatReq, WorkerHeartbeatResp, WorkerHitItem, WorkerTaskHitsReq, WorkerTaskPayload,
    WorkerTaskPullReq, WorkerTaskPullResp, WorkerTaskResultReq,
};
use rayon::prelude::*;
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use sysinfo::System;
use tokio::sync::Notify;
use uuid::Uuid;
use zeroize::Zeroizing;

const BATCH_SIZE: usize = 10_000;
const HEARTBEAT_TIMEOUT_SECS: i64 = 30;
const LONG_POLL_TIMEOUT_SECS: u64 = 30;
const AUTO_EXPORT_INTERVAL_SECS: u64 = 120;
const REMOTE_BENCH_TIMEOUT_SECS: u64 = 120;
const MAX_UPLOAD_LOGS: usize = 200;

#[derive(Debug, Clone)]
struct QueuedTask {
    task_id: String,
    poc_id: String,
    task_type: String,
    batch: Vec<String>,
    depth: u32,
    processing_file: Option<PathBuf>,
}

#[derive(Debug, Clone)]
struct AssignedTask {
    task: QueuedTask,
    node_id: String,
    assigned_at: Instant,
}

#[derive(Debug, Clone, Default)]
struct LiveNodeTelemetry {
    cpu_name: String,
    gpu_available: bool,
    speed: f64,
    cpu_usage: f32,
    memory_usage: f32,
    gpu_utilization: f32,
    gpu_memory_used_mb: u64,
    gpu_memory_total_mb: u64,
    gpu_temp_c: i32,
    current_task_id: Option<String>,
    last_heartbeat_ts: i64,
    pending_cancel: Vec<String>,
    pending_switch_mode: Option<String>,
    pending_bench: Option<WorkerBenchTask>,
    task_limit: i64,
}

struct ScannerRuntime {
    pending: VecDeque<QueuedTask>,
    assigned: HashMap<String, AssignedTask>,
    file_refcounts: HashMap<PathBuf, usize>,
    nodes: HashMap<String, LiveNodeTelemetry>,
    depth: u32,
    bench_log: BenchLogResp,
    active_bench_id: Option<String>,
    upload_logs: VecDeque<UploadLogItem>,
    last_upload_ts: HashMap<String, i64>,
    last_export_at: String,
    local_worker_speed: f64,
}

struct SysMonitor {
    sys: System,
    hostname: String,
    cpu_name: String,
    cpu_cores: usize,
    cpu_usage: f32,
    last_cpu_refresh: Instant,
    primed: bool,
}

impl SysMonitor {
    fn new() -> Self {
        let mut sys = System::new();
        sys.refresh_cpu_all();
        sys.refresh_memory();
        let cpu_name = sys
            .cpus()
            .first()
            .map(|c| c.brand().trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| std::env::consts::ARCH.to_string());
        let cpu_cores = sys.cpus().len();
        let hostname = System::host_name().unwrap_or_else(|| "localhost".into());
        Self {
            sys,
            hostname,
            cpu_name,
            cpu_cores,
            cpu_usage: 0.0,
            last_cpu_refresh: Instant::now(),
            primed: false,
        }
    }

    fn refresh_cpu_if_due(&mut self) {
        if self.last_cpu_refresh.elapsed() >= sysinfo::MINIMUM_CPU_UPDATE_INTERVAL {
            self.sys.refresh_cpu_usage();
            let raw = self.sys.global_cpu_usage();
            if raw.is_finite() {
                self.cpu_usage = raw.clamp(0.0, 100.0);
            }
            self.last_cpu_refresh = Instant::now();
            self.primed = true;
        }
    }
}

#[cfg(test)]
mod sys_monitor_tests {
    use super::*;

    #[test]
    fn sys_monitor_starts_unprimed_and_samples_after_interval() {
        let mut mon = SysMonitor::new();
        assert!(!mon.primed);
        assert_eq!(mon.cpu_usage, 0.0);
        std::thread::sleep(sysinfo::MINIMUM_CPU_UPDATE_INTERVAL + Duration::from_millis(50));
        mon.refresh_cpu_if_due();
        assert!(mon.primed);
        assert!(mon.cpu_usage.is_finite());
        assert!((0.0..=100.0).contains(&mon.cpu_usage));
    }
}

#[derive(Clone)]
pub struct ScannerEngine {
    db: HostDb,
    vault: Vault,
    egress: EgressClient,
    pub utxo: UtxoEngine,
    pub pocs: PocRunner,
    secrets_dir: PathBuf,
    state_dir: PathBuf,
    cluster_listen: String,
    cluster_token: String,
    task_notify: Arc<Notify>,
    runtime: Arc<Mutex<ScannerRuntime>>,
    sys_monitor: Arc<Mutex<SysMonitor>>,
    local_worker_running: Arc<AtomicBool>,
    local_worker_scanned: Arc<AtomicI64>,
    started_at: Instant,
}

impl ScannerEngine {
    pub fn new(
        project_root: &Path,
        secrets_dir: &Path,
        state_dir: &Path,
        cluster_listen: String,
        db: HostDb,
        vault: Vault,
        egress: EgressClient,
    ) -> Self {
        let scanner_root = state_dir.join("scanner");
        let wait_dir = scanner_root.join("waittocheck");
        let proc_dir = scanner_root.join("processing");
        let exp_dir = scanner_root.join("exports");
        let _ = std::fs::create_dir_all(&wait_dir);
        let _ = std::fs::create_dir_all(&proc_dir);
        let _ = std::fs::create_dir_all(&exp_dir);

        // 启动崩溃恢复：将上次异常退出残留在 processing/ 的批次文件移回 waittocheck/
        recover_processing_files(&proc_dir, &wait_dir);

        let cluster_token = load_or_create_cluster_token(secrets_dir);
        let utxo = UtxoEngine::new(project_root, secrets_dir);
        let pocs = PocRunner::new(project_root, secrets_dir, state_dir, db.clone());

        let engine = Self {
            db,
            vault,
            egress,
            utxo,
            pocs,
            secrets_dir: secrets_dir.to_path_buf(),
            state_dir: state_dir.to_path_buf(),
            cluster_listen,
            cluster_token,
            task_notify: Arc::new(Notify::new()),
            runtime: Arc::new(Mutex::new(ScannerRuntime {
                pending: VecDeque::new(),
                assigned: HashMap::new(),
                file_refcounts: HashMap::new(),
                nodes: HashMap::new(),
                depth: 3,
                bench_log: BenchLogResp::default(),
                active_bench_id: None,
                upload_logs: VecDeque::new(),
                last_upload_ts: HashMap::new(),
                last_export_at: String::new(),
                local_worker_speed: 0.0,
            })),
            sys_monitor: Arc::new(Mutex::new(SysMonitor::new())),
            local_worker_running: Arc::new(AtomicBool::new(false)),
            local_worker_scanned: Arc::new(AtomicI64::new(0)),
            started_at: Instant::now(),
        };
        engine.spawn_background_loops();
        engine
    }

    pub fn verify_cluster_token(&self, supplied: &str) -> bool {
        let a = self.cluster_token.as_bytes();
        let b = supplied.trim().as_bytes();
        if a.is_empty() || a.len() != b.len() {
            return false;
        }
        let mut diff = 0u8;
        for (&x, &y) in a.iter().zip(b.iter()) {
            diff |= x ^ y;
        }
        diff == 0
    }

    pub fn cluster_token_hint(&self) -> String {
        mask_secret_brief(&self.cluster_token)
    }

    pub fn cluster_join_info(&self) -> ClusterJoinInfoResp {
        let host_hint = if let Some(port) = self.cluster_listen.rsplit(':').next() {
            format!("http://<MASTER_IP>:{port}")
        } else {
            "http://<MASTER_IP>:8877".to_string()
        };
        let tok = self.cluster_token.clone();
        ClusterJoinInfoResp {
            cluster_listen: self.cluster_listen.clone(),
            cluster_token: tok.clone(),
            worker_cmd_linux: format!(
                "./easywallet-worker --server {host_hint} --token {tok} --utxo /opt/easywallet-worker/data/utxo_addresses.set --mode auto"
            ),
            worker_cmd_macos: format!(
                "./easywallet-worker --server {host_hint} --token {tok} --utxo ./utxo_addresses.set --mode cpu"
            ),
        }
    }

    pub fn decrypt_spooled_hit(&self, tag: &str, cipher: &str) -> Result<Zeroizing<String>, String> {
        let key = load_or_create_spool_key(&self.secrets_dir)?;
        decrypt_secret(&key, tag, cipher)
    }

    fn spawn_background_loops(&self) {
        let e_ingest = self.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_millis(250));
            loop {
                interval.tick().await;
                e_ingest.ingest_waittocheck_once().await;
            }
        });

        let e_watch = self.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(10));
            loop {
                interval.tick().await;
                e_watch.watchdog_tick().await;
            }
        });

        let e_worker = self.clone();
        tokio::spawn(async move {
            loop {
                if !e_worker.local_worker_running.load(Ordering::SeqCst) {
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    continue;
                }
                if !e_worker.run_local_worker_step().await {
                    tokio::time::sleep(Duration::from_millis(400)).await;
                }
            }
        });

        // 自动每 2 分钟定时导出 all.json 与 tuomin_all.json
        let e_export = self.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(AUTO_EXPORT_INTERVAL_SECS));
            interval.tick().await;
            loop {
                interval.tick().await;
                let _ = e_export.export_now().await;
            }
        });

        // 后台定时受控 HTTPS 上报循环
        let e_upload = self.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(10));
            loop {
                interval.tick().await;
                e_upload.auto_upload_tick().await;
            }
        });

        // 后台 CPU 采样循环：先等待 MINIMUM_CPU_UPDATE_INTERVAL 完成二次采样，避免 Windows PDH 首采样返回 100%
        let sys_mon = self.sys_monitor.clone();
        tokio::spawn(async move {
            tokio::time::sleep(sysinfo::MINIMUM_CPU_UPDATE_INTERVAL + Duration::from_millis(150))
                .await;
            let mut interval = tokio::time::interval(Duration::from_secs(2));
            loop {
                interval.tick().await;
                let mut mon = sys_mon
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                mon.refresh_cpu_if_due();
            }
        });
    }

    async fn auto_upload_tick(&self) {
        let Ok(schedules) = self.db.list_enabled_upload_schedules().await else {
            return;
        };
        if schedules.is_empty() {
            return;
        }
        let now = Utc::now().timestamp();
        for (file_key, _url, interval_secs) in schedules {
            let due = {
                let rt = self
                    .runtime
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let last = rt.last_upload_ts.get(&file_key).copied().unwrap_or(0);
                let interval_i64 = i64::try_from(interval_secs).unwrap_or(300).max(10);
                now - last >= interval_i64
            };
            if due {
                {
                    let mut rt = self
                        .runtime
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    rt.last_upload_ts.insert(file_key.clone(), now);
                }
                let _ = self.trigger_upload(&file_key).await;
            }
        }
    }

    async fn ingest_waittocheck_once(&self) {
        let Ok((dispatch_enabled, queue_limit, _)) = self.db.get_scanner_state().await else {
            return;
        };
        if !dispatch_enabled {
            return;
        }
        let max_q = if queue_limit <= 0 {
            usize::MAX
        } else {
            usize::try_from(queue_limit).unwrap_or(500)
        };
        let current_pending = {
            let rt = self
                .runtime
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            rt.pending.len()
        };
        if current_pending >= max_q {
            return;
        }

        let wait_root = self.pocs.waittocheck_dir().to_path_buf();
        let proc_root = self.state_dir.join("scanner").join("processing");
        let files = collect_txt_files(&wait_root, 16);
        let mut added_any = false;
        for (poc_id, src_path) in files {
            let cur_len = {
                let rt = self
                    .runtime
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                rt.pending.len()
            };
            if cur_len >= max_q {
                break;
            }
            let Some(file_name) = src_path.file_name().map(std::ffi::OsStr::to_os_string) else {
                continue;
            };
            let dst_dir = proc_root.join(&poc_id);
            if tokio::fs::create_dir_all(&dst_dir).await.is_err() {
                continue;
            }
            let dst_path = dst_dir.join(file_name);
            if tokio::fs::rename(&src_path, &dst_path).await.is_err() {
                continue;
            }
            let Ok(content) = tokio::fs::read_to_string(&dst_path).await else {
                continue;
            };
            let task_type = self.pocs.output_type_for(&poc_id);
            let lines: Vec<String> = content
                .lines()
                .map(|l| l.trim().to_string())
                .filter(|l| !l.is_empty())
                .collect();
            if lines.is_empty() {
                let _ = tokio::fs::remove_file(&dst_path).await;
                continue;
            }
            let chunks: Vec<Vec<String>> = lines.chunks(BATCH_SIZE).map(|c| c.to_vec()).collect();
            let chunk_count = chunks.len();
            {
                let mut rt = self
                    .runtime
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let depth = rt.depth;
                rt.file_refcounts.insert(dst_path.clone(), chunk_count);
                for chunk in chunks {
                    rt.pending.push_back(QueuedTask {
                        task_id: Uuid::new_v4().to_string(),
                        poc_id: poc_id.clone(),
                        task_type: task_type.clone(),
                        batch: chunk,
                        depth,
                        processing_file: Some(dst_path.clone()),
                    });
                }
            }
            added_any = true;
        }
        if added_any {
            self.task_notify.notify_waiters();
        }
    }

    async fn complete_processing_file(&self, pf: Option<PathBuf>) {
        let Some(path) = pf else { return };
        let should_delete = {
            let mut rt = self
                .runtime
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match rt.file_refcounts.get_mut(&path) {
                Some(cnt) if *cnt > 1 => {
                    *cnt -= 1;
                    false
                }
                Some(_) => {
                    rt.file_refcounts.remove(&path);
                    true
                }
                None => true,
            }
        };
        if should_delete {
            let _ = tokio::fs::remove_file(&path).await;
        }
    }

    async fn watchdog_tick(&self) {
        let now = Utc::now().timestamp();
        let mut requeued = false;
        {
            let mut rt = self
                .runtime
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut expired_ids = Vec::new();
            for (tid, assigned) in &rt.assigned {
                let node_tel = rt.nodes.get(&assigned.node_id);
                let node_offline = node_tel.is_some_and(|n| {
                    n.last_heartbeat_ts > 0 && now - n.last_heartbeat_ts > HEARTBEAT_TIMEOUT_SECS
                });
                let node_speed = node_tel.map(|n| n.speed).unwrap_or(0.0);
                let batch_len = assigned.task.batch.len().max(1) as f64;
                let dynamic_secs = if node_speed > 1.0 {
                    let clamped = ((10.0 * batch_len) / node_speed).clamp(60.0, 600.0);
                    #[allow(
                        clippy::cast_possible_truncation,
                        clippy::cast_sign_loss,
                        reason = "value is explicitly clamped to [60.0, 600.0]"
                    )]
                    let secs = clamped as u64;
                    secs
                } else {
                    300
                };
                let timed_out = assigned.assigned_at.elapsed() > Duration::from_secs(dynamic_secs);
                if node_offline || timed_out {
                    expired_ids.push(tid.clone());
                }
            }
            let mut requeue = Vec::new();
            for tid in expired_ids {
                if let Some(a) = rt.assigned.remove(&tid) {
                    if let Some(n) = rt.nodes.get_mut(&a.node_id) {
                        n.pending_cancel.push(tid);
                    }
                    requeue.push(a.task);
                }
            }
            for t in requeue {
                rt.pending.push_front(t);
                requeued = true;
            }
        }
        if requeued {
            self.task_notify.notify_waiters();
        }
    }

    async fn run_local_worker_step(&self) -> bool {
        let task_opt = {
            let mut rt = self
                .runtime
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            rt.pending.pop_front()
        };
        let Some(task) = task_opt else {
            return false;
        };

        let index_opt = self.utxo.current_index();
        let batch = task.batch.clone();
        let task_type = task.task_type.clone();
        let depth = task.depth;
        let started = Instant::now();

        let scan_res = tokio::task::spawn_blocking(move || {
            let hits: Vec<WorkerHitItem> = batch
                .par_iter()
                .flat_map(|line| {
                    let mut local_hits = Vec::new();
                    let derived_addrs: Vec<String> = if task_type == "privkey" {
                        derive_from_private_key(line)
                            .map(|v| v.into_iter().map(|d| d.address).collect())
                            .unwrap_or_default()
                    } else {
                        derive_btc_addresses(line, depth)
                            .map(|v| v.into_iter().map(|(_, a)| a).collect())
                            .unwrap_or_default()
                    };
                    if let Some(ref idx) = index_opt {
                        for addr in derived_addrs {
                            if idx.contains(&addr) {
                                local_hits.push(WorkerHitItem {
                                    source: line.clone(),
                                    address: addr,
                                    discovered_at: Utc::now().timestamp(),
                                });
                            }
                        }
                    }
                    local_hits
                })
                .collect();
            (batch.len(), hits)
        })
        .await;

        if let Ok((scanned, hits)) = scan_res {
            let secs = started.elapsed().as_secs_f64().max(0.001);
            let speed = (scanned as f64) / secs;
            let scanned_i64 = i64::try_from(scanned).unwrap_or(0);
            self.local_worker_scanned
                .fetch_add(scanned_i64, Ordering::SeqCst);
            {
                let mut rt = self
                    .runtime
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                rt.local_worker_speed = speed;
            }

            let hit_count = i64::try_from(hits.len()).unwrap_or(0);
            for h in &hits {
                let _ = self
                    .persist_hit("local-cpu-worker", &task.poc_id, "BTC", &h.address, &h.source)
                    .await;
            }
            let _ = self
                .db
                .record_task_log(
                    &task.task_id,
                    &task.poc_id,
                    "local-cpu-worker",
                    &task.task_type,
                    scanned_i64,
                    hit_count,
                )
                .await;
            self.complete_processing_file(task.processing_file).await;
        }
        true
    }

    pub async fn persist_hit(
        &self,
        node_id: &str,
        poc_id: &str,
        chain: &str,
        address: &str,
        source_secret: &str,
    ) -> Result<easywallet_local_shared::HitRecordItem, String> {
        let masked = mask_secret_brief(source_secret);
        let uuid = Uuid::new_v4();
        let vault_tag = format!("hit:{uuid}");
        let enc_source = if let Some(Ok(c)) = self
            .vault
            .with_dek(|dek| encrypt_secret(dek, &vault_tag, source_secret))
        {
            format!("{vault_tag}|{c}")
        } else {
            // 保险库处于锁定状态时使用宿主机外置 0600 密封密钥加密暂存，防止命中源静默丢失
            let spool_tag = format!("spool:{uuid}");
            let spool_key = load_or_create_spool_key(&self.secrets_dir)?;
            let cipher = encrypt_secret(&spool_key, &spool_tag, source_secret)?;
            format!("{spool_tag}|{cipher}")
        };
        let item = self
            .db
            .insert_hit_with_node(poc_id, node_id, chain, address, &enc_source, &masked)
            .await?;
        self.db
            .record_audit(
                "HIT_RECORDED",
                &format!("id={} poc={poc_id} node={node_id} addr={address}", item.id),
            )
            .await;
        Ok(item)
    }

    pub fn sysinfo_snapshot(&self) -> SysInfoResp {
        let mut mon = self
            .sys_monitor
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        mon.refresh_cpu_if_due();
        mon.sys.refresh_memory();
        let total_memory_mb = mon.sys.total_memory() / 1024 / 1024;
        let used_memory_mb = mon.sys.used_memory() / 1024 / 1024;
        SysInfoResp {
            hostname: mon.hostname.clone(),
            cpu_name: mon.cpu_name.clone(),
            cpu_cores: mon.cpu_cores,
            cpu_usage: if mon.primed { mon.cpu_usage } else { 0.0 },
            used_memory_mb,
            total_memory_mb,
            uptime_secs: self.started_at.elapsed().as_secs(),
        }
    }

    pub fn utxo_status(&self) -> UtxoStatusResp {
        self.utxo.snapshot()
    }

    pub fn utxo_load(&self, force: bool) -> Result<String, String> {
        self.utxo.trigger_load(force)
    }

    pub fn toggle_local_worker(&self, enabled: bool) -> bool {
        self.local_worker_running.store(enabled, Ordering::SeqCst);
        if !enabled {
            let mut rt = self
                .runtime
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            rt.local_worker_speed = 0.0;
        }
        enabled
    }

    pub fn notify_dispatch_changed(&self) {
        self.task_notify.notify_waiters();
    }

    pub async fn overview(&self) -> Result<ClusterOverview, String> {
        let mut ov = self.db.cluster_overview().await?;
        let completed_tasks = self.db.count_completed_tasks().await.unwrap_or(0);
        let now = Utc::now().timestamp();

        let (pending_tasks, assigned_tasks, depth, local_speed, last_export_at, live_map) = {
            let rt = self
                .runtime
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (
                rt.pending.len(),
                rt.assigned.len(),
                rt.depth,
                rt.local_worker_speed,
                rt.last_export_at.clone(),
                rt.nodes.clone(),
            )
        };

        for node in &mut ov.nodes {
            if let Some(tel) = live_map.get(&node.node_id) {
                node.cpu_name = tel.cpu_name.clone();
                node.gpu_available = tel.gpu_available;
                node.cpu_usage = tel.cpu_usage;
                node.memory_usage = tel.memory_usage;
                node.gpu_utilization = tel.gpu_utilization;
                node.gpu_memory_used_mb = tel.gpu_memory_used_mb;
                node.gpu_memory_total_mb = tel.gpu_memory_total_mb;
                node.gpu_temp_c = tel.gpu_temp_c;
                node.task_limit = tel.task_limit;
                node.current_task_id = tel.current_task_id.clone();
                if tel.last_heartbeat_ts > 0 {
                    node.last_heartbeat_age_secs = (now - tel.last_heartbeat_ts).max(0);
                    node.status = if node.last_heartbeat_age_secs <= HEARTBEAT_TIMEOUT_SECS {
                        "online".into()
                    } else {
                        "offline".into()
                    };
                }
            }
        }

        let local_running = self.local_worker_running.load(Ordering::SeqCst);
        let local_scanned = self.local_worker_scanned.load(Ordering::SeqCst);
        if local_running {
            ov.total_speed += local_speed;
        }
        ov.total_scanned += local_scanned;
        ov.pending_tasks = pending_tasks;
        ov.assigned_tasks = assigned_tasks;
        ov.completed_tasks = completed_tasks;
        ov.local_worker_running = local_running;
        ov.local_worker_speed = local_speed;
        ov.local_worker_scanned = local_scanned;
        ov.depth = depth;
        ov.cluster_listen = self.cluster_listen.clone();
        ov.cluster_token_hint = self.cluster_token_hint();
        ov.last_export_at = last_export_at;
        ov.utxo = self.utxo.snapshot();
        Ok(ov)
    }

    pub async fn set_queue_limit(&self, limit: i64) -> Result<(), String> {
        self.db.set_queue_limit(limit.max(0)).await?;
        self.db
            .record_audit("SCANNER_QUEUE_LIMIT", &format!("limit={}", limit.max(0)))
            .await;
        Ok(())
    }

    pub async fn set_node_limit(&self, node_id: &str, limit: i64) -> Result<(), String> {
        let clamped = limit.max(0);
        if node_id.trim() == "*" || node_id.trim().is_empty() {
            self.db.set_default_node_limit(clamped).await?;
            self.db
                .record_audit("NODE_DEFAULT_LIMIT", &format!("limit={clamped}"))
                .await;
            return Ok(());
        }
        {
            let mut rt = self
                .runtime
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            rt.nodes.entry(node_id.to_string()).or_default().task_limit = clamped;
        }
        self.db
            .record_audit("NODE_TASK_LIMIT", &format!("node={node_id} limit={clamped}"))
            .await;
        Ok(())
    }

    pub async fn enqueue_manual(&self, req: &EnqueueManualReq) -> Result<EnqueueManualResp, String> {
        let poc_id = if req.poc_id.trim().is_empty() {
            "manual_batch"
        } else {
            req.poc_id.trim()
        };
        let task_type = if req.task_type.trim().eq_ignore_ascii_case("privkey") {
            "privkey"
        } else {
            "mnemonic"
        };
        let lines: Vec<String> = req
            .content
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect();
        if lines.is_empty() {
            return Err("提交内容为空，请输入至少一行助记词或私钥".into());
        }
        let mut tasks_enqueued = 0usize;
        {
            let mut rt = self
                .runtime
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let depth = rt.depth;
            for chunk in lines.chunks(BATCH_SIZE) {
                rt.pending.push_back(QueuedTask {
                    task_id: Uuid::new_v4().to_string(),
                    poc_id: poc_id.to_string(),
                    task_type: task_type.to_string(),
                    batch: chunk.to_vec(),
                    depth,
                    processing_file: None,
                });
                tasks_enqueued += 1;
            }
        }
        self.task_notify.notify_waiters();
        self.db
            .record_audit(
                "SCANNER_MANUAL_ENQUEUE",
                &format!(
                    "poc={poc_id} type={task_type} lines={} tasks={tasks_enqueued}",
                    lines.len()
                ),
            )
            .await;
        Ok(EnqueueManualResp {
            poc_id: poc_id.to_string(),
            task_type: task_type.to_string(),
            lines_accepted: lines.len(),
            tasks_enqueued,
        })
    }

    // ────────── 分布式 Worker 节点协议处理 ──────────

    pub fn is_node_currently_online(&self, node_id: &str) -> bool {
        let now = Utc::now().timestamp();
        let rt = self
            .runtime
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        rt.nodes
            .get(node_id)
            .is_some_and(|n| n.last_heartbeat_ts > 0 && now - n.last_heartbeat_ts <= HEARTBEAT_TIMEOUT_SECS)
    }

    pub fn validate_node_mode_switch(&self, node_id: &str, mode: &str) -> Result<(), String> {
        if !mode.eq_ignore_ascii_case("gpu") {
            return Ok(());
        }
        let rt = self
            .runtime
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(tel) = rt.nodes.get(node_id) {
            if tel.last_heartbeat_ts > 0 && !tel.gpu_available {
                return Err(format!(
                    "节点 {node_id} 未检测到可用 NVIDIA GPU，无法切换为 GPU 模式"
                ));
            }
        }
        Ok(())
    }

    pub async fn worker_heartbeat(
        &self,
        req: WorkerHeartbeatReq,
    ) -> Result<WorkerHeartbeatResp, String> {
        let now = Utc::now().timestamp();
        let _ = self
            .db
            .update_node_telemetry(
                &req.node_id,
                req.speed,
                req.total_scanned,
                req.total_hits,
                &req.compute_mode,
            )
            .await;

        let mut rt = self
            .runtime
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tel = rt.nodes.entry(req.node_id).or_default();
        tel.speed = req.speed.max(0.0);
        tel.cpu_usage = req.cpu_usage;
        tel.memory_usage = req.memory_usage;
        tel.gpu_utilization = req.gpu_utilization;
        tel.gpu_memory_used_mb = req.gpu_memory_used_mb;
        tel.gpu_memory_total_mb = req.gpu_memory_total_mb;
        tel.gpu_temp_c = req.gpu_temp_c;
        tel.current_task_id = req.current_task_id;
        tel.last_heartbeat_ts = now;

        let cancel_tasks = std::mem::take(&mut tel.pending_cancel);
        let switch_compute_mode = tel.pending_switch_mode.take();
        let bench_task = tel.pending_bench.take();

        Ok(WorkerHeartbeatResp {
            ok: true,
            cancel_tasks,
            switch_compute_mode,
            bench_task,
        })
    }

    pub fn queue_node_mode_switch(&self, node_id: &str, mode: &str) {
        let mut rt = self
            .runtime
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        rt.nodes
            .entry(node_id.to_string())
            .or_default()
            .pending_switch_mode = Some(mode.to_string());
    }

    pub fn register_node_telemetry(
        &self,
        node_id: &str,
        cpu_name: &str,
        gpu_available: bool,
        speed: f64,
    ) {
        let mut rt = self
            .runtime
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tel = rt.nodes.entry(node_id.to_string()).or_default();
        tel.cpu_name = cpu_name.to_string();
        tel.gpu_available = gpu_available;
        tel.speed = speed.max(0.0);
        tel.last_heartbeat_ts = Utc::now().timestamp();
    }

    fn try_pop_task_for_node(
        &self,
        node_id: &str,
        default_node_limit: i64,
    ) -> Option<WorkerTaskPayload> {
        let mut rt = self
            .runtime
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let custom_limit = rt.nodes.get(node_id).map(|n| n.task_limit).unwrap_or(0);
        let effective_limit = if custom_limit > 0 {
            custom_limit
        } else {
            default_node_limit
        };
        if effective_limit > 0 {
            let assigned_cnt = rt.assigned.values().filter(|a| a.node_id == node_id).count();
            if i64::try_from(assigned_cnt).unwrap_or(0) >= effective_limit {
                return None;
            }
        }
        let task = rt.pending.pop_front()?;
        let payload = WorkerTaskPayload {
            task_id: task.task_id.clone(),
            poc_id: task.poc_id.clone(),
            task_type: task.task_type.clone(),
            batch: task.batch.clone(),
            depth: task.depth,
        };
        rt.assigned.insert(
            task.task_id.clone(),
            AssignedTask {
                task,
                node_id: node_id.to_string(),
                assigned_at: Instant::now(),
            },
        );
        Some(payload)
    }

    pub async fn worker_task_pull(
        &self,
        req: WorkerTaskPullReq,
    ) -> Result<WorkerTaskPullResp, String> {
        let deadline = Instant::now() + Duration::from_secs(LONG_POLL_TIMEOUT_SECS);
        loop {
            let (dispatch_enabled, _, default_node_limit) = self.db.get_scanner_state().await?;
            if !dispatch_enabled {
                return Ok(WorkerTaskPullResp { task: None });
            }
            let enabled = self.db.is_node_enabled(&req.node_id).await.unwrap_or(false);
            if !enabled {
                return Ok(WorkerTaskPullResp { task: None });
            }
            if let Some(payload) = self.try_pop_task_for_node(&req.node_id, default_node_limit) {
                return Ok(WorkerTaskPullResp {
                    task: Some(payload),
                });
            }
            let now = Instant::now();
            if now >= deadline {
                return Ok(WorkerTaskPullResp { task: None });
            }
            let wait_left = deadline.saturating_duration_since(now);
            let _ = tokio::time::timeout(wait_left, self.task_notify.notified()).await;
        }
    }

    pub async fn worker_task_hits(&self, req: WorkerTaskHitsReq) -> Result<usize, String> {
        let mut saved = 0usize;
        for h in &req.hits {
            if self
                .persist_hit(&req.node_id, &req.poc_id, "BTC", &h.address, &h.source)
                .await
                .is_ok()
            {
                saved += 1;
            }
        }
        Ok(saved)
    }

    pub async fn worker_task_result(&self, req: WorkerTaskResultReq) -> Result<(), String> {
        let removed = {
            let mut rt = self
                .runtime
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            rt.assigned.remove(&req.task_id)
        };
        let task_type = removed
            .as_ref()
            .map(|a| a.task.task_type.clone())
            .unwrap_or_else(|| self.pocs.output_type_for(&req.poc_id));

        for h in &req.hits {
            let _ = self
                .persist_hit(&req.node_id, &req.poc_id, "BTC", &h.address, &h.source)
                .await;
        }
        let hit_cnt = i64::try_from(req.hits.len()).unwrap_or(0);
        let _ = self
            .db
            .record_task_log(
                &req.task_id,
                &req.poc_id,
                &req.node_id,
                &task_type,
                req.scanned_count,
                hit_cnt,
            )
            .await;
        if let Some(a) = removed {
            self.complete_processing_file(a.task.processing_file).await;
        }
        Ok(())
    }

    pub async fn worker_batch_results(&self, req: WorkerBatchResultsReq) -> Result<usize, String> {
        let mut accepted = 0usize;
        for item in req.results {
            if self.worker_task_result(item).await.is_ok() {
                accepted += 1;
            }
        }
        Ok(accepted)
    }

    pub fn worker_bench_result(&self, req: WorkerBenchResultReq) {
        let mut rt = self
            .runtime
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        rt.active_bench_id = None;
        rt.bench_log = BenchLogResp {
            running: false,
            done: true,
            matched_count: req.matched_count,
            total_checked: req.total_checked,
            duration_ms: req.duration_ms,
            lines: req.lines,
        };
    }

    // ────────── 真实 Benchmark & 本地密钥转换器 ──────────

    pub fn bench_log(&self) -> BenchLogResp {
        self.runtime
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .bench_log
            .clone()
    }

    pub fn convert_secret(&self, req: &ConvertReq) -> Result<ConvertResp, String> {
        let content = req.content.trim();
        if content.is_empty() {
            return Err("请输入助记词或私钥".into());
        }
        let kind = req.input_type.trim().to_ascii_lowercase();
        let depth = req.depth.clamp(1, 20);
        let results = if kind == "privkey"
            || (kind == "auto" && detect_line_type(content) == LineType::PrivateKey)
        {
            derive_from_private_key(content)?
        } else {
            derive_privkeys_from_mnemonic(content, depth)?
        };
        Ok(ConvertResp {
            input_type: if kind == "privkey" {
                "privkey".into()
            } else {
                "mnemonic".into()
            },
            paths_label: PATHS_LABEL.into(),
            results,
        })
    }

    pub async fn run_benchmark(&self, req: &BenchmarkReq) -> Result<BenchmarkRecord, String> {
        let lines: Vec<String> = req
            .sample_input
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect();
        if lines.is_empty() {
            return Err("基准测试输入不能为空（支持多行助记词 / 私钥 / 地址）".into());
        }

        let node_id = if req.node_id.trim().is_empty() {
            "local-host-verifier".to_string()
        } else {
            req.node_id.trim().to_string()
        };
        let input_type = match req.input_type.trim().to_ascii_lowercase().as_str() {
            "privkey" => "privkey".to_string(),
            "address" => "address".to_string(),
            _ => "mnemonic".to_string(),
        };
        let depth = req.depth.clamp(1, 20);

        // 若目标是远端 Worker 节点，严格校验在线且已暂停，并加 120s 超时守卫
        if node_id != "local-host-verifier" {
            if !self.is_node_currently_online(&node_id) {
                return Err(format!("目标 Worker 节点 {node_id} 当前不在线，无法派发基准测试"));
            }
            if self.db.is_node_enabled(&node_id).await.unwrap_or(false) {
                return Err(format!(
                    "目标 Worker 节点 {node_id} 正在参与扫描，请先在节点表点击「暂停」后再执行基准测试"
                ));
            }
            let bench_id = Uuid::new_v4().to_string();
            {
                let mut rt = self
                    .runtime
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(tel) = rt.nodes.get_mut(&node_id) {
                    tel.pending_bench = Some(WorkerBenchTask {
                        bench_id: bench_id.clone(),
                        input_type: input_type.clone(),
                        lines: lines.clone(),
                        depth,
                    });
                    rt.active_bench_id = Some(bench_id.clone());
                    rt.bench_log = BenchLogResp {
                        running: true,
                        done: false,
                        matched_count: 0,
                        total_checked: lines.len(),
                        duration_ms: 0,
                        lines: vec![format!(
                            "[dispatch] 已向已暂停节点 {node_id} 下发基准测试 ({bench_id})，等待心跳回传（最长 120s）..."
                        )],
                    };
                }
            }
            let rt_timeout = self.runtime.clone();
            let expected_bid = bench_id.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(REMOTE_BENCH_TIMEOUT_SECS)).await;
                let mut rt = rt_timeout
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if rt.active_bench_id.as_deref() == Some(expected_bid.as_str()) {
                    rt.active_bench_id = None;
                    rt.bench_log.running = false;
                    rt.bench_log.done = true;
                    rt.bench_log
                        .lines
                        .push("[timeout] 等待 Worker 回传基准测试结果超时 (120s)".into());
                }
            });
            return self
                .db
                .insert_benchmark(&node_id, &input_type, "dispatched-to-worker", false, 0)
                .await;
        }

        // 本地真实密码学派生 + UTXO 过滤器碰撞
        let index_opt = self.utxo.current_index();
        let utxo_ready = index_opt.is_some();
        let utxo_cnt = self.utxo.loaded_count();
        let input_type_clone = input_type.clone();
        let lines_clone = lines.clone();
        let started = Instant::now();

        let (log_lines, matched_count, preview_addr) = tokio::task::spawn_blocking(move || {
            let mut out_lines = Vec::new();
            let mut matched = 0usize;
            let mut first_addr = String::new();
            out_lines.push(format!(
                "=== 本地真实基准测试 | 类型={input_type_clone} | 条目={} | 派生深度={depth} | UTXO={} ===",
                lines_clone.len(),
                if utxo_ready {
                    format!("已加载 {utxo_cnt} 条")
                } else {
                    "未加载（仅验证真实密码学派生，点击加载 UTXO 集后可执行真实碰撞）".into()
                }
            ));

            for (idx, line) in lines_clone.iter().enumerate() {
                let row_no = idx + 1;
                if input_type_clone == "address" {
                    if first_addr.is_empty() {
                        first_addr = line.clone();
                    }
                    let is_hit = index_opt.as_ref().is_some_and(|u| u.contains(line));
                    if is_hit {
                        matched += 1;
                    }
                    out_lines.push(format!(
                        "#{row_no} [ADDR] {line} => {}",
                        if !utxo_ready {
                            "UTXO未加载"
                        } else if is_hit {
                            "HIT ✓ (存在于 UTXO 地址集)"
                        } else {
                            "miss"
                        }
                    ));
                } else if input_type_clone == "privkey" {
                    match derive_from_private_key(line) {
                        Ok(derived) => {
                            if first_addr.is_empty() {
                                if let Some(d) = derived.first() {
                                    first_addr = d.address.clone();
                                }
                            }
                            for d in derived {
                                let is_hit =
                                    index_opt.as_ref().is_some_and(|u| u.contains(&d.address));
                                if is_hit {
                                    matched += 1;
                                }
                                out_lines.push(format!(
                                    "#{row_no} [{}] {} => {}",
                                    d.addr_type,
                                    d.address,
                                    if !utxo_ready {
                                        "DERIVED"
                                    } else if is_hit {
                                        "HIT ✓"
                                    } else {
                                        "miss"
                                    }
                                ));
                            }
                        }
                        Err(e) => out_lines.push(format!("#{row_no} [ERROR] 私钥解析失败: {e}")),
                    }
                } else {
                    match derive_btc_addresses(line, depth) {
                        Ok(addrs) => {
                            if first_addr.is_empty() {
                                if let Some((_, a)) = addrs.first() {
                                    first_addr = a.clone();
                                }
                            }
                            for (path, addr) in addrs {
                                let is_hit = index_opt.as_ref().is_some_and(|u| u.contains(&addr));
                                if is_hit {
                                    matched += 1;
                                }
                                out_lines.push(format!(
                                    "#{row_no} [{path}] {addr} => {}",
                                    if !utxo_ready {
                                        "DERIVED"
                                    } else if is_hit {
                                        "HIT ✓"
                                    } else {
                                        "miss"
                                    }
                                ));
                            }
                        }
                        Err(e) => out_lines.push(format!("#{row_no} [ERROR] 助记词无效: {e}")),
                    }
                }
            }
            (out_lines, matched, first_addr)
        })
        .await
        .map_err(|e| format!("基准测试线程执行失败: {e}"))?;

        let elapsed_ms_u64 = u64::try_from(started.elapsed().as_millis())
            .unwrap_or(1)
            .max(1);
        let elapsed_ms_i64 = i64::try_from(elapsed_ms_u64).unwrap_or(1);

        let mut final_lines = log_lines;
        final_lines.push(format!(
            "=== 完成: 耗时 {elapsed_ms_u64} ms | 命中 {matched_count} ==="
        ));

        {
            let mut rt = self
                .runtime
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            rt.active_bench_id = None;
            rt.bench_log = BenchLogResp {
                running: false,
                done: true,
                matched_count,
                total_checked: lines.len(),
                duration_ms: elapsed_ms_u64,
                lines: final_lines,
            };
        }

        let preview = if preview_addr.is_empty() {
            "invalid-input".into()
        } else {
            preview_addr
        };
        let rec = self
            .db
            .insert_benchmark(
                &node_id,
                &input_type,
                &preview,
                matched_count > 0,
                elapsed_ms_i64,
            )
            .await?;
        self.db
            .record_audit(
                "BENCHMARK_RUN",
                &format!(
                    "id={} node={node_id} type={input_type} matched={matched_count} ms={elapsed_ms_u64}",
                    rec.id
                ),
            )
            .await;
        Ok(rec)
    }

    // ────────── 统计、自动/手动原子导出与受控 HTTPS 上传 ──────────

    pub async fn dir_stats(&self) -> Result<DirStatsResp, String> {
        self.db.dir_stats().await
    }

    pub async fn export_now(&self) -> Result<ExportNowResp, String> {
        let (resp, _) = self.export_now_with_redacted().await?;
        Ok(resp)
    }

    pub(super) async fn export_now_with_redacted(&self) -> Result<(ExportNowResp, String), String> {
        let exports_dir = self.state_dir.join("scanner").join("exports");
        tokio::fs::create_dir_all(&exports_dir)
            .await
            .map_err(|e| format!("创建导出目录失败: {e}"))?;

        let ov = self.overview().await?;
        let pocs = self.pocs.catalog_snapshot().await?;
        let db_progress = self.db.list_poc_progress_map().await.unwrap_or_default();
        let stats = self.db.dir_stats().await?;
        let hits = self.db.list_hits().await?;
        let sys = self.sysinfo_snapshot();
        let now_dt = Utc::now();
        let now_ts = now_dt.timestamp();
        let exported_at = now_dt.to_rfc3339();

        let fmt_unix_iso = |ts: i64| -> String {
            if ts <= 0 {
                return String::new();
            }
            chrono::DateTime::<Utc>::from_timestamp(ts, 0)
                .map(|dt| dt.to_rfc3339())
                .unwrap_or_default()
        };

        let online_nodes = ov.nodes.iter().filter(|n| n.status == "online").count();
        let nodes_json: Vec<Value> = ov
            .nodes
            .iter()
            .map(|n| {
                let gpu_util = if n.gpu_available {
                    Some(f64::from(n.gpu_utilization))
                } else {
                    None
                };
                let gpu_temp_c = if n.gpu_available && n.gpu_temp_c > 0 {
                    Some(i64::from(n.gpu_temp_c))
                } else {
                    None
                };
                let gpu_mem_total = if n.gpu_memory_total_mb > 0 {
                    i64::try_from(n.gpu_memory_total_mb).ok()
                } else {
                    None
                };
                let gpu_mem_used = if n.gpu_memory_total_mb > 0 {
                    i64::try_from(n.gpu_memory_used_mb).ok()
                } else {
                    None
                };
                json!({
                    "node_id": n.node_id,
                    "hostname": n.hostname,
                    "status": n.status,
                    "enabled": n.enabled,
                    "compute_mode": n.compute_mode,
                    "cpu_name": n.cpu_name,
                    "cpu_usage": f64::from(n.cpu_usage),
                    "memory_usage": f64::from(n.memory_usage),
                    "gpu_available": n.gpu_available,
                    "gpu_name": n.gpu_name,
                    "gpu_util": gpu_util,
                    "gpu_temp_c": gpu_temp_c,
                    "gpu_mem_total_mb": gpu_mem_total,
                    "gpu_mem_used_mb": gpu_mem_used,
                    "gpu_error": "",
                    "benchmark_speed": 0.0_f64,
                    "speed": n.speed,
                    "total_scanned": n.total_scanned,
                    "total_hits": n.total_hits,
                    "last_heartbeat_secs_ago": n.last_heartbeat_age_secs as f64,
                })
            })
            .collect();

        let hits_json: Vec<Value> = hits
            .iter()
            .take(100)
            .map(|h| {
                let disc = fmt_unix_iso(h.discovered_at);
                json!({
                    "address": h.address,
                    "source": h.masked_source,
                    "poc_id": h.poc_id,
                    "node_id": h.node_id,
                    "task_id": "",
                    "discovered_at": disc,
                    "received_at": disc,
                })
            })
            .collect();

        let mut by_poc_map = serde_json::Map::new();
        for s in &stats.by_poc {
            by_poc_map.insert(
                s.poc_id.clone(),
                json!({
                    "files_processed": s.tasks_done,
                    "mnemonics_scanned": s.mnemonic_scanned.saturating_add(s.privkey_scanned),
                    "hits": s.hits,
                    "last_time": fmt_unix_iso(s.last_updated),
                }),
            );
        }
        let by_node_vec: Vec<Value> = stats
            .by_node
            .iter()
            .map(|n| {
                json!({
                    "node_id": n.node_id,
                    "poc_id": n.poc_id,
                    "tasks": n.tasks_done,
                    "scanned": n.scanned,
                    "hits": n.hits,
                    "last_time": fmt_unix_iso(n.last_activity),
                })
            })
            .collect();

        let mut poc_progress_map = serde_json::Map::new();
        for (poc_id, pr) in &db_progress {
            poc_progress_map.insert(
                poc_id.clone(),
                json!({
                    "batch_num": pr.batch_num,
                    "current_index": pr.current_index,
                    "total_generated": pr.total_generated,
                    "total_space": pr.total_space,
                    "timestamp": fmt_unix_iso(pr.updated_at),
                }),
            );
        }
        for p in &pocs.pocs {
            if !poc_progress_map.contains_key(&p.id)
                && (p.total_space > 0 || p.generated_count > 0 || p.current_index > 0 || p.batch_num > 0)
            {
                poc_progress_map.insert(
                    p.id.clone(),
                    json!({
                        "batch_num": p.batch_num,
                        "current_index": p.current_index,
                        "total_generated": p.generated_count,
                        "total_space": p.total_space,
                        "timestamp": "",
                    }),
                );
            }
        }

        let mut grouped: std::collections::BTreeMap<String, Vec<Value>> =
            std::collections::BTreeMap::new();
        for p in &pocs.pocs {
            let product = if !p.product.trim().is_empty() {
                p.product.trim().to_string()
            } else if !p.vendor.trim().is_empty() {
                p.vendor.trim().to_string()
            } else {
                p.id.clone()
            };
            let affected_versions: Vec<String> = p
                .affected_versions
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .collect();
            grouped.entry(product).or_default().push(json!({
                "id": p.id,
                "name": p.name,
                "vendor": p.vendor,
                "severity": p.severity,
                "generation_speed": p.speed_hint,
                "coverage_time_range": p.coverage_range,
                "affected_versions": affected_versions,
                "output_type": p.output_type,
                "is_fixed": p.is_fixed,
                "public": p.public,
                "note": p.note,
            }));
        }
        let mut poc_list_groups: Vec<Value> = grouped
            .into_iter()
            .map(|(product, mut items)| {
                items.sort_by(|a, b| {
                    let pa = a.get("public").and_then(Value::as_bool).unwrap_or(false);
                    let pb = b.get("public").and_then(Value::as_bool).unwrap_or(false);
                    pb.cmp(&pa)
                });
                json!({
                    "product": product,
                    "pocs": items,
                })
            })
            .collect();
        poc_list_groups.sort_by(|a, b| {
            let has_pub = |g: &Value| {
                g.get("pocs")
                    .and_then(Value::as_array)
                    .is_some_and(|arr| {
                        arr.iter()
                            .any(|p| p.get("public").and_then(Value::as_bool).unwrap_or(false))
                    })
            };
            has_pub(b).cmp(&has_pub(a))
        });

        let poc_running_vec: Vec<Value> = pocs
            .pocs
            .iter()
            .filter(|p| p.running)
            .map(|p| {
                let elapsed = if p.started_at > 0 {
                    (now_ts - p.started_at).max(0)
                } else {
                    0
                };
                json!({
                    "poc_id": p.id,
                    "poc_name": p.name,
                    "status": "running",
                    "elapsed_secs": elapsed,
                })
            })
            .collect();

        let all_payload = json!({
            "generated_at": exported_at,
            "refresh_interval": "2 minutes",
            "dispatching": ov.dispatch_enabled,
            "cluster": {
                "total_nodes": ov.total_nodes,
                "online_nodes": online_nodes,
                "total_speed": ov.total_speed,
                "total_scanned": ov.total_scanned,
                "total_hits": ov.total_hits,
                "pending_tasks": ov.pending_tasks,
                "assigned_tasks": ov.assigned_tasks,
                "completed_tasks": ov.completed_tasks,
            },
            "sysinfo": {
                "hostname": sys.hostname,
                "cpu_usage": f64::from(sys.cpu_usage),
                "memory_used_mb": sys.used_memory_mb,
                "memory_total_mb": sys.total_memory_mb,
                "uptime_secs": sys.uptime_secs,
            },
            "nodes": nodes_json,
            "recent_hits": hits_json,
            "stats": {
                "by_poc": Value::Object(by_poc_map),
                "by_node": by_node_vec,
            },
            "poc_progress": Value::Object(poc_progress_map),
            "poc_list": poc_list_groups,
            "poc_running": poc_running_vec,
        });

        let redacted_json = build_tuomin_dashboard_json(&all_payload);

        let all_path = exports_dir.join("all.json");
        let all_tmp = exports_dir.join(".all.json.tmp");
        let redacted_path = exports_dir.join("tuomin_all.json");
        let redacted_tmp = exports_dir.join(".tuomin_all.json.tmp");

        tokio::fs::write(
            &all_tmp,
            serde_json::to_string_pretty(&all_payload).unwrap_or_default(),
        )
        .await
        .map_err(|e| format!("写入 all.json 临时文件失败: {e}"))?;
        tokio::fs::rename(&all_tmp, &all_path)
            .await
            .map_err(|e| format!("原子替换 all.json 失败: {e}"))?;

        tokio::fs::write(&redacted_tmp, &redacted_json)
            .await
            .map_err(|e| format!("写入 tuomin_all.json 临时文件失败: {e}"))?;
        tokio::fs::rename(&redacted_tmp, &redacted_path)
            .await
            .map_err(|e| format!("原子替换 tuomin_all.json 失败: {e}"))?;

        {
            let mut rt = self
                .runtime
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            rt.last_export_at = exported_at.clone();
        }

        self.db
            .record_audit("SCANNER_EXPORT", "exported all.json & tuomin_all.json")
            .await;
        Ok((
            ExportNowResp {
                all_path: all_path.display().to_string(),
                redacted_path: redacted_path.display().to_string(),
                exported_at,
                total_scanned: ov.total_scanned,
                total_hits: ov.total_hits,
            },
            redacted_json,
        ))
    }
}
