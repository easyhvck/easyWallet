//! easywallet-worker — 纯运行计算节点（零 Web UI、零 HTTP 监听端口、零前端资源）。
//!
//! 负责：
//! 1. 生成稳定 Machine ID 并向后端 Master 注册
//! 2. 加载本地 UTXO 地址集（CPU BinaryFuse8 + GPU BinaryFuse16 + Hash160 零误报精确校验）
//! 3. 启动 CUDA GPU 双缓冲扫描引擎（12词+24词逐字节密码学自检，无 GPU 时平滑降级至 CPU）
//! 4. 5s 心跳循环接收 Master 控制指令（取消任务 / 切换计算模式 / 执行远程基准测试）
//! 5. 三段异步流水线（预取拉取 -> GPU/CPU 计算 -> 异步落盘与上报），保持 GPU 满载且 CPU 可控

mod cache;
mod cuda;
mod derive;
mod gpu;
mod utxo;

use cache::LocalCacheDb;
use chrono::Utc;
use cuda::GpuScanner;
use derive::{
    decode_privkey_bytes, derive_btc_addresses, derive_from_private_key, synth_benchmark_mnemonics,
};
use easywallet_local_shared::{
    ApiEnvelope, NodeRegisterResp, RegisterNodeReq, WorkerBatchResultsReq, WorkerBenchResultReq,
    WorkerBenchTask, WorkerHeartbeatReq, WorkerHeartbeatResp, WorkerHitItem, WorkerTaskHitsReq,
    WorkerTaskPayload, WorkerTaskPullReq, WorkerTaskPullResp, WorkerTaskResultReq,
};
use gpu::probe_gpu_telemetry;
use rayon::prelude::*;
use reqwest::Client;
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{mpsc as std_mpsc, Arc, Mutex};
use std::time::{Duration, Instant};
use sysinfo::System;
use tokio::sync::{mpsc, oneshot, Mutex as TokioMutex};
use utxo::{load_utxo_index, UtxoIndex};

struct WorkerCli {
    server: String,
    token: String,
    folder: PathBuf,
    utxo_path: Option<PathBuf>,
    depth: u32,
    threads: usize,
    mode: String,
    node_id_override: Option<String>,
}

fn parse_args() -> Result<WorkerCli, String> {
    let mut server = std::env::var("EASYWALLET_MASTER_URL").unwrap_or_default();
    let mut token = std::env::var("EASYWALLET_CLUSTER_TOKEN").unwrap_or_default();
    let mut folder = PathBuf::from(
        std::env::var("EASYWALLET_WORKER_DIR").unwrap_or_else(|_| "./worker_data".into()),
    );
    let mut utxo_path = std::env::var("EASYWALLET_UTXO_FILE")
        .or_else(|_| std::env::var("EASYWALLET_UTXO_PATH"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let mut depth: u32 = 3;
    let mut threads: usize = 0;
    let mut mode = "auto".to_string();
    let mut node_id_override: Option<String> = None;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--server" | "-s" => {
                if let Some(v) = args.next() {
                    server = v;
                }
            }
            "--token" => {
                if let Some(v) = args.next() {
                    token = v;
                }
            }
            "--folder" | "-F" => {
                if let Some(v) = args.next() {
                    folder = PathBuf::from(v);
                }
            }
            "--utxo" => {
                if let Some(v) = args.next() {
                    let trimmed = v.trim();
                    if !trimmed.is_empty() {
                        utxo_path = Some(PathBuf::from(trimmed));
                    }
                }
            }
            "--depth" => {
                if let Some(v) = args.next() {
                    depth = v.parse::<u32>().unwrap_or(3).clamp(1, 20);
                }
            }
            "--threads" | "-t" => {
                if let Some(v) = args.next() {
                    threads = v.parse::<usize>().unwrap_or(0);
                }
            }
            "--mode" => {
                if let Some(v) = args.next() {
                    mode = v.trim().to_ascii_lowercase();
                }
            }
            "--node-id" => {
                if let Some(v) = args.next() {
                    let trimmed = v.trim();
                    if !trimmed.is_empty() {
                        node_id_override = Some(trimmed.to_string());
                    }
                }
            }
            "--help" | "-h" => {
                println!(
                    "easywallet-worker — 纯运行计算节点（无 Web 界面）\n\
                     用法: easywallet-worker --server <http://master:9022> --token <cluster_token> [选项]\n\
                     选项:\n\
                       --server, -s <url>     后端 Master 集群接入地址 (或 EASYWALLET_MASTER_URL)\n\
                       --token <token>        后端集群 Bearer Token (或 EASYWALLET_CLUSTER_TOKEN)\n\
                       --folder, -F <dir>     本地缓存与运行目录 (默认 ./worker_data)\n\
                       --utxo <file>          utxo_addresses.set 路径 (或 EASYWALLET_UTXO_FILE)\n\
                       --depth <1..20>        BIP44/49/84 派生深度 (默认 3)\n\
                       --threads, -t <n>      CPU 线程数 (0=自动使用半数逻辑核心)\n\
                       --mode <auto|cpu|gpu>  初始计算模式 (默认 auto)\n\
                       --node-id <id>         自定义节点 ID (默认基于本机 Machine ID 生成)"
                );
                std::process::exit(0);
            }
            _ => {}
        }
    }

    let server_trimmed = server.trim().trim_end_matches('/');
    if server_trimmed.is_empty() {
        return Err("必须指定后端 Master 地址 (--server 或 EASYWALLET_MASTER_URL)".into());
    }
    let server_url =
        if server_trimmed.starts_with("http://") || server_trimmed.starts_with("https://") {
            server_trimmed.to_string()
        } else {
            format!("http://{server_trimmed}")
        };

    Ok(WorkerCli {
        server: server_url,
        token: token.trim().to_string(),
        folder,
        utxo_path,
        depth,
        threads,
        mode,
        node_id_override,
    })
}

fn generate_machine_id() -> String {
    let raw = read_machine_raw_id();
    let digest = Sha256::digest(raw.as_bytes());
    hex::encode(&digest[..8])
}

fn read_machine_raw_id() -> String {
    if let Ok(id) = std::fs::read_to_string("/etc/machine-id") {
        let t = id.trim();
        if !t.is_empty() {
            return t.to_string();
        }
    }
    if let Ok(output) = std::process::Command::new("ioreg")
        .args(["-rd1", "-c", "IOPlatformExpertDevice"])
        .output()
    {
        let text = String::from_utf8_lossy(&output.stdout);
        for line in text.lines() {
            if line.contains("IOPlatformUUID") {
                if let Some(uuid) = line.split('"').nth(3) {
                    if !uuid.is_empty() {
                        return uuid.to_string();
                    }
                }
            }
        }
    }
    System::host_name().unwrap_or_else(|| "easywallet-worker".into())
}

enum GpuCommand {
    ScanMnemonics {
        batch: Arc<Vec<String>>,
        depth: u32,
        reply: oneshot::Sender<Result<Vec<usize>, String>>,
    },
    ScanPrivkeys {
        keys: Vec<(usize, [u8; 32], bool)>,
        reply: oneshot::Sender<Result<Vec<usize>, String>>,
    },
    Benchmark {
        samples: Vec<String>,
        depth: u32,
        reply: oneshot::Sender<Result<f64, String>>,
    },
    Shutdown,
}

struct GpuHandle {
    tx: std_mpsc::Sender<GpuCommand>,
    device_name: String,
    fuse_vram_mb: f64,
}

impl GpuHandle {
    /// 在独立 OS 线程上初始化 CUDA 上下文（固定线程亲和性，零上下文切换开销）。
    async fn start(utxo: Option<Arc<UtxoIndex>>) -> Result<Self, String> {
        let (init_tx, init_rx) = oneshot::channel::<Result<(String, f64), String>>();
        let (cmd_tx, cmd_rx) = std_mpsc::channel::<GpuCommand>();

        std::thread::Builder::new()
            .name("cuda-gpu-engine".to_string())
            .spawn(move || {
                let mut scanner = match GpuScanner::init(utxo.as_deref()) {
                    Ok(s) => {
                        let info = (s.device_name.clone(), s.fuse_vram_mb());
                        let _ = init_tx.send(Ok(info));
                        s
                    }
                    Err(e) => {
                        let _ = init_tx.send(Err(e));
                        return;
                    }
                };
                while let Ok(cmd) = cmd_rx.recv() {
                    match cmd {
                        GpuCommand::ScanMnemonics {
                            batch,
                            depth,
                            reply,
                        } => {
                            let res = scanner.scan_mnemonics(&batch, depth);
                            let _ = reply.send(res);
                        }
                        GpuCommand::ScanPrivkeys { keys, reply } => {
                            let res = scanner.scan_privkeys(&keys);
                            let _ = reply.send(res);
                        }
                        GpuCommand::Benchmark {
                            samples,
                            depth,
                            reply,
                        } => {
                            let res = scanner.benchmark_mnemonics(&samples, depth);
                            let _ = reply.send(res);
                        }
                        GpuCommand::Shutdown => break,
                    }
                }
            })
            .map_err(|e| format!("创建 CUDA 引擎线程失败: {e}"))?;

        let (device_name, fuse_vram_mb) = init_rx
            .await
            .map_err(|_| "CUDA 引擎初始化线程异常退出".to_string())??;

        Ok(Self {
            tx: cmd_tx,
            device_name,
            fuse_vram_mb,
        })
    }

    async fn scan_mnemonics(
        &self,
        batch: Arc<Vec<String>>,
        depth: u32,
    ) -> Result<Vec<usize>, String> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(GpuCommand::ScanMnemonics {
                batch,
                depth,
                reply: reply_tx,
            })
            .map_err(|_| "CUDA 引擎通道已关闭".to_string())?;
        reply_rx
            .await
            .map_err(|_| "CUDA 引擎未返回扫描结果".to_string())?
    }

    async fn scan_privkeys(&self, keys: Vec<(usize, [u8; 32], bool)>) -> Result<Vec<usize>, String> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(GpuCommand::ScanPrivkeys {
                keys,
                reply: reply_tx,
            })
            .map_err(|_| "CUDA 引擎通道已关闭".to_string())?;
        reply_rx
            .await
            .map_err(|_| "CUDA 引擎未返回私钥扫描结果".to_string())?
    }

    async fn benchmark(&self, samples: Vec<String>, depth: u32) -> Result<f64, String> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(GpuCommand::Benchmark {
                samples,
                depth,
                reply: reply_tx,
            })
            .map_err(|_| "CUDA 引擎通道已关闭".to_string())?;
        reply_rx
            .await
            .map_err(|_| "CUDA 引擎未返回基准测速结果".to_string())?
    }

    fn shutdown(&self) {
        let _ = self.tx.send(GpuCommand::Shutdown);
    }
}

struct FinishedTaskReport {
    task_id: String,
    poc_id: String,
    scanned: i64,
    hits: Vec<WorkerHitItem>,
}

struct WorkerState {
    node_id: String,
    hostname: String,
    cpu_name: String,
    gpu_name: String,
    gpu_available: bool,
    gpu_engine: Option<Arc<GpuHandle>>,
    server_url: String,
    token: String,
    client: Client,
    cache: LocalCacheDb,
    utxo: Option<Arc<UtxoIndex>>,
    speed_bits: AtomicU64,
    total_scanned: AtomicI64,
    total_hits: AtomicI64,
    current_task_id: TokioMutex<Option<String>>,
    cancel_requested: AtomicBool,
    compute_mode: Mutex<String>,
    shutdown: AtomicBool,
}

impl WorkerState {
    fn auth_header(&self) -> String {
        format!("Bearer {}", self.token)
    }

    fn current_speed(&self) -> f64 {
        f64::from_bits(self.speed_bits.load(Ordering::Relaxed))
    }

    fn set_speed(&self, v: f64) {
        self.speed_bits.store(v.to_bits(), Ordering::Relaxed);
    }

    fn current_mode(&self) -> String {
        self.compute_mode
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn set_mode(&self, m: String) {
        *self
            .compute_mode
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = m;
    }
}

async fn wait_for_master(client: &Client, server_url: &str, token: &str) {
    println!("[worker] 正在连接后端 Master: {server_url} ...");
    loop {
        let mut req = client
            .get(format!("{server_url}/health"))
            .timeout(Duration::from_secs(5));
        if !token.is_empty() {
            req = req.header("Authorization", format!("Bearer {token}"));
        }
        match req.send().await {
            Ok(resp) if resp.status().is_success() => {
                println!("[worker] 后端 Master 已连通");
                return;
            }
            Ok(resp) => {
                eprintln!(
                    "[worker] Master 返回 HTTP {}，3 秒后重试...",
                    resp.status().as_u16()
                );
            }
            Err(e) => {
                eprintln!("[worker] 无法连接 Master ({e})，3 秒后重试...");
            }
        }
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
}

async fn register_node(st: &WorkerState) {
    loop {
        if st.shutdown.load(Ordering::SeqCst) {
            return;
        }
        let payload = RegisterNodeReq {
            node_id: st.node_id.clone(),
            hostname: st.hostname.clone(),
            cpu_name: st.cpu_name.clone(),
            gpu_name: st.gpu_name.clone(),
            gpu_available: st.gpu_available,
            compute_mode: st.current_mode(),
            speed: st.current_speed(),
        };
        let mut req = st
            .client
            .post(format!("{}/api/node/register", st.server_url))
            .json(&payload)
            .timeout(Duration::from_secs(10));
        if !st.token.is_empty() {
            req = req.header("Authorization", st.auth_header());
        }
        match req.send().await {
            Ok(resp) if resp.status().is_success() => {
                if let Ok(env) = resp.json::<ApiEnvelope<NodeRegisterResp>>().await {
                    if env.success {
                        println!(
                            "[worker] 节点注册成功: node_id={} host={} mode={} speed={:.1}/s",
                            st.node_id,
                            st.hostname,
                            st.current_mode(),
                            st.current_speed()
                        );
                        return;
                    }
                    eprintln!("[worker] 注册被拒绝: {:?}", env.error);
                } else {
                    println!("[worker] 节点注册成功: node_id={}", st.node_id);
                    return;
                }
            }
            Ok(resp) if resp.status().as_u16() == 409 => {
                eprintln!(
                    "[worker] 节点 ID {} 已在线 (409 Conflict)，请勿重复启动同一计算节点，10 秒后重试...",
                    st.node_id
                );
                tokio::time::sleep(Duration::from_secs(10)).await;
                continue;
            }
            Ok(resp) if resp.status().as_u16() == 401 || resp.status().as_u16() == 403 => {
                eprintln!(
                    "[worker] 集群 Token 鉴权失败 (HTTP {})，请检查 --token 配置，5 秒后重试...",
                    resp.status().as_u16()
                );
            }
            Ok(resp) => {
                eprintln!(
                    "[worker] 注册返回 HTTP {}，5 秒后重试...",
                    resp.status().as_u16()
                );
            }
            Err(e) => {
                eprintln!("[worker] 注册网络异常: {e}，5 秒后重试...");
            }
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

async fn run_startup_benchmark(
    utxo: Option<Arc<UtxoIndex>>,
    gpu_engine: Option<Arc<GpuHandle>>,
    use_gpu: bool,
    depth: u32,
) -> f64 {
    if use_gpu {
        if let Some(gpu) = gpu_engine {
            let samples = synth_benchmark_mnemonics(8_192);
            match gpu.benchmark(samples, depth).await {
                Ok(speed) if speed > 0.0 => return speed,
                Ok(_) => {}
                Err(e) => eprintln!("! [worker] GPU 启动基准测速失败 ({e})，回退 CPU 测速"),
            }
        }
    }

    let sample_count = 400usize;
    let res = tokio::task::spawn_blocking(move || {
        let samples = synth_benchmark_mnemonics(sample_count);
        let started = Instant::now();
        let checked: usize = samples
            .par_iter()
            .map(|m| {
                if let Ok(addrs) = derive_btc_addresses(m, depth) {
                    if let Some(ref idx) = utxo {
                        for (_, a) in &addrs {
                            let _ = idx.contains(a);
                        }
                    }
                }
                1usize
            })
            .sum();
        let secs = started.elapsed().as_secs_f64().max(0.001);
        (checked as f64) / secs
    })
    .await;
    res.unwrap_or(0.0)
}

async fn execute_remote_bench(st: Arc<WorkerState>, task: WorkerBenchTask) {
    println!(
        "[worker] 收到 Master 远程基准测试任务: bench_id={} type={} lines={}",
        task.bench_id,
        task.input_type,
        task.lines.len()
    );
    let utxo = st.utxo.clone();
    let input_type = task.input_type.clone();
    let lines = task.lines.clone();
    let depth = task.depth.clamp(1, 20);
    let node_id = st.node_id.clone();
    let mode = st.current_mode();

    let started = Instant::now();
    let outcome = tokio::task::spawn_blocking(move || {
        let utxo_ready = utxo.is_some();
        let utxo_cnt = utxo.as_ref().map(|u| u.count).unwrap_or(0);
        let mut out = vec![format!(
            "=== Worker 节点基准测试 | node={node_id} | mode={mode} | type={input_type} | 条目={} | UTXO={} ===",
            lines.len(),
            if utxo_ready {
                format!("已加载 {utxo_cnt} 条")
            } else {
                "未加载（仅验证派生）".into()
            }
        )];
        let mut matched = 0usize;
        for (idx, line) in lines.iter().enumerate() {
            let row = idx + 1;
            if input_type == "address" {
                let hit = utxo.as_ref().is_some_and(|u| u.contains(line));
                if hit {
                    matched += 1;
                }
                out.push(format!(
                    "#{row} [ADDR] {line} => {}",
                    if !utxo_ready {
                        "UTXO未加载"
                    } else if hit {
                        "HIT ✓"
                    } else {
                        "miss"
                    }
                ));
            } else if input_type == "privkey" {
                match derive_from_private_key(line) {
                    Ok(addrs) => {
                        for (kind, addr) in addrs {
                            let hit = utxo.as_ref().is_some_and(|u| u.contains(&addr));
                            if hit {
                                matched += 1;
                            }
                            out.push(format!(
                                "#{row} [{kind}] {addr} => {}",
                                if !utxo_ready {
                                    "DERIVED"
                                } else if hit {
                                    "HIT ✓"
                                } else {
                                    "miss"
                                }
                            ));
                        }
                    }
                    Err(e) => out.push(format!("#{row} [ERROR] 私钥无效: {e}")),
                }
            } else {
                match derive_btc_addresses(line, depth) {
                    Ok(addrs) => {
                        for (path, addr) in addrs {
                            let hit = utxo.as_ref().is_some_and(|u| u.contains(&addr));
                            if hit {
                                matched += 1;
                            }
                            out.push(format!(
                                "#{row} [{path}] {addr} => {}",
                                if !utxo_ready {
                                    "DERIVED"
                                } else if hit {
                                    "HIT ✓"
                                } else {
                                    "miss"
                                }
                            ));
                        }
                    }
                    Err(e) => out.push(format!("#{row} [ERROR] 助记词无效: {e}")),
                }
            }
        }
        (out, matched, lines.len())
    })
    .await;

    let elapsed_ms = u64::try_from(started.elapsed().as_millis())
        .unwrap_or(1)
        .max(1);
    let (mut result_lines, matched_count, total_checked) = match outcome {
        Ok(v) => v,
        Err(e) => (vec![format!("[ERROR] Worker 基准线程失败: {e}")], 0, 0),
    };
    result_lines.push(format!(
        "=== Worker 完成: 耗时 {elapsed_ms} ms | 命中 {matched_count} ==="
    ));

    let payload = WorkerBenchResultReq {
        bench_id: task.bench_id,
        node_id: st.node_id.clone(),
        matched_count,
        total_checked,
        duration_ms: elapsed_ms,
        lines: result_lines,
    };
    let mut req = st
        .client
        .post(format!("{}/api/bench/result", st.server_url))
        .json(&payload)
        .timeout(Duration::from_secs(15));
    if !st.token.is_empty() {
        req = req.header("Authorization", st.auth_header());
    }
    if let Err(e) = req.send().await {
        eprintln!("[worker] 回传基准测试结果失败: {e}");
    }
}

async fn heartbeat_loop(st: Arc<WorkerState>) {
    let mut sys = System::new();
    sys.refresh_cpu_all();
    tokio::time::sleep(sysinfo::MINIMUM_CPU_UPDATE_INTERVAL + Duration::from_millis(100)).await;
    let mut interval = tokio::time::interval(Duration::from_secs(5));
    loop {
        interval.tick().await;
        if st.shutdown.load(Ordering::SeqCst) {
            break;
        }
        sys.refresh_cpu_usage();
        sys.refresh_memory();
        let raw_cpu = sys.global_cpu_usage();
        let cpu_usage = if raw_cpu.is_finite() {
            raw_cpu.clamp(0.0, 100.0)
        } else {
            0.0
        };
        let total_mem = sys.total_memory().max(1);
        let mem_usage = (sys.used_memory() as f32 / total_mem as f32) * 100.0;
        let gpu_tel = if st.gpu_available {
            tokio::task::spawn_blocking(probe_gpu_telemetry)
                .await
                .unwrap_or_default()
        } else {
            gpu::GpuTelemetry::default()
        };
        let current_task_id = st.current_task_id.lock().await.clone();

        let payload = WorkerHeartbeatReq {
            node_id: st.node_id.clone(),
            speed: st.current_speed(),
            total_scanned: st.total_scanned.load(Ordering::Relaxed),
            total_hits: st.total_hits.load(Ordering::Relaxed),
            gpu_utilization: gpu_tel.utilization,
            current_task_id: current_task_id.clone(),
            cpu_usage,
            memory_usage: mem_usage,
            gpu_memory_used_mb: gpu_tel.memory_used_mb,
            gpu_memory_total_mb: gpu_tel.memory_total_mb,
            gpu_temp_c: gpu_tel.temp_c,
            compute_mode: st.current_mode(),
        };

        let mut req = st
            .client
            .post(format!("{}/api/node/heartbeat", st.server_url))
            .json(&payload)
            .timeout(Duration::from_secs(8));
        if !st.token.is_empty() {
            req = req.header("Authorization", st.auth_header());
        }

        if let Ok(resp) = req.send().await {
            if resp.status().is_success() {
                if let Ok(env) = resp.json::<ApiEnvelope<WorkerHeartbeatResp>>().await {
                    if let Some(hb) = env.data {
                        if let Some(ref cur) = current_task_id {
                            if hb.cancel_tasks.iter().any(|c| c == cur) {
                                println!("[worker] 收到 Master 取消任务指令: {cur}");
                                st.cancel_requested.store(true, Ordering::SeqCst);
                            }
                        }
                        if let Some(new_mode) = hb.switch_compute_mode {
                            let target =
                                if new_mode.eq_ignore_ascii_case("gpu") && st.gpu_engine.is_some() {
                                    "gpu".to_string()
                                } else {
                                    "cpu".to_string()
                                };
                            println!("[worker] 切换计算模式 -> {target}");
                            st.set_mode(target);
                        }
                        if let Some(bench_task) = hb.bench_task {
                            let st_c = st.clone();
                            tokio::spawn(async move {
                                execute_remote_bench(st_c, bench_task).await;
                            });
                        }
                    }
                }
            }
        }
    }
}

async fn report_retry_loop(st: Arc<WorkerState>) {
    let mut interval = tokio::time::interval(Duration::from_secs(2));
    loop {
        interval.tick().await;
        if st.shutdown.load(Ordering::SeqCst) {
            break;
        }
        if let Ok(pending_hits) = st.cache.list_unreported_hits(50).await {
            if !pending_hits.is_empty() {
                let first_task = pending_hits[0].task_id.clone();
                let first_poc = pending_hits[0].poc_id.clone();
                let mut ids = Vec::new();
                let mut items = Vec::new();
                for h in pending_hits {
                    if h.task_id == first_task && h.poc_id == first_poc {
                        ids.push(h.id);
                        items.push(h.item);
                    }
                }
                let payload = WorkerTaskHitsReq {
                    node_id: st.node_id.clone(),
                    task_id: first_task,
                    poc_id: first_poc,
                    hits: items,
                };
                let mut req = st
                    .client
                    .post(format!("{}/api/task/hits", st.server_url))
                    .json(&payload)
                    .timeout(Duration::from_secs(10));
                if !st.token.is_empty() {
                    req = req.header("Authorization", st.auth_header());
                }
                if let Ok(resp) = req.send().await {
                    if resp.status().is_success() {
                        st.cache.mark_hits_reported(&ids).await;
                    }
                }
            }
        }

        if let Ok(pending_results) = st.cache.list_unreported_results(20).await {
            if !pending_results.is_empty() {
                let tids: Vec<String> = pending_results.iter().map(|r| r.task_id.clone()).collect();
                let payload = WorkerBatchResultsReq {
                    results: pending_results,
                };
                let mut req = st
                    .client
                    .post(format!("{}/api/task/batch_results", st.server_url))
                    .json(&payload)
                    .timeout(Duration::from_secs(15));
                if !st.token.is_empty() {
                    req = req.header("Authorization", st.auth_header());
                }
                if let Ok(resp) = req.send().await {
                    if resp.status().is_success() {
                        st.cache.mark_task_results_reported(&tids).await;
                    }
                }
            }
        }
    }
}

fn verify_candidates_cpu(
    batch: &[String],
    candidate_indices: &[usize],
    task_type: &str,
    depth: u32,
    utxo: Option<&UtxoIndex>,
) -> Vec<WorkerHitItem> {
    let Some(idx) = utxo else {
        return Vec::new();
    };
    let mut hits = Vec::new();
    for &i in candidate_indices {
        let Some(line) = batch.get(i) else { continue };
        let derived = if task_type == "privkey" {
            derive_from_private_key(line)
        } else {
            derive_btc_addresses(line, depth)
        };
        if let Ok(addrs) = derived {
            for (_label, addr) in addrs {
                if idx.contains(&addr) {
                    hits.push(WorkerHitItem {
                        source: line.clone(),
                        address: addr,
                        discovered_at: Utc::now().timestamp(),
                    });
                }
            }
        }
    }
    hits
}

async fn scan_batch_compute(
    st: &Arc<WorkerState>,
    task: &WorkerTaskPayload,
) -> Option<(i64, Vec<WorkerHitItem>, f64)> {
    *st.current_task_id.lock().await = Some(task.task_id.clone());
    st.cancel_requested.store(false, Ordering::SeqCst);

    let mode = st.current_mode();
    let depth = task.depth.clamp(1, 20);
    let started = Instant::now();

    // GPU fast path: CUDA full pipeline + BinaryFuse16 VRAM filter + exact CPU candidate check
    if mode == "gpu" {
        if let Some(ref gpu) = st.gpu_engine {
            let batch_arc = Arc::new(task.batch.clone());
            let scanned = i64::try_from(batch_arc.len()).unwrap_or(0);
            let gpu_res = if task.task_type == "privkey" {
                let b_dec = batch_arc.clone();
                let decoded = tokio::task::spawn_blocking(move || {
                    b_dec
                        .par_iter()
                        .enumerate()
                        .filter_map(|(i, line)| {
                            decode_privkey_bytes(line)
                                .ok()
                                .map(|(bytes, comp)| (i, bytes, comp))
                        })
                        .collect::<Vec<_>>()
                })
                .await
                .unwrap_or_default();
                gpu.scan_privkeys(decoded).await
            } else {
                gpu.scan_mnemonics(batch_arc.clone(), depth).await
            };

            match gpu_res {
                Ok(candidates) => {
                    *st.current_task_id.lock().await = None;
                    if st.cancel_requested.load(Ordering::SeqCst) {
                        println!("[worker] 任务 {} 已中止", task.task_id);
                        return None;
                    }
                    let hits = if candidates.is_empty() {
                        Vec::new()
                    } else {
                        let utxo_c = st.utxo.clone();
                        let b_c = batch_arc.clone();
                        let t_c = task.task_type.clone();
                        tokio::task::spawn_blocking(move || {
                            verify_candidates_cpu(&b_c, &candidates, &t_c, depth, utxo_c.as_deref())
                        })
                        .await
                        .unwrap_or_default()
                    };
                    let secs = started.elapsed().as_secs_f64().max(0.001);
                    let speed = (scanned as f64) / secs;
                    return Some((scanned, hits, speed));
                }
                Err(e) => {
                    eprintln!(
                        "! [worker] GPU 扫描批次 {} 失败 ({e})，本批次自动回退 CPU 校验",
                        task.task_id
                    );
                }
            }
        }
    }

    // CPU fallback path (bounded by Rayon thread pool = ~50% CPU)
    let utxo = st.utxo.clone();
    let cancel_flag = Arc::new(AtomicBool::new(false));
    let cancel_poll = cancel_flag.clone();
    let st_cancel = st.clone();
    let watcher = tokio::spawn(async move {
        loop {
            if st_cancel.cancel_requested.load(Ordering::SeqCst)
                || st_cancel.shutdown.load(Ordering::SeqCst)
            {
                cancel_poll.store(true, Ordering::SeqCst);
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    });

    let batch = task.batch.clone();
    let task_type = task.task_type.clone();
    let scan_res = tokio::task::spawn_blocking(move || {
        let scanned_counter = AtomicI64::new(0);
        let hits: Vec<WorkerHitItem> = batch
            .par_iter()
            .flat_map(|line| {
                if cancel_flag.load(Ordering::Relaxed) {
                    return Vec::new();
                }
                scanned_counter.fetch_add(1, Ordering::Relaxed);
                let derived_addrs: Vec<String> = if task_type == "privkey" {
                    derive_from_private_key(line)
                        .map(|v| v.into_iter().map(|(_, a)| a).collect())
                        .unwrap_or_default()
                } else {
                    derive_btc_addresses(line, depth)
                        .map(|v| v.into_iter().map(|(_, a)| a).collect())
                        .unwrap_or_default()
                };
                let mut local_hits = Vec::new();
                if let Some(ref idx) = utxo {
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
        (scanned_counter.load(Ordering::Relaxed), hits)
    })
    .await;

    watcher.abort();
    *st.current_task_id.lock().await = None;

    if st.cancel_requested.load(Ordering::SeqCst) {
        println!("[worker] 任务 {} 已中止", task.task_id);
        return None;
    }

    if let Ok((scanned, hits)) = scan_res {
        let secs = started.elapsed().as_secs_f64().max(0.001);
        let speed = (scanned as f64) / secs;
        Some((scanned, hits, speed))
    } else {
        None
    }
}

/// Stage 1: 异步预取拉取任务，保证 GPU 永远有下一批就绪数据（零 HTTP 等待空窗）。
async fn prefetch_pull_loop(st: Arc<WorkerState>, task_tx: mpsc::Sender<WorkerTaskPayload>) {
    loop {
        if st.shutdown.load(Ordering::SeqCst) {
            break;
        }
        let Ok(permit) = task_tx.reserve().await else {
            break;
        };
        if st.shutdown.load(Ordering::SeqCst) {
            break;
        }
        let pull_req = WorkerTaskPullReq {
            node_id: st.node_id.clone(),
        };
        let mut req = st
            .client
            .post(format!("{}/api/task/pull", st.server_url))
            .json(&pull_req)
            .timeout(Duration::from_secs(40));
        if !st.token.is_empty() {
            req = req.header("Authorization", st.auth_header());
        }
        match req.send().await {
            Ok(resp) if resp.status().is_success() => {
                if let Ok(env) = resp.json::<ApiEnvelope<WorkerTaskPullResp>>().await {
                    if let Some(Some(task)) = env.data.map(|d| d.task) {
                        permit.send(task);
                        continue;
                    }
                }
                drop(permit);
                tokio::time::sleep(Duration::from_millis(150)).await;
            }
            Ok(resp) => {
                drop(permit);
                eprintln!(
                    "[worker] 拉取任务返回 HTTP {}，2 秒后重试...",
                    resp.status().as_u16()
                );
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
            Err(e) => {
                drop(permit);
                eprintln!("[worker] 拉取任务异常: {e}，3 秒后重试...");
                tokio::time::sleep(Duration::from_secs(3)).await;
            }
        }
    }
}

/// Stage 2: 计算流水线消费预取批次；GPU 模式下自动合并已就绪同类型预取批次以消除 SM 尾波空转并激活双流重叠。
async fn compute_worker_loop(
    st: Arc<WorkerState>,
    mut task_rx: mpsc::Receiver<WorkerTaskPayload>,
    report_tx: mpsc::Sender<FinishedTaskReport>,
) {
    let mut carryover: Option<WorkerTaskPayload> = None;
    loop {
        if st.shutdown.load(Ordering::SeqCst) {
            break;
        }
        let first = match carryover.take() {
            Some(t) => t,
            None => match task_rx.recv().await {
                Some(t) => t,
                None => break,
            },
        };
        if st.shutdown.load(Ordering::SeqCst) {
            break;
        }

        // GPU 助记词模式：非阻塞合并已预取就绪的同类型同深度批次（最高 4 批 / 40,000 条），
        // 充分填满 GPU SM 并触发 Stream 0/1 双缓冲重叠；空闲时仅 1 批立即执行零延迟。
        if st.current_mode() == "gpu"
            && st.gpu_engine.is_some()
            && first.task_type != "privkey"
            && first.batch.len() < 32_768
        {
            let target_depth = first.depth.clamp(1, 20);
            let mut group = vec![first];
            let mut total_items = group[0].batch.len();
            while group.len() < 4 && total_items < 32_768 {
                match task_rx.try_recv() {
                    Ok(next) => {
                        if next.task_type != "privkey"
                            && next.depth.clamp(1, 20) == target_depth
                            && total_items + next.batch.len() <= 40_960
                        {
                            total_items += next.batch.len();
                            group.push(next);
                        } else {
                            carryover = Some(next);
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }

            if group.len() > 1 {
                if let Some(ref gpu) = st.gpu_engine {
                    *st.current_task_id.lock().await = Some(group[0].task_id.clone());
                    st.cancel_requested.store(false, Ordering::SeqCst);
                    let started = Instant::now();

                    let mut combined = Vec::with_capacity(total_items);
                    let mut spans: Vec<(usize, usize)> = Vec::with_capacity(group.len());
                    for t in &group {
                        let start = combined.len();
                        combined.extend(t.batch.iter().cloned());
                        spans.push((start, combined.len()));
                    }
                    let combined_arc = Arc::new(combined);
                    match gpu.scan_mnemonics(combined_arc.clone(), target_depth).await {
                        Ok(candidates) => {
                            *st.current_task_id.lock().await = None;
                            if st.cancel_requested.load(Ordering::SeqCst) {
                                println!("[worker] 合并批次任务已中止");
                                continue;
                            }
                            let mut per_task_cands: Vec<Vec<usize>> = vec![Vec::new(); group.len()];
                            for idx in candidates {
                                if let Some((ti, &(s, _))) = spans
                                    .iter()
                                    .enumerate()
                                    .find(|(_, &(s, e))| idx >= s && idx < e)
                                {
                                    per_task_cands[ti].push(idx - s);
                                }
                            }
                            let secs = started.elapsed().as_secs_f64().max(0.001);
                            let speed = (total_items as f64) / secs;
                            let prev = st.current_speed();
                            let smooth = if prev > 0.0
                                && (speed / prev).clamp(0.2, 5.0) == (speed / prev)
                            {
                                prev * 0.35 + speed * 0.65
                            } else {
                                speed
                            };
                            st.set_speed(smooth);

                            for (t, cands) in group.into_iter().zip(per_task_cands) {
                                let scanned = i64::try_from(t.batch.len()).unwrap_or(0);
                                let hits = if cands.is_empty() {
                                    Vec::new()
                                } else {
                                    let utxo_c = st.utxo.clone();
                                    let b_c = t.batch;
                                    let tt = t.task_type;
                                    tokio::task::spawn_blocking(move || {
                                        verify_candidates_cpu(
                                            &b_c,
                                            &cands,
                                            &tt,
                                            target_depth,
                                            utxo_c.as_deref(),
                                        )
                                    })
                                    .await
                                    .unwrap_or_default()
                                };
                                st.total_scanned.fetch_add(scanned, Ordering::Relaxed);
                                let hit_len = i64::try_from(hits.len()).unwrap_or(0);
                                st.total_hits.fetch_add(hit_len, Ordering::Relaxed);
                                let report = FinishedTaskReport {
                                    task_id: t.task_id,
                                    poc_id: t.poc_id,
                                    scanned,
                                    hits,
                                };
                                if report_tx.send(report).await.is_err() {
                                    return;
                                }
                            }
                            continue;
                        }
                        Err(e) => {
                            *st.current_task_id.lock().await = None;
                            eprintln!(
                                "! [worker] GPU 合并批次失败 ({e})，逐批回退单任务执行"
                            );
                            for t in group {
                                if let Some((scanned, hits, speed)) =
                                    scan_batch_compute(&st, &t).await
                                {
                                    st.set_speed(speed);
                                    st.total_scanned.fetch_add(scanned, Ordering::Relaxed);
                                    st.total_hits.fetch_add(
                                        i64::try_from(hits.len()).unwrap_or(0),
                                        Ordering::Relaxed,
                                    );
                                    if report_tx
                                        .send(FinishedTaskReport {
                                            task_id: t.task_id,
                                            poc_id: t.poc_id,
                                            scanned,
                                            hits,
                                        })
                                        .await
                                        .is_err()
                                    {
                                        return;
                                    }
                                }
                            }
                            continue;
                        }
                    }
                }
            }

            let Some(task) = group.into_iter().next() else {
                continue;
            };
            if let Some((scanned, hits, speed)) = scan_batch_compute(&st, &task).await {
                let prev = st.current_speed();
                let smooth = if prev > 0.0 && (speed / prev).clamp(0.2, 5.0) == (speed / prev) {
                    prev * 0.35 + speed * 0.65
                } else {
                    speed
                };
                st.set_speed(smooth);
                st.total_scanned.fetch_add(scanned, Ordering::Relaxed);
                let hit_len = i64::try_from(hits.len()).unwrap_or(0);
                st.total_hits.fetch_add(hit_len, Ordering::Relaxed);

                let report = FinishedTaskReport {
                    task_id: task.task_id,
                    poc_id: task.poc_id,
                    scanned,
                    hits,
                };
                if report_tx.send(report).await.is_err() {
                    break;
                }
            }
            continue;
        }

        if let Some((scanned, hits, speed)) = scan_batch_compute(&st, &first).await {
            let prev = st.current_speed();
            let smooth = if prev > 0.0 && (speed / prev).clamp(0.2, 5.0) == (speed / prev) {
                prev * 0.35 + speed * 0.65
            } else {
                speed
            };
            st.set_speed(smooth);
            st.total_scanned.fetch_add(scanned, Ordering::Relaxed);
            let hit_len = i64::try_from(hits.len()).unwrap_or(0);
            st.total_hits.fetch_add(hit_len, Ordering::Relaxed);

            let report = FinishedTaskReport {
                task_id: first.task_id,
                poc_id: first.poc_id,
                scanned,
                hits,
            };
            if report_tx.send(report).await.is_err() {
                break;
            }
        }
    }
}

/// Stage 3: 异步落盘 WAL 缓存并批量向 Master 上报命中与任务结果，不阻塞 GPU 下一批计算。
async fn result_report_loop(
    st: Arc<WorkerState>,
    mut report_rx: mpsc::Receiver<FinishedTaskReport>,
) {
    while let Some(first) = report_rx.recv().await {
        let mut batch = vec![first];
        while batch.len() < 8 {
            match report_rx.try_recv() {
                Ok(next) => batch.push(next),
                Err(_) => break,
            }
        }

        let mut result_reqs = Vec::with_capacity(batch.len());
        let mut task_ids = Vec::with_capacity(batch.len());

        for rep in batch {
            let mut hit_cache_ids = Vec::new();
            for h in &rep.hits {
                if let Ok(id) = st.cache.save_hit(&rep.task_id, &rep.poc_id, h).await {
                    hit_cache_ids.push(id);
                }
            }
            if !rep.hits.is_empty() {
                println!(
                    "[worker] 发现命中! task={} poc={} count={}",
                    rep.task_id,
                    rep.poc_id,
                    rep.hits.len()
                );
                let hits_req = WorkerTaskHitsReq {
                    node_id: st.node_id.clone(),
                    task_id: rep.task_id.clone(),
                    poc_id: rep.poc_id.clone(),
                    hits: rep.hits.clone(),
                };
                let mut req = st
                    .client
                    .post(format!("{}/api/task/hits", st.server_url))
                    .json(&hits_req)
                    .timeout(Duration::from_secs(10));
                if !st.token.is_empty() {
                    req = req.header("Authorization", st.auth_header());
                }
                if let Ok(resp) = req.send().await {
                    if resp.status().is_success() {
                        st.cache.mark_hits_reported(&hit_cache_ids).await;
                    }
                }
            }

            task_ids.push(rep.task_id.clone());
            result_reqs.push(WorkerTaskResultReq {
                node_id: st.node_id.clone(),
                task_id: rep.task_id,
                poc_id: rep.poc_id,
                scanned_count: rep.scanned,
                hits: rep.hits,
            });
        }

        let _ = st.cache.save_task_results_batch(&result_reqs).await;

        let reported = if result_reqs.len() == 1 {
            let mut req = st
                .client
                .post(format!("{}/api/task/result", st.server_url))
                .json(&result_reqs[0])
                .timeout(Duration::from_secs(15));
            if !st.token.is_empty() {
                req = req.header("Authorization", st.auth_header());
            }
            matches!(req.send().await, Ok(resp) if resp.status().is_success())
        } else {
            let payload = WorkerBatchResultsReq {
                results: result_reqs,
            };
            let mut req = st
                .client
                .post(format!("{}/api/task/batch_results", st.server_url))
                .json(&payload)
                .timeout(Duration::from_secs(20));
            if !st.token.is_empty() {
                req = req.header("Authorization", st.auth_header());
            }
            matches!(req.send().await, Ok(resp) if resp.status().is_success())
        };

        if reported {
            st.cache.mark_task_results_reported(&task_ids).await;
        }
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
}

#[tokio::main]
async fn main() {
    let cli = match parse_args() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("✗ [worker] {e}");
            std::process::exit(1);
        }
    };

    // 默认限制 CPU 线程池为半数逻辑核心（控制 CPU ~50%），防止 CPU 满载抢占系统/POC 资源
    let logical_cpus = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(2);
    let target_threads = if cli.threads > 0 {
        cli.threads
    } else {
        (logical_cpus / 2).max(1)
    };
    let _ = rayon::ThreadPoolBuilder::new()
        .num_threads(target_threads)
        .build_global();
    println!(
        "[worker] CPU 线程池配置: {target_threads}/{logical_cpus} 逻辑核心 (mode={})",
        cli.mode
    );

    let client = match Client::builder().timeout(Duration::from_secs(45)).build() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("✗ [worker] 初始化 HTTP 客户端失败: {e}");
            std::process::exit(1);
        }
    };

    println!("[worker] easywallet-worker 纯计算节点启动（无 Web 服务）");
    wait_for_master(&client, &cli.server, &cli.token).await;

    let utxo_candidate = cli.utxo_path.clone().or_else(|| {
        let p = cli.folder.join("utxo_addresses.set");
        p.is_file().then_some(p)
    });
    let utxo = if let Some(path) = utxo_candidate {
        if path.is_file() {
            println!("[worker] 加载本地 UTXO 地址集: {} ...", path.display());
            let p_clone = path.clone();
            match tokio::task::spawn_blocking(move || load_utxo_index(&p_clone)).await {
                Ok(Ok((idx, ms))) => {
                    println!("[worker] UTXO 过滤器就绪: {} 条地址 ({ms} ms)", idx.count);
                    Some(Arc::new(idx))
                }
                Ok(Err(e)) => {
                    eprintln!("! [worker] 加载 UTXO 失败 ({e})，将以派生验证模式运行");
                    None
                }
                Err(e) => {
                    eprintln!("! [worker] 加载 UTXO 线程失败 ({e})，将以派生验证模式运行");
                    None
                }
            }
        } else {
            eprintln!(
                "! [worker] 未找到 UTXO 文件 ({})，将以派生验证模式运行",
                path.display()
            );
            None
        }
    } else {
        eprintln!("! [worker] 未指定 --utxo，将以派生验证模式运行（不执行真实 UTXO 碰撞）");
        None
    };

    let mut sys = System::new();
    sys.refresh_cpu_all();
    let cpu_name = sys
        .cpus()
        .first()
        .map(|c| c.brand().trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| std::env::consts::ARCH.to_string());
    let hostname = System::host_name().unwrap_or_else(|| "worker-node".into());
    let gpu_tel = probe_gpu_telemetry();

    let gpu_engine = match GpuHandle::start(utxo.clone()).await {
        Ok(handle) => {
            println!(
                "[worker] CUDA GPU 引擎就绪: {} (BinaryFuse16 显存占用 {:.1} MB，12词+24词逐字节密码学自检通过 ✓)",
                handle.device_name, handle.fuse_vram_mb
            );
            Some(Arc::new(handle))
        }
        Err(e) => {
            println!("[worker] CUDA GPU 引擎未启用 ({e})，将使用 CPU 计算模式");
            None
        }
    };

    let gpu_available = gpu_engine.is_some();
    let initial_mode = if cli.mode == "cpu" || !gpu_available {
        "cpu".to_string()
    } else {
        "gpu".to_string()
    };
    let gpu_name = if let Some(ref g) = gpu_engine {
        g.device_name.clone()
    } else if gpu_tel.available {
        gpu_tel.name.clone()
    } else {
        "CPU Only".to_string()
    };

    println!("[worker] 正在运行启动基准测速 (mode={initial_mode})...");
    let bench_speed = run_startup_benchmark(
        utxo.clone(),
        gpu_engine.clone(),
        initial_mode == "gpu",
        cli.depth,
    )
    .await;
    println!("[worker] 启动基准算力: {:.1} keys/s", bench_speed);

    let cache_path = cli.folder.join("local_cache.db");
    let cache = match LocalCacheDb::open(&cache_path).await {
        Ok(c) => c,
        Err(e) => {
            eprintln!("✗ [worker] {e}");
            std::process::exit(1);
        }
    };

    let node_id = cli.node_id_override.unwrap_or_else(generate_machine_id);
    let state = Arc::new(WorkerState {
        node_id,
        hostname,
        cpu_name,
        gpu_name,
        gpu_available,
        gpu_engine,
        server_url: cli.server,
        token: cli.token,
        client,
        cache,
        utxo,
        speed_bits: AtomicU64::new(bench_speed.to_bits()),
        total_scanned: AtomicI64::new(0),
        total_hits: AtomicI64::new(0),
        current_task_id: TokioMutex::new(None),
        cancel_requested: AtomicBool::new(false),
        compute_mode: Mutex::new(initial_mode),
        shutdown: AtomicBool::new(false),
    });

    register_node(&state).await;

    let (task_tx, task_rx) = mpsc::channel::<WorkerTaskPayload>(8);
    let (report_tx, report_rx) = mpsc::channel::<FinishedTaskReport>(64);

    let hb_st = state.clone();
    let hb_handle = tokio::spawn(async move { heartbeat_loop(hb_st).await });
    let retry_st = state.clone();
    let retry_handle = tokio::spawn(async move { report_retry_loop(retry_st).await });
    let pull_st = state.clone();
    let pull_handle = tokio::spawn(async move { prefetch_pull_loop(pull_st, task_tx).await });
    let compute_st = state.clone();
    let compute_handle =
        tokio::spawn(async move { compute_worker_loop(compute_st, task_rx, report_tx).await });
    let report_st = state.clone();
    let report_handle =
        tokio::spawn(async move { result_report_loop(report_st, report_rx).await });

    shutdown_signal().await;
    println!("[worker] 收到退出信号，正在优雅收尾...");
    state.shutdown.store(true, Ordering::SeqCst);
    state.cancel_requested.store(true, Ordering::SeqCst);
    hb_handle.abort();
    retry_handle.abort();
    pull_handle.abort();
    compute_handle.abort();
    report_handle.abort();
    if let Some(ref g) = state.gpu_engine {
        g.shutdown();
    }
    state.cache.checkpoint_passive().await;
    println!("[worker] 已安全退出");
}
