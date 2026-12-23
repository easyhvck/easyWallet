use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiEnvelope<T> {
    pub success: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<T>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl<T> ApiEnvelope<T> {
    pub fn ok(data: T) -> Self {
        Self {
            success: true,
            data: Some(data),
            error: None,
        }
    }

    pub fn err(msg: impl Into<String>) -> Self {
        Self {
            success: false,
            data: None,
            error: Some(msg.into()),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultStatus {
    pub initialized: bool,
    pub unlocked: bool,
    pub remaining_secs: u64,
    pub retry_after_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultPasswordReq {
    pub password: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultChangePasswordReq {
    pub old_password: String,
    pub new_password: String,
}

// ────────── 原版 btc-cuda-scanner 完整业务 DTO ──────────

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct UtxoStatusResp {
    pub status: String, // "idle" | "loading" | "ready" | "missing" | "error"
    pub path: String,
    pub loaded_count: u64,
    pub file_size_bytes: u64,
    pub elapsed_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct SysInfoResp {
    pub hostname: String,
    pub cpu_name: String,
    pub cpu_cores: usize,
    pub cpu_usage: f32,
    pub used_memory_mb: u64,
    pub total_memory_mb: u64,
    pub uptime_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PocItem {
    pub id: String,
    pub name: String,
    pub vendor: String,
    #[serde(default)]
    pub product: String,
    pub output_type: String,
    #[serde(default)]
    pub public: bool,
    #[serde(default)]
    pub is_fixed: bool,
    pub severity: String,
    #[serde(default)]
    pub cve: String,
    pub effective_entropy: String,
    pub speed_hint: String,
    pub coverage_range: String,
    #[serde(default)]
    pub affected_versions: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub note: String,
    #[serde(default)]
    pub root_cause: String,
    #[serde(default)]
    pub input_space: String,
    #[serde(default)]
    pub source_reference: String,
    #[serde(default)]
    pub disclosure_status: String,
    #[serde(default)]
    pub has_generator: bool,
    pub running: bool,
    #[serde(default)]
    pub started_at: i64,
    #[serde(default)]
    pub speed: f64,
    #[serde(default)]
    pub current_index: i64,
    #[serde(default)]
    pub batch_num: i64,
    #[serde(default)]
    pub total_space: i64,
    pub progress_pct: f64,
    pub generated_count: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct PocCatalogResp {
    pub pocs: Vec<PocItem>,
    pub running_count: usize,
    pub max_concurrent: usize,
    pub maxfile: usize,
    pub last_reload_time: String,
    pub reload_reason: String,
    pub pocs_dir: String,
    pub output_dir: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct PocLogsResp {
    pub poc_id: String,
    pub is_running: bool,
    pub lines: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToggleFlagReq {
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdatePocProgressReq {
    #[serde(default)]
    pub current_index: i64,
    #[serde(default)]
    pub batch_num: i64,
    #[serde(default)]
    pub progress_pct: f64,
    #[serde(default)]
    pub generated_count: i64,
    #[serde(default)]
    pub total_space: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PocSettingsReq {
    pub max_concurrent: usize,
    pub maxfile: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ScannerNodeItem {
    pub node_id: String,
    pub hostname: String,
    #[serde(default)]
    pub cpu_name: String,
    pub gpu_name: String,
    #[serde(default)]
    pub gpu_available: bool,
    pub compute_mode: String,
    pub enabled: bool,
    pub speed: f64,
    pub total_scanned: i64,
    pub total_hits: i64,
    #[serde(default)]
    pub cpu_usage: f32,
    #[serde(default)]
    pub memory_usage: f32,
    #[serde(default)]
    pub gpu_utilization: f32,
    #[serde(default)]
    pub gpu_memory_used_mb: u64,
    #[serde(default)]
    pub gpu_memory_total_mb: u64,
    #[serde(default)]
    pub gpu_temp_c: i32,
    #[serde(default)]
    pub task_limit: i64,
    #[serde(default)]
    pub current_task_id: Option<String>,
    #[serde(default)]
    pub last_heartbeat_age_secs: i64,
    pub status: String,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterNodeReq {
    pub node_id: String,
    pub hostname: String,
    #[serde(default)]
    pub cpu_name: String,
    #[serde(default)]
    pub gpu_name: String,
    #[serde(default)]
    pub gpu_available: bool,
    #[serde(default)]
    pub compute_mode: String,
    #[serde(default)]
    pub speed: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SwitchModeReq {
    pub compute_mode: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SetQueueLimitReq {
    pub limit: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SetNodeLimitReq {
    pub node_id: String,
    pub limit: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnqueueManualReq {
    pub poc_id: String,
    pub task_type: String, // "mnemonic" | "privkey"
    pub content: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnqueueManualResp {
    pub poc_id: String,
    pub task_type: String,
    pub lines_accepted: usize,
    pub tasks_enqueued: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HitRecordItem {
    pub id: i64,
    pub poc_id: String,
    #[serde(default)]
    pub node_id: String,
    pub chain: String,
    pub address: String,
    pub masked_source: String,
    pub discovered_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateHitReq {
    pub poc_id: String,
    #[serde(default)]
    pub node_id: String,
    pub chain: String,
    pub address: String,
    pub source_secret: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BenchmarkRecord {
    pub id: i64,
    pub node_id: String,
    pub input_type: String,
    pub address_preview: String,
    pub matched: bool,
    pub duration_ms: i64,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchmarkReq {
    pub node_id: String,
    pub input_type: String, // "mnemonic" | "privkey" | "address"
    pub sample_input: String,
    #[serde(default = "default_depth")]
    pub depth: u32,
}

fn default_depth() -> u32 {
    3
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct BenchLogResp {
    pub running: bool,
    pub done: bool,
    pub matched_count: usize,
    pub total_checked: usize,
    pub duration_ms: u64,
    pub lines: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConvertReq {
    pub input_type: String, // "mnemonic" | "privkey"
    pub content: String,
    #[serde(default = "default_depth")]
    pub depth: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ConvertDerivedItem {
    pub path: String,
    pub addr_type: String,
    pub privkey_wif: String,
    pub privkey_hex: String,
    pub address: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct ConvertResp {
    pub input_type: String,
    pub paths_label: String,
    pub results: Vec<ConvertDerivedItem>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct ClusterOverview {
    pub dispatch_enabled: bool,
    pub queue_limit: i64,
    pub node_limit: i64,
    pub total_nodes: usize,
    pub active_nodes: usize,
    pub total_speed: f64,
    pub total_scanned: i64,
    pub total_hits: usize,
    #[serde(default)]
    pub pending_tasks: usize,
    #[serde(default)]
    pub assigned_tasks: usize,
    #[serde(default)]
    pub completed_tasks: i64,
    #[serde(default)]
    pub local_worker_running: bool,
    #[serde(default)]
    pub local_worker_speed: f64,
    #[serde(default)]
    pub local_worker_scanned: i64,
    #[serde(default)]
    pub depth: u32,
    #[serde(default)]
    pub cluster_listen: String,
    #[serde(default)]
    pub cluster_token_hint: String,
    #[serde(default)]
    pub last_export_at: String,
    #[serde(default)]
    pub utxo: UtxoStatusResp,
    pub nodes: Vec<ScannerNodeItem>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClusterJoinInfoResp {
    pub cluster_listen: String,
    pub cluster_token: String,
    pub worker_cmd_linux: String,
    pub worker_cmd_macos: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PocDirStat {
    pub poc_id: String,
    pub tasks_done: i64,
    pub mnemonic_scanned: i64,
    pub privkey_scanned: i64,
    pub hits: i64,
    pub last_updated: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct NodeDirStat {
    pub node_id: String,
    pub poc_id: String,
    pub tasks_done: i64,
    pub scanned: i64,
    pub hits: i64,
    pub last_activity: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct DirStatsResp {
    pub by_poc: Vec<PocDirStat>,
    pub by_node: Vec<NodeDirStat>,
    pub unique_total_hits: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct ExportNowResp {
    pub all_path: String,
    pub redacted_path: String,
    pub exported_at: String,
    pub total_scanned: i64,
    pub total_hits: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct UploadConfigView {
    pub file_key: String, // "tuomin_all.json"
    pub enabled: bool,
    pub target_url: String,
    pub has_token: bool,
    pub interval_secs: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct UploadConfigUpdate {
    pub file_key: String,
    pub enabled: bool,
    pub target_url: String,
    #[serde(default)]
    pub token: String,
    pub interval_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SaveUploadConfigsReq {
    pub configs: Vec<UploadConfigUpdate>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TriggerUploadReq {
    pub file_key: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct UploadLogItem {
    pub timestamp: String,
    pub file_key: String,
    pub ok: bool,
    pub message: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct UploadStatusResp {
    pub configs: Vec<UploadConfigView>,
    pub logs: Vec<UploadLogItem>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct UploadTriggerResp {
    pub ok: bool,
    pub message: String,
}

// ────────── 分布式 Worker 节点协议（完整迁移原版 protocol.rs） ──────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerHeartbeatReq {
    pub node_id: String,
    #[serde(default)]
    pub speed: f64,
    #[serde(default)]
    pub total_scanned: i64,
    #[serde(default)]
    pub total_hits: i64,
    #[serde(default)]
    pub gpu_utilization: f32,
    #[serde(default)]
    pub current_task_id: Option<String>,
    #[serde(default)]
    pub cpu_usage: f32,
    #[serde(default)]
    pub memory_usage: f32,
    #[serde(default)]
    pub gpu_memory_used_mb: u64,
    #[serde(default)]
    pub gpu_memory_total_mb: u64,
    #[serde(default)]
    pub gpu_temp_c: i32,
    #[serde(default)]
    pub compute_mode: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WorkerBenchTask {
    pub bench_id: String,
    pub input_type: String,
    pub lines: Vec<String>,
    pub depth: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WorkerHeartbeatResp {
    pub ok: bool,
    pub cancel_tasks: Vec<String>,
    pub switch_compute_mode: Option<String>,
    pub bench_task: Option<WorkerBenchTask>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerTaskPullReq {
    pub node_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerTaskPayload {
    pub task_id: String,
    pub poc_id: String,
    pub task_type: String,
    pub batch: Vec<String>,
    pub depth: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WorkerTaskPullResp {
    pub task: Option<WorkerTaskPayload>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerHitItem {
    pub source: String,
    pub address: String,
    #[serde(default)]
    pub discovered_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerTaskHitsReq {
    pub node_id: String,
    pub task_id: String,
    pub poc_id: String,
    pub hits: Vec<WorkerHitItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerTaskResultReq {
    pub node_id: String,
    pub task_id: String,
    pub poc_id: String,
    pub scanned_count: i64,
    #[serde(default)]
    pub hits: Vec<WorkerHitItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerBatchResultsReq {
    pub results: Vec<WorkerTaskResultReq>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WorkerBatchResultsResp {
    pub accepted: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerBenchResultReq {
    pub bench_id: String,
    pub node_id: String,
    pub matched_count: usize,
    pub total_checked: usize,
    pub duration_ms: u64,
    pub lines: Vec<String>,
}

// ────────── 出站域名白名单与通用响应 ──────────

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EgressDomainItem {
    pub id: i64,
    pub domain: String,
    pub note: String,
    pub builtin: bool,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddEgressDomainReq {
    pub domain: String,
    #[serde(default)]
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeletedResp {
    pub deleted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdatedResp {
    pub updated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PocToggleResp {
    pub id: String,
    pub running: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DispatchToggleResp {
    pub dispatch_enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NodeRegisterResp {
    pub registered: bool,
    pub node_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NodeToggleResp {
    pub node_id: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NodeModeResp {
    pub node_id: String,
    pub compute_mode: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RevealHitResp {
    pub id: i64,
    pub poc_id: String,
    pub address: String,
    pub decrypted_source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HealthResp {
    pub ok: bool,
    pub service: String,
}

pub const PASSWORD_MASK: &str = "••••••••";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ActionOkResp {
    pub ok: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MessageOkResp {
    pub ok: bool,
    pub message: String,
}

// ────────── 线上部署（编译机 + 发布机：Windows / Linux 双支持，Master + Worker 一体） ──────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeployTaskStatus {
    Idle,
    Running,
    Success,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BuildHostView {
    pub id: String,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password_set: bool,
    pub private_key_path: String,
    pub os_type: String,
    pub remote_build_dir: String,
    pub cargo_bin: String,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeployHostView {
    pub id: String,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password_set: bool,
    pub private_key_path: String,
    pub os_type: String,
    pub deploy_role: String,
    pub remote_deploy_dir: String,
    pub remote_secrets_dir: String,
    pub utxo_path: String,
    pub listen_addr: String,
    pub cluster_listen_addr: String,
    pub master_url: String,
    pub worker_mode: String,
    pub worker_threads: u32,
    pub public_url: String,
    pub allowed_domains: String,
    pub note: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BuildHostUpdate {
    pub id: String,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub private_key_path: String,
    #[serde(default)]
    pub os_type: String,
    pub remote_build_dir: String,
    pub cargo_bin: String,
    #[serde(default)]
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeployHostUpdate {
    pub id: String,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub private_key_path: String,
    #[serde(default)]
    pub os_type: String,
    #[serde(default)]
    pub deploy_role: String,
    pub remote_deploy_dir: String,
    #[serde(default)]
    pub remote_secrets_dir: String,
    #[serde(default)]
    pub utxo_path: String,
    pub listen_addr: String,
    #[serde(default)]
    pub cluster_listen_addr: String,
    #[serde(default)]
    pub master_url: String,
    #[serde(default)]
    pub worker_mode: String,
    #[serde(default)]
    pub worker_threads: u32,
    #[serde(default)]
    pub public_url: String,
    #[serde(default)]
    pub allowed_domains: String,
    #[serde(default)]
    pub note: String,
    #[serde(default)]
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SaveDeployHostsReq {
    pub build_host: BuildHostUpdate,
    pub deploy_hosts: Vec<DeployHostUpdate>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HostEnvStatus {
    pub host_id: String,
    pub host_name: String,
    pub role: String,
    pub checked_at: String,
    pub reachable: bool,
    pub os_info: String,
    pub detected_os: String,
    pub cpu_arch: String,
    pub gpu_info: String,
    pub disk_free: String,
    pub cargo_version: String,
    pub rustc_version: String,
    pub python_version: String,
    pub bwrap_ok: bool,
    pub utxo_exists: bool,
    pub service_status: String,
    pub service_url: String,
    pub ready: bool,
    pub summary: String,
    pub raw_output: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeployStatusResp {
    pub build_host: BuildHostView,
    pub deploy_hosts: Vec<DeployHostView>,
    pub build_env: Option<HostEnvStatus>,
    pub deploy_envs: Vec<HostEnvStatus>,
    pub task_status: DeployTaskStatus,
    pub task_name: String,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
    pub last_error: Option<String>,
    pub has_local_artifact: bool,
    pub artifact_summary: String,
    pub artifact_built_at: Option<String>,
    pub log_lines: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeployActionReq {
    #[serde(default)]
    pub host_id: Option<String>,
    #[serde(default)]
    pub action: Option<String>,
}

// ────────── Host <-> Sandbox UDS RPC 协议 ──────────

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum HostRpcReq {
    VaultStatus,
    VaultSetup { password: String },
    VaultUnlock { password: String },
    VaultLock,
    VaultChangePassword { old_password: String, new_password: String },

    // POC 目录与真实 Python 生成器调度
    ListPocs,
    PocCatalog,
    ReloadPocs,
    TogglePoc { id: String, enabled: bool },
    PocLogs { id: String },
    UpdatePocProgress { id: String, req: UpdatePocProgressReq },
    UpdatePocSettings { req: PocSettingsReq },

    // 扫描集群、UTXO、本地 Worker、队列调优与统计
    SysInfo,
    UtxoStatus,
    UtxoLoad { force: bool },
    ClusterOverview,
    ToggleDispatch { enabled: bool },
    ToggleLocalWorker { enabled: bool },
    SetQueueLimit { limit: i64 },
    SetNodeLimit { node_id: String, limit: i64 },
    EnqueueManual { req: EnqueueManualReq },
    RegisterNode { req: RegisterNodeReq },
    ToggleNode { node_id: String, enabled: bool },
    SwitchNodeMode { node_id: String, compute_mode: String },
    DirStats,
    ExportNow,

    // Worker 分布式协议
    ClusterJoinInfo,
    WorkerHeartbeat { req: WorkerHeartbeatReq },
    WorkerTaskPull { req: WorkerTaskPullReq },
    WorkerTaskHits { req: WorkerTaskHitsReq },
    WorkerTaskResult { req: WorkerTaskResultReq },
    WorkerBatchResults { req: WorkerBatchResultsReq },
    WorkerBenchResult { req: WorkerBenchResultReq },

    // 命中记录（加密存储 + 保险库门控解密）
    ListHits,
    CreateHit { req: CreateHitReq },
    RevealHit { id: i64 },

    // 真实 Benchmark 与本地密钥转换器
    ListBenchmarks,
    RunBenchmark { req: BenchmarkReq },
    BenchLog,
    ConvertSecret { req: ConvertReq },

    // 导出文件受控 HTTPS 上报
    UploadStatus,
    SaveUploadConfigs { req: SaveUploadConfigsReq },
    TriggerUpload { file_key: String },

    // 出站白名单
    ListEgressDomains,
    AddEgressDomain { domain: String, note: String },
    DeleteEgressDomain { id: i64 },

    // 线上部署
    DeployStatus,
    DeploySaveHosts { req: SaveDeployHostsReq },
    DeployCheckEnv { host_id: Option<String> },
    DeployInitEnv { host_id: Option<String> },
    DeployBuild,
    DeployPush { host_id: Option<String> },
    DeployRunAll { host_id: Option<String> },
    DeployServiceAction { host_id: String, action: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum HostRpcResp {
    Json { data: Value },
    Err { code: u16, error: String },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upload_views_never_serialize_plaintext_tokens() {
        let uv = UploadConfigView {
            file_key: "tuomin_all.json".into(),
            enabled: true,
            target_url: "https://example.org/upload".into(),
            has_token: true,
            interval_secs: 300,
        };
        let uj = serde_json::to_string(&uv).unwrap();
        assert!(!uj.contains("\"token\""));
    }
}
