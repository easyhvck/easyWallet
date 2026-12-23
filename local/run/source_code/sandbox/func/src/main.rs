use axum::extract::{Path as AxumPath, Query, Request, State};
use axum::http::header::{HeaderName, HeaderValue};
use axum::http::{header, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use easywallet_local_shared::{
    AddEgressDomainReq, ApiEnvelope, BenchmarkReq, ConvertReq, CreateHitReq, DeployActionReq,
    EnqueueManualReq, HealthResp, HostRpcReq, HostRpcResp, PocSettingsReq, RegisterNodeReq,
    SaveDeployHostsReq, SaveUploadConfigsReq, SetNodeLimitReq, SetQueueLimitReq, SwitchModeReq,
    ToggleFlagReq, TriggerUploadReq, UpdatePocProgressReq, VaultChangePasswordReq,
    VaultPasswordReq, WorkerBatchResultsReq, WorkerBenchResultReq, WorkerHeartbeatReq,
    WorkerTaskHitsReq, WorkerTaskPullReq, WorkerTaskResultReq,
};
use serde::Deserialize;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
#[cfg(windows)]
use tokio::net::{TcpListener, TcpStream};
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};
use tower_http::services::{ServeDir, ServeFile};

const SECURITY_HEADERS: [(HeaderName, HeaderValue); 7] = [
    (
        HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    ),
    (
        HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("strict-origin-when-cross-origin"),
    ),
    (
        HeaderName::from_static("cross-origin-resource-policy"),
        HeaderValue::from_static("cross-origin"),
    ),
    (
        HeaderName::from_static("cross-origin-opener-policy"),
        HeaderValue::from_static("same-origin-allow-popups"),
    ),
    (
        HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static("camera=(), geolocation=(), microphone=()"),
    ),
    (
        HeaderName::from_static("content-security-policy"),
        HeaderValue::from_static("frame-ancestors *; object-src 'none'; base-uri 'none'"),
    ),
    (
        HeaderName::from_static("access-control-allow-origin"),
        HeaderValue::from_static("*"),
    ),
];

const CORS_PREFLIGHT_HEADERS: [(HeaderName, HeaderValue); 3] = [
    (
        HeaderName::from_static("access-control-allow-methods"),
        HeaderValue::from_static("GET, POST, PUT, DELETE, PATCH, OPTIONS"),
    ),
    (
        HeaderName::from_static("access-control-allow-headers"),
        HeaderValue::from_static("Authorization, Content-Type, X-Requested-With"),
    ),
    (
        HeaderName::from_static("access-control-max-age"),
        HeaderValue::from_static("600"),
    ),
];

#[derive(Clone)]
struct AppState {
    host_sock: PathBuf,
    allowed_hosts: Arc<Vec<String>>,
}

const MAX_UDS_RPC_BYTES: u64 = 4 * 1024 * 1024;

async fn security_headers_middleware(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    for (name, value) in &SECURITY_HEADERS {
        headers.insert(name.clone(), value.clone());
    }
    resp
}

async fn host_guard_middleware(
    State(st): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let host_ok = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|h| !h.is_empty())
        .is_some_and(|h| st.allowed_hosts.iter().any(|allowed| allowed == &h));
    if !host_ok {
        return (
            StatusCode::FORBIDDEN,
            Json(ApiEnvelope::<()>::err("Forbidden Host")),
        )
            .into_response();
    }
    if req.method() == Method::OPTIONS {
        let mut r = StatusCode::NO_CONTENT.into_response();
        for (name, value) in &CORS_PREFLIGHT_HEADERS {
            r.headers_mut().insert(name.clone(), value.clone());
        }
        return r;
    }
    next.run(req).await
}

struct AppError(StatusCode, String);

impl AppError {
    fn from_upstream(code: u16, fallback: StatusCode, detail: String) -> Self {
        let status = StatusCode::from_u16(code).unwrap_or(fallback);
        Self(status, detail)
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let public_msg = if self.0.is_server_error() {
            eprintln!(
                "✗ [local-sandbox] {} internal error: {}",
                self.0.as_u16(),
                self.1
            );
            "服务内部错误，请稍后重试".to_string()
        } else {
            self.1
        };
        (self.0, Json(ApiEnvelope::<()>::err(public_msg))).into_response()
    }
}

async fn rpc_call(sock: &Path, req: &HostRpcReq) -> Result<HostRpcResp, AppError> {
    #[cfg(unix)]
    let stream = UnixStream::connect(sock)
        .await
        .map_err(|_| AppError(StatusCode::BAD_GATEWAY, "宿主机代理不可用".into()))?;
    #[cfg(windows)]
    let stream = {
        let addr = tokio::fs::read_to_string(sock)
            .await
            .map_err(|_| AppError(StatusCode::BAD_GATEWAY, "宿主机代理不可用".into()))?;
        TcpStream::connect(addr.trim())
            .await
            .map_err(|_| AppError(StatusCode::BAD_GATEWAY, "宿主机代理不可用".into()))?
    };
    let (read_half, mut write_half) = stream.into_split();
    let mut line = serde_json::to_string(req)
        .map_err(|_| AppError(StatusCode::INTERNAL_SERVER_ERROR, "请求编码失败".into()))?;
    line.push('\n');
    write_half
        .write_all(line.as_bytes())
        .await
        .map_err(|_| AppError(StatusCode::BAD_GATEWAY, "发送请求失败".into()))?;
    let mut reader = BufReader::new(read_half.take(MAX_UDS_RPC_BYTES));
    let mut resp_line = String::new();
    let n = reader
        .read_line(&mut resp_line)
        .await
        .map_err(|_| AppError(StatusCode::BAD_GATEWAY, "读取宿主机响应失败".into()))?;
    if n == 0 || resp_line.is_empty() {
        return Err(AppError(StatusCode::BAD_GATEWAY, "宿主机返回空响应".into()));
    }
    if n as u64 >= MAX_UDS_RPC_BYTES && !resp_line.ends_with('\n') {
        return Err(AppError(StatusCode::BAD_GATEWAY, "宿主机响应超出体积上限".into()));
    }
    serde_json::from_str(&resp_line)
        .map_err(|_| AppError(StatusCode::BAD_GATEWAY, "宿主机响应解析失败".into()))
}

async fn forward_rpc(st: &AppState, req: HostRpcReq) -> Result<Response, AppError> {
    match rpc_call(&st.host_sock, &req).await? {
        HostRpcResp::Json { data } => Ok(Json(data).into_response()),
        HostRpcResp::Err { code, error } => {
            if code >= 500 {
                Err(AppError::from_upstream(
                    code,
                    StatusCode::INTERNAL_SERVER_ERROR,
                    error,
                ))
            } else {
                let status = StatusCode::from_u16(code).unwrap_or(StatusCode::BAD_REQUEST);
                Ok((status, Json(ApiEnvelope::<()>::err(error))).into_response())
            }
        }
    }
}

#[derive(Debug, Deserialize)]
struct ForceQuery {
    force: Option<String>,
}

async fn health() -> impl IntoResponse {
    Json(HealthResp {
        ok: true,
        service: "easywallet-sandbox".to_string(),
    })
}

async fn vault_status(State(st): State<AppState>) -> Result<Response, AppError> {
    forward_rpc(&st, HostRpcReq::VaultStatus).await
}
async fn vault_setup(State(st): State<AppState>, Json(b): Json<VaultPasswordReq>) -> Result<Response, AppError> {
    forward_rpc(&st, HostRpcReq::VaultSetup { password: b.password }).await
}
async fn vault_unlock(State(st): State<AppState>, Json(b): Json<VaultPasswordReq>) -> Result<Response, AppError> {
    forward_rpc(&st, HostRpcReq::VaultUnlock { password: b.password }).await
}
async fn vault_lock(State(st): State<AppState>) -> Result<Response, AppError> {
    forward_rpc(&st, HostRpcReq::VaultLock).await
}
async fn vault_change_password(State(st): State<AppState>, Json(b): Json<VaultChangePasswordReq>) -> Result<Response, AppError> {
    forward_rpc(&st, HostRpcReq::VaultChangePassword { old_password: b.old_password, new_password: b.new_password }).await
}

async fn list_pocs(State(st): State<AppState>) -> Result<Response, AppError> {
    forward_rpc(&st, HostRpcReq::ListPocs).await
}
async fn poc_catalog(State(st): State<AppState>) -> Result<Response, AppError> {
    forward_rpc(&st, HostRpcReq::PocCatalog).await
}
async fn reload_pocs(State(st): State<AppState>) -> Result<Response, AppError> {
    forward_rpc(&st, HostRpcReq::ReloadPocs).await
}
async fn toggle_poc(State(st): State<AppState>, AxumPath(id): AxumPath<String>, Json(b): Json<ToggleFlagReq>) -> Result<Response, AppError> {
    forward_rpc(&st, HostRpcReq::TogglePoc { id, enabled: b.enabled }).await
}
async fn poc_logs(State(st): State<AppState>, AxumPath(id): AxumPath<String>) -> Result<Response, AppError> {
    forward_rpc(&st, HostRpcReq::PocLogs { id }).await
}
async fn update_poc_progress(State(st): State<AppState>, AxumPath(id): AxumPath<String>, Json(req): Json<UpdatePocProgressReq>) -> Result<Response, AppError> {
    forward_rpc(&st, HostRpcReq::UpdatePocProgress { id, req }).await
}
async fn update_poc_settings(State(st): State<AppState>, Json(req): Json<PocSettingsReq>) -> Result<Response, AppError> {
    forward_rpc(&st, HostRpcReq::UpdatePocSettings { req }).await
}

async fn sys_info(State(st): State<AppState>) -> Result<Response, AppError> {
    forward_rpc(&st, HostRpcReq::SysInfo).await
}
async fn utxo_status(State(st): State<AppState>) -> Result<Response, AppError> {
    forward_rpc(&st, HostRpcReq::UtxoStatus).await
}
async fn utxo_load(State(st): State<AppState>, Query(q): Query<ForceQuery>) -> Result<Response, AppError> {
    let force = q
        .force
        .as_deref()
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    forward_rpc(&st, HostRpcReq::UtxoLoad { force }).await
}
async fn cluster_overview(State(st): State<AppState>) -> Result<Response, AppError> {
    forward_rpc(&st, HostRpcReq::ClusterOverview).await
}
async fn toggle_dispatch(State(st): State<AppState>, Json(b): Json<ToggleFlagReq>) -> Result<Response, AppError> {
    forward_rpc(&st, HostRpcReq::ToggleDispatch { enabled: b.enabled }).await
}
async fn toggle_local_worker(State(st): State<AppState>, Json(b): Json<ToggleFlagReq>) -> Result<Response, AppError> {
    forward_rpc(&st, HostRpcReq::ToggleLocalWorker { enabled: b.enabled }).await
}
async fn set_queue_limit(State(st): State<AppState>, Json(b): Json<SetQueueLimitReq>) -> Result<Response, AppError> {
    forward_rpc(&st, HostRpcReq::SetQueueLimit { limit: b.limit }).await
}
async fn set_node_limit(State(st): State<AppState>, Json(b): Json<SetNodeLimitReq>) -> Result<Response, AppError> {
    forward_rpc(&st, HostRpcReq::SetNodeLimit { node_id: b.node_id, limit: b.limit }).await
}
async fn enqueue_manual(State(st): State<AppState>, Json(req): Json<EnqueueManualReq>) -> Result<Response, AppError> {
    forward_rpc(&st, HostRpcReq::EnqueueManual { req }).await
}
async fn register_node(State(st): State<AppState>, Json(req): Json<RegisterNodeReq>) -> Result<Response, AppError> {
    forward_rpc(&st, HostRpcReq::RegisterNode { req }).await
}
async fn toggle_node(State(st): State<AppState>, AxumPath(node_id): AxumPath<String>, Json(b): Json<ToggleFlagReq>) -> Result<Response, AppError> {
    forward_rpc(&st, HostRpcReq::ToggleNode { node_id, enabled: b.enabled }).await
}
async fn switch_node_mode(State(st): State<AppState>, AxumPath(node_id): AxumPath<String>, Json(b): Json<SwitchModeReq>) -> Result<Response, AppError> {
    forward_rpc(&st, HostRpcReq::SwitchNodeMode { node_id, compute_mode: b.compute_mode }).await
}
async fn dir_stats(State(st): State<AppState>) -> Result<Response, AppError> {
    forward_rpc(&st, HostRpcReq::DirStats).await
}
async fn export_now(State(st): State<AppState>) -> Result<Response, AppError> {
    forward_rpc(&st, HostRpcReq::ExportNow).await
}

async fn cluster_join_info(State(st): State<AppState>) -> Result<Response, AppError> {
    forward_rpc(&st, HostRpcReq::ClusterJoinInfo).await
}
async fn worker_heartbeat(State(st): State<AppState>, Json(req): Json<WorkerHeartbeatReq>) -> Result<Response, AppError> {
    forward_rpc(&st, HostRpcReq::WorkerHeartbeat { req }).await
}
async fn worker_task_pull(State(st): State<AppState>, Json(req): Json<WorkerTaskPullReq>) -> Result<Response, AppError> {
    forward_rpc(&st, HostRpcReq::WorkerTaskPull { req }).await
}
async fn worker_task_hits(State(st): State<AppState>, Json(req): Json<WorkerTaskHitsReq>) -> Result<Response, AppError> {
    forward_rpc(&st, HostRpcReq::WorkerTaskHits { req }).await
}
async fn worker_task_result(State(st): State<AppState>, Json(req): Json<WorkerTaskResultReq>) -> Result<Response, AppError> {
    forward_rpc(&st, HostRpcReq::WorkerTaskResult { req }).await
}
async fn worker_batch_results(State(st): State<AppState>, Json(req): Json<WorkerBatchResultsReq>) -> Result<Response, AppError> {
    forward_rpc(&st, HostRpcReq::WorkerBatchResults { req }).await
}
async fn worker_bench_result(State(st): State<AppState>, Json(req): Json<WorkerBenchResultReq>) -> Result<Response, AppError> {
    forward_rpc(&st, HostRpcReq::WorkerBenchResult { req }).await
}

async fn list_hits(State(st): State<AppState>) -> Result<Response, AppError> {
    forward_rpc(&st, HostRpcReq::ListHits).await
}
async fn create_hit(State(st): State<AppState>, Json(req): Json<CreateHitReq>) -> Result<Response, AppError> {
    forward_rpc(&st, HostRpcReq::CreateHit { req }).await
}
async fn reveal_hit(State(st): State<AppState>, AxumPath(id): AxumPath<i64>) -> Result<Response, AppError> {
    forward_rpc(&st, HostRpcReq::RevealHit { id }).await
}

async fn list_benchmarks(State(st): State<AppState>) -> Result<Response, AppError> {
    forward_rpc(&st, HostRpcReq::ListBenchmarks).await
}
async fn run_benchmark(State(st): State<AppState>, Json(req): Json<BenchmarkReq>) -> Result<Response, AppError> {
    forward_rpc(&st, HostRpcReq::RunBenchmark { req }).await
}
async fn bench_log(State(st): State<AppState>) -> Result<Response, AppError> {
    forward_rpc(&st, HostRpcReq::BenchLog).await
}
async fn convert_secret(State(st): State<AppState>, Json(req): Json<ConvertReq>) -> Result<Response, AppError> {
    forward_rpc(&st, HostRpcReq::ConvertSecret { req }).await
}

async fn upload_status(State(st): State<AppState>) -> Result<Response, AppError> {
    forward_rpc(&st, HostRpcReq::UploadStatus).await
}
async fn save_upload_configs(State(st): State<AppState>, Json(req): Json<SaveUploadConfigsReq>) -> Result<Response, AppError> {
    forward_rpc(&st, HostRpcReq::SaveUploadConfigs { req }).await
}
async fn trigger_upload(State(st): State<AppState>, Json(req): Json<TriggerUploadReq>) -> Result<Response, AppError> {
    forward_rpc(&st, HostRpcReq::TriggerUpload { file_key: req.file_key }).await
}

async fn list_egress_domains(State(st): State<AppState>) -> Result<Response, AppError> {
    forward_rpc(&st, HostRpcReq::ListEgressDomains).await
}
async fn add_egress_domain(State(st): State<AppState>, Json(b): Json<AddEgressDomainReq>) -> Result<Response, AppError> {
    forward_rpc(&st, HostRpcReq::AddEgressDomain { domain: b.domain, note: b.note }).await
}
async fn delete_egress_domain(State(st): State<AppState>, AxumPath(id): AxumPath<i64>) -> Result<Response, AppError> {
    forward_rpc(&st, HostRpcReq::DeleteEgressDomain { id }).await
}

async fn deploy_status(State(st): State<AppState>) -> Result<Response, AppError> {
    forward_rpc(&st, HostRpcReq::DeployStatus).await
}

async fn deploy_save_hosts(
    State(st): State<AppState>,
    Json(req): Json<SaveDeployHostsReq>,
) -> Result<Response, AppError> {
    forward_rpc(&st, HostRpcReq::DeploySaveHosts { req }).await
}

async fn deploy_check_env(
    State(st): State<AppState>,
    req: Option<Json<DeployActionReq>>,
) -> Result<Response, AppError> {
    let host_id = req.and_then(|j| j.0.host_id);
    forward_rpc(&st, HostRpcReq::DeployCheckEnv { host_id }).await
}

async fn deploy_init_env(
    State(st): State<AppState>,
    req: Option<Json<DeployActionReq>>,
) -> Result<Response, AppError> {
    let host_id = req.and_then(|j| j.0.host_id);
    forward_rpc(&st, HostRpcReq::DeployInitEnv { host_id }).await
}

async fn deploy_build(State(st): State<AppState>) -> Result<Response, AppError> {
    forward_rpc(&st, HostRpcReq::DeployBuild).await
}

async fn deploy_push(
    State(st): State<AppState>,
    req: Option<Json<DeployActionReq>>,
) -> Result<Response, AppError> {
    let host_id = req.and_then(|j| j.0.host_id);
    forward_rpc(&st, HostRpcReq::DeployPush { host_id }).await
}

async fn deploy_run_all(
    State(st): State<AppState>,
    req: Option<Json<DeployActionReq>>,
) -> Result<Response, AppError> {
    let host_id = req.and_then(|j| j.0.host_id);
    forward_rpc(&st, HostRpcReq::DeployRunAll { host_id }).await
}

async fn deploy_service_action(
    State(st): State<AppState>,
    Json(req): Json<DeployActionReq>,
) -> Result<Response, AppError> {
    let host_id = req.host_id.unwrap_or_default();
    let action = req.action.unwrap_or_else(|| "status".into());
    forward_rpc(&st, HostRpcReq::DeployServiceAction { host_id, action }).await
}

const FAVICON_SVG: &str = include_str!("../../font/assets/favicon.svg");
const FAVICON_ICO: &[u8] = include_bytes!("../../font/assets/favicon.ico");
const DUMPADDR_INIT_SH: &[u8] = include_bytes!("../../font/assets/dumpaddr/init.sh");
const DUMPADDR_MAIN_PY: &[u8] = include_bytes!("../../font/assets/dumpaddr/main.py");

fn append_tar_file(out: &mut Vec<u8>, name: &str, mode_octal: &[u8; 8], data: &[u8]) {
    let mut header = [0u8; 512];
    let name_bytes = name.as_bytes();
    let name_len = name_bytes.len().min(100);
    header[..name_len].copy_from_slice(&name_bytes[..name_len]);
    header[100..108].copy_from_slice(mode_octal);
    header[108..116].copy_from_slice(b"0000000\0");
    header[116..124].copy_from_slice(b"0000000\0");
    let size_str = format!("{:011o}\0", data.len());
    header[124..136].copy_from_slice(&size_str.as_bytes()[..12]);
    header[136..148].copy_from_slice(b"00000000000\0");
    header[148..156].copy_from_slice(b"        ");
    header[156] = b'0';
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");

    let cksum: u32 = header.iter().map(|&b| u32::from(b)).sum();
    let cksum_str = format!("{cksum:06o}\0 ");
    header[148..156].copy_from_slice(&cksum_str.as_bytes()[..8]);

    out.extend_from_slice(&header);
    out.extend_from_slice(data);
    let rem = data.len() % 512;
    if rem != 0 {
        out.resize(out.len() + (512 - rem), 0);
    }
}

fn build_dumpaddr_tar() -> Vec<u8> {
    let mut out = Vec::with_capacity(
        512 * 4 + DUMPADDR_INIT_SH.len() + DUMPADDR_MAIN_PY.len() + 1024,
    );
    append_tar_file(&mut out, "dumpaddr/init.sh", b"0000755\0", DUMPADDR_INIT_SH);
    append_tar_file(&mut out, "dumpaddr/main.py", b"0000755\0", DUMPADDR_MAIN_PY);
    out.resize(out.len() + 1024, 0);
    out
}

async fn download_dumpaddr_bundle() -> Response {
    (
        [
            (header::CONTENT_TYPE, "application/x-tar"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"dumpaddr.tar\"",
            ),
            (header::CACHE_CONTROL, "no-store"),
        ],
        build_dumpaddr_tar(),
    )
        .into_response()
}

async fn download_dumpaddr_init_sh() -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/x-shellscript; charset=utf-8"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"init.sh\"",
            ),
            (header::CACHE_CONTROL, "no-store"),
        ],
        DUMPADDR_INIT_SH,
    )
        .into_response()
}

async fn download_dumpaddr_main_py() -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/x-python; charset=utf-8"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"main.py\"",
            ),
            (header::CACHE_CONTROL, "no-store"),
        ],
        DUMPADDR_MAIN_PY,
    )
        .into_response()
}

async fn favicon_svg() -> Response {
    (
        [
            (header::CONTENT_TYPE, "image/svg+xml; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=86400"),
        ],
        FAVICON_SVG,
    )
        .into_response()
}

async fn favicon_ico() -> Response {
    (
        [
            (header::CONTENT_TYPE, "image/x-icon"),
            (header::CACHE_CONTROL, "public, max-age=86400"),
        ],
        FAVICON_ICO,
    )
        .into_response()
}

async fn api_not_found() -> impl IntoResponse {
    (StatusCode::NOT_FOUND, Json(ApiEnvelope::<()>::err("API not found")))
}

fn build_router(state: AppState, web_dir: Option<&Path>) -> Router {
    let api_router = Router::new()
        .route("/vault/status", get(vault_status))
        .route("/vault/setup", post(vault_setup))
        .route("/vault/unlock", post(vault_unlock))
        .route("/vault/lock", post(vault_lock))
        .route("/vault/change-password", post(vault_change_password))
        .route("/pocs", get(list_pocs))
        .route("/pocs/catalog", get(poc_catalog))
        .route("/pocs/reload", post(reload_pocs))
        .route("/pocs/settings", post(update_poc_settings))
        .route("/pocs/{id}/toggle", post(toggle_poc))
        .route("/pocs/{id}/logs", get(poc_logs))
        .route("/pocs/{id}/progress", post(update_poc_progress))
        .route("/sysinfo", get(sys_info))
        .route("/utxo/status", get(utxo_status))
        .route("/utxo/load", post(utxo_load))
        .route("/tools/dumpaddr/bundle", get(download_dumpaddr_bundle))
        .route("/tools/dumpaddr/init.sh", get(download_dumpaddr_init_sh))
        .route("/tools/dumpaddr/main.py", get(download_dumpaddr_main_py))
        .route("/scanner/overview", get(cluster_overview))
        .route("/scanner/cluster-join", get(cluster_join_info))
        .route("/scanner/dispatch", post(toggle_dispatch))
        .route("/scanner/local-worker", post(toggle_local_worker))
        .route("/scanner/queue-limit", post(set_queue_limit))
        .route("/scanner/node-limit", post(set_node_limit))
        .route("/scanner/enqueue", post(enqueue_manual))
        .route("/scanner/nodes", post(register_node))
        .route("/scanner/nodes/{id}/toggle", post(toggle_node))
        .route("/scanner/nodes/{id}/mode", post(switch_node_mode))
        .route("/stats/dirs", get(dir_stats))
        .route("/export/now", post(export_now))
        .route("/worker/heartbeat", post(worker_heartbeat))
        .route("/worker/task", post(worker_task_pull))
        .route("/worker/hits", post(worker_task_hits))
        .route("/worker/result", post(worker_task_result))
        .route("/worker/batch-results", post(worker_batch_results))
        .route("/worker/bench-result", post(worker_bench_result))
        .route("/hits", get(list_hits).post(create_hit))
        .route("/hits/{id}/reveal", post(reveal_hit))
        .route("/benchmarks", get(list_benchmarks).post(run_benchmark))
        .route("/benchmarks/log", get(bench_log))
        .route("/convert", post(convert_secret))
        .route("/upload/status", get(upload_status))
        .route("/upload/config", post(save_upload_configs))
        .route("/upload/trigger", post(trigger_upload))
        .route("/egress/domains", get(list_egress_domains).post(add_egress_domain))
        .route("/egress/domains/{id}", delete(delete_egress_domain))
        .route("/deploy/status", get(deploy_status))
        .route("/deploy/hosts", post(deploy_save_hosts))
        .route("/deploy/check-env", post(deploy_check_env))
        .route("/deploy/init-env", post(deploy_init_env))
        .route("/deploy/build", post(deploy_build))
        .route("/deploy/push", post(deploy_push))
        .route("/deploy/run-all", post(deploy_run_all))
        .route("/deploy/service", post(deploy_service_action))
        .fallback(api_not_found);

    let mut router = Router::new()
        .route("/health", get(health))
        .route("/favicon.svg", get(favicon_svg))
        .route("/favicon.ico", get(favicon_ico))
        .nest("/api", api_router);

    if let Some(dir) = web_dir {
        let index_file = dir.join("index.html");
        let serve = ServeDir::new(dir).not_found_service(ServeFile::new(index_file));
        router = router.fallback_service(serve);
    } else {
        router = router.fallback(web_disabled_not_found);
    }

    router
        .with_state(state.clone())
        .layer(middleware::from_fn_with_state(state, host_guard_middleware))
        .layer(middleware::from_fn(security_headers_middleware))
}

async fn web_disabled_not_found() -> impl IntoResponse {
    (
        StatusCode::NOT_FOUND,
        Json(ApiEnvelope::<()>::err(
            "远端主节点仅提供 API 服务，Web 控制台仅在本地运行",
        )),
    )
}

struct SandboxCli {
    app_sock: PathBuf,
    host_sock: PathBuf,
    web_dir: PathBuf,
    api_only: bool,
    allowed_listen: String,
    allowed_domains: Vec<String>,
}

fn parse_args() -> SandboxCli {
    let mut args = std::env::args().skip(1);
    let mut app_sock = PathBuf::from("../run/var/app.sock");
    let mut host_sock = PathBuf::from("../run/var/host.sock");
    let mut web_dir = PathBuf::from("web");
    let mut api_only = false;
    let mut allowed_listen = "127.0.0.1:9021".to_string();
    let mut allowed_domains = Vec::new();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--app-sock" => {
                if let Some(v) = args.next() {
                    app_sock = PathBuf::from(v);
                }
            }
            "--host-sock" => {
                if let Some(v) = args.next() {
                    host_sock = PathBuf::from(v);
                }
            }
            "--web-dir" => {
                if let Some(v) = args.next() {
                    web_dir = PathBuf::from(v);
                }
            }
            "--api-only" => {
                api_only = true;
            }
            "--allowed-listen" => {
                if let Some(v) = args.next() {
                    allowed_listen = v;
                }
            }
            "--allowed-domains" => {
                if let Some(v) = args.next() {
                    for part in v.split(|c: char| c == ',' || c.is_whitespace()) {
                        let d = part.trim().trim_end_matches('.').to_ascii_lowercase();
                        if !d.is_empty() && !allowed_domains.contains(&d) {
                            allowed_domains.push(d);
                        }
                    }
                }
            }
            _ => {}
        }
    }
    SandboxCli {
        app_sock,
        host_sock,
        web_dir,
        api_only,
        allowed_listen,
        allowed_domains,
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(e) = tokio::signal::ctrl_c().await {
            eprintln!("! [local-sandbox] 监听 SIGINT 失败: {e}");
        }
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
    let cli = parse_args();
    let app_sock = cli.app_sock;
    let host_sock = cli.host_sock;
    let web_dir = cli.web_dir;
    let allowed_listen = cli.allowed_listen;
    let port = allowed_listen.rsplit(':').next().unwrap_or("9021");
    let mut allowed_list = vec![
        allowed_listen.to_ascii_lowercase(),
        format!("localhost:{port}"),
        format!("127.0.0.1:{port}"),
        format!("[::1]:{port}"),
    ];
    for dom in &cli.allowed_domains {
        let mut cands = vec![dom.clone()];
        if !dom.contains(':') {
            cands.push(format!("{dom}:{port}"));
            cands.push(format!("{dom}:80"));
            cands.push(format!("{dom}:443"));
        }
        for cand in cands {
            if !allowed_list.contains(&cand) {
                allowed_list.push(cand);
            }
        }
    }
    let allowed_hosts = Arc::new(allowed_list);

    let state = AppState {
        host_sock,
        allowed_hosts,
    };

    #[cfg(unix)]
    let listener = {
        if tokio::fs::try_exists(&app_sock).await.unwrap_or(false) {
            if let Err(e) = tokio::fs::remove_file(&app_sock).await {
                eprintln!("! [local-sandbox] 清理残留 app.sock 失败: {e}");
            }
        }
        let l = match UnixListener::bind(&app_sock) {
            Ok(l) => l,
            Err(e) => {
                eprintln!("✗ [local-sandbox] 绑定 {} 失败: {e}", app_sock.display());
                std::process::exit(1);
            }
        };
        if let Err(e) =
            tokio::fs::set_permissions(&app_sock, std::fs::Permissions::from_mode(0o600)).await
        {
            eprintln!("✗ [local-sandbox] 设置 socket 权限失败: {e}");
            std::process::exit(1);
        }
        l
    };
    #[cfg(windows)]
    let listener = {
        if let Some(parent) = app_sock.parent() {
            let _ = tokio::fs::create_dir_all(parent).await;
        }
        let l = match TcpListener::bind("127.0.0.1:0").await {
            Ok(l) => l,
            Err(e) => {
                eprintln!("✗ [local-sandbox] 绑定本地回环端口失败: {e}");
                std::process::exit(1);
            }
        };
        let addr = match l.local_addr() {
            Ok(a) => a.to_string(),
            Err(e) => {
                eprintln!("✗ [local-sandbox] 获取本地监听端口失败: {e}");
                std::process::exit(1);
            }
        };
        if let Err(e) = tokio::fs::write(&app_sock, format!("{addr}\n")).await {
            eprintln!(
                "✗ [local-sandbox] 写入 {} 失败: {e}",
                app_sock.display()
            );
            std::process::exit(1);
        }
        l
    };

    let app = if cli.api_only {
        build_router(state, None)
    } else {
        build_router(state, Some(&web_dir))
    };
    println!(
        "✓ [local-sandbox] 已监听通道: {} ({})",
        app_sock.display(),
        if cli.api_only {
            "API-Only，无远端 Web"
        } else {
            "本地 Web + API"
        }
    );
    if let Err(e) = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
    {
        eprintln!("✗ [local-sandbox] 服务退出异常: {e}");
    }
    if let Err(e) = tokio::fs::remove_file(&app_sock).await {
        if e.kind() != std::io::ErrorKind::NotFound {
            eprintln!("! [local-sandbox] 清理 app.sock 失败: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    fn test_app() -> Router {
        let state = AppState {
            host_sock: PathBuf::from("/tmp/nonexistent-easywallet-host.sock"),
            allowed_hosts: Arc::new(vec![
                "127.0.0.1:9021".to_string(),
                "localhost:9021".to_string(),
            ]),
        };
        build_router(state, None)
    }

    #[tokio::test]
    async fn injects_iframe_and_cors_compatible_security_headers() {
        let app = test_app();
        let req = axum::http::Request::builder()
            .uri("/health")
            .header("host", "127.0.0.1:9021")
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        for (k, v) in &SECURITY_HEADERS {
            assert_eq!(resp.headers().get(k), Some(v), "missing header {k}");
        }
        assert!(
            resp.headers().get("x-frame-options").is_none(),
            "X-Frame-Options must not be set so iframe embedding works"
        );
        let csp = resp
            .headers()
            .get("content-security-policy")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(csp.contains("frame-ancestors *"));
        assert!(!csp.contains("frame-ancestors 'none'"));
        assert!(resp.headers().get("access-control-allow-credentials").is_none());
    }

    #[tokio::test]
    async fn handles_cors_preflight_with_204() {
        let app = test_app();
        let req = axum::http::Request::builder()
            .method(Method::OPTIONS)
            .uri("/api/scanner/overview")
            .header("host", "127.0.0.1:9021")
            .header("origin", "http://127.0.0.1:3000")
            .header("access-control-request-method", "POST")
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            resp.headers().get("access-control-allow-origin"),
            Some(&HeaderValue::from_static("*"))
        );
        for (k, v) in &CORS_PREFLIGHT_HEADERS {
            assert_eq!(resp.headers().get(k), Some(v), "missing preflight header {k}");
        }
    }

    #[tokio::test]
    async fn blocks_forbidden_or_missing_host_header_with_403() {
        let app = test_app();
        let req = axum::http::Request::builder()
            .uri("/health")
            .header("host", "evil.attacker.example")
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        for (k, v) in &SECURITY_HEADERS {
            assert_eq!(resp.headers().get(k), Some(v));
        }

        let app2 = test_app();
        let req_missing = axum::http::Request::builder()
            .uri("/health")
            .body(Body::empty())
            .unwrap();
        let resp2 = app2.oneshot(req_missing).await.unwrap();
        assert_eq!(resp2.status(), StatusCode::FORBIDDEN);

        let app3 = test_app();
        let req_evil_opt = axum::http::Request::builder()
            .method(Method::OPTIONS)
            .uri("/api/scanner/overview")
            .header("host", "evil.attacker.example")
            .body(Body::empty())
            .unwrap();
        let resp3 = app3.oneshot(req_evil_opt).await.unwrap();
        assert_eq!(resp3.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn desensitizes_5xx_internal_errors() {
        let resp = AppError(
            StatusCode::INTERNAL_SERVER_ERROR,
            "SQLITE_ERROR /Volumes/example_drive/data.db".into(),
        )
        .into_response();
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let text = String::from_utf8_lossy(&bytes);
        assert!(text.contains("服务内部错误"));
        assert!(!text.contains("/Volumes/"));
        assert!(!text.contains("SQLITE_ERROR"));
    }

    #[tokio::test]
    async fn api_only_mode_disables_web_frontend() {
        let app = test_app();
        let req = axum::http::Request::builder()
            .uri("/")
            .header("host", "127.0.0.1:9021")
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let text = String::from_utf8_lossy(&bytes);
        assert!(text.contains("Web 控制台仅在本地运行"));
    }

    #[tokio::test]
    async fn serves_dumpaddr_tool_downloads_and_valid_tar_bundle() {
        let app = test_app();
        let req_init = axum::http::Request::builder()
            .uri("/api/tools/dumpaddr/init.sh")
            .header("host", "127.0.0.1:9021")
            .body(Body::empty())
            .unwrap();
        let resp_init = app.clone().oneshot(req_init).await.unwrap();
        assert_eq!(resp_init.status(), StatusCode::OK);
        assert_eq!(
            resp_init
                .headers()
                .get(header::CONTENT_DISPOSITION)
                .and_then(|v| v.to_str().ok()),
            Some("attachment; filename=\"init.sh\"")
        );
        let init_bytes = resp_init.into_body().collect().await.unwrap().to_bytes();
        assert!(String::from_utf8_lossy(&init_bytes).contains("bitcoin-core"));

        let req_py = axum::http::Request::builder()
            .uri("/api/tools/dumpaddr/main.py")
            .header("host", "127.0.0.1:9021")
            .body(Body::empty())
            .unwrap();
        let resp_py = app.clone().oneshot(req_py).await.unwrap();
        assert_eq!(resp_py.status(), StatusCode::OK);
        let py_bytes = resp_py.into_body().collect().await.unwrap().to_bytes();
        assert!(String::from_utf8_lossy(&py_bytes).contains("dumptxoutset"));

        let req_tar = axum::http::Request::builder()
            .uri("/api/tools/dumpaddr/bundle")
            .header("host", "127.0.0.1:9021")
            .body(Body::empty())
            .unwrap();
        let resp_tar = app.oneshot(req_tar).await.unwrap();
        assert_eq!(resp_tar.status(), StatusCode::OK);
        assert_eq!(
            resp_tar
                .headers()
                .get(header::CONTENT_DISPOSITION)
                .and_then(|v| v.to_str().ok()),
            Some("attachment; filename=\"dumpaddr.tar\"")
        );
        let tar_bytes = resp_tar.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(tar_bytes.len() % 512, 0);
        assert!(tar_bytes.starts_with(b"dumpaddr/init.sh\0"));
        assert_eq!(&tar_bytes[257..263], b"ustar\0");
        assert!(tar_bytes[tar_bytes.len() - 1024..].iter().all(|&b| b == 0));
    }
}
