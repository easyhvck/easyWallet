//! 后端 Master 独立 Worker 集群接入服务（纯 API，严禁提供任何 Web 前端页面）。
//! - 仅负责外部纯运行计算节点 (easywallet-worker) 的注册、心跳、长轮询拉任务、命中/批量结果上报与远程 Bench 回传。
//! - 所有 /api/* 接口强制校验 Bearer Token（来自外置 secrets/cluster_token 或环境变量 EASYWALLET_CLUSTER_TOKEN）。

use crate::service::AppRuntime;
use axum::extract::{Request, State};
use axum::http::{header, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use easywallet_local_shared::{
    ApiEnvelope, HealthResp, HostRpcReq, HostRpcResp, RegisterNodeReq, WorkerBatchResultsReq,
    WorkerBenchResultReq, WorkerHeartbeatReq, WorkerTaskHitsReq, WorkerTaskPullReq,
    WorkerTaskResultReq,
};

fn rpc_to_response(resp: HostRpcResp) -> Response {
    match resp {
        HostRpcResp::Json { data } => Json(data).into_response(),
        HostRpcResp::Err { code, error } => {
            let status = StatusCode::from_u16(code).unwrap_or(StatusCode::BAD_REQUEST);
            let public_msg = if status.is_server_error() {
                "集群服务内部错误".to_string()
            } else {
                error
            };
            (status, Json(ApiEnvelope::<()>::err(public_msg))).into_response()
        }
    }
}

async fn bearer_auth_middleware(
    State(rt): State<AppRuntime>,
    req: Request,
    next: Next,
) -> Response {
    let token = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer ").or_else(|| s.strip_prefix("bearer ")))
        .unwrap_or("");
    if !rt.verify_cluster_token(token) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(ApiEnvelope::<()>::err("无效或缺失的集群 Bearer Token")),
        )
            .into_response();
    }
    next.run(req).await
}

async fn health() -> impl IntoResponse {
    Json(HealthResp {
        ok: true,
        service: "easywallet-master-cluster-api".to_string(),
    })
}

async fn cluster_status(State(rt): State<AppRuntime>) -> Response {
    rpc_to_response(rt.handle_rpc(HostRpcReq::ClusterOverview).await)
}

async fn node_register(State(rt): State<AppRuntime>, Json(req): Json<RegisterNodeReq>) -> Response {
    rpc_to_response(rt.handle_rpc(HostRpcReq::RegisterNode { req }).await)
}

async fn node_heartbeat(
    State(rt): State<AppRuntime>,
    Json(req): Json<WorkerHeartbeatReq>,
) -> Response {
    rpc_to_response(rt.handle_rpc(HostRpcReq::WorkerHeartbeat { req }).await)
}

async fn task_pull(State(rt): State<AppRuntime>, Json(req): Json<WorkerTaskPullReq>) -> Response {
    rpc_to_response(rt.handle_rpc(HostRpcReq::WorkerTaskPull { req }).await)
}

async fn task_hits(State(rt): State<AppRuntime>, Json(req): Json<WorkerTaskHitsReq>) -> Response {
    rpc_to_response(rt.handle_rpc(HostRpcReq::WorkerTaskHits { req }).await)
}

async fn task_result(
    State(rt): State<AppRuntime>,
    Json(req): Json<WorkerTaskResultReq>,
) -> Response {
    rpc_to_response(rt.handle_rpc(HostRpcReq::WorkerTaskResult { req }).await)
}

async fn task_batch_results(
    State(rt): State<AppRuntime>,
    Json(req): Json<WorkerBatchResultsReq>,
) -> Response {
    rpc_to_response(rt.handle_rpc(HostRpcReq::WorkerBatchResults { req }).await)
}

async fn bench_result(
    State(rt): State<AppRuntime>,
    Json(req): Json<WorkerBenchResultReq>,
) -> Response {
    rpc_to_response(rt.handle_rpc(HostRpcReq::WorkerBenchResult { req }).await)
}

async fn not_found_no_web() -> impl IntoResponse {
    (
        StatusCode::NOT_FOUND,
        Json(ApiEnvelope::<()>::err(
            "集群接入端口仅提供 Worker API，不提供 Web 界面",
        )),
    )
}

pub fn build_cluster_router(rt: AppRuntime) -> Router {
    let api = Router::new()
        .route("/cluster/status", get(cluster_status))
        .route("/node/register", post(node_register))
        .route("/scanner/nodes", post(node_register))
        .route("/node/heartbeat", post(node_heartbeat))
        .route("/worker/heartbeat", post(node_heartbeat))
        .route("/task/pull", post(task_pull))
        .route("/worker/task", post(task_pull))
        .route("/task/hits", post(task_hits))
        .route("/worker/hits", post(task_hits))
        .route("/task/result", post(task_result))
        .route("/worker/result", post(task_result))
        .route("/task/batch_results", post(task_batch_results))
        .route("/worker/batch-results", post(task_batch_results))
        .route("/bench/result", post(bench_result))
        .route("/worker/bench-result", post(bench_result))
        .layer(axum::extract::DefaultBodyLimit::max(32 * 1024 * 1024))
        .layer(middleware::from_fn_with_state(
            rt.clone(),
            bearer_auth_middleware,
        ));

    Router::new()
        .route("/health", get(health))
        .nest("/api", api)
        .fallback(not_found_no_web)
        .with_state(rt)
}
