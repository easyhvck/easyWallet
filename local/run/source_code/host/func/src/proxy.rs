use crate::db::HostDb;
use crate::deploy::{DeployRuntime, PrimaryMasterTarget};
use axum::body::Body;
use axum::extract::State;
use axum::http::{header, Method, Request, Response, StatusCode};
use axum::response::IntoResponse;
use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
#[cfg(windows)]
use tokio::net::TcpStream;
#[cfg(unix)]
use tokio::net::UnixStream;
use tokio::sync::Mutex;

const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;
const MAX_REMOTE_RESP_BYTES: usize = 16 * 1024 * 1024;

struct ActiveTunnel {
    fingerprint: String,
    local_port: u16,
    remote_port: u16,
    display_url: String,
    child: tokio::process::Child,
}

#[derive(Default)]
pub struct RemoteMasterTunnel {
    inner: Mutex<Option<ActiveTunnel>>,
}

impl RemoteMasterTunnel {
    pub fn new() -> Self {
        Self::default()
    }

    async fn ensure(&self, target: &PrimaryMasterTarget) -> Result<(u16, u16, String), String> {
        let mut guard = self.inner.lock().await;
        if let Some(active) = guard.as_mut() {
            let alive = matches!(active.child.try_wait(), Ok(None));
            if alive && active.fingerprint == target.fingerprint {
                return Ok((
                    active.local_port,
                    active.remote_port,
                    active.display_url.clone(),
                ));
            }
            let _ = active.child.kill().await;
            let _ = active.child.wait().await;
            *guard = None;
        }

        let local_port = pick_free_loopback_port()?;
        let child = target
            .ssh
            .spawn_local_forward(local_port, target.remote_port)
            .await?;
        eprintln!(
            "✓ [local-host] 已建立远端主节点 SSH 加密代理隧道 127.0.0.1:{local_port} -> {} (remote 127.0.0.1:{})",
            target.display_url, target.remote_port
        );
        let res = (local_port, target.remote_port, target.display_url.clone());
        *guard = Some(ActiveTunnel {
            fingerprint: target.fingerprint.clone(),
            local_port,
            remote_port: target.remote_port,
            display_url: target.display_url.clone(),
            child,
        });
        Ok(res)
    }

    async fn invalidate_if_dead(&self, local_port: u16) -> bool {
        let mut guard = self.inner.lock().await;
        let should_drop = match guard.as_mut() {
            Some(active) if active.local_port == local_port => {
                !matches!(active.child.try_wait(), Ok(None))
            }
            _ => false,
        };
        if should_drop {
            if let Some(mut old) = guard.take() {
                let _ = old.child.kill().await;
                let _ = old.child.wait().await;
            }
            true
        } else {
            false
        }
    }
}

fn pick_free_loopback_port() -> Result<u16, String> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("分配本地回环隧道端口失败: {e}"))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("读取本地回环隧道端口失败: {e}"))?
        .port();
    drop(listener);
    Ok(port)
}

#[derive(Clone)]
pub struct ProxyState {
    pub app_sock: PathBuf,
    pub db: HostDb,
    pub allowed_hosts: Arc<Vec<String>>,
    pub local_console: bool,
    pub deploy: DeployRuntime,
    pub remote_http: reqwest::Client,
    pub remote_tunnel: Arc<RemoteMasterTunnel>,
}

pub fn build_remote_proxy_client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(150))
        .no_proxy()
        .build()
        .map_err(|e| format!("初始化远端主节点代理客户端失败: {e}"))
}

pub fn is_remote_master_api(path: &str) -> bool {
    path.starts_with("/api/")
        && !path.starts_with("/api/deploy/")
        && path != "/api/deploy"
        && !path.starts_with("/api/tools/")
}

fn attach_security_headers(headers: &mut axum::http::HeaderMap) {
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        header::HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::HeaderName::from_static("referrer-policy"),
        header::HeaderValue::from_static("strict-origin-when-cross-origin"),
    );
    headers.insert(
        header::HeaderName::from_static("cross-origin-resource-policy"),
        header::HeaderValue::from_static("cross-origin"),
    );
    headers.insert(
        header::HeaderName::from_static("cross-origin-opener-policy"),
        header::HeaderValue::from_static("same-origin-allow-popups"),
    );
    headers.insert(
        header::HeaderName::from_static("permissions-policy"),
        header::HeaderValue::from_static("camera=(), microphone=(), geolocation=()"),
    );
    headers.insert(
        header::HeaderName::from_static("content-security-policy"),
        header::HeaderValue::from_static(
            "frame-ancestors *; object-src 'none'; base-uri 'none'",
        ),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        header::HeaderValue::from_static("*"),
    );
}

fn plain_error(status: StatusCode, msg: &'static str) -> Response<Body> {
    let mut resp = (status, msg).into_response();
    attach_security_headers(resp.headers_mut());
    resp
}

fn json_error(status: StatusCode, body: &'static str) -> Response<Body> {
    let mut resp = (status, [(header::CONTENT_TYPE, "application/json")], body).into_response();
    attach_security_headers(resp.headers_mut());
    resp
}

async fn send_via_tunnel(
    client: &reqwest::Client,
    method: reqwest::Method,
    local_port: u16,
    remote_port: u16,
    path_and_query: &str,
    headers: &axum::http::HeaderMap,
    body: Bytes,
) -> Result<reqwest::Response, reqwest::Error> {
    let target_url = format!("http://127.0.0.1:{local_port}{path_and_query}");
    let mut req_builder = client
        .request(method, &target_url)
        .header(reqwest::header::HOST, format!("127.0.0.1:{remote_port}"));
    for hdr_name in [header::CONTENT_TYPE, header::ACCEPT, header::AUTHORIZATION] {
        if let Some(val) = headers.get(&hdr_name) {
            if let Ok(s) = val.to_str() {
                req_builder = req_builder.header(hdr_name.as_str(), s);
            }
        }
    }
    if !body.is_empty() {
        req_builder = req_builder.body(body);
    }
    req_builder.send().await
}

async fn forward_to_remote_master(
    state: &ProxyState,
    parts: axum::http::request::Parts,
    collected: Bytes,
) -> Response<Body> {
    let target = match state.deploy.primary_master_target().await {
        Ok(t) => t,
        Err(e) => {
            eprintln!("! [local-host] 获取远端主节点配置失败: {e}");
            return json_error(
                StatusCode::SERVICE_UNAVAILABLE,
                r#"{"success":false,"error":"尚未配置启用的远端主服务器（发布机），请先在「线上部署 -> 主机配置」中配置主节点并完成部署"}"#,
            );
        }
    };

    let path_and_query = parts
        .uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or_else(|| parts.uri.path());

    let Ok(req_method) = reqwest::Method::from_bytes(parts.method.as_str().as_bytes()) else {
        return json_error(
            StatusCode::BAD_REQUEST,
            r#"{"success":false,"error":"不支持的 HTTP 请求方法"}"#,
        );
    };

    let (local_port, remote_port, display_url) = match state.remote_tunnel.ensure(&target).await {
        Ok(v) => v,
        Err(e) => {
            eprintln!("! [local-host] 建立远端主节点 SSH 隧道失败 ({}): {e}", target.display_url);
            return json_error(
                StatusCode::SERVICE_UNAVAILABLE,
                r#"{"success":false,"error":"无法建立至远端主服务器的 SSH 加密隧道，请检查发布服务器在线状态与 SSH 凭证"}"#,
            );
        }
    };

    let upstream = match send_via_tunnel(
        &state.remote_http,
        req_method.clone(),
        local_port,
        remote_port,
        path_and_query,
        &parts.headers,
        collected.clone(),
    )
    .await
    {
        Ok(r) => r,
        Err(first_err) => {
            if state.remote_tunnel.invalidate_if_dead(local_port).await {
                if let Ok((retry_port, retry_remote_port, _)) =
                    state.remote_tunnel.ensure(&target).await
                {
                    match send_via_tunnel(
                        &state.remote_http,
                        req_method,
                        retry_port,
                        retry_remote_port,
                        path_and_query,
                        &parts.headers,
                        collected,
                    )
                    .await
                    {
                        Ok(r) => r,
                        Err(e) => {
                            eprintln!(
                                "! [local-host] 重建隧道后转发请求至远端主服务器 {display_url} 仍失败: {e}"
                            );
                            return json_error(
                                StatusCode::SERVICE_UNAVAILABLE,
                                r#"{"success":false,"error":"远端主服务器离线或不可达，请检查发布服务器运行状态或在「线上部署」执行一键部署"}"#,
                            );
                        }
                    }
                } else {
                    return json_error(
                        StatusCode::SERVICE_UNAVAILABLE,
                        r#"{"success":false,"error":"远端主服务器 SSH 隧道断开且重连失败，请检查发布服务器运行状态"}"#,
                    );
                }
            } else {
                eprintln!(
                    "! [local-host] 通过隧道转发请求至远端主服务器 {display_url} 失败: {first_err}"
                );
                return json_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    r#"{"success":false,"error":"远端主服务器离线或不可达，请检查发布服务器运行状态或在「线上部署」执行一键部署"}"#,
                );
            }
        }
    };

    let status = StatusCode::from_u16(upstream.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let content_type = upstream
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/json")
        .to_string();
    let cache_control = upstream
        .headers()
        .get(reqwest::header::CACHE_CONTROL)
        .and_then(|v| v.to_str().ok())
        .map(ToString::to_string);

    let bytes = match upstream.bytes().await {
        Ok(b) if b.len() <= MAX_REMOTE_RESP_BYTES => b,
        Ok(_) => {
            return json_error(
                StatusCode::BAD_GATEWAY,
                r#"{"success":false,"error":"远端主服务器响应超出体积上限"}"#,
            );
        }
        Err(e) => {
            eprintln!("! [local-host] 读取远端主服务器响应失败: {e}");
            return json_error(
                StatusCode::BAD_GATEWAY,
                r#"{"success":false,"error":"读取远端主服务器响应失败"}"#,
            );
        }
    };

    if status.is_server_error() {
        let is_envelope = serde_json::from_slice::<serde_json::Value>(&bytes)
            .ok()
            .and_then(|v| v.get("success").and_then(serde_json::Value::as_bool))
            .is_some();
        if !is_envelope {
            return json_error(
                StatusCode::BAD_GATEWAY,
                r#"{"success":false,"error":"远端主服务器返回内部错误，请稍后重试"}"#,
            );
        }
    }

    let mut out = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, content_type);
    if let Some(cc) = cache_control {
        out = out.header(header::CACHE_CONTROL, cc);
    }
    match out.body(Body::from(bytes)) {
        Ok(mut resp) => {
            attach_security_headers(resp.headers_mut());
            resp
        }
        Err(_) => json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            r#"{"success":false,"error":"internal proxy error"}"#,
        ),
    }
}

pub async fn forward_to_sandbox(
    State(state): State<ProxyState>,
    req: Request<Body>,
) -> Response<Body> {
    let host_hdr = req
        .headers()
        .get("host")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if !state.allowed_hosts.iter().any(|h| h == &host_hdr) {
        let preview: String = host_hdr.chars().take(128).collect();
        state
            .db
            .record_audit("HOST_DENY", &format!("host={preview}"))
            .await;
        return plain_error(StatusCode::FORBIDDEN, "Forbidden Host");
    }

    let (parts, body) = req.into_parts();
    let collected = match axum::body::to_bytes(body, MAX_BODY_BYTES).await {
        Ok(b) => b,
        Err(_) => return plain_error(StatusCode::PAYLOAD_TOO_LARGE, "Payload Too Large"),
    };

    if state.local_console
        && parts.method != Method::OPTIONS
        && is_remote_master_api(parts.uri.path())
    {
        return forward_to_remote_master(&state, parts, collected).await;
    }

    #[cfg(unix)]
    let stream = match UnixStream::connect(&state.app_sock).await {
        Ok(s) => s,
        Err(_) => {
            return json_error(
                StatusCode::BAD_GATEWAY,
                r#"{"success":false,"error":"sandbox unavailable"}"#,
            );
        }
    };
    #[cfg(windows)]
    let stream = {
        let Ok(addr_raw) = tokio::fs::read_to_string(&state.app_sock).await else {
            return json_error(
                StatusCode::BAD_GATEWAY,
                r#"{"success":false,"error":"sandbox unavailable"}"#,
            );
        };
        match TcpStream::connect(addr_raw.trim()).await {
            Ok(s) => s,
            Err(_) => {
                return json_error(
                    StatusCode::BAD_GATEWAY,
                    r#"{"success":false,"error":"sandbox unavailable"}"#,
                );
            }
        }
    };

    let io = TokioIo::new(stream);
    let (mut sender, conn) = match http1::handshake(io).await {
        Ok(pair) => pair,
        Err(_) => {
            return json_error(
                StatusCode::BAD_GATEWAY,
                r#"{"success":false,"error":"sandbox handshake failed"}"#,
            );
        }
    };
    tokio::spawn(async move {
        if let Err(e) = conn.await {
            eprintln!("! [local-host] UDS 上游连接结束: {e}");
        }
    });

    let mut fwd = Request::builder().method(parts.method).uri(parts.uri);
    for (k, v) in &parts.headers {
        let name = k.as_str().to_ascii_lowercase();
        if name == "connection" || name == "keep-alive" || name == "transfer-encoding" {
            continue;
        }
        fwd = fwd.header(k, v);
    }
    let Ok(fwd_req) = fwd.body(http_body_util::Full::new(collected)) else {
        return json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            r#"{"success":false,"error":"failed to build upstream request"}"#,
        );
    };

    match sender.send_request(fwd_req).await {
        Ok(resp) => {
            let (rparts, rbody) = resp.into_parts();
            let bytes = match rbody.collect().await {
                Ok(c) => c.to_bytes(),
                Err(e) => {
                    eprintln!("! [local-host] 读取 sandbox 响应流失败: {e}");
                    return json_error(
                        StatusCode::BAD_GATEWAY,
                        r#"{"success":false,"error":"sandbox response stream failed"}"#,
                    );
                }
            };
            let mut out = Response::builder().status(rparts.status);
            for (k, v) in &rparts.headers {
                let name = k.as_str().to_ascii_lowercase();
                if name == "transfer-encoding" || name == "connection" {
                    continue;
                }
                out = out.header(k, v);
            }
            out.body(Body::from(bytes)).unwrap_or_else(|_| {
                json_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    r#"{"success":false,"error":"internal proxy error"}"#,
                )
            })
        }
        Err(_) => json_error(
            StatusCode::BAD_GATEWAY,
            r#"{"success":false,"error":"sandbox request failed"}"#,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::deploy::{is_loopback_host, is_loopback_url};

    #[test]
    fn routes_master_apis_to_remote_and_keeps_deploy_local() {
        assert!(is_remote_master_api("/api/sysinfo"));
        assert!(is_remote_master_api("/api/scanner/overview"));
        assert!(is_remote_master_api("/api/benchmarks"));
        assert!(is_remote_master_api("/api/hits"));
        assert!(is_remote_master_api("/api/vault/status"));
        assert!(is_remote_master_api("/api/pocs/catalog"));
        assert!(!is_remote_master_api("/api/deploy/status"));
        assert!(!is_remote_master_api("/api/deploy/run-all"));
        assert!(!is_remote_master_api("/api/deploy"));
        assert!(!is_remote_master_api("/api/tools/dumpaddr/bundle"));
        assert!(!is_remote_master_api("/api/tools/dumpaddr/init.sh"));
        assert!(!is_remote_master_api("/api/tools/dumpaddr/main.py"));
        assert!(!is_remote_master_api("/health"));
        assert!(!is_remote_master_api("/"));
    }

    #[test]
    fn blocks_loopback_master_urls() {
        assert!(is_loopback_host("127.0.0.1"));
        assert!(is_loopback_host("localhost"));
        assert!(is_loopback_host("::1"));
        assert!(!is_loopback_host("192.0.2.10"));
        assert!(is_loopback_url("http://127.0.0.1:9021"));
        assert!(is_loopback_url("http://localhost:9021"));
        assert!(is_loopback_url("http://[::1]:9021"));
        assert!(!is_loopback_url("http://192.0.2.10:9021"));
    }
}
