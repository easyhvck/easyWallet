mod cluster_api;
mod crypto_derive;
mod db;
mod db_scanner;
mod deploy;
mod egress;
mod proxy;
mod scanner;
mod service;
mod utxo;
mod vault;

use axum::Router;
use db::HostDb;
use easywallet_local_shared::{HostRpcReq, HostRpcResp};
use proxy::{build_remote_proxy_client, forward_to_sandbox, ProxyState, RemoteMasterTunnel};
use service::AppRuntime;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
#[cfg(unix)]
use tokio::net::UnixListener;

const MAX_UDS_RPC_BYTES: u64 = 4 * 1024 * 1024;

#[derive(serde::Deserialize)]
struct ProjectConfig {
    #[serde(default)]
    local: Option<LocalProjectConfig>,
}

#[derive(serde::Deserialize)]
struct LocalProjectConfig {
    #[serde(default)]
    secrets_path: Option<String>,
    #[serde(default)]
    secrets_path_project: Option<String>,
}

struct CliArgs {
    listen: String,
    cluster_listen: String,
    var_dir: PathBuf,
    secrets_dir: Option<PathBuf>,
    allowed_domains: Vec<String>,
    local_console: bool,
}

fn parse_args() -> CliArgs {
    let mut args = std::env::args().skip(1);
    let mut listen = "127.0.0.1:9021".to_string();
    let mut cluster_listen = std::env::var("EASYWALLET_CLUSTER_LISTEN")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "0.0.0.0:8877".to_string());
    let mut var_dir = PathBuf::from("../run/var");
    let mut secrets_dir: Option<PathBuf> = None;
    let mut allowed_domains: Vec<String> = Vec::new();
    let mut local_console = std::env::var("EASYWALLET_LOCAL_CONSOLE")
        .ok()
        .is_some_and(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes"));
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--listen" => {
                if let Some(v) = args.next() {
                    listen = v;
                }
            }
            "--cluster-listen" => {
                if let Some(v) = args.next() {
                    cluster_listen = v.trim().to_string();
                }
            }
            "--var-dir" => {
                if let Some(v) = args.next() {
                    var_dir = PathBuf::from(v);
                }
            }
            "--secrets-dir" => {
                if let Some(v) = args.next() {
                    secrets_dir = Some(PathBuf::from(v));
                }
            }
            "--local-console" => {
                local_console = true;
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
    CliArgs {
        listen,
        cluster_listen,
        var_dir,
        secrets_dir,
        allowed_domains,
        local_console,
    }
}

#[cfg(unix)]
fn check_mount_volume(path: &Path) -> Result<(), String> {
    let raw = path.to_string_lossy();
    for prefix in ["/Volumes/", "/mnt/", "/media/"] {
        if let Some(rest) = raw.strip_prefix(prefix) {
            if let Some(vol_name) = rest.split('/').next().filter(|s| !s.is_empty()) {
                let mount_root = PathBuf::from(prefix).join(vol_name);
                let parent_root = PathBuf::from(prefix.trim_end_matches('/'));
                let mounted = match (std::fs::metadata(&mount_root), std::fs::metadata(&parent_root))
                {
                    (Ok(m), Ok(p)) => m.is_dir() && m.dev() != p.dev(),
                    _ => false,
                };
                if !mounted {
                    return Err(format!(
                        "外置存储卷未挂载，拒绝启动（禁止自动建空库）: {}",
                        mount_root.display()
                    ));
                }
            }
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_mount_volume(_path: &Path) -> Result<(), String> {
    Ok(())
}

fn resolve_secrets_from_project_json(project_root: &Path) -> Result<PathBuf, String> {
    let cfg_path = project_root.join("project.json");
    let raw = std::fs::read_to_string(&cfg_path)
        .map_err(|e| format!("读取 {} 失败: {e}", cfg_path.display()))?;
    let cfg: ProjectConfig = serde_json::from_str(&raw)
        .map_err(|e| format!("解析 {} 失败: {e}", cfg_path.display()))?;
    let local = cfg
        .local
        .ok_or_else(|| "project.json 缺少 local 配置段".to_string())?;
    let sp = local.secrets_path.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    let spp = local
        .secrets_path_project
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    if sp.is_some() && spp.is_some() {
        return Err("project.json 中 secrets_path 与 secrets_path_project 严格互斥，不能同时配置".into());
    }
    if sp.is_none() && spp.is_none() {
        return Err("project.json 必须配置 secrets_path 或 secrets_path_project 之一".into());
    }

    let resolved = if let Some(val) = sp {
        if val.eq_ignore_ascii_case("here") {
            return Err("安全配置禁止 secrets_path=here，请使用外置敏感目录".into());
        }
        PathBuf::from(val)
    } else if let Some(val) = spp {
        if val.eq_ignore_ascii_case("here") {
            return Err("安全配置禁止 secrets_path_project=here，请使用外置敏感目录".into());
        }
        let base = PathBuf::from(&val);
        let base_name = base
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| format!("无效的 secrets_path_project: {val}"))?;
        let canon_root = project_root
            .canonicalize()
            .unwrap_or_else(|_| project_root.to_path_buf());
        let comps: Vec<String> = canon_root
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect();
        let match_idx = comps
            .iter()
            .rposition(|c| c == base_name)
            .ok_or_else(|| {
                format!(
                    "项目路径 {} 中未找到与 secrets_path_project 末级目录 '{}' 同名的祖先目录",
                    canon_root.display(),
                    base_name
                )
            })?;
        let mut target = base;
        for seg in &comps[(match_idx + 1)..] {
            target.push(seg);
        }
        target.push("local");
        target.push("secrets");
        target
    } else {
        return Err("未解析到敏感目录".into());
    };

    check_mount_volume(&resolved)?;
    if !resolved.is_dir() {
        return Err(format!(
            "外置敏感目录不存在（禁止自动创建空库）: {}",
            resolved.display()
        ));
    }
    Ok(resolved)
}

fn find_project_root() -> Option<PathBuf> {
    let mut cur = std::env::current_dir().ok()?;
    for _ in 0..6 {
        if cur.join("project.json").is_file() {
            return Some(cur);
        }
        if !cur.pop() {
            break;
        }
    }
    None
}

fn resolve_project_root() -> PathBuf {
    if let Ok(raw) = std::env::var("EASYWALLET_PROJECT_ROOT") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    find_project_root().unwrap_or_else(|| {
        std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
    })
}

fn resolve_secrets_dir(cli_override: Option<PathBuf>) -> Result<PathBuf, String> {
    if let Some(path) = cli_override {
        check_mount_volume(&path)?;
        if !path.is_dir() {
            return Err(format!(
                "参数 --secrets-dir 指向目录不存在（禁止自动建空库）: {}",
                path.display()
            ));
        }
        return Ok(path);
    }
    if let Ok(raw) = std::env::var("EASYWALLET_SECRETS_DIR") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let path = PathBuf::from(trimmed);
            check_mount_volume(&path)?;
            if !path.is_dir() {
                return Err(format!(
                    "环境变量 EASYWALLET_SECRETS_DIR 指向目录不存在（禁止自动建空库）: {}",
                    path.display()
                ));
            }
            return Ok(path);
        }
    }
    let root = find_project_root()
        .ok_or_else(|| "缺少环境变量 EASYWALLET_SECRETS_DIR 且未在父目录找到 project.json".to_string())?;
    resolve_secrets_from_project_json(&root)
}

async fn handle_host_rpc_stream<R, W>(read_half: R, mut write_half: W, rt_c: AppRuntime)
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut reader = BufReader::new(read_half.take(MAX_UDS_RPC_BYTES));
    let mut line = String::new();
    match reader.read_line(&mut line).await {
        Ok(0) => return,
        Ok(n) if n as u64 >= MAX_UDS_RPC_BYTES && !line.ends_with('\n') => {
            let resp = HostRpcResp::Err {
                code: 413,
                error: "RPC 请求超出体积上限".into(),
            };
            if let Ok(mut out) = serde_json::to_string(&resp) {
                out.push('\n');
                if let Err(e) = write_half.write_all(out.as_bytes()).await {
                    eprintln!("! [local-host] 写回 413 响应失败: {e}");
                }
            }
            return;
        }
        Ok(_) => {}
        Err(e) => {
            eprintln!("! [local-host] 读取 host.sock 请求失败: {e}");
            return;
        }
    }
    let resp = match serde_json::from_str::<HostRpcReq>(&line) {
        Ok(req) => rt_c.handle_rpc(req).await,
        Err(_) => HostRpcResp::Err {
            code: 400,
            error: "无效的 RPC 请求".into(),
        },
    };
    match serde_json::to_string(&resp) {
        Ok(mut out) => {
            out.push('\n');
            if let Err(e) = write_half.write_all(out.as_bytes()).await {
                eprintln!("! [local-host] 写回 host.sock 响应失败: {e}");
            }
        }
        Err(e) => eprintln!("! [local-host] 序列化 host.sock 响应失败: {e}"),
    }
}

#[cfg(unix)]
async fn bind_host_sock(sock_path: &Path) -> std::io::Result<UnixListener> {
    if tokio::fs::try_exists(sock_path).await.unwrap_or(false) {
        tokio::fs::remove_file(sock_path).await?;
    }
    let listener = UnixListener::bind(sock_path)?;
    tokio::fs::set_permissions(sock_path, std::fs::Permissions::from_mode(0o600)).await?;
    Ok(listener)
}

#[cfg(unix)]
async fn serve_host_sock(listener: UnixListener, rt: AppRuntime) -> std::io::Result<()> {
    loop {
        let (stream, _) = listener.accept().await?;
        let rt_c = rt.clone();
        tokio::spawn(async move {
            let (read_half, write_half) = stream.into_split();
            handle_host_rpc_stream(read_half, write_half, rt_c).await;
        });
    }
}

#[cfg(windows)]
async fn bind_host_sock(sock_path: &Path) -> std::io::Result<TcpListener> {
    if let Some(parent) = sock_path.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?.to_string();
    tokio::fs::write(sock_path, format!("{addr}\n")).await?;
    Ok(listener)
}

#[cfg(windows)]
async fn serve_host_sock(listener: TcpListener, rt: AppRuntime) -> std::io::Result<()> {
    loop {
        let (stream, _) = listener.accept().await?;
        let rt_c = rt.clone();
        tokio::spawn(async move {
            let (read_half, write_half) = stream.into_split();
            handle_host_rpc_stream(read_half, write_half, rt_c).await;
        });
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(e) = tokio::signal::ctrl_c().await {
            eprintln!("! [local-host] 监听 SIGINT 失败: {e}");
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
    let listen = cli.listen;
    let var_dir = cli.var_dir;
    let project_root = resolve_project_root();
    let secrets_dir = match resolve_secrets_dir(cli.secrets_dir) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("✗ [local-host] {e}");
            std::process::exit(1);
        }
    };

    let db_path = secrets_dir.join("data.db");
    let db = match HostDb::open(&db_path).await {
        Ok(d) => d,
        Err(e) => {
            eprintln!("✗ [local-host] 打开外置数据库失败: {e}");
            std::process::exit(1);
        }
    };
    #[cfg(unix)]
    if let Err(e) =
        tokio::fs::set_permissions(&db_path, std::fs::Permissions::from_mode(0o600)).await
    {
        eprintln!("! [local-host] 设置数据库 0600 权限警告: {e}");
    }

    let state_dir = std::env::var("EASYWALLET_STATE_DIR")
        .ok()
        .map(|s| PathBuf::from(s.trim()))
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| project_root.join("local/run/state"));

    let local_console = cli.local_console;
    let cluster_listen = if local_console {
        "off".to_string()
    } else {
        cli.cluster_listen.clone()
    };
    let rt = AppRuntime::new(
        db.clone(),
        secrets_dir,
        project_root,
        state_dir,
        cluster_listen.clone(),
        local_console,
    );
    let host_sock = var_dir.join("host.sock");
    let app_sock = var_dir.join("app.sock");

    let host_listener = match bind_host_sock(&host_sock).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("✗ [local-host] 绑定 {} 失败: {e}", host_sock.display());
            std::process::exit(1);
        }
    };
    let rt_clone = rt.clone();
    tokio::spawn(async move {
        if let Err(e) = serve_host_sock(host_listener, rt_clone).await {
            eprintln!("✗ [local-host] host.sock 退出异常: {e}");
        }
    });

    // 仅在远端主节点模式启动 Worker 纯集群接入端口（本地控制台绝不在本机运行 Master/Worker）
    if !local_console
        && !cluster_listen.is_empty()
        && !cluster_listen.eq_ignore_ascii_case("off")
        && !cluster_listen.eq_ignore_ascii_case("disabled")
    {
        let c_listen = cluster_listen.clone();
        let c_rt = rt.clone();
        tokio::spawn(async move {
            match TcpListener::bind(&c_listen).await {
                Ok(c_listener) => {
                    println!(
                        "✓ [local-host] Worker 集群纯 API 端口已监听 http://{c_listen} (无 Web / Bearer Token 鉴权)"
                    );
                    let c_app = cluster_api::build_cluster_router(c_rt);
                    if let Err(e) = axum::serve(c_listener, c_app).await {
                        eprintln!("! [local-host] Worker 集群接入服务异常: {e}");
                    }
                }
                Err(e) => {
                    eprintln!("! [local-host] Worker 集群接入监听 {c_listen} 失败: {e}");
                }
            }
        });
    } else if local_console {
        println!(
            "✓ [local-host] 本地控制台模式已启用：主节点与算力节点运行在远端发布服务器，本机仅提供部署管理与远端代理"
        );
    }

    let remote_http = match build_remote_proxy_client() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("✗ [local-host] {e}");
            std::process::exit(1);
        }
    };

    let port = listen.rsplit(':').next().unwrap_or("9021");
    let mut allowed_list = vec![
        listen.to_ascii_lowercase(),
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

    let proxy_state = ProxyState {
        app_sock,
        db: db.clone(),
        allowed_hosts,
        local_console,
        deploy: rt.deploy(),
        remote_http,
        remote_tunnel: Arc::new(RemoteMasterTunnel::new()),
    };

    let app = Router::new()
        .fallback(forward_to_sandbox)
        .with_state(proxy_state);

    let listener = match TcpListener::bind(&listen).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("✗ [local-host] 监听 {listen} 失败: {e}");
            std::process::exit(1);
        }
    };

    db.record_audit("HOST_START", &format!("listen={listen}")).await;
    println!("✓ [local-host] 已监听 http://{listen} -> {}", host_sock.display());

    let serve_res = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await;
    if let Err(e) = serve_res {
        eprintln!("✗ [local-host] HTTP 代理异常退出: {e}");
    }

    db.record_audit("HOST_STOP", "graceful shutdown").await;
    db.checkpoint_passive().await;
    if let Err(e) = tokio::fs::remove_file(&host_sock).await {
        if e.kind() != std::io::ErrorKind::NotFound {
            eprintln!("! [local-host] 清理 host.sock 失败: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_unmounted_external_volume() {
        let p = PathBuf::from("/Volumes/nonexistent_easywallet_vol_99999/foo");
        let err = check_mount_volume(&p).unwrap_err();
        assert!(err.contains("未挂载"));
    }

    #[test]
    fn rejects_mutually_exclusive_secrets_keys_in_project_json() {
        let dir = std::env::temp_dir().join(format!("ew_cfg_test_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("project.json"),
            r#"{"local":{"secrets_path":"/tmp/a","secrets_path_project":"/tmp/b"}}"#,
        )
        .unwrap();
        let err = resolve_secrets_from_project_json(&dir).unwrap_err();
        assert!(err.contains("互斥"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn rejects_secrets_path_here() {
        let dir = std::env::temp_dir().join(format!("ew_cfg_here_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("project.json"),
            r#"{"local":{"secrets_path":"here"}}"#,
        )
        .unwrap();
        let err = resolve_secrets_from_project_json(&dir).unwrap_err();
        assert!(err.contains("here"));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
