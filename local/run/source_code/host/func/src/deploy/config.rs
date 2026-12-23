use easywallet_local_shared::{
    BuildHostUpdate, BuildHostView, DeployHostUpdate, DeployHostView, SaveDeployHostsReq,
    PASSWORD_MASK,
};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BuildHostCfg {
    #[serde(default = "default_build_id")]
    pub id: String,
    #[serde(default = "default_build_name")]
    pub name: String,
    #[serde(default)]
    pub host: String,
    #[serde(default = "default_ssh_port")]
    pub port: u16,
    #[serde(default = "default_username")]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub private_key_path: String,
    #[serde(default = "default_os_type")]
    pub os_type: String,
    #[serde(default = "default_build_dir")]
    pub remote_build_dir: String,
    #[serde(default = "default_cargo_bin")]
    pub cargo_bin: String,
    #[serde(default)]
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeployHostCfg {
    #[serde(default = "default_deploy_id")]
    pub id: String,
    #[serde(default = "default_deploy_name")]
    pub name: String,
    #[serde(default)]
    pub host: String,
    #[serde(default = "default_ssh_port")]
    pub port: u16,
    #[serde(default = "default_username")]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub private_key_path: String,
    #[serde(default = "default_os_type")]
    pub os_type: String,
    #[serde(default = "default_deploy_role")]
    pub deploy_role: String,
    #[serde(default = "default_deploy_dir")]
    pub remote_deploy_dir: String,
    #[serde(default)]
    pub remote_secrets_dir: String,
    #[serde(default)]
    pub utxo_path: String,
    #[serde(default = "default_listen_addr")]
    pub listen_addr: String,
    #[serde(default = "default_cluster_listen_addr")]
    pub cluster_listen_addr: String,
    #[serde(default = "default_master_url")]
    pub master_url: String,
    #[serde(default = "default_worker_mode")]
    pub worker_mode: String,
    #[serde(default)]
    pub worker_threads: u32,
    #[serde(default)]
    pub public_url: String,
    #[serde(default)]
    pub allowed_domains: String,
    #[serde(default)]
    pub note: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeployConfig {
    pub build_host: BuildHostCfg,
    #[serde(default)]
    pub deploy_hosts: Vec<DeployHostCfg>,
}

fn default_build_id() -> String {
    "build-1".into()
}
fn default_build_name() -> String {
    "远端编译机".into()
}
fn default_deploy_id() -> String {
    "deploy-1".into()
}
fn default_deploy_name() -> String {
    "远端发布机".into()
}
fn default_ssh_port() -> u16 {
    22
}
fn default_username() -> String {
    "ubuntu".into()
}
fn default_os_type() -> String {
    "auto".into()
}
fn default_build_dir() -> String {
    "D:\\easyWallet\\build".into()
}
fn default_cargo_bin() -> String {
    "cargo".into()
}
fn default_deploy_role() -> String {
    "master_worker".into()
}
fn default_deploy_dir() -> String {
    "D:\\easyWallet\\deploy".into()
}
fn default_listen_addr() -> String {
    "127.0.0.1:9021".into()
}
fn default_cluster_listen_addr() -> String {
    "0.0.0.0:9022".into()
}
fn default_master_url() -> String {
    "http://127.0.0.1:9022".into()
}
fn default_worker_mode() -> String {
    "auto".into()
}
fn default_true() -> bool {
    true
}

impl Default for BuildHostCfg {
    fn default() -> Self {
        Self {
            id: default_build_id(),
            name: default_build_name(),
            host: String::new(),
            port: 22,
            username: default_username(),
            password: String::new(),
            private_key_path: String::new(),
            os_type: default_os_type(),
            remote_build_dir: default_build_dir(),
            cargo_bin: default_cargo_bin(),
            note: String::new(),
        }
    }
}

impl Default for DeployHostCfg {
    fn default() -> Self {
        Self {
            id: default_deploy_id(),
            name: default_deploy_name(),
            host: String::new(),
            port: 22,
            username: default_username(),
            password: String::new(),
            private_key_path: String::new(),
            os_type: default_os_type(),
            deploy_role: default_deploy_role(),
            remote_deploy_dir: default_deploy_dir(),
            remote_secrets_dir: String::new(),
            utxo_path: String::new(),
            listen_addr: default_listen_addr(),
            cluster_listen_addr: default_cluster_listen_addr(),
            master_url: default_master_url(),
            worker_mode: default_worker_mode(),
            worker_threads: 0,
            public_url: String::new(),
            allowed_domains: String::new(),
            note: String::new(),
            enabled: true,
        }
    }
}

impl Default for DeployConfig {
    fn default() -> Self {
        Self {
            build_host: BuildHostCfg::default(),
            deploy_hosts: vec![DeployHostCfg::default()],
        }
    }
}

impl BuildHostCfg {
    pub fn to_view(&self) -> BuildHostView {
        BuildHostView {
            id: self.id.clone(),
            name: self.name.clone(),
            host: self.host.clone(),
            port: self.port,
            username: self.username.clone(),
            password_set: !self.password.is_empty(),
            private_key_path: self.private_key_path.clone(),
            os_type: self.os_type.clone(),
            remote_build_dir: self.remote_build_dir.clone(),
            cargo_bin: self.cargo_bin.clone(),
            note: self.note.clone(),
        }
    }

    pub fn is_windows(&self) -> bool {
        detect_is_windows(&self.os_type, &self.remote_build_dir)
    }
}

impl DeployHostCfg {
    pub fn to_view(&self) -> DeployHostView {
        DeployHostView {
            id: self.id.clone(),
            name: self.name.clone(),
            host: self.host.clone(),
            port: self.port,
            username: self.username.clone(),
            password_set: !self.password.is_empty(),
            private_key_path: self.private_key_path.clone(),
            os_type: self.os_type.clone(),
            deploy_role: self.deploy_role.clone(),
            remote_deploy_dir: self.remote_deploy_dir.clone(),
            remote_secrets_dir: self.remote_secrets_dir.clone(),
            utxo_path: self.utxo_path.clone(),
            listen_addr: self.listen_addr.clone(),
            cluster_listen_addr: self.cluster_listen_addr.clone(),
            master_url: self.master_url.clone(),
            worker_mode: self.worker_mode.clone(),
            worker_threads: self.worker_threads,
            public_url: self.public_url.clone(),
            allowed_domains: self.allowed_domains.clone(),
            note: self.note.clone(),
            enabled: self.enabled,
        }
    }

    pub fn is_windows(&self) -> bool {
        detect_is_windows(&self.os_type, &self.remote_deploy_dir)
    }

    pub fn effective_secrets_dir(&self) -> String {
        let trimmed = self.remote_secrets_dir.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
        if self.is_windows() {
            format!("{}\\secrets", self.remote_deploy_dir.trim_end_matches(['\\', '/']))
        } else {
            format!("{}/secrets", self.remote_deploy_dir.trim_end_matches('/'))
        }
    }

    pub fn web_port(&self) -> u16 {
        self.listen_addr
            .rsplit(':')
            .next()
            .and_then(|p| p.parse::<u16>().ok())
            .unwrap_or(9021)
    }

    pub fn cluster_port(&self) -> u16 {
        self.cluster_listen_addr
            .rsplit(':')
            .next()
            .and_then(|p| p.parse::<u16>().ok())
            .unwrap_or(9022)
    }

    pub fn service_url(&self) -> String {
        let pub_u = self.public_url.trim();
        if !pub_u.is_empty() {
            return pub_u.to_string();
        }
        if self.deploy_role == "worker_only" || self.host.trim().is_empty() {
            return String::new();
        }
        format!("http://{}:{}", self.host.trim(), self.web_port())
    }
}

pub fn detect_is_windows(os_type: &str, path_hint: &str) -> bool {
    let lower = os_type.trim().to_ascii_lowercase();
    if lower == "windows" || lower == "win" {
        return true;
    }
    if lower == "linux" || lower == "unix" {
        return false;
    }
    is_windows_abs_path(path_hint)
}

pub fn is_windows_abs_path(p: &str) -> bool {
    let b = p.as_bytes();
    b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/')
}

pub fn is_safe_remote_path(p: &str) -> bool {
    let s = p.trim();
    if s.is_empty() || s.len() > 260 {
        return false;
    }
    if !(s.starts_with('/') || is_windows_abs_path(s)) {
        return false;
    }
    if s.contains("..") {
        return false;
    }
    !s.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                ';' | '&' | '|' | '$' | '`' | '\'' | '"' | '<' | '>' | '(' | ')' | '*' | '?'
            )
    })
}

pub fn is_safe_host_str(h: &str) -> bool {
    let s = h.trim();
    if s.is_empty() || s.len() > 128 {
        return false;
    }
    s.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':'))
}

pub fn is_safe_username(u: &str) -> bool {
    let s = u.trim();
    if s.is_empty() || s.len() > 64 {
        return false;
    }
    s.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
}

pub fn config_path(secrets_dir: &Path) -> PathBuf {
    secrets_dir.join("deploy_config.json")
}

pub fn load_config(secrets_dir: &Path) -> DeployConfig {
    let p = config_path(secrets_dir);
    let Ok(raw) = std::fs::read_to_string(&p) else {
        return DeployConfig::default();
    };
    serde_json::from_str::<DeployConfig>(&raw).unwrap_or_default()
}

pub fn save_config(secrets_dir: &Path, cfg: &DeployConfig) -> Result<(), String> {
    let p = config_path(secrets_dir);
    let json = serde_json::to_string_pretty(cfg)
        .map_err(|e| format!("序列化 deploy_config.json 失败: {e}"))?;
    let tmp = secrets_dir.join("deploy_config.json.tmp");
    std::fs::write(&tmp, json.as_bytes())
        .map_err(|e| format!("写入 {} 失败: {e}", tmp.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp, &p).map_err(|e| format!("替换 {} 失败: {e}", p.display()))?;
    Ok(())
}

fn resolve_password(existing: &str, incoming: Option<String>) -> String {
    match incoming {
        None => existing.to_string(),
        Some(v) => {
            if v == PASSWORD_MASK || v.is_empty() {
                existing.to_string()
            } else {
                v
            }
        }
    }
}

fn normalize_os_type(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "windows" | "win" => "windows".into(),
        "linux" | "unix" => "linux".into(),
        _ => "auto".into(),
    }
}

fn normalize_deploy_role(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "worker_only" => "worker_only".into(),
        "master_only" => "master_only".into(),
        _ => "master_worker".into(),
    }
}

fn normalize_worker_mode(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "gpu" => "gpu".into(),
        "cpu" => "cpu".into(),
        _ => "auto".into(),
    }
}

pub fn merge_and_validate(
    existing: &DeployConfig,
    req: SaveDeployHostsReq,
) -> Result<DeployConfig, String> {
    let b = req.build_host;
    let build_host = validate_build_host(&existing.build_host, b)?;

    let mut deploy_hosts = Vec::with_capacity(req.deploy_hosts.len());
    for (idx, upd) in req.deploy_hosts.into_iter().enumerate() {
        let prev = existing.deploy_hosts.iter().find(|h| h.id == upd.id);
        deploy_hosts.push(validate_deploy_host(prev, upd, idx)?);
    }

    Ok(DeployConfig {
        build_host,
        deploy_hosts,
    })
}

fn validate_build_host(
    existing: &BuildHostCfg,
    upd: BuildHostUpdate,
) -> Result<BuildHostCfg, String> {
    let host = upd.host.trim().to_string();
    if !host.is_empty() && !is_safe_host_str(&host) {
        return Err(format!("编译机主机地址不合法: {host}"));
    }
    let username = upd.username.trim().to_string();
    if !username.is_empty() && !is_safe_username(&username) {
        return Err(format!("编译机用户名不合法: {username}"));
    }
    let remote_build_dir = upd.remote_build_dir.trim().to_string();
    if !remote_build_dir.is_empty() && !is_safe_remote_path(&remote_build_dir) {
        return Err(format!("编译机目录路径不安全: {remote_build_dir}"));
    }
    Ok(BuildHostCfg {
        id: if upd.id.trim().is_empty() {
            "build-1".into()
        } else {
            upd.id.trim().to_string()
        },
        name: if upd.name.trim().is_empty() {
            "远端编译机".into()
        } else {
            upd.name.trim().to_string()
        },
        host,
        port: if upd.port == 0 { 22 } else { upd.port },
        username,
        password: resolve_password(&existing.password, upd.password),
        private_key_path: upd.private_key_path.trim().to_string(),
        os_type: normalize_os_type(&upd.os_type),
        remote_build_dir,
        cargo_bin: if upd.cargo_bin.trim().is_empty() {
            "cargo".into()
        } else {
            upd.cargo_bin.trim().to_string()
        },
        note: upd.note.trim().to_string(),
    })
}

fn validate_deploy_host(
    existing: Option<&DeployHostCfg>,
    upd: DeployHostUpdate,
    idx: usize,
) -> Result<DeployHostCfg, String> {
    let host = upd.host.trim().to_string();
    if !host.is_empty() && !is_safe_host_str(&host) {
        return Err(format!("发布机主机地址不合法: {host}"));
    }
    let username = upd.username.trim().to_string();
    if !username.is_empty() && !is_safe_username(&username) {
        return Err(format!("发布机用户名不合法: {username}"));
    }
    let remote_deploy_dir = upd.remote_deploy_dir.trim().to_string();
    if !remote_deploy_dir.is_empty() && !is_safe_remote_path(&remote_deploy_dir) {
        return Err(format!("发布机部署目录不安全: {remote_deploy_dir}"));
    }
    let remote_secrets_dir = upd.remote_secrets_dir.trim().to_string();
    if !remote_secrets_dir.is_empty() && !is_safe_remote_path(&remote_secrets_dir) {
        return Err(format!("发布机密钥目录不安全: {remote_secrets_dir}"));
    }
    let utxo_path = upd.utxo_path.trim().to_string();
    if !utxo_path.is_empty() && !is_safe_remote_path(&utxo_path) {
        return Err(format!("发布机 UTXO 路径不安全: {utxo_path}"));
    }

    let id = if upd.id.trim().is_empty() {
        format!("deploy-{}", idx + 1)
    } else {
        upd.id.trim().to_string()
    };
    let name = if upd.name.trim().is_empty() {
        format!("发布机 #{}", idx + 1)
    } else {
        upd.name.trim().to_string()
    };
    let listen_addr = if upd.listen_addr.trim().is_empty() {
        default_listen_addr()
    } else {
        upd.listen_addr.trim().to_string()
    };
    let cluster_listen_addr = if upd.cluster_listen_addr.trim().is_empty() {
        default_cluster_listen_addr()
    } else {
        upd.cluster_listen_addr.trim().to_string()
    };
    let master_url = if upd.master_url.trim().is_empty() {
        default_master_url()
    } else {
        upd.master_url.trim().to_string()
    };

    Ok(DeployHostCfg {
        id,
        name,
        host,
        port: if upd.port == 0 { 22 } else { upd.port },
        username,
        password: resolve_password(existing.map_or("", |e| e.password.as_str()), upd.password),
        private_key_path: upd.private_key_path.trim().to_string(),
        os_type: normalize_os_type(&upd.os_type),
        deploy_role: normalize_deploy_role(&upd.deploy_role),
        remote_deploy_dir,
        remote_secrets_dir,
        utxo_path,
        listen_addr,
        cluster_listen_addr,
        master_url,
        worker_mode: normalize_worker_mode(&upd.worker_mode),
        worker_threads: upd.worker_threads,
        public_url: upd.public_url.trim().to_string(),
        allowed_domains: upd.allowed_domains.trim().to_string(),
        note: upd.note.trim().to_string(),
        enabled: upd.enabled,
    })
}

pub fn resolve_key_path(secrets_dir: &Path, raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let p = PathBuf::from(trimmed);
    if p.is_absolute() {
        Some(p)
    } else {
        Some(secrets_dir.join(p))
    }
}
