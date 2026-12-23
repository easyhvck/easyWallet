pub mod config;
pub mod env;
pub mod ssh;

use chrono::Utc;
use config::{load_config, merge_and_validate, save_config, DeployConfig, DeployHostCfg};
use easywallet_local_shared::{
    DeployStatusResp, DeployTaskStatus, HostEnvStatus, SaveDeployHostsReq,
};
use env::{
    check_build_host_env, check_deploy_host_env, init_build_host_env, init_deploy_host_env,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use ssh::{ps_encoded_command, scp_download_logged, scp_upload_logged, ssh_run_logged, SshTarget};
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use tokio::process::Command;
use tokio::sync::{Mutex, RwLock};

const MAX_LOG_LINES: usize = 600;

#[derive(Debug, Clone)]
pub struct PrimaryMasterTarget {
    pub ssh: SshTarget,
    pub remote_port: u16,
    pub display_url: String,
    pub fingerprint: String,
}

pub fn is_loopback_host(host: &str) -> bool {
    let lower = host.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "" | "localhost" | "127.0.0.1" | "::1" | "[::1]" | "0.0.0.0"
    ) || lower.starts_with("127.")
}

pub fn is_loopback_url(raw: &str) -> bool {
    let Ok(parsed) = url::Url::parse(raw.trim()) else {
        return true;
    };
    parsed
        .host_str()
        .map(is_loopback_host)
        .unwrap_or(true)
}

fn sanitize_remote_master_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    let parsed = url::Url::parse(trimmed).ok()?;
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return None;
    }
    if is_loopback_url(trimmed) {
        return None;
    }
    Some(trimmed.to_string())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ArtifactManifest {
    target_os: String,
    built_at: String,
    build_host: String,
    binaries: Vec<ArtifactBinaryInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ArtifactBinaryInfo {
    name: String,
    size_bytes: u64,
    sha256: String,
}

#[derive(Debug)]
struct DeployStateInner {
    cfg: DeployConfig,
    build_env: Option<HostEnvStatus>,
    deploy_envs: Vec<HostEnvStatus>,
    task_status: DeployTaskStatus,
    task_name: String,
    started_at: Option<String>,
    finished_at: Option<String>,
    last_error: Option<String>,
    logs: VecDeque<String>,
}

#[derive(Clone)]
pub struct DeployRuntime {
    secrets_dir: PathBuf,
    project_root: PathBuf,
    state_dir: PathBuf,
    state: Arc<RwLock<DeployStateInner>>,
    task_lock: Arc<Mutex<()>>,
}

impl DeployRuntime {
    pub fn new(secrets_dir: PathBuf, project_root: PathBuf, state_dir: PathBuf) -> Self {
        let cfg = load_config(&secrets_dir);
        Self {
            secrets_dir,
            project_root,
            state_dir,
            state: Arc::new(RwLock::new(DeployStateInner {
                cfg,
                build_env: None,
                deploy_envs: Vec::new(),
                task_status: DeployTaskStatus::Idle,
                task_name: String::new(),
                started_at: None,
                finished_at: None,
                last_error: None,
                logs: VecDeque::with_capacity(MAX_LOG_LINES),
            })),
            task_lock: Arc::new(Mutex::new(())),
        }
    }

    pub async fn primary_master_target(&self) -> Result<PrimaryMasterTarget, String> {
        let st = self.state.read().await;
        for dh in &st.cfg.deploy_hosts {
            if !dh.enabled || dh.deploy_role.trim().eq_ignore_ascii_case("worker_only") {
                continue;
            }
            let host = dh.host.trim();
            if is_loopback_host(host) {
                continue;
            }
            let remote_port = dh.web_port();
            let display_url = sanitize_remote_master_url(&dh.service_url())
                .unwrap_or_else(|| format!("http://{host}:{remote_port}"));
            let ssh = SshTarget::from_parts(
                &self.secrets_dir,
                host,
                dh.port,
                &dh.username,
                &dh.password,
                &dh.private_key_path,
                dh.os_type.trim().eq_ignore_ascii_case("windows"),
            )?;
            let mut hasher = Sha256::new();
            hasher.update(host.as_bytes());
            hasher.update(b":");
            hasher.update(dh.port.to_string().as_bytes());
            hasher.update(b":");
            hasher.update(dh.username.trim().as_bytes());
            hasher.update(b":");
            hasher.update(dh.private_key_path.trim().as_bytes());
            hasher.update(b":");
            hasher.update(dh.password.as_bytes());
            hasher.update(b":");
            hasher.update(remote_port.to_string().as_bytes());
            let fingerprint = hex::encode(hasher.finalize());
            return Ok(PrimaryMasterTarget {
                ssh,
                remote_port,
                display_url,
                fingerprint,
            });
        }
        Err("尚未配置有效的远端主节点发布服务器，请先前往「线上部署」配置并部署主节点".into())
    }

    fn artifact_dir(&self) -> PathBuf {
        self.state_dir.join("deploy_artifacts")
    }

    fn load_manifest(&self) -> Option<ArtifactManifest> {
        let p = self.artifact_dir().join("manifest.json");
        let raw = std::fs::read_to_string(p).ok()?;
        serde_json::from_str(&raw).ok()
    }

    fn artifact_summary(&self) -> (bool, String, Option<String>) {
        let Some(m) = self.load_manifest() else {
            return (false, "尚未构建远端发布产物".into(), None);
        };
        let bin_dir = self.artifact_dir().join("bin");
        let all_exist = !m.binaries.is_empty()
            && m.binaries.iter().all(|b| bin_dir.join(&b.name).is_file());
        if !all_exist {
            return (false, "本地产物不完整，请重新触发编译".into(), None);
        }
        let total_mb: f64 = m
            .binaries
            .iter()
            .map(|b| b.size_bytes as f64 / (1024.0 * 1024.0))
            .sum();
        let names: Vec<&str> = m.binaries.iter().map(|b| b.name.as_str()).collect();
        (
            true,
            format!(
                "{} 产物已就绪 ({}, 合计 {:.1} MB, 编译机 {})",
                m.target_os.to_uppercase(),
                names.join(" / "),
                total_mb,
                m.build_host
            ),
            Some(m.built_at),
        )
    }

    async fn push_log(&self, line: impl Into<String>) {
        let ts = Utc::now().format("%H:%M:%S");
        let entry = format!("[{ts}] {}", line.into());
        let mut st = self.state.write().await;
        if st.logs.len() >= MAX_LOG_LINES {
            st.logs.pop_front();
        }
        st.logs.push_back(entry);
    }

    async fn begin_task(&self, name: &str) -> Result<tokio::sync::OwnedMutexGuard<()>, String> {
        let guard = self
            .task_lock
            .clone()
            .try_lock_owned()
            .map_err(|_| "已有部署任务正在运行，请等待当前任务完成".to_string())?;
        {
            let mut st = self.state.write().await;
            st.task_status = DeployTaskStatus::Running;
            st.task_name = name.to_string();
            st.started_at = Some(Utc::now().to_rfc3339());
            st.finished_at = None;
            st.last_error = None;
            st.logs.clear();
        }
        self.push_log(format!("=== 开始任务: {name} ===")).await;
        Ok(guard)
    }

    async fn finish_task(&self, res: Result<(), String>) {
        let mut st = self.state.write().await;
        st.finished_at = Some(Utc::now().to_rfc3339());
        match res {
            Ok(()) => {
                st.task_status = DeployTaskStatus::Success;
                st.last_error = None;
                let ts = Utc::now().format("%H:%M:%S");
                st.logs.push_back(format!("[{ts}] ✓ 任务执行成功"));
            }
            Err(err) => {
                st.task_status = DeployTaskStatus::Failed;
                st.last_error = Some(err.clone());
                let ts = Utc::now().format("%H:%M:%S");
                st.logs.push_back(format!("[{ts}] ✗ 任务失败: {err}"));
            }
        }
    }

    pub async fn status(&self) -> DeployStatusResp {
        let (has_art, art_sum, art_at) = self.artifact_summary();
        let st = self.state.read().await;
        DeployStatusResp {
            build_host: st.cfg.build_host.to_view(),
            deploy_hosts: st.cfg.deploy_hosts.iter().map(DeployHostCfg::to_view).collect(),
            build_env: st.build_env.clone(),
            deploy_envs: st.deploy_envs.clone(),
            task_status: st.task_status,
            task_name: st.task_name.clone(),
            started_at: st.started_at.clone(),
            finished_at: st.finished_at.clone(),
            last_error: st.last_error.clone(),
            has_local_artifact: has_art,
            artifact_summary: art_sum,
            artifact_built_at: art_at,
            log_lines: st.logs.iter().cloned().collect(),
        }
    }

    pub async fn save_hosts(&self, req: SaveDeployHostsReq) -> Result<DeployStatusResp, String> {
        let updated = {
            let st = self.state.read().await;
            merge_and_validate(&st.cfg, req)?
        };
        save_config(&self.secrets_dir, &updated)?;
        {
            let mut st = self.state.write().await;
            st.cfg = updated;
        }
        Ok(self.status().await)
    }

    pub async fn start_check_env(&self, host_id: Option<String>) -> Result<DeployStatusResp, String> {
        let guard = self.begin_task("环境探测 (SSH / GPU / 工具链 / 服务状态)").await?;
        let rt = self.clone();
        tokio::spawn(async move {
            let _guard = guard;
            let res = rt.exec_check_env(host_id).await;
            rt.finish_task(res).await;
        });
        Ok(self.status().await)
    }

    async fn exec_check_env(&self, host_id: Option<String>) -> Result<(), String> {
        let cfg = self.state.read().await.cfg.clone();
        let filter = host_id.as_deref().map(str::trim).filter(|s| !s.is_empty());

        if filter.is_none() || filter == Some(cfg.build_host.id.as_str()) {
            self.push_log(format!(
                "正在探测编译机 {} ({}@{}:{})...",
                cfg.build_host.name, cfg.build_host.username, cfg.build_host.host, cfg.build_host.port
            ))
            .await;
            let env = check_build_host_env(&self.secrets_dir, &cfg.build_host).await;
            self.push_log(format!(
                "编译机探测结果: {} | OS={} | GPU={} | Cargo={}",
                env.summary, env.os_info, env.gpu_info, env.cargo_version
            ))
            .await;
            self.state.write().await.build_env = Some(env);
        }

        for dh in &cfg.deploy_hosts {
            if let Some(fid) = filter {
                if dh.id != fid {
                    continue;
                }
            } else if !dh.enabled {
                continue;
            }
            self.push_log(format!(
                "正在探测发布机 {} ({}@{}:{})...",
                dh.name, dh.username, dh.host, dh.port
            ))
            .await;
            let env = check_deploy_host_env(&self.secrets_dir, dh).await;
            self.push_log(format!(
                "发布机 [{}] 结果: {} | GPU={} | UTXO={} | 服务={}",
                dh.name,
                env.summary,
                env.gpu_info,
                if env.utxo_exists { "已就绪" } else { "未检测到" },
                env.service_status
            ))
            .await;
            let mut st = self.state.write().await;
            if let Some(slot) = st.deploy_envs.iter_mut().find(|e| e.host_id == dh.id) {
                *slot = env;
            } else {
                st.deploy_envs.push(env);
            }
        }
        Ok(())
    }

    pub async fn start_init_env(&self, host_id: Option<String>) -> Result<DeployStatusResp, String> {
        let guard = self.begin_task("幂等初始化远端运行环境").await?;
        let rt = self.clone();
        tokio::spawn(async move {
            let _guard = guard;
            let res = rt.exec_init_env(host_id).await;
            rt.finish_task(res).await;
        });
        Ok(self.status().await)
    }

    async fn exec_init_env(&self, host_id: Option<String>) -> Result<(), String> {
        let cfg = self.state.read().await.cfg.clone();
        let filter = host_id.as_deref().map(str::trim).filter(|s| !s.is_empty());
        let mut ran_any = false;

        if filter.is_none() || filter == Some(cfg.build_host.id.as_str()) {
            if !cfg.build_host.host.trim().is_empty() {
                ran_any = true;
                self.push_log(format!("初始化编译机 {}...", cfg.build_host.name)).await;
                let logs_ref = self.clone();
                let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
                let pump = tokio::spawn(async move {
                    while let Some(line) = rx.recv().await {
                        logs_ref.push_log(line).await;
                    }
                });
                let r = init_build_host_env(&self.secrets_dir, &cfg.build_host, |l| {
                    let _ = tx.send(l);
                })
                .await;
                drop(tx);
                let _ = pump.await;
                r?;
            } else if filter.is_some() {
                return Err("请先在「主机配置」中填写编译机地址".into());
            }
        }

        for dh in &cfg.deploy_hosts {
            if let Some(fid) = filter {
                if dh.id != fid {
                    continue;
                }
            } else if !dh.enabled {
                continue;
            }
            if dh.host.trim().is_empty() {
                if filter.is_some() {
                    return Err(format!("请先在「主机配置」中填写发布机 [{}] 的地址", dh.name));
                }
                continue;
            }
            ran_any = true;
            self.push_log(format!("初始化发布机 {} ({})...", dh.name, dh.host))
                .await;
            let logs_ref = self.clone();
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
            let pump = tokio::spawn(async move {
                while let Some(line) = rx.recv().await {
                    logs_ref.push_log(line).await;
                }
            });
            let r = init_deploy_host_env(&self.secrets_dir, &self.project_root, dh, |l| {
                let _ = tx.send(l);
            })
            .await;
            drop(tx);
            let _ = pump.await;
            r?;
        }

        if !ran_any {
            return Err("请先在「主机配置」中填写编译机或发布机 SSH 地址".into());
        }

        self.exec_check_env(host_id).await?;
        Ok(())
    }

    pub async fn start_build(&self) -> Result<DeployStatusResp, String> {
        let guard = self.begin_task("远端编译机打包构建 Release 产物").await?;
        let rt = self.clone();
        tokio::spawn(async move {
            let _guard = guard;
            let res = rt.exec_build().await;
            rt.finish_task(res).await;
        });
        Ok(self.status().await)
    }

    async fn exec_build(&self) -> Result<(), String> {
        let cfg = self.state.read().await.cfg.clone();
        let bh = &cfg.build_host;
        if bh.host.trim().is_empty() {
            return Err("未配置远端编译机地址".into());
        }
        let is_win = bh.is_windows();
        let target_os = if is_win { "windows" } else { "linux" };
        let target = SshTarget::from_parts(
            &self.secrets_dir,
            &bh.host,
            bh.port,
            &bh.username,
            &bh.password,
            &bh.private_key_path,
            is_win,
        )?;

        let art_dir = self.artifact_dir();
        let bin_dir = art_dir.join("bin");
        tokio::fs::create_dir_all(&bin_dir)
            .await
            .map_err(|e| format!("创建本地产物目录失败: {e}"))?;

        let src_dir = self.project_root.join("local/run/source_code");
        if !src_dir.join("Cargo.toml").is_file() {
            return Err(format!("本地源码目录不存在: {}", src_dir.display()));
        }

        let src_tar = art_dir.join("source_code.tar.gz");
        self.push_log("1/4 正在本地打包源码快照 source_code.tar.gz（排除 target/ 与运行态）...")
            .await;
        pack_tar_gz(
            &src_dir,
            &src_tar,
            &["--exclude=target", "--exclude=.git", "--exclude=node_modules", "--exclude=*.log"],
        )
        .await?;
        let tar_mb = tokio::fs::metadata(&src_tar)
            .await
            .map(|m| m.len() as f64 / (1024.0 * 1024.0))
            .unwrap_or(0.0);
        self.push_log(format!("源码包生成完成: {:.2} MB", tar_mb)).await;

        let remote_build_dir = bh.remote_build_dir.trim_end_matches(['\\', '/']);
        let remote_tar = if is_win {
            format!("{remote_build_dir}\\source_code.tar.gz")
        } else {
            format!("{remote_build_dir}/source_code.tar.gz")
        };

        self.push_log(format!(
            "2/4 正在上传源码包至编译机 {} ({remote_build_dir})...",
            bh.host
        ))
        .await;
        if is_win {
            let prep = ps_encoded_command(&format!(
                "New-Item -ItemType Directory -Path '{}' -Force | Out-Null",
                ps_escape(remote_build_dir)
            ));
            let c = self.run_ssh_logged(&target, &prep, 30).await?;
            if c != 0 {
                return Err(format!("准备远端编译目录失败 (exit={c})"));
            }
        } else {
            let prep = format!("mkdir -p {}", sh_escape(remote_build_dir));
            let c = self.run_ssh_logged(&target, &prep, 30).await?;
            if c != 0 {
                return Err(format!("准备远端编译目录失败 (exit={c})"));
            }
        }
        self.upload_logged(&target, &src_tar, &remote_tar, 180).await?;

        // Detect whether build host can reach crates.io; if offline (air-gapped LAN), auto-sync cargo vendor cache
        let online_probe = if is_win {
            ps_encoded_command(
                "$r = & curl.exe -sSI --connect-timeout 3 https://index.crates.io 2>$null; if ($LASTEXITCODE -eq 0) { Write-Output 'ONLINE' } else { Write-Output 'OFFLINE' }",
            )
        } else {
            "if curl -fsSI --connect-timeout 3 https://index.crates.io >/dev/null 2>&1; then echo ONLINE; else echo OFFLINE; fi".into()
        };
        let is_offline = match ssh::ssh_capture(&target, &online_probe, 12).await {
            Ok((0, out)) => !out.contains("ONLINE"),
            _ => true,
        };

        let vendor_rel_dir: Option<String> = if is_offline {
            self.push_log(
                "检测到编译机处于离线局域网环境（无法直连 crates.io），自动启用本地 cargo vendor 离线依赖同步...",
            )
            .await;
            let lock_path = src_dir.join("Cargo.lock");
            let (_, lock_sha) = file_size_and_sha256(&lock_path).await?;
            let lock_tag = &lock_sha[..12];
            let vname = format!("vendor_{lock_tag}");

            let check_vendor_cmd = if is_win {
                ps_encoded_command(&format!(
                    "if (Test-Path -LiteralPath (Join-Path '{bd}' '{vn}\\.ready')) {{ Write-Output 'READY' }} else {{ Write-Output 'MISSING' }}",
                    bd = ps_escape(remote_build_dir),
                    vn = ps_escape(&vname)
                ))
            } else {
                format!(
                    "if [ -f {bd}/{vn}/.ready ]; then echo READY; else echo MISSING; fi",
                    bd = sh_escape(remote_build_dir),
                    vn = sh_escape(&vname)
                )
            };
            let vendor_ready = match ssh::ssh_capture(&target, &check_vendor_cmd, 15).await {
                Ok((0, out)) => out.contains("READY"),
                _ => false,
            };

            if vendor_ready {
                self.push_log(format!(
                    "编译机已缓存匹配当前 Cargo.lock 的离线依赖 ({vname})，跳过上传"
                ))
                .await;
            } else {
                let vendor_cache_dir = self.state_dir.join("deploy_vendor");
                tokio::fs::create_dir_all(&vendor_cache_dir)
                    .await
                    .map_err(|e| format!("创建本地 vendor 缓存目录失败: {e}"))?;
                let local_vendor_tar = vendor_cache_dir.join(format!("{vname}.tar.gz"));
                if !tokio::fs::try_exists(&local_vendor_tar)
                    .await
                    .unwrap_or(false)
                {
                    self.push_log(format!(
                        "正在本地执行 cargo vendor --locked 生成离线依赖包 ({vname})..."
                    ))
                    .await;
                    let tmp_vendor_dir = vendor_cache_dir.join(format!("{vname}_tmp"));
                    let _ = tokio::fs::remove_dir_all(&tmp_vendor_dir).await;
                    let v_out = tokio::process::Command::new("cargo")
                        .arg("vendor")
                        .arg("--locked")
                        .arg(&tmp_vendor_dir)
                        .current_dir(&src_dir)
                        .stdout(Stdio::null())
                        .stderr(Stdio::piped())
                        .output()
                        .await
                        .map_err(|e| format!("执行本地 cargo vendor 失败: {e}"))?;
                    if !v_out.status.success() {
                        let _ = tokio::fs::remove_dir_all(&tmp_vendor_dir).await;
                        return Err(format!(
                            "本地 cargo vendor 失败: {}",
                            String::from_utf8_lossy(&v_out.stderr)
                        ));
                    }
                    let tmp_tar = vendor_cache_dir.join(format!("{vname}.tar.gz.tmp"));
                    pack_tar_gz(&tmp_vendor_dir, &tmp_tar, &[]).await?;
                    let _ = tokio::fs::remove_dir_all(&tmp_vendor_dir).await;
                    tokio::fs::rename(&tmp_tar, &local_vendor_tar)
                        .await
                        .map_err(|e| format!("保存 vendor 缓存包失败: {e}"))?;
                }
                let v_mb = tokio::fs::metadata(&local_vendor_tar)
                    .await
                    .map(|m| m.len() as f64 / (1024.0 * 1024.0))
                    .unwrap_or(0.0);
                self.push_log(format!(
                    "正在上传离线依赖包 ({:.1} MB) 至编译机并解压（按 Cargo.lock 哈希缓存，后续无需重传）...",
                    v_mb
                ))
                .await;
                let remote_vtar = if is_win {
                    format!("{remote_build_dir}\\{vname}.tar.gz")
                } else {
                    format!("{remote_build_dir}/{vname}.tar.gz")
                };
                self.upload_logged(&target, &local_vendor_tar, &remote_vtar, 300)
                    .await?;
                let extract_vcmd = if is_win {
                    ps_encoded_command(&format!(
                        r#"
$ErrorActionPreference = 'Continue'
$bd = '{bd}'
$vd = Join-Path $bd '{vn}'
if (Test-Path -LiteralPath $vd) {{ Remove-Item -LiteralPath $vd -Recurse -Force }}
New-Item -ItemType Directory -Path $vd -Force | Out-Null
& tar -xzf (Join-Path $bd '{vn}.tar.gz') -C $vd
if ($LASTEXITCODE -ne 0) {{ exit $LASTEXITCODE }}
Set-Content -LiteralPath (Join-Path $vd '.ready') -Value 'ok' -Encoding ASCII
Remove-Item -LiteralPath (Join-Path $bd '{vn}.tar.gz') -Force -ErrorAction SilentlyContinue
Write-Output '[vendor] Offline crates ready.'
"#,
                        bd = ps_escape(remote_build_dir),
                        vn = ps_escape(&vname)
                    ))
                } else {
                    format!(
                        r#"
set -euo pipefail
BD={bd}
VD="$BD/{vn}"
rm -rf "$VD" && mkdir -p "$VD"
tar -xzf "$BD/{vn}.tar.gz" -C "$VD"
echo ok > "$VD/.ready"
rm -f "$BD/{vn}.tar.gz"
echo "[vendor] Offline crates ready."
"#,
                        bd = sh_escape(remote_build_dir),
                        vn = sh_escape(&vname)
                    )
                };
                let vc = self.run_ssh_logged(&target, &extract_vcmd, 300).await?;
                if vc != 0 {
                    return Err(format!("远端解压离线依赖包失败 (exit={vc})"));
                }
            }
            Some(vname)
        } else {
            None
        };

        let offline_flag = if vendor_rel_dir.is_some() {
            " --offline"
        } else {
            ""
        };

        self.push_log(format!(
            "3/4 正在远端执行 cargo build --release{offline_flag} -p easywallet-local-host -p easywallet-local-sandbox -p easywallet-worker..."
        ))
        .await;
        let build_cmd = if is_win {
            let vendor_cfg_ps = if let Some(ref vn) = vendor_rel_dir {
                format!(
                    r#"
$cargoDir = Join-Path $src '.cargo'
New-Item -ItemType Directory -Path $cargoDir -Force | Out-Null
$vendorAbs = (Join-Path $bd '{vn}').Replace('\', '/')
$cfgText = "[source.crates-io]`nreplace-with = `"vendored-sources`"`n`n[source.vendored-sources]`ndirectory = `"$vendorAbs`"`n"
[System.IO.File]::WriteAllText((Join-Path $cargoDir 'config.toml'), $cfgText, (New-Object System.Text.UTF8Encoding($false)))
"#,
                    vn = ps_escape(vn)
                )
            } else {
                String::new()
            };
            let offline_arg = if vendor_rel_dir.is_some() {
                "'--offline', "
            } else {
                ""
            };
            ps_encoded_command(&format!(
                r#"
$ErrorActionPreference = 'Continue'
$bd = '{bd}'
$src = Join-Path $bd 'src'
if (Test-Path -LiteralPath $src) {{ Remove-Item -LiteralPath $src -Recurse -Force }}
New-Item -ItemType Directory -Path $src -Force | Out-Null
& tar -xzf (Join-Path $bd 'source_code.tar.gz') -C $src
if ($LASTEXITCODE -ne 0) {{ exit $LASTEXITCODE }}
{vendor_cfg_ps}
$env:CARGO_TARGET_DIR = (Join-Path $bd 'target')
Set-Location $src
Write-Output ('[build] cargo: ' + (& cargo --version))
$argsList = @('build', '--release', {offline_arg}'-p', 'easywallet-local-host', '-p', 'easywallet-local-sandbox', '-p', 'easywallet-worker')
& cargo @argsList
if ($LASTEXITCODE -ne 0) {{ exit $LASTEXITCODE }}
Write-Output '[build] Release binaries compiled successfully.'
"#,
                bd = ps_escape(remote_build_dir),
                vendor_cfg_ps = vendor_cfg_ps,
                offline_arg = offline_arg
            ))
        } else {
            let vendor_cfg_sh = if let Some(ref vn) = vendor_rel_dir {
                format!(
                    r#"
mkdir -p "$BD/src/.cargo"
cat > "$BD/src/.cargo/config.toml" <<EOF
[source.crates-io]
replace-with = "vendored-sources"

[source.vendored-sources]
directory = "$BD/{vn}"
EOF
"#
                )
            } else {
                String::new()
            };
            format!(
                r#"
set -euo pipefail
export PATH="$HOME/.cargo/bin:/usr/local/bin:$PATH"
BD={bd}
rm -rf "$BD/src" && mkdir -p "$BD/src"
tar -xzf "$BD/source_code.tar.gz" -C "$BD/src"
{vendor_cfg_sh}
export CARGO_TARGET_DIR="$BD/target"
cd "$BD/src"
echo "[build] cargo: $(cargo --version)"
cargo build --release{offline_flag} -p easywallet-local-host -p easywallet-local-sandbox -p easywallet-worker
echo "[build] Release binaries compiled successfully."
"#,
                bd = sh_escape(remote_build_dir),
                vendor_cfg_sh = vendor_cfg_sh,
                offline_flag = offline_flag
            )
        };
        let bcode = self.run_ssh_logged(&target, &build_cmd, 900).await?;
        if bcode != 0 {
            return Err(format!("远端 Cargo Release 编译失败 (exit={bcode})"));
        }

        self.push_log("4/4 正在拉取 Release 二进制产物回本地缓存并计算 SHA-256...")
            .await;
        let ext = if is_win { ".exe" } else { "" };
        let bins = [
            (format!("local-host{ext}"), format!("remote-host{ext}")),
            (format!("local-sandbox{ext}"), format!("remote-sandbox{ext}")),
            (
                format!("easywallet-worker{ext}"),
                format!("easywallet-worker{ext}"),
            ),
        ];

        // Clear stale artifacts from different OS if any
        if let Ok(mut rd) = tokio::fs::read_dir(&bin_dir).await {
            while let Ok(Some(ent)) = rd.next_entry().await {
                let _ = tokio::fs::remove_file(ent.path()).await;
            }
        }

        let mut manifest_bins = Vec::new();
        for (src_name, dst_name) in &bins {
            let remote_bin = if is_win {
                format!("{remote_build_dir}\\target\\release\\{src_name}")
            } else {
                format!("{remote_build_dir}/target/release/{src_name}")
            };
            let local_bin = bin_dir.join(dst_name);
            self.download_logged(&target, &remote_bin, &local_bin, 180)
                .await?;
            let (sz, digest) = file_size_and_sha256(&local_bin).await?;
            self.push_log(format!(
                "  ✓ {dst_name} ({:.2} MB, sha256={}...)",
                sz as f64 / (1024.0 * 1024.0),
                &digest[..12]
            ))
            .await;
            manifest_bins.push(ArtifactBinaryInfo {
                name: dst_name.clone(),
                size_bytes: sz,
                sha256: digest,
            });
        }

        let manifest = ArtifactManifest {
            target_os: target_os.into(),
            built_at: Utc::now().to_rfc3339(),
            build_host: bh.host.clone(),
            binaries: manifest_bins,
        };
        let m_json = serde_json::to_string_pretty(&manifest)
            .map_err(|e| format!("序列化 manifest.json 失败: {e}"))?;
        tokio::fs::write(art_dir.join("manifest.json"), m_json)
            .await
            .map_err(|e| format!("写入 manifest.json 失败: {e}"))?;

        Ok(())
    }

    pub async fn start_push(&self, host_id: Option<String>) -> Result<DeployStatusResp, String> {
        let guard = self.begin_task("推送 Release 产物至发布机并启动服务").await?;
        let rt = self.clone();
        tokio::spawn(async move {
            let _guard = guard;
            let res = rt.exec_push(host_id).await;
            rt.finish_task(res).await;
        });
        Ok(self.status().await)
    }

    async fn exec_push(&self, host_id: Option<String>) -> Result<(), String> {
        let manifest = self
            .load_manifest()
            .ok_or_else(|| "尚未构建发布产物，请先点击「编译构建」".to_string())?;
        let cfg = self.state.read().await.cfg.clone();
        let filter = host_id.as_deref().map(str::trim).filter(|s| !s.is_empty());

        let targets: Vec<DeployHostCfg> = cfg
            .deploy_hosts
            .iter()
            .filter(|dh| {
                if let Some(fid) = filter {
                    dh.id == fid
                } else {
                    dh.enabled
                }
            })
            .cloned()
            .collect();

        if targets.is_empty() {
            return Err("没有匹配且启用的发布机可部署".into());
        }

        for dh in &targets {
            self.push_single_host(dh, &manifest).await?;
        }
        self.exec_check_env(host_id).await?;
        Ok(())
    }

    async fn push_single_host(
        &self,
        dh: &DeployHostCfg,
        manifest: &ArtifactManifest,
    ) -> Result<(), String> {
        let is_win = dh.is_windows();
        let expected_os = if is_win { "windows" } else { "linux" };
        if manifest.target_os != expected_os {
            return Err(format!(
                "产物平台不匹配：当前本地产物为 {}，但发布机 [{}] 为 {}",
                manifest.target_os, dh.name, expected_os
            ));
        }

        self.push_log(format!(
            "--- 开始部署发布机 [{}] ({}@{}:{}, role={}) ---",
            dh.name, dh.username, dh.host, dh.port, dh.deploy_role
        ))
        .await;

        let target = SshTarget::from_parts(
            &self.secrets_dir,
            &dh.host,
            dh.port,
            &dh.username,
            &dh.password,
            &dh.private_key_path,
            is_win,
        )?;

        // Stage bundle locally
        let art_dir = self.artifact_dir();
        let stage_dir = art_dir.join(format!("stage_{}", dh.id));
        let _ = tokio::fs::remove_dir_all(&stage_dir).await;
        tokio::fs::create_dir_all(stage_dir.join("bin"))
            .await
            .map_err(|e| format!("创建临时打包目录失败: {e}"))?;

        let bin_src_dir = art_dir.join("bin");
        for b in &manifest.binaries {
            tokio::fs::copy(bin_src_dir.join(&b.name), stage_dir.join("bin").join(&b.name))
                .await
                .map_err(|e| format!("复制产物 {} 失败: {e}", b.name))?;
        }

        // 远端主节点与工作节点仅负责任务调度与计算，不部署 Web 前端（Web 仅在本地运行）
        // Include lightweight POC runner metadata & scripts if available
        let pocs_candidates = [
            self.project_root.join("local/run/pocs"),
            self.project_root.join("backup/legacy_code/humanaction/pocs"),
        ];
        if let Some(pocs_src) = pocs_candidates.into_iter().find(|p| p.join("pocinfo.json").is_file())
        {
            copy_dir_recursive(&pocs_src, &stage_dir.join("pocs")).await?;
        }

        // Include runtime scripts + generated config
        let sec_dir = dh.effective_secrets_dir();
        if is_win {
            tokio::fs::copy(
                self.project_root.join("remote/run/init_env.ps1"),
                stage_dir.join("init_env.ps1"),
            )
            .await
            .map_err(|e| format!("复制 init_env.ps1 失败: {e}"))?;
            tokio::fs::copy(
                self.project_root.join("remote/run/start.ps1"),
                stage_dir.join("start.ps1"),
            )
            .await
            .map_err(|e| format!("复制 start.ps1 失败: {e}"))?;

            let mut domains = dh.allowed_domains.clone();
            if !dh.host.is_empty() && !domains.contains(&dh.host) {
                if !domains.is_empty() {
                    domains.push(',');
                }
                domains.push_str(&dh.host);
            }
            let deploy_json = serde_json::json!({
                "deploy_role": dh.deploy_role,
                "listen_addr": dh.listen_addr,
                "cluster_listen_addr": dh.cluster_listen_addr,
                "secrets_dir": sec_dir,
                "utxo_path": dh.utxo_path,
                "master_url": dh.master_url,
                "worker_mode": dh.worker_mode,
                "worker_threads": dh.worker_threads,
                "allowed_domains": domains,
            });
            tokio::fs::write(
                stage_dir.join("deploy.json"),
                serde_json::to_string_pretty(&deploy_json).unwrap_or_default(),
            )
            .await
            .map_err(|e| format!("写入 deploy.json 失败: {e}"))?;
        } else {
            tokio::fs::copy(
                self.project_root.join("remote/run/init_env.sh"),
                stage_dir.join("init_env.sh"),
            )
            .await
            .map_err(|e| format!("复制 init_env.sh 失败: {e}"))?;
            tokio::fs::copy(
                self.project_root.join("remote/run/start.sh"),
                stage_dir.join("start.sh"),
            )
            .await
            .map_err(|e| format!("复制 start.sh 失败: {e}"))?;

            let mut domains = dh.allowed_domains.clone();
            if !dh.host.is_empty() && !domains.contains(&dh.host) {
                if !domains.is_empty() {
                    domains.push(',');
                }
                domains.push_str(&dh.host);
            }
            let env_txt = format!(
                "DEPLOY_ROLE={}\nLISTEN_ADDR={}\nCLUSTER_LISTEN_ADDR={}\nSECRETS_DIR={}\nUTXO_PATH={}\nMASTER_URL={}\nWORKER_MODE={}\nWORKER_THREADS={}\nALLOWED_DOMAINS={}\n",
                sh_escape(&dh.deploy_role),
                sh_escape(&dh.listen_addr),
                sh_escape(&dh.cluster_listen_addr),
                sh_escape(&sec_dir),
                sh_escape(&dh.utxo_path),
                sh_escape(&dh.master_url),
                sh_escape(&dh.worker_mode),
                dh.worker_threads,
                sh_escape(&domains),
            );
            tokio::fs::write(stage_dir.join("deploy.env"), env_txt)
                .await
                .map_err(|e| format!("写入 deploy.env 失败: {e}"))?;
        }

        let bundle_tar = art_dir.join(format!("bundle_{}.tar.gz", dh.id));
        pack_tar_gz(&stage_dir, &bundle_tar, &[]).await?;
        let bundle_mb = tokio::fs::metadata(&bundle_tar)
            .await
            .map(|m| m.len() as f64 / (1024.0 * 1024.0))
            .unwrap_or(0.0);
        self.push_log(format!(
            "已打包发布包 bundle_{}.tar.gz ({:.2} MB，含纯计算/主控二进制 + POC + 启动脚本，不含 Web 前端)",
            dh.id, bundle_mb
        ))
        .await;

        let dd = dh.remote_deploy_dir.trim_end_matches(['\\', '/']);
        if is_win {
            // Prepare incoming dir & gracefully stop old service before replacing binaries (Windows locks running .exe!)
            let prep_stop = ps_encoded_command(&format!(
                r#"
$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Path '{dd}\incoming' -Force | Out-Null
New-Item -ItemType Directory -Path '{sec}' -Force | Out-Null
$sp = '{dd}\start.ps1'
if (Test-Path -LiteralPath $sp) {{
    & powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $sp -Action stop -DeployDir '{dd}'
}}
"#,
                dd = ps_escape(dd),
                sec = ps_escape(&sec_dir)
            ));
            let c = self.run_ssh_logged(&target, &prep_stop, 60).await?;
            if c != 0 {
                return Err(format!("停止远端旧服务或准备目录失败 (exit={c})"));
            }

            let remote_tar = format!("{dd}\\incoming\\bundle.tar.gz");
            self.upload_logged(&target, &bundle_tar, &remote_tar, 180)
                .await?;

            // If worker_only, push local master cluster_token to remote secrets_dir
            if dh.deploy_role == "worker_only" {
                let local_tok = self.secrets_dir.join("cluster_token");
                if local_tok.is_file() {
                    let remote_tok = format!("{}\\cluster_token", sec_dir.trim_end_matches(['\\', '/']));
                    self.upload_logged(&target, &local_tok, &remote_tok, 30)
                        .await?;
                }
            }

            // Extract, run idempotent init_env.ps1 (preserves data.db & opens cluster port), and start!
            let apply_start = ps_encoded_command(&format!(
                r#"
$ErrorActionPreference = 'Stop'
& tar -xzf '{dd}\incoming\bundle.tar.gz' -C '{dd}'
& powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File '{dd}\init_env.ps1' -DeployDir '{dd}' -SecretsDir '{sec}' -ClusterPort {cp} -DeployRole '{role}'
& powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File '{dd}\start.ps1' -Action start -DeployDir '{dd}'
"#,
                dd = ps_escape(dd),
                sec = ps_escape(&sec_dir),
                cp = dh.cluster_port(),
                role = ps_escape(&dh.deploy_role)
            ));
            let c2 = self.run_ssh_logged(&target, &apply_start, 180).await?;
            if c2 != 0 {
                return Err(format!("Windows 发布机解压启动失败 (exit={c2})"));
            }
        } else {
            let prep_stop = format!(
                "mkdir -p {inc} {sec} && ([ -f {dd}/start.sh ] && bash {dd}/start.sh stop {dd} || true)",
                inc = sh_escape(&format!("{dd}/incoming")),
                sec = sh_escape(&sec_dir),
                dd = sh_escape(dd)
            );
            let c = self.run_ssh_logged(&target, &prep_stop, 60).await?;
            if c != 0 {
                return Err(format!("停止远端旧服务或准备目录失败 (exit={c})"));
            }

            let remote_tar = format!("{dd}/incoming/bundle.tar.gz");
            self.upload_logged(&target, &bundle_tar, &remote_tar, 180)
                .await?;

            if dh.deploy_role == "worker_only" {
                let local_tok = self.secrets_dir.join("cluster_token");
                if local_tok.is_file() {
                    let remote_tok = format!("{}/cluster_token", sec_dir.trim_end_matches('/'));
                    self.upload_logged(&target, &local_tok, &remote_tok, 30)
                        .await?;
                }
            }

            let apply_start = format!(
                "set -euo pipefail; tar -xzf {rt} -C {dd}; chmod +x {dd}/init_env.sh {dd}/start.sh {dd}/bin/*; bash {dd}/init_env.sh --deploy-dir {dd} --secrets-dir {sec}; bash {dd}/start.sh start {dd}",
                rt = sh_escape(&remote_tar),
                dd = sh_escape(dd),
                sec = sh_escape(&sec_dir)
            );
            let c2 = self.run_ssh_logged(&target, &apply_start, 180).await?;
            if c2 != 0 {
                return Err(format!("Linux 发布机解压启动失败 (exit={c2})"));
            }
        }

        let _ = tokio::fs::remove_dir_all(&stage_dir).await;
        if dh.deploy_role == "worker_only" {
            self.push_log(format!("✓ 发布机 [{}] 部署完成 (纯计算节点)", dh.name))
                .await;
        } else {
            self.push_log(format!(
                "✓ 发布机 [{}] 部署完成 (主控纯 API 节点 127.0.0.1:{}，由本地 Web 经 SSH 隧道接入)",
                dh.name,
                dh.web_port()
            ))
            .await;
        }
        Ok(())
    }

    pub async fn start_run_all(&self, host_id: Option<String>) -> Result<DeployStatusResp, String> {
        let guard = self
            .begin_task("一键部署（远端编译 -> 推送制品 -> 幂等初始化与启动验收）")
            .await?;
        let rt = self.clone();
        tokio::spawn(async move {
            let _guard = guard;
            let res = async {
                rt.exec_build().await?;
                rt.exec_push(host_id).await?;
                Ok::<(), String>(())
            }
            .await;
            rt.finish_task(res).await;
        });
        Ok(self.status().await)
    }

    pub async fn start_service_action(
        &self,
        host_id: String,
        action: String,
    ) -> Result<DeployStatusResp, String> {
        let act = match action.trim().to_ascii_lowercase().as_str() {
            "start" => "start",
            "stop" => "stop",
            "restart" => "restart",
            "status" => "status",
            "logs" => "logs",
            other => return Err(format!("不支持的服务操作: {other}")),
        };
        let guard = self
            .begin_task(&format!("远端服务控制 ({host_id}: {act})"))
            .await?;
        let rt = self.clone();
        let act_owned = act.to_string();
        tokio::spawn(async move {
            let _guard = guard;
            let res = rt.exec_service_action(&host_id, &act_owned).await;
            rt.finish_task(res).await;
        });
        Ok(self.status().await)
    }

    async fn exec_service_action(&self, host_id: &str, action: &str) -> Result<(), String> {
        let cfg = self.state.read().await.cfg.clone();
        let dh = cfg
            .deploy_hosts
            .iter()
            .find(|h| h.id == host_id)
            .cloned()
            .ok_or_else(|| format!("未找到发布机: {host_id}"))?;
        let is_win = dh.is_windows();
        let target = SshTarget::from_parts(
            &self.secrets_dir,
            &dh.host,
            dh.port,
            &dh.username,
            &dh.password,
            &dh.private_key_path,
            is_win,
        )?;
        let dd = dh.remote_deploy_dir.trim_end_matches(['\\', '/']);
        let cmd = if is_win {
            ps_encoded_command(&format!(
                "& powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File '{dd}\\start.ps1' -Action {act} -DeployDir '{dd}'",
                dd = ps_escape(dd),
                act = action
            ))
        } else {
            format!(
                "bash {dd}/start.sh {act} {dd}",
                dd = sh_escape(dd),
                act = action
            )
        };
        let code = self.run_ssh_logged(&target, &cmd, 90).await?;
        if code != 0 {
            return Err(format!("远端服务操作 {action} 失败 (exit={code})"));
        }
        if action != "logs" {
            self.exec_check_env(Some(host_id.to_string())).await?;
        }
        Ok(())
    }

    async fn run_ssh_logged(
        &self,
        target: &SshTarget,
        remote_cmd: &str,
        timeout_secs: u64,
    ) -> Result<i32, String> {
        let logs_ref = self.clone();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
        let pump = tokio::spawn(async move {
            while let Some(line) = rx.recv().await {
                logs_ref.push_log(line).await;
            }
        });
        let res = ssh_run_logged(target, remote_cmd, timeout_secs, |l| {
            let _ = tx.send(l);
        })
        .await;
        drop(tx);
        let _ = pump.await;
        res
    }

    async fn upload_logged(
        &self,
        target: &SshTarget,
        local_path: &Path,
        remote_path: &str,
        timeout_secs: u64,
    ) -> Result<(), String> {
        let logs_ref = self.clone();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
        let pump = tokio::spawn(async move {
            while let Some(line) = rx.recv().await {
                logs_ref.push_log(line).await;
            }
        });
        let res = scp_upload_logged(target, local_path, remote_path, timeout_secs, |l| {
            let _ = tx.send(l);
        })
        .await;
        drop(tx);
        let _ = pump.await;
        res
    }

    async fn download_logged(
        &self,
        target: &SshTarget,
        remote_path: &str,
        local_path: &Path,
        timeout_secs: u64,
    ) -> Result<(), String> {
        let logs_ref = self.clone();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
        let pump = tokio::spawn(async move {
            while let Some(line) = rx.recv().await {
                logs_ref.push_log(line).await;
            }
        });
        let res = scp_download_logged(target, remote_path, local_path, timeout_secs, |l| {
            let _ = tx.send(l);
        })
        .await;
        drop(tx);
        let _ = pump.await;
        res
    }
}

fn ps_escape(s: &str) -> String {
    s.replace('\'', "''")
}

fn sh_escape(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

async fn pack_tar_gz(src_dir: &Path, dst_tar: &Path, extra_args: &[&str]) -> Result<(), String> {
    if let Some(parent) = dst_tar.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|e| format!("创建打包输出目录失败: {e}"))?;
    }
    let mut cmd = Command::new("tar");
    cmd.env("COPYFILE_DISABLE", "1");
    for arg in extra_args {
        cmd.arg(arg);
    }
    cmd.arg("-czf")
        .arg(dst_tar)
        .arg("-C")
        .arg(src_dir)
        .arg(".")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let out = cmd
        .output()
        .await
        .map_err(|e| format!("调用 tar 打包失败: {e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(format!("tar 打包失败: {}", err.trim()));
    }
    Ok(())
}

async fn file_size_and_sha256(path: &Path) -> Result<(u64, String), String> {
    let bytes = tokio::fs::read(path)
        .await
        .map_err(|e| format!("读取 {} 失败: {e}", path.display()))?;
    let sz = bytes.len() as u64;
    let digest = hex::encode(Sha256::digest(&bytes));
    Ok((sz, digest))
}

fn copy_dir_recursive<'a>(
    src: &'a Path,
    dst: &'a Path,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>> {
    Box::pin(async move {
        tokio::fs::create_dir_all(dst)
            .await
            .map_err(|e| format!("创建目录 {} 失败: {e}", dst.display()))?;
        let mut rd = tokio::fs::read_dir(src)
            .await
            .map_err(|e| format!("读取目录 {} 失败: {e}", src.display()))?;
        while let Some(ent) = rd
            .next_entry()
            .await
            .map_err(|e| format!("遍历目录失败: {e}"))?
        {
            let name = ent.file_name();
            let name_s = name.to_string_lossy();
            if name_s == ".DS_Store" || name_s == "__pycache__" {
                continue;
            }
            let src_p = ent.path();
            let dst_p = dst.join(&name);
            let ft = ent
                .file_type()
                .await
                .map_err(|e| format!("获取文件类型失败: {e}"))?;
            if ft.is_dir() {
                copy_dir_recursive(&src_p, &dst_p).await?;
            } else if ft.is_file() {
                tokio::fs::copy(&src_p, &dst_p)
                    .await
                    .map_err(|e| format!("复制 {} 失败: {e}", src_p.display()))?;
            }
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::config::{detect_is_windows, is_safe_remote_path};

    #[test]
    fn path_validation_supports_unix_and_windows() {
        assert!(is_safe_remote_path("/opt/easywallet"));
        assert!(is_safe_remote_path("D:\\easyWallet\\deploy"));
        assert!(is_safe_remote_path("C:/easyWallet/build"));
        assert!(!is_safe_remote_path("relative/path"));
        assert!(!is_safe_remote_path("/opt/../etc"));
        assert!(!is_safe_remote_path("D:\\a;rm -rf /"));
    }

    #[test]
    fn os_detection_works() {
        assert!(detect_is_windows("windows", "/opt/foo"));
        assert!(!detect_is_windows("linux", "D:\\foo"));
        assert!(detect_is_windows("auto", "D:\\easyWallet\\deploy"));
        assert!(!detect_is_windows("auto", "/opt/easywallet"));
    }
}
