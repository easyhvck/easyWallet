use crate::deploy::config::resolve_key_path;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use tokio::time::{timeout, Duration};

struct AskpassFile {
    path: Option<PathBuf>,
}

impl AskpassFile {
    #[cfg(unix)]
    async fn create(password: &str) -> Result<Self, String> {
        if password.is_empty() {
            return Ok(Self { path: None });
        }
        let path = std::env::temp_dir().join(format!(
            "easywallet_askpass_{}_{}.sh",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        let escaped = password.replace('\'', "'\\''");
        let script = format!("#!/bin/sh\nprintf '%s\\n' '{escaped}'\n");
        tokio::fs::write(&path, script)
            .await
            .map_err(|e| format!("创建临时 askpass 失败: {e}"))?;
        tokio::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))
            .await
            .map_err(|e| format!("设置 askpass 权限失败: {e}"))?;
        Ok(Self { path: Some(path) })
    }

    #[cfg(not(unix))]
    async fn create(_password: &str) -> Result<Self, String> {
        Ok(Self { path: None })
    }

    async fn cleanup(&self) {
        if let Some(p) = &self.path {
            if let Err(e) = tokio::fs::remove_file(p).await {
                if e.kind() != std::io::ErrorKind::NotFound {
                    eprintln!("! [local-host] 清理临时 askpass 失败 ({}): {e}", p.display());
                }
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct SshTarget {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    pub private_key_path: Option<PathBuf>,
    pub is_windows: bool,
    pub known_hosts: PathBuf,
}

impl SshTarget {
    pub fn from_parts(
        secrets_dir: &Path,
        host: &str,
        port: u16,
        username: &str,
        password: &str,
        private_key_raw: &str,
        is_windows: bool,
    ) -> Result<Self, String> {
        let host_t = host.trim();
        let user_t = username.trim();
        if host_t.is_empty() || user_t.is_empty() {
            return Err("主机地址或 SSH 用户名为空".into());
        }
        let key_path = resolve_key_path(secrets_dir, private_key_raw);
        if let Some(ref kp) = key_path {
            if !kp.is_file() {
                return Err(format!("SSH 私钥文件不存在: {}", kp.display()));
            }
        } else if password.is_empty() {
            return Err("未配置 SSH 私钥路径，且密码为空".into());
        }
        Ok(Self {
            host: host_t.to_string(),
            port: if port == 0 { 22 } else { port },
            username: user_t.to_string(),
            password: password.to_string(),
            private_key_path: key_path,
            is_windows,
            known_hosts: secrets_dir.join("deploy_known_hosts"),
        })
    }

    fn base_ssh_opts(&self) -> Vec<String> {
        let mut opts = vec![
            "-o".into(),
            "StrictHostKeyChecking=accept-new".into(),
            "-o".into(),
            format!("UserKnownHostsFile={}", self.known_hosts.display()),
            "-o".into(),
            "ConnectTimeout=10".into(),
            "-o".into(),
            "ServerAliveInterval=15".into(),
            "-o".into(),
            "ServerAliveCountMax=4".into(),
        ];
        if let Some(ref kp) = self.private_key_path {
            opts.push("-o".into());
            opts.push("BatchMode=yes".into());
            opts.push("-o".into());
            opts.push("IdentitiesOnly=yes".into());
            opts.push("-i".into());
            opts.push(kp.to_string_lossy().to_string());
        }
        opts
    }

    fn build_ssh_command(&self, remote_cmd: &str, askpass: &AskpassFile) -> Result<Command, String> {
        let mut args = self.base_ssh_opts();
        args.push("-p".into());
        args.push(self.port.to_string());
        args.push(format!("{}@{}", self.username, self.host));
        args.push(remote_cmd.to_string());
        self.wrap_auth_command("ssh", args, askpass)
    }

    fn build_scp_upload_command(
        &self,
        local_path: &Path,
        remote_path: &str,
        askpass: &AskpassFile,
    ) -> Result<Command, String> {
        let mut args = self.base_ssh_opts();
        args.push("-P".into());
        args.push(self.port.to_string());
        args.push(local_path.to_string_lossy().to_string());
        args.push(format!("{}@{}:{}", self.username, self.host, remote_path));
        self.wrap_auth_command("scp", args, askpass)
    }

    fn build_scp_download_command(
        &self,
        remote_path: &str,
        local_path: &Path,
        askpass: &AskpassFile,
    ) -> Result<Command, String> {
        let mut args = self.base_ssh_opts();
        args.push("-P".into());
        args.push(self.port.to_string());
        args.push(format!("{}@{}:{}", self.username, self.host, remote_path));
        args.push(local_path.to_string_lossy().to_string());
        self.wrap_auth_command("scp", args, askpass)
    }

    fn wrap_auth_command(
        &self,
        bin: &str,
        args: Vec<String>,
        askpass: &AskpassFile,
    ) -> Result<Command, String> {
        if self.private_key_path.is_some() {
            let mut cmd = Command::new(bin);
            cmd.args(&args);
            return Ok(cmd);
        }
        if let Some(ap) = &askpass.path {
            let mut cmd = Command::new(bin);
            cmd.args(&args)
                .env("SSH_ASKPASS", ap)
                .env("SSH_ASKPASS_REQUIRE", "force")
                .env("DISPLAY", "none");
            return Ok(cmd);
        }
        if command_exists("sshpass") {
            let mut cmd = Command::new("sshpass");
            cmd.arg("-e").arg(bin).args(&args);
            cmd.env("SSHPASS", &self.password);
            return Ok(cmd);
        }
        Err("当前环境未安装 sshpass，且未配置 SSH 私钥路径；请在主机配置中填写 SSH 私钥路径（如 deploy_ssh.key）".into())
    }

    pub async fn spawn_local_forward(
        &self,
        local_port: u16,
        remote_port: u16,
    ) -> Result<tokio::process::Child, String> {
        let askpass = AskpassFile::create(&self.password).await?;
        let mut args = self.base_ssh_opts();
        args.push("-o".into());
        args.push("ExitOnForwardFailure=yes".into());
        args.push("-N".into());
        args.push("-L".into());
        args.push(format!("127.0.0.1:{local_port}:127.0.0.1:{remote_port}"));
        args.push("-p".into());
        args.push(self.port.to_string());
        args.push(format!("{}@{}", self.username, self.host));

        let mut cmd = match self.wrap_auth_command("ssh", args, &askpass) {
            Ok(c) => c,
            Err(e) => {
                askpass.cleanup().await;
                return Err(e);
            }
        };
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                askpass.cleanup().await;
                return Err(format!("启动 SSH 本地转发隧道失败: {e}"));
            }
        };

        let stderr_buf = std::sync::Arc::new(tokio::sync::Mutex::new(String::new()));
        if let Some(stderr) = child.stderr.take() {
            let buf_c = stderr_buf.clone();
            tokio::spawn(async move {
                let mut reader = BufReader::new(stderr).lines();
                while let Ok(Some(line)) = reader.next_line().await {
                    let mut guard = buf_c.lock().await;
                    if guard.len() < 1024 {
                        if !guard.is_empty() {
                            guard.push_str(" | ");
                        }
                        guard.push_str(line.trim());
                    }
                }
            });
        }

        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let ready = loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    let msg = stderr_buf.lock().await.clone();
                    break Err(format!(
                        "SSH 隧道提前退出 ({status}){}",
                        if msg.is_empty() {
                            String::new()
                        } else {
                            format!(": {msg}")
                        }
                    ));
                }
                Ok(None) => {}
                Err(e) => {
                    break Err(format!("检查 SSH 隧道进程状态失败: {e}"));
                }
            }
            if tokio::net::TcpStream::connect(("127.0.0.1", local_port))
                .await
                .is_ok()
            {
                break Ok(());
            }
            if tokio::time::Instant::now() >= deadline {
                let msg = stderr_buf.lock().await.clone();
                break Err(format!(
                    "等待 SSH 隧道就绪超时 (127.0.0.1:{local_port} -> {}:{remote_port}){}",
                    self.host,
                    if msg.is_empty() {
                        String::new()
                    } else {
                        format!(": {msg}")
                    }
                ));
            }
            tokio::time::sleep(Duration::from_millis(80)).await;
        };

        askpass.cleanup().await;
        match ready {
            Ok(()) => Ok(child),
            Err(e) => {
                let _ = child.kill().await;
                let _ = child.wait().await;
                Err(e)
            }
        }
    }
}

fn command_exists(name: &str) -> bool {
    std::env::var_os("PATH")
        .map(|paths| std::env::split_paths(&paths).any(|dir| dir.join(name).is_file()))
        .unwrap_or(false)
}

/// 将 PowerShell 脚本编码为 UTF-16LE Base64，避免 Windows OpenSSH 跨 cmd/ps 引号转义问题。
pub fn ps_encoded_command(script: &str) -> String {
    let wrapped = format!("$ProgressPreference = 'SilentlyContinue'\n{script}");
    let mut bytes = Vec::with_capacity(wrapped.len() * 2);
    for u in wrapped.encode_utf16() {
        bytes.extend_from_slice(&u.to_le_bytes());
    }
    let b64 = base64_encode(&bytes);
    format!("powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand {b64}")
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

pub fn scp_remote_path(is_windows: bool, raw: &str) -> String {
    if is_windows {
        let normalized = raw.replace('\\', "/");
        if normalized.starts_with('/') {
            normalized
        } else {
            format!("/{normalized}")
        }
    } else {
        raw.to_string()
    }
}

pub async fn ssh_capture(
    target: &SshTarget,
    remote_cmd: &str,
    timeout_secs: u64,
) -> Result<(i32, String), String> {
    let askpass = if target.private_key_path.is_none() {
        AskpassFile::create(&target.password).await?
    } else {
        AskpassFile { path: None }
    };
    let res = async {
        let mut cmd = target.build_ssh_command(remote_cmd, &askpass)?;
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let output = timeout(Duration::from_secs(timeout_secs), cmd.output())
            .await
            .map_err(|_| format!("SSH 命令执行超时 ({timeout_secs}s)"))?
            .map_err(|e| format!("启动 SSH 进程失败: {e}"))?;

        let code = output.status.code().unwrap_or(-1);
        let mut text = String::from_utf8_lossy(&output.stdout).to_string();
        let err = String::from_utf8_lossy(&output.stderr);
        if !err.trim().is_empty() {
            if !text.is_empty() && !text.ends_with('\n') {
                text.push('\n');
            }
            text.push_str(&err);
        }
        Ok((code, text))
    }
    .await;
    askpass.cleanup().await;
    res
}

pub async fn ssh_run_logged<F>(
    target: &SshTarget,
    remote_cmd: &str,
    timeout_secs: u64,
    mut on_line: F,
) -> Result<i32, String>
where
    F: FnMut(String),
{
    let askpass = if target.private_key_path.is_none() {
        AskpassFile::create(&target.password).await?
    } else {
        AskpassFile { path: None }
    };
    let res = async {
        let mut cmd = target.build_ssh_command(remote_cmd, &askpass)?;
        run_command_logged(cmd.stdin(Stdio::null()), timeout_secs, &mut on_line).await
    }
    .await;
    askpass.cleanup().await;
    res
}

pub async fn scp_upload_logged<F>(
    target: &SshTarget,
    local_path: &Path,
    remote_path: &str,
    timeout_secs: u64,
    mut on_line: F,
) -> Result<(), String>
where
    F: FnMut(String),
{
    let askpass = if target.private_key_path.is_none() {
        AskpassFile::create(&target.password).await?
    } else {
        AskpassFile { path: None }
    };
    let res = async {
        let rp = scp_remote_path(target.is_windows, remote_path);
        let mut cmd = target.build_scp_upload_command(local_path, &rp, &askpass)?;
        let code =
            run_command_logged(cmd.stdin(Stdio::null()), timeout_secs, &mut on_line).await?;
        if code != 0 {
            return Err(format!("SCP 上传失败 (exit={code}): {rp}"));
        }
        Ok(())
    }
    .await;
    askpass.cleanup().await;
    res
}

pub async fn scp_download_logged<F>(
    target: &SshTarget,
    remote_path: &str,
    local_path: &Path,
    timeout_secs: u64,
    mut on_line: F,
) -> Result<(), String>
where
    F: FnMut(String),
{
    let askpass = if target.private_key_path.is_none() {
        AskpassFile::create(&target.password).await?
    } else {
        AskpassFile { path: None }
    };
    let res = async {
        let rp = scp_remote_path(target.is_windows, remote_path);
        let mut cmd = target.build_scp_download_command(&rp, local_path, &askpass)?;
        let code =
            run_command_logged(cmd.stdin(Stdio::null()), timeout_secs, &mut on_line).await?;
        if code != 0 {
            return Err(format!("SCP 拉取失败 (exit={code}): {rp}"));
        }
        Ok(())
    }
    .await;
    askpass.cleanup().await;
    res
}

async fn run_command_logged<F>(
    cmd: &mut Command,
    timeout_secs: u64,
    on_line: &mut F,
) -> Result<i32, String>
where
    F: FnMut(String),
{
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| format!("启动子进程失败: {e}"))?;
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();

    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    if let Some(out) = stdout {
        let tx_out = tx.clone();
        tokio::spawn(async move {
            let mut reader = BufReader::new(out).lines();
            while let Ok(Some(line)) = reader.next_line().await {
                let _ = tx_out.send(line);
            }
        });
    }
    if let Some(err) = stderr {
        let tx_err = tx.clone();
        tokio::spawn(async move {
            let mut reader = BufReader::new(err).lines();
            while let Ok(Some(line)) = reader.next_line().await {
                let _ = tx_err.send(line);
            }
        });
    }
    drop(tx);

    let fut = async {
        while let Some(line) = rx.recv().await {
            let cleaned = line.trim_end_matches('\r').to_string();
            let trimmed = cleaned.trim();
            if !trimmed.is_empty()
                && trimmed != "#< CLIXML"
                && !trimmed.starts_with("<Objs Version=")
            {
                on_line(cleaned);
            }
        }
        let status = child
            .wait()
            .await
            .map_err(|e| format!("等待子进程退出失败: {e}"))?;
        Ok::<i32, String>(status.code().unwrap_or(-1))
    };

    match timeout(Duration::from_secs(timeout_secs), fut).await {
        Ok(res) => res,
        Err(_) => {
            let _ = child.kill().await;
            Err(format!("远程命令超时 ({timeout_secs}s)"))
        }
    }
}
