use crate::deploy::config::{BuildHostCfg, DeployHostCfg};
use crate::deploy::ssh::{
    ps_encoded_command, scp_upload_logged, ssh_capture, ssh_run_logged, SshTarget,
};
use chrono::Utc;
use easywallet_local_shared::HostEnvStatus;
use std::collections::HashMap;
use std::path::Path;

fn ps_escape(s: &str) -> String {
    s.replace('\'', "''")
}

fn sh_escape(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn parse_kv_output(raw: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some((k, v)) = trimmed.split_once('=') {
            if !k.is_empty() && k.chars().all(|c| c.is_ascii_uppercase() || c == '_') {
                map.insert(k.to_string(), v.trim().to_string());
            }
        }
    }
    map
}

fn windows_probe_script(
    target_dir: &str,
    utxo_path: &str,
    deploy_role: &str,
    web_port: u16,
    is_deploy: bool,
) -> String {
    let td = ps_escape(target_dir);
    let up = ps_escape(utxo_path);
    let role = ps_escape(deploy_role);
    let deploy_check = if is_deploy { "1" } else { "0" };
    format!(
        r#"
$ErrorActionPreference = 'SilentlyContinue'
Write-Output 'DETECTED_OS=windows'
Write-Output ('OS=' + [System.Environment]::OSVersion.VersionString)
Write-Output ('ARCH=' + $env:PROCESSOR_ARCHITECTURE)

$gpu = ''
if (Get-Command nvidia-smi -ErrorAction SilentlyContinue) {{
    $gpu = (& nvidia-smi --query-gpu=name,memory.total --format=csv,noheader 2>$null | Select-Object -First 1)
}}
if ([string]::IsNullOrWhiteSpace($gpu)) {{ $gpu = 'none' }}
Write-Output ('GPU=' + $gpu.Trim())

$driveLetter = 'C'
if ('{td}' -match '^([A-Za-z]):') {{ $driveLetter = $Matches[1].ToUpper() }}
$drv = Get-PSDrive -Name $driveLetter -ErrorAction SilentlyContinue
if ($drv) {{
    $freeGb = [math]::Round($drv.Free / 1GB, 1)
    Write-Output ('DISK=' + $driveLetter + ':\ ' + $freeGb + ' GB free')
}} else {{
    Write-Output 'DISK=unknown'
}}

$cargoV = ''
if (Get-Command cargo -ErrorAction SilentlyContinue) {{ $cargoV = (& cargo --version 2>$null | Select-Object -First 1) }}
Write-Output ('CARGO=' + $cargoV)

$rustcV = ''
if (Get-Command rustc -ErrorAction SilentlyContinue) {{ $rustcV = (& rustc --version 2>$null | Select-Object -First 1) }}
Write-Output ('RUSTC=' + $rustcV)

$pyV = ''
if (Get-Command python -ErrorAction SilentlyContinue) {{ $pyV = (& python --version 2>&1 | Select-Object -First 1) }}
Write-Output ('PYTHON=' + $pyV)

$utxoOk = '0'
if (-not [string]::IsNullOrWhiteSpace('{up}') -and (Test-Path -LiteralPath '{up}')) {{ $utxoOk = '1' }}
Write-Output ('UTXO_OK=' + $utxoOk)
Write-Output 'BWRAP_OK=0'

if ('{deploy_check}' -eq '1') {{
    $startPs = Join-Path '{td}' 'start.ps1'
    if (Test-Path -LiteralPath $startPs) {{
        $st = (& powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $startPs -Action status -DeployDir '{td}' 2>$null | Select-Object -Last 1)
        Write-Output ('SVC_STATUS=' + $st)
    }} else {{
        $h = Get-Process -Name remote-host -ErrorAction SilentlyContinue | Select-Object -First 1
        $w = Get-Process -Name easywallet-worker -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($h -or $w) {{
            Write-Output 'SVC_STATUS=running'
        }} else {{
            Write-Output 'SVC_STATUS=not_deployed'
        }}
    }}
    $healthOk = '0'
    if ('{role}' -ne 'worker_only') {{
        try {{
            $r = Invoke-WebRequest -Uri 'http://127.0.0.1:{web_port}/health' -UseBasicParsing -TimeoutSec 2
            if ($r.StatusCode -eq 200) {{ $healthOk = '1' }}
        }} catch {{}}
    }}
    Write-Output ('HEALTH_OK=' + $healthOk)
}} else {{
    Write-Output 'SVC_STATUS=build_host'
    Write-Output 'HEALTH_OK=0'
}}
"#
    )
}

fn linux_probe_script(
    target_dir: &str,
    utxo_path: &str,
    deploy_role: &str,
    web_port: u16,
    is_deploy: bool,
) -> String {
    let td = sh_escape(target_dir);
    let up = sh_escape(utxo_path);
    let role = sh_escape(deploy_role);
    let deploy_check = if is_deploy { "1" } else { "0" };
    format!(
        r#"
export PATH="$HOME/.cargo/bin:/usr/local/bin:$PATH"
echo "DETECTED_OS=linux"
OS_STR="$(grep -E '^PRETTY_NAME=' /etc/os-release 2>/dev/null | cut -d= -f2- | tr -d '"' || uname -sr)"
echo "OS=${{OS_STR}}"
echo "ARCH=$(uname -m)"
if command -v nvidia-smi >/dev/null 2>&1; then
  GPU_STR="$(nvidia-smi --query-gpu=name,memory.total --format=csv,noheader 2>/dev/null | head -n1)"
else
  GPU_STR="none"
fi
echo "GPU=${{GPU_STR:-none}}"
CHK_DIR={td}
[ -d "$CHK_DIR" ] || CHK_DIR="/"
echo "DISK=$(df -h "$CHK_DIR" 2>/dev/null | awk 'NR==2{{print $4 " free (" $5 " used)"}}')"
echo "CARGO=$(cargo --version 2>/dev/null | head -n1 || true)"
echo "RUSTC=$(rustc --version 2>/dev/null | head -n1 || true)"
echo "PYTHON=$(python3 --version 2>/dev/null | head -n1 || true)"
if command -v bwrap >/dev/null 2>&1 && bwrap --ro-bind / / --unshare-net /bin/true 2>/dev/null; then
  echo "BWRAP_OK=1"
else
  echo "BWRAP_OK=0"
fi
UTXO_P={up}
if [ -n "$UTXO_P" ] && [ -f "$UTXO_P" ]; then
  echo "UTXO_OK=1"
else
  echo "UTXO_OK=0"
fi
if [ "{deploy_check}" = "1" ]; then
  if [ -x "{td}/start.sh" ] || [ -f "{td}/start.sh" ]; then
    echo "SVC_STATUS=$(bash {td}/start.sh status {td} 2>/dev/null | tail -n1)"
  else
    echo "SVC_STATUS=not_deployed"
  fi
  if [ {role} != "worker_only" ] && curl -fsS --max-time 2 "http://127.0.0.1:{web_port}/health" >/dev/null 2>&1; then
    echo "HEALTH_OK=1"
  else
    echo "HEALTH_OK=0"
  fi
else
  echo "SVC_STATUS=build_host"
  echo "HEALTH_OK=0"
fi
"#
    )
}

pub async fn check_build_host_env(secrets_dir: &Path, cfg: &BuildHostCfg) -> HostEnvStatus {
    let now = Utc::now().to_rfc3339();
    if cfg.host.trim().is_empty() {
        return unreachable_status(&cfg.id, &cfg.name, "build", &now, "未配置编译机主机地址");
    }
    let is_win = cfg.is_windows();
    let target = match SshTarget::from_parts(
        secrets_dir,
        &cfg.host,
        cfg.port,
        &cfg.username,
        &cfg.password,
        &cfg.private_key_path,
        is_win,
    ) {
        Ok(t) => t,
        Err(e) => return unreachable_status(&cfg.id, &cfg.name, "build", &now, &e),
    };

    let cmd = if is_win {
        ps_encoded_command(&windows_probe_script(
            &cfg.remote_build_dir,
            "",
            "build",
            0,
            false,
        ))
    } else {
        linux_probe_script(&cfg.remote_build_dir, "", "build", 0, false)
    };

    match ssh_capture(&target, &cmd, 25).await {
        Ok((code, raw)) => {
            let kv = parse_kv_output(&raw);
            let reachable = code == 0 && kv.contains_key("DETECTED_OS");
            let cargo_v = kv.get("CARGO").cloned().unwrap_or_default();
            let rustc_v = kv.get("RUSTC").cloned().unwrap_or_default();
            let detected_os = kv
                .get("DETECTED_OS")
                .cloned()
                .unwrap_or_else(|| if is_win { "windows".into() } else { "linux".into() });
            let ready = reachable && !cargo_v.is_empty() && !rustc_v.is_empty();
            let summary = if !reachable {
                format!("SSH 连接或探测失败 (exit={code})")
            } else if ready {
                format!(
                    "编译环境就绪 ({detected_os} / {})",
                    kv.get("GPU").map_or("no-gpu", String::as_str)
                )
            } else {
                "缺少 cargo/rustc 编译工具链".into()
            };
            HostEnvStatus {
                host_id: cfg.id.clone(),
                host_name: cfg.name.clone(),
                role: "build".into(),
                checked_at: now,
                reachable,
                os_info: kv.get("OS").cloned().unwrap_or_default(),
                detected_os,
                cpu_arch: kv.get("ARCH").cloned().unwrap_or_default(),
                gpu_info: kv.get("GPU").cloned().unwrap_or_else(|| "none".into()),
                disk_free: kv.get("DISK").cloned().unwrap_or_default(),
                cargo_version: cargo_v,
                rustc_version: rustc_v,
                python_version: kv.get("PYTHON").cloned().unwrap_or_default(),
                bwrap_ok: kv.get("BWRAP_OK").is_some_and(|v| v == "1"),
                utxo_exists: false,
                service_status: "build_host".into(),
                service_url: String::new(),
                ready,
                summary,
                raw_output: raw,
            }
        }
        Err(e) => unreachable_status(&cfg.id, &cfg.name, "build", &now, &e),
    }
}

pub async fn check_deploy_host_env(secrets_dir: &Path, cfg: &DeployHostCfg) -> HostEnvStatus {
    let now = Utc::now().to_rfc3339();
    if cfg.host.trim().is_empty() {
        return unreachable_status(&cfg.id, &cfg.name, "deploy", &now, "未配置发布机主机地址");
    }
    let is_win = cfg.is_windows();
    let target = match SshTarget::from_parts(
        secrets_dir,
        &cfg.host,
        cfg.port,
        &cfg.username,
        &cfg.password,
        &cfg.private_key_path,
        is_win,
    ) {
        Ok(t) => t,
        Err(e) => return unreachable_status(&cfg.id, &cfg.name, "deploy", &now, &e),
    };

    let cmd = if is_win {
        ps_encoded_command(&windows_probe_script(
            &cfg.remote_deploy_dir,
            &cfg.utxo_path,
            &cfg.deploy_role,
            cfg.web_port(),
            true,
        ))
    } else {
        linux_probe_script(
            &cfg.remote_deploy_dir,
            &cfg.utxo_path,
            &cfg.deploy_role,
            cfg.web_port(),
            true,
        )
    };

    match ssh_capture(&target, &cmd, 25).await {
        Ok((code, raw)) => {
            let kv = parse_kv_output(&raw);
            let reachable = code == 0 && kv.contains_key("DETECTED_OS");
            let detected_os = kv
                .get("DETECTED_OS")
                .cloned()
                .unwrap_or_else(|| if is_win { "windows".into() } else { "linux".into() });
            let bwrap_ok = kv.get("BWRAP_OK").is_some_and(|v| v == "1");
            let utxo_exists = kv.get("UTXO_OK").is_some_and(|v| v == "1");
            let svc_status = kv
                .get("SVC_STATUS")
                .cloned()
                .unwrap_or_else(|| "unknown".into());
            let health_ok = kv.get("HEALTH_OK").is_some_and(|v| v == "1");
            let ready = reachable && (detected_os == "windows" || cfg.deploy_role == "worker_only" || bwrap_ok);
            let summary = if !reachable {
                format!("SSH 连接或探测失败 (exit={code})")
            } else if health_ok {
                format!(
                    "主控 API 运行中 (本地隧道就绪) · {}",
                    kv.get("GPU").map_or("CPU", String::as_str)
                )
            } else if svc_status.contains("running") {
                format!("进程运行中 ({svc_status})")
            } else if ready {
                format!(
                    "主机就绪（尚未启动服务）· {}",
                    kv.get("GPU").map_or("CPU", String::as_str)
                )
            } else {
                "Linux 发布机缺少 bwrap 沙箱，建议先执行「初始化环境」".into()
            };

            HostEnvStatus {
                host_id: cfg.id.clone(),
                host_name: cfg.name.clone(),
                role: format!("deploy:{}", cfg.deploy_role),
                checked_at: now,
                reachable,
                os_info: kv.get("OS").cloned().unwrap_or_default(),
                detected_os,
                cpu_arch: kv.get("ARCH").cloned().unwrap_or_default(),
                gpu_info: kv.get("GPU").cloned().unwrap_or_else(|| "none".into()),
                disk_free: kv.get("DISK").cloned().unwrap_or_default(),
                cargo_version: kv.get("CARGO").cloned().unwrap_or_default(),
                rustc_version: kv.get("RUSTC").cloned().unwrap_or_default(),
                python_version: kv.get("PYTHON").cloned().unwrap_or_default(),
                bwrap_ok,
                utxo_exists,
                service_status: svc_status,
                service_url: String::new(),
                ready,
                summary,
                raw_output: raw,
            }
        }
        Err(e) => unreachable_status(&cfg.id, &cfg.name, "deploy", &now, &e),
    }
}

pub async fn init_deploy_host_env<F>(
    secrets_dir: &Path,
    project_root: &Path,
    cfg: &DeployHostCfg,
    mut on_line: F,
) -> Result<(), String>
where
    F: FnMut(String),
{
    let is_win = cfg.is_windows();
    let target = SshTarget::from_parts(
        secrets_dir,
        &cfg.host,
        cfg.port,
        &cfg.username,
        &cfg.password,
        &cfg.private_key_path,
        is_win,
    )?;

    let sec_dir = cfg.effective_secrets_dir();
    if is_win {
        let local_script = project_root.join("remote/run/init_env.ps1");
        if !local_script.is_file() {
            return Err(format!("本地初始化脚本不存在: {}", local_script.display()));
        }
        let mkdir_cmd = ps_encoded_command(&format!(
            "New-Item -ItemType Directory -Path '{}' -Force | Out-Null",
            ps_escape(&cfg.remote_deploy_dir)
        ));
        let c = ssh_run_logged(&target, &mkdir_cmd, 30, &mut on_line).await?;
        if c != 0 {
            return Err(format!("创建远端部署目录失败 (exit={c})"));
        }
        let remote_ps = format!(
            "{}\\init_env.ps1",
            cfg.remote_deploy_dir.trim_end_matches(['\\', '/'])
        );
        scp_upload_logged(&target, &local_script, &remote_ps, 60, &mut on_line).await?;
        let run_cmd = ps_encoded_command(&format!(
            "& '{}' -DeployDir '{}' -SecretsDir '{}' -ClusterPort {} -DeployRole '{}'",
            ps_escape(&remote_ps),
            ps_escape(&cfg.remote_deploy_dir),
            ps_escape(&sec_dir),
            cfg.cluster_port(),
            ps_escape(&cfg.deploy_role),
        ));
        let code = ssh_run_logged(&target, &run_cmd, 120, &mut on_line).await?;
        if code != 0 {
            return Err(format!("Windows 初始化脚本执行失败 (exit={code})"));
        }
    } else {
        let local_script = project_root.join("remote/run/init_env.sh");
        if !local_script.is_file() {
            return Err(format!("本地初始化脚本不存在: {}", local_script.display()));
        }
        let mkdir_cmd = format!("mkdir -p {}", sh_escape(&cfg.remote_deploy_dir));
        let c = ssh_run_logged(&target, &mkdir_cmd, 30, &mut on_line).await?;
        if c != 0 {
            return Err(format!("创建远端部署目录失败 (exit={c})"));
        }
        let remote_sh = format!(
            "{}/init_env.sh",
            cfg.remote_deploy_dir.trim_end_matches('/')
        );
        scp_upload_logged(&target, &local_script, &remote_sh, 60, &mut on_line).await?;
        let run_cmd = format!(
            "chmod +x {sh} && bash {sh} --deploy-dir {dd} --secrets-dir {sd}",
            sh = sh_escape(&remote_sh),
            dd = sh_escape(&cfg.remote_deploy_dir),
            sd = sh_escape(&sec_dir),
        );
        let code = ssh_run_logged(&target, &run_cmd, 180, &mut on_line).await?;
        if code != 0 {
            return Err(format!("Linux 初始化脚本执行失败 (exit={code})"));
        }
    }
    Ok(())
}

pub async fn init_build_host_env<F>(
    secrets_dir: &Path,
    cfg: &BuildHostCfg,
    mut on_line: F,
) -> Result<(), String>
where
    F: FnMut(String),
{
    let is_win = cfg.is_windows();
    let target = SshTarget::from_parts(
        secrets_dir,
        &cfg.host,
        cfg.port,
        &cfg.username,
        &cfg.password,
        &cfg.private_key_path,
        is_win,
    )?;

    if is_win {
        let script = format!(
            r#"
$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Path '{}' -Force | Out-Null
Write-Output ('BuildDir ready: {}')
Write-Output ('cargo: ' + (& cargo --version))
Write-Output ('rustc: ' + (& rustc --version))
"#,
            ps_escape(&cfg.remote_build_dir),
            ps_escape(&cfg.remote_build_dir)
        );
        let code = ssh_run_logged(&target, &ps_encoded_command(&script), 60, &mut on_line).await?;
        if code != 0 {
            return Err(format!("Windows 编译机初始化失败 (exit={code})"));
        }
    } else {
        let script = format!(
            "export PATH=\"$HOME/.cargo/bin:$PATH\"; mkdir -p {} && cargo --version && rustc --version",
            sh_escape(&cfg.remote_build_dir)
        );
        let code = ssh_run_logged(&target, &script, 60, &mut on_line).await?;
        if code != 0 {
            return Err(format!("Linux 编译机初始化失败 (exit={code})"));
        }
    }
    Ok(())
}

fn unreachable_status(
    id: &str,
    name: &str,
    role: &str,
    now: &str,
    reason: &str,
) -> HostEnvStatus {
    HostEnvStatus {
        host_id: id.to_string(),
        host_name: name.to_string(),
        role: role.to_string(),
        checked_at: now.to_string(),
        reachable: false,
        os_info: String::new(),
        detected_os: "unknown".into(),
        cpu_arch: String::new(),
        gpu_info: "none".into(),
        disk_free: String::new(),
        cargo_version: String::new(),
        rustc_version: String::new(),
        python_version: String::new(),
        bwrap_ok: false,
        utxo_exists: false,
        service_status: "unreachable".into(),
        service_url: String::new(),
        ready: false,
        summary: reason.to_string(),
        raw_output: reason.to_string(),
    }
}
