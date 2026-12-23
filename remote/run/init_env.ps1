# remote/run/init_env.ps1 - easyWallet Windows idempotent host environment initializer
# Installs/verifies runtime software, prepares directories, and applies compute optimizations.
# Master & Worker nodes do NOT host Web (Web runs locally only); never overwrites data.db or cluster_token.
param(
    [string]$DeployDir = "D:\easyWallet\deploy",
    [string]$SecretsDir = "",
    [int]$WebPort = 9021,
    [int]$ClusterPort = 9022,
    [string]$DeployRole = "master_worker"
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
if ([string]::IsNullOrWhiteSpace($SecretsDir)) {
    $SecretsDir = Join-Path $DeployDir "secrets"
}

$dirs = @(
    $DeployDir,
    (Join-Path $DeployDir "bin"),
    (Join-Path $DeployDir "var"),
    (Join-Path $DeployDir "state"),
    (Join-Path $DeployDir "logs"),
    (Join-Path $DeployDir "incoming"),
    (Join-Path $DeployDir "worker_data"),
    $SecretsDir
)
foreach ($d in $dirs) {
    if (-not (Test-Path -LiteralPath $d)) {
        New-Item -ItemType Directory -Path $d -Force | Out-Null
    }
}

Write-Output "[init_env] Directories ready: $DeployDir (secrets: $SecretsDir, no remote Web)"

# System power optimization for sustained compute workloads (idempotent, non-fatal)
try {
    $highPerfGuid = "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c"
    $schemes = (& powercfg /list 2>$null | Out-String)
    if ($schemes -match $highPerfGuid) {
        & powercfg /setactive $highPerfGuid 2>$null | Out-Null
        Write-Output "[init_env] Power plan set to High Performance"
    }
    & powercfg /change standby-timeout-ac 0 2>$null | Out-Null
    & powercfg /change hibernate-timeout-ac 0 2>$null | Out-Null
    Write-Output "[init_env] Disabled AC standby/hibernate timeout for compute stability"
} catch {
    Write-Output "[init_env] Skipped power optimization (non-fatal)"
}

# Only open Worker Cluster API port when Master is enabled (Master control API is loopback-only via SSH tunnel)
if ($DeployRole -ne "worker_only") {
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if ($isAdmin) {
        $ruleName = "easyWallet-Cluster-$ClusterPort"
        $exists = Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue
        if (-not $exists) {
            New-NetFirewallRule -DisplayName $ruleName -Direction Inbound -Protocol TCP -LocalPort $ClusterPort -Action Allow | Out-Null
            Write-Output "[init_env] Opened Windows Firewall TCP/$ClusterPort ($ruleName)"
        } else {
            Write-Output "[init_env] Firewall rule already exists: $ruleName"
        }
    } else {
        Write-Output "[init_env] Non-admin session; skipping Windows Firewall rule creation"
    }
}

# Check essential system software
Write-Output "[init_env] Software check:"
if (Get-Command tar -ErrorAction SilentlyContinue) {
    Write-Output ("  tar: " + ((& tar --version 2>$null | Select-Object -First 1)))
} else {
    Write-Output "  tar: missing"
}
if (Get-Command nvidia-smi -ErrorAction SilentlyContinue) {
    Write-Output ("  gpu: " + ((& nvidia-smi --query-gpu=name,driver_version,memory.total --format=csv,noheader 2>$null | Select-Object -First 1)))
} else {
    Write-Output "  gpu: none"
}
if (Get-Command python -ErrorAction SilentlyContinue) {
    Write-Output ("  python: " + ((& python --version 2>&1 | Select-Object -First 1)))
} else {
    Write-Output "  python: missing (optional for POC scripts)"
}

# Report existing secrets (never overwrite)
$dbPath = Join-Path $SecretsDir "data.db"
$tokPath = Join-Path $SecretsDir "cluster_token"
Write-Output "[init_env] data.db exists=$(Test-Path -LiteralPath $dbPath), cluster_token exists=$(Test-Path -LiteralPath $tokPath)"
Write-Output "[init_env] Windows compute/master environment initialized cleanly."
