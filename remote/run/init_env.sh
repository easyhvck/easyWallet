#!/usr/bin/env bash
# remote/run/init_env.sh — easyWallet Linux 发布机幂等环境初始化脚本
# 原则：安装必要运行软件与系统优化，远端主/工作节点不部署 Web（Web 仅在本地），绝不覆盖已有 data.db / cluster_token。
set -euo pipefail

DEPLOY_DIR="/opt/easywallet"
SECRETS_DIR=""

while [ "$#" -gt 0 ]; do
  case "$1" in
    --deploy-dir) DEPLOY_DIR="$2"; shift 2 ;;
    --secrets-dir) SECRETS_DIR="$2"; shift 2 ;;
    *) shift ;;
  esac
done

if [ -z "$SECRETS_DIR" ]; then
  SECRETS_DIR="${DEPLOY_DIR}/secrets"
fi

echo "[init_env.sh] DEPLOY_DIR=${DEPLOY_DIR} SECRETS_DIR=${SECRETS_DIR} (no remote Web)"

mkdir -p \
  "${DEPLOY_DIR}/bin" \
  "${DEPLOY_DIR}/var" \
  "${DEPLOY_DIR}/logs" \
  "${DEPLOY_DIR}/state" \
  "${DEPLOY_DIR}/incoming" \
  "${DEPLOY_DIR}/worker_data" \
  "${SECRETS_DIR}"

chmod 700 "${SECRETS_DIR}" "${DEPLOY_DIR}/var" || true

if [ -f "${SECRETS_DIR}/data.db" ]; then
  echo "[init_env.sh] Existing database preserved: ${SECRETS_DIR}/data.db"
fi

# Install essential runtime software if running as root
if [ "$(id -u)" -eq 0 ]; then
  MISSING_PKGS=()
  command -v curl >/dev/null 2>&1 || MISSING_PKGS+=(curl)
  command -v tar >/dev/null 2>&1 || MISSING_PKGS+=(tar)
  command -v python3 >/dev/null 2>&1 || MISSING_PKGS+=(python3)
  command -v bwrap >/dev/null 2>&1 || MISSING_PKGS+=(bubblewrap)
  if [ "${#MISSING_PKGS[@]}" -gt 0 ]; then
    if command -v apt-get >/dev/null 2>&1; then
      echo "[init_env.sh] Installing runtime packages: ${MISSING_PKGS[*]} ca-certificates"
      apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${MISSING_PKGS[@]}" ca-certificates || true
    elif command -v dnf >/dev/null 2>&1; then
      dnf install -y -q "${MISSING_PKGS[@]}" ca-certificates || true
    elif command -v yum >/dev/null 2>&1; then
      yum install -y -q "${MISSING_PKGS[@]}" ca-certificates || true
    fi
  fi
  # Safe GPU persistence optimization when NVIDIA GPU is present
  if command -v nvidia-smi >/dev/null 2>&1; then
    nvidia-smi -pm 1 >/dev/null 2>&1 && echo "[init_env.sh] Enabled NVIDIA GPU persistence mode" || true
  fi
else
  if ! command -v bwrap >/dev/null 2>&1; then
    echo "[init_env.sh] WARN: bubblewrap (bwrap) not installed; install via sudo apt-get install -y bubblewrap"
  fi
fi

echo "[init_env.sh] Tool & optimization check:"
echo "  ulimit -n: $(ulimit -n 2>/dev/null || echo unknown)"
command -v bwrap >/dev/null 2>&1 && echo "  bwrap: $(bwrap --version 2>&1 | head -n1)" || echo "  bwrap: missing"
command -v nvidia-smi >/dev/null 2>&1 && echo "  gpu: $(nvidia-smi --query-gpu=name,memory.total --format=csv,noheader | head -n1)" || echo "  gpu: none"
command -v python3 >/dev/null 2>&1 && echo "  python3: $(python3 --version 2>&1)" || echo "  python3: missing"
echo "[init_env.sh] Done."
