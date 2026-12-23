#!/usr/bin/env bash
# remote/run/start.sh — easyWallet Linux/macOS 远端服务启动/停止/重启/状态脚本
# 支持角色: master_worker | master_only | worker_only
set -euo pipefail

ACTION="restart"
DEPLOY_DIR="/opt/easyWallet/deploy"
SECRETS_DIR=""
ROLE="master_worker"
LISTEN_ADDR=""
CLUSTER_LISTEN_ADDR=""
WEB_PORT="9021"
CLUSTER_PORT="9022"
MASTER_URL=""
CLUSTER_TOKEN=""
UTXO_PATH=""
WORKER_MODE="auto"
WORKER_THREADS="0"
ALLOWED_DOMAINS=""

# First pass: capture positional action / deploy_dir or --deploy-dir so deploy.env loads first
ORIG_ARGS=("$@")
while [[ $# -gt 0 ]]; do
  case "$1" in
    start|stop|restart|status) ACTION="$1"; shift ;;
    --deploy-dir) DEPLOY_DIR="$2"; shift 2 ;;
    --*) shift 2 ;;
    *)
      if [[ -d "$1" || "$1" == /* ]]; then
        DEPLOY_DIR="$1"
      fi
      shift
      ;;
  esac
done

if [[ -f "${DEPLOY_DIR}/deploy.env" ]]; then
  # shellcheck disable=SC1091
  source "${DEPLOY_DIR}/deploy.env"
  [[ -n "${DEPLOY_ROLE:-}" ]] && ROLE="${DEPLOY_ROLE}"
  [[ -n "${LISTEN_ADDR:-}" && "${LISTEN_ADDR}" =~ :([0-9]+)$ ]] && WEB_PORT="${BASH_REMATCH[1]}"
  [[ -n "${CLUSTER_LISTEN_ADDR:-}" && "${CLUSTER_LISTEN_ADDR}" =~ :([0-9]+)$ ]] && CLUSTER_PORT="${BASH_REMATCH[1]}"
fi

# Second pass: apply explicit CLI overrides
set -- "${ORIG_ARGS[@]}"
while [[ $# -gt 0 ]]; do
  case "$1" in
    start|stop|restart|status) ACTION="$1"; shift ;;
    --deploy-dir) DEPLOY_DIR="$2"; shift 2 ;;
    --secrets-dir) SECRETS_DIR="$2"; shift 2 ;;
    --role) ROLE="$2"; shift 2 ;;
    --web-port) WEB_PORT="$2"; LISTEN_ADDR="0.0.0.0:$2"; shift 2 ;;
    --cluster-port) CLUSTER_PORT="$2"; CLUSTER_LISTEN_ADDR="0.0.0.0:$2"; shift 2 ;;
    --master-url) MASTER_URL="$2"; shift 2 ;;
    --cluster-token) CLUSTER_TOKEN="$2"; shift 2 ;;
    --utxo-path) UTXO_PATH="$2"; shift 2 ;;
    --worker-mode) WORKER_MODE="$2"; shift 2 ;;
    --worker-threads) WORKER_THREADS="$2"; shift 2 ;;
    --allowed-domains) ALLOWED_DOMAINS="$2"; shift 2 ;;
    *) shift ;;
  esac
done

# Remote Master control API binds strictly to loopback (accessed only via local SSH tunnel; no remote Web)
LISTEN_ADDR="127.0.0.1:${WEB_PORT}"
[[ -z "${CLUSTER_LISTEN_ADDR}" ]] && CLUSTER_LISTEN_ADDR="0.0.0.0:${CLUSTER_PORT}"
[[ -z "${SECRETS_DIR}" ]] && SECRETS_DIR="${DEPLOY_DIR}/secrets"

BIN_DIR="${DEPLOY_DIR}/bin"
VAR_DIR="${DEPLOY_DIR}/var"
STATE_DIR="${DEPLOY_DIR}/state"
LOGS_DIR="${DEPLOY_DIR}/logs"
POCS_DIR="${DEPLOY_DIR}/pocs"
WORKER_DIR="${DEPLOY_DIR}/worker_data"

mkdir -p "${VAR_DIR}" "${STATE_DIR}" "${LOGS_DIR}" "${SECRETS_DIR}" "${WORKER_DIR}"

HOST_BIN="${BIN_DIR}/remote-host"
SANDBOX_BIN="${BIN_DIR}/remote-sandbox"
WORKER_BIN="${BIN_DIR}/easywallet-worker"
HOST_SOCK="${VAR_DIR}/host.sock"
APP_SOCK="${VAR_DIR}/app.sock"

HOST_PID="${VAR_DIR}/host.pid"
SANDBOX_PID="${VAR_DIR}/sandbox.pid"
WORKER_PID="${VAR_DIR}/worker.pid"

detect_allowed_domains() {
  local extra="$1"
  local ips=""
  if command -v hostname >/dev/null 2>&1; then
    ips="$(hostname -I 2>/dev/null || true) $(hostname 2>/dev/null || true)"
  fi
  echo "${ips} ${extra}" | tr ' ,' '\n' | awk 'NF && $0 != "127.0.0.1" && !seen[$0]++' | paste -sd, - || true
}

stop_pidfile() {
  local pf="$1"
  if [[ -f "${pf}" ]]; then
    local pid
    pid="$(cat "${pf}" 2>/dev/null || true)"
    if [[ -n "${pid}" ]] && kill -0 "${pid}" 2>/dev/null; then
      kill "${pid}" 2>/dev/null || true
      sleep 0.5
      kill -9 "${pid}" 2>/dev/null || true
    fi
    rm -f "${pf}"
  fi
}

stop_all() {
  stop_pidfile "${WORKER_PID}"
  stop_pidfile "${SANDBOX_PID}"
  stop_pidfile "${HOST_PID}"
  rm -f "${HOST_SOCK}" "${APP_SOCK}"
  echo "[stop] Stopped easyWallet services in ${DEPLOY_DIR}"
}

pid_alive() {
  local pf="$1"
  if [[ -f "${pf}" ]]; then
    local pid
    pid="$(cat "${pf}" 2>/dev/null || true)"
    if [[ -n "${pid}" ]] && kill -0 "${pid}" 2>/dev/null; then
      echo "${pid}"
      return 0
    fi
  fi
  echo ""
}

show_status() {
  local hp sp wp health="false"
  hp="$(pid_alive "${HOST_PID}")"
  sp="$(pid_alive "${SANDBOX_PID}")"
  wp="$(pid_alive "${WORKER_PID}")"
  if [[ "${ROLE}" != "worker_only" ]]; then
    if curl -fsS --max-time 3 "http://127.0.0.1:${WEB_PORT}/health" >/dev/null 2>&1; then
      health="true"
    fi
  fi
  echo "role=${ROLE} host_pid=${hp} sandbox_pid=${sp} worker_pid=${wp} health=${health}"
}

case "${ACTION}" in
  stop) stop_all; exit 0 ;;
  status) show_status; exit 0 ;;
  restart) stop_all; sleep 0.5 ;;
  start) ;;
esac

ALL_DOMAINS="$(detect_allowed_domains "${ALLOWED_DOMAINS}")"
echo "[start] Allowed Host domains: ${ALL_DOMAINS}"

if [[ "${ROLE}" == "master_worker" || "${ROLE}" == "master_only" ]]; then
  [[ -x "${HOST_BIN}" ]] || { echo "[error] Missing ${HOST_BIN}"; exit 1; }
  [[ -x "${SANDBOX_BIN}" ]] || { echo "[error] Missing ${SANDBOX_BIN}"; exit 1; }

  rm -f "${HOST_SOCK}" "${APP_SOCK}"

  HOST_ARGS=(--listen "${LISTEN_ADDR}" --cluster-listen "${CLUSTER_LISTEN_ADDR}" --var-dir "${VAR_DIR}" --secrets-dir "${SECRETS_DIR}")
  [[ -n "${ALL_DOMAINS}" ]] && HOST_ARGS+=(--allowed-domains "${ALL_DOMAINS}")

  EASYWALLET_SECRETS_DIR="${SECRETS_DIR}" \
  EASYWALLET_STATE_DIR="${STATE_DIR}" \
  EASYWALLET_POCS_DIR="${POCS_DIR}" \
  EASYWALLET_UTXO_FILE="${UTXO_PATH}" \
  EASYWALLET_CLUSTER_LISTEN="${CLUSTER_LISTEN_ADDR}" \
    nohup "${HOST_BIN}" "${HOST_ARGS[@]}" \
    >> "${LOGS_DIR}/host.stdout.log" 2>> "${LOGS_DIR}/host.stderr.log" </dev/null &
  echo $! > "${HOST_PID}"
  echo "[start] Started host (PID=$(cat "${HOST_PID}"))"

  for _ in $(seq 1 30); do
    [[ -S "${HOST_SOCK}" || -f "${HOST_SOCK}" ]] && break
    sleep 0.3
  done

  SB_ARGS=(--api-only --app-sock "${APP_SOCK}" --host-sock "${HOST_SOCK}" --allowed-listen "127.0.0.1:${WEB_PORT}")
  [[ -n "${ALL_DOMAINS}" ]] && SB_ARGS+=(--allowed-domains "${ALL_DOMAINS}")

  nohup "${SANDBOX_BIN}" "${SB_ARGS[@]}" \
    >> "${LOGS_DIR}/sandbox.stdout.log" 2>> "${LOGS_DIR}/sandbox.stderr.log" </dev/null &
  echo $! > "${SANDBOX_PID}"
  echo "[start] Started master API service (PID=$(cat "${SANDBOX_PID}"), API-only loopback, no remote Web)"

  ok=0
  for _ in $(seq 1 30); do
    sleep 0.5
    if curl -fsS --max-time 2 "http://127.0.0.1:${WEB_PORT}/health" >/dev/null 2>&1; then
      ok=1
      break
    fi
  done
  if [[ "${ok}" -ne 1 ]]; then
    echo "[error] Master /health check failed on port ${WEB_PORT}"
    tail -n 20 "${LOGS_DIR}/host.stderr.log" 2>/dev/null || true
    tail -n 20 "${LOGS_DIR}/sandbox.stderr.log" 2>/dev/null || true
    exit 1
  fi
  echo "[start] Master health check OK: http://127.0.0.1:${WEB_PORT}/health"
fi

if [[ "${ROLE}" == "master_worker" || "${ROLE}" == "worker_only" ]]; then
  [[ -x "${WORKER_BIN}" ]] || { echo "[error] Missing ${WORKER_BIN}"; exit 1; }
  [[ -z "${MASTER_URL}" ]] && MASTER_URL="http://127.0.0.1:${CLUSTER_PORT}"
  if [[ -z "${CLUSTER_TOKEN}" ]]; then
    for _ in $(seq 1 15); do
      if [[ -f "${SECRETS_DIR}/cluster_token" ]]; then
        CLUSTER_TOKEN="$(tr -d ' \r\n' < "${SECRETS_DIR}/cluster_token")"
        [[ -n "${CLUSTER_TOKEN}" ]] && break
      fi
      sleep 0.5
    done
  fi
  if [[ -z "${CLUSTER_TOKEN}" ]]; then
    echo "[warn] ClusterToken not found; skipping worker start"
  else
    WK_ARGS=(--server "${MASTER_URL}" --token "${CLUSTER_TOKEN}" --folder "${WORKER_DIR}")
    [[ -n "${UTXO_PATH}" && -f "${UTXO_PATH}" ]] && WK_ARGS+=(--utxo "${UTXO_PATH}")
    [[ -n "${WORKER_MODE}" ]] && WK_ARGS+=(--mode "${WORKER_MODE}")
    [[ "${WORKER_THREADS}" =~ ^[1-9][0-9]*$ ]] && WK_ARGS+=(--threads "${WORKER_THREADS}")
    EASYWALLET_UTXO_FILE="${UTXO_PATH}" \
      nohup "${WORKER_BIN}" "${WK_ARGS[@]}" \
      >> "${LOGS_DIR}/worker.stdout.log" 2>> "${LOGS_DIR}/worker.stderr.log" </dev/null &
    echo $! > "${WORKER_PID}"
    echo "[start] Started worker (PID=$(cat "${WORKER_PID}")) -> ${MASTER_URL}"
  fi
fi

show_status
