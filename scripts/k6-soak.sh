#!/usr/bin/env bash

set -euo pipefail

readonly ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly READ_SCRIPT="$ROOT_DIR/test_k6/api_v1_kv_soak.js"
readonly WRITE_SCRIPT="$ROOT_DIR/test_k6/api_v1_kv_write_soak.js"
readonly MIXED_SCRIPT="$ROOT_DIR/test_k6/api_v1_kv_mixed_soak.js"
readonly K6_BIN="${K6_BIN:-$ROOT_DIR/k6}"
readonly RUN_DIR="${K6_SOAK_RUN_DIR:-$ROOT_DIR/logs/k6-soak}"
readonly PID_FILE="$RUN_DIR/k6.pid"
readonly CURRENT_FILE="$RUN_DIR/current"

require_dependencies() {
  command -v setsid >/dev/null 2>&1 || {
    echo "setsid is required to detach the load test" >&2
    exit 1
  }
  command -v nohup >/dev/null 2>&1 || {
    echo "nohup is required to detach the load test" >&2
    exit 1
  }
  [[ -x "$K6_BIN" ]] || {
    echo "k6 binary is not executable: $K6_BIN" >&2
    exit 1
  }
  [[ -f "$ROOT_DIR/test_k6/.env" ]] || {
    echo "Missing $ROOT_DIR/test_k6/.env; copy and configure .env_example first" >&2
    exit 1
  }
}

read_pid() {
  [[ -f "$PID_FILE" ]] || return 1
  local pid
  pid="$(cat "$PID_FILE")"
  [[ "$pid" =~ ^[0-9]+$ ]] || return 1
  printf '%s\n' "$pid"
}

is_our_process() {
  local pid="$1"
  local expected_script="${2:-}"
  [[ -r "/proc/$pid/cmdline" ]] || return 1
  local command_line
  command_line="$(tr '\0' ' ' < "/proc/$pid/cmdline")"
  [[ "$command_line" == *"$K6_BIN"* ]] || return 1
  if [[ -n "$expected_script" ]]; then
    [[ "$command_line" == *"$expected_script"* ]]
    return
  fi
  [[
    "$command_line" == *"$READ_SCRIPT"* ||
    "$command_line" == *"$WRITE_SCRIPT"* ||
    "$command_line" == *"$MIXED_SCRIPT"*
  ]]
}

running_pid() {
  local pid
  pid="$(read_pid 2>/dev/null)" || return 1
  is_our_process "$pid" || return 1
  printf '%s\n' "$pid"
}

start() {
  local mode="${1:-read}"
  local script="$READ_SCRIPT"
  local mode_label="read"
  local write_path_prefix="k6-write-soak"
  if [[ "$mode" == "write" ]]; then
    script="$WRITE_SCRIPT"
    mode_label="write"
  elif [[ "$mode" == "mixed" ]]; then
    script="$MIXED_SCRIPT"
    mode_label="mixed"
    write_path_prefix="k6-mixed-soak"
  elif [[ "$mode" != "read" ]]; then
    echo "Unknown soak mode: $mode" >&2
    exit 2
  fi

  local pid
  if pid="$(running_pid)"; then
    echo "k6 soak test is already running (PID $pid)" >&2
    exit 1
  fi

  mkdir -p "$RUN_DIR"
  chmod 700 "$RUN_DIR"
  local run_id="$(
    date -u '+%Y%m%dT%H%M%SZ'
  )"
  local log_file="$RUN_DIR/k6-$run_id.log"
  local summary_file="$RUN_DIR/k6-$run_id-summary.json"
  local k6_args=()
  if [[ "${INSECURE_TLS:-true}" == "true" ]]; then
    k6_args+=(--insecure-skip-tls-verify)
  fi

  nohup setsid env \
    RATE="${RATE:-50}" \
    DURATION="${DURATION:-24h}" \
    PREALLOCATED_VUS="${PREALLOCATED_VUS:-20}" \
    MAX_VUS="${MAX_VUS:-100}" \
    MAX_DISCOVERED_PATHS="${MAX_DISCOVERED_PATHS:-100}" \
    MAX_RESPONSE_TIME_MS="${MAX_RESPONSE_TIME_MS:-1000}" \
    SOAK_SECRET_PATHS="${SOAK_SECRET_PATHS:-}" \
    PAYLOAD_BYTES="${PAYLOAD_BYTES:-256}" \
    WRITE_PATH_PREFIX="${WRITE_PATH_PREFIX:-$write_path_prefix}" \
    WRITE_PERCENT="${WRITE_PERCENT:-20}" \
    "$K6_BIN" run \
    "${k6_args[@]}" \
    --summary-export "$summary_file" \
    "$script" >"$log_file" 2>&1 </dev/null &
  pid=$!

  sleep 1
  if ! is_our_process "$pid" "$script"; then
    echo "k6 soak test exited during startup; inspect $log_file" >&2
    tail -n 20 "$log_file" >&2 || true
    exit 1
  fi

  printf '%s\n' "$pid" >"$PID_FILE"
  printf 'mode=%s\nscript=%s\nlog=%s\nsummary=%s\nstarted=%s\n' \
    "$mode_label" "$script" "$log_file" "$summary_file" "$run_id" >"$CURRENT_FILE"
  chmod 600 "$PID_FILE" "$CURRENT_FILE" "$log_file"
  echo "k6 soak test started (PID $pid)"
  echo "mode: $mode_label"
  echo "log: $log_file"
  echo "summary: $summary_file"
}

status() {
  local pid
  if ! pid="$(running_pid)"; then
    rm -f "$PID_FILE"
    echo "k6 soak test is not running"
    [[ -f "$CURRENT_FILE" ]] && cat "$CURRENT_FILE"
    return 1
  fi

  echo "k6 soak test is running (PID $pid)"
  ps -o pid=,etime=,%cpu=,%mem=,cmd= -p "$pid"
  cat "$CURRENT_FILE"
  local log_file
  log_file="$(sed -n 's/^log=//p' "$CURRENT_FILE" | head -n 1)"
  if [[ -n "$log_file" && -f "$log_file" ]]; then
    echo "Recent output:"
    tail -n 8 "$log_file"
  fi
}

stop() {
  local pid
  if ! pid="$(running_pid)"; then
    rm -f "$PID_FILE"
    echo "k6 soak test is not running"
    return 0
  fi

  echo "Stopping k6 soak test (PID $pid) with SIGINT..."
  kill -INT "$pid"
  for _ in $(seq 1 30); do
    if ! is_our_process "$pid"; then
      rm -f "$PID_FILE"
      echo "k6 soak test stopped; final summary is listed in $CURRENT_FILE"
      return 0
    fi
    sleep 1
  done

  echo "k6 soak test did not stop within 30 seconds; inspect $CURRENT_FILE" >&2
  return 1
}

logs() {
  [[ -f "$CURRENT_FILE" ]] || {
    echo "No k6 soak run has been started" >&2
    exit 1
  }
  local log_file
  log_file="$(sed -n 's/^log=//p' "$CURRENT_FILE" | head -n 1)"
  exec tail -n "${K6_SOAK_LOG_LINES:-50}" -f "$log_file"
}

case "${1:-start}" in
  start)
    require_dependencies
    start read
    ;;
  start-write)
    require_dependencies
    start write
    ;;
  write)
    require_dependencies
    start write
    ;;
  start-mixed)
    require_dependencies
    start mixed
    ;;
  mixed)
    require_dependencies
    start mixed
    ;;
  status)
    status
    ;;
  stop)
    stop
    ;;
  logs)
    logs
    ;;
  *)
    echo "Usage: $0 [start|start-write|write|start-mixed|mixed|status|stop|logs]" >&2
    exit 2
    ;;
esac
