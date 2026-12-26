#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

unset $(env | awk -F= '/^AT1_/{print $1}') 2>/dev/null || true

export CTF_STRIP_WIN_PATH=1
export NO_PROXY="${NO_PROXY:+${NO_PROXY},}127.0.0.1,localhost"
export no_proxy="${no_proxy:+${no_proxy},}127.0.0.1,localhost"
if [ -f "$HOME/.config/sec-env.sh" ]; then
  source "$HOME/.config/sec-env.sh"
elif [ -f "$HOME/.config/ctf-env.sh" ]; then
  source "$HOME/.config/ctf-env.sh"
fi
mkdir -p "$HOME/.cache"
if [ -x "$ROOT_DIR/scripts/refresh-env-manifest.sh" ]; then
  "$ROOT_DIR/scripts/refresh-env-manifest.sh" || true
elif command -v ctf-doctor >/dev/null 2>&1; then
  ctf-doctor --brief > "$HOME/.cache/cairn-env-manifest.txt" || true
fi
export CAIRN_ENV_MANIFEST_FILE="$HOME/.cache/cairn-env-manifest.txt"
export CAIRN_UNHEALTHY_COOLDOWN="${CAIRN_UNHEALTHY_COOLDOWN:-60}"
export CAIRN_REJECTED_COOLDOWN="${CAIRN_REJECTED_COOLDOWN:-30}"
export CAIRN_DEFAULT_WORKDIR_ROOT="${CAIRN_DEFAULT_WORKDIR_ROOT:-$HOME/ctfwork}"
export CAIRN_WORKDIR_GROUP_BY_CATEGORY="${CAIRN_WORKDIR_GROUP_BY_CATEGORY:-1}"
export CAIRN_WSL_DISTRO="${CAIRN_WSL_DISTRO:-Ubuntu-22.04}"
export CAIRN_MAX_UPLOAD_BYTES="${CAIRN_MAX_UPLOAD_BYTES:-2147483648}"

CONFIG_FILE="${CAIRN_DISPATCH_CONFIG:-dispatch-local.yaml}"
SKIP_MODEL_CHECK=0

for arg in "$@"; do
  case "$arg" in
    --skip-model-check)
      SKIP_MODEL_CHECK=1
      ;;
    *)
      echo "Unknown option: $arg" >&2
      exit 2
      ;;
  esac
done

if [[ ! -f "$CONFIG_FILE" ]]; then
  echo "Config file not found: $CONFIG_FILE" >&2
  echo "Copy dispatch-local.example.yaml to dispatch-local.yaml and fill in your model/key first." >&2
  exit 1
fi

SERVER_PID=""
cleanup() {
  if [[ -n "$SERVER_PID" ]]; then
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
}
trap cleanup EXIT INT TERM

echo "[*] Starting Cairn server on http://127.0.0.1:8080 ..."
uv run --project cairn cairn serve --host 127.0.0.1 --port 8080 &
SERVER_PID=$!

for _ in $(seq 1 40); do
  if curl -fsS --noproxy '*' "http://127.0.0.1:8080/settings" >/dev/null 2>&1; then
    break
  fi
  sleep 0.5
done

if ! curl -fsS --noproxy '*' "http://127.0.0.1:8080/settings" >/dev/null 2>&1; then
  echo "[-] Cairn server failed to become healthy on http://127.0.0.1:8080/settings" >&2
  exit 1
fi

echo "[+] Cairn Web UI ready: http://127.0.0.1:8080"

if [[ "$SKIP_MODEL_CHECK" -eq 0 ]]; then
  echo "[*] Starting Cairn dispatcher with startup real-model healthcheck ($CONFIG_FILE)..."
  PI_STARTUP_HEALTHCHECK_MODEL=1 uv run --project cairn cairn dispatch --config "$CONFIG_FILE"
else
  echo "[*] Starting Cairn dispatcher ($CONFIG_FILE, skipping model healthcheck)..."
  uv run --project cairn cairn dispatch --config "$CONFIG_FILE"
fi
