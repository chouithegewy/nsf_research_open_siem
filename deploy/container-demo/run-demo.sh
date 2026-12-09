#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'USAGE'
Run the five-minute Honeypot AI Podman demo.

This starts the SIEM loop, ML loop, dashboard renderer, static dashboard,
Cowrie honeypot, and reverse proxy, then launches the attacker container.

Usage:
  ./run-demo.sh [options]

Options:
  --keep-state       Do not reset demo volumes before startup.
  --no-build         Do not pass --build to compose up.
  --no-attack        Start only the research platform.
  --teardown         Stop containers and remove demo volumes when the timer ends.
  --duration SECS    Observation window after attacker run. Defaults to 300.
  -h, --help         Show this help.

Environment:
  DEMO_ENV_FILE      Env file to use. Defaults to deploy/container-demo/.env.
USAGE
}

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd "$script_dir/../.." && pwd)"
compose_file="$script_dir/compose.yaml"
env_file="${DEMO_ENV_FILE:-$script_dir/.env}"

reset=true
build=true
attack=true
teardown=false
duration=300

while [[ $# -gt 0 ]]; do
  case "$1" in
    --keep-state)
      reset=false
      shift
      ;;
    --no-build)
      build=false
      shift
      ;;
    --no-attack)
      attack=false
      shift
      ;;
    --teardown)
      teardown=true
      shift
      ;;
    --duration)
      if [[ $# -lt 2 ]]; then
        echo "--duration requires a value" >&2
        exit 2
      fi
      duration="$2"
      shift 2
      ;;
    -h | --help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if ! [[ "$duration" =~ ^[0-9]+$ ]]; then
  echo "--duration must be an integer number of seconds" >&2
  exit 2
fi

if command -v podman >/dev/null 2>&1 && podman compose version >/dev/null 2>&1; then
  compose=(podman compose)
elif command -v podman-compose >/dev/null 2>&1; then
  compose=(podman-compose)
else
  echo "Podman Compose is required. Install podman compose or podman-compose." >&2
  exit 1
fi

if [[ ! -f "$env_file" ]]; then
  cp "$script_dir/demo.env.example" "$env_file"
  echo "Created $env_file from demo.env.example"
fi

env_lookup() {
  local key="$1"
  local fallback="$2"
  local value
  value="$(grep -E "^${key}=" "$env_file" 2>/dev/null | tail -n 1 | cut -d= -f2- || true)"
  if [[ -n "$value" ]]; then
    printf '%s\n' "$value"
  else
    printf '%s\n' "$fallback"
  fi
}

dashboard_port="$(env_lookup DEMO_DASHBOARD_PORT 8888)"
dashboard_url="http://localhost:${dashboard_port}"
services=(siem ml dashboard-renderer dashboard cowrie reverse-proxy)
base=("${compose[@]}" --env-file "$env_file" -f "$compose_file")

echo "Honeypot AI demo"
echo "Repo: $repo_root"
echo "Dashboard: $dashboard_url"
echo

if [[ "$reset" == true ]]; then
  echo "Resetting previous demo containers and volumes"
  "${base[@]}" down -v >/dev/null 2>&1 || true
fi

up_args=(up -d)
if [[ "$build" == true ]]; then
  up_args+=(--build)
fi
up_args+=("${services[@]}")

echo "Starting research platform containers"
"${base[@]}" "${up_args[@]}"

echo "Waiting for dashboard to respond"
ready=false
for _ in $(seq 1 60); do
  if curl -fsS "$dashboard_url/" >/dev/null 2>&1; then
    ready=true
    break
  fi
  sleep 2
done

if [[ "$ready" != true ]]; then
  echo "Dashboard did not respond within 120 seconds. Recent logs:" >&2
  "${base[@]}" logs --tail 80 dashboard dashboard-renderer reverse-proxy >&2 || true
  exit 1
fi

echo "Dashboard is ready: $dashboard_url"
echo "Open it now; the attacker run starts next."
echo

if [[ "$attack" == true ]]; then
  echo "Launching attacker container"
  "${base[@]}" run --rm attacker
else
  echo "Skipping attacker container"
fi

echo
echo "Demo is live. Watch $dashboard_url for SIEM, ML, and eBPF-style telemetry."

if [[ "$duration" -gt 0 ]]; then
  echo "Keeping the demo window open for ${duration}s. Press Ctrl-C to stop waiting."
  sleep "$duration" || true
fi

if [[ "$teardown" == true ]]; then
  echo "Tearing down demo containers and volumes"
  "${base[@]}" down -v
else
  echo "Leaving the stack running for inspection. Stop it with:"
  echo "  ${base[*]} down -v"
fi
