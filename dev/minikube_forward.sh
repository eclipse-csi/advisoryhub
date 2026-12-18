#!/usr/bin/env bash
# Background port-forward of minikube's ingress-nginx to https://*.localhost:9443
# — how the browser reaches the minikube deployment (app + bundled Keycloak).
# 9443, not 443: no root needed; values-dev.yaml (django.baseUrl, CSRF origin,
# keycloak.keycloak.hostname) and dev/keycloak/realm.json (redirect URIs) all
# expect this port. docs/operations/deploy-kubernetes.md §9.
#
#   dev/minikube_forward.sh [start|stop|status]     (default: start)
#
# start is idempotent: it leaves a running forward alone, and (re)starts a dead
# one — e.g. after the ingress controller pod restarted. It fails when another
# process holds the port (another profile's forward included), rather than
# print URLs leading elsewhere. The forward targets the ingress controller, not
# the app pods, so app redeploys don't break it.
# `mise run minikube-deploy` calls start; `mise run minikube-forward[-stop]`
# wrap start / stop. MINIKUBE_PROFILE selects the profile (= kube-context).
set -euo pipefail

profile="${MINIKUBE_PROFILE:-minikube}"
port=9443
# Per-user state directory: $XDG_RUNTIME_DIR is private by spec; the shared
# /tmp fallback gets the uid in its name, mode 0700, and is refused unless it
# is a real directory of ours — another local user could otherwise prepare it
# with the log path symlinked to one of our files, truncated at start.
state_dir="${XDG_RUNTIME_DIR:-${TMPDIR:-/tmp}}/advisoryhub-minikube-$(id -u)"
pidfile="$state_dir/port-forward-$profile.pid"
logfile="$state_dir/port-forward-$profile.log"
mkdir -p -m 700 "$state_dir"
if [[ -L "$state_dir" || ! -d "$state_dir" || ! -O "$state_dir" ]]; then
  echo "refusing $state_dir: not a directory owned by $(id -un)" >&2
  exit 1
fi
chmod 700 "$state_dir"

# The forward's kubectl arguments: what `start` runs and is_forward matches.
forward_args=(--context "$profile" -n ingress-nginx port-forward svc/ingress-nginx-controller "$port:443")

# Is pid $1 this profile's kubectl port-forward? A pid file can outlive its
# process and the pid be reused by an unrelated one — another namespace's or
# another port's forward included: `stop` must never signal another process,
# nor `start` take it for ours. Hence the whole argument list, to its end.
is_forward() {
  local pid="$1" args
  args="$(ps -ww -p "$pid" -o args= 2>/dev/null)" || return 1
  case "$args" in
    *kubectl" ${forward_args[*]}") return 0 ;;
    *) return 1 ;;
  esac
}
running() { [[ -f "$pidfile" ]] && is_forward "$(cat "$pidfile")"; }

# Pid listening on the port, when ss or lsof can tell (they show the caller's
# own processes, all that matters here); empty otherwise. Captured, then
# parsed: no early-exiting reader on a pipe under pipefail.
listener_pid() {
  local out=""
  if command -v ss >/dev/null 2>&1; then
    out="$(ss -Hltnp "sport = :$port" 2>/dev/null || true)"
    [[ "$out" =~ pid=([0-9]+) ]] && echo "${BASH_REMATCH[1]}"
  elif command -v lsof >/dev/null 2>&1; then
    out="$(lsof -nP -t -iTCP:"$port" -sTCP:LISTEN 2>/dev/null || true)"
    [[ "$out" =~ ^([0-9]+) ]] && echo "${BASH_REMATCH[1]}"
  fi
  return 0
}
listening() { (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; }
urls() {
  echo "  https://advisoryhub.localhost:$port/   (alice@example.org / correcthorsebatterystaple)"
  echo "  https://keycloak.localhost:$port/admin/"
  echo "  https://grafana.localhost:$port/   https://prometheus.localhost:$port/   (bundled monitoring)"
}

# Start the forward in the background (pid file written) — unless the port is
# taken: a forward of this profile started outside the script is adopted, any
# other listener is an error.
start_forward() {
  local pid
  if listening; then
    pid="$(listener_pid)"
    if [[ -n "$pid" ]] && is_forward "$pid"; then
      echo "$pid" >"$pidfile"
      echo "port-forward already running (pid $pid, started outside this script):"
      urls
      exit 0
    fi
    echo "port $port is already in use${pid:+ by pid $pid ($(ps -ww -p "$pid" -o args= 2>/dev/null || true))}, not by a port-forward of profile $profile." >&2
    echo "Stop it — another profile's forward: MINIKUBE_PROFILE=<profile> mise run minikube-forward-stop — and retry." >&2
    exit 1
  fi
  nohup kubectl "${forward_args[@]}" >"$logfile" 2>&1 &
  echo $! >"$pidfile"
}

case "${1:-start}" in
  start)
    if running && listening; then
      echo "port-forward already running (pid $(cat "$pidfile"), log $logfile):"
      urls
      exit 0
    fi
    if running; then
      # Left by a start that timed out while kubectl was still waiting for an
      # ingress pod: alive, but nothing listens yet — wait for it again below.
      echo "port-forward (pid $(cat "$pidfile")) is up but :$port is not answering yet, waiting…" >&2
    else
      rm -f "$pidfile"
      start_forward
    fi
    for _ in $(seq 1 40); do
      listening && break
      if ! running; then
        echo "port-forward failed — is minikube running (minikube -p $profile status) with the ingress addon enabled?" >&2
        sed 's/^/  | /' "$logfile" >&2
        rm -f "$pidfile"
        exit 1
      fi
      sleep 0.25
    done
    if ! listening; then
      echo "port-forward started (pid $(cat "$pidfile")) but :$port is not answering yet — see $logfile" >&2
      exit 1
    fi
    echo "port-forward running in the background (pid $(cat "$pidfile"); stop: mise run minikube-forward-stop):"
    urls
    ;;
  stop)
    if running; then
      kill "$(cat "$pidfile")"
      echo "port-forward stopped (pid $(cat "$pidfile"))"
    else
      echo "no port-forward running"
    fi
    rm -f "$pidfile"
    ;;
  status)
    if running; then
      echo "running (pid $(cat "$pidfile"), log $logfile)"
      urls
    else
      echo "not running"
      exit 1
    fi
    ;;
  *)
    echo "usage: $0 [start|stop|status]" >&2
    exit 2
    ;;
esac
