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
# one — e.g. after the ingress controller pod restarted. The forward targets the
# ingress controller, not the app pods, so app redeploys don't break it.
# `mise run minikube-deploy` calls start; `mise run minikube-forward[-stop]`
# wrap start / stop. MINIKUBE_PROFILE selects the profile (= kube-context).
set -euo pipefail

profile="${MINIKUBE_PROFILE:-minikube}"
port=9443
state_dir="${XDG_RUNTIME_DIR:-${TMPDIR:-/tmp}}/advisoryhub-minikube"
pidfile="$state_dir/port-forward-$profile.pid"
logfile="$state_dir/port-forward-$profile.log"

# The pid file can outlive its process, and the pid be reused by an unrelated
# one: accept it only while it still is this profile's kubectl port-forward,
# so that `stop` never signals another process.
running() {
  local args
  [ -f "$pidfile" ] || return 1
  args="$(ps -p "$(cat "$pidfile")" -o args= 2>/dev/null)" || return 1
  case "$args" in
    *kubectl*"--context $profile "*port-forward*svc/ingress-nginx-controller*) return 0 ;;
    *) return 1 ;;
  esac
}
listening() { (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; }
urls() {
  echo "  https://advisoryhub.localhost:$port/   (alice@example.org / correcthorsebatterystaple)"
  echo "  https://keycloak.localhost:$port/admin/"
  echo "  https://grafana.localhost:$port/   https://prometheus.localhost:$port/   (bundled monitoring)"
}

case "${1:-start}" in
  start)
    if running; then
      echo "port-forward already running (pid $(cat "$pidfile"), log $logfile):"
      urls
      exit 0
    fi
    rm -f "$pidfile"
    if listening; then
      echo "port $port is already in use by another process — assuming a forward you started yourself:" >&2
      urls
      exit 0
    fi
    mkdir -p "$state_dir"
    nohup kubectl --context "$profile" -n ingress-nginx \
      port-forward svc/ingress-nginx-controller "$port:443" >"$logfile" 2>&1 &
    echo $! >"$pidfile"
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
