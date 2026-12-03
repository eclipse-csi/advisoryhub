#!/usr/bin/env bash
# End-to-end install test of the Helm chart on a throwaway kind cluster — what
# lint/render/kubeconform cannot see: server-side apply (Helm 4's default),
# hook ordering, probes, NetworkPolicies, the migrations, a real upgrade.
#
#   1. build the image from the checkout (skip: E2E_SKIP_BUILD=1, e.g. CI,
#      which builds it with the buildx cache) and load it into kind;
#   2. helm install with charts/advisoryhub/ci/install-values.yaml, --wait
#      (post-install migrations included);
#   3. helm test (the test pod → web /healthz, through the web NetworkPolicy);
#   4. from inside a web pod: /readyz (database, cache, broker) and /metrics
#      with Host: <pod-ip>:8000 — how any Prometheus scrapes it, the case
#      DJANGO_ALLOWED_HOSTS alone answers with a 400;
#   5. helm upgrade --wait (pre-upgrade migrations) and helm test again.
#
# Runs against its own kubeconfig, so the current kube-context of the caller is
# never touched. On failure, prints the state of the namespace. The cluster is
# deleted at the end unless E2E_KEEP=1. Needs docker, kind, helm, kubectl (and
# `docker login dhi.io` to build the image). Run by `mise run chart-e2e` and
# .github/workflows/chart-e2e.yml.
set -euo pipefail
cd "$(dirname "$0")/.."

cluster="${E2E_CLUSTER:-advisoryhub-e2e}"
image="${E2E_IMAGE:-advisoryhub:e2e}"
chart=charts/advisoryhub
values="$chart/ci/install-values.yaml"
ns=advisoryhub
release=advisoryhub

workdir="$(mktemp -d)"
export KUBECONFIG="$workdir/kubeconfig"

step() { printf '\n\033[36m==> %s\033[0m\n' "$*"; }

diagnose() {
  echo "::group::cluster state (failure)"
  kubectl -n "$ns" get all,pvc,networkpolicy,events -o wide 2>&1 | tail -80 || true
  for p in $(kubectl -n "$ns" get pods -o name 2>/dev/null); do
    echo "--- $p"
    kubectl -n "$ns" describe "$p" 2>&1 | sed -n '/^Events:/,$p' | tail -15 || true
    kubectl -n "$ns" logs "$p" --all-containers --tail=40 2>&1 || true
  done
  echo "::endgroup::"
}

cleanup() {
  status=$?
  [ "$status" -ne 0 ] && diagnose
  if [ "${E2E_KEEP:-0}" = 1 ]; then
    echo "kept: kind cluster '$cluster' (KUBECONFIG=$KUBECONFIG)"
  else
    kind delete cluster --name "$cluster" >/dev/null 2>&1 || true
    rm -rf "$workdir"
  fi
  exit "$status"
}
trap cleanup EXIT

# Run python inside a web pod (the image has no shell, no curl).
in_web() {
  kubectl -n "$ns" exec "$web_pod" -c web -- python -c "$1"
}

if [ "${E2E_SKIP_BUILD:-0}" != 1 ]; then
  step "build $image"
  docker build --target production -t "$image" .
fi

step "kind cluster $cluster"
kind create cluster --name "$cluster" --wait 120s
kind load docker-image "$image" --name "$cluster"

step "helm install"
helm install "$release" "$chart" -n "$ns" --create-namespace -f "$values" \
  --set image.repository="${image%:*}" --set image.tag="${image##*:}" \
  --wait --timeout 10m

step "no app pod ran before the first-install migrations"
# install-values bundles PostgreSQL, so the first install creates the migrate
# Job alongside the Deployments (no pre-install database): web/worker/beat
# must have waited in wait-for-migrations, and nothing may have hit a missing
# table. `helm install --wait` converging at all proves there is no deadlock.
for component in web worker beat; do
  codes="$(kubectl -n "$ns" get pod -l app.kubernetes.io/instance="$release",app.kubernetes.io/component="$component" \
    -o jsonpath='{range .items[*]}{.status.initContainerStatuses[?(@.name=="wait-for-migrations")].state.terminated.exitCode}{" "}{end}')"
  echo "$component wait-for-migrations exit codes: $codes"
  [ -n "${codes// /}" ] && [ -z "$(echo "$codes" | tr -d '0 ')" ] || { echo "wait-for-migrations did not complete on $component" >&2; exit 1; }
done
if kubectl -n "$ns" logs -l app.kubernetes.io/instance="$release",app.kubernetes.io/component=worker --tail=-1 2>&1 \
     | grep -E 'relation "[^"]+" does not exist'; then
  echo "the worker ran tasks against an unmigrated database" >&2
  exit 1
fi

step "helm test"
helm test "$release" -n "$ns" --logs --timeout 5m

web_pod="$(kubectl -n "$ns" get pod -l app.kubernetes.io/instance="$release",app.kubernetes.io/component=web \
  -o jsonpath='{.items[0].metadata.name}')"
pod_ip="$(kubectl -n "$ns" get pod "$web_pod" -o jsonpath='{.status.podIP}')"

step "/readyz from $web_pod (database, cache, broker)"
in_web "
import urllib.request
req = urllib.request.Request('http://127.0.0.1:8000/readyz', headers={'Host': 'advisoryhub.e2e.test'})
body = urllib.request.urlopen(req, timeout=10).read().decode()
print(body)
assert '\"ok\"' in body, body
"

step "/metrics with Host: $pod_ip:8000 — how Prometheus scrapes it"
# A scrape by pod IP arrives with Host: <pod-ip>:8000, which DJANGO_ALLOWED_HOSTS
# alone answers with a 400 (the chart's POD_IP fixes it). What matters is the
# Host header, so connect over loopback like /readyz above.
in_web "
import urllib.request
req = urllib.request.Request('http://127.0.0.1:8000/metrics', headers={'Host': '$pod_ip:8000'})
r = urllib.request.urlopen(req, timeout=10)
body = r.read().decode()
assert r.status == 200 and '# HELP' in body, r.status
print(r.status, len(body.splitlines()), 'lines')
"

step "NetworkPolicy enforced: a pod outside the allowed peers cannot reach web"
# Proves the cluster enforces the policies — otherwise the helm-test pass
# above would say nothing about the web policy's helm-test rule.
kubectl -n "$ns" run np-probe --image="$image" --image-pull-policy=Never --restart=Never \
  --labels=app.kubernetes.io/name=np-probe --command -- python -c "
import urllib.request
urllib.request.urlopen('http://$release-web:8000/healthz', timeout=5)
"
if kubectl -n "$ns" wait pod/np-probe --for=jsonpath='{.status.phase}'=Failed --timeout=90s >/dev/null; then
  echo "blocked, as expected"
else
  echo "np-probe reached web (phase: $(kubectl -n "$ns" get pod np-probe -o jsonpath='{.status.phase}')) — NetworkPolicies not enforced" >&2
  exit 1
fi
kubectl -n "$ns" delete pod np-probe --wait=false >/dev/null

step "helm upgrade (pre-upgrade migrations)"
helm upgrade "$release" "$chart" -n "$ns" -f "$values" \
  --set image.repository="${image%:*}" --set image.tag="${image##*:}" \
  --wait --timeout 10m
helm test "$release" -n "$ns" --timeout 5m

step "chart install test passed"
