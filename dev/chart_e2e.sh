#!/usr/bin/env bash
# End-to-end install test of the Helm chart on a throwaway kind cluster — what
# lint/render/kubeconform cannot see: server-side apply (Helm 4's default),
# hook ordering, probes, NetworkPolicies, the migrations, a real upgrade.
#
#   1. build the image from the checkout (skip: E2E_SKIP_BUILD=1, e.g. CI,
#      which builds it with the buildx cache) and load it into kind;
#   2. helm install with charts/advisoryhub/ci/install-values.yaml, --wait
#      (it bundles PostgreSQL, so the migrate Job is created with the release);
#   3. no app pod ran before the migrations (wait-for-migrations exit codes,
#      no "relation … does not exist" in the worker logs);
#   4. helm test (the test pod → web /healthz, through the web NetworkPolicy);
#   5. from inside a web pod: /readyz (database, cache, broker) and /metrics
#      with Host: <pod-ip>:8000 — how a Prometheus discovering the pods scrapes
#      it — then Host: <web-service>.<namespace>:8000 — a static target on the
#      Service — both cases DJANGO_ALLOWED_HOSTS alone answers with a 400;
#   6. NetworkPolicy enforced: a probe with the test pod's labels reaches web,
#      the same probe from any other pod does not;
#   7. helm upgrade --wait and helm test again; the migrate Job, a release
#      resource at install, is a pre-upgrade hook again;
#   8. a fresh install on the production path — external PostgreSQL, so the
#      migrate Job is a pre-install hook, run before any release resource
#      exists — in a second namespace.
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
hook_ns=advisoryhub-hook
release=advisoryhub

workdir="$(mktemp -d)"
export KUBECONFIG="$workdir/kubeconfig"

step() { printf '\n\033[36m==> %s\033[0m\n' "$*"; }

diagnose() {
  echo "::group::cluster state (failure)"
  for n in "$ns" "$hook_ns"; do
    kubectl get namespace "$n" >/dev/null 2>&1 || continue
    echo "=== namespace $n"
    kubectl -n "$n" get all,pvc,networkpolicy,events -o wide 2>&1 | tail -80 || true
    for p in $(kubectl -n "$n" get pods -o name 2>/dev/null); do
      echo "--- $p"
      kubectl -n "$n" describe "$p" 2>&1 | sed -n '/^Events:/,$p' | tail -15 || true
      kubectl -n "$n" logs "$p" --all-containers --tail=40 2>&1 || true
    done
  done
  echo "::endgroup::"
}

# Set once `kind create cluster` succeeded: only a cluster this run created is
# deleted — never one kept by an earlier E2E_KEEP=1 run under the same name
# (kind create then fails on the name, or the build fails before it).
created=0

cleanup() {
  status=$?
  [[ "$status" -ne 0 ]] && [[ "$created" = 1 ]] && diagnose
  if [[ "$created" = 1 ]] && [[ "${E2E_KEEP:-0}" = 1 ]]; then
    echo "kept: kind cluster '$cluster' (KUBECONFIG=$KUBECONFIG)"
  else
    if [[ "$created" = 1 ]]; then
      kind delete cluster --name "$cluster" >/dev/null 2>&1 || true
    fi
    rm -rf "$workdir"
  fi
  exit "$status"
}
trap cleanup EXIT

# Run python inside a web pod (the image has no shell, no curl).
in_web() {
  local code="$1"
  kubectl -n "$ns" exec "$web_pod" -c web -- python -c "$code"
}

if [[ "${E2E_SKIP_BUILD:-0}" != 1 ]]; then
  step "build $image"
  docker build --target production -t "$image" .
fi

step "kind cluster $cluster"
kind create cluster --name "$cluster" --wait 120s
created=1
kind load docker-image "$image" --name "$cluster"

step "helm install"
helm install "$release" "$chart" -n "$ns" --create-namespace -f "$values" \
  --set image.repository="${image%:*}" --set image.tag="${image##*:}" \
  --wait --timeout 10m

# migrate_job_in WHAT [NAMESPACE]: is the migrate Job in `helm get WHAT`
# (manifest|hooks) of the current revision? Through a file, and no `grep -q`
# on a pipe: exiting early would make the writer fail on SIGPIPE under
# pipefail.
migrate_job_in() {
  local what="$1" namespace="${2:-$ns}"
  helm get "$what" "$release" -n "$namespace" >"$workdir/helm-get-$what.yaml"
  # The Job's name (sets migrate_job): <release>-migrate as a hook,
  # <release>-migrate-<revision> with the release.
  migrate_job="$(awk '/^kind: /{job = ($2 == "Job")} job && /^  name: /{print $2}' \
    "$workdir/helm-get-$what.yaml" | grep -Ex "$release-migrate(-[0-9]+)?" || true)"
  [[ -n "$migrate_job" ]]
}

step "no app pod ran before the install migrations"
# install-values bundles PostgreSQL, so the install creates the migrate Job
# alongside the Deployments (no pre-install database): web/worker/beat
# must have waited in wait-for-migrations, and nothing may have hit a missing
# table. `helm install --wait` converging at all proves there is no deadlock.
! migrate_job_in hooks && migrate_job_in manifest && [[ "$migrate_job" == "$release-migrate-1" ]] \
  || { echo "the install did not create the migrate Job with the release" >&2; exit 1; }
echo "migrate Job: $migrate_job, with the release"
for component in web worker beat; do
  codes="$(kubectl -n "$ns" get pod -l app.kubernetes.io/instance="$release",app.kubernetes.io/component="$component" \
    -o jsonpath='{range .items[*]}{.status.initContainerStatuses[?(@.name=="wait-for-migrations")].state.terminated.exitCode}{" "}{end}')"
  echo "$component wait-for-migrations exit codes: $codes"
  [[ -n "${codes// /}" ]] && [[ -z "$(echo "$codes" | tr -d '0 ')" ]] || { echo "wait-for-migrations did not complete on $component" >&2; exit 1; }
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

step "/metrics with Host: $pod_ip:8000 — a Prometheus discovering the pods"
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

step "/metrics with Host: $release-web.$ns:8000 — a static target on the Service"
# A Prometheus scraping the Service sends its name as Host, which the chart adds
# to DJANGO_ALLOWED_HOSTS with the web Service's other in-cluster names.
in_web "
import urllib.request
req = urllib.request.Request('http://127.0.0.1:8000/metrics', headers={'Host': '$release-web.$ns:8000'})
r = urllib.request.urlopen(req, timeout=10)
assert r.status == 200 and '# HELP' in r.read().decode(), r.status
print(r.status)
"

step "NetworkPolicy enforced: a pod outside the allowed peers cannot reach web"
# Proves the cluster enforces the policies — otherwise the helm-test pass
# above would say nothing about the web policy's helm-test rule.
#
# np_probe NAME LABELS: a one-shot pod with LABELS GETs web /healthz with an
# allowed Host; prints its final phase. Any HTTP answer, error statuses
# included, means web was reachable (Succeeded); only a connection that fails
# or times out counts as blocked (Failed) — so a 400 can't pass for isolation.
np_probe() {
  local name=$1 labels=$2 phase=""
  kubectl -n "$ns" run "$name" --image="$image" --image-pull-policy=Never --restart=Never \
    --labels="$labels" --command -- python -c "
import urllib.error, urllib.request
req = urllib.request.Request('http://$release-web:8000/healthz', headers={'Host': 'advisoryhub.e2e.test'})
try:
    urllib.request.urlopen(req, timeout=5)
except urllib.error.HTTPError:
    pass  # an HTTP answer, whatever its status: web was reachable
" >/dev/null
  for _ in $(seq 90); do
    phase="$(kubectl -n "$ns" get pod "$name" -o jsonpath='{.status.phase}')"
    case "$phase" in
      Succeeded | Failed) break ;;
      *) sleep 1 ;;
    esac
  done
  kubectl -n "$ns" delete pod "$name" --wait=false >/dev/null
  echo "$phase"
}
# Control: with the helm-test pod's labels (an allowed peer) the same probe
# must get through, or a "blocked" below would prove nothing.
phase="$(np_probe np-probe-allowed "app.kubernetes.io/name=advisoryhub,app.kubernetes.io/instance=$release,app.kubernetes.io/component=test")"
[[ "$phase" = Succeeded ]] || { echo "the allowed probe did not reach web (phase: $phase)" >&2; exit 1; }
echo "allowed peer reached web"
phase="$(np_probe np-probe app.kubernetes.io/name=np-probe)"
[[ "$phase" = Failed ]] || { echo "np-probe reached web (phase: $phase) — NetworkPolicies not enforced" >&2; exit 1; }
echo "blocked, as expected"

step "helm upgrade (pre-upgrade migrations)"
helm upgrade "$release" "$chart" -n "$ns" -f "$values" \
  --set image.repository="${image%:*}" --set image.tag="${image##*:}" \
  --wait --timeout 10m
# The database exists now: the Job must be a pre-upgrade hook again, not a
# release resource — the template of a Job is immutable, so a release resource
# would break the first upgrade that changes the image.
! migrate_job_in manifest && migrate_job_in hooks && [[ "$migrate_job" == "$release-migrate" ]] \
  || { echo "the upgrade did not run the migrate Job as a pre-upgrade hook" >&2; exit 1; }
echo "migrate Job: $migrate_job, pre-upgrade hook"
helm test "$release" -n "$ns" --timeout 5m

step "fresh install with pre-install hook migrations (external PostgreSQL)"
# The production path: no bundled PostgreSQL (nor Vault), so the migrate Job
# is a pre-install hook, run before any release resource exists — it must
# not depend on one (its ServiceAccount is a hook of its own). The database:
# a bare PostgreSQL from the bundled one's image, already on the node. The
# readiness probe goes through TCP: during initdb the image's temporary
# server listens on the Unix socket only.
pg_image="$(kubectl -n "$ns" get statefulset "$release-postgres" \
  -o jsonpath='{.spec.template.spec.containers[?(@.name=="postgres")].image}')"
# A fresh random password per run (hex: URL-safe), never a literal in code.
extdb_password="$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
kubectl create namespace "$hook_ns"
kubectl -n "$hook_ns" apply -f - <<EOF
apiVersion: apps/v1
kind: Deployment
metadata:
  name: extdb
spec:
  selector:
    matchLabels: {app: extdb}
  template:
    metadata:
      labels: {app: extdb}
    spec:
      containers:
        - name: postgres
          image: $pg_image
          env:
            - {name: POSTGRES_PASSWORD, value: "$extdb_password"}
          ports:
            - containerPort: 5432
          readinessProbe:
            exec:
              command: [pg_isready, -h, 127.0.0.1, -U, postgres]
            periodSeconds: 2
---
apiVersion: v1
kind: Service
metadata:
  name: extdb
spec:
  selector: {app: extdb}
  ports:
    - port: 5432
EOF
kubectl -n "$hook_ns" rollout status deployment/extdb --timeout 3m
helm install "$release" "$chart" -n "$hook_ns" -f "$values" \
  --set image.repository="${image%:*}" --set image.tag="${image##*:}" \
  --set postgres.enabled=false \
  --set-string "secrets.values.DATABASE_URL=postgres://postgres:$extdb_password@extdb:5432/postgres" \
  --wait --timeout 10m
! migrate_job_in manifest "$hook_ns" && migrate_job_in hooks "$hook_ns" \
  && [[ "$migrate_job" == "$release-migrate" ]] \
  || { echo "the migrate Job was not a pre-install hook" >&2; exit 1; }
echo "migrate Job: $migrate_job, pre-install hook"

step "chart install test passed"
