#!/usr/bin/env bash
# Render the Helm chart for each ci/ fixture (+ the minikube values-dev.yaml,
# with the dev Keycloak realm it is deployed with) and validate the manifests with
# kubeconform. ServiceMonitor / PrometheusRule schemas come from the datreeio
# CRDs-catalog; Route (a native OpenShift API, absent from that catalog) is
# validated against a vendored schema generated from openshift/api's CRD
# (dev/kubeconform-schemas/). Pass -i (or set OFFLINE=1) to skip the remote
# catalog when it is unreachable.
# Also fails on a value rendered in scientific notation, checks that a
# combination the app refuses at startup and a bundled-Valkey setting the app
# cannot work with both fail the render, and that with Vault the app pods wait
# for the env Secret's sync marker (see below).
# Run by CI's helm job and `mise run helm-validate`.
set -euo pipefail
cd "$(dirname "$0")/.."

CHART=charts/advisoryhub
CRD_SCHEMAS='https://raw.githubusercontent.com/datreeio/CRDs-catalog/main/{{.Group}}/{{.ResourceKind}}_{{.ResourceAPIVersion}}.json'
LOCAL_SCHEMAS='dev/kubeconform-schemas/{{.Group}}/{{.ResourceKind}}_{{.ResourceAPIVersion}}.json'

args=(-strict -summary -schema-location default -schema-location "$LOCAL_SCHEMAS")
if [[ "${OFFLINE:-0}" = "1" ]] || [[ "${1:-}" = "-i" ]]; then
  args+=(-ignore-missing-schemas)
else
  args+=(-schema-location "$CRD_SCHEMAS")
fi

for values in ci/minimal-values.yaml ci/okd-values.yaml ci/vanilla-values.yaml ci/install-values.yaml values-dev.yaml; do
  echo "=== kubeconform: ${values} ==="
  extra=()
  # values-dev.yaml enables the bundled Keycloak, whose realm is never a chart
  # value: pass it the way `mise run minikube-deploy` does.
  [[ "$values" = values-dev.yaml ]] && extra=(--set-file keycloak.realm.configFile=dev/keycloak/realm.json)
  rendered=$(helm template advisoryhub "$CHART" -f "$CHART/${values}" "${extra[@]}")
  kubeconform "${args[@]}" <<<"$rendered"
  # Helm reads a number from a values file as a float64: rendered without
  # int64, an env value comes out in scientific notation from 1e6 on
  # (okd-values.yaml's GitHub App id), which the app's int settings reject at
  # startup.
  if grep -nE '"[0-9.]+e[+-][0-9]+"' <<<"$rendered"; then
    echo "ERROR: ${values}: a number is rendered in scientific notation (missing | int64)" >&2
    exit 1
  fi
done

# The app refuses to boot with OIDC_TRUST_EMAIL and OIDC_REQUIRE_EMAIL_VERIFIED
# both True (INV-OIDC-6): the chart must fail the render instead, for that reason.
echo "=== refused: oidc.trustEmail with oidc.requireEmailVerified ==="
if out=$(helm template advisoryhub "$CHART" -f "$CHART/ci/minimal-values.yaml" \
    --set oidc.trustEmail=true --set oidc.requireEmailVerified=true 2>&1); then
  echo "ERROR: oidc.trustEmail with oidc.requireEmailVerified rendered" >&2
  exit 1
elif ! grep -q 'oidc.trustEmail and oidc.requireEmailVerified cannot both be true' <<<"$out"; then
  echo "ERROR: the render failed for another reason:" >&2
  echo "$out" >&2
  exit 1
fi
echo "refused as expected"

# The bundled Valkey must keep what the app relies on (architecture.md §6.1):
# noeviction, a maxmemory below the memory limit, a password for every user.
# Each case is a values file (--set would mangle the newlines and quotes).
valkey_refused() {
  local name="$1" expected="$2" values="$3" out
  echo "=== refused: bundled Valkey with ${name} ==="
  if out=$(helm template advisoryhub "$CHART" -f "$CHART/ci/install-values.yaml" -f - <<<"$values" 2>&1); then
    echo "ERROR: bundled Valkey with ${name} rendered" >&2
    exit 1
  elif ! grep -qF "$expected" <<<"$out"; then
    echo "ERROR: the render failed for another reason:" >&2
    echo "$out" >&2
    exit 1
  fi
  echo "refused as expected"
}
valkey_refused "maxmemory-policy allkeys-lru" "sets maxmemory-policy allkeys-lru" '
valkey:
  extraConfig: |
    maxmemory 256mb
    MAXMEMORY-POLICY "allkeys-lru"'
valkey_refused "no maxmemory" "valkey.extraConfig must set maxmemory" '
valkey:
  extraConfig: |
    appendonly yes'
valkey_refused "maxmemory 0" "sets maxmemory 0" '
valkey:
  extraConfig: |
    maxmemory 0
    maxmemory-policy noeviction'
valkey_refused "a nopass user" "permissions grants nopass" '
valkey:
  auth:
    aclUsers:
      default:
        permissions: "nopass ~* &* +@all"'
valkey_refused "nopass in aclConfig" "valkey.auth.aclConfig grants nopass" '
valkey:
  auth:
    aclConfig: "user monitor on nopass +info"'

# vault.enabled: no app container may start on an env Secret VSO has not synced
# yet (it would migrate and run with the old DATABASE_URL — the env Secret of
# secrets.create, taken over by vault.adoptExistingSecrets). The env
# VaultStaticSecret must template the sync marker, and the migrate Job and the
# web, worker and beat pods must mount it (advisoryhub.vault.syncVolume).
echo "=== vault: the app pods and the migrate Job wait for the sync marker ==="
rendered=$(helm template advisoryhub "$CHART" -f "$CHART/ci/okd-values.yaml")
if ! grep -qx '        ADVISORYHUB_VAULT_SYNCED:' <<<"$rendered"; then
  echo "ERROR: the env VaultStaticSecret does not template ADVISORYHUB_VAULT_SYNCED" >&2
  exit 1
fi
result=$(awk '
  function check() {
    if (!app) return
    apps++
    if (refs < 2 || !key) bad = bad " " name
  }
  /^---/ { check(); app = 0; refs = 0; key = 0; kind = ""; name = ""; next }
  /^kind: / { kind = $2 }
  /^  name: / && name == "" {
    name = $2
    app = (kind == "Deployment" || kind == "Job") && name ~ /^advisoryhub-(web|worker|beat|migrate)/
  }
  /name: vault-sync$/ { refs++ }
  /key: ADVISORYHUB_VAULT_SYNCED$/ { key = 1 }
  END { check(); print apps + 0, bad }' <<<"$rendered")
read -r apps bad <<<"$result"
if [[ "$apps" -ne 4 ]] || [[ -n "$bad" ]]; then
  echo "ERROR: expected the web, worker, beat and migrate pods to mount the sync marker (found $apps; missing in:${bad:- none})" >&2
  exit 1
fi
echo "all $apps wait for it"
