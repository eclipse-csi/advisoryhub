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
# cannot work with both fail the render, and that with Vault the migrate Job of
# an install is created with the release and no Secret gets the whole Vault
# entry, and that the OIDC endpoints derived from a bundled Keycloak served
# under a path carry it (see below).
# Run by CI's helm job and `mise run helm-validate`.
set -euo pipefail
cd "$(dirname "$0")/.."

CHART=charts/advisoryhub
# Printed when a render expected to be refused fails without the expected message.
OTHER_REASON='ERROR: the render failed for another reason:'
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
  rendered=$(helm template advisoryhub "$CHART" -f "$CHART/${values}" ${extra[@]+"${extra[@]}"})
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

# The ci/ fixtures leave the bundled Keycloak, Prometheus and Grafana off: validate a render with them on.
echo "=== kubeconform: bundled dev/eval services (minimal fixture) ==="
helm template advisoryhub "$CHART" -f "$CHART/ci/minimal-values.yaml" \
  --set keycloak.enabled=true \
  --set keycloak.keycloak.hostname=https://keycloak.example.org \
  --set-file keycloak.realm.configFile=dev/keycloak/realm.json \
  --set prometheus.enabled=true --set grafana.enabled=true --set networkPolicy.enabled=true |
  kubeconform "${args[@]}"

# advisoryhub.dedupeEnv orders the env by its $(VAR) references as Kubernetes
# reads them: a name may hold "." or "-", and "$$(VAR)" is an escaped literal,
# not a reference (it must not be taken for a cycle with AFTER-ME). The init
# container carries the same env: each name is kept once.
echo "=== env order: dotted, hyphenated and escaped references ==="
env_order=$(helm template advisoryhub "$CHART" -f "$CHART/ci/minimal-values.yaml" \
  --show-only templates/deployment-beat.yaml -f - <<'EOF' | sed -n 's/^ *- name: \([A-Z.-]*\)$/\1/p' | awk '!seen[$0]++' | tr '\n' ' '
extraEnv:
  - { name: HOME, value: "$(ROOT.DIR)/home" }
  - { name: ROOT.DIR, value: /srv }
  - { name: LITERAL, value: "$$(AFTER-ME)" }
  - { name: AFTER-ME, value: "$(LITERAL)" }
EOF
)
if [[ "$env_order" != "ROOT.DIR LITERAL AFTER-ME HOME " ]]; then
  echo "ERROR: unexpected env order: ${env_order}" >&2
  exit 1
fi
echo "ordered as expected"

# An override may refer to the variable it replaces: with both entries listed,
# Kubernetes expanded HOME: "$(HOME)/custom" against the chart's HOME (/tmp).
# Only one entry is left, so the replaced value must take the reference's
# place, each override in turn; "$$(HOME)" stays an escaped literal.
echo "=== env override: a reference to the replaced variable keeps its value ==="
env_home=$(helm template advisoryhub "$CHART" -f "$CHART/ci/minimal-values.yaml" \
  --show-only templates/deployment-beat.yaml -f - <<'EOF' | grep -m1 -A1 -- '- name: HOME$' | tr -s ' \n' ' '
extraEnv:
  - { name: HOME, value: "$(HOME)/custom:$$(HOME)" }
beat:
  extraEnv:
    - { name: HOME, value: "$(HOME)/beat" }
EOF
)
if [[ "$env_home" != ' - name: HOME value: /tmp/custom:$$(HOME)/beat ' ]]; then
  echo "ERROR: unexpected HOME override: ${env_home}" >&2
  exit 1
fi
echo "resolved as expected"

# The bundled PostgreSQL is a single instance: without replication, a second
# replica would be an independent database behind the same Service, and zero
# replicas leave no database.
for replicas in 0 2; do
  echo "=== refused: bundled PostgreSQL with ${replicas} replicas ==="
  if out=$(helm template advisoryhub "$CHART" -f "$CHART/ci/install-values.yaml" --set "postgres.replicaCount=${replicas}" 2>&1); then
    echo "ERROR: postgres.replicaCount=${replicas} rendered" >&2
    exit 1
  elif ! grep -qF 'postgres.replicaCount must be 1' <<<"$out"; then
    echo "$OTHER_REASON" >&2
    echo "$out" >&2
    exit 1
  fi
  echo "refused as expected"
done

# The app refuses to boot with OIDC_TRUST_EMAIL and OIDC_REQUIRE_EMAIL_VERIFIED
# both True (INV-OIDC-6): the chart must fail the render instead, for that reason.
echo "=== refused: oidc.trustEmail with oidc.requireEmailVerified ==="
if out=$(helm template advisoryhub "$CHART" -f "$CHART/ci/minimal-values.yaml" \
    --set oidc.trustEmail=true --set oidc.requireEmailVerified=true 2>&1); then
  echo "ERROR: oidc.trustEmail with oidc.requireEmailVerified rendered" >&2
  exit 1
elif ! grep -q 'oidc.trustEmail and oidc.requireEmailVerified cannot both be true' <<<"$out"; then
  echo "$OTHER_REASON" >&2
  echo "$out" >&2
  exit 1
fi
echo "refused as expected"

# The reaper thresholds must exceed the longest a live task can run: the
# worker's threads pool does not enforce Celery's time limits, so the bounds
# are the tasks' own I/O timeouts (780 s of git commands for a publication;
# for a similarity check, a function of similarity.timeout).
reaper_refused() {
  local name="$1" expected="$2" out
  shift 2
  echo "=== refused: ${name} ==="
  if out=$(helm template advisoryhub "$CHART" -f "$CHART/ci/minimal-values.yaml" "$@" 2>&1); then
    echo "ERROR: ${name} rendered" >&2
    exit 1
  elif ! grep -qF "$expected" <<<"$out"; then
    echo "$OTHER_REASON" >&2
    echo "$out" >&2
    exit 1
  fi
  echo "refused as expected"
}
reaper_refused "a publication reaper threshold of 780 s" "runningAfterSeconds" \
  --set reaper.publication.runningAfterSeconds=780
reaper_refused "a CVE-push reaper threshold of 280 s" "runningAfterSeconds" \
  --set reaper.ghsaCvePush.runningAfterSeconds=280
reaper_refused "a similarity reaper threshold of 1575 s" "must exceed 1575 s" \
  --set reaper.similarityCheck.runningAfterSeconds=1575
reaper_refused "the default similarity threshold with a 300 s LLM timeout" "must exceed 3735 s" \
  --set similarity.timeout=300
# The openai adapter may send each request twice (response_format fallback).
reaper_refused "a similarity reaper threshold of 3150 s with the openai provider" "must exceed 3150 s" \
  --set similarity.provider=openai --set reaper.similarityCheck.runningAfterSeconds=3150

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
    echo "$OTHER_REASON" >&2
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
valkey_refused "the subchart's NetworkPolicy" "valkey.networkPolicy.enabled is not supported" '
valkey:
  networkPolicy:
    enabled: true'

# Bundled Keycloak served under a path (keycloak.keycloak.httpRelativePath):
# the in-cluster OIDC endpoints carry it, the browser-facing ones the path of
# keycloak.keycloak.hostname — Keycloak builds its public URLs from that value
# alone, so the two are set alike. No doubled or trailing slash either way.
echo "=== keycloak: the derived OIDC endpoints follow httpRelativePath and the hostname's path ==="
rendered=$(helm template advisoryhub "$CHART" -f "$CHART/ci/minimal-values.yaml" \
  --set keycloak.enabled=true \
  --set-file keycloak.realm.configFile=dev/keycloak/realm.json \
  --set keycloak.keycloak.hostname=https://keycloak.example.org/auth/ \
  --set keycloak.keycloak.httpRelativePath=/auth)
public=https://keycloak.example.org/auth/realms/advisoryhub/protocol/openid-connect
internal=http://advisoryhub-keycloak.default.svc:8080/auth/realms/advisoryhub/protocol/openid-connect
for expected in \
  "OIDC_OP_AUTHORIZATION_ENDPOINT $public/auth" \
  "OIDC_OP_LOGOUT_ENDPOINT $public/logout" \
  "OIDC_OP_TOKEN_ENDPOINT $internal/token" \
  "OIDC_OP_USER_ENDPOINT $internal/userinfo" \
  "OIDC_OP_JWKS_ENDPOINT $internal/certs"; do
  read -r name value <<<"$expected"
  got=$(grep -A1 -E "^ +- name: ${name}\$" <<<"$rendered" | sed -n 's/^ *value: //p' | sort -u | tr -d '"' || true)
  if [[ "$got" != "$value" ]]; then
    echo "ERROR: ${name} is '${got}', expected '${value}'" >&2
    exit 1
  fi
done
echo "all five under /auth"

# vault.enabled: VSO creates the env Secret only after Helm applied the release,
# so the migrate Job of an install must be a plain release resource — as a
# pre-install hook it would wait for a Secret that Helm has not let VSO create.
echo "=== vault: the migrate Job of an install is created with the release ==="
rendered=$(helm template advisoryhub "$CHART" -f "$CHART/ci/okd-values.yaml")
job=$(helm template advisoryhub "$CHART" -f "$CHART/ci/okd-values.yaml" --show-only templates/job-migrate.yaml)
if grep -q 'helm.sh/hook' <<<"$job" || ! grep -qx '  name: advisoryhub-migrate-1' <<<"$job"; then
  echo "ERROR: with vault.enabled, the install's migrate Job is a hook or is not named advisoryhub-migrate-1" >&2
  exit 1
fi
echo "advisoryhub-migrate-1, no hook"

# Without excludeRaw, VSO adds a `_raw` key holding the whole Vault entry, which
# envFrom would expose as an env var: every VaultStaticSecret must set it.
echo "=== vault: every VaultStaticSecret excludes the raw Vault entry ==="
read -r vss raw <<<"$(awk '
  /^kind: VaultStaticSecret$/ { vss++ }
  /^      excludeRaw: true$/ { raw++ }
  END { print vss + 0, raw + 0 }' <<<"$rendered")"
if [[ "$vss" -ne 3 ]] || [[ "$raw" -ne "$vss" ]]; then
  echo "ERROR: expected 3 VaultStaticSecrets, each with excludeRaw (found $vss, $raw with excludeRaw)" >&2
  exit 1
fi
echo "$vss VaultStaticSecrets, all with excludeRaw"

# vault.operator.refreshAfter goes to VSO unchanged: the schema must accept
# what VSO's CRD accepts (seconds, minutes, hours, possibly fractional).
echo "=== vault: refreshAfter follows VSO's format ==="
for value in 0.5s 5m 1h; do
  helm template advisoryhub "$CHART" -f "$CHART/ci/okd-values.yaml" --set "vault.operator.refreshAfter=${value}" >/dev/null
done
if out=$(helm template advisoryhub "$CHART" -f "$CHART/ci/okd-values.yaml" --set vault.operator.refreshAfter=500ms 2>&1); then
  echo "ERROR: refreshAfter=500ms rendered (VSO refuses it)" >&2
  exit 1
elif ! grep -qF 'refreshAfter' <<<"$out"; then
  echo "$OTHER_REASON" >&2
  echo "$out" >&2
  exit 1
fi
echo "0.5s, 5m and 1h accepted, 500ms refused"

# vault.adoptExistingSecrets lets VSO take over the env and key-files Secrets,
# never the Valkey password: Valkey would keep the one it started with.
echo "=== vault: the Valkey password Secret is never taken over ==="
overwrites=$(helm template advisoryhub "$CHART" -f "$CHART/ci/okd-values.yaml" --set vault.adoptExistingSecrets=true |
  awk '
    /^---/ { kind = ""; name = ""; next }
    /^kind: / { kind = $2 }
    /^  name: / && name == "" { name = $2 }
    /^    overwrite: true$/ && kind == "VaultStaticSecret" { printf "%s ", name }')
if [[ "$overwrites" != "advisoryhub-env advisoryhub-keys " ]]; then
  echo "ERROR: destination.overwrite is set on: ${overwrites:-none} (expected advisoryhub-env advisoryhub-keys)" >&2
  exit 1
fi
echo "overwrite on: ${overwrites}"

# A rollback from a revision on Vault deletes the VaultStaticSecret, and with
# it the env Secret it had adopted: the env Secret of secrets.create must come
# back as a post-rollback hook.
echo "=== secrets.create: the env Secret is re-created after a rollback ==="
if ! helm template advisoryhub "$CHART" -f "$CHART/ci/install-values.yaml" --show-only templates/secret-env.yaml |
  grep -qE '"helm.sh/hook": .*post-rollback'; then
  echo "ERROR: templates/secret-env.yaml is not a post-rollback hook" >&2
  exit 1
fi
echo "post-rollback hook present"
