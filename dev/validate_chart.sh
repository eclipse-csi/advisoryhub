#!/usr/bin/env bash
# Render the Helm chart for each ci/ fixture and validate the manifests with
# kubeconform. ServiceMonitor / PrometheusRule schemas come from the datreeio
# CRDs-catalog; Route (a native OpenShift API, absent from that catalog) is
# validated against a vendored schema generated from openshift/api's CRD
# (dev/kubeconform-schemas/). Pass -i (or set OFFLINE=1) to skip the remote
# catalog when it is unreachable.
# Run by CI's helm job and `mise run helm-validate`.
set -euo pipefail
cd "$(dirname "$0")/.."

CHART=charts/advisoryhub
CRD_SCHEMAS='https://raw.githubusercontent.com/datreeio/CRDs-catalog/main/{{.Group}}/{{.ResourceKind}}_{{.ResourceAPIVersion}}.json'
LOCAL_SCHEMAS='dev/kubeconform-schemas/{{.Group}}/{{.ResourceKind}}_{{.ResourceAPIVersion}}.json'

args=(-strict -summary -schema-location default -schema-location "$LOCAL_SCHEMAS")
if [ "${OFFLINE:-0}" = "1" ] || [ "${1:-}" = "-i" ]; then
  args+=(-ignore-missing-schemas)
else
  args+=(-schema-location "$CRD_SCHEMAS")
fi

for fixture in minimal okd vanilla; do
  echo "=== kubeconform: ci/${fixture}-values.yaml ==="
  helm template advisoryhub "$CHART" -f "$CHART/ci/${fixture}-values.yaml" \
    | kubeconform "${args[@]}"
done

# advisoryhub.dedupeEnv orders the env by its $(VAR) references as Kubernetes
# reads them: a name may hold "." or "-", and "$$(VAR)" is an escaped literal,
# not a reference (it must not be taken for a cycle with AFTER-ME).
echo "=== env order: dotted, hyphenated and escaped references ==="
env_order=$(helm template advisoryhub "$CHART" -f "$CHART/ci/minimal-values.yaml" \
  --show-only templates/deployment-beat.yaml -f - <<'EOF' | sed -n 's/^ *- name: \([A-Z.-]*\)$/\1/p' | tr '\n' ' '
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
  --show-only templates/deployment-beat.yaml -f - <<'EOF' | grep -A1 -- '- name: HOME$' | tr -s ' \n' ' '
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
