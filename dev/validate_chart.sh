#!/usr/bin/env bash
# Render the Helm chart for each ci/ fixture (+ the minikube values-dev.yaml,
# with the dev Keycloak realm it is deployed with) and validate the manifests with
# kubeconform. ServiceMonitor / PrometheusRule schemas come from the datreeio
# CRDs-catalog; Route (a native OpenShift API, absent from that catalog) is
# validated against a vendored schema generated from openshift/api's CRD
# (dev/kubeconform-schemas/). Pass -i (or set OFFLINE=1) to skip the remote
# catalog when it is unreachable.
# Also fails on a value rendered in scientific notation (see below).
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
