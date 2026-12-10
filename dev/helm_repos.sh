#!/usr/bin/env bash
# Register the chart's HTTP(S) Helm repositories (the `repository:` URLs of
# Chart.yaml's dependencies) so that `helm dependency build` can fetch them: it
# refuses an HTTP repository that has no `helm repo add` entry ("no repository
# definition for …"), while OCI ones need none. Idempotent: a URL already
# registered, under any name, is left alone.
#
#   dev/helm_repos.sh [CHART_DIR]     (default: charts/advisoryhub)
#
# Run by `mise run helm-deps` and by the release workflow before
# `helm dependency build`.
set -euo pipefail

chart="${1:-charts/advisoryhub}"
registered="$(helm repo list -o json 2>/dev/null || true)" # errors when none

for url in $(awk '$1 == "repository:" && $2 ~ /^https?:\/\// { print $2 }' "$chart/Chart.yaml"); do
  url="${url%/}"
  case "$registered" in
    *"\"$url\""* | *"\"$url/\""*) continue ;;
  esac
  host="${url#*://}"
  helm repo add "${host%%.*}" "$url" # valkey, prometheus-community, grafana-community
done
