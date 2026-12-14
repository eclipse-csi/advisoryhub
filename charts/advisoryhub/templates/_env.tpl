{{/*
Container env of each workload, assembled in override order — the chart's
own variables, then extraEnv, then the workload's <workload>.extraEnv (the
most specific wins) — and passed through advisoryhub.dedupeEnv. Server-side
apply (Helm 4's default) rejects a container env listing a name twice, which
any overlap would otherwise produce (e.g. extraEnv LOG_FORMAT against the
migrate Job's inlined env map).
*/}}

{{/*
Deduplicate a rendered env list by name, then order it by its $(VAR)
references. A later entry replaces an earlier one of the same name (taking
its position); a reference it makes to its own name, which Kubernetes
resolved against the earlier entry, becomes the replaced value. Kubernetes
expands $(VAR) only against variables defined BEFORE the entry, so an entry
is then moved after every entry of the list it references: an override of
DATABASE_URL using $(DB_HOST) from extraEnv lands after DB_HOST, and a chart
URL using $(VALKEY_PASSWORD) stays after an overridden VALKEY_PASSWORD.
Otherwise the order is kept (stable); a reference cycle keeps the remaining
entries in their order. Pass the YAML text of the list.
*/}}
{{- define "advisoryhub.dedupeEnv" -}}
{{- $order := list -}}
{{- $byName := dict -}}
{{- $refRe := "\\$\\$|\\$\\([^)]*\\)" -}}
{{- range $e := fromYamlArray . -}}
{{- $n := $e.name -}}
{{- $self := printf "$(%s)" $n -}}
{{- if and (hasKey $byName $n) (kindIs "string" $e.value) (contains $self $e.value) -}}
{{- /* The override refers to the variable it replaces, e.g. HOME:
"$(HOME)/custom" over the chart's HOME: /tmp. With both entries listed,
Kubernetes expanded it against the earlier one; only one is left, so the
replaced value takes the reference's place — the text of a plain value, or
for a valueFrom a variable keeping the replaced entry under another name. */ -}}
{{- $old := index $byName $n -}}
{{- $sub := "" -}}
{{- if kindIs "string" $old.value -}}
{{- $sub = $old.value -}}
{{- else if hasKey $old "valueFrom" -}}
{{- $base := printf "ADVISORYHUB_REPLACED_%s" $n -}}
{{- if not (hasKey $byName $base) -}}
{{- $order = append $order $base -}}
{{- end -}}
{{- $_ := set $byName $base (dict "name" $base "valueFrom" $old.valueFrom) -}}
{{- $sub = printf "$(%s)" $base -}}
{{- end -}}
{{- $refs := regexFindAll $refRe $e.value -1 -}}
{{- $v := "" -}}
{{- range $i, $text := regexSplit $refRe $e.value -1 -}}
{{- $v = print $v $text -}}
{{- if lt $i (len $refs) -}}
{{- $ref := index $refs $i -}}
{{- $v = print $v (ternary $sub $ref (eq $ref $self)) -}}
{{- end -}}
{{- end -}}
{{- $e = set $e "value" $v -}}
{{- end -}}
{{- if not (hasKey $byName $n) -}}
{{- $order = append $order $n -}}
{{- end -}}
{{- $_ := set $byName $n $e -}}
{{- end -}}
{{- $deps := dict -}}
{{- range $n := $order -}}
{{- $e := index $byName $n -}}
{{- $d := list -}}
{{- if kindIs "string" $e.value -}}
{{- /* Scanned as Kubernetes expands it, left to right: "$$" is an escaped
"$" (so "$$(VAR)" is no reference), and a reference names everything up to
the closing parenthesis ("." and "-" are valid in a variable name). */ -}}
{{- range $ref := regexFindAll $refRe $e.value -1 -}}
{{- if hasPrefix "$(" $ref -}}
{{- $ref = trimSuffix ")" (trimPrefix "$(" $ref) -}}
{{- if and (hasKey $byName $ref) (ne $ref $n) -}}
{{- $d = append $d $ref -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- $_ := set $deps $n $d -}}
{{- end -}}
{{- $out := list -}}
{{- $done := dict -}}
{{- range $pass := until (len $order) -}}
{{- range $n := $order -}}
{{- if not (hasKey $done $n) -}}
{{- $ready := true -}}
{{- range $ref := index $deps $n -}}
{{- if not (hasKey $done $ref) -}}
{{- $ready = false -}}
{{- end -}}
{{- end -}}
{{- if $ready -}}
{{- $out = append $out (index $byName $n) -}}
{{- $_ := set $done $n true -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- range $n := $order -}}
{{- if not (hasKey $done $n) -}}
{{- $out = append $out (index $byName $n) -}}
{{- end -}}
{{- end -}}
{{- with $out }}{{ toYaml . }}{{ end -}}
{{- end }}

{{- define "advisoryhub.web.env" -}}
# Writable HOME under readOnlyRootFilesystem (entrypoint nss_wrapper passwd
# file, gunicorn control socket).
- name: HOME
  value: /tmp
# gunicorn worker count (read natively by gunicorn).
- name: WEB_CONCURRENCY
  value: {{ .Values.web.gunicornWorkers | quote }}
# Web only: prometheus_client multiprocess mode so the custom advisoryhub_*
# counters aggregate across gunicorn workers. NEVER set this on the worker —
# it would corrupt its single-process exporter (common/celery_metrics.py).
- name: PROMETHEUS_MULTIPROC_DIR
  value: {{ .Values.web.prometheusMultiprocDir.path | quote }}
# Pod IP, appended to ALLOWED_HOSTS (config/settings/base.py): a Prometheus
# discovering the pods scrapes /metrics by pod IP (Host: <pod-ip>:8000), which
# DJANGO_ALLOWED_HOSTS — the public hosts and the web Service's names — would
# otherwise reject with a 400.
- name: POD_IP
  valueFrom:
    fieldRef:
      fieldPath: status.podIP
{{ include "advisoryhub.valkeyEnv" . }}
{{- with .Values.extraEnv }}
{{ toYaml . }}
{{- end }}
{{- with .Values.web.extraEnv }}
{{ toYaml . }}
{{- end }}
{{- end }}

{{- define "advisoryhub.worker.env" -}}
# Writable HOME under readOnlyRootFilesystem — ssh writes ~/.ssh/known_hosts
# here under StrictHostKeyChecking=accept-new.
- name: HOME
  value: /tmp
# Worker only (web uses PROMETHEUS_MULTIPROC_DIR instead).
- name: PROMETHEUS_WORKER_METRICS_PORT
  value: {{ ternary (.Values.metrics.workerPort | toString) "0" .Values.metrics.enabled | quote }}
{{ include "advisoryhub.valkeyEnv" . }}
{{- with .Values.extraEnv }}
{{ toYaml . }}
{{- end }}
{{- with .Values.worker.extraEnv }}
{{ toYaml . }}
{{- end }}
{{- end }}

{{- define "advisoryhub.beat.env" -}}
- name: HOME
  value: /tmp
{{ include "advisoryhub.valkeyEnv" . }}
{{- with .Values.extraEnv }}
{{ toYaml . }}
{{- end }}
{{- with .Values.beat.extraEnv }}
{{ toYaml . }}
{{- end }}
{{- end }}

{{/*
Hooks don't see the release ConfigMap at pre-install (it doesn't exist yet),
so the migrate Job inlines the same env map. No advisoryhub.valkeyEnv:
migrations need neither broker nor cache, and the bundled Valkey's Secret
doesn't exist at pre-install.
*/}}
{{- define "advisoryhub.migrate.env" -}}
- name: HOME
  value: /tmp
{{- range $key, $value := include "advisoryhub.envMap" . | fromYaml }}
- name: {{ $key }}
  value: {{ $value | quote }}
{{- end }}
{{- with .Values.extraEnv }}
{{ toYaml . }}
{{- end }}
{{- end }}
