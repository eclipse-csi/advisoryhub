{{/*
Container env of each workload, assembled in override order — the chart's
own variables, then extraEnv, then the workload's <workload>.extraEnv (the
most specific wins) — and passed through advisoryhub.dedupeEnv. Server-side
apply (Helm 4's default) rejects a container env listing a name twice, which
any overlap would otherwise produce (e.g. extraEnv LOG_FORMAT against the
migrate Job's inlined env map, or extraEnv DATABASE_URL against the bundled
PostgreSQL's).
*/}}

{{/*
Deduplicate a rendered env list by name: a later entry replaces an earlier
one but keeps the earlier one's position, so $(VAR) references still resolve
against variables defined before them (Kubernetes expands only those). Pass
the YAML text of the list.
*/}}
{{- define "advisoryhub.dedupeEnv" -}}
{{- $order := list -}}
{{- $byName := dict -}}
{{- range $e := fromYamlArray . -}}
{{- if not (hasKey $byName $e.name) -}}
{{- $order = append $order $e.name -}}
{{- end -}}
{{- $_ := set $byName $e.name $e -}}
{{- end -}}
{{- $out := list -}}
{{- range $n := $order -}}
{{- $out = append $out (index $byName $n) -}}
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
# Pod IP, appended to ALLOWED_HOSTS (config/settings/base.py): Prometheus
# scrapes /metrics by pod IP (Host: <pod-ip>:8000), which DJANGO_ALLOWED_HOSTS
# — the public hosts — would otherwise reject with a 400.
- name: POD_IP
  valueFrom:
    fieldRef:
      fieldPath: status.podIP
{{ include "advisoryhub.valkeyEnv" . }}
{{ include "advisoryhub.postgresEnv" . }}
{{ include "advisoryhub.keycloakEnv" . }}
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
{{ include "advisoryhub.postgresEnv" . }}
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
{{ include "advisoryhub.postgresEnv" . }}
{{- with .Values.extraEnv }}
{{ toYaml . }}
{{- end }}
{{- with .Values.beat.extraEnv }}
{{ toYaml . }}
{{- end }}
{{- end }}

{{/*
initContainers of web/worker/beat (migrate.enabled + migrate.waitForMigrations):
hold the pod until `manage.py migrate --check` passes. On a first install where
the release itself creates the database (postgres.enabled) or the env Secret
(vault.enabled) the migrate Job is created alongside the Deployments
(templates/job-migrate.yaml) — without this, beat fires its periodic tasks and
web serves on a schema-less database ("relation … does not exist"; /readyz's
SELECT 1 does not notice). On upgrades the pre-upgrade Job has already run and
the check passes at once. Same image, env and mounts as the workload; python
rather than a shell loop (the image has none), and no command so that the image
ENTRYPOINT registers the arbitrary UID first. Gives up after
migrate.activeDeadlineSeconds + 5 min with a pointer to the Job (the kubelet
then restarts it). Pass (dict "ctx" $ "workload" "web").
*/}}
{{- define "advisoryhub.waitForMigrations" -}}
{{- $ctx := .ctx -}}
{{- $w := index $ctx.Values .workload -}}
{{- if and $ctx.Values.migrate.enabled $ctx.Values.migrate.waitForMigrations }}
initContainers:
  - name: wait-for-migrations
    image: {{ include "advisoryhub.image" $ctx }}
    imagePullPolicy: {{ $ctx.Values.image.pullPolicy }}
    args:
      - python
      - -c
      - |
        import subprocess, sys, time
        deadline = time.monotonic() + {{ add $ctx.Values.migrate.activeDeadlineSeconds 300 }}
        while True:
            r = subprocess.run([sys.executable, "manage.py", "migrate", "--check"],
                               capture_output=True, text=True)
            if r.returncode == 0:
                break
            # Last stderr line: empty while migrations are merely pending, the
            # error otherwise (database unreachable, broken settings, ...).
            last = (r.stderr.strip().splitlines() or ["migrations pending"])[-1][:300]
            if time.monotonic() > deadline:
                sys.exit("migrations still not applied: " + last + " — kubectl logs job/{{ include "advisoryhub.fullname" $ctx }}-migrate")
            print("waiting for the migrations (migrate Job): " + last, flush=True)
            time.sleep(5)
        print("migrations applied", flush=True)
    securityContext:
      {{- include "advisoryhub.containerSecurityContext" $ctx | nindent 6 }}
    envFrom:
      {{- include "advisoryhub.envFrom" $ctx | nindent 6 }}
    {{- /* The workload's env minus PROMETHEUS_MULTIPROC_DIR: its emptyDir is
    not mounted here (prometheus_client would fail on the missing directory),
    and mounting it would leave this process's metric files behind for
    gunicorn to aggregate. */}}
    {{- $env := list }}
    {{- range include "advisoryhub.dedupeEnv" (include (printf "advisoryhub.%s.env" .workload) $ctx) | fromYamlArray }}
    {{- if ne .name "PROMETHEUS_MULTIPROC_DIR" }}
    {{- $env = append $env . }}
    {{- end }}
    {{- end }}
    env:
      {{- toYaml $env | nindent 6 }}
    resources:
      {{- toYaml $w.resources | nindent 6 }}
    volumeMounts:
      - name: tmp
        mountPath: /tmp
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
{{ include "advisoryhub.postgresEnv" . }}
{{- with .Values.extraEnv }}
{{ toYaml . }}
{{- end }}
{{- end }}
