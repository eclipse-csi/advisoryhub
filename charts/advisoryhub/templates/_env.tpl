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
hold the pod until `manage.py migrate --check` passes. When the release itself
creates the database (postgres.enabled) or the env Secret (vault.enabled) — on
install, or on an upgrade that enables them — the migrate Job runs alongside
the Deployments (templates/job-migrate.yaml): without this,
beat fires its periodic tasks and web serves on a schema-less database
("relation … does not exist"; /readyz's SELECT 1 does not notice). Otherwise
the pre-install/pre-upgrade Job has already run and the check passes at once.
Same image and env as the workload, with /tmp and the workload's
extraVolumeMounts; python
rather than a shell loop (the image has none), and no command so that the image
ENTRYPOINT registers the arbitrary UID first. Each check is bounded (the time
left, between 30 and 120 s); gives up after migrate.activeDeadlineSeconds +
5 min with a pointer to the Job (the kubelet then restarts it). Pass (dict "ctx" $ "workload" "web").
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
            # Each check is bounded: a stalled database connection must not
            # hold the pod past the deadline (an init container has no
            # liveness probe), the kubelet restarts it once it gives up. At
            # least 30 s, so that even the last check outlives Django's
            # start-up and reports the real cause, not a timeout.
            budget = min(120.0, max(30.0, deadline - time.monotonic()))
            try:
                r = subprocess.run([sys.executable, "manage.py", "migrate", "--check"],
                                   capture_output=True, text=True, timeout=budget)
                if r.returncode == 0:
                    break
                # Last stderr line: empty while migrations are merely pending,
                # the error otherwise (database unreachable, broken settings, ...).
                last = (r.stderr.strip().splitlines() or ["migrations pending"])[-1][:300]
            except subprocess.TimeoutExpired:
                last = "manage.py migrate --check did not answer within %ds (database unreachable?)" % budget
            if time.monotonic() > deadline:
                sys.exit("migrations still not applied: " + last + " — kubectl -n {{ $ctx.Release.Namespace }} logs --tail=100 -l app.kubernetes.io/instance={{ $ctx.Release.Name }},app.kubernetes.io/component=migrate")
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
    {{- /* The workload's extraVolumeMounts too: its env may point at files
    there, e.g. a DATABASE_URL with sslrootcert=/etc/db-ca/ca.crt. */}}
    volumeMounts:
      - name: tmp
        mountPath: /tmp
      {{- with $w.extraVolumeMounts }}
      {{- toYaml . | nindent 6 }}
      {{- end }}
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
