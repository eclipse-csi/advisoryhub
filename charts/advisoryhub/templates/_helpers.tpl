{{/*
Expand the name of the chart.
*/}}
{{- define "advisoryhub.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Fully qualified app name (release-aware, 63-char capped).
*/}}
{{- define "advisoryhub.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{- define "advisoryhub.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Common labels. Pass the root context.
*/}}
{{- define "advisoryhub.labels" -}}
helm.sh/chart: {{ include "advisoryhub.chart" . }}
app.kubernetes.io/name: {{ include "advisoryhub.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/*
Selector labels. Pass (dict "ctx" $ "component" "web"). Selectors are
immutable — keep this list minimal and stable.
*/}}
{{- define "advisoryhub.selectorLabels" -}}
app.kubernetes.io/name: {{ include "advisoryhub.name" .ctx }}
app.kubernetes.io/instance: {{ .ctx.Release.Name }}
app.kubernetes.io/component: {{ .component }}
{{- end }}

{{/*
Image reference: repository:tag, plus @digest when image.digest is set — the
digest is what the runtime pulls (immutable, the one the release signs), the
tag stays in the reference so the version remains readable.
*/}}
{{- define "advisoryhub.image" -}}
{{- $ref := printf "%s:%s" .Values.image.repository (default .Chart.AppVersion .Values.image.tag) -}}
{{- with .Values.image.digest -}}
{{- $ref = printf "%s@%s" $ref . -}}
{{- end -}}
{{- $ref -}}
{{- end }}

{{/*
Pod label opting the app pods in to Grafana log collection
(logging.grafanaCollect.enabled): log collectors such as Grafana Alloy /
k8s-monitoring discover pods by it.
*/}}
{{- define "advisoryhub.logCollectLabels" -}}
{{- if .Values.logging.grafanaCollect.enabled -}}
logging.grafana.com/collect: "true"
{{- end -}}
{{- end }}

{{- define "advisoryhub.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "advisoryhub.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{/*
Hostnames the app serves, newline-joined (empty string when none are known).
django.allowedHosts wins; otherwise derived from route.host + ingress hosts.
*/}}
{{- define "advisoryhub.hosts" -}}
{{- $hosts := list -}}
{{- if .Values.django.allowedHosts -}}
{{- $hosts = .Values.django.allowedHosts -}}
{{- else -}}
{{- if and .Values.route.enabled .Values.route.host -}}
{{- $hosts = append $hosts .Values.route.host -}}
{{- end -}}
{{- range .Values.ingress.hosts -}}
{{- if .host -}}
{{- $hosts = append $hosts .host -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- $hosts | uniq | join "\n" -}}
{{- end }}

{{/*
First known hostname ("" when none) — used for the probe Host header and the
default ADVISORYHUB_BASE_URL.
*/}}
{{- define "advisoryhub.primaryHost" -}}
{{- include "advisoryhub.hosts" . | splitList "\n" | first -}}
{{- end }}

{{/*
Name of the Secret applied via envFrom ("" when none is configured). With
vault.enabled it is written by the Vault Secrets Operator
(vault-static-secrets.yaml).
*/}}
{{- define "advisoryhub.envSecretName" -}}
{{- if .Values.secrets.existingSecret -}}
{{- .Values.secrets.existingSecret -}}
{{- else if or .Values.secrets.create .Values.vault.enabled -}}
{{- printf "%s-env" (include "advisoryhub.fullname" .) -}}
{{- end -}}
{{- end }}

{{/*
Name of the key-files Secret ("" when none is configured). With
vault.enabled it exists only when a key file is needed (ssh publication or
GHSA).
*/}}
{{- define "advisoryhub.filesSecretName" -}}
{{- if .Values.secrets.files.existingSecret -}}
{{- .Values.secrets.files.existingSecret -}}
{{- else if or .Values.secrets.files.create (and .Values.vault.enabled (or (eq .Values.pubRepo.auth "ssh") .Values.ghsa.enabled)) -}}
{{- printf "%s-keys" (include "advisoryhub.fullname" .) -}}
{{- end -}}
{{- end }}

{{/*
Every non-secret environment variable, as a YAML map of string values.
Single source of truth: configmap.yaml renders it into data; job-migrate.yaml
inlines it (pre-install hooks run before the release ConfigMap exists).
Keys whose value would be empty are omitted so config/settings/base.py
defaults apply. Integers go through int64: Helm reads a number from a values
file as a float64, which quote prints in scientific notation from 1e6 on (a
GitHub App id 1234567 became "1.234567e+06"), and django-environ's int cast
rejects that at settings load, crash-looping every pod.
*/}}
{{- define "advisoryhub.envMap" -}}
{{- $hosts := include "advisoryhub.hosts" . | splitList "\n" | compact -}}
{{- $primary := include "advisoryhub.primaryHost" . -}}
{{- $filesSecret := include "advisoryhub.filesSecretName" . -}}
DJANGO_SETTINGS_MODULE: "config.settings.prod"
DJANGO_TIME_ZONE: {{ .Values.django.timeZone | quote }}
{{- if $hosts }}
{{- /* Plus the web Service's in-cluster names, sent as Host by a Prometheus
scraping a static target on the Service (<svc>.<ns>:8000); the fully qualified
one only on the default cluster.local domain. Only when the list is restricted:
without hosts the app allows every host already. */}}
{{- $svc := printf "%s-web" (include "advisoryhub.fullname" .) }}
{{- $ns := .Release.Namespace }}
{{- $svcHosts := list $svc (printf "%s.%s" $svc $ns) (printf "%s.%s.svc" $svc $ns) (printf "%s.%s.svc.cluster.local" $svc $ns) }}
DJANGO_ALLOWED_HOSTS: {{ concat $hosts $svcHosts | uniq | join "," | quote }}
{{- end }}
USE_X_FORWARDED_PROTO: {{ ternary "True" "False" .Values.django.useXForwardedProto | quote }}
TRUSTED_PROXY_COUNT: {{ .Values.django.trustedProxyCount | int64 | quote }}
{{- $origins := .Values.django.csrfTrustedOrigins -}}
{{- if not $origins }}
{{- $origins = list }}
{{- range $hosts }}
{{- $origins = append $origins (printf "https://%s" .) }}
{{- end }}
{{- end }}
{{- if $origins }}
CSRF_TRUSTED_ORIGINS: {{ join "," $origins | quote }}
{{- end }}
{{- $baseUrl := .Values.django.baseUrl }}
{{- if and (not $baseUrl) $primary }}
{{- $baseUrl = printf "https://%s" $primary }}
{{- end }}
{{- if $baseUrl }}
ADVISORYHUB_BASE_URL: {{ $baseUrl | quote }}
{{- end }}
{{- /* Unlike the rest of the map, "" is rendered here: it removes the footer
links. Only an unset (null) value falls back to the app's default. */}}
{{- if not (kindIs "invalid" .Values.django.repoUrl) }}
ADVISORYHUB_REPO_URL: {{ .Values.django.repoUrl | quote }}
{{- end }}
{{- if not (kindIs "invalid" .Values.django.discussionsUrl) }}
ADVISORYHUB_DISCUSSIONS_URL: {{ .Values.django.discussionsUrl | quote }}
{{- end }}
LOG_FORMAT: "json"
LOG_LEVEL: {{ .Values.django.logLevel | quote }}
EMAIL_BACKEND: {{ .Values.email.backend | quote }}
DEFAULT_FROM_EMAIL: {{ .Values.email.defaultFrom | quote }}
{{- if .Values.email.host }}
EMAIL_HOST: {{ .Values.email.host | quote }}
EMAIL_PORT: {{ .Values.email.port | int64 | quote }}
EMAIL_USE_TLS: {{ ternary "True" "False" .Values.email.useTls | quote }}
EMAIL_USE_SSL: {{ ternary "True" "False" .Values.email.useSsl | quote }}
EMAIL_TIMEOUT: {{ .Values.email.timeout | int64 | quote }}
{{- end }}
{{- with .Values.oidc }}
{{- if .clientId }}
OIDC_RP_CLIENT_ID: {{ .clientId | quote }}
{{- end }}
{{- with include "advisoryhub.oidc.endpoint" (dict "ctx" $ "key" "authorizationEndpoint" "path" "auth" "public" true) }}
OIDC_OP_AUTHORIZATION_ENDPOINT: {{ . | quote }}
{{- end }}
{{- with include "advisoryhub.oidc.endpoint" (dict "ctx" $ "key" "tokenEndpoint" "path" "token") }}
OIDC_OP_TOKEN_ENDPOINT: {{ . | quote }}
{{- end }}
{{- with include "advisoryhub.oidc.endpoint" (dict "ctx" $ "key" "userEndpoint" "path" "userinfo") }}
OIDC_OP_USER_ENDPOINT: {{ . | quote }}
{{- end }}
{{- with include "advisoryhub.oidc.endpoint" (dict "ctx" $ "key" "jwksEndpoint" "path" "certs") }}
OIDC_OP_JWKS_ENDPOINT: {{ . | quote }}
{{- end }}
{{- with include "advisoryhub.oidc.endpoint" (dict "ctx" $ "key" "logoutEndpoint" "path" "logout" "public" true) }}
OIDC_OP_LOGOUT_ENDPOINT: {{ . | quote }}
{{- end }}
OIDC_RP_SIGN_ALGO: {{ .signAlgo | quote }}
OIDC_GROUP_CLAIM: {{ .groupClaim | quote }}
OIDC_ADMIN_GROUP: {{ .adminGroup | quote }}
OIDC_REQUIRE_EMAIL_VERIFIED: {{ ternary "True" "False" .requireEmailVerified | quote }}
OIDC_TRUST_EMAIL: {{ ternary "True" "False" .trustEmail | quote }}
OIDC_USE_PKCE: {{ ternary "True" "False" .usePkce | quote }}
OIDC_VERIFY_SSL: {{ ternary "True" "False" .verifySsl | quote }}
STEP_UP_REQUIRED: {{ ternary "True" "False" .stepUp.required | quote }}
STEP_UP_MAX_AGE_SECONDS: {{ .stepUp.maxAgeSeconds | int64 | quote }}
{{- end }}
CSP_REPORT_ONLY: {{ ternary "True" "False" .Values.csp.reportOnly | quote }}
{{- with .Values.csp.reportUri }}
CSP_REPORT_URI: {{ . | quote }}
{{- end }}
READYZ_INCLUDE_BROKER: {{ ternary "True" "False" .Values.readyz.includeBroker | quote }}
READYZ_INCLUDE_PUB_REPO: {{ ternary "True" "False" .Values.readyz.includePubRepo | quote }}
{{- with .Values.pubRepo }}
{{- if .url }}
PUB_REPO_URL: {{ .url | quote }}
{{- end }}
PUB_REPO_BRANCH: {{ .branch | quote }}
PUB_REPO_AUTH: {{ .auth | quote }}
PUB_COMMIT_AUTHOR_NAME: {{ .commitAuthorName | quote }}
PUB_COMMIT_AUTHOR_EMAIL: {{ .commitAuthorEmail | quote }}
PUB_OSV_PATH_TEMPLATE: {{ .osvPathTemplate | quote }}
PUB_CSAF_PATH_TEMPLATE: {{ .csafPathTemplate | quote }}
PUB_CVE_PATH_TEMPLATE: {{ .cvePathTemplate | quote }}
{{- if .cveAssignerOrgId }}
PUB_CVE_ASSIGNER_ORG_ID: {{ .cveAssignerOrgId | quote }}
{{- end }}
PUB_CVE_ASSIGNER_SHORT_NAME: {{ .cveAssignerShortName | quote }}
{{- end }}
{{- if and (eq .Values.pubRepo.auth "ssh") $filesSecret }}
PUB_REPO_SSH_KEY_PATH: {{ printf "%s/pub-repo-ssh-key" .Values.secrets.files.mountPath | quote }}
{{- end }}
GHSA_FEATURE_ENABLED: {{ ternary "True" "False" .Values.ghsa.enabled | quote }}
{{- if .Values.ghsa.enabled }}
GITHUB_APP_ID: {{ .Values.ghsa.appId | int64 | quote }}
GITHUB_APP_API_BASE_URL: {{ .Values.ghsa.apiBaseUrl | quote }}
GHSA_AUTO_PUBLISH_ENABLED: {{ ternary "True" "False" .Values.ghsa.autoPublish | quote }}
GHSA_SYNC_INTERVAL_HOURS: {{ .Values.ghsa.syncIntervalHours | int64 | quote }}
GHSA_DISCOVERY_INTERVAL_HOURS: {{ .Values.ghsa.discoveryIntervalHours | int64 | quote }}
{{- if $filesSecret }}
GITHUB_APP_PRIVATE_KEY_PATH: {{ printf "%s/github-app-private-key" .Values.secrets.files.mountPath | quote }}
{{- end }}
{{- end }}
PMI_API_BASE_URL: {{ .Values.pmi.apiBaseUrl | quote }}
PMI_SYNC_INTERVAL_HOURS: {{ .Values.pmi.syncIntervalHours | int64 | quote }}
PMI_ROSTER_SYNC_ENABLED: {{ ternary "True" "False" .Values.rosterSync.enabled | quote }}
{{- if .Values.rosterSync.enabled }}
PMI_ROSTER_SYNC_INTERVAL_HOURS: {{ .Values.rosterSync.intervalHours | int64 | quote }}
ECLIPSE_API_BASE_URL: {{ .Values.rosterSync.eclipseApiBaseUrl | quote }}
ECLIPSE_API_TOKEN_URL: {{ .Values.rosterSync.tokenUrl | quote }}
{{- if .Values.rosterSync.scope }}
ECLIPSE_API_SCOPE: {{ .Values.rosterSync.scope | quote }}
{{- end }}
{{- end }}
SIMILARITY_CHECK_ENABLED: {{ ternary "True" "False" .Values.similarity.enabled | quote }}
{{- if .Values.similarity.enabled }}
SIMILARITY_LLM_PROVIDER: {{ .Values.similarity.provider | quote }}
SIMILARITY_LLM_MODEL: {{ .Values.similarity.model | quote }}
{{- if .Values.similarity.baseUrl }}
SIMILARITY_LLM_BASE_URL: {{ .Values.similarity.baseUrl | quote }}
{{- end }}
SIMILARITY_LLM_TIMEOUT: {{ .Values.similarity.timeout | int64 | quote }}
SIMILARITY_CANDIDATE_LIMIT: {{ .Values.similarity.candidateLimit | int64 | quote }}
SIMILARITY_MIN_CONFIDENCE: {{ .Values.similarity.minConfidence | int64 | quote }}
{{- end }}
{{- /* The reapers run whether or not their feature is enabled. */}}
{{- with .Values.reaper }}
PUB_TASK_STALE_RUNNING_AFTER_SECONDS: {{ .publication.runningAfterSeconds | int64 | quote }}
PUB_TASK_STALE_QUEUED_AFTER_SECONDS: {{ .publication.queuedAfterSeconds | int64 | quote }}
GHSA_CVE_PUSH_STALE_RUNNING_AFTER_SECONDS: {{ .ghsaCvePush.runningAfterSeconds | int64 | quote }}
GHSA_CVE_PUSH_STALE_QUEUED_AFTER_SECONDS: {{ .ghsaCvePush.queuedAfterSeconds | int64 | quote }}
SIMILARITY_CHECK_STALE_RUNNING_AFTER_SECONDS: {{ .similarityCheck.runningAfterSeconds | int64 | quote }}
SIMILARITY_CHECK_STALE_QUEUED_AFTER_SECONDS: {{ .similarityCheck.queuedAfterSeconds | int64 | quote }}
{{- end }}
INTAKE_DISABLED: {{ ternary "True" "False" .Values.intake.disabled | quote }}
INTAKE_REPORT_RETENTION_DAYS: {{ .Values.intake.retentionDays | int64 | quote }}
RATELIMIT_ENABLE: {{ ternary "True" "False" .Values.ratelimit.enabled | quote }}
RATELIMIT_INTAKE_ANON: {{ .Values.intake.ratelimitAnon | quote }}
RATELIMIT_INTAKE_USER: {{ .Values.intake.ratelimitUser | quote }}
AUDIT_ACCESS_LOG_RETENTION_DAYS: {{ .Values.audit.accessLogRetentionDays | int64 | quote }}
AUDIT_ACCESS_LOG_RETENTION_ENABLED: {{ ternary "True" "False" .Values.audit.accessLogRetentionEnabled | quote }}
{{- if .Values.sentry.environment }}
SENTRY_ENVIRONMENT: {{ .Values.sentry.environment | quote }}
SENTRY_TRACES_SAMPLE_RATE: {{ .Values.sentry.tracesSampleRate | quote }}
{{- end }}
{{- end }}

{{/*
Bundled subcharts (the official valkey chart, cloudpirates postgres / keycloak).
Names mirror the subcharts' name / fullname / selectorLabels helpers (the same
scheme in both families) so the URLs and NetworkPolicies reach their Services
and pods. .Values.<chart> carries the subchart's defaults coalesced with our
overrides. Pass (dict "ctx" $ "chart" "valkey").
*/}}
{{- define "advisoryhub.sub.name" -}}
{{- $v := index .ctx.Values .chart -}}
{{- default .chart $v.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end }}

{{- define "advisoryhub.sub.fullname" -}}
{{- $v := index .ctx.Values .chart -}}
{{- if $v.fullnameOverride -}}
{{- $v.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := include "advisoryhub.sub.name" . -}}
{{- if contains $name .ctx.Release.Name -}}
{{- .ctx.Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .ctx.Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end }}

{{/* In-cluster DNS name of the subchart's Service — in the release namespace
(advisoryhub.validate refuses a namespace override). */}}
{{- define "advisoryhub.sub.host" -}}
{{- $v := index .ctx.Values .chart -}}
{{- printf "%s.%s.svc" (include "advisoryhub.sub.fullname" .) .ctx.Release.Namespace -}}
{{- with $v.clusterDomain }}.{{ . }}{{ end -}}
{{- end }}

{{/* Labels selecting the subchart's pods (NetworkPolicies). */}}
{{- define "advisoryhub.sub.selector" -}}
app.kubernetes.io/name: {{ include "advisoryhub.sub.name" . }}
app.kubernetes.io/instance: {{ .ctx.Release.Name }}
{{- end }}

{{/* Container port of the subchart's pods (what NetworkPolicies match): the
cloudpirates charts' service.targetPort / httpTargetPort; the valkey chart
listens on its service.port. */}}
{{- define "advisoryhub.sub.targetPort" -}}
{{- $v := index .ctx.Values .chart -}}
{{- $v.service.targetPort | default $v.service.httpTargetPort | default $v.service.port -}}
{{- end }}

{{- define "advisoryhub.valkey.host" -}}
{{- include "advisoryhub.sub.host" (dict "ctx" . "chart" "valkey") -}}
{{- end }}

{{/* Service port (what the URLs dial). */}}
{{- define "advisoryhub.valkey.port" -}}
{{- .Values.valkey.service.port | default 6379 -}}
{{- end }}

{{/* Secret holding the password of the `default` ACL user the app connects
as: valkey.auth.usersExistingSecret. Templated here in this chart's context,
by the subchart in its own: only .Release.* gives the same name on both sides
(an include of either chart's helpers does not). */}}
{{- define "advisoryhub.valkey.secretName" -}}
{{- tpl (toString .Values.valkey.auth.usersExistingSecret) . -}}
{{- end }}

{{/* Its key: aclUsers.default.passwordKey, else the user name (the
subchart's rule). */}}
{{- define "advisoryhub.valkey.passwordKey" -}}
{{- dig "default" "passwordKey" "" (.Values.valkey.auth.aclUsers | default dict) | default "default" -}}
{{- end }}

{{/* The password Secret this chart generates (templates/valkey-password-secret.yaml)
— valkey.auth.usersExistingSecret's default. */}}
{{- define "advisoryhub.valkey.generatedSecretName" -}}
{{- printf "%s-valkey-password" .Release.Name -}}
{{- end }}

{{- define "advisoryhub.postgres.host" -}}
{{- include "advisoryhub.sub.host" (dict "ctx" . "chart" "postgres") -}}
{{- end }}

{{- define "advisoryhub.postgres.port" -}}
{{- .Values.postgres.service.port | default 5432 -}}
{{- end }}

{{/*
"true" when the migrate Job must be a plain resource created with the release
rather than a pre-install/pre-upgrade hook: the release itself creates what the
Job needs to start, which does not exist before Helm applies the release — the
bundled PostgreSQL (postgres.enabled) or the env Secret written by the Vault
Secrets Operator (vault.enabled). As a hook, the Job would wait for them while
Helm waits for the hook before creating them: a deadlock. Always so on install
with either enabled; on upgrade only when the dependency is not there yet (it
was just enabled), seen through `lookup`. For Vault that is an env Secret this
release's VaultStaticSecret has not synced yet from the desired source and
keys (advisoryhub.vault.envSynced, the hash in advisoryhub.vault.syncMarker):
absent, still the one VSO is to take over (vault.adoptExistingSecrets), or
synced from another Vault source or key set — as a hook, the Job would migrate
with that Secret's stale DATABASE_URL before VSO even sees the release.
`helm template` renders every revision as an install: applying its output is
not supported (chart README, Upgrades & rollback — a plain Job's pod template
is immutable).
*/}}
{{- define "advisoryhub.migrate.withRelease" -}}
{{- $with := false -}}
{{- if .Release.IsInstall -}}
{{- $with = or .Values.postgres.enabled .Values.vault.enabled -}}
{{- else -}}
{{- if and .Values.vault.enabled (not (include "advisoryhub.vault.envSynced" .)) -}}
{{- $with = true -}}
{{- end -}}
{{- if and .Values.postgres.enabled (not (lookup "apps/v1" "StatefulSet" .Release.Namespace (include "advisoryhub.sub.fullname" (dict "ctx" . "chart" "postgres")))) -}}
{{- $with = true -}}
{{- end -}}
{{- end -}}
{{- if $with }}true{{ end -}}
{{- end }}

{{/*
Name of the migrate Job. As a hook, <fullname>-migrate: before-hook-creation
replaces the previous run. Created with the release (advisoryhub.migrate.withRelease),
suffixed with the release revision: a Job's pod template is immutable and a
finished Job never runs again, so a retried install/upgrade (e.g. after the
Job hit its deadline waiting for a Secret VSO had not synced yet) must get a
fresh Job, not the failed one back. Helm deletes the previous revision's Job
with the resources the new revision no longer renders. At most 63 characters.
*/}}
{{- define "advisoryhub.migrate.jobName" -}}
{{- $base := printf "%s-migrate" (include "advisoryhub.fullname" .) -}}
{{- if include "advisoryhub.migrate.withRelease" . -}}
{{- printf "%s-%d" ($base | trunc 56 | trimSuffix "-") (int .Release.Revision) -}}
{{- else -}}
{{- $base | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end }}

{{/* Env vars the bundled Valkey provides to web/worker/beat (JSON list). */}}
{{- define "advisoryhub.valkey.urlKeys" -}}
{{- list "CELERY_BROKER_URL" "CELERY_RESULT_BACKEND" "CACHE_URL" | toJson -}}
{{- end }}

{{/* Secret holding the app role (the subchart's customUser) credentials. */}}
{{- define "advisoryhub.postgres.userSecretName" -}}
{{- if .Values.postgres.customUser.existingSecret -}}
{{- tpl .Values.postgres.customUser.existingSecret . -}}
{{- else -}}
{{- printf "%s-custom-user-credentials" (include "advisoryhub.sub.fullname" (dict "ctx" . "chart" "postgres")) -}}
{{- end -}}
{{- end }}

{{/*
OIDC client secret generated for the bundled Keycloak. Keycloak reads it
through keycloak.extraEnvVars, whose default names the same Secret from the
subchart side ('{{ include "keycloak.fullname" . }}-oidc-client').
*/}}
{{- define "advisoryhub.keycloak.clientSecretName" -}}
{{- printf "%s-oidc-client" (include "advisoryhub.sub.fullname" (dict "ctx" . "chart" "keycloak")) -}}
{{- end }}

{{/*
Bundled Prometheus server: names mirror the subchart's prometheus.server.fullname
(release-name aware, server.fullnameOverride wins) and its default labels.
*/}}
{{- define "advisoryhub.prometheus.serverFullname" -}}
{{- $s := .Values.prometheus.server -}}
{{- if $s.fullnameOverride -}}
{{- $s.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default "prometheus" .Values.prometheus.nameOverride -}}
{{- $server := default "server" $s.name -}}
{{- if contains $name .Release.Name -}}
{{- printf "%s-%s" .Release.Name $server | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s-%s" .Release.Name $name $server | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end }}

{{/* In-cluster URL of the bundled Prometheus (the bundled Grafana's datasource). */}}
{{- define "advisoryhub.prometheus.url" -}}
{{- $svc := .Values.prometheus.server.service | default dict -}}
{{- printf "http://%s.%s.svc:%v" (include "advisoryhub.prometheus.serverFullname" .) .Release.Namespace ($svc.servicePort | default 80) -}}
{{- end }}

{{/*
Peers allowed to scrape the app's metrics (NetworkPolicies):
networkPolicy.monitoringPeers, plus the bundled Prometheus server's pods.
*/}}
{{- define "advisoryhub.networkPolicy.monitoringPeers" -}}
{{- $peers := .Values.networkPolicy.monitoringPeers | default list -}}
{{- if .Values.prometheus.enabled -}}
{{- $bundled := dict "podSelector" (dict "matchLabels" (dict "app.kubernetes.io/name" (default "prometheus" .Values.prometheus.nameOverride) "app.kubernetes.io/instance" .Release.Name "app.kubernetes.io/component" (default "server" .Values.prometheus.server.name))) -}}
{{- $peers = append $peers $bundled -}}
{{- end -}}
{{- toYaml $peers -}}
{{- end }}

{{/*
One OIDC endpoint: oidc.<key> when set, else — with the bundled Keycloak —
derived from realm oidc.keycloakRealm: browser-facing endpoints (public) from
keycloak.keycloak.hostname (the issuer), server-to-server ones from the
in-cluster Service (Keycloak resolves its backchannel URLs dynamically).
Pass (dict "ctx" $ "key" "tokenEndpoint" "path" "token" ["public" true]).
*/}}
{{- define "advisoryhub.oidc.endpoint" -}}
{{- $set := index .ctx.Values.oidc .key -}}
{{- if $set -}}
{{- $set -}}
{{- else if .ctx.Values.keycloak.enabled -}}
{{- $kc := .ctx.Values.keycloak -}}
{{- $base := "" -}}
{{- if .public -}}
{{- $base = tpl (toString $kc.keycloak.hostname) .ctx | trimSuffix "/" -}}
{{- else -}}
{{- $rel := trimSuffix "/" (toString (default "/" $kc.keycloak.httpRelativePath)) -}}
{{- $base = printf "http://%s:%v%s" (include "advisoryhub.sub.host" (dict "ctx" .ctx "chart" "keycloak")) ($kc.service.httpPort | default 8080) $rel -}}
{{- end -}}
{{- printf "%s/realms/%s/protocol/openid-connect/%s" $base .ctx.Values.oidc.keycloakRealm .path -}}
{{- end -}}
{{- end }}

{{/*
Render-time guards: refuse settings the app cannot work with. Included once,
from configmap.yaml.
*/}}
{{- define "advisoryhub.validate" -}}
{{- /* The bundled services run in the release namespace: the app reads their
Secrets there (secretKeyRef — a Secret cannot be referenced across
namespaces), and the NetworkPolicies select their pods there. */ -}}
{{- range $chart, $key := dict "postgres" "namespaceOverride" "keycloak" "namespaceOverride" "grafana" "namespaceOverride" "prometheus" "forceNamespace" -}}
{{- $v := index $.Values $chart -}}
{{- $override := index $v $key -}}
{{- if and $v.enabled $override (ne (toString $override) $.Release.Namespace) -}}
{{- fail (printf "%s.%s (%s) is not supported: the bundled %s runs in the release namespace (%s), where the app reads its Secret and the NetworkPolicies select its pods" $chart $key $override $chart $.Release.Namespace) -}}
{{- end -}}
{{- end -}}
{{- /* The app refuses to boot with both (config/settings/_guards.py,
INV-OIDC-6): fail the render rather than crash-loop the migrate Job and pods. */ -}}
{{- if and .Values.oidc.trustEmail .Values.oidc.requireEmailVerified -}}
{{- fail "oidc.trustEmail and oidc.requireEmailVerified cannot both be true: trustEmail trusts every email the provider sends, requireEmailVerified distrusts even one without email_verified, and the app refuses to boot with both (INV-OIDC-6)" -}}
{{- end -}}
{{- if .Values.valkey.enabled -}}
{{- with .Values.valkey -}}
{{- /* Valkey's own default is noeviction; a later directive overrides an
earlier one, so every maxmemory-policy line of extraConfig must say so. */ -}}
{{- range regexFindAll "(?mi)^[ \\t]*maxmemory-policy[ \\t]+\\S+" (toString .extraConfig) -1 -}}
{{- $policy := regexReplaceAll "(?i)^[ \\t]*maxmemory-policy[ \\t]+" . "" | trimAll "\"'" | lower -}}
{{- if ne $policy "noeviction" -}}
{{- fail (printf "valkey.extraConfig sets maxmemory-policy %s: it must be noeviction — an eviction would silently drop Celery broker messages and rate-limit/maintenance keys (architecture.md §6.1)" $policy) -}}
{{- end -}}
{{- end -}}
{{- /* Overriding extraConfig replaces the chart's default lines: without
maxmemory (or with 0, no limit) a full Valkey is OOM-killed instead of
rejecting writes. */ -}}
{{- $maxmemory := regexFindAll "(?mi)^[ \\t]*maxmemory[ \\t]+\\S+" (toString .extraConfig) -1 -}}
{{- if not $maxmemory -}}
{{- fail "valkey.extraConfig must set maxmemory below the container memory limit (the chart's default: maxmemory 256mb): overriding extraConfig replaces its default lines, and without maxmemory a full Valkey is OOM-killed instead of rejecting writes" -}}
{{- end -}}
{{- if regexMatch "^0[a-z]*$" (regexReplaceAll "(?i)^[ \\t]*maxmemory[ \\t]+" (last $maxmemory) "" | trimAll "\"'" | lower) -}}
{{- fail "valkey.extraConfig sets maxmemory 0 (no limit): set it below the container memory limit, so that a full Valkey rejects writes instead of being OOM-killed" -}}
{{- end -}}
{{- if not .auth.enabled -}}
{{- fail "valkey.auth.enabled must be true: without AUTH any pod that can reach the broker can read and inject Celery tasks" -}}
{{- end -}}
{{- /* nopass lets a user in without a password: AUTH off in effect. */ -}}
{{- range $user, $acl := (.auth.aclUsers | default dict) -}}
{{- if regexMatch "(?i)(^|\\s)nopass(\\s|$)" (toString (dig "permissions" "" ($acl | default dict))) -}}
{{- fail (printf "valkey.auth.aclUsers.%s.permissions grants nopass: that user would connect without a password, AUTH off in effect" $user) -}}
{{- end -}}
{{- end -}}
{{- if regexMatch "(?i)(^|\\s)nopass(\\s|$)" (toString .auth.aclConfig) -}}
{{- fail "valkey.auth.aclConfig grants nopass: that user would connect without a password, AUTH off in effect" -}}
{{- end -}}
{{- if not .auth.usersExistingSecret -}}
{{- fail (printf "valkey.auth.usersExistingSecret must name the Secret holding the default user's password, which the app reads too: leave its default (%s, generated by this chart), or name your own Secret" (include "advisoryhub.valkey.generatedSecretName" $)) -}}
{{- end -}}
{{- if or .replica.enabled .sentinel.enabled .haproxy.enabled -}}
{{- fail "valkey.replica, valkey.sentinel and valkey.haproxy are not supported: the app connects with plain redis:// URLs to one standalone endpoint — use valkey.enabled=false and an external Valkey for replication/Sentinel" -}}
{{- end -}}
{{- if .tls.enabled -}}
{{- fail "valkey.tls.enabled is not wired by this chart (rediss:// + client certificates) — use valkey.enabled=false and put rediss:// URLs in the env Secret" -}}
{{- end -}}
{{- /* redis_exporter's multi-target endpoint (/scrape?target=<any host>)
authenticates to the target it is given with the Valkey password: a pod able
to reach the exporter could have that password sent to a server it controls.
The NetworkPolicy admits only networkPolicy.monitoringPeers to it. */ -}}
{{- if and .metrics.enabled (not $.Values.networkPolicy.enabled) -}}
{{- fail "valkey.metrics.enabled needs networkPolicy.enabled: the exporter's /scrape?target= endpoint authenticates to any target with the Valkey password, so only networkPolicy.monitoringPeers may reach it" -}}
{{- end -}}
{{- /* The bundled Valkey's URLs are container env, which beats the env
Secret's envFrom. An env Secret still carrying them — a release that used an
external Valkey/Redis before the chart bundled one — would be switched
silently: tasks queued on the old broker stranded, an empty cache, the
maintenance flag lost. Refuse instead, judging the env Secret the pods will
get: with secrets.create, secrets.values (the live Secret is a hook rewritten
only after this render); with secrets.existingSecret, the key NAMES of the
live Secret through `lookup` (helm CLI; empty under `helm template`, which
is not supported for deploying). With vault.enabled the three keys are never copied from Vault
(advisoryhub.vault.envKeys), so there is nothing to check. */ -}}
{{- $envKeys := list -}}
{{- $source := "" -}}
{{- if $.Values.secrets.create -}}
{{- $envKeys = keys ($.Values.secrets.values | default dict) -}}
{{- $source = "secrets.values" -}}
{{- else if $.Values.secrets.existingSecret -}}
{{- with lookup "v1" "Secret" $.Release.Namespace $.Values.secrets.existingSecret -}}
{{- $envKeys = keys (.data | default dict) -}}
{{- end -}}
{{- $source = printf "Secret %s (secrets.existingSecret)" $.Values.secrets.existingSecret -}}
{{- end -}}
{{- range $k := include "advisoryhub.valkey.urlKeys" $ | fromJsonArray -}}
{{- if has $k $envKeys -}}
{{- fail (printf "valkey.enabled would override %s from %s with the bundled Valkey's: set valkey.enabled=false to keep your own Valkey/Redis, or remove CELERY_BROKER_URL, CELERY_RESULT_BACKEND and CACHE_URL from %s to switch to the bundled one" $k $source $source) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if .Values.postgres.enabled -}}
{{- with .Values.postgres -}}
{{- if not (or .customUser.name .customUser.existingSecret) -}}
{{- fail "postgres.customUser.name (or customUser.existingSecret) must be set: the app must connect as a non-superuser role owning its database — a superuser is never subject to row-level security (INV-CONF-2)" -}}
{{- end -}}
{{- if .replication.enabled -}}
{{- fail "postgres.replication is not supported: the bundled PostgreSQL is a single dev/eval instance — use postgres.enabled=false and an external PostgreSQL" -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if .Values.keycloak.enabled -}}
{{- with .Values.keycloak -}}
{{- if not .keycloak.hostname -}}
{{- fail "keycloak.keycloak.hostname must be set to the bundled Keycloak's public URL as the browser reaches it (e.g. https://keycloak.example.org): it is the token issuer and the base of the derived authorization/logout endpoints" -}}
{{- end -}}
{{- if not (and .realm.import (or .realm.configFile .realm.existingSecret)) -}}
{{- fail "the bundled Keycloak needs its realm (re)imported at every start — set keycloak.realm.import: true and pass the realm JSON, e.g. --set-file keycloak.realm.configFile=dev/keycloak/realm.json (never shipped with the chart: it holds demo credentials)" -}}
{{- end -}}
{{- end -}}
{{- if not .Values.oidc.keycloakRealm -}}
{{- fail "oidc.keycloakRealm must name the bundled Keycloak's realm (the OIDC endpoints are derived from it)" -}}
{{- end -}}
{{- end -}}
{{- if and .Values.prometheus.enabled (not .Values.prometheus.server.configMapOverrideName) -}}
{{- fail "prometheus.server.configMapOverrideName must stay set: the bundled Prometheus' config (scrape jobs advisoryhub-web/-worker and the files/ alert rules) is the chart's own ConfigMap <release>-<configMapOverrideName>" -}}
{{- end -}}
{{- if .Values.vault.enabled -}}
{{- range $k := list "authPath" "role" "secretMount" "secretPath" -}}
{{- if not (index $.Values.vault $k) -}}
{{- fail (printf "vault.%s is required when vault.enabled is true" $k) -}}
{{- end -}}
{{- end -}}
{{- if or .Values.secrets.existingSecret .Values.secrets.create .Values.secrets.files.existingSecret .Values.secrets.files.create -}}
{{- fail "vault.enabled syncs the env and key-files Secrets from Vault — leave secrets.existingSecret / secrets.files.existingSecret empty and secrets.create / secrets.files.create false" -}}
{{- end -}}
{{- /* The kubelet only sees that the marker key exists: a Secret that carries
it without VSO having written it (a copy of a synced Secret, one left by a
deleted VaultStaticSecret) would let the migrate Job and the pods start on its
values before VSO syncs. */ -}}
{{- $envSecret := lookup "v1" "Secret" .Release.Namespace (include "advisoryhub.envSecretName" .) -}}
{{- if and (dig "data" (include "advisoryhub.vault.syncMarker" .) "" $envSecret) (not (include "advisoryhub.vault.envSynced" .)) -}}
{{- fail (printf "Secret %s carries the sync marker %s but was not written by this release's VaultStaticSecret %s (VSO owner labels missing, or for another owner): the migrate Job and the pods would start on its values before VSO syncs — back it up, then delete it (or wait for the garbage collector if its VaultStaticSecret was just deleted)" (include "advisoryhub.envSecretName" .) (include "advisoryhub.vault.syncMarker" .) (include "advisoryhub.vault.envVssName" .)) -}}
{{- end -}}
{{- if and .Values.valkey.enabled .Values.vault.valkeyPassword -}}
{{- $want := include "advisoryhub.vault.valkeySecretName" . -}}
{{- if ne (include "advisoryhub.valkey.secretName" .) $want -}}
{{- fail (printf "vault.valkeyPassword syncs the bundled Valkey's password from Vault (key VALKEY_PASSWORD) into Secret %s — set valkey.auth.usersExistingSecret: %q (or vault.valkeyPassword: false to keep the chart's generated password)" $want $want) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end }}

{{/*
Container env for the bundled Valkey (web, worker, beat — NOT the migrate
hook: at pre-install the password Secret does not exist yet, and
migrations need neither broker nor cache). The password stays in its Secret:
Kubernetes expands $(VALKEY_PASSWORD) at container start, so neither the
ConfigMap nor the pod spec carries it. Container env beats envFrom, so these
win over the same keys in the env Secret.
*/}}
{{- define "advisoryhub.valkeyEnv" -}}
{{- if .Values.valkey.enabled }}
{{- $base := printf "redis://:$(VALKEY_PASSWORD)@%s:%v" (include "advisoryhub.valkey.host" .) (include "advisoryhub.valkey.port" .) -}}
- name: VALKEY_PASSWORD
  valueFrom:
    secretKeyRef:
      name: {{ include "advisoryhub.valkey.secretName" . }}
      key: {{ include "advisoryhub.valkey.passwordKey" . }}
- name: CELERY_BROKER_URL
  value: {{ printf "%s/0" $base | quote }}
- name: CELERY_RESULT_BACKEND
  value: {{ printf "%s/1" $base | quote }}
- name: CACHE_URL
  value: {{ printf "%s/2" $base | quote }}
{{- end }}
{{- end }}

{{/*
Container env for the bundled PostgreSQL (web, worker, beat AND migrate —
on install the migrate Job is created alongside PostgreSQL). DATABASE_URL
connects as the subchart's customUser — a non-superuser role owning its
database, so FORCE ROW LEVEL SECURITY applies — reading user, password and
database from the same Secret keys the subchart uses, expanded by Kubernetes.
*/}}
{{- define "advisoryhub.postgresEnv" -}}
{{- if .Values.postgres.enabled }}
{{- $cu := .Values.postgres.customUser -}}
{{- $secret := include "advisoryhub.postgres.userSecretName" . -}}
- name: POSTGRES_APP_USER
  {{- if $cu.secretKeys.name }}
  valueFrom:
    secretKeyRef:
      name: {{ $secret }}
      key: {{ tpl $cu.secretKeys.name . | quote }}
  {{- else }}
  value: {{ tpl $cu.name . | quote }}
  {{- end }}
- name: POSTGRES_APP_PASSWORD
  valueFrom:
    secretKeyRef:
      name: {{ $secret }}
      key: {{ tpl $cu.secretKeys.password . | quote }}
- name: POSTGRES_APP_DB
  {{- if $cu.secretKeys.database }}
  valueFrom:
    secretKeyRef:
      name: {{ $secret }}
      key: {{ tpl $cu.secretKeys.database . | quote }}
  {{- else }}
  value: {{ tpl (default $cu.name $cu.database) . | quote }}
  {{- end }}
- name: DATABASE_URL
  value: {{ printf "postgres://$(POSTGRES_APP_USER):$(POSTGRES_APP_PASSWORD)@%s:%v/$(POSTGRES_APP_DB)" (include "advisoryhub.postgres.host" .) (include "advisoryhub.postgres.port" .) | quote }}
{{- end }}
{{- end }}

{{/*
Container env for the bundled Keycloak (web only — the OIDC client is the web
tier): the generated client secret, which wins over the env Secret's.
*/}}
{{- define "advisoryhub.keycloakEnv" -}}
{{- if .Values.keycloak.enabled }}
- name: OIDC_RP_CLIENT_SECRET
  valueFrom:
    secretKeyRef:
      name: {{ include "advisoryhub.keycloak.clientSecretName" . }}
      key: OIDC_RP_CLIENT_SECRET
{{- end }}
{{- end }}

{{/*
Egress rules for the app NetworkPolicies: networkPolicy.egress, plus — when
it is non-empty (Egress enforced) — a rule to each bundled subchart's pods,
so restricting egress never silently cuts the broker, database or bundled
Keycloak (OIDC backchannel) off.
*/}}
{{- define "advisoryhub.networkPolicy.egress" -}}
{{- with .Values.networkPolicy.egress -}}
{{ toYaml . }}
{{- end }}
{{- if .Values.networkPolicy.egress }}
{{- range $chart := list "valkey" "postgres" "keycloak" }}
{{- if (index $.Values $chart).enabled }}
{{- $sub := dict "ctx" $ "chart" $chart }}
- to:
    - podSelector:
        matchLabels:
          {{- include "advisoryhub.sub.selector" $sub | nindent 10 }}
  ports:
    - port: {{ include "advisoryhub.sub.targetPort" $sub }}
      protocol: TCP
{{- end }}
{{- end }}
{{- end }}
{{- end }}

{{/*
Vault Secrets Operator (vault.enabled). Vault keys keep the name of the
Secret key they land in: env-var names for the env Secret (copied verbatim,
an allowlist), PUB_REPO_SSH_KEY / GITHUB_APP_PRIVATE_KEY for the key files,
VALKEY_PASSWORD for the bundled Valkey.
*/}}
{{- define "advisoryhub.vault.authName" -}}
{{- printf "%s-vault-auth" (include "advisoryhub.fullname" .) -}}
{{- end }}

{{- define "advisoryhub.vault.valkeySecretName" -}}
{{- printf "%s-valkey-credentials" .Release.Name -}}
{{- end }}

{{/*
Key VSO adds to the env Secret on every sync (a transformation template, which
includes/excludes never filter). It tells the Secret VSO has written from the
desired source from any other: absent, left by secrets.create or an
existingSecret of the same name, or synced from a previous source. Its name
ends with a hash of that source — the Vault connection, mount and path, and
the env keys copied — because the kubelet can only check that a key exists:
after a change of source, the migrate Job and the pods wait for the key VSO
writes once it has synced the new one, instead of starting on the old
DATABASE_URL. Not a secret: envFrom exposes it as an env var, which the app
ignores.
*/}}
{{- define "advisoryhub.vault.syncMarker" -}}
{{- $v := .Values.vault -}}
{{- $source := printf "%s|%s|%s|%s" (toString $v.vaultConnectionRef) (toString $v.secretMount) (toString $v.secretPath) (include "advisoryhub.vault.envKeys" .) -}}
{{- printf "ADVISORYHUB_VAULT_SYNCED_%s" ($source | sha256sum | trunc 12) -}}
{{- end }}

{{- define "advisoryhub.vault.envVssName" -}}
{{- printf "%s-env" (include "advisoryhub.fullname" .) -}}
{{- end }}

{{/*
"true" when the env Secret carries the sync marker AND was written by this
release's env VaultStaticSecret: the owner labels VSO sets on every Secret it
writes (app.kubernetes.io/managed-by: hashicorp-vso and
secrets.hashicorp.com/vso-ownerRefUID: the VaultStaticSecret's UID, since VSO
0.4 at least) — the marker alone could be a copy. Seen through lookup (helm
CLI); empty under helm template.
*/}}
{{- define "advisoryhub.vault.envSynced" -}}
{{- $secret := lookup "v1" "Secret" .Release.Namespace (include "advisoryhub.envSecretName" .) -}}
{{- $vss := lookup "secrets.hashicorp.com/v1beta1" "VaultStaticSecret" .Release.Namespace (include "advisoryhub.vault.envVssName" .) -}}
{{- $uid := dig "metadata" "uid" "" $vss -}}
{{- if and $uid (dig "data" (include "advisoryhub.vault.syncMarker" .) "" $secret) (eq (dig "metadata" "labels" "app.kubernetes.io/managed-by" "" $secret) "hashicorp-vso") (eq (dig "metadata" "labels" "secrets.hashicorp.com/vso-ownerRefUID" "" $secret) $uid) -}}
true
{{- end -}}
{{- end }}

{{/*
With vault.enabled, no container starts before VSO has synced the env Secret:
on the values of a Secret VSO has not overwritten yet, the migrate Job would
migrate the old DATABASE_URL's database and the pods run on the old values.
The migrate Job and the web, worker and beat pods mount the sync marker alone
from the env Secret. A missing key fails the mount, which the kubelet retries:
no container of the pod starts — kubectl shows Init:0/1, or ContainerCreating
without init containers, with event FailedMount ("references non-existent
secret key") — until VSO has synced, and its containers then read the synced
Secret through envFrom. Volume and mount: include both in the same pod.
*/}}
{{- define "advisoryhub.vault.syncVolume" -}}
{{- if .Values.vault.enabled }}
- name: vault-sync
  secret:
    secretName: {{ include "advisoryhub.envSecretName" . }}
    items:
      - key: {{ include "advisoryhub.vault.syncMarker" . }}
        path: synced
{{- end }}
{{- end }}

{{- define "advisoryhub.vault.syncVolumeMount" -}}
{{- if .Values.vault.enabled }}
- name: vault-sync
  mountPath: /run/advisoryhub/vault-sync
  readOnly: true
{{- end }}
{{- end }}

{{/*
Env-var names copied from Vault into the env Secret (JSON list). The broker,
results and cache URLs only with valkey.enabled=false — even through
vault.extraEnvKeys: the bundled Valkey's URLs are container env, which a copy
in the env Secret could only contradict (see advisoryhub.validate).
*/}}
{{- define "advisoryhub.vault.envKeys" -}}
{{- $keys := list "DJANGO_SECRET_KEY" "DATABASE_URL" -}}
{{- if not .Values.valkey.enabled -}}
{{- $keys = concat $keys (include "advisoryhub.valkey.urlKeys" . | fromJsonArray) -}}
{{- end -}}
{{- $keys = concat $keys (list
    "OIDC_RP_CLIENT_ID" "OIDC_RP_CLIENT_SECRET"
    "EMAIL_HOST_USER" "EMAIL_HOST_PASSWORD"
    "PUB_REPO_TOKEN" "GITHUB_APP_WEBHOOK_SECRET"
    "ECLIPSE_API_CLIENT_ID" "ECLIPSE_API_CLIENT_SECRET"
    "SENTRY_DSN" "ALTCHA_HMAC_KEY" "PMI_API_TOKEN" "SIMILARITY_LLM_API_KEY") .Values.vault.extraEnvKeys | uniq -}}
{{- if .Values.valkey.enabled -}}
{{- range include "advisoryhub.valkey.urlKeys" . | fromJsonArray -}}
{{- $keys = without $keys . -}}
{{- end -}}
{{- end -}}
{{- toJson $keys -}}
{{- end }}

{{/*
rolloutRestartTargets for a VaultStaticSecret: the app Deployments listed in
.components (web/worker/beat). Pass (dict "ctx" $ "components" (list …)).
*/}}
{{- define "advisoryhub.vault.restartTargets" -}}
{{- $targets := list -}}
{{- range .components -}}
{{- $targets = append $targets (dict "kind" "Deployment" "name" (printf "%s-%s" (include "advisoryhub.fullname" $.ctx) .)) -}}
{{- end -}}
{{- toYaml $targets -}}
{{- end }}

{{/*
envFrom sources shared by every container: the release ConfigMap, the env
Secret (when configured) and any extraEnvFrom.
*/}}
{{- define "advisoryhub.envFrom" -}}
- configMapRef:
    name: {{ include "advisoryhub.fullname" . }}
{{- with include "advisoryhub.envSecretName" . }}
- secretRef:
    name: {{ . }}
{{- end }}
{{- with .Values.extraEnvFrom }}
{{ toYaml . }}
{{- end }}
{{- end }}

{{/*
Pod-level security context. null uid/gid/fsGroup are omitted so OpenShift's
restricted-v2 SCC can assign them; set them in values on vanilla Kubernetes.
*/}}
{{- define "advisoryhub.podSecurityContext" -}}
{{- $ctx := dict }}
{{- range $k, $v := .Values.podSecurityContext }}
{{- if ne $v nil }}
{{- $_ := set $ctx $k $v }}
{{- end }}
{{- end }}
{{- toYaml $ctx }}
{{- end }}

{{- define "advisoryhub.containerSecurityContext" -}}
{{- toYaml .Values.containerSecurityContext }}
{{- end }}

{{/*
Pod-template annotations that force a rollout when configuration changes.
The contents of an existingSecret are invisible at template time — operators
rotate those with `kubectl rollout restart` (or a reloader controller).
*/}}
{{- define "advisoryhub.checksumAnnotations" -}}
checksum/config: {{ include (print $.Template.BasePath "/configmap.yaml") . | sha256sum }}
{{- if .Values.secrets.create }}
checksum/secret-env: {{ include (print $.Template.BasePath "/secret-env.yaml") . | sha256sum }}
{{- end }}
{{- if .Values.secrets.files.create }}
checksum/secret-keys: {{ include (print $.Template.BasePath "/secret-keys.yaml") . | sha256sum }}
{{- end }}
{{- end }}

{{/*
Volumes/mounts for the key-files Secret and the optional pinned known_hosts.
Used by web (readyz pub-repo probe) and worker (publication pushes).
*/}}
{{- define "advisoryhub.keyVolumes" -}}
{{- with include "advisoryhub.filesSecretName" . }}
- name: advisory-keys
  secret:
    secretName: {{ . }}
    defaultMode: {{ $.Values.secrets.files.defaultMode | int }}
{{- end }}
{{- if .Values.pubRepo.knownHosts }}
- name: ssh-known-hosts
  configMap:
    name: {{ include "advisoryhub.fullname" . }}-known-hosts
{{- end }}
{{- end }}

{{- define "advisoryhub.keyVolumeMounts" -}}
{{- if include "advisoryhub.filesSecretName" . }}
- name: advisory-keys
  mountPath: {{ .Values.secrets.files.mountPath }}
  readOnly: true
{{- end }}
{{- if .Values.pubRepo.knownHosts }}
{{/* The system-wide path OpenSSH consults — no $HOME coupling, works with a
read-only root fs. */}}
- name: ssh-known-hosts
  mountPath: /etc/ssh/ssh_known_hosts
  subPath: ssh_known_hosts
  readOnly: true
{{- end }}
{{- end }}
