# Deploying on OKD / Kubernetes (Helm)

The repository ships a production Helm chart at
[`charts/advisoryhub/`](https://github.com/eclipse-csi/advisoryhub/tree/main/charts/advisoryhub). It deploys the three
application processes — web (gunicorn), Celery worker, Celery beat — from the
single published image, plus the migration hook, exposure, probes, and the
optional observability wiring. **It can deploy Valkey** (Celery broker,
results, cache — the official `valkey` chart, off by default, see
§2.1); a bundled PostgreSQL, Keycloak (OIDC provider), Prometheus and
Grafana exist for dev/eval only (§2.3, §2.4, §7).
In production PostgreSQL, the OIDC provider, SMTP and the publication Git
repository are external prerequisites (see the
[operations README §2](./README.md#2-prerequisites)), and secrets can be
synced from Vault by the Vault Secrets Operator (§2.2). A local minikube
deployment is in §9.

The chart targets **OKD/OpenShift first** (`restricted-v2` SCC compatible,
Route exposure) and runs unchanged on **vanilla Kubernetes** (Ingress
exposure, explicit UID/fsGroup). The chart's own
[README](https://github.com/eclipse-csi/advisoryhub/blob/main/charts/advisoryhub/README.md) documents every value; this page
is the end-to-end walkthrough.

---

## 1. Before you start

You need, reachable **from inside the cluster**:

- PostgreSQL (capture a `DATABASE_URL`) — unless you bundle one for
  dev/eval (`postgres.enabled`, §2.3);
- a Valkey/Redis with `--maxmemory-policy noeviction` (three logical DBs:
  broker `/0`, results `/1`, cache `/2`) — unless you bundle one
  (`valkey.enabled`, §2.1);
- an OIDC confidential client (id + secret, and the four OP endpoints);
- an SMTP relay;
- the publication repo's SSH deploy key (or an HTTPS token);
- a pull secret for `ghcr.io` if the image is private;
- to sync secrets from Vault (§2.2): the Vault Secrets Operator in the
  cluster, and a Vault Kubernetes auth role bound to a ServiceAccount of the
  namespace (`secrets-manager-sa` by default).

---

## 2. Create the Secrets

The chart consumes two Secrets (their names go into
`secrets.existingSecret` and `secrets.files.existingSecret`) — created by
you as below, or synced from Vault (§2.2). Nothing secret ever passes
through Helm values on either path.

```sh
oc new-project advisoryhub   # OKD; `kubectl create namespace advisoryhub` elsewhere

# 1. Environment secret — every key becomes an env var (envFrom).
kubectl -n advisoryhub create secret generic advisoryhub-env \
  --from-literal=DJANGO_SECRET_KEY="$(python3 -c 'import secrets;print(secrets.token_urlsafe(64))')" \
  --from-literal=DATABASE_URL='postgres://advisoryhub:…@postgres.example.org:5432/advisoryhub' \
  --from-literal=CELERY_BROKER_URL='rediss://:…@valkey.example.org:6379/0' \
  --from-literal=CELERY_RESULT_BACKEND='rediss://:…@valkey.example.org:6379/1' \
  --from-literal=CACHE_URL='rediss://:…@valkey.example.org:6379/2' \
  --from-literal=OIDC_RP_CLIENT_ID='advisoryhub' \
  --from-literal=OIDC_RP_CLIENT_SECRET='…' \
  --from-literal=EMAIL_HOST_USER='…' \
  --from-literal=EMAIL_HOST_PASSWORD='…'
  # The three Valkey URLs point at the external Valkey/Redis (the default).
  # With the bundled one (valkey.enabled, §2.1) leave them out: the chart
  # wires its own and refuses these.
  # Optional extras: PUB_REPO_TOKEN, GITHUB_APP_WEBHOOK_SECRET,
  # ECLIPSE_API_CLIENT_ID/_SECRET, SENTRY_DSN, ALTCHA_HMAC_KEY,
  # PMI_API_TOKEN, SIMILARITY_LLM_API_KEY

# 2. Key-files secret — mounted as files at /etc/advisoryhub/keys.
kubectl -n advisoryhub create secret generic advisoryhub-keys \
  --from-file=pub-repo-ssh-key=./advisoryhub-deploy-key \
  # --from-file=github-app-private-key=./github-app.pem   # only with ghsa.enabled

# 3. Image pull secret (private ghcr.io image).
kubectl -n advisoryhub create secret docker-registry ghcr-pull \
  --docker-server=ghcr.io --docker-username=<user> --docker-password=<PAT>
```

Any secret env var from [configuration.md](./configuration.md) goes in the
env Secret; a non-secret setting with a chart value belongs in values, and the
few without one (listed in the chart README) in `extraEnv`. A key set both in
the Secret and by the chart takes the Secret's value in the web, worker and
beat pods, but the chart's in the migrate Job, whose inlined env wins over its
`envFrom`; per-pod `extraEnv` values win over both.

Optional features follow the same split: e.g. LLM duplicate detection is
toggled by the chart's `similarity.*` values block (`enabled` / `provider` /
`model` / `baseUrl` — see
[integrations.md §5](./integrations.md#5-similarity-llm-provider-optional)),
while its `SIMILARITY_LLM_API_KEY` belongs in the env Secret, never in values.

### 2.1 Valkey: bundled or external

By default the broker, results and cache URLs come from the env Secret
(an external Valkey/Redis). With `valkey.enabled: true` the chart deploys
a single standalone Valkey from the
[official `valkey` chart](https://github.com/valkey-io/valkey-helm/tree/main/valkey)
of the Valkey project and wires
`CELERY_BROKER_URL` / `CELERY_RESULT_BACKEND` / `CACHE_URL` into web, worker
and beat itself — so they stay **out** of the env Secret (the chart's values
override them anyway). The app connects as Valkey's `default` ACL user. Its
password lives in the Secret named by `valkey.auth.usersExistingSecret`,
which Valkey reads too: by default `<release>-valkey-password` (key
`password`), which the chart generates and keeps across upgrades. The app
containers read it through a `secretKeyRef`, so it never appears in the
ConfigMap or the pod spec. To bring your own password, create a Secret
(URL-safe characters only — it is embedded in `redis://` URLs) and set
`valkey.auth.usersExistingSecret` and
`valkey.auth.aclUsers.default.passwordKey`.

The chart checks the values the app relies on and refuses to render
otherwise: `maxmemory-policy noeviction` (Valkey's default) and a non-zero
`maxmemory`, both in `valkey.extraConfig` — overriding it replaces both
lines, keep them; any other policy would silently drop broker messages —
AUTH on with no `nopass` ACL, a single standalone instance (no replication,
Sentinel or HAProxy), no TLS. These checks catch a wrong value, not a
deliberate bypass (a templated `extraConfig`, an `include`d file, `CONFIG
SET` at runtime). The bundled instance speaks plain `redis://`
inside the cluster; turn on `networkPolicy.enabled` so only the release's
pods can reach it. For TLS (`rediss://`) or HA, keep `valkey.enabled: false`
and put the three URLs of an external Valkey in the env Secret.

The bundled Valkey's URLs take precedence over the env Secret's, so the
chart refuses to render while the env Secret still holds `CELERY_BROKER_URL`,
`CELERY_RESULT_BACKEND` or `CACHE_URL` with the bundled Valkey on: it
checks `secrets.values` with `secrets.create`, and a `secrets.existingSecret`
only where `lookup` works (helm CLI). With `vault.enabled`, the three keys
are copied from Vault only when `valkey.enabled: false`. To switch to the
bundled Valkey instead, drain the old broker, then remove the three URLs
from the env Secret. Tasks still queued there are not moved, and the cache
(maintenance flag included) starts empty.

Every other `valkey.*` value goes to the subchart (resources, persistence,
`metrics.enabled` for its `redis_exporter`, …) — see the chart README. The
chart refuses `valkey.metrics.enabled` without `networkPolicy.enabled`: the
exporter's `/scrape?target=` endpoint authenticates to any target with the
Valkey password, so only `monitoringPeers` may reach it.

With Vault, the password can come from it instead (§2.2,
`vault.valkeyPassword`): rotated there, the pods restart on it. Valkey runs
under its own ServiceAccount, without a token (`valkey.serviceAccount.create`).

The chart is installed and upgraded with the helm CLI: applying the output
of `helm template` is not supported (chart README, *Upgrades & rollback*).

### 2.2 Secrets from Vault (Vault Secrets Operator)

Instead of `kubectl create secret`, let the
[Vault Secrets Operator](https://developer.hashicorp.com/vault/docs/platform/k8s/vso)
sync the secrets from the secrets manager — the pattern of the eclipse-csi
otterdog chart. Store them in one KV v2 entry, **under the name of what they
become**:

```sh
vault kv put csi/advisoryhub/prod \
  DJANGO_SECRET_KEY="$(python3 -c 'import secrets;print(secrets.token_urlsafe(64))')" \
  DATABASE_URL='postgres://advisoryhub:…@postgres.example.org:5432/advisoryhub?sslmode=verify-full' \
  OIDC_RP_CLIENT_ID=advisoryhub \
  OIDC_RP_CLIENT_SECRET='…' \
  EMAIL_HOST_USER='…' EMAIL_HOST_PASSWORD='…' \
  VALKEY_PASSWORD="$(python3 -c 'import secrets;print(secrets.token_hex(32))')" \
  PUB_REPO_SSH_KEY=@./advisoryhub-deploy-key
  # OIDC_RP_CLIENT_ID may live in the values instead (oidc.clientId).
  # VALKEY_PASSWORD: URL-safe characters only (embedded in redis:// URLs).
  # Depending on the features: PUB_REPO_TOKEN, GITHUB_APP_WEBHOOK_SECRET,
  # GITHUB_APP_PRIVATE_KEY=@./github-app.pem, ECLIPSE_API_CLIENT_ID/_SECRET,
  # SIMILARITY_LLM_API_KEY; optional: SENTRY_DSN, ALTCHA_HMAC_KEY, PMI_API_TOKEN
```

Which key is needed for which setting — and where each one lands — is the
table of the chart README's
[Secrets from Vault](https://github.com/eclipse-csi/advisoryhub/blob/main/charts/advisoryhub/README.md#secrets-from-vault-vault)
section. A key not in that list (or in `vault.extraEnvKeys`) is not copied;
the credentials of the dev/eval bundled components (PostgreSQL, Keycloak,
Grafana) are generated by the chart, not read from Vault.

On the Vault side, the platform provides a Kubernetes-auth role (`vault.role`
on `vault.authPath`) bound to the ServiceAccount `vault.serviceAccountName`
(default `secrets-manager-sa`) of the release namespace, with read access to
the entry — for KV v2, the `data/` path:

```hcl
path "csi/data/advisoryhub/prod" {
  capabilities = ["read"]
}
```

```yaml
vault:
  enabled: true
  authPath: auth/kubernetes-<instance>-<env>-<namespace>
  role: <instance>-<env>_<namespace>_role
  secretMount: csi
  secretPath: advisoryhub/prod
valkey:                    # with the bundled Valkey only
  enabled: true
  auth:
    usersExistingSecret: advisoryhub-valkey-credentials   # <release>-valkey-credentials
```

The chart renders a `VaultAuth` and three `VaultStaticSecret`s: the env
Secret (an allowlist of the env-var names, copied verbatim — an absent
optional key stays unset; more names via `vault.extraEnvKeys`), the
key-files Secret (`PUB_REPO_SSH_KEY` → `pub-repo-ssh-key` with ssh
publication, `GITHUB_APP_PRIVATE_KEY` → `github-app-private-key` with GHSA)
and the Valkey password. Each one excludes VSO's `_raw` key (the whole Vault
entry), and VSO restarts the consuming workloads when a value changes in
Vault (`vault.rolloutRestart`). Leave `secrets.existingSecret` /
`secrets.create` (and the `files.*` twins) unset — the chart refuses the
mix. Check the sync with
`kubectl get vaultstaticsecret -l app.kubernetes.io/instance=advisoryhub`.

Moving an existing release to Vault: VSO refuses to overwrite a Secret it
did not create and Helm does not manage — the `advisoryhub-env` Secret left
by `secrets.create` (a hook), or an `advisoryhub-env` / `advisoryhub-keys`
Secret you created as `existingSecret` — and the release keeps running on the
old one. Back it up, then delete it just before the upgrade: the upgrade
creates the migrate Job with the release, and it and the new pods wait for
the Secret VSO creates. Or set `vault.adoptExistingSecrets: true` to let VSO
take it over; the migrations of that upgrade then run on the old Secret, and
the pods need a `kubectl rollout restart` once VSO has synced (chart README,
*Secrets from Vault* — which also covers rolling back to `secrets.create`,
and the Valkey password, never taken over).

Changing the Vault source (`vault.secretMount`, `vault.secretPath`,
`vault.vaultConnectionRef`): the upgrade's migrations run as a hook, before
VSO has synced the new source. If the new source holds another
`DATABASE_URL`, wait for the sync
(`kubectl get vaultstaticsecret -l app.kubernetes.io/instance=advisoryhub`),
then run `helm upgrade` again to migrate that database.

### 2.3 PostgreSQL: external or bundled (dev/eval)

Production keeps PostgreSQL external (`DATABASE_URL`; harden it per
[running-in-production.md §7](./running-in-production.md#7-database-hardening-checklist)).
For dev/eval, `postgres.enabled: true` bundles the cloudpirates `postgres`
chart and wires `DATABASE_URL` into every container itself — connecting as
a **non-superuser role that owns its database** (`postgres.customUser`,
`advisoryhub` by default), so row-level security applies exactly as in
production. It is a single, unreplicated, unbacked-up instance: never
production data.

### 2.4 OIDC provider: external or bundled Keycloak (dev/eval)

Production uses an external identity provider — the provider-side
checklist is [integrations.md §1](./integrations.md#1-oidc-identity-provider)
and the chart-side contract (browser-facing vs in-cluster endpoints, SPN-form
groups, the `groups` scope) the chart README's *OIDC provider* section.
For dev/eval, `keycloak.enabled: true` bundles the cloudpirates `keycloak`
chart and wires it into the app: empty `oidc.*Endpoint` values are derived
from realm `oidc.realm` (authorization/logout from
`keycloak.keycloak.hostname`, the public URL; token/userinfo/JWKS from the
in-cluster Service), and the OIDC client secret is generated into a Secret
both Keycloak and the web pods read. Keycloak runs `start-dev` with an
ephemeral database and re-imports its realm at every start; the realm JSON
holds demo credentials, so it never ships with the chart — pass it on every
install/upgrade:

```sh
helm upgrade --install advisoryhub charts/advisoryhub -n advisoryhub -f my-values.yaml \
  --set keycloak.enabled=true \
  --set keycloak.keycloak.hostname=https://keycloak.example.org \
  --set-file keycloak.realm.configFile=dev/keycloak/realm.json
```

The chart refuses to render without the public URL or the realm. The dev
realm's client allows only `https://advisoryhub.localhost:9443` (redirect
URIs, web origins): for another host, pass a copy with that host instead.
The minikube deployment (§9) is the worked example.

---

## 3. Install on OKD

`values-okd.yaml`:

```yaml
route:
  enabled: true
  host: advisoryhub.apps.<cluster-domain>

secrets:
  existingSecret: advisoryhub-env
  files:
    existingSecret: advisoryhub-keys

imagePullSecrets:
  - name: ghcr-pull

oidc:
  authorizationEndpoint: https://idp.example.org/…/authorize
  tokenEndpoint: https://idp.example.org/…/token
  userEndpoint: https://idp.example.org/…/userinfo
  jwksEndpoint: https://idp.example.org/…/jwks

email:
  host: smtp.example.org

pubRepo:
  url: git@github.com:example/advisories.git
  cveAssignerOrgId: <EF CNA org UUID>
  knownHosts: |            # optional but recommended: ssh-keyscan github.com
    github.com ssh-ed25519 AAAA…
```

```sh
# From a checkout, vendor the subcharts first — the published OCI chart
# already contains them. `helm dependency build` needs the HTTP repositories
# (Valkey, Prometheus, Grafana) registered: dev/helm_repos.sh adds them.
bash dev/helm_repos.sh
helm dependency build charts/advisoryhub
helm install advisoryhub charts/advisoryhub -n advisoryhub -f values-okd.yaml
```

Notes for OKD:

- Leave `podSecurityContext.runAsUser/runAsGroup/fsGroup` at their `null`
  defaults — the `restricted-v2` SCC assigns them; the image runs as any
  non-root UID in group 0. The bundled Valkey does not adapt by itself: set
  its fixed UID/GID/fsGroup to `null` so the SCC assigns them
  (`valkey.podSecurityContext.runAsUser`, `.runAsGroup`, `.fsGroup` and
  `valkey.securityContext.runAsUser`, as in `ci/okd-values.yaml`).
- The Route uses **edge TLS** with `insecureEdgeTerminationPolicy: Redirect`
  and the router's default certificate (set `route.tls.certificate`/`key` for
  a custom one). The chart sets `USE_X_FORWARDED_PROTO=True`,
  `TRUSTED_PROXY_COUNT=1`, and derives `DJANGO_ALLOWED_HOSTS` /
  `CSRF_TRUSTED_ORIGINS` / `ADVISORYHUB_BASE_URL` from `route.host` — keep
  them coupled or POSTs will start failing CSRF with opaque 403s.
- A second Route pins the public `/metrics` path to an endpoint-less Service
  (503) — the in-cluster scrape targets are unaffected
  (`exposure.blockMetrics`).

## 4. Install on vanilla Kubernetes

Differences from §3 (full example in
[`charts/advisoryhub/ci/vanilla-values.yaml`](https://github.com/eclipse-csi/advisoryhub/blob/main/charts/advisoryhub/ci/vanilla-values.yaml)):

```yaml
ingress:
  enabled: true
  className: nginx
  hosts:
    - host: advisoryhub.example.org
      paths: [{ path: /, pathType: Prefix }]
  tls:
    - secretName: advisoryhub-tls
      hosts: [advisoryhub.example.org]

podSecurityContext:        # no SCC to assign these — set them explicitly
  runAsNonRoot: true
  runAsUser: 10001
  runAsGroup: 0
  fsGroup: 0               # makes the key-files Secret group-readable
  seccompProfile: { type: RuntimeDefault }
```

TLS-redirect at the edge is the ingress controller's job; the app's
`SECURE_SSL_REDIRECT` is the backstop.

---

## 5. What an install/upgrade does

1. **pre-install/pre-upgrade hook**: a Job runs
   `python manage.py migrate --noinput` (and, when `secrets.create` is used,
   the chart-managed Secret is hook-created first). It runs before any
   release resource exists, so with `serviceAccount.create` it gets its own
   hook ServiceAccount, `<fullname>-migrate` (same annotations, deleted once
   the Job succeeds), rather than the pods' one. Old pods keep serving
   while migrations run, so **migrations must stay backward-compatible one
   release back**; destructive schema changes need a two-release dance. The
   Job gets no Valkey URLs — at pre-install the bundled Valkey does not exist
   yet, and migrations need neither broker nor cache. When the release itself
   creates the database (`postgres.enabled`) or the env Secret
   (`vault.enabled`), neither exists at pre-install: the install (and an
   upgrade that enables either — for Vault, while no env Secret exists yet)
   creates the Job **with the release** instead (a plain resource), and it
   waits for the Secret VSO creates (the app pods wait for it too —
   `CreateContainerConfigError` meanwhile) and, when bundled, for PostgreSQL
   to accept connections. Web, worker and beat wait
   for the schema in their `wait-for-migrations` initContainer
   (`manage.py migrate --check`, each check bounded, given up after
   `migrate.activeDeadlineSeconds` + 5 min for the kubelet to retry), so beat
   cannot fire a task at an empty database; `helm install --wait` converges once the Job is done. (A
   post-install hook would deadlock under `--wait`, which only runs it once
   the pods are ready.)
2. Deployments roll: web (RollingUpdate, `maxUnavailable: 0`), worker
   (RollingUpdate, 120 s warm shutdown for in-flight publications), beat
   (singleton, Recreate). The bundled Valkey Deployment comes up alongside
   them on install; until it is ready, web stays out of rotation
   (`/readyz` probes the broker) and the worker retries the broker
   connection.
3. `helm test advisoryhub -n advisoryhub` curls `/healthz` through the web
   Service (the web NetworkPolicy admits the test pod).

**Pin the image by digest in production**: set `image.digest` to the digest
the release notes list (`ghcr.io/eclipse-csi/advisoryhub:X.Y.Z@sha256:…`,
cosign-signed — see the chart README's *Image* section for `cosign verify`).
The pods then run `…:X.Y.Z@sha256:…`: the digest is what is pulled, the tag
keeps the version readable. Local deployments leave it empty.

Verify:

```sh
kubectl -n advisoryhub get deploy,po -l app.kubernetes.io/instance=advisoryhub
curl -fsS https://advisoryhub.apps.<cluster-domain>/healthz
```

The migration logs are in
`kubectl -n advisoryhub logs --tail=100 -l app.kubernetes.io/instance=advisoryhub,app.kubernetes.io/component=migrate`
(`--tail`, as with a selector `kubectl logs` shows only the last 10 lines)
while the Job exists: Helm deletes the hook Job (`advisoryhub-migrate`), with
its logs, once it succeeds, and keeps a failed one until the next attempt;
the Job created with the release (bundled PostgreSQL or Vault,
`advisoryhub-migrate-<revision>`) stays until the next upgrade. It keeps
running after a `helm install` or `helm upgrade` that timed out: Helm refuses
to run the command again while it still has an active pod, since a second
Job would apply the same migrations concurrently — wait for it, or delete it
if it cannot finish.

First-run only: complete the
[production bootstrap](./installation.md#2-production-first-run-bootstrap) —
register the OIDC redirect URI (`https://<host>/oidc/callback/`), create the
admin group in the IdP, log in, create projects.

---

## 6. Probes, scaling, disruption

- **web** — liveness `GET /healthz`, readiness `GET /readyz` (DB + cache +
  broker by default: `readyz.includeBroker=true` matches the repo's
  recommendation but couples web readiness to Valkey — flip it if you'd
  rather degrade than drop out of rotation), startup probe with a 150 s
  budget. All probes send an explicit `Host:` header (kubelet probes use the
  pod IP, which `ALLOWED_HOSTS` would reject). Scale via `web.replicaCount`
  or `web.autoscaling`; a PDB keeps 1 available, and the replicas are
  soft-spread across nodes (`web.spreadAcrossNodes`, `ScheduleAnyway`;
  replace it with `web.topologySpreadConstraints`, e.g. for zones).
- **worker** — TCP probe on the metrics port; scale via
  `worker.replicaCount`/`autoscaling` (CPU is a weak proxy for queue depth —
  consider KEDA). `worker.tmpSizeLimit` (default 1Gi) bounds the emptyDir the
  publication clones land in.
- **beat** — exactly one replica, by template (not values). Don't fight it:
  two beats double-fire every periodic task.

## 7. Monitoring

With the prometheus-operator CRDs installed (kube-prometheus-stack, or OKD
user-workload monitoring):

```yaml
metrics:
  serviceMonitor:
    enabled: true
    labels: { release: kube-prometheus-stack }   # whatever your Prometheus selects on
  prometheusRule:
    enabled: true
  grafanaDashboards:
    enabled: true
    datasourceUid: prometheus
```

The ServiceMonitors pin the Prometheus `job` label to `advisoryhub-web` /
`advisoryhub-worker` — the bundled alert rules and dashboards (byte-copies of
[`dev/observability/`](https://github.com/eclipse-csi/advisoryhub/tree/main/dev/observability), sync-guarded in CI) select
on those names. On OKD, enable
[user-workload monitoring](https://docs.okd.io/latest/observability/monitoring/enabling-monitoring-for-user-defined-projects.html)
and drop the `labels`.

**Without the prometheus-operator.** Point your Prometheus at every pod, not at
the Service, with Kubernetes service discovery confined to the release
namespace — the jobs the bundled Prometheus runs (`<release>` stands for the
chart's full name, `advisoryhub` for a release named `advisoryhub`):

```yaml
scrape_configs:
  - job_name: advisoryhub-web            # the name the bundled rules and dashboards select
    metrics_path: /metrics
    kubernetes_sd_configs:
      - role: endpoints
        namespaces: { names: [<namespace>] }
    relabel_configs:
      - source_labels: [__meta_kubernetes_service_name, __meta_kubernetes_endpoint_port_name]
        regex: <release>-web;http
        action: keep
      - source_labels: [__meta_kubernetes_pod_name]
        target_label: pod
  - job_name: advisoryhub-worker         # needs metrics.enabled (the default)
    kubernetes_sd_configs:
      - role: endpoints
        namespaces: { names: [<namespace>] }
    relabel_configs:
      - source_labels: [__meta_kubernetes_service_name, __meta_kubernetes_endpoint_port_name]
        regex: <release>-worker-metrics;metrics
        action: keep
      - source_labels: [__meta_kubernetes_pod_name]
        target_label: pod
```

Its service account needs `list` and `watch` on the endpoints, services and
pods of the namespace (a RoleBinding to the built-in `view` ClusterRole grants
them, among others). Such a scrape sends `Host: <pod-ip>:8000`: web pods add
their own IP to `ALLOWED_HOSTS` (`POD_IP`, set by the chart), so it is accepted.

A `static_configs` target on the Service (`<release>-web.<namespace>:8000`)
needs no permission, and its `Host` is accepted too: the chart adds the web
Service's in-cluster names to `DJANGO_ALLOWED_HOSTS`. But the Service sends each
scrape to one pod, all under one `instance`: with more than one web replica
(`web.replicaCount` is 2) the series jump from pod to pod, counters seem to
reset, and `rate()`, the alert rules and the dashboards go wrong. Use it only
with a single web replica, and the same for the worker exporter
(`<release>-worker-metrics:9808`) with a single worker. With
`networkPolicy.enabled`, `networkPolicy.monitoringPeers` must select the
Prometheus pods either way.

**Bundled Prometheus & Grafana (dev/eval).** Without a cluster monitoring
stack, `prometheus.enabled` and `grafana.enabled` deploy a Prometheus server
(prometheus-community chart) and a Grafana (grafana-community chart) next to the
app. The chart renders the whole Prometheus config — jobs `advisoryhub-web` /
`advisoryhub-worker` and the bundled alert rules — with service discovery
confined to the release namespace (RoleBinding to the built-in `view`
ClusterRole), and Grafana's sidecars load the bundled dashboards and a
datasource for that Prometheus. They read ConfigMaps only, through a Role the
chart renders in place of the subchart's, which would also grant every Secret
of the namespace. Neither is covered by the chart's NetworkPolicies, and on
OKD their fixed UIDs must be set to `null` (chart README). Short retention,
no Alertmanager, ephemeral Grafana: production keeps using the cluster's
monitoring with the settings above.

**Logs**: `logging.grafanaCollect.enabled` labels the app pods
`logging.grafana.com/collect: "true"`, for a Grafana log collector (Alloy,
k8s-monitoring) that discovers pods by that label.

`networkPolicy.enabled=true` adds ingress-only policies (router → web :8000,
monitoring → metrics — the bundled Prometheus included —, beat fully closed,
bundled Valkey and PostgreSQL reachable only from the release's pods). Egress stays open by default —
restrict it with `networkPolicy.egress` to the endpoints the deployment
actually uses: an external PostgreSQL, an external Valkey, the OIDC provider,
the SMTP relay, the publication Git remote, DNS, plus — when the optional
features are enabled — the GitHub API (GHSA), the Eclipse API (roster sync),
and the LLM provider (similarity; worker egress). The rules to the bundled
Valkey, PostgreSQL and Keycloak are appended automatically.

## 8. Chart development

```sh
mise run helm-deps            # vendor subcharts from Chart.lock (the tasks below depend on it)
mise run helm-lint            # helm lint, default + all ci/ fixtures + values-dev.yaml (with the dev realm)
mise run helm-template        # render the okd fixture
mise run helm-validate        # render + kubeconform (Route schema vendored
                              #   in dev/kubeconform-schemas/); -- -i offline
mise run verify-chart-assets  # chart copies of rules/dashboards match dev/observability/
mise run helm-docs            # regenerate the chart README (helm-docs)
mise run chart-e2e            # install test on a throwaway kind cluster
mise run minikube-deploy      # local deployment + background port-forward, §9
```

CI runs the same tasks (`helm` job in `.github/workflows/ci.yml`), lint and
kubeconform included for `values-dev.yaml` (rendered with the dev Keycloak
realm, §9), and `helm-docs-check`. `.github/workflows/chart-e2e.yml` runs
`chart-e2e` on chart, image and settings changes: the chart installed for
real on kind (`ci/install-values.yaml` — bundled PostgreSQL and Valkey,
NetworkPolicies on), `helm test`, `/readyz` and `/metrics` (by pod IP and by
web Service name) from a web pod, a pod outside the allowed peers blocked while an allowed one gets
through, then `helm upgrade`, and a fresh install on an external PostgreSQL
(migrations as a pre-install hook). It
builds the image, so it needs the `dhi.io` credentials (`DOCKER_HUB_*`, as
`release-image.yml`).

The chart's `README.md` is generated by
[helm-docs](https://github.com/norwoodj/helm-docs), as in
[eclipse-csi/helm-charts](https://github.com/eclipse-csi/helm-charts): the prose
comes from `README.md.gotmpl`, the Values table from the `# --` comments of
`values.yaml`. Edit those two, run `mise run helm-docs` and commit the result —
`helm-docs-check` fails CI on a stale README. Every new value gets a `# --`
comment (`# @default --` for a computed default, a `(type)` hint for `null`).

---

## 9. Local deployment on minikube

[`charts/advisoryhub/values-dev.yaml`](https://github.com/eclipse-csi/advisoryhub/blob/main/charts/advisoryhub/values-dev.yaml)
runs the chart on a local [minikube](https://minikube.sigs.k8s.io/) the way
a cluster would — production settings, gunicorn, migrations hook — with the
bundled PostgreSQL, Valkey, Keycloak (§2.4, the OIDC provider), Prometheus
and Grafana, and the
image built from your checkout; nothing comes from the docker-compose stack.
Dev only: the app's env Secret is chart-managed from dev fixtures and the
Keycloak realm, [`dev/keycloak/realm.json`](https://github.com/eclipse-csi/advisoryhub/blob/main/dev/keycloak/realm.json),
holds demo credentials.

```sh
minikube start
minikube addons enable ingress          # ingress-nginx, default self-signed cert

mise run minikube-deploy                # docker build + minikube image load + helm upgrade --install (+ the realm),
                                        # then a background port-forward: ingress-nginx → https://*.localhost:9443
mise run minikube-forward-stop          # stop the port-forward (minikube-forward restarts it alone)
```

Open <https://advisoryhub.localhost:9443/> — the port matters: nothing
listens on 443, and `django.baseUrl`, the CSRF origin, the Keycloak hostname
and the realm's redirect URIs all expect `:9443` — accept the self-signed
certificate (once for `advisoryhub.localhost`, once for
`keycloak.localhost` on the first sign-in) and sign in with a demo account,
password `correcthorsebatterystaple`:

| Account | Keycloak groups | In AdvisoryHub |
|---|---|---|
| `admin@example.org` | `advisoryhub-security@localhost` | global admin (`OIDC_ADMIN_GROUP`) |
| `alice@example.org` | `demo-lantern-security@localhost` | member of that group |
| `bob@example.org` | `demo-marigold-security@localhost` | member of that group |
| `carol@example.org` | — | no access |

Grafana (<https://grafana.localhost:9443/>, anonymous read-only, admin
password in the `advisoryhub-grafana` Secret) shows the AdvisoryHub dashboards
from the bundled Prometheus (<https://prometheus.localhost:9443/>).

Then create projects from the Admin Console. Unlike the compose stack, the
app role here is not a superuser, so row-level security is enforced exactly
as in production.

- **Context**: `minikube-deploy` names the minikube kube-context on every
  `helm`/`kubectl` call, whatever the current context is (it may point at a
  real cluster), and stops early when that minikube profile is not running.
  Set `MINIKUBE_PROFILE` for a profile other than `minikube`.
- **Port-forward**: once web is rolled out, `minikube-deploy` makes sure a
  background `kubectl port-forward svc/ingress-nginx-controller 9443:443` is
  running (`dev/minikube_forward.sh`; pid and log under
  `$XDG_RUNTIME_DIR/advisoryhub-minikube-<uid>/`). It targets the ingress
  controller, not the app pods, so redeploys keep it; a dead one (e.g. after
  `minikube stop`) is restarted by the next `minikube-deploy` or
  `mise run minikube-forward`, and `mise run minikube-forward-stop` stops it.
  It fails when another process holds port 9443 — another profile's forward
  included — instead of pointing you at the wrong cluster.
- **HTTPS is required**: production settings redirect plain HTTP, so the
  browser goes through ingress-nginx (TLS) rather than a port-forward to
  the web Service. `*.localhost` resolves to the loopback in browsers — no
  `/etc/hosts` edit, any minikube driver.
- **OIDC**: the browser reaches Keycloak through the same ingress, on
  `https://keycloak.localhost:9443` — the realm's issuer, and the base of
  the authorization and logout endpoints. The pods call the token, userinfo
  and JWKS endpoints on the in-cluster Service
  (`http://advisoryhub-keycloak.advisoryhub.svc:8080`); Keycloak resolves
  its backchannel URLs dynamically, so the tokens keep the frontend issuer.
  The chart derives all five endpoints (`values-dev.yaml` sets no endpoint:
  `oidc.clientId` and `keycloak.keycloak.hostname` describe the provider).
  RP-initiated logout and step-up (`prompt=login`, `auth_time`) work as
  with a production OP; `values-dev.yaml` still turns step-up off for
  convenience (`oidc.stepUp.required: false`).
- **Realm**: `dev/keycloak/realm.json` is imported on every Keycloak start
  (start-dev, ephemeral database), so it is the whole configuration: edit it
  and re-run `minikube-deploy`, which passes it with `--set-file` and a
  checksum annotation that rolls the pod. A manual `helm upgrade` must pass
  it too, or the chart refuses to render. User IDs are fixed so the `sub` claim
  stays stable across restarts. Groups carry an `@localhost` suffix because
  AdvisoryHub keeps only SPN-form (`name@domain`) group claims, the form
  Kanidm emits ([INV-OIDC-4](../specification/invariant.md#inv-oidc-4)). The client secret
  is random, generated by the chart into the
  `advisoryhub-keycloak-oidc-client` Secret, which both Keycloak (a `${…}`
  placeholder in the realm) and the web pods read — it never appears in a
  values file. Keycloak admin console:
  <https://keycloak.localhost:9443/admin/>, user `admin`, password in the
  `advisoryhub-keycloak` Secret (`helm status advisoryhub` prints the
  command).
- **Image**: built on the host (the DHI base needs `docker login dhi.io`)
  as `advisoryhub:dev` and copied in with `minikube image load`
  (`pullPolicy: Never`). Re-run `mise run minikube-deploy` after a code
  change — it ends with a `rollout restart` to pick up the rebuilt tag.
- **Reset**: `helm --kube-context minikube -n advisoryhub uninstall
  advisoryhub && kubectl --context minikube -n advisoryhub delete
  pvc --all` (the hook-managed env Secret survives `uninstall`: `kubectl
  --context minikube -n advisoryhub delete secret advisoryhub-env`), or
  simply `minikube delete`.
