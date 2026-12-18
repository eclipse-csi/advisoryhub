# Maintenance & operations

Day-2 operations: backups, upgrades, the maintenance-mode switch, the
management-command reference, and data retention / GDPR.

Management commands run from the same image as the app, with the production
settings and environment, as one-off invocations — e.g.
`DJANGO_SETTINGS_MODULE=config.settings.prod python manage.py <command>` (via a
container `exec`, a Kubernetes `Job`, etc.).

---

## 1. Backups & data integrity

**PostgreSQL is the only stateful store you must back up.** (The Helm chart's bundled
PostgreSQL, `postgres.enabled`, is for dev/eval only: no backups, its PVC is the only
copy — production runs an external, backed-up server.) Everything durable —
advisories, versions, the audit log, grants, workflow state — lives there.

- Use your platform's standard PostgreSQL backup (managed snapshots, `pg_dump`,
  or WAL archiving). A logical `pg_dump`/restore is fine; the schema's protective
  triggers are recreated by migrations.
- **Append-only protections are enforced in the database**, not just the app: the
  audit log rejects `UPDATE`/`DELETE` and `Advisory` rejects `DELETE`, even via raw
  SQL ([INV-AUDIT-1](../specification/invariant.md#inv-audit-1)). The controlled maintenance commands below use a scoped,
  audited bypass; ordinary access cannot mutate history.

**Valkey / Redis is ephemeral** — it holds the Celery broker queue and the cache.
You do not back it up. On loss, the cache simply rebuilds; *queued-but-not-started*
tasks can be lost (in-flight tasks redeliver thanks to `acks_late`), but no durable
state is affected because outcomes live on domain rows in Postgres. The Helm chart's
bundled Valkey keeps a small persistent volume only so queued tasks survive a pod
restart; it needs no backup either.

**The publication Git repository is external and self-authoritative** for the
public output — it is backed up by its own hosting, not by AdvisoryHub. If history
is ever lost there, re-publishing regenerates and re-pushes the current advisories.

---

## 2. Upgrades

1. **Dependencies / Python.** Bump `.python-version` and/or `uv.lock` and **rebuild
   the image** (`down -v` keeps cached images, so rebuild explicitly after a
   `Dockerfile`/lockfile change). A `.python-version` bump goes with the same Python
   patch on both `dhi.io/python` tags of the `Dockerfile`, and their re-resolved
   digests: `mise run check-dockerfile` (prek + CI) fails while they differ.
2. **Pre-deploy gates** — run these (the CI pipeline runs the same; mirror them in
   your release pipeline):
   ```sh
   python manage.py makemigrations --check --dry-run     # fail if a migration is missing
   python manage.py check --deploy --fail-level WARNING  # deploy-readiness checks
   pip-audit                                             # known-vuln scan
   ```
   The `mise` wrappers are `mise run makemigrations-check`, `mise run check`,
   `mise run audit`.
3. **Apply migrations** during the release: `python manage.py migrate`.
4. **Roll** the web/worker/beat processes. Note that changing a cookie name (rare,
   flagged in the settings) logs every user out once on that deploy.

CI additionally runs the test suite against PostgreSQL, `ruff`, `mypy`, an advisory
`ty` pass, and the vendored-asset/template guards — see `.github/workflows/`.

**Vendored assets** (htmx, Inter, ALTCHA, the docs CSS, and the OSV/CSAF/CVE JSON
schemas) are version-tracked by a scoped, self-hosted **Renovate** workflow
(`.github/workflows/renovate.yml`), separate from Dependabot. It needs a GitHub App
installed on the repo: set repo **variable** `RENOVATE_APP_ID` and **secret**
`RENOVATE_APP_PRIVATE_KEY` (App permissions: contents, pull-requests, issues — all
write). Schema PRs auto-merge on green CI; frontend-asset PRs are review-only (manual
smoke). The same workflow also bumps the `mise.toml` tool pins (grouped, review-only)
and the Helm chart's subcharts — the bundled Valkey, PostgreSQL, Keycloak, Prometheus and Grafana in
`charts/advisoryhub/Chart.yaml` and its `Chart.lock` (review-only:
CI renders and validates the subcharts and installs Valkey and PostgreSQL on kind (chart-e2e), but
runs neither Keycloak, Prometheus nor Grafana — check their changelogs,
e.g. for changed security-context or configuration defaults).
Trigger an on-demand or `dryRun` pass from the Actions tab; re-vendor locally
with `mise run update-vendor`. See
[contributing §6](../contributing/README.md#6-code-quality).

**Dependency updates** are proposed by **Dependabot** (`.github/dependabot.yml`) across
four ecosystems. Its *version* updates cover only dependencies declared in
`pyproject.toml` — by design, so indirect deps don't generate weekly churn. Indirect deps
are covered by **Dependabot alerts + security updates** instead, whose default scope is
every dependency in the lock file; both must be enabled in repo **Settings → Code
security**. That is what raises a PR for a vulnerable transitive such as `cryptography`
(reached via `mozilla-django-oidc` and `pyjwt[crypto]`, so it ships in the production
image). No dependency-submission workflow is needed: `uv.lock` is not parsed natively by
the dependency graph, but Dependabot submits the resolved graph itself — the *Configured
Graph Update: uv in /.* job. Note that `allow` in `dependabot.yml` filters **both** update
types, so adding an explicit `dependency-type: direct` there would switch the indirect
security path off. `redis` is `ignore`d above `6.5` there because `celery[redis]`/`kombu`
hard-caps `redis<6.5` — a cap Dependabot can't see, so without the ignore it proposes the
latest release and errors the whole `uv` resolution. `pip-audit` stays the enforcing gate
either way: CI's `security` job and the prek pre-push hook fail on any known-vulnerable
dependency regardless of bot cadence.

Both the `docker` ecosystem's `dhi.io` registry resolution and the `release-image.yml` PR
build that Dependabot's `docker`/`uv` PRs re-trigger read `DOCKER_HUB_USERNAME` /
`DOCKER_HUB_TOKEN` from the **Dependabot** secrets scope (org-level, mirroring the Actions
secrets of the same name). Dependabot-triggered runs never see Actions secrets, so these
credentials must exist in **both** scopes — otherwise the `dhi.io` login fails and the
`release-image.yml` check goes red on every Dependabot base-image or dependency PR.

Dependabot's Dockerfile parser only sees base images written on a **literal**
`FROM image:tag@sha256:… AS <alias>` line. An image held in an `ARG` and used as
`FROM ${VAR}` is silently skipped: from 2026-06 to 2026-11 the `docker` job found zero
dependencies, the `dhi.io/python:3.14.5` base froze, and the Trivy gate eventually
failed on its unpatched Debian packages (DHI stops rebuilding a Python patch tag once
a newer one ships). The Dockerfile therefore pins each base once, on an alias stage,
and every other stage builds `FROM <alias>`. `dev/check_dockerfile_bases.py`
(`mise run check-dockerfile`, a commit-stage hook + CI) enforces that, and also that
the Python patch in the DHI tags equals `.python-version`. Dependabot bumps only the
tag, so a DHI base-image PR **fails CI until you push a matching `.python-version`
bump** to it, plus a newer `uv` pin in `mise.toml` if the current one can't download
that CPython yet (`uv python list --only-downloads`). If no released `uv` can download
it yet, revert the DHI tags on that PR to the current patch (keeping its other bumps);
Dependabot re-proposes the Python patch later. Dependabot proposes only DHI
**patch** bumps: Python minor/major tag updates are ignored in `.github/dependabot.yml`,
because a new Python minor also moves `requires-python` in `pyproject.toml` and `uv.lock`
and is done by hand.

The Trivy **gate** (fail on fixable HIGH/CRITICAL) runs on release (`v*` tag) builds
only; PR and `main` builds still upload the full Trivy report to GitHub code scanning.
A finding there that a newer DHI base fixes is resolved by merging Dependabot's
base-image digest bump — check code scanning before tagging a release, since the tag
build fails on any finding still open.

Cutting a **release** (version-lockstep bump, signed tag, container image to
ghcr.io, Helm chart publish) is its own tag-driven pipeline — runbook in
[`docs/contributing/releasing.md`](../contributing/releasing.md).

---

## 3. Maintenance mode

For a quiet window (migrations, data work), a global admin toggles **maintenance
mode** from the Admin Console at `/admin/maintenance/`. It is a DB-backed flag read
on every write attempt, so the pause is coherent across all replicas the instant it
is toggled ([INV-MAINT-1](../specification/invariant.md#inv-maint-1)).

While on:

- **Non-admin state-changing requests** (POST/PATCH/DELETE) are refused server-side
  with `503` + `Retry-After: 3600`; **reads continue** so users still see the
  banner.
- **Global admins are never paused** — they can keep working (e.g. to finish the
  task and lift the pause).
- A short list of paths stays open for everyone: `/oidc/` (sign-in/out),
  `/healthz`, `/readyz`, `/metrics`, `/static/`, and the HMAC-verified
  `/ghsa/webhook/`.

Maintenance mode gates the **web tier only**. If you need *no* background processing
during the window (e.g. an exclusive migration), stop or scale down the `worker`
and `beat` processes too.

---

## 4. Management-command reference

Project-specific commands (Django's own `migrate`, `collectstatic`, `check`,
`makemigrations` are used as normal):

| Command | App | Purpose | Key flags |
|---|---|---|---|
| `prune_audit` | audit | Delete audit-log entries older than the horizon (uses the controlled append-only bypass; records the sweep on an `AUDIT_PRUNED` entry). | `--older-than-days N` (default 3650 ≈ 10y), `--dry-run`, `--reason TEXT` |
| `forget_user` | audit | GDPR right-to-be-forgotten: anonymise a user across audit, comments, and invitations. | `email` (positional), `--pseudo EMAIL`, `--reason TEXT`, `--also-delete` |
| `maintain_access_log_partitions` | audit | Manual run of the daily task: create the upcoming access-log partition, drop expired ones. | `--retention-days N`, `--dry-run` |
| `prune_reports` | intake | Scrub PII (IP, user-agent, reporter name) from old triage intake sidecars + honeypot rows. | `--dry-run`, `--advisory-id ID` (one-off), `--retention-days N` |
| `sync_roster` | projects | Refresh security-team rosters from the authenticated Eclipse API (shadow-user provisioning). | `--all`, `--project SLUG`, `--actor EMAIL` |
| `sync_ghsa` | ghsa | Sync the PMI repo mirror and/or GHSA-linked advisory metadata. | `--all`, `--project SLUG`, `--advisory ID`, `--pmi-only`, `--actor EMAIL` |
| `discover_github_installations` | ghsa | Populate the GitHub App installation registry (run once after enabling GHSA, or to recover after webhook loss). | `--actor EMAIL` |
| `backfill_fingerprints` | similarity | Generate missing/stale duplicate-detection fingerprints for existing advisories (run once after enabling `SIMILARITY_CHECK_ENABLED`; refuses to run while it is off). One LLM call per advisory; idempotent. | `--dry-run`, `--limit N` (0 = no limit), `--project SLUG` |
| `seed_demo` | admin_console | **Dev-only.** Seed demo projects/users/advisories. Destructive with `--reset`; never run in prod. | `--reset`, `--with-publish-repo PATH` |

---

## 5. Data retention & GDPR

AdvisoryHub minimises retained personal data through scheduled jobs and on-demand
commands:

- **Access log** — monthly partitions older than `AUDIT_ACCESS_LOG_RETENTION_DAYS`
  (default 90) are dropped by the daily `maintain_access_log_partitions` task (run
  it by hand with the command above). Controlled by
  `AUDIT_ACCESS_LOG_RETENTION_ENABLED`.
- **Intake PII** — reporter IP/user-agent/name on triage sidecars and honeypot rows
  are scrubbed after `INTAKE_REPORT_RETENTION_DAYS` (default 365) via `prune_reports`;
  use `--advisory-id` for a one-off erasure request.
- **Audit ledger** — `prune_audit` trims entries past a long horizon (default ~10
  years), honouring the append-only trigger via its controlled bypass and
  recording the sweep itself on an `AUDIT_PRUNED` audit entry (horizon, cutoff,
  deleted count). After a sweep, affected advisories' activity timelines and the
  Admin Console's Audit-logs page show a marker noting that older audit events
  were removed (the *retention floor*), so a truncated history is not mistaken
  for a short one.
- **Right to be forgotten** — `forget_user` pseudonymises a specific person across
  the system (optionally deleting the row), recording the justification on a
  `USER_FORGOTTEN` audit entry.

---

## Related pages

- [running-in-production.md](./running-in-production.md) — the beat schedule that drives the retention tasks.
- [configuration.md](./configuration.md) — the retention and intake variables.
- [installation.md](./installation.md) — first-run and the dev `seed_demo` flow.
