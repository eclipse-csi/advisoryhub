# Research: demo data provisioning

**Date**: 2026-12-17 | **Spec**: [spec.md](./spec.md) (fifth revision)

How it was done: three read-only research tasks (repository, GitHub documentation, Keycloak
documentation). Nothing was run against a database, a cluster, GitHub or Keycloak. Each decision
says what rests on reading and what still needs a test.

## R1. Where the feature starts from

- **Facts.** The demo catalogue and the seeding mode for real integrations exist only on the
  local branch `feat/demo-manifest-seed-flag` (`da3968d`, `7fc7577`), not on `main`. `da3968d`
  adds `admin_console/demo_data.py` (20 projects, 39 users, 2 repositories, 4 GitHub advisories:
  3 draft, 1 triage; no version, no organization, admin user not included; by decision D4 the
  triage advisory is removed) and
  `seed_demo --external-integrations`, which only skips the fictitious GitHub rows. `7fc7577`
  adds a stand-in for the project registry.
- **Decision.** Build on `da3968d`, rebased on `main`. Drop `7fc7577`: the spec forbids a
  stand-in service (FR-037).
- **Also found.** On a fresh database `seed_demo` creates intake and Stats advisories first and
  then returns early at "advisories exist", so the anchor and bulk advisories are only created
  with `--reset`. Branches `fix/seed-demo-anchor-guard` exist for this. The demo mode needs the
  fix, because it never resets.

## R2. Plain group names (issue #79)

- **Facts.** `main` and `upstream/main` accept only group names of the form `name@domain`. The
  configurable handling is on the unmerged branch `001-oidc-group-format` (`8340f7d`).
- **Decision (maintainer, 2026-12-17).** This feature depends on #79 being merged first. The realm definition emits plain
  names (group mapper with `full.path=false`), and the demo instance runs with the plain format.
- **Alternative rejected.** Emit `name@localhost` to work without #79: it would put a fake
  domain into every catalogue group and be reverted later.

## R3. One command for the deployment step

- **Decision.** A new management command `provision_demo`, without arguments, is the seeding
  step. It runs the checks, the installation discovery, the seeding transaction, the import, the
  verification, and writes the two records. A second command `demo_ready` only reports whether
  the "demo ready" record exists (exit code), for the deployment to wait on.
- **Rationale.** FR-009 wants fixed arguments. `seed_demo` keeps its development role; its
  seeding functions are reused by `provision_demo`.
- **Alternative rejected.** More flags on `seed_demo`: its arguments would come from deployment
  values, and its reset would sit one flag away.

## R4. Row-level security

- **Facts.** `common.rls.rls_system()` is the trusted system principal; `sync_ghsa`,
  `backfill_fingerprints` and `prune_reports` wrap their work in it. `seed_demo` does not.
  Policies filter visibility only (`WITH CHECK (true)`), so inserts pass but reads are blind.
- **Decision.** `provision_demo` and `demo_ready` run entirely inside `rls_system()` (FR-016).

## R5. Past-dated audit entries (OQ-2)

- **Facts.** `AuditLogEntry.created_at` is `auto_now_add`; `create()` and `bulk_create()` both
  overwrite a given value. The table has no insert trigger, no database default, no check
  constraint, no hash chain and no row-level security. `audit.services.record` takes no date.
  The Stats page reads the first promote, dismiss or flag entry per advisory and no metadata.
- **Decision.** The Stats seed writes its entries with one parameterised SQL `INSERT` that sets
  `created_at`, with `metadata.stats_demo = true` and `metadata.seeded = true`. No trigger is
  touched; `record()` is unchanged.
- **Still to test.** That the insert passes under a non-superuser owner role. From reading, it
  does.

## R6. Jobs queued during seeding

- **Facts.** Services enqueue through `common.enqueue.safe_enqueue` inside
  `transaction.on_commit`. No switch exists to drop jobs; a failing broker call is swallowed.
- **Decision.** Add a private context manager `common.enqueue._discard_enqueues()` (a
  `ContextVar`) that makes `safe_enqueue` a no-op and logs the name of each dropped job. Only
  `provision_demo` may import it; a test enforces that, and another test fails on a direct
  `.delay()` or `apply_async()` reachable from the seeding path (nine direct calls exist today,
  all in the GitHub views and webhook, none on that path). `provision_demo` runs inside it, and
  its verification fails on any queued or running task row (security review SEC-012). With auto-publication off (FR-012), the import queues no
  publication job in the first place.
- **Alternative rejected.** Rely on the seeding Job having no broker address: it works only by
  accident of the chart.

## R7. Reset guard ("production settings")

- **Facts.** No code can tell the production settings apart today: `DEBUG` is false under test
  too. The helpers are called by `seed_demo --reset` and by tests. `audit.retention.
  _audit_trigger_bypass` is also used by `prune_audit` and `forget_user`, which must keep
  working in production.
- **Decision.** A constant `ALLOW_DEV_SEED`, `False` in `config/settings/base.py`, `True` in
  `dev.py` and `test.py`. It is not read from the environment. The whole `seed_demo` command,
  `_unsafe_dev_reset_bypass`, `_unsafe_dev_reset_delete_queryset` and `_audit_set_null_unblocked`
  raise when it is false. `_audit_trigger_bypass` is not guarded (pruning and forgetting need
  it); `seed_demo` stops using it. `provision_demo` fails when the constant is true or `DEBUG`
  is true, so a demo cannot run on the development settings (security review SEC-001, SEC-010).
- **Limit.** The settings module is still chosen by `DJANGO_SETTINGS_MODULE`. The chart refuses
  that name in `extraEnv`; outside the chart nothing prevents it.

## R8. Demo binding and settings check

- **Facts.** There is no "GitHub organization" setting. The settings that carry an address or a
  credential are listed in the code research (database, cache, broker, OIDC, mail, publication,
  GitHub App, registry, Eclipse API, ALTCHA, similarity, CSP report address, and `SENTRY_*`
  read straight from the environment).
- **Decisions.**
  - The demo organization is the constant `DEMO_GITHUB_ORG = "advisoryhub-demo"` of the
    catalogue (maintainer, 2026-12-17). `PUB_REPO_URL` must be a `github.com` address whose owner is that
    organization, and every installation of the App, as `GET /app/installations` reports, must
    be on it. No new setting.
  - The catalogue fixes the realm name (`advisoryhub-demo`) and the admin group name
    (`demo-admins`). The check compares them with the OIDC endpoint addresses and
    `OIDC_ADMIN_GROUP`.
  - FR-012 is implemented as a table in `admin_console/demo_checks.py` that classifies every
    setting holding an address or a secret as *checked* (with its rule) or *harmless* (with a
    reason). A test fails when `config/settings/base.py` gains such a setting that the table
    does not name.
  - Mail: `EMAIL_BACKEND` must be the console backend.
  - Registry: the host of `PMI_API_BASE_URL` must end in `.invalid`.
- **Hardcoded organization.** An earlier draft derived the organization from the publication
  repository; the security review rated that as circular (SEC-003). With the constant, a fork
  that wants another organization changes one line, and the runbook says so.

## R9. GitHub behaviour (OQ-6, OQ-8)

Source: GitHub's REST documentation, read on 2026-12-17. Nothing was called.

- **Documented.** Drafts are created with `POST /repos/{o}/{r}/security-advisories` (repository
  admin or security manager only). Private reports use `.../security-advisories/reports` and
  appear as triage. `author` is assigned by GitHub and cannot be set by the caller. There is no
  delete call for advisories and no idempotency key. `description` holds up to 65535
  characters. Organization custom properties can be limited to organization actors. A private
  App can be installed only on the account that owns it. Report rate limits: 5 per reporter and
  repository.
- **Not documented.** Whether an admin may report on their own repository; who `author` is for
  each kind of token; what happens to draft and triage advisories when the repository is
  deleted; whether a fine-grained token reveals its scope.
- **Decisions.**
  - Catalogue key: an HTML comment line in `description`,
    `<!-- advisoryhub-demo-key: <key> -->`.
  - Recognition: key and author (FR-028): `author` must be the login in the owner-only
    property `advisoryhub-demo-provisioner`. Key alone is not enough: an outsider's keyed
    private report becomes a draft once an admin accepts it (security review SEC-005).
  - Marker: organization custom property `advisoryhub-demo` = `true`, editable by organization
    actors only.
  - Credentials: one fine-grained token (prefix `github_pat_`); every other kind is refused.
  - No triage advisory (maintainer, 2026-12-17): the catalogue holds drafts only, so no second
    account and no private report are needed.
- **To test by hand before implementation** (one throwaway repository in the demo
  organization, with a maintainer's go-ahead): the `author` of a draft created with the
  provisioning token; what repository deletion does to its advisories. Fallback: if deletion
  leaves advisories behind, the cleanup closes them first.

## R10. Keycloak (OQ-3)

Source: Keycloak guides and the CloudPirates chart README, read on 2026-12-17.

- **Documented.** Startup import skips a realm that exists. `${VAR}` placeholders are
  substituted at import. The `account` and `account-api` features can be disabled as server
  options. Keycloak's proxy guide says to expose `/realms/` and `/resources/` only and to keep
  `/admin/` and `/realms/master/` internal; `hostname-admin` does not protect the admin
  interface. The bootstrap admin lives in the master realm.
- **Correction to the spec's assumption.** With the realm database in an `emptyDir`, the realm
  is re-imported when the pod is replaced, not when a container restarts inside the same pod.
  The runbook says "delete the pod" as the recovery, and the spec's assumption is reworded in
  the implementing pull request.
- **Decisions.**
  - Realm JSON: registration, password reset, username edit and remember-me off; every required
    action listed and disabled; the `account` and `account-console` clients disabled; no
    account roles for users; `fullScopeAllowed: false` on the login client; users with email,
    first and last name so that no profile form appears; group mapper `full.path=false`.
  - Server options (chart): `features.disabled: [account, account-api]`.
  - Exposure (chart): the Keycloak ingress is an allow-list of exact paths (the OIDC
    endpoints, the discovery document, `login-actions/`, `/resources/`) with no route for
    anything else. A standard Ingress has no "deny", so a prefix with exceptions is not
    used (security review SEC-008). PR #109's notes print the admin console address on the
    public host; in demo mode that address has no route.
- **Still to test.** The required-action list for the chart's Keycloak version (export a fresh
  realm and compare); that the login flow works with the two features disabled.

## R11. Keeping the instance closed (OQ-1)

- **Facts.** On `main` the chart's migration is a hook Job and nothing waits for it. Upstream
  PR #109 (`3a92306`, open, on no branch) adds bundled Postgres, Valkey and Keycloak, runs the
  migration as a plain Job when the release creates the database, and gives web, worker and
  beat an init container `wait-for-migrations` that loops `manage.py migrate --check`.
- **Decision.** Same pattern: a Job `demo-seed` that runs `manage.py provision_demo` after the
  migration, and an init container `wait-for-demo` on web, worker and beat that loops
  `manage.py demo_ready`, both rendered only when `demo.enabled` is true. The same value loads
  the generated realm definition.
- **Consequence.** The chart part cannot be written before #109 is merged. The work is split
  (plan, "Delivery"; agreed by the maintainer on 2026-12-17).

## R12. Bundled services at reset (OQ-5)

- **Facts.** In PR #109 the bundled Postgres and Valkey both persist to volumes (8Gi, 1Gi) that
  survive an uninstall.
- **Decision.** The runbook's reset removes the release and its volume claims, and clears the
  publication repository. `provision_demo` prints the date of an existing seeding record.
- **Fixed CVE identifier.** The seed reserves one fixed CVE identifier, but in demo mode no
  seeded advisory is pushed, so nothing collides unless a presenter publishes that advisory in
  two rounds without clearing the publication repository. Covered by the reset step.

## R13. New audit actions

- **Facts.** `audit.models.Action` is a `choices` enum; each new member needs an `AlterField`
  migration on both log tables. No test compares the enum with INV-AUDIT-3. New actions are
  hidden from advisory timelines by default.
- **Decision.** `DEMO_DATA_SEEDED` and `DEMO_READY`, durable (not ephemeral), with one
  migration.

## R14. Guards for generated files

- **Facts.** The repository checks generated copies with small scripts wired into prek and CI
  (`dev/check_chart_assets.sh`, `dev/check_vendored_assets.sh`).
- **Decision.** `dev/demo/generate_realm.py` writes `dev/demo/realm.json`;
  `dev/check_demo_realm.py` regenerates in memory and compares, as a prek hook, a CI step and a
  mise task.
