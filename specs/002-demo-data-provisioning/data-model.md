# Data model: demo data provisioning

No new table and no new column. The feature adds two audit actions, one settings constant, and
data in files. Requirement numbers refer to [spec.md](./spec.md).

## Demo catalogue (`admin_console/demo_data.py`)

Plain Python data without Django imports, so that the seeding, the realm generator and the
GitHub script can all read it.

| Name | Shape | Notes |
|---|---|---|
| `DEMO_CATALOGUE_VERSION` | integer | New. Raised on every change; recorded in "demo data seeded". |
| `DEMO_REALM` | `"advisoryhub-demo"` | New. Checked against the OIDC endpoint addresses (FR-011). |
| `DEMO_ADMIN_GROUP` | `"demo-admins"` | New. Differs from the application's default admin group (FR-005). |
| `DEMO_ADMIN` | `(email, display_name)` | New. Today hard-coded in `seed_demo`. |
| `DEMO_PROJECTS` | 20 × `(slug, name, mature, team_group, package, ecosystem)` | From `da3968d`. |
| `DEMO_USERS` | 39 × `(email, display_name, project_slug or None)` | From `da3968d`. |
| `DEMO_GITHUB_ORG` | `"advisoryhub-demo"` | New. The only organization the instance and the script act on (D3; name given by the maintainer on 2026-12-17). Compared case-folded. |
| `DEMO_REPOS` | 2 × `(project_slug, repo_name)` | From `da3968d`. The owner is `DEMO_GITHUB_ORG`. |
| `DEMO_GHSAS` | 3 × dict with `key`, `repo`, `state`, content fields | From `da3968d`, without its triage entry (D4). `state` is always `draft`. |
| `DEMO_PASSWORD` | `"correcthorsebatterystaple"` | New. Public by decision (FR-035). |
| `DENIED_GITHUB_ORGS` | list of names and prefixes | New. A test fails when `DEMO_GITHUB_ORG` matches it (case-folded); the script checks it again at start. |

Rules, each with a test:

- every `team_group` and `DEMO_ADMIN_GROUP` is a plain name without `/` or `@`;
- every `DEMO_USERS` project exists; every `DEMO_REPOS` project exists; every `DEMO_GHSAS` repo
  exists; keys are unique;
- no catalogue entry names the publication repository (FR-030);
- every `DEMO_GHSAS` state is `draft`.

## Seeding record and ready record

Two rows of the existing `AuditLogEntry` table.

| Action | Written | Actor | Metadata |
|---|---|---|---|
| `DEMO_DATA_SEEDED` | in the seeding transaction, last statement | none (system) | `catalogue_version`, `github_org`, `published_advisory_ids` (list), `counts` (users, projects, advisories) |
| `DEMO_READY` | after import and verification passed | none (system) | `catalogue_version`, `ghsa_linked` (count), `foreign_advisories` (count) |

State of a database, decided inside `rls_system()`:

| State | Condition | What `provision_demo` does |
|---|---|---|
| fresh | no user, no advisory, no project other than `unsorted`, no `DEMO_DATA_SEEDED` | checks, discovery, seeding transaction, import, verification, `DEMO_READY` |
| seeded | `DEMO_DATA_SEEDED` exists, `DEMO_READY` does not | checks, discovery, import, verification, `DEMO_READY` |
| ready | both exist | checks only; reports; writes nothing |
| foreign | neither fresh nor seeded | stops before any write |

`demo_ready` exits 0 only in the state *ready*, when both records carry the catalogue version
of the code, and when the local checks pass in its own pod. A database with `DEMO_READY` but
without `DEMO_DATA_SEEDED` is *foreign*. `provision_demo` holds a Postgres advisory lock, so
two runs cannot both see *fresh*.

## Audit entries marked as seeded

Rows written by the Stats seed with a past `created_at` (FR-020):
`metadata = {"advisory_id": …, "stats_demo": true, "seeded": true}`. Written with one SQL
insert; never updated.

## Settings

| Name | Where | Value |
|---|---|---|
| `ALLOW_DEV_SEED` | `config/settings/base.py`: `False`; `dev.py`, `test.py`: `True` | constant, not read from the environment. Guards the whole `seed_demo` command and the reset helpers (FR-025). `provision_demo` requires it to be false. |

No new environment variable in the application.

## Outbound settings table (`admin_console/demo_checks.py`)

One entry per setting **or environment name** that holds an address or a secret:
`name`, `source` (setting or environment), `kind` (`checked` or `harmless`), `secret` (yes or
no), and for `checked` a rule, for `harmless` a reason. The rules implement FR-011 and FR-012.

- Rules read the effective value (`DATABASES`, `CACHES`, `CONTENT_SECURITY_POLICY`, the broker
  address), not the variable that fed it.
- Environment names read outside the settings are entries too: `SENTRY_DSN` (must be unset),
  the proxy variables (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`: must be unset) and `GIT_CONFIG_*`
  (must be unset), since the publication code passes the environment on to git.
- Database, cache and broker addresses must point at the bundled services of the release.
- Two drift tests: one walks `config/settings/base.py`; one searches the code for `os.environ`
  and `os.getenv` outside `config/settings` and fails on a name the table does not hold.
- The entries marked secret feed the output filter of `provision_demo`.

## Realm definition (`dev/demo/realm.json`, generated)

See [contracts/realm-definition.md](./contracts/realm-definition.md). Derived fields:

- one group per `team_group`, plus `DEMO_ADMIN_GROUP`;
- one user per `DEMO_USERS` entry plus `DEMO_ADMIN`, with `groups` from the catalogue;
- one login client whose secret is the placeholder `${OIDC_RP_CLIENT_SECRET}` (FR-006).

## Objects on GitHub

| Object | Identity | Written by |
|---|---|---|
| Custom property `advisoryhub-demo` (organization) | name | script, once (definition), editable by organization actors only |
| Custom property `advisoryhub-demo-provisioner` (organization) | name | script; value = login of the provisioning account |
| Demo repository | catalogue name + `advisoryhub-demo = true` | script |
| Demo advisory (draft) | key `<!-- advisoryhub-demo-key: K -->` in the description, and `author` = value of `advisoryhub-demo-provisioner` | script |
| Publication repository | the repository of `PUB_REPO_URL`, in `DEMO_GITHUB_ORG` | deployer; never touched |

## Project-to-repository link

Existing model `ProjectGitHubRepository` (`project`, `owner`, `name`, `last_seen_in_pmi_at`).
Seeded in the seeding transaction with `owner` = `DEMO_GITHUB_ORG`, one row per `DEMO_REPOS`
entry. Kept by the failing registry lookup (FR-037).
