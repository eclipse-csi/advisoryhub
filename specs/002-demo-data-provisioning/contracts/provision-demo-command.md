# Contract: `manage.py provision_demo` and `manage.py demo_ready`

The seeding step of a demo deployment (FR-009 to FR-025). Both commands run inside the trusted
system principal. `SEC-*` marks a point added by the security review of the plan
([security-review-plan-2026-12-17.md](../security-review-plan-2026-12-17.md)).

## `provision_demo`

**Arguments**: none. The command defines no option of its own; any extra argument is an error.

**Inputs**: the settings and the process environment of the instance, and the catalogue in the
code. Nothing else.

**Lock**: the command holds one Postgres advisory lock from start to end. A second run that
cannot take it exits 1 at once (SEC-011).

**Steps, in this order.** A failing step ends the command with a non-zero exit code; no later
step runs.

| # | Step | Writes | Fails when |
|---|---|---|---|
| 1 | Settings rule (FR-012) | nothing | any *checked* entry of the outbound table is violated (all violations are listed, by name, never by value); `DEBUG` is true or `ALLOW_DEV_SEED` is true, that is, the instance does not run the production settings (SEC-010) |
| 2 | Binding (FR-011), local part | nothing | OIDC endpoints are not on realm `advisoryhub-demo`; `OIDC_ADMIN_GROUP` is not `demo-admins`; `GITHUB_APP_API_BASE_URL` is not exactly `https://api.github.com`; `PUB_REPO_URL` is not accepted by the strict parser (below), or its owner is not `DEMO_GITHUB_ORG` (compared case-folded) |
| 3 | Protections (FR-017) | nothing | either audit trigger or the advisory delete trigger is missing or disabled; row-level security is not enabled and forced on the five tables |
| 4 | Database state | nothing | state is *foreign* (see data model) |
| 5a | Binding, GitHub part: read only | nothing | GitHub answers with an error; no installation; any installation on an account other than `DEMO_GITHUB_ORG` (compared case-folded); a catalogue repository is missing there or lacks the marker `advisoryhub-demo = true` (SEC-003) |
| 5b | Installation discovery | installation rows, their audit entries | — (runs only after 5a passed) |
| 6 | Seeding, one transaction, only in state *fresh* | users, groups, memberships, projects, repository links, advisories, the rows INV-SEED-1 lists, and last `DEMO_DATA_SEEDED` | any error: the transaction is rolled back |
| 7 | Import, one project at a time | linked advisories, sync runs | a sync run is not `succeeded`; a linked advisory carries a sync error |
| 8 | Verification (FR-023) | nothing | counts differ from the seeding record; a seeded published advisory is missing; a catalogue advisory is not linked, or is in any GitHub state other than draft; any row in state queued or running in any task table (publication, CVE request, CVE push, similarity, review); step 3 no longer holds |
| 9 | Ready | `DEMO_READY` | — |

**Strict parser for `PUB_REPO_URL`** (SEC-003): accepted forms are
`https://github.com/<owner>/<repo>[.git]` and `git@github.com:<owner>/<repo>[.git]` only. No
user information, no port, no other host, no trailing dot. `<owner>` must be `DEMO_GITHUB_ORG`.

**Recognising a catalogue advisory** (SEC-005): by its catalogue key in the description **and**
by its author as GitHub reports it, which must be the provisioning login read from the
organization-only property of the repository. A keyed advisory by another author is foreign, and
so is any keyed advisory in triage (the catalogue holds drafts only).

**Other guarantees**

- Jobs: the whole command runs with enqueueing discarded. Each dropped job is logged with its
  task name only.
- Nothing is pushed to the publication repository and no mail is sent.
- Advisories found on GitHub that are not catalogue advisories are imported like any other and
  counted in `DEMO_READY.foreign_advisories`; they do not fail the step.
- Output (SEC-007): the command catches every exception and prints one line per step, `ok` or
  `FAILED: <reason>`; no traceback. Standard output, standard error and the log handler of the
  command are wrapped by a filter that (a) replaces the **value** of every secret-kind entry of
  the outbound table and every password parsed out of a connection address, and (b) applies
  `audit.services.redact_secrets`, which gains the `github_pat_` token form.
- Running it again: in state *seeded* it resumes at step 7 after steps 1 to 5a. In state
  *ready* it runs steps 1 to 5a, all read-only, prints the date of the seeding record and exits
  0 without writing (SEC-004).

**Exit codes**: `0` ready; `1` a step failed or the lock is held; `2` state *foreign*.

## `demo_ready`

**Arguments**: none. **Writes**: nothing.

Runs steps 1 and 2 **in the environment of the pod it runs in**, then looks for the records
(SEC-002).

**Exit codes**: `0` when steps 1 and 2 pass and both `DEMO_DATA_SEEDED` and `DEMO_READY` exist
with the same catalogue version as the code (SEC-011); `1` otherwise. Prints one line.

Used by the deployment to keep web, worker and beat closed (FR-010). Because every pod runs it
with its own environment, a forbidden setting on one workload keeps that workload closed.

## `seed_demo` (existing, development)

- The **whole command** raises `CommandError` unless `ALLOW_DEV_SEED` is true (SEC-001). This
  covers `--reset` (FR-025) and goes further: under the production settings, the only way to
  seed is `provision_demo` with its checks.
- The Stats entries are inserted with their past date instead of being updated under a trigger
  bypass.
- The anchor and bulk advisories are created on a fresh database too.

## Seeding functions and the past-dated insert (SEC-001)

- The shared seeding functions take a token object that only `seed_demo` (after its guard) and
  `provision_demo` (after steps 1 to 5a) create. They cannot be called without it.
- The insert helper accepts only the actions "promoted" and "dismissed", only advisories
  created in the current transaction, and always writes `metadata.seeded = true`. It is private
  to the seeding module; a test fails when another module imports it.
