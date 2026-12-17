---

description: "Task list for demo data provisioning"
---

# Tasks: Demo data provisioning

**Input**: Design documents from `/specs/002-demo-data-provisioning/`

**Prerequisites**: [plan.md](./plan.md), [spec.md](./spec.md), [research.md](./research.md),
[data-model.md](./data-model.md), [contracts/](./contracts/), [quickstart.md](./quickstart.md)

**Tests**: included. The constitution (Principle VI) requires every behaviour change to ship
with tests that fail without it, on PostgreSQL. No test calls GitHub, Keycloak or a cluster.

**Organization**: by user story. Two deliveries (plan, "Delivery"): tasks marked **[chart]**
belong to the second pull request and cannot start before upstream pull request #109 is merged.
Every other task belongs to the first pull request, which starts after issue #79 is merged.

## Format: `[ID] [P?] [Story] Description`

- **[P]**: can run in parallel (different files, no dependency on an unfinished task)
- **[Story]**: US1 to US5 of spec.md
- `SEC-*` refers to [security-review-plan-2026-12-17.md](./security-review-plan-2026-12-17.md)

## Rules for every task

- Commits: signed, signed-off, Conventional Commits, trailer `Assisted-by`, no `Co-Authored-By`,
  `INV-*` IDs cited.
- Nothing here acts on a shared cluster, a real identity provider, or a GitHub organization.
  T003 and T049 act on GitHub or a cluster and need the maintainer's go-ahead each time.
- A task that would deviate from `docs/specification/` stops and asks the maintainer.

---

## Phase 1: Setup

**Purpose**: the base the first pull request starts from.

- [ ] T001 Confirm that issue #79 is merged into `main`; create the implementation branch from `main` and cherry-pick `da3968d` (catalogue `admin_console/demo_data.py`, `seed_demo --external-integrations`, their tests and docs). Do not pick `7fc7577` (registry stand-in, forbidden by FR-037).
- [ ] T002 Add INV-SEED-1 to `docs/specification/invariant.md` as the **first commit** of the branch: the entry itself (text decided 2026-12-17: what demo seeding may write, the invariants it prevails over, the two audit records, the dev-only reset), the scope paragraph in the preamble, and a Related link in INV-LIFECYCLE-2, INV-LIFECYCLE-3, INV-OIDC-1, INV-AUDIT-1 and INV-AUDIT-3. Reword no existing invariant. Show the text to the maintainer before committing.
- [ ] T003 Manual test in the GitHub organization `advisoryhub-demo`, on one throwaway repository, with the maintainer's go-ahead (research R9): which login GitHub reports as `author` of a draft created with a fine-grained token; what deleting the repository does to its draft advisories. Record the result in `specs/002-demo-data-provisioning/research.md` (R9).

---

## Phase 2: Foundational

**Purpose**: what every story needs. No story work before this is done.

- [ ] T004 Extend `admin_console/demo_data.py` per data-model.md "Demo catalogue": add `DEMO_CATALOGUE_VERSION`, `DEMO_REALM`, `DEMO_ADMIN_GROUP`, `DEMO_ADMIN`, `DEMO_PASSWORD`, `DEMO_GITHUB_ORG`, `DENIED_GITHUB_ORGS`; remove the triage entry from `DEMO_GHSAS` and `triage` from `DEMO_GHSA_STATES` (decision D4).
- [ ] T005 [P] Tests for the catalogue rules of data-model.md "Demo catalogue" (plain group names, references resolve, unique keys, no publication repository, every `DEMO_GHSAS` state is `draft`, `DEMO_GITHUB_ORG` does not match `DENIED_GITHUB_ORGS` case-folded) in `admin_console/test_demo_data.py`.
- [ ] T006 [P] Add `ALLOW_DEV_SEED` per data-model.md "Settings" to `config/settings/base.py`, `config/settings/dev.py` and `config/settings/test.py` (constant, not read from the environment).
- [ ] T007 [P] Add `Action.DEMO_DATA_SEEDED` and `Action.DEMO_READY` (durable, not in `EPHEMERAL_ACTIONS`) to `audit/models.py` and generate the `AlterField` migration for both log tables in `audit/migrations/`.
- [ ] T008 [P] Add the `github_pat_` token form to `audit.services.redact_secrets` in `audit/services.py`, with a test in the existing redaction tests (SEC-007, INV-AUDIT-2).
- [ ] T009 [P] Add the private context manager `_discard_enqueues()` (a `ContextVar`; `safe_enqueue` becomes a no-op and logs the task name) to `common/enqueue.py`, with tests in `common/test_enqueue.py`: jobs are dropped inside and delivered outside; a test fails when any module other than `provision_demo` imports it (SEC-012).

**Checkpoint**: catalogue, constant, actions and helpers exist.

---

## Phase 3: User Story 4 - Demo data never reaches an instance that is not a demo (P1)

**Goal**: the checks that stop the seeding step and the development seed anywhere but on a demo.
Done first because US1 calls them before its first write.

**Independent Test**: with settings overridden one at a time, each check fails and names the
setting; `seed_demo` is refused when `ALLOW_DEV_SEED` is false (quickstart part A).

### Tests for User Story 4

- [ ] T010 [P] [US4] Tests for the outbound table in `admin_console/test_demo_checks.py`: each *checked* rule fails on a violating value and passes on the demo value; values are never printed; two drift tests per data-model.md "Outbound settings table" (walk `config/settings/base.py`; search the code for `os.environ` / `os.getenv` outside `config/settings`).
- [ ] T011 [P] [US4] Tests for the binding in `admin_console/test_demo_checks.py`: realm, admin group, exact API address, strict `PUB_REPO_URL` parser (reject user information, port, other host, trailing dot, look-alike host; accept the two forms of the contract), owner equals `DEMO_GITHUB_ORG` case-folded.
- [ ] T012 [P] [US4] Tests for the protections check and the database state in `admin_console/test_demo_checks.py`: a dropped or disabled trigger fails; row-level security not forced fails; the four states of data-model.md "Seeding record and ready record", including `DEMO_READY` without `DEMO_DATA_SEEDED` being *foreign*.
- [ ] T013 [P] [US4] Tests for the reset guard in `admin_console/test_seed_demo.py` and `advisories/tests/test_models.py`: with `ALLOW_DEV_SEED` false, `seed_demo` (with and without `--reset`), `_unsafe_dev_reset_bypass`, `_unsafe_dev_reset_delete_queryset` and `_audit_set_null_unblocked` raise (FR-025, SEC-001).

### Implementation for User Story 4

- [ ] T014 [US4] Create `admin_console/demo_checks.py` with the outbound table (entries per data-model.md "Outbound settings table": name, source, kind, secret, rule or reason; rules on effective values; environment entries for `SENTRY_DSN`, proxy variables, `GIT_CONFIG_*`) and `check_settings()` returning all violations by name; it also fails when `DEBUG` or `ALLOW_DEV_SEED` is true (SEC-006, SEC-010).
- [ ] T015 [US4] Add `check_binding_local()` and the strict `PUB_REPO_URL` parser to `admin_console/demo_checks.py`, per contracts/provision-demo-command.md step 2.
- [ ] T016 [US4] Add `check_protections()` (two audit triggers, advisory delete trigger, row-level security enabled and forced on the five tables) and `database_state()` to `admin_console/demo_checks.py`, per contract steps 3 and 4.
- [ ] T017 [US4] Add `check_binding_github()` to `admin_console/demo_checks.py`: read-only; list the App's installations and fail unless every one is on `DEMO_GITHUB_ORG`; fail unless every catalogue repository exists there with the marker (contract step 5a, SEC-003). Tests with mocked HTTP in `admin_console/test_demo_checks.py`.
- [ ] T018 [US4] Guard the whole `seed_demo` command and the reset helpers with `ALLOW_DEV_SEED` in `admin_console/management/commands/seed_demo.py` and `advisories/models.py`.

**Checkpoint**: every check is callable and tested without the command.

---

## Phase 4: User Story 1 - Deployer brings up a complete demo by deploying (P1) 🎯 MVP

**Goal**: `provision_demo` seeds a fresh database, imports from GitHub, verifies and records
"demo ready"; the realm definition matches the seeding; the deployment keeps the instance closed
until then.

**Independent Test**: on a fresh test database with mocked GitHub, `provision_demo` exits 0, both
records exist and counts equal the catalogue; a second run writes nothing (quickstart part A).

### Tests for User Story 1

- [ ] T019 [P] [US1] Tests for the Stats seed in `admin_console/test_seed_demo.py`: entries carry `stats_demo` and `seeded` per data-model.md "Audit entries marked as seeded"; no audit row is updated; the helper refuses other actions and advisories not created in the transaction; the Stats page figures are filled; the same under the non-superuser role of the row-level-security test (OQ-2).
- [ ] T020 [P] [US1] Tests for `provision_demo` in `admin_console/test_provision_demo.py`, one per row of quickstart part A that names the command: happy path, second run, resume after an import error, foreign state, a violated setting, an installation on another account, a missing marker, a keyed draft by another author, a keyed advisory in triage, a catalogue advisory not in draft on GitHub, a queued task row, two runs at once, no secret in the output of a failing step.
- [ ] T021 [P] [US1] Tests for `demo_ready` in `admin_console/test_provision_demo.py`: exit codes per contract; fails with a violated local check although both records exist; fails on a catalogue version other than the code's.
- [ ] T022 [P] [US1] Tests for the realm definition in `tests/test_demo_realm.py`, one per rule of contracts/realm-definition.md "Rules checked by tests", plus: users and memberships equal what the seeding creates (FR-018).

### Implementation for User Story 1

- [ ] T023 [US1] Refactor `admin_console/management/commands/seed_demo.py`: move the seeding into functions that require a token object; read the admin user from `DEMO_ADMIN`; remove the early return that skips the anchor and bulk advisories on a fresh database; keep the development behaviour otherwise.
- [ ] T024 [US1] Replace the trigger-bypass backdating of the Stats seed in `admin_console/management/commands/seed_demo.py` with a private helper that inserts the entries with their past date by one parameterised SQL statement, limited as in contracts/provision-demo-command.md "Seeding functions and the past-dated insert"; remove the use of `audit.retention._audit_trigger_bypass` from the seed (INV-SEED-1).
- [ ] T025 [US1] Create `admin_console/management/commands/provision_demo.py` with steps 1 to 6 of the contract: no arguments, `rls_system()`, Postgres advisory lock, `_discard_enqueues()`, the checks of Phase 3, installation discovery after the read-only check, the seeding transaction with repository links owned by `DEMO_GITHUB_ORG` and `DEMO_DATA_SEEDED` as its last statement (metadata per data-model.md "Seeding record and ready record").
- [ ] T026 [US1] Add steps 7 to 9 to `admin_console/management/commands/provision_demo.py`: the import per project, failing unless every run succeeded and no linked advisory carries a sync error; recognition of catalogue advisories by key and author; the verification of contract step 8 over every task table; `DEMO_READY`; resume in state *seeded*; read-only run in state *ready*.
- [ ] T027 [US1] Add the output filter to `admin_console/management/commands/provision_demo.py`: catch every exception, one line per step, no traceback; replace the value of every secret entry of the outbound table and every password of a connection address, then apply `redact_secrets` (SEC-007).
- [ ] T028 [P] [US1] Create `admin_console/management/commands/demo_ready.py` per contract: local checks in the pod's own environment, then both records with the code's catalogue version.
- [ ] T029 [P] [US1] Create `dev/demo/generate_realm.py` and the generated `dev/demo/realm.json` per contracts/realm-definition.md "Content"; the generator fails on a catalogue string containing `${`. Compare the required-action list with a fresh export of the chart's Keycloak version and note the version in the generator.
- [ ] T030 [US1] Create the guard `dev/check_demo_realm.py` (regenerate in memory, compare) and wire it into `.pre-commit-config.yaml`, `.github/workflows/ci.yml` and `mise.toml`; list it in `CLAUDE.md`.
- [ ] T031 [chart] [US1] Add `demo.enabled` and `demo.realm.existingSecret` to `charts/advisoryhub/values.yaml`, `values.schema.json` and `README.md`, per contracts/chart-demo-values.md "Values".
- [ ] T032 [chart] [US1] Add `charts/advisoryhub/templates/job-demo-seed.yaml` and the `wait-for-demo` init container for web, worker and beat in `charts/advisoryhub/templates/_env.tpl`, per contracts/chart-demo-values.md "Resources"; no switch other than `demo.enabled`.
- [ ] T033 [chart] [US1] Add `charts/advisoryhub/ci/demo-values.yaml` and extend `dev/validate_chart.sh`: the demo values render and pass kubeconform; with `demo.enabled` false the manifests are byte-identical to before.

**Checkpoint**: quickstart part A passes for the command and the realm file.

---

## Phase 5: User Story 2 - Operator provisions the demo objects on GitHub (P1)

**Goal**: one script creates, reports and removes the demo repositories and draft advisories in
`advisoryhub-demo`.

**Independent Test**: with mocked HTTP, `provision` on an empty organization then `status`
reports a match; a second `provision` creates nothing (quickstart part A).

### Tests for User Story 2

- [ ] T034 [P] [US2] Tests in `tests/test_github_demo.py`, all with mocked HTTP: every refusal of contracts/github-demo-script.md "Refusals"; `provision` is idempotent and never publishes; recognition by key and author; a keyed advisory by another author or in another state is foreign; `status` exit codes; `cleanup` deletes only repositories both named and marked, by id, re-reading before each delete, never the `--keep` repository; `--dry-run` makes no writing call; the token value never appears in output or errors.

### Implementation for User Story 2

- [ ] T035 [US2] Create `dev/demo/github_demo.py`: token from `DEMO_GITHUB_TOKEN` only, value redaction, the refusals, the two organization-only custom properties (`advisoryhub-demo`, `advisoryhub-demo-provisioner`) per data-model.md "Objects on GitHub", and `status`.
- [ ] T036 [US2] Add `provision` to `dev/demo/github_demo.py`: repositories, marker, private vulnerability reporting, draft advisories with the catalogue key; use the `author` result of T003.
- [ ] T037 [US2] Add `cleanup` to `dev/demo/github_demo.py` per contract (`--keep` required and validated, `--include-unmarked`, confirmation unless `--yes`, delete by id); if T003 showed that advisories survive a deletion, close them first.

**Checkpoint**: the script passes its tests; it has not run against GitHub.

---

## Phase 6: User Story 3 - Deployer resets the demo by redeploying (P1)

**Goal**: a reset is "remove the release with its data, clear the publication repository,
deploy again", and gives the same demo.

**Independent Test**: on a local cluster, reset and compare with the first deployment
(quickstart C5); in CI, a seeded database is never re-seeded.

- [ ] T038 [P] [US3] Test in `admin_console/test_provision_demo.py`: in state *ready*, `provision_demo` prints the date of the seeding record and writes nothing, also when the catalogue version in the code is newer (it then fails `demo_ready`, and the message says to redeploy).
- [ ] T039 [chart] [US3] Add the render refusals of contracts/chart-demo-values.md "Render refusals" to `charts/advisoryhub/templates/_helpers.tpl`, with one refusal case each in `dev/validate_chart.sh`.
- [ ] T040 [US3] Write the reset procedure in `docs/operations/demo.md`: remove the release and its volume claims (bundled Postgres and Valkey persist otherwise, research R12), clear the publication repository, deploy again; "delete the Keycloak pod" as the recovery for a changed realm (research R10).

---

## Phase 7: User Story 5 - Presenter and penetration tester know how the demo differs (P3)

**Goal**: the runbook and the list of known differences.

**Independent Test**: a reader finds, in one document, how to bring the demo up, reset it, clean
up GitHub, and what differs from production.

- [ ] T041 [US5] Write the runbook `docs/operations/demo.md` (FR-038): prerequisites (organization `advisoryhub-demo`, private App installed there only, publication repository there, fine-grained token), the statement that the organization is fixed in `admin_console/demo_data.py` and that another one means changing that constant, the order of steps, the public password, what must never be done (run `provision_demo` by hand on a serving instance; load the realm file elsewhere).
- [ ] T042 [US5] Add the known differences to `docs/operations/demo.md` (FR-039): database role owns its tables, public shared password, no mail, registry lookup fails by design, no triage advisory on GitHub, audit entries name demo users at seeding time, GitHub-driven publication not shown.
- [ ] T043 [chart] [US5] Configure Keycloak for the demo in `charts/advisoryhub`: features `account` and `account-api` disabled, the ingress allow-list of contracts/chart-demo-values.md "Resources", both placeholders supplied to the Keycloak pod; complete the chart section of `docs/operations/demo.md`.

---

## Phase 8: Polish and cross-cutting

- [ ] T044 Update the canonical specification in the same pull request: `docs/specification/invariant.md` (`Enforced in` and `Tests` of INV-SEED-1 and INV-IMPL-1; the two actions in INV-AUDIT-3), `docs/specification/architecture.md` (§3.4, §7.3, §8.7, §8.9) and `docs/specification/requirements.md` (§7.5).
- [ ] T045 [P] Update `docs/operations/installation.md`, `docs/operations/maintenance.md`, `docs/contributing/README.md`, `README.md` and `CLAUDE.md` where they describe `seed_demo`, and add `provision_demo`, `demo_ready` and the realm guard.
- [ ] T046 [P] Reword `specs/002-demo-data-provisioning/spec.md` as the plan lists: "draft or triage" becomes "draft" for the demo GitHub advisories; the realm is re-imported when the Keycloak pod is replaced. Show the diff to the maintainer first.
- [ ] T047 Run the gates: `ruff check .`, `ruff format --check .`, mypy, `makemigrations --check --dry-run`, the `dev/check_*` guards, and the full test suite with `--create-db`; then quickstart part A.
- [ ] T048 Run `/speckit-security-review-branch` on the first pull request (Principle IX) and fix or disposition every finding; no release is tagged before the chart part is merged (SEC-009).
- [ ] T049 [chart] Validate on a local cluster with the maintainer's go-ahead (quickstart part C): provision GitHub, install with `demo.enabled=true`, check that the instance is closed during seeding, that the denied Keycloak paths do not answer (with doubled-slash and encoded variants), reset, cleanup. Then run `/speckit-security-review-branch` on the second pull request.

---

## Dependencies and execution order

- **Phase 1** first; T002 before any code. T003 can run any time before T036.
- **Phase 2** blocks all stories. T004 before T005; T006 to T009 are independent of each other.
- **US4 (Phase 3)** before US1: `provision_demo` calls its checks before the first write.
- **US1 (Phase 4)**: T023 before T024 before T025 before T026 before T027 (same files); T028 to
  T030 independent of them.
- **US2 (Phase 5)** depends only on Phase 2 and T003; it can run alongside Phases 3 and 4.
- **US3 and US5** depend on US1; their documentation tasks share `docs/operations/demo.md`
  (T040, then T041, T042, T043).
- **[chart] tasks** (T031 to T033, T039, T043, T049) wait for upstream #109 and form the second
  pull request.

### Parallel opportunities

- After T004: T005, T006, T007, T008, T009 together.
- Tests of one story together: T010 to T013; T019 to T022.
- T028, T029 while T025 to T027 are in progress.
- All of Phase 5 alongside Phases 3 and 4.

## Implementation strategy

1. **First pull request (application part)**: Phases 1 to 5, T038, T040 to T042, T044 to T048.
   The MVP inside it is Phases 1 to 4 without the chart tasks: a seeding step that is fully
   tested but that nothing deploys yet.
2. **Second pull request (chart part)**, after #109: T031 to T033, T039, T043, T049.
3. The feature is usable on a cluster only after the second pull request. No release is tagged
   in between.
