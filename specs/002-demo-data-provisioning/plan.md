# Implementation Plan: Demo data provisioning

**Branch**: `002-demo-data-provisioning` | **Date**: 2026-12-17 | **Spec**: [spec.md](./spec.md)

**Input**: Feature specification from `/specs/002-demo-data-provisioning/spec.md` (fifth revision)

## Summary

A demo instance of AdvisoryHub runs on a bundled, short-lived database, identity provider and
task queue. Its demo data is created once, at deployment, and a reset is a new deployment.

The plan adds four things:

1. a catalogue-generated realm definition for the bundled Keycloak, with a drift check;
2. a management command `provision_demo`, run by an opt-in deployment Job, which checks that the
   instance is bound to the demo and reaches nothing else, seeds a fresh database in one
   transaction, imports the demo advisories from GitHub, verifies the result and records "demo
   ready";
3. an operator script for the demo GitHub organization (provision, status, cleanup);
4. a new invariant INV-SEED-1 that states what demo seeding may write around the application's
   operations, landed before any code relies on it.

No new table. Two audit actions, one settings constant.

## Decisions by the maintainer (2026-12-17)

| # | Point | Decision |
|---|---|---|
| D1 | Plain group names need the OIDC group-format change (issue #79, branch `001-oidc-group-format`). | #79 is merged first; this feature builds on it. |
| D2 | The chart part needs upstream pull request #109, which is open. | The application part is delivered first, the chart part after #109. |
| D3 | The spec says App installations must be on "the catalogue's organization"; the catalogue named none. | The allowed demo organization is hardcoded in the catalogue (`DEMO_GITHUB_ORG = "advisoryhub-demo"`) and named in the runbook. The instance and the script act on that organization only. |
| D4 | GitHub documents that an admin does not file a private report on their own repository. | Fallback: the catalogue holds draft advisories only. The one triage advisory is dropped; no second account. |

Consequences for the spec, to be applied in the implementing pull request:

- "draft or triage" becomes "draft" for the demo GitHub advisories (user story 2, FR-026,
  key entities). The spec's assumption already names this fallback.
- The realm is re-imported when the Keycloak pod is replaced, not at every container restart
  (corrected by the research).

## Technical Context

**Language/Version**: Python 3.14

**Primary Dependencies**: Django 5.2 LTS, Celery, mozilla-django-oidc, `requests` (already a
dependency; used by the GitHub script). Helm chart `charts/advisoryhub` with, after upstream
#109, the subcharts `postgres`, `valkey` and `keycloak`. No new dependency.

**Storage**: PostgreSQL. No new table or column; two new `Action` values (one migration altering
the `choices` of both log tables).

**Testing**: pytest against PostgreSQL. GitHub is mocked; no test needs a real identity
provider, mail server, cluster or Git remote. The checks that need a non-superuser role reuse
the setup of the existing row-level-security test.

**Target Platform**: Linux containers on Kubernetes (the chart); the GitHub script runs on the
operator's machine.

**Project Type**: Django web application with a Helm chart and operator scripts under `dev/`.

**Performance Goals**: the seeding step finishes within the Job deadline (minutes; about 100
advisories, 40 users, 3 GitHub advisories). No request-path change.

**Constraints**: no demo-only behaviour in the request path; no new environment variable; the
audit service stays unable to write a past date; the dev-only reset refuses outside dev and
test; rendered manifests unchanged when `demo.enabled` is false.

**Scale/Scope**: 20 projects, 39 users plus one admin, 21 groups, 2 repositories, 3 GitHub
advisories (drafts).

## Constitution Check

*GATE: Must pass before Phase 0 research. Re-check after Phase 1 design.*

| Principle | Status | Evidence |
|---|---|---|
| I. Specification is the source of truth | Pass, with work | The implementing pull request updates `invariant.md` (INV-SEED-1, preamble, five Related links, INV-IMPL-1 enforcement paths, INV-AUDIT-3 list), `architecture.md` §3.4, §7.3, §8.7, §8.9, `requirements.md` §7.5, and the operations docs. No deviation from the feature spec is left open (D3 follows its wording). |
| II. Invariants are not worked around (NON-NEGOTIABLE) | Pass, by order of commits | Today's `seed_demo` already writes around INV-LIFECYCLE-2, INV-LIFECYCLE-3, INV-OIDC-1 and INV-AUDIT-1 (trigger bypass). INV-SEED-1 was decided by the maintainer on 2026-12-17. It lands as the **first commit** of the implementing pull request, before any code relies on it. The plan removes the trigger bypass from seeding. |
| III. Server-side authorization and auditability (NON-NEGOTIABLE) | Pass | No change to request-path authorization. The audit table is only inserted into. Seeding is recorded by two durable audit entries. |
| IV. Immutable versioning and publication integrity (NON-NEGOTIABLE) | Pass | Seeded published advisories are listed by id in the seeding record (INV-SEED-1 prevails over INV-LIFECYCLE-3 for these rows only). Nothing is pushed during seeding. Versions are created by the existing signal. |
| V. Secrets and untrusted input never leak (NON-NEGOTIABLE) | Pass | Command output and the GitHub script redact; the script replaces token values. LLM duplicate detection must be off (checked). The demo password is public by decision (FR-035) and grants nothing outside the demo. |
| VI. Test-backed changes against PostgreSQL | Pass | Every row of quickstart part A is a test. GitHub mocked. One migration. |
| VII. Strict-CSP, server-rendered simplicity | Not affected | No template, script or style change. |
| VIII. Red team before plan | Pass | Gate decision below. |
| IX. Security review | Plan review done; all findings answered in the plan | The change touches areas of Critical-tier invariants (audit, OIDC, lifecycle, secrets). `/speckit-security-review-plan` ran on 2026-12-17: see "Security review of the plan" below. `/speckit-security-review-branch` runs after implementation. |

**Red-team gate (2026-12-17)**: SATISFIED. Triggers matched: `ai_llm`, `immutability_audit`,
`multi_party`, `contracts`. Reports: four runs, newest
[red-team-findings-2026-12-17.md](./red-team-findings-2026-12-17.md); all pass checks V1 to V4;
all 85 findings dispositioned by the maintainer in
[red-team-dispositions-2026-12-17.md](./red-team-dispositions-2026-12-17.md). No red team has
run on the fifth revision of the spec itself: it was written with the maintainer in answer to
the fourth run.

**Technical constraints**: "A new or changed knob MUST be reflected on every surface." The plan
adds no application knob. `ALLOW_DEV_SEED` is a constant per settings module, not read
from the environment. The chart value `demo.enabled` goes into `values.yaml`,
`values.schema.json` and the chart README.

**Result**: no violation to justify. Complexity Tracking is empty.

**Re-check after Phase 1**: unchanged. The design adds no table, no service, no dependency and
no request-path behaviour.

## Open questions from the dispositions, resolved or carried

| OQ | Question | Result |
|---|---|---|
| OQ-1 | Can the chart keep the instance closed until "demo ready"? | Yes, with the `wait-for-migrations` pattern of #109 (research R11), in the chart part (D2). |
| OQ-2 | Does a past-dated insert pass every protection of the audit table? | From reading, yes: no insert trigger, default, constraint or row-level security (R5). A test under a non-superuser role confirms it. |
| OQ-3 | Can the realm definition switch off all self-service? | Partly. Realm file plus two server options plus ingress paths (R10). The required-action list is checked against the chart's Keycloak version during implementation. |
| OQ-4 | How does the script get its credential, and how is it redacted? | Environment variables only; values replaced in all output (contract). |
| OQ-5 | Fixed CVE identifier against an uncleared publication repository | No collision from seeding, which pushes nothing; the reset clears the repository (R12). |
| OQ-6 | Does repository deletion remove draft advisories? Can the provisioning identity report on its own repository? | Deletion: not documented; manual test before implementation (quickstart C1); if advisories survive, the cleanup closes them first. Self-report: no longer needed (D4). |
| OQ-7 | Order relative to issue #79 | #79 first (D1, decided). |
| OQ-8 | Who does GitHub report as author? | Assigned by GitHub, not settable. Only one kind is left (a draft created with the provisioning token); confirmed in the same manual test. |

## Project Structure

### Documentation (this feature)

```text
specs/002-demo-data-provisioning/
├── plan.md
├── research.md
├── data-model.md
├── quickstart.md
├── contracts/
│   ├── provision-demo-command.md
│   ├── github-demo-script.md
│   ├── realm-definition.md
│   └── chart-demo-values.md
└── tasks.md                     # by /speckit-tasks
```

### Source Code (repository root)

```text
admin_console/
├── demo_data.py                           # catalogue (from da3968d) + version, realm, admin
├── demo_checks.py                         # NEW: binding, outbound table, protections, state
├── management/commands/
│   ├── seed_demo.py                       # reuse seeding; reset guard; no trigger bypass
│   ├── provision_demo.py                  # NEW
│   └── demo_ready.py                      # NEW
├── test_demo_data.py  test_demo_checks.py  test_provision_demo.py  test_seed_demo.py
audit/
├── models.py                              # Action.DEMO_DATA_SEEDED, Action.DEMO_READY
└── migrations/00NN_alter_…_action.py
advisories/models.py                       # reset helpers check ALLOW_DEV_SEED
common/enqueue.py                          # _discard_enqueues(), private
config/settings/{base,dev,test}.py         # ALLOW_DEV_SEED
audit/services.py                          # redact_secrets: github_pat_ token form
dev/
├── demo/
│   ├── generate_realm.py                  # NEW
│   ├── realm.json                         # NEW, generated
│   └── github_demo.py                     # NEW
└── check_demo_realm.py                    # NEW guard (prek, CI, mise)
tests/
├── test_demo_realm.py
└── test_github_demo.py
charts/advisoryhub/                        # after #109
├── values.yaml  values.schema.json  README.md
├── templates/job-demo-seed.yaml           # NEW
├── templates/_env.tpl  _helpers.tpl       # wait-for-demo, render refusals
└── ci/demo-values.yaml                    # NEW
docs/
├── specification/{invariant,architecture,requirements}.md
└── operations/{demo.md (NEW runbook), installation.md, maintenance.md}
```

**Structure Decision**: no new app. The seeding stays in `admin_console`, where `seed_demo`
lives. The checks get their own module so that tests can call them without the command. Scripts
that do not run on the instance stay under `dev/demo/`.

## Design notes

- **INV-SEED-1 first.** Text as decided on 2026-12-17: what demo seeding may write (triage and
  published inserts, projects without an audit entry, memberships, marked past-dated audit
  entries), over which invariants it prevails, the two audit records, and that the dev-only
  reset refuses under production settings. Its `Enforced in` and `Tests` fields name the files
  above.
- **One seeding path.** `provision_demo` calls the same functions as `seed_demo`. The functions
  that write fictitious GitHub rows are not called. `seed_demo` loses the early return that
  skipped the anchor advisories on a fresh database.
- **Checks before writes.** Steps 1 to 5 of the command contract write no demo data. The
  outbound table is the single place that says which settings may point where.
- **Import errors are failures.** The existing import counts errors and returns a status; the
  command fails unless every run is `succeeded` and no linked advisory carries a sync error.
- **Registry stopgap.** `PMI_API_BASE_URL` on an `.invalid` host makes the periodic lookup fail,
  which keeps the seeded repository links (an empty success would remove them).
- **What stays out.** No reset or teardown inside the instance, no stand-in registry, no
  demo-only branch in views, no change to `audit.services.record`.

## Delivery

Two pull requests, each ending with the security review of the branch.

1. **Application part** (after #79): INV-SEED-1 commit, catalogue, checks, the two commands,
   reset guard, realm generator and guard, GitHub script, specification and docs. Fully tested
   without a cluster.
2. **Chart part** (after upstream #109): `demo.enabled`, seeding Job, `wait-for-demo`, Keycloak
   options and ingress paths, render refusals, runbook completion.

**Release gate (SEC-009)**: no release is tagged between the two parts. `provision_demo` alone
cannot keep an instance closed, and the runbook says not to run it by hand on a serving
instance.

One manual test in the demo GitHub organization (quickstart C1) comes before the GitHub script
is written. It acts on GitHub and needs a go-ahead.

## Security review of the plan

Run on 2026-12-17 by an independent reviewer; report:
[security-review-plan-2026-12-17.md](./security-review-plan-2026-12-17.md). 14 findings: 0
critical, 4 high, 4 medium, 6 low.

| Finding | Severity | Result |
|---|---|---|
| SEC-001 `seed_demo` without `--reset` unguarded | high | Fixed in the plan: the whole command is guarded; seeding functions need a token; the past-dated insert is confined. |
| SEC-002 checks only in the Job | high | Fixed: `demo_ready` repeats the local checks in every pod; per-workload `extraEnv` refused. |
| SEC-003 organization derived from `PUB_REPO_URL` | high | Fixed by decision D3: the organization is a constant of the catalogue; the publication repository and every App installation must be on it. Also: strict parser, read before write, exact API address, catalogue repositories present and marked before any write. The deny list is now only a check on the constant. |
| SEC-004 state *ready* skipped the GitHub check | high | Fixed: the read-only GitHub check runs at every run. |
| SEC-005 published check and author recognition dropped | medium | Fixed: both restored; owner-only property for the provisioning login. With D4, a keyed advisory in triage is always foreign. |
| SEC-006 outbound table misses environment names | medium | Fixed: environment entries, effective values, second drift test. |
| SEC-007 output redacted by pattern only | medium | Fixed: redaction by value, no traceback, `github_pat_` added to `redact_secrets`. |
| SEC-008 Keycloak exposure by prefix | medium | Fixed: exact allow-list, render refusals. Behaviour of the ingress controller is tested by hand. |
| SEC-009 split delivery | low | Fixed: release gate; no switch on `wait-for-demo`. |
| SEC-010 settings module selectable | low | Fixed for the chart; outside the chart a residual limit, stated in research R7. |
| SEC-011 no lock, two definitions of ready | low | Fixed: advisory lock; one definition. |
| SEC-012 `discard_enqueues` general | low | Fixed: private, import test, all task tables verified. |
| SEC-013 script token and deletion checks | low | Fixed: fine-grained token only, delete by id. The reporter token no longer exists (D4). |
| SEC-014 realm placeholders | low | Fixed: placeholder count test, exact redirect address, render refusal. Keycloak's handling of an unresolved placeholder is not verified. |

No finding is recorded as an accepted risk. The fixes are changes to this plan's artifacts; none
is implemented or tested yet.

## Complexity Tracking

No violation.
