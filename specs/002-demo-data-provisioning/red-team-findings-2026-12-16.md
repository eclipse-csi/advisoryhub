# Red Team Findings: Demo data provisioning for a production-like deployment (second run)

**Session**: RT-002-demo-data-provisioning-2026-12-16
**Target**: `specs/002-demo-data-provisioning/spec.md`, revision of 2026-12-16 (working tree, not
yet committed): teardown as a full reset that keeps database and schema
**Date**: 2026-12-16
**Maintainer**: Lukas Pühringer
**Lenses**: Authorization & Trust-Boundary Adversary; Publication Integrity Adversary; Audit &
Immutability Adversary; Secrets & Untrusted Input Adversary; AI/LLM Adversary
**Selection method**: auto (triggers `ai_llm`, `immutability_audit`, `multi_party`, `contracts`;
5 lenses matched)
**Supporting context**: the first report (`red-team-findings-2026-12-15.md`), the migrations that
create triggers, policies, partitions and baseline rows, `audit/`, `common/rls.py`,
`publication/`, `ghsa/`, `charts/advisoryhub`, `docs/operations/running-in-production.md`,
`docs/specification/invariant.md`, the seeding command on `main` and in local commit `da3968d`
**Wall-clock**: about 4 minutes for the lens runs

## 1. Session Summary

*Written by the session runner. Dispositions were confirmed by the maintainer on 2026-12-17 (§3).*

Twenty new findings: 2 critical, 9 high, 8 medium, 1 low. The AI/LLM lens found nothing new.
They reduce to fifteen distinct issues (column "Issue"). Of the 22 findings of the first run,
none is fully resolved by the rewrite: 15 are partly resolved and 7 still hold (§2, "Earlier
findings").

The rewrite traded one class of problem for another. Marker forgery in the realm and the
database, the teardown order and the audit-trigger bypass in seeding are addressed. The new
design, a tool that empties every table with its own database credential, raises three problems
that outweigh them:

- It conflicts with the specification as written. INV-AUDIT-1 names audit pruning as "the sole
  sanctioned removal path", and INV-IMPL-1, -2 and -5 forbid deleting advisories, audit entries
  and versions. The spec lists INV-AUDIT-1 as unchanged. Constitution Principle II requires the
  invariant to be revisited first (F2-011).
- The demo declaration sits on the instance, but the tables are emptied through a separate
  credential that nothing binds to that instance's database (F2-001).
- "The least-privilege role documented for production" is the table owner by shipped default, so
  the instance already holds the power the spec says stays with the operator (F2-003, F2-012,
  F2-016).

Checked by the session runner: the quoted wording of INV-AUDIT-1, INV-IMPL-1 and INV-IMPL-2, the
row-level scope of the triggers (update and delete only), and the production documentation's
statement that the shipped default keeps the app connecting as the table owner. Everything else
is the lenses' reading of code and documentation. Nothing was run; statements about GitHub, the
identity provider and PostgreSQL locking are inference.

## 2. Findings

IDs are `F-RT-002-demo-data-provisioning-2026-12-16-NNN`, shortened to `F2-NNN`. `F-NNN` refers
to the first report. Requirement numbers are those of the revised spec. Status was filled in
on 2026-12-17.

### Authorization & Trust-Boundary Adversary

| ID | Severity | Location | Finding | Suggested resolution | Issue | Status |
|----|----------|----------|---------|----------------------|-------|--------|
| F2-001 | CRITICAL | FR-003, FR-018, FR-034, FR-024, US3 | The database is the only wiped target without a declaration of its own. The declaration is read from the instance through a command channel; the tables are emptied through a separate database credential. With realm, organization and instance correctly declared and only the connection string wrong, teardown empties every table of a real database, audit log included. US3 promises a refusal that no requirement delivers; FR-006 guards provisioning only. | Bind the reset to the declared instance: run it only over the instance's own connection, or prove that both channels reach the same database. Add a US3 scenario and an SC-006 case. | N2 | out-of-scope |
| F2-002 | HIGH | FR-003, FR-004, FR-019, Key Entities | The declaration is a copyable string. It travels with a realm export, with copied deployment values and with a template organization. The tool does not check that the realm is the issuer the declared instance logs in against, nor that the organization is the account of the instance's GitHub App. A staging realm created from the demo realm's export loses every user when one setting is off. The declaration also does not state exclusivity. | Derive realm and organization from the declared instance's effective configuration and refuse on mismatch. Bind the declaration to the target's own immutable identifier; refuse a realm with clients beyond an allow-list. | N4 | out-of-scope |
| F2-003 | HIGH | FR-025, FR-014, FR-024, SC-010, Assumptions | The documented shipped default has the app connect as the table owner. An owner can empty tables and disable triggers. On a default deployment a tester who compromises the instance holds the power the spec reserves for the operator, and SC-010 is false. With split roles, the owner credential still lives in the cluster for the migration job. | Make the non-owner application role a tool-verified prerequisite, and state where the owner credential lives and whether it is in pentest scope. | N3 | accepted-risk |
| F2-004 | MEDIUM | FR-024, FR-004, FR-005, FR-032, Assumptions | Nothing bounds or verifies the reach of the tool's credentials (GitHub token over several organizations, server-wide realm administrator, database administrator). The maintainer go-ahead is an assumption, not tied to the run. FR-005 still names no blocking settings, although the registry address defaults to production and mail must go to a sink. | Target-scoped credentials, refused when broader. A go-ahead bound to the dry-run result. List the blocking settings. | N4 | spec-fix |
| F2-005 | LOW | FR-010, FR-018, INV-OIDC-1, Assumptions | Seeding writes a superuser and group memberships directly, while INV-OIDC-1 names the login as the sole writer of group membership (exposure limited to the time before first login). The restored "unsorted" project is bound to the admin group named in the instance's settings, which an outside tool does not know. | Restore baseline rows with the instance's own code and settings. Seed users without flags and memberships, or record the deviation. | N5, N15 | accepted-risk |

### Publication Integrity Adversary

| ID | Severity | Location | Finding | Suggested resolution | Issue | Status |
|----|----------|----------|---------|----------------------|-------|--------|
| F2-006 | HIGH | FR-008, FR-005, FR-020, FR-021, FR-024 | Same as F-006, and worse: an empty repository cannot be published to, and the instance's push credential is not a prerequisite and does not survive deletion of the repository. New: teardown deletes the repository under an instance that is never restarted, so with the publication readiness probe on, the instance turns not-ready and FR-005 blocks the provisioning that would recreate the repository. | Initialise the repository on the configured branch; verify the instance can clone and push; name a push credential that survives delete-and-recreate; relate FR-005 to the probe. | N8 | accepted-risk |
| F2-007 | HIGH | FR-006, FR-013, FR-023, SC-004, SC-005, Edge Cases | "Empty" and "only seeded data" are not stable on a running instance. Webhook deliveries, the periodic registry sync (which also modifies the baseline project row) and public intake write rows with no demo user involved. The end-state check can fail on any run, and a repeated provisioning finds foreign rows and is sent to teardown, which makes US1 scenarios 5 and 6 unreachable. | Define which tables and rows the checks count. State that "freshly deployed" holds at the moment of the check, and bound how often teardown may need repeating. | N9 | spec-fix |
| F2-008 | MEDIUM | FR-018, FR-021, FR-022, SC-008, Clarifications | The task queue is not reset and workers keep running. Task messages carry integer keys. If sequences restart, a redelivered publication message can run against a different, re-provisioned task with the same key and push without user action; an in-flight reconcile can resurrect a row. Advisory IDs are random and not reused. Long syncs may hold locks the emptying needs (inference). | Do not restart sequences, or drain the queue and wait for in-flight tasks. Add a lock timeout so a blocked reset fails cleanly. | N10 | spec-fix |
| F2-009 | MEDIUM | FR-008, FR-010, FR-012, FR-013, FR-028 | Same as F-008: a GitHub advisory has no client-chosen ID, so a create whose answer is lost is duplicated on resume. Public demo repositories let any GitHub user file reports that the instance imports; verification then fails, and status does not list extra advisories. | An idempotency key in the advisory text. Define how verification and status treat unlisted advisories. Accept outsider reports as a known difference or make the repositories private. | N11 | spec-fix |
| F2-010 | MEDIUM | FR-015, SC-011, FR-033 | SC-011 requires time-to-publish figures that only directly inserted "published" advisories can supply. They have no publication task and no push, so the database shows published advisories the publication repository does not contain (INV-LIFECYCLE-3). "Seeded history" in the known differences does not say this. | List it as a known difference, or push the seeded advisories through the real pipeline. | N12 | accepted-risk |

### Audit & Immutability Adversary

| ID | Severity | Location | Finding | Suggested resolution | Issue | Status |
|----|----------|----------|---------|----------------------|-------|--------|
| F2-011 | CRITICAL | Header ("INV-AUDIT-1 unchanged"), FR-018, FR-024, Assumptions | The tool erases the whole durable ledger while the spec lists INV-AUDIT-1 as unchanged. The invariant names audit pruning as the sole sanctioned removal path, recorded in the ledger itself. The reset is a second, unrecorded path, and it also removes advisories and versions against INV-IMPL-1, -2 and -5. The technical assumption (emptying bypasses the row-level triggers) is correct, which is the problem: Principle II requires the invariant to be revisited, not worked around. After the reset no record exists of who reset what. | Before planning, amend `invariant.md` and list the invariants as affected: a carve-out for a full reset on a declared demo instance, or a statement on emptying. The reset writes a first ledger entry (operator, instance id, time), plus an operator-side run record. | N1 | out-of-scope |
| F2-012 | HIGH | FR-024, FR-025, FR-034, SC-010, US1 scenario 7 | Same root as F2-003, with detail: the chart's migration job uses the same secret as the app, so there is one database credential. The tool's "separate" credential then has the same power as one on the instance, and FR-034 cannot be enforced by a check in the image when the emptying is plain SQL from outside. Whether the app's own partition maintenance works without ownership is open (inference). | State the role model as a prerequisite and preflight check, or list "instance role can empty the audit log" as a known difference, reword SC-010 and scope FR-034 to what is enforceable. | N3 | accepted-risk |
| F2-013 | HIGH | FR-018, FR-023, SC-004, Assumptions ("Baseline rows are few") | "Empties every table" is wrong about what schema setup leaves: the migration records (emptied, the next deployment's migration fails), content types and permissions, the admin group named in the instance's settings, and the partitioned access log. A tool that restores baseline rows from outside duplicates migration logic and drifts. Sequence handling is unspecified. | Define the reset by an explicit rule (application data only; schema-derived tables and partitions kept; sequences stated) and derive the baseline from the instance, for example a command guarded by the demo declaration. | N5 | out-of-scope |
| F2-014 | MEDIUM | FR-006, FR-012, FR-014, FR-023, FR-028 | The spec never mentions the row-level-security principal. Without it, reads of advisories and their child tables match no rows, also for the table owner. Seeding does not set it, so its guards go blind and its inserts probably fail (inference). The tool's own emptiness check, status and end-state check would count zero advisories whatever is there. | Seeding runs under the trusted system principal; every tool-side read sets the admin principal. Acceptance scenario: the emptiness check sees advisories under the required role. | N6 | spec-fix |
| F2-015 | MEDIUM | FR-016, FR-034, SC-011, Assumptions | The triggers allow a backdated insert, but the audited path does not: the timestamp is set automatically and the audit service takes none. FR-016 needs either an insert around the service (and around validation and redaction) or a new backdating capability in the production image, present on every instance. The fabricated entries are attributed to the demo admin. | Specify backdating as a guarded capability (refused without the demo declaration, validated and redacted, defined marker), noted in `invariant.md`. Otherwise take the fallback now and drop the audit-derived figures. | N7 | new-OQ |

### Secrets & Untrusted Input Adversary

| ID | Severity | Location | Finding | Suggested resolution | Issue | Status |
|----|----------|----------|---------|----------------------|-------|--------|
| F2-016 | HIGH | FR-025, FR-024, FR-014, SC-010, Assumptions | Same root as F2-003: the spec requires the tool's credential to be "a different one", not that the instance holds no role of equal power. One secret with the owner's credential is mounted in every pod, the migration job included. "Outside pentest scope" then covers a credential that is on the instance. | Role split as a prerequisite; the owner credential in no secret mounted by the app; preflight proves the instance's role cannot empty or alter the audit table. | N3 | accepted-risk |
| F2-017 | HIGH | FR-003, FR-004, FR-024, FR-005, Assumptions | Same root as F2-004 and F-016: each credential is described by what it can do, never by what it must not reach. The declaration proves the named target is a demo, not that the credential is confined to it; no deny list exists for realm or database. | Bounded credentials as prerequisites; preflight refuses what it can show to be over-scoped; the runbook says which bounds cannot be verified. | N4 | spec-fix |
| F2-018 | HIGH | FR-005, FR-029, FR-033, Assumptions | Same as F-017: no list of the secrets allowed on an instance that testers attack, no demo-only rule, no rotation. Preflight's settings list omits Eclipse account credentials, the LLM key, mail credentials and the publication credential. Delete-and-recreate of the publication repository pushes operators towards a broad token on the instance. | A requirement and runbook section listing the allowed secrets, demo-only and rotated after each test. Enumerate the preflight checks, fail closed, and state the intended network exposure. | N8, N16 | spec-fix |
| F2-019 | MEDIUM | FR-026, FR-005, FR-027, FR-028 | Same as F-018: FR-026 covers tool credentials on three surfaces only, and has no success criterion. In addition, the existing redactor would not catch a database connection string or a fine-grained GitHub token in an upstream error. | Widen FR-026 to every secret handled or read, on every surface. Success criterion with sentinel credentials and forced failures. | N13 | spec-fix |
| F2-020 | MEDIUM | FR-020, FR-006, FR-008, FR-027, FR-028, Key Entities | Who can write the repository marker and the declaration is unstated. A stripped marker lets a public demo repository survive the reset and blocks the next provisioning, with no sanctioned way out. Status and dry run print tester-controlled names into the listing a maintainer approves. | Marker and declaration writable only with credentials absent from the instance, or match on the repository's immutable id recorded at provisioning. State the recovery path; escape control characters in output. | N14 | spec-fix |

### AI/LLM Adversary

No new finding. F-021 and F-022 of the first report still hold (see below).

### Distinct issues

| Issue | Findings | Summary |
|-------|----------|---------|
| N1 | F2-011 | The reset conflicts with INV-AUDIT-1 and INV-IMPL-1, -2, -5 as written, and leaves no record |
| N2 | F2-001 | The database credential is not bound to the declared instance |
| N3 | F2-003, F2-012, F2-016 | The instance's role is the table owner by default and can already empty the audit log |
| N4 | F2-002, F2-004, F2-017 | The declaration is copyable; credentials are unbounded; the go-ahead is not enforced |
| N5 | F2-013, F2-005 | "Empty every table" and "baseline rows" are ill-defined |
| N6 | F2-014 | Row-level security makes seeding and the tool's checks blind |
| N7 | F2-015 | Backdated audit inserts need a new capability in the audit service |
| N8 | F2-006, F2-018 | Publication repository unusable as specified; credential life cycle; readiness deadlock |
| N9 | F2-007 | "Empty" is not a stable state of a running instance |
| N10 | F2-008 | Task queue not reset; key reuse; locks |
| N11 | F2-009 | No idempotency key for demo GitHub advisories; outsider reports |
| N12 | F2-010 | Seeded published advisories are absent from the publication repository |
| N13 | F2-019 | Secret-handling requirement too narrow and untested |
| N14 | F2-020 | Marker and declaration writability; untrusted output |
| N15 | F2-005 | Seeded superuser and memberships against INV-OIDC-1 |
| N16 | F2-018, F-021, F-022 | Preflight settings not enumerated (LLM feature, mail, captcha); known differences incomplete |

### Earlier findings (first report) against the revised spec

Assessed by the lenses, not by the maintainer.

| Status | Findings |
|--------|----------|
| Partly resolved | F-001, F-002, F-003, F-004, F-005, F-007, F-009, F-010, F-011, F-012, F-013, F-015, F-016, F-019, F-020 |
| Still holds | F-006, F-008, F-014, F-017, F-018, F-021, F-022 |
| Resolved | none |

## 3. Resolutions Log

Dispositions confirmed by the maintainer (Lukas Pühringer) on 2026-12-17, against the fifth
revision of the spec. Full table and open questions:
[`red-team-dispositions-2026-12-17.md`](./red-team-dispositions-2026-12-17.md).

- F2-001: **out-of-scope**. No tool holds a database credential.
- F2-002: **out-of-scope**. No demo declaration; binding is checked from facts (FR-011).
- F2-003: **accepted-risk**. The role owns its tables, as in the shipped default; listed in FR-039; FR-017 and FR-025 limit what the feature adds.
- F2-004: **spec-fix**. FR-031; no realm or database credential remains.
- F2-005: **accepted-risk**. INV-SEED-1 (memberships).
- F2-006: **accepted-risk**. As F-006.
- F2-007: **spec-fix**. "Fresh" defined over users, advisories and projects (FR-013); instance closed (FR-010).
- F2-008: **spec-fix**. The task queue is removed with the release (FR-034); jobs queued by seeding are discarded (FR-010).
- F2-009: **spec-fix**. FR-028; foreign reports are reported, not failed on (FR-023, FR-032).
- F2-010: **accepted-risk**. As F-009.
- F2-011: **out-of-scope**. Nothing is removed from a running instance (FR-001).
- F2-012: **accepted-risk**. As F2-003.
- F2-013: **out-of-scope**. No table is emptied.
- F2-014: **spec-fix**. FR-016.
- F2-015: **new-OQ**. Direct insert in the seed, audit operation unchanged (FR-020); to be confirmed: OQ-2.
- F2-016: **accepted-risk**. As F2-003.
- F2-017: **spec-fix**. As F2-004.
- F2-018: **spec-fix**. FR-036, FR-012.
- F2-019: **spec-fix**. FR-024, SC-011.
- F2-020: **spec-fix**. FR-027, FR-030, FR-033.

The findings of the first report are dispositioned in that report.

## 5. Session metadata

```yaml
session_id: RT-002-demo-data-provisioning-2026-12-16
target: specs/002-demo-data-provisioning/spec.md
target_revision: working tree of 2026-12-16 (full reset, database and schema kept)
previous_session: RT-002-demo-data-provisioning-2026-12-15
triggers_matched: [ai_llm, immutability_audit, multi_party, contracts]
trigger_note: ai_llm is incidental ("Claude Doc" in the input line); the lens found nothing new
lenses_run: 5
lens_failures: 0
findings_total: 20
findings_dropped_over_bound: 0
by_severity: {CRITICAL: 2, HIGH: 9, MEDIUM: 8, LOW: 1}
earlier_findings: {resolved: 0, partly_resolved: 15, still_holds: 7}
resolutions: {spec-fix: 9, accepted-risk: 6, new-OQ: 1, out-of-scope: 4}
resolution_walk: completed 2026-12-17
unresolved: 0
```
