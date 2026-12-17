# Red-team findings: demo data provisioning (fourth spec revision)

**Session**: `RT-002-demo-data-provisioning-2026-12-17`

**Target**: [`spec.md`](./spec.md), fourth revision of 2026-12-16 (working tree, not committed)

**Date**: 2026-12-17 (reviewers dispatched 2026-12-16)

**Maintainer**: Lukas Pühringer

**Lenses**: Authorization & Trust-Boundary, Publication Integrity, Audit & Immutability,
Secrets & Untrusted Input, AI/LLM. Four reviewers; the AI/LLM lens was carried by the secrets
reviewer. 0 failed.

**Selection method**: auto (same lenses as the three earlier sessions)

**Supporting context**: the third report; `docs/specification/`; the constitution; `seed_demo` on
`main` and in local commit `da3968d`; upstream PR #109 at `3a92306`

**How it was checked**: the reviewers read code and documents and ran nothing. Statements about
GitHub and Keycloak behaviour are inference unless a file is cited.

## 1. Session summary

21 findings: 0 critical, 4 high, 13 medium, 4 low. All were dispositioned on 2026-12-17 (§4). The AI/LLM lens found
nothing new.

Of the 22 findings of the third run, 8 are gone and 14 are partly resolved; none still holds
unchanged.

| Issue | Findings | What is wrong |
|---|---|---|
| Q1 No actor for seeded operations | F4-001, F4-011, F4-005 | FR-018 asks for users without groups and for advisories created "through the application's own operations". Those operations authorize the acting user from group membership, so before any login every such call is refused. Reported independently by two reviewers. |
| Q2 "Seeded" is not "ready" | F4-006, F4-007, F4-008 | The seeding record is written before the import. A rerun after a failed import only reports, the import does not raise on GitHub errors, and the instance can open with no GitHub-linked advisories. Jobs enqueued during seeding and the installation discovery are unspecified. |
| Q3 Affected invariants incomplete | F4-012, F4-014, F4-015 | Project creation and published inserts touch INV-AUDIT-3; seeded triage rows touch INV-LIFECYCLE-2 and INV-AUDIT-4; the helper of FR-025 belongs to INV-AUDIT-1. "A development setup" and "both audit protections" are undefined. Only one amendment carries a maintainer decision. |
| Q4 Outbound reach not closed | F4-016, F4-002, F4-017, F4-018, F4-019 | The publication remote is neither bound nor checked, and its documented default is the real advisories repository. The App's installations are not verified. The mail-sink rule is not decidable. FR-012 is a list, not a rule (error reporting, CSP reports, GitHub API host). |
| Q5 Demo state outlives the switch | F4-003, F4-015 | Switching demo data off on a seeded database removes every guard. Audit pruning can delete the seeding record and leave the instance closed. |
| Q6 Remaining details | F4-004, F4-009, F4-010, F4-013, F4-020, F4-021 | Identity-provider paths other than the console; "recognisable as seeded" has no carrier; verification passes on existence only; the backdating rule is not decidable; redaction patterns miss some secret forms. |

## 2. Findings

Status of every finding: see §4 (dispositioned on 2026-12-17).

### Authorization & Trust-Boundary

| ID | Severity | Location | Finding | Suggested resolution |
|---|---|---|---|---|
| F4-001 | HIGH | FR-018, FR-016, US1.2 | Seeded users hold no groups, yet dismiss, promote, flag, submit for review and review decisions authorize the acting user from the group mirror. Every such call is refused before a login. The implementer must write memberships temporarily (INV-OIDC-1), add a bypass (INV-AUTH-1) or insert rows directly; the audit log then names users who had no rights. | Name the actor: a system actor on a listed set of services with no user in the audit entry, or an approved exception. No seeded audit entry names a demo user. |
| F4-002 | MEDIUM | FR-011, FR-036, FR-022 | The application has no "GitHub organization" setting; discovery records every installation the App has. FR-011 can only compare a typed value, and "installed on the demo organization only" is never checked. An App also installed on a real organization gives a public-password instance a credential for that organization's private advisories. | Ask GitHub: every installation of the App belongs to the catalogue organization, at every run. |
| F4-003 | MEDIUM | FR-008, FR-010, FR-012, FR-014 | All guards hang on the deployment switch. Switching demo data off on a seeded release leaves an ordinary instance on a database with never-pushed published advisories and catalogue-email users; a later login with a matching verified email inherits their grants. | Make the seeding record a latch that the application or an always-run check reads; or require that a seeded database is never reused. |
| F4-004 | LOW | FR-036, FR-007 | Only the "administration console" is kept unreachable. The bundled Keycloak's admin API, master realm and account API sit on the same public host (inference). | Only the demo realm's login, token, key and logout endpoints are reachable from outside; add an acceptance check. |
| F4-005 | LOW | FR-018, US1.4, FR-039 | Until first logins the instance has no admin and no team member; rights depend on the realm's group names matching the seeded group rows exactly, which nothing verifies. | Verify that the realm's group names, after the instance's group handling, equal the seeded names; list the pre-login state. |

### Publication Integrity

| ID | Severity | Location | Finding | Suggested resolution |
|---|---|---|---|---|
| F4-006 | HIGH | FR-010, FR-014, FR-023, US3.2 | Nothing durable says "seeding succeeded". If the seed commits and the import fails, the rerun is "already seeded" and only reports; the import counts GitHub errors without raising, so the run can exit successfully and open a demo with no GitHub-linked advisories. | A second record written only after verification passes, as the condition for opening; failing verification on every run until it exists. |
| F4-007 | MEDIUM | FR-010, FR-018, FR-022 | The application's operations enqueue jobs on commit while the instance must run none. With a reachable queue they fire at opening (mail burst, auto-publication push after verification); with an unreachable one they are dropped silently. | State the fate of jobs enqueued during seeding, and that no push happens before opening. |
| F4-008 | MEDIUM | FR-022, FR-021, US4.5 | Every GitHub call resolves its token through an installation row. On a fresh database that row comes from a webhook (closed) or from discovery, which FR-022 does not name. With discovery, the step writes before the seeding transaction, against "has written nothing". | Name installation discovery as part of the step and classify its rows as instance-written. |
| F4-009 | MEDIUM | FR-019, FR-039 | "Recognisable as seeded" has no carrier without a schema change. First republish or withdrawal of such an advisory pushes it for the first time; a fixed catalogue CVE id maps to one path with a different advisory each round. | The seeding record lists the advisory ids; define first republish and withdrawal; no assigned CVE ids on seeded advisories, or warn when the publication repository is not empty. |
| F4-010 | MEDIUM | FR-023, FR-028, SC-001 | Verification passes on existence. After testers close the demo advisories on GitHub, every redeploy "succeeds" with all of them dismissed. AdvisoryHub stores no advisory author, so recognition "as in FR-028" needs a read of GitHub. | Fail on first seeding when catalogue advisories are not in their catalogue state; treat "published" as a failure; say that author recognition reads GitHub. |

### Audit & Immutability

| ID | Severity | Location | Finding | Suggested resolution |
|---|---|---|---|---|
| F4-011 | HIGH | FR-018, FR-020, FR-016 | Same root as F4-001, from the audit side: promote and dismiss need an owner, flagging excludes admins, drafts have no service (creation is in a view), and the public-report service needs a request whose address and agent would be invented. The system principal of FR-016 does not satisfy these checks. | Name the actor of every operation and which get a system path; seed the rest as direct inserts under an explicit exception. |
| F4-012 | MEDIUM | Header, FR-018, FR-019 | The list of affected invariants is incomplete: project creation (INV-AUDIT-3), published inserts without any entry, seeded triage rows (INV-LIFECYCLE-2, INV-AUDIT-4), the trigger helper (INV-AUDIT-1). Only the INV-LIFECYCLE-3 exception carries a maintainer decision. | Projects through the audited service with a system actor; list each invariant with its amended wording; a decision per amendment, landed before the plan or as the first commit. |
| F4-013 | MEDIUM | FR-020, FR-039, SC-010 | The backdating rule is not decidable: a backdated, untouched triage report yields a multi-month first-response sample once a presenter promotes it. Time to publish is not audit-derived and may be entirely synthetic, undisclosed. | A closed list of columns that may be backdated; no backdating of intake dates; disclose synthetic time-to-publish. |
| F4-014 | MEDIUM | FR-025, US4.6 | "A development setup" is undefined; the demo itself runs on development-grade services. A debug-based test breaks the test suite, which calls the helpers. The same bypass stays in production code for pruning and forgetting users. | A concrete predicate decidable in the image; tests stay allowed; scope the claim to the reset and its helpers. |
| F4-015 | LOW | FR-017, SC-010, FR-014 | "Both audit protections" is not enumerated and leaves out the advisory delete protection and row-level security. Audit pruning may delete the seeding record, after which a used demo is neither fresh nor seeded and stays closed. | Enumerate the protections and check them before the first write too; exempt the seeding record from pruning or forbid pruning on a demo. |

### Secrets & Untrusted Input

| ID | Severity | Location | Finding | Suggested resolution |
|---|---|---|---|---|
| F4-016 | HIGH | FR-011, FR-012, FR-036 | The publication remote is the one outbound write channel a public-password admin can drive, and it is neither bound nor checked. Its documented default is the real advisories repository. A reused values file passes every check, and anyone with the demo password publishes a fictitious advisory into the real feed. | Add the publication remote to the binding of FR-011, refused when on the deny list, at every run. |
| F4-017 | MEDIUM | FR-012, SC-009 | "A mail sink inside the deployment" is not decidable from settings: a relay behind an in-cluster name looks the same. The chart bundles no sink. | An allow-list of non-delivering backends, or a sink only when the deployment bundles it. |
| F4-018 | MEDIUM | FR-012, FR-035, FR-036 | FR-012 is a list, not a rule. Unchecked: error-reporting address, CSP report address, the GitHub API host the App token is sent to, the email-trust override, intake protections. A later setting with a new channel passes silently. | State the rule and make the list its enumeration, with a test that fails on an unclassified setting. |
| F4-019 | MEDIUM | FR-036, FR-029, FR-038 | The App can write repository advisories. A tester with the App key can publish a demo advisory on GitHub (inference), irreversibly, and the instance republishes it at every redeploy; auto-publication is on by default and unchecked. | Stop when the App has another installation; name irreversible publication as the residual risk; decide whether auto-publication is off on the demo. |
| F4-020 | MEDIUM | FR-007, FR-036 | Two identity-provider requirements have no verification and no fallback. PR #109's realm does not restrict the account console; its chart routes the whole Keycloak host through the ingress. | A fallback for FR-007 (restart as recovery) and a test of each self-service action; a testable console requirement. |
| F4-021 | LOW | FR-024, FR-033, SC-011 | The application's redaction is pattern-based and misses fine-grained GitHub tokens, database and queue URLs with passwords, and shapeless secrets. SC-011 does not say which sentinels. | SC-011 names every secret of FR-036 in its real form; redaction by value for configured secrets. |

## 3. Findings of the third run

| Status | Findings |
|---|---|
| Gone | F3-004, F3-005, F3-010, F3-013, F3-015, F3-019, F3-021, F3-022 |
| Partly resolved | F3-001, F3-002, F3-003, F3-006, F3-007, F3-008, F3-009, F3-011, F3-012, F3-014, F3-016, F3-017, F3-018, F3-020 |
| Still holds | none |

## 4. Resolutions log

Dispositions confirmed by the maintainer (Lukas Pühringer) on 2026-12-17, against the fifth
revision of the spec. Full table and open questions:
[`red-team-dispositions-2026-12-17.md`](./red-team-dispositions-2026-12-17.md).

- F4-001: **spec-fix**. Seeding creates users with memberships and acts as them, as today (FR-018), decision of 2026-12-17.
- F4-002: **spec-fix**. FR-011 (installations as GitHub reports them).
- F4-003: **accepted-risk**. A seeded database is used for the demo only (Clarifications, Assumptions, FR-038).
- F4-004: **spec-fix**. FR-036.
- F4-005: **spec-fix**. Seeded memberships equal the realm definition (FR-018).
- F4-006: **spec-fix**. Ready record (FR-023).
- F4-007: **spec-fix**. Queued jobs are discarded; no push during the step (FR-010).
- F4-008: **spec-fix**. Discovery named, order stated (FR-022).
- F4-009: **spec-fix**. Seeding record lists the published advisories (FR-019). CVE identifier: OQ-5.
- F4-010: **spec-fix**. Published fails verification (FR-023); author as GitHub reports it (FR-028), see OQ-8. Closed ones only reported: accepted (2026-12-17).
- F4-011: **spec-fix**. As F4-001.
- F4-012: **spec-fix**. INV-SEED-1 names all five invariants; lands as the first commit (header).
- F4-013: **accepted-risk**. Backdating as today (FR-020); Stats history disclosed as seeded (FR-039).
- F4-014: **spec-fix**. FR-025 (production settings; dev stack and tests keep it).
- F4-015: **spec-fix**. Protections enumerated (FR-017); no pruning on a demo (FR-038).
- F4-016: **spec-fix**. Publication repository in the demo organization (FR-011).
- F4-017: **spec-fix**. Mail to the log only (FR-012).
- F4-018: **spec-fix**. Rule with a test (FR-012).
- F4-019: **spec-fix**. FR-011, auto-publication off (FR-012), residual risk named (FR-036).
- F4-020: **new-OQ**. FR-007, FR-036; OQ-3.
- F4-021: **new-OQ**. SC-011; OQ-4.

## 5. Session metadata

```yaml
session_id: RT-002-demo-data-provisioning-2026-12-17
target: specs/002-demo-data-provisioning/spec.md
target_state: working tree, fourth revision, uncommitted
date: 2026-12-17
reviewers_dispatched: 4
lenses_covered: 5
lenses_failed: 0
findings_total: 21
by_severity: {critical: 0, high: 4, medium: 13, low: 4}
dispositions: {spec-fix: 17, accepted-risk: 2, new-OQ: 2, out-of-scope: 0}
unresolved: 0
```
