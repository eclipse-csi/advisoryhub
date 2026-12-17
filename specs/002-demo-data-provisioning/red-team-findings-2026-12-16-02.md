# Red-team findings: demo data provisioning (third spec revision)

**Session**: `RT-002-demo-data-provisioning-2026-12-16-02`

**Target**: [`spec.md`](./spec.md), third revision of 2026-12-16 (working tree, not committed):
demo data is created at deployment, a reset is a redeploy

**Date**: 2026-12-16

**Maintainer**: Lukas Pühringer

**Lenses**: Authorization & Trust-Boundary, Publication Integrity, Audit & Immutability,
Secrets & Untrusted Input, AI/LLM (5 dispatched, 0 failed)

**Selection method**: auto (same lenses as the two earlier sessions)

**Supporting context**: both earlier reports; `docs/specification/`; the constitution;
`seed_demo` on `main` and in local commit `da3968d`; upstream PR #109 (chart with bundled
Keycloak, Postgres) at `3a92306`

**How it was checked**: the reviewers read code and documents and ran nothing. Statements about
GitHub, Keycloak and PostgreSQL behaviour are inference unless a file is cited.

## 1. Session summary

22 findings: 0 critical, 7 high, 11 medium, 4 low. All were dispositioned on 2026-12-17 (§4).

The redeploy design removed the two critical findings of the second session (database credential
not bound to the instance; reset against INV-AUDIT-1) and the issues N2, N5 and N12. What remains
falls into six issues:

| Issue | Findings | What is wrong |
|---|---|---|
| P1 "Seeded" is not defined | F3-003, F3-006, F3-015 | "Exactly the seeded demo data" (FR-009) is false after first use, so an upgrade of a used demo must both succeed (US3.2) and stop (US4.1). No record says that seeding ran. |
| P2 Instance is live during seeding | F3-007, F3-013 | Nothing keeps web, worker and beat from serving while the seeding step runs; the freshness check does not require the system principal and is blind to advisories under row-level security. |
| P3 Seeding goes around invariants | F3-005, F3-012, F3-014 | Direct writes of published advisories, of a superuser and group memberships, and audit entries for actions that never happened contradict INV-LIFECYCLE-3, INV-OIDC-1 and INV-AUDIT-3 as worded, while the spec says "no invariant changes". |
| P4 Wrong claim about the database role | F3-011 | The bundled role owns its tables and can disable the audit triggers without being a superuser. The spec says it cannot. The dev reset and its helpers ship in the image. |
| P5 Demo identities and outbound reach | F3-001, F3-002, F3-016, F3-017, F3-018, F3-021, F3-022 | The realm definition and seeding are separate switches; mail, Eclipse API credentials and the LLM key are unchecked; the identity provider's admin and account consoles are not mentioned; the secret list is incomplete. |
| P6 GitHub identity and leftovers | F3-004, F3-008, F3-009, F3-010, F3-019, F3-020 | The catalogue key can be forged through a private vulnerability report; the marker's writer is undefined; the publication repository accumulates conflicting files; seeding-step output is not redacted; a registry that answers "no repositories" removes the seeded links. |

## 2. Findings

Status of every finding: see §4 (dispositioned on 2026-12-17).

### Authorization & Trust-Boundary

| ID | Severity | Location | Finding | Suggested resolution |
|---|---|---|---|---|
| F3-001 | HIGH | FR-003..006, FR-010, US1.5, US4 | Guards protect the database from demo rows, not data from demo identities. The realm definition (admin with public password, in a group named like the production default admin group) is loaded by a switch separate from seeding. On a release with the bundled identity provider and a database holding other data, seeding refuses but anyone can log in as global admin. US1.5 is backed by no requirement. | One switch for realm definition and seeding; the instance refuses to serve when its login points at the demo realm and the database is neither fresh nor seeded; demo-only group names; no loading into any other identity provider. |
| F3-002 | MEDIUM | FR-025, FR-026, FR-010 | With a public admin password the boundary is what the instance can do outward. Mail to a sink is unchecked (invitations to arbitrary addresses); the identity provider's admin credential and the database password are not in FR-026; the consoles and the intended network exposure are not requirements. | Add mail and outbound credentials to FR-010; complete FR-026; state exposure as a requirement. |
| F3-003 | MEDIUM | FR-008..010, US3.2, US4.1 | No positive statement that the instance is a demo: a newly installed real release is "fresh", two of four checked settings are defaults. "Exactly the seeded demo data" is false after the first login, so US3.2 contradicts US4.1. | Positive binding before any write (login issuer is the demo realm, GitHub organization is the catalogue's); a "seeding completed" record. |
| F3-004 | MEDIUM | FR-016, FR-017, FR-019, FR-015 | Marker and catalogue key are recognition tokens whose writers are unstated. An outsider's report can carry a catalogue key; a stripped marker makes cleanup skip the repository with no recovery path. | Recognise advisories by key plus author or by recorded identifier; a marker only the script's credential can write; a recovery path. |
| F3-005 | LOW | Header, FR-007, FR-031 | Seeding writes group memberships and superuser flags, while INV-OIDC-1 names login as sole writer. Listed only as a known difference. | Seed users without groups and flags, or list INV-OIDC-1/-3 as affected and amend `invariant.md` first. |

### Publication Integrity

| ID | Severity | Location | Finding | Suggested resolution |
|---|---|---|---|---|
| F3-006 | HIGH | FR-009, US3.2, US4.1, SC-005 | No marker lets the seeding step recognise a seeded database. After one tester-created advisory or report every upgrade fails. "Complete the import" re-runs a sync that creates, dismisses or auto-publishes rows while the requirement says "change nothing". | A durable "seeded" record written with the demo rows; define what an upgrade of a used demo does. |
| F3-007 | HIGH | FR-007, FR-008, FR-011, US1 | Seeding is ordered only "after schema setup". In PR #109's chart web, worker and beat are live during seeding, with all demo users already in the identity provider. One login or one public report in that window fails the deployment, repeatably; a webhook can race the import on the unique GHSA id. | Web, worker and beat do not serve until seeding succeeded; freshness check and seed in one transaction; say which failures leave nothing. |
| F3-008 | MEDIUM | FR-017, FR-015, FR-021 | The catalogue key is the only identity of a demo advisory and the catalogue is public. A forged key stands in for a demo advisory; a closed demo advisory keeps its key, is never recreated, and verification passes on existence. | Key plus author plus state; duplicates and wrong states are errors; say whether FR-015 checks state. |
| F3-009 | MEDIUM | Edge Cases (publication repository), FR-024 | "Nothing collides" holds for OSV/CSAF paths only: the seed reserves a fixed CVE id, so a later round overwrites the earlier CVE record. A GHSA published on GitHub is imported and auto-published again at every redeploy under a new id. | Make clearing the publication repository a reset step, or a branch or prefix per round. |
| F3-010 | LOW | FR-010, FR-027, FR-028 | FR-028 holds only while the registry lookup fails; a lookup that succeeds with no repositories removes every seeded link. "Not the production one" admits any host that answers. | Require an address guaranteed to fail, or a switch that turns the lookup off. |

### Audit & Immutability

| ID | Severity | Location | Finding | Suggested resolution |
|---|---|---|---|---|
| F3-011 | HIGH | Clarifications, Assumptions, FR-012, FR-014, FR-031 | The claim that under the bundled role "the audit protection cannot be switched off" is false: the role owns the tables and can disable or drop the triggers. The image ships a helper that does this, and `seed_demo --reset` has no guard. FR-014 refuses only the flag combination. | Correct the claim and list it in FR-031; make the dev reset and bypass helpers refuse on a deployed instance; fix the step's arguments; assert both triggers enabled at its end. |
| F3-012 | HIGH | Header, FR-007, FR-013, FR-031 | Seeding inserts advisories as published with no publication task (INV-LIFECYCLE-3), a superuser and memberships outside login (INV-OIDC-1), and projects, dismissals and publications without ledger entries (INV-AUDIT-3). The header says no invariant changes; Principles II-IV admit no waiver. | Seed through the real services, or amend `invariant.md` with a demo-seeding carve-out before planning and list the three invariants as affected. |
| F3-013 | MEDIUM | FR-008, FR-009, FR-012, FR-015 | FR-012 never requires the trusted system principal. Without it the freshness check, the recognition and the verification see no advisories; a public report filed before seeding goes unnoticed; backdating updates zero rows silently. | Require the system principal for every read and write of the step, and say it is not a weakening. |
| F3-014 | MEDIUM | FR-013, FR-031, SC-009 | FR-013 forbids misdated entries, not entries for actions that never happened. With intake rows backdated and entries at creation time, time to first response becomes up to about 560 days. "Not populated" is neither required nor true. SC-009 is not measurable. | Audit entries only for actions performed through the service layer; decide whether intake rows are backdated; make SC-009 checkable. |
| F3-015 | MEDIUM | FR-008, FR-009, Assumptions (external variant) | Nothing records that demo data was seeded, when, or from which catalogue. The external variant drops a database holding a ledger with no record, and an external role may be a superuser. | A ledger entry at the start of seeding (new audit action, INV-AUDIT-3 list updated); define "already seeded" by it. |

### Secrets & Untrusted Input

| ID | Severity | Location | Finding | Suggested resolution |
|---|---|---|---|---|
| F3-016 | HIGH | FR-010, FR-025, FR-029 | The chart's default mail backend is SMTP and any owner can invite arbitrary addresses. With the sink forgotten, anyone who reaches the instance sends mail to third parties. Mail is checkable (backend and host are settings). Also unchecked: Eclipse API credentials, LLM key, registry token, `OIDC_TRUST_EMAIL`. | FR-010 fails closed on a mail backend or host outside an allow-list and on non-empty outbound credentials; a criterion that no mail leaves the deployment. |
| F3-017 | HIGH | FR-003..006, FR-025, FR-026, US3.3 | The bundled identity provider's administrator is not mentioned. In PR #109 its admin console is on the public hostname; whoever obtains the credential can mint any identity. Anyone with the public password can probably change a shared account's password or enrol an OTP through the account console (inference). | The generated realm disables self-service account changes; the admin console is not routed or is declared in scope; list the credential. |
| F3-018 | MEDIUM | FR-026, FR-020 | "Used by the demo only" does not require that a secret grants nothing outside the demo. The list omits the Django secret key, database and cache passwords, admin passwords and others. The script credential's scope is assumed, not checked. | Each secret grants nothing outside the demo; complete the list; the script refuses a credential that reaches other organizations. |
| F3-019 | MEDIUM | FR-017, FR-015, FR-016, FR-019 | Same as F3-004 and F3-008 from the input side: an outsider files a report with a catalogue key and attacker-written text appears under a catalogue identity. | As F3-008. |
| F3-020 | LOW | FR-022, FR-011, FR-015 | FR-022 covers only the script. The seeding step logs failures and titles from GitHub into deployment logs with no redaction requirement; the GitHub client puts up to 2000 characters of upstream body into its exception; `redact_secrets` does not match fine-grained tokens. | Extend FR-022 to the seeding step, with a criterion using sentinel credentials. |

### AI/LLM

| ID | Severity | Location | Finding | Suggested resolution |
|---|---|---|---|---|
| F3-021 | MEDIUM | FR-009, FR-010 | The spec does not say that the settings check runs on an already seeded database. An upgrade that turns LLM duplicate detection on reports success, and the import completion requests a similarity check per advisory. | The FR-010 check runs at every execution, before recognition and import. |
| F3-022 | LOW | FR-010, FR-026 | The feature must be off, but the provider key need not be absent and is not in the secret list. | FR-010 stops when a provider key is set. |

## 3. Earlier issues (second session, N1 to N16)

| Issue | Status | Note |
|---|---|---|
| N1 reset against invariants | partly resolved | Gone for the bundled variant; the external-variant paragraph recreates a database holding the ledger without a statement. |
| N2 credential not bound | gone | No tool with its own database credential. |
| N3 instance role is owner | still holds | Now misstated in the spec (F3-011). |
| N4 target proof | partly resolved | Declaration gone; guards are negative only (F3-001, F3-003). |
| N5 baseline rows | gone | Nothing is emptied. |
| N6 row-level security | still holds | F3-013. |
| N7 backdated audit entries | partly resolved | F3-014. |
| N8 publication repository | partly resolved | Prerequisite now; not checked, not scoped (F3-009, F3-018). |
| N9 unstable "empty" | partly resolved | Moved to FR-009 and the live window (F3-006, F3-007). |
| N10 task queue | partly resolved | A kept cache volume replays messages against the new database. |
| N11 advisory idempotency | partly resolved | Key exists, forgeable (F3-008). |
| N12 published without push | gone as a hazard | Disclosed; invariant wording still open (F3-012). |
| N13 redaction | still holds | F3-020. |
| N14 marker | partly resolved | F3-004. |
| N15 rights before login | still holds | F3-005, F3-012. |
| N16 settings and differences | partly resolved | F3-016, F3-021. |

N-numbers not listed by any reviewer are not assessed here.

## 4. Resolutions log

Dispositions confirmed by the maintainer (Lukas Pühringer) on 2026-12-17, against the fifth
revision of the spec. Full table and open questions:
[`red-team-dispositions-2026-12-17.md`](./red-team-dispositions-2026-12-17.md).

- F3-001: **spec-fix**. One switch (FR-008), demo-only admin group (FR-005), closed until ready (FR-010), binding (FR-011).
- F3-002: **spec-fix**. FR-012, FR-036. Network exposure stays a runbook statement: accepted (2026-12-17).
- F3-003: **spec-fix**. FR-011, FR-014.
- F3-004: **spec-fix**. FR-027, FR-028, FR-030.
- F3-005: **accepted-risk**. INV-SEED-1.
- F3-006: **spec-fix**. Seeding record and ready record (FR-014, FR-023).
- F3-007: **new-OQ**. Required by FR-010 and FR-013; mechanism is OQ-1.
- F3-008: **spec-fix**. FR-028; a published catalogue advisory fails verification (FR-023). Closed ones are only reported: accepted (2026-12-17).
- F3-009: **new-OQ**. Clearing the publication repository is a reset step (FR-038); auto-publication off (FR-012); fixed CVE identifier: OQ-5.
- F3-010: **spec-fix**. FR-012.
- F3-011: **spec-fix**. Claim corrected (Clarifications, FR-039); FR-009, FR-017, FR-025.
- F3-012: **accepted-risk**. INV-SEED-1.
- F3-013: **spec-fix**. FR-016.
- F3-014: **accepted-risk**. Stats entries are marked as seeded (FR-020, FR-039), decision of 2026-12-17.
- F3-015: **spec-fix**. FR-014; external variant needs its own record (Assumptions).
- F3-016: **spec-fix**. FR-012 (mail to the log, credentials, rule with test).
- F3-017: **new-OQ**. Required by FR-007 and FR-036; feasibility and test: OQ-3.
- F3-018: **spec-fix**. FR-036, FR-011, FR-031.
- F3-019: **spec-fix**. FR-028.
- F3-020: **spec-fix**. FR-024, SC-011. Redaction by value: OQ-4.
- F3-021: **spec-fix**. FR-012 runs at every run.
- F3-022: **spec-fix**. FR-012.

## 5. Session metadata

```yaml
session_id: RT-002-demo-data-provisioning-2026-12-16-02
target: specs/002-demo-data-provisioning/spec.md
target_state: working tree, third revision, uncommitted
date: 2026-12-16
lenses_dispatched: 5
lenses_failed: 0
findings_total: 22
by_severity: {critical: 0, high: 7, medium: 11, low: 4}
dispositions: {spec-fix: 16, accepted-risk: 3, new-OQ: 3, out-of-scope: 0}
unresolved: 0
```
