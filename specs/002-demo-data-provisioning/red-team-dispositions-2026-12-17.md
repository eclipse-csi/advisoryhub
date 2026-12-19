# Red-team dispositions

**Status**: CONFIRMED by the maintainer (Lukas Pühringer) on 2026-12-17, as proposed and without
changes. The four findings reports carry these dispositions.

**Judged against**: [`spec.md`](./spec.md), fifth revision of 2026-12-17 (working tree).

**Covers**: 85 findings of four runs:
[first](./red-team-findings-2026-12-15.md) (F-), [second](./red-team-findings-2026-12-16.md)
(F2-), [third](./red-team-findings-2026-12-16-02.md) (F3-),
[fourth](./red-team-findings-2026-12-17.md) (F4-).

**How it was made**: by comparing each finding with the text of the fifth revision. No red team
has run on the fifth revision, so "resolved" means "the spec now requires the fix", not "a
reviewer confirmed it".

## Categories

| Category | Recorded in the reports as | Meaning | Count |
|---|---|---|---|
| **spec-fix** | spec-fix | The fifth revision contains a requirement that answers the finding. | 56 |
| **not applicable** | out-of-scope | The finding attacks a design that no longer exists (teardown tool, table emptying, demo declaration, realm and database credentials). | 7 |
| **accepted** | accepted-risk | A known property of the demo, decided by the maintainer and listed among the known differences. | 15 (12 decided, 3 proposed) |
| **planning** | new-OQ | The spec states the requirement; how to meet it is an open question for the plan. | 7 |

Rows that read "accepted (proposed)" had no earlier decision; the maintainer accepted them with
this confirmation. Rows that read "accepted (decided)" rest on a decision of 2026-12-16 or
2026-12-17.

## Open questions carried into planning

| ID | Question | From |
|---|---|---|
| OQ-1 | How does the deployment keep web, worker and beat closed until "demo ready" exists? Needs agreement with the chart's maintainers. | F3-007, FR-010 |
| OQ-2 | Does a past-dated insert pass every protection on the audit table? | F2-015, FR-020 |
| OQ-3 | Can the realm definition switch off every self-service action, and how is outside reachability of the identity provider tested? | F3-017, F4-020, FR-007, FR-036 |
| OQ-4 | How is the script's credential supplied, and does redaction also work by value for the configured secrets? | F-018, F3-020, F4-021 |
| OQ-5 | The seed reserves a fixed CVE identifier; does it collide in a publication repository that was not cleared? | F3-009, F4-009 |
| OQ-6 | Does deleting a repository remove its draft and triage advisories, and can the provisioning identity file a private report on its own repository? | Assumptions |
| OQ-7 | Issue #79 must land before the demo works. In which order do the pull requests go? | F-005 |
| OQ-8 | Which author does GitHub report for an advisory created by the provisioning identity or through private reporting? | F4-010, FR-028 |

## First run (first revision: tool with marker-based teardown)

| ID | Sev. | Disposition | Basis in the fifth revision |
|---|---|---|---|
| F-001 | HIGH | not applicable | No tool writes to a realm; the realm definition is loaded only into the bundled identity provider (FR-008). |
| F-002 | HIGH | spec-fix | Demo binding and freshness before any write (FR-011, FR-013 to FR-015). |
| F-003 | MEDIUM | not applicable | No markers in the database and no teardown there. GitHub marker: FR-027. |
| F-004 | MEDIUM | spec-fix | Binding asks GitHub, not only settings (FR-011); registry address must be a reserved name (FR-012); deny list (FR-031). |
| F-005 | LOW | planning | Dependency stated in the header; order of pull requests is OQ-7. |
| F-006 | HIGH | accepted (decided) | Publication repository is the deployer's prerequisite (2026-12-16); must be in the demo organization (FR-011). |
| F-007 | HIGH | not applicable | No teardown; a reset is a redeploy (FR-034). |
| F-008 | MEDIUM | spec-fix | Instance closed during seeding (FR-010); advisories recognised by key and author (FR-028). |
| F-009 | MEDIUM | accepted (decided) | INV-SEED-1; listed in FR-039. |
| F-010 | LOW | spec-fix | FR-012. |
| F-011 | CRITICAL | spec-fix | No audit entry is changed and no protection switched off (FR-017); Stats entries inserted with a past date and marked (FR-020). |
| F-012 | HIGH | spec-fix | System principal (FR-016); role stated and listed (Clarifications, FR-039). |
| F-013 | HIGH | spec-fix | FR-025. |
| F-014 | MEDIUM | accepted (decided) | INV-SEED-1; seeding record (FR-014). |
| F-015 | MEDIUM | spec-fix | Demo data is written once, to a fresh database only (FR-013, FR-014). |
| F-016 | HIGH | spec-fix | Only the GitHub credential remains; it must not reach other organizations (FR-031). |
| F-017 | HIGH | spec-fix | FR-036, FR-038. |
| F-018 | MEDIUM | spec-fix | FR-024, FR-033, SC-011. Supply of the credential: OQ-4. |
| F-019 | MEDIUM | accepted (decided) | Public password accepted; mail not delivered (FR-012); reach is a runbook statement (FR-035, FR-038). |
| F-020 | LOW | spec-fix | FR-027, FR-030, FR-033. |
| F-021 | MEDIUM | spec-fix | FR-012. |
| F-022 | LOW | spec-fix | FR-039. |

## Second run (second revision: full reset by table emptying)

| ID | Sev. | Disposition | Basis in the fifth revision |
|---|---|---|---|
| F2-001 | CRITICAL | not applicable | No tool holds a database credential. |
| F2-002 | HIGH | not applicable | No demo declaration; binding is checked from facts (FR-011). |
| F2-003 | HIGH | accepted (proposed) | The role owns its tables, as in the shipped default; listed in FR-039; FR-017 and FR-025 limit what the feature adds. |
| F2-004 | MEDIUM | spec-fix | FR-031; no realm or database credential remains. |
| F2-005 | LOW | accepted (decided) | INV-SEED-1 (memberships). |
| F2-006 | HIGH | accepted (decided) | As F-006. |
| F2-007 | HIGH | spec-fix | "Fresh" defined over users, advisories and projects (FR-013); instance closed (FR-010). |
| F2-008 | MEDIUM | spec-fix | The task queue is removed with the release (FR-034); jobs queued by seeding are discarded (FR-010). |
| F2-009 | MEDIUM | spec-fix | FR-028; foreign reports are reported, not failed on (FR-023, FR-032). |
| F2-010 | MEDIUM | accepted (decided) | As F-009. |
| F2-011 | CRITICAL | not applicable | Nothing is removed from a running instance (FR-001). |
| F2-012 | HIGH | accepted (proposed) | As F2-003. |
| F2-013 | HIGH | not applicable | No table is emptied. |
| F2-014 | MEDIUM | spec-fix | FR-016. |
| F2-015 | MEDIUM | planning | Direct insert in the seed, audit operation unchanged (FR-020); to be confirmed: OQ-2. |
| F2-016 | HIGH | accepted (proposed) | As F2-003. |
| F2-017 | HIGH | spec-fix | As F2-004. |
| F2-018 | HIGH | spec-fix | FR-036, FR-012. |
| F2-019 | MEDIUM | spec-fix | FR-024, SC-011. |
| F2-020 | MEDIUM | spec-fix | FR-027, FR-030, FR-033. |

## Third run (third revision: data at deployment, reset by redeploy)

| ID | Sev. | Disposition | Basis in the fifth revision |
|---|---|---|---|
| F3-001 | HIGH | spec-fix | One switch (FR-008), demo-only admin group (FR-005), closed until ready (FR-010), binding (FR-011). |
| F3-002 | MEDIUM | spec-fix | FR-012, FR-036. Network exposure stays a runbook statement: accepted (proposed). |
| F3-003 | MEDIUM | spec-fix | FR-011, FR-014. |
| F3-004 | MEDIUM | spec-fix | FR-027, FR-028, FR-030. |
| F3-005 | LOW | accepted (decided) | INV-SEED-1. |
| F3-006 | HIGH | spec-fix | Seeding record and ready record (FR-014, FR-023). |
| F3-007 | HIGH | planning | Required by FR-010 and FR-013; mechanism is OQ-1. |
| F3-008 | MEDIUM | spec-fix | FR-028; a published catalogue advisory fails verification (FR-023). Closed ones are only reported: accepted (proposed). |
| F3-009 | MEDIUM | planning | Clearing the publication repository is a reset step (FR-038); auto-publication off (FR-012); fixed CVE identifier: OQ-5. |
| F3-010 | LOW | spec-fix | FR-012. |
| F3-011 | HIGH | spec-fix | Claim corrected (Clarifications, FR-039); FR-009, FR-017, FR-025. |
| F3-012 | HIGH | accepted (decided) | INV-SEED-1. |
| F3-013 | MEDIUM | spec-fix | FR-016. |
| F3-014 | MEDIUM | accepted (decided) | Stats entries are marked as seeded (FR-020, FR-039), decision of 2026-12-17. |
| F3-015 | MEDIUM | spec-fix | FR-014; external variant needs its own record (Assumptions). |
| F3-016 | HIGH | spec-fix | FR-012 (mail to the log, credentials, rule with test). |
| F3-017 | HIGH | planning | Required by FR-007 and FR-036; feasibility and test: OQ-3. |
| F3-018 | MEDIUM | spec-fix | FR-036, FR-011, FR-031. |
| F3-019 | MEDIUM | spec-fix | FR-028. |
| F3-020 | LOW | spec-fix | FR-024, SC-011. Redaction by value: OQ-4. |
| F3-021 | MEDIUM | spec-fix | FR-012 runs at every run. |
| F3-022 | LOW | spec-fix | FR-012. |

## Fourth run (fourth revision)

| ID | Sev. | Disposition | Basis in the fifth revision |
|---|---|---|---|
| F4-001 | HIGH | spec-fix | Seeding creates users with memberships and acts as them, as today (FR-018), decision of 2026-12-17. |
| F4-002 | MEDIUM | spec-fix | FR-011 (installations as GitHub reports them). |
| F4-003 | MEDIUM | accepted (decided) | A seeded database is used for the demo only (Clarifications, Assumptions, FR-038). |
| F4-004 | LOW | spec-fix | FR-036. |
| F4-005 | LOW | spec-fix | Seeded memberships equal the realm definition (FR-018). |
| F4-006 | HIGH | spec-fix | Ready record (FR-023). |
| F4-007 | MEDIUM | spec-fix | Queued jobs are discarded; no push during the step (FR-010). |
| F4-008 | MEDIUM | spec-fix | Discovery named, order stated (FR-022). |
| F4-009 | MEDIUM | spec-fix | Seeding record lists the published advisories (FR-019). CVE identifier: OQ-5. |
| F4-010 | MEDIUM | spec-fix | Published fails verification (FR-023); author as GitHub reports it (FR-028), see OQ-8. Closed ones only reported: accepted (proposed). |
| F4-011 | HIGH | spec-fix | As F4-001. |
| F4-012 | MEDIUM | spec-fix | INV-SEED-1 names all five invariants; lands as the first commit (header). |
| F4-013 | MEDIUM | accepted (decided) | Backdating as today (FR-020); Stats history disclosed as seeded (FR-039). |
| F4-014 | MEDIUM | spec-fix | FR-025 (production settings; dev stack and tests keep it). |
| F4-015 | LOW | spec-fix | Protections enumerated (FR-017); no pruning on a demo (FR-038). |
| F4-016 | HIGH | spec-fix | Publication repository in the demo organization (FR-011). |
| F4-017 | MEDIUM | spec-fix | Mail to the log only (FR-012). |
| F4-018 | MEDIUM | spec-fix | Rule with a test (FR-012). |
| F4-019 | MEDIUM | spec-fix | FR-011, auto-publication off (FR-012), residual risk named (FR-036). |
| F4-020 | MEDIUM | planning | FR-007, FR-036; OQ-3. |
| F4-021 | LOW | planning | SC-011; OQ-4. |

## What follows

- The four findings reports carry these dispositions in their resolutions log and metadata.
- The eight open questions go into the plan.
- Accepted rows are accepted risks of the demo, listed among the known differences (FR-039).
