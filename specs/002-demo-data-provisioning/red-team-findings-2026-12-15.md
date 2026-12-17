# Red Team Findings: Demo data provisioning for a production-like deployment

**Session**: RT-002-demo-data-provisioning-2026-12-15
**Target**: `specs/002-demo-data-provisioning/spec.md`
**Date**: 2026-12-15
**Maintainer**: Lukas Pühringer
**Lenses**: Authorization & Trust-Boundary Adversary; Publication Integrity Adversary; Audit &
Immutability Adversary; Secrets & Untrusted Input Adversary; AI/LLM Adversary
**Selection method**: auto (triggers `ai_llm`, `immutability_audit`, `multi_party`, `contracts`;
5 lenses matched)
**Supporting context**: `admin_console/management/commands/seed_demo.py`, `accounts/auth.py`,
`ghsa/services.py`, `ghsa/pmi.py`, `publication/git_service.py`, `common/health.py`,
`audit/retention.py`, `similarity/`, `docs/specification/invariant.md`,
`docs/operations/running-in-production.md`, `.env.example`
**Wall-clock**: about 2.5 minutes for the lens runs

## 1. Session Summary

*Written by the session runner. Dispositions were confirmed by the maintainer on 2026-12-17 (§3).*

Twenty-two findings came back: 1 critical, 8 high, 9 medium, 4 low. They reduce to thirteen
distinct issues (column "Issue"). The common thread: the spec guards the identity provider and
GitHub, but treats the AdvisoryHub database and the existing demo seeding command as safe, and
they are not.

Limits of this session:

- The lenses read code and documentation and ran nothing. Every statement about how GitHub or
  the identity provider behaves is inference.
- The lenses read the seeding command as it is on `main`, where the external-integrations mode
  does not exist yet. The session runner checked finding 011 against the local commit that adds
  that mode (`da3968d`): it holds there too. The other code-based findings were not re-checked
  against that commit.
- The keyword hits were shallow ("Claude" comes from "Claude Doc" in the input line), but the
  spec qualifies on substance. The AI/LLM lens was marginal, as expected, and still found a
  missing setting.
- Part of finding 015 (a first seeding without the reset creates no anchor and bulk advisories)
  is already known; a fix exists on the local branch `fix/seed-demo-anchor-guard`.

## 2. Findings

IDs are `F-RT-002-demo-data-provisioning-2026-12-15-NNN`, shortened to `F-NNN`. Status is filled
in during the resolution walk.

### Authorization & Trust-Boundary Adversary

| ID | Severity | Location | Finding | Suggested resolution | Issue | Status |
|----|----------|----------|---------|----------------------|-------|--------|
| F-001 | HIGH | FR-003, FR-014, US3 scenario 1, Assumptions | "No user federation" does not prove the realm is dedicated. A realm with brokered or local real users, or one that serves other clients, passes. The tool then creates the admin group (default name equals the production default) and accounts with a public password and tool-asserted verified emails; any other relying party of that realm that mirrors groups or links by verified email grants admin or owner rights to anyone. | Require a positive proof of exclusivity before any write: a deployer-set realm attribute equal to the instance id, no identity providers, no clients beyond an allow-list, never `master`, no unmarked non-service users. | A | out-of-scope |
| F-002 | HIGH | FR-007, FR-008, FR-003, US3 | The third write target, the AdvisoryHub database, has no guard. The seeding command ships in the production image without an environment check, and "empty database" is an unverified assumption. Pointed at the wrong release, the tool writes demo projects, a superuser, group memberships and advisories into a real database, where advisories and audit rows cannot be removed. | Seeding in this mode refuses unless the instance declares itself the demo instance (a dedicated setting, off by default) and the database holds no advisories, projects or users. Add a US3 scenario and an SC-006 case. | B | spec-fix |
| F-003 | MEDIUM | FR-013, FR-017, FR-010, FR-012, SC-004 | The marker alone decides what teardown deletes, but nothing requires that demo users and testers cannot write it. Everyone can log in as any demo user. A tester can stamp the marker on an unrelated object so that teardown deletes it, or strip it from a demo account so that teardown skips it while FR-012 reports nothing left. | The marker lives where only the tool's credential can write it. Teardown deletes only objects that carry the marker and are in the catalogue, and reports catalogue-named objects that lost it. | D | out-of-scope |
| F-004 | MEDIUM | FR-015, FR-003, FR-024, FR-023 | Guards compare the target with the operator's own configuration, so a wrong configuration passes; the deny list covers Eclipse organizations only. FR-003 does not list which settings block. "Unresolvable host" is not constrained: a registry address that answers 200 becomes authoritative, soft-removes the seeded links, can re-home GHSA advisories and receives the registry token. | Verify what configuration cannot fake: the token reaches exactly one organization, which carries a deployer-set marker or is the demo App's only installation. List the blocking settings in FR-003, with the registry host under the reserved `.invalid` TLD. | A, K | spec-fix |
| F-005 | LOW | "Canonical specification affected", FR-003, Assumptions | The spec says INV-OIDC-4 stays unchanged but depends on issue #79, which rewrites it. Without #79 every demo user logs in with no rights (fails closed), so US1 scenario 4 and SC-003 cannot hold. FR-003 says "full group paths", the assumption says "plain group names". The tool is not required to check the instance's group allow pattern. | State #79 as a blocking prerequisite and cite the amended invariant. Settle paths versus plain names. Have the tool verify the allow pattern matches exactly the catalogue's groups. | L | new-OQ |

### Publication Integrity Adversary

| ID | Severity | Location | Finding | Suggested resolution | Issue | Status |
|----|----------|----------|---------|----------------------|-------|--------|
| F-006 | HIGH | FR-005, FR-003, FR-009, FR-010, SC-008 | "A private publication repository" is not enough to publish. AdvisoryHub clones a named branch, so an empty repository fails every publication. The instance's push credential is not a prerequisite, and a repository-scoped one is lost when teardown deletes the repository. With the publication-repository readiness probe on, the instance is not ready before the tool creates the repository, so FR-003 cannot pass. | Provisioning initialises the repository with a commit on the configured branch. Name the push credential and who re-binds it. FR-009 verifies the instance can clone and push. Say how FR-003 relates to the probe. | G | accepted-risk |
| F-007 | HIGH | US2, FR-010 to FR-012, Edge Cases, FR-016, SC-008 | Teardown deletes the GitHub repositories while the instance still runs on the demo database, with no order or deadline for the database reset. The periodic reconcile then sees every linked GHSA as missing and auto-dismisses drafts (and auto-withdraws published ones, queuing a publication to a deleted repository). Provisioning does not refuse a database with earlier demo rows, and GHSA IDs are assigned by GitHub, so re-provisioning without a reset imports new advisories next to stale ones. | An empty database is a checked precondition of provisioning. The runbook and teardown fix the order: pause the instance's workers and reset the database before or with the GitHub deletion. | H | out-of-scope |
| F-008 | MEDIUM | FR-007, FR-016, FR-009, FR-013, SC-005 | The import can race with the instance's own webhook and periodic discovery: a concurrent insert rolls back a project's whole import and the first provisioning can fail verification through no operator error. GitHub advisories have no client-chosen ID, so a create whose answer is lost is duplicated on resume. Demo repositories are public, so any GitHub user can file reports that the instance imports and that the catalogue does not list. | Specify how a demo GHSA is identified for idempotency and marking (a marker in its text plus a catalogue-key to GHSA-ID map). The import retries until converged. Define how verification and status treat unlisted advisories. | F | spec-fix |
| F-009 | MEDIUM | FR-007, FR-008, FR-002, FR-025 | The seed inserts native advisories directly in the published state, with no publication task and no push. The demo database then shows published advisories that the real publication repository does not contain: the drift INV-LIFECYCLE-3 excludes. It is not in the known differences, so a tester would report it. | Either seed no pre-published advisories in this mode (or publish them through the real pipeline), or list the difference in the runbook. | E | accepted-risk |
| F-010 | LOW | FR-022 to FR-024, Edge Cases | Confirmed in the code: a failing registry lookup keeps the seeded links. But FR-023 depends on the lookup failing: a successful empty answer (catch-all host, proxy) soft-removes every link. The registry address defaults to the production registry, so an unset value breaks FR-024. | Make the registry address an explicit FR-003 check (set, not the default, not resolvable). Verification and status check the links are active, not merely present. | K | spec-fix |

### Audit & Immutability Adversary

| ID | Severity | Location | Finding | Suggested resolution | Issue | Status |
|----|----------|----------|---------|----------------------|-------|--------|
| F-011 | CRITICAL | FR-011, FR-008, INV-AUDIT-1, Assumptions | The spec assumes the reset is the only audit bypass in seeding. In fact every seeding run backdates about 42 audit entries with the append-only trigger switched off. Under a least-privilege database role that is refused and the whole seeding rolls back, so FR-007 cannot be met; under a privileged role it does what FR-011 forbids and leaves fabricated audit entries attributed to the demo admin. Checked by the session runner on `main` and on `da3968d`. | Seeding in this mode performs no audit update or delete and no trigger change (drop or redesign the backdating). Acceptance scenario: seeding succeeds under the documented least-privilege role. | C | spec-fix |
| F-012 | HIGH | Assumptions, FR-003, FR-007, FR-025, SC-009 | The database role of the demo instance is unstated, and both choices break the spec. Seeding does not run under the trusted system principal for row-level security, so under a non-superuser role its advisory reads match no rows (idempotency guards go blind; inserts may fail, inference). Under a superuser role, row-level security is dormant and the append-only triggers can be bypassed from the application connection, which testers then assess unknowingly. | Add the database role (non-superuser, row-level security live) to the prerequisites and the preflight, and run seeding under the trusted system principal. If a superuser role is tolerated, list it as a known difference. | B | spec-fix |
| F-013 | HIGH | FR-008, FR-011, Assumptions, FR-003 | The dev-only reset is unreachable on the demo instance by convention only: it ships in the production image without a guard. With a privileged role it disables the audit trigger and deletes all advisories, versions and task rows. The spec's "drop and recreate by the owner" step invites the shortcut. | A technical guard: the reset refuses to run outside an explicit dev condition, and preflight confirms the role cannot disable triggers. Acceptance scenario: the reset fails on the demo instance. | B | spec-fix |
| F-014 | MEDIUM | FR-007, FR-010, FR-020; no FR on traceability | Seeding writes governance state around the audited service layer (projects and team bindings, a superuser, group memberships, dismissals, backdated timestamps, published rows). No record is required of who provisioned or tore down, when, and against which targets; the only ledger disappears with the database reset. | Seeding uses the audited services or records one audit entry for the run, and creates no synthetic published rows. Add an FR for a secret-free operator-side run record that survives the reset. | E | accepted-risk |
| F-015 | MEDIUM | FR-016, SC-005, US1 scenarios 3, 5, 6, FR-009, FR-019 | Seeding's idempotency guards are coarse existence checks. After use by testers a rerun can re-create intake reports and invitations, appending versions, audit entries and mail. Also, a first run without the reset never creates the anchor and bulk native advisories, and verification does not count them. | Per-object idempotency keys from the catalogue. Database-side advisory counts in verification and status. State what a rerun does on a used instance: refuse or report drift, never append. | F | spec-fix |

### Secrets & Untrusted Input Adversary

| ID | Severity | Location | Finding | Suggested resolution | Issue | Status |
|----|----------|----------|---------|----------------------|-------|--------|
| F-016 | HIGH | Assumptions, FR-003, FR-014, FR-015 | The credentials the spec asks for are unbounded: a token that deletes repositories may reach every organization of its owner, a server-wide identity-provider admin reaches every realm, a cluster command prefix may reach other namespaces. One wrong name with an over-scoped credential deletes real objects. | Least-privilege credentials as prerequisites (token limited to the demo organization, realm-scoped admin, namespace-scoped access); preflight refuses over-scoped ones. Add a positive target check such as a pre-placed sentinel. | A | spec-fix |
| F-017 | HIGH | US1, FR-005, FR-010, Assumptions, FR-025 | The spec does not say which secrets may live on an instance that testers are invited to compromise, nor that they must be demo-only. The easy way to make the publication credential survive teardown is an organization-wide token, possibly the provisioning token. Nothing forbids production values in the Eclipse account, registry, LLM or mail credentials; the Eclipse account defaults point at the real services. | A requirement and runbook section listing the secrets allowed on the instance: all demo-only, assumed compromised, rotated after each test; the publication credential limited to that repository and distinct from the provisioning token. Preflight fails when production credentials are set. | I, G | spec-fix |
| F-018 | MEDIUM | FR-020, FR-003, FR-018 | FR-020 covers only credentials given to the tool, on three surfaces. It leaves out how credentials are supplied (arguments, files), secrets in the command prefix, instance secrets read while checking settings, verbatim upstream errors, and created objects. No success criterion tests it. | Widen FR-020 to every secret handled or read, on every surface; credentials from the environment or a prompt only; settings compared without retrieving secret values. Success criterion: sentinel credentials and forced failures leave no sentinel in any output or created object. | J | spec-fix |
| F-019 | MEDIUM | FR-021, FR-003, FR-005, Assumptions, FR-025 | The demo admin has the public password, so anyone who reaches the instance is a global admin, and the spec sets no limit on network reach. An owner can invite arbitrary addresses, so a misconfigured mail sink sends real mail; mail is not a named preflight check. Demo repositories are public with private reporting, and anonymous intake has no captcha unless configured. | FR-003 lists the checked settings and fails closed on mail, captcha and rate limiting. Require restricted network reach, or document open exposure. List outsider-filed reports and intake spam as known differences. | K | accepted-risk |
| F-020 | LOW | FR-013, FR-017, FR-019, Edge Cases | Same root as F-003. In addition: a stripped marker makes FR-017 stop teardown, which contradicts the edge case that teardown "removes what is left and still reports success"; status and dry run print tester-controlled names to a terminal and to a listing a maintainer approves. | As F-003, and: state what teardown does with a catalogue-named object that lost its marker; output neutralises control characters in values read from the identity provider or GitHub. | D | spec-fix |

### AI/LLM Adversary

| ID | Severity | Location | Finding | Suggested resolution | Issue | Status |
|----|----------|----------|---------|----------------------|-------|--------|
| F-021 | MEDIUM | FR-003, Assumptions | The spec does not say whether LLM duplicate detection is on or off. If on, anonymous intake, advisory creation and the GHSA import of provisioning itself send text to a paid provider with the operator's key, on an instance with a public password. | Require the feature off, with no provider key, in the instance settings and in preflight. If it must be shown, a local endpoint or a capped throwaway key. | K | spec-fix |
| F-022 | LOW | FR-025, SC-009 | With the feature off, a penetration test does not exercise the similarity endpoints and the LLM client. The known differences do not list this. | Add it to the known differences. | M | spec-fix |

### Distinct issues

| Issue | Findings | Summary |
|-------|----------|---------|
| A | F-001, F-004, F-016 | Target and credentials are not positively proven to be demo-only |
| B | F-002, F-012, F-013 | The database is an unguarded target: no demo declaration, role unstated, reset reachable |
| C | F-011 | Seeding bypasses the audit trigger on every run |
| D | F-003, F-020 | The ownership marker can be forged or stripped |
| E | F-009, F-014 | Seeding writes around the service layer; synthetic published rows; no run record |
| F | F-008, F-015 | Idempotency of seeding and of GHSA creation and import is not specified per object |
| G | F-006, F-017 | The publication repository is not usable as specified; its credential life cycle is open |
| H | F-007 | Teardown order: deleting repositories under a running instance |
| I | F-017 | Secrets allowed on an instance that is handed to testers |
| J | F-018 | Secret handling requirement too narrow and untested |
| K | F-004, F-010, F-019, F-021 | Preflight does not list the blocking settings; network exposure is unstated |
| L | F-005 | Dependency on issue #79 and group-name form are stated inconsistently |
| M | F-022 | Similarity feature missing from the known differences |

## 3. Resolutions Log

Dispositions confirmed by the maintainer (Lukas Pühringer) on 2026-12-17, against the fifth
revision of the spec. Full table and open questions:
[`red-team-dispositions-2026-12-17.md`](./red-team-dispositions-2026-12-17.md).

- F-001: **out-of-scope**. No tool writes to a realm; the realm definition is loaded only into the bundled identity provider (FR-008).
- F-002: **spec-fix**. Demo binding and freshness before any write (FR-011, FR-013 to FR-015).
- F-003: **out-of-scope**. No markers in the database and no teardown there. GitHub marker: FR-027.
- F-004: **spec-fix**. Binding asks GitHub, not only settings (FR-011); registry address must be a reserved name (FR-012); deny list (FR-031).
- F-005: **new-OQ**. Dependency stated in the header; order of pull requests is OQ-7.
- F-006: **accepted-risk**. Publication repository is the deployer's prerequisite (2026-12-16); must be in the demo organization (FR-011).
- F-007: **out-of-scope**. No teardown; a reset is a redeploy (FR-034).
- F-008: **spec-fix**. Instance closed during seeding (FR-010); advisories recognised by key and author (FR-028).
- F-009: **accepted-risk**. INV-SEED-1; listed in FR-039.
- F-010: **spec-fix**. FR-012.
- F-011: **spec-fix**. No audit entry is changed and no protection switched off (FR-017); Stats entries inserted with a past date and marked (FR-020).
- F-012: **spec-fix**. System principal (FR-016); role stated and listed (Clarifications, FR-039).
- F-013: **spec-fix**. FR-025.
- F-014: **accepted-risk**. INV-SEED-1; seeding record (FR-014).
- F-015: **spec-fix**. Demo data is written once, to a fresh database only (FR-013, FR-014).
- F-016: **spec-fix**. Only the GitHub credential remains; it must not reach other organizations (FR-031).
- F-017: **spec-fix**. FR-036, FR-038.
- F-018: **spec-fix**. FR-024, FR-033, SC-011. Supply of the credential: OQ-4.
- F-019: **accepted-risk**. Public password accepted; mail not delivered (FR-012); reach is a runbook statement (FR-035, FR-038).
- F-020: **spec-fix**. FR-027, FR-030, FR-033.
- F-021: **spec-fix**. FR-012.
- F-022: **spec-fix**. FR-039.

## 5. Session metadata

```yaml
session_id: RT-002-demo-data-provisioning-2026-12-15
target: specs/002-demo-data-provisioning/spec.md
triggers_matched: [ai_llm, immutability_audit, multi_party, contracts]
trigger_note: >-
  keyword hits are shallow ("Claude" from "Claude Doc", "permanent", "approves", "upstream");
  ai_llm is incidental; the spec qualifies on substance
lenses_run: 5
lens_failures: 0
findings_total: 22
findings_dropped_over_bound: 0
by_severity: {CRITICAL: 1, HIGH: 8, MEDIUM: 9, LOW: 4}
resolutions: {spec-fix: 14, accepted-risk: 4, new-OQ: 1, out-of-scope: 3}
resolution_walk: completed 2026-12-17
unresolved: 0
```
