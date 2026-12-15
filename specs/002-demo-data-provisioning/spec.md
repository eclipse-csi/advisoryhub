# Feature Specification: Demo data provisioning for a production-like deployment

**Feature Branch**: `002-demo-data-provisioning`

**Created**: 2026-12-15

**Status**: Draft

**Input**: User description: "Demo mode for a production-like AdvisoryHub deployment, as described
in the shared Claude Doc 'Demo mode for a production-like AdvisoryHub deployment'
(https://claude.ai/artifact/GpeCnfsF4JSJMfdzzCn4ms, revision 27 of 2026-12-15): provision and tear
down demo data (Keycloak, GitHub, AdvisoryHub database) on a dedicated instance."

**Canonical specification affected**:

- [`requirements.md`](../../docs/specification/requirements.md) and
  [`architecture.md`](../../docs/specification/architecture.md): the description of demo seeding
  gains the seeded project-to-repository mirror for the external-integrations mode.
- Unchanged and must stay true:
  [INV-AUDIT-1](../../docs/specification/invariant.md#inv-audit-1) (no audit-trigger bypass on the
  demo instance), [INV-GHSA-1](../../docs/specification/invariant.md#inv-ghsa-1),
  [INV-GHSA-3](../../docs/specification/invariant.md#inv-ghsa-3),
  [INV-OIDC-1](../../docs/specification/invariant.md#inv-oidc-1) to
  [INV-OIDC-4](../../docs/specification/invariant.md#inv-oidc-4),
  [INV-OIDC-5](../../docs/specification/invariant.md#inv-oidc-5) and
  [INV-ROSTER-1](../../docs/specification/invariant.md#inv-roster-1).
- No application behaviour of the production image changes. The feature adds an operator tool, an
  option of the demo seeding command, and a runbook.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Operator fills a dedicated instance with demo data (Priority: P1)

An operator has a dedicated AdvisoryHub instance: the production image, an empty database, its own
identity-provider realm, its own GitHub organization and GitHub App. With one command, the
operator creates a consistent set of demo data in all three places: the demo users and groups in
the identity provider, the demo repositories and security advisories on GitHub, and the demo
projects, users and advisories in the AdvisoryHub database. Afterwards the instance can be shown
to an audience or handed to penetration testers.

**Why this priority**: Without it there is no demo instance. Creating the data by hand in three
systems is slow and gives results that differ from one time to the next.

**Independent Test**: On a throwaway instance that meets the prerequisites, run the provisioning
command once. Then log in as the demo admin, as a member of a demo security team, and as a user
with no rights, and check that each sees what their role allows and that the GitHub-linked
advisories match the demo advisories on GitHub.

**Acceptance Scenarios**:

1. **Given** an instance that meets the prerequisites and holds no demo data, **When** the
   operator runs provisioning, **Then** the identity provider holds the admin group, one group per
   demo security team and every demo user with a verified email, group memberships and the demo
   password.
2. **Given** the same run, **Then** the demo GitHub organization holds every demo repository with
   private vulnerability reporting enabled, every demo advisory in the draft or triage state, and
   a private publication repository.
3. **Given** the same run, **Then** the AdvisoryHub database holds the demo projects, users and
   native advisories, the link between each demo project and its repositories, and one
   GitHub-linked advisory per demo advisory on GitHub.
4. **Given** a provisioned instance, **When** a demo team member logs in through the identity
   provider, **Then** they own their project's advisories; the demo admin is a global admin; a
   demo user in no group sees no advisory.
5. **Given** a provisioned instance, **When** the operator runs provisioning again, **Then**
   nothing is created twice and nothing changes.
6. **Given** a provisioning run that failed halfway, **When** the operator fixes the cause and
   runs it again, **Then** the run completes and the result equals that of a single successful
   run.

---

### User Story 2 - Operator removes the demo data again (Priority: P1)

After a demonstration or a penetration test, the operator removes everything provisioning created
on GitHub and in the identity provider with one command, and is told the one step that is left to
the database owner. The instance can then be provisioned afresh.

**Why this priority**: A penetration test leaves the data in an unknown state, and the demo must
be repeatable. Teardown that leaves objects behind, or deletes objects it did not create, is the
main risk of this feature.

**Independent Test**: Provision an instance, add one unrelated repository and one unrelated user
by hand, run teardown, and check that every demo object is gone and both unrelated objects remain.

**Acceptance Scenarios**:

1. **Given** a provisioned instance, **When** the operator runs teardown, **Then** every demo
   repository (with its draft and triage advisories), every demo user and every demo group is
   deleted.
2. **Given** objects in the same realm or organization that provisioning did not create, **When**
   teardown runs, **Then** they are untouched, even when their name matches a demo name.
3. **Given** a finished teardown, **Then** the operator is told that the database must be dropped
   and recreated by its owner, and that nothing provisioned is left elsewhere.
4. **Given** a torn-down instance, **When** teardown runs again, **Then** it changes nothing and
   reports success.

---

### User Story 3 - The tool refuses a wrong or unprepared target (Priority: P1)

The operator points the tool, by mistake, at a shared identity-provider realm that federates the
production directory, at a real GitHub organization, or at an instance whose settings do not match
the prerequisites. The tool stops before it writes anything and says which check failed.

**Why this priority**: The tool creates and deletes users, groups and repositories. Run against
the wrong target it could write to the production directory or delete real repositories.

**Independent Test**: Run provisioning and teardown against a realm with a user-federation
provider, against an organization other than the configured demo organization, and against an
instance with a wrong setting. Each run ends with an error that names the failed check, and no
object is created or deleted.

**Acceptance Scenarios**:

1. **Given** a realm with at least one user-federation provider, **When** provisioning or
   teardown runs, **Then** it stops before any write.
2. **Given** a GitHub organization that is not the configured demo organization, or one on the
   deny list, **When** provisioning or teardown runs, **Then** it stops before any write.
3. **Given** an instance whose prerequisites are not met (credentials, group mapping, instance
   settings, readiness), **When** provisioning runs, **Then** it stops before any write and lists
   every unmet prerequisite.

---

### User Story 4 - Operator sees what would happen and what is there (Priority: P2)

Before running against a shared system, the operator asks the tool what it would create or delete,
and can show that list to a maintainer. At any time the operator can ask which demo objects exist
and whether they match the demo catalogue.

**Why this priority**: Actions on shared infrastructure need a go-ahead from a maintainer, who
must see what will run. It is not needed for a first working demo.

**Independent Test**: Run a dry run of provisioning on an empty instance and of teardown on a
provisioned one: each lists the objects concerned and changes nothing. Run the status command
before and after provisioning: it reports "nothing" and "complete".

**Acceptance Scenarios**:

1. **Given** any state, **When** the operator runs provisioning or teardown as a dry run, **Then**
   the tool lists every object it would create or delete, and no system is modified.
2. **Given** any state, **When** the operator asks for the status, **Then** the tool reports, per
   system, how many demo objects exist against how many the catalogue expects.

---

### User Story 5 - Presenter and penetration tester know how the demo differs from production (Priority: P3)

A presenter or a penetration tester reads one runbook that says what the deployer must provide,
how to provision and tear down, and where the demo instance differs from production, so that they
do not show, or report as a finding, something that is a known property of the demo.

**Why this priority**: The differences are deliberate, but only useful when written down.

**Independent Test**: A person who did not take part in the design follows the runbook on a
prepared instance and provisions it without help, then names the known differences.

**Acceptance Scenarios**:

1. **Given** the runbook, **Then** it lists the prerequisites, names who resets the database,
   states the shared-password caveat, explains why demo advisories are never published on GitHub
   (with references), and lists the known differences from production.

---

### Edge Cases

- An object with a demo name already exists but was not created by the tool (a repository, a user
  or a group): provisioning stops and reports it, and neither adopts nor overwrites it.
- GitHub rate-limits or fails halfway through: the run stops with a clear error, and the next run
  resumes (User Story 1, scenario 6).
- A demo advisory was published on GitHub by hand during a demonstration: AdvisoryHub publishes it
  too (INV-GHSA-3) and teardown cannot withdraw it from GitHub's public database. The runbook
  warns against it; the tool cannot prevent it.
- Penetration testers changed or deleted demo objects: teardown removes what is left and still
  reports success; status reports the difference before that.
- Teardown runs while the database still holds the demo data: the tool says the database reset is
  pending and does not attempt it.
- The periodic lookup of project repositories fails for every demo project, because the upstream
  project registry does not know them: the seeded links stay in place and GitHub advisory sync
  keeps working.
- The provisioning identity is not allowed to file a private vulnerability report on its own
  repository: triage-state demo advisories then need a second demo account (see Assumptions).
- The instance has user-submitted or tester-created advisories linked to demo repositories at
  teardown: they disappear with the database reset, which is the deployer's step.

## Requirements *(mandatory)*

### Functional Requirements

**Scope**

- **FR-001**: The tool MUST create and remove demo data only. It MUST NOT deploy, configure or
  restart AdvisoryHub, the identity provider, the database or any other service.
- **FR-002**: The demo projects, users, repositories and GitHub advisories MUST come from one
  catalogue shared by the tool and by AdvisoryHub's demo seeding, so that the three systems cannot
  drift apart.

**Provisioning**

- **FR-003**: Before any write, the tool MUST verify the prerequisites itself: its credentials
  work, the realm sends full group paths, the realm has no user federation, the instance's
  settings match those the demo needs, and the instance reports ready.
- **FR-004**: The tool MUST create, in the identity provider, the admin group, one group per demo
  security team, and every demo user (the admin included) with a verified email, the right group
  memberships and the demo password, usable without a forced change.
- **FR-005**: The tool MUST create, in the demo GitHub organization, every demo repository with
  private vulnerability reporting enabled, every demo advisory in the draft or triage state the
  catalogue gives it, and a private publication repository.
- **FR-006**: The tool MUST NOT publish any advisory on GitHub, and MUST NOT offer an option to do
  so.
- **FR-007**: The tool MUST load the demo projects, users and native advisories into the
  AdvisoryHub database, together with the link between each demo project and its real demo
  repositories, and then have AdvisoryHub discover the GitHub App installation and import the
  demo advisories.
- **FR-008**: Demo seeding for real external integrations MUST NOT create fictitious GitHub
  installations, repositories or advisories in the database, and MUST refuse to be combined with
  the dev-only reset.
- **FR-009**: After provisioning, the tool MUST compare what exists in each system with the
  catalogue and fail when they differ.

**Teardown**

- **FR-010**: Teardown MUST delete the demo repositories, the publication repository, the demo
  users and the demo groups, and nothing else.
- **FR-011**: Teardown MUST NOT reset the AdvisoryHub database, and no part of the feature may
  disable the audit protections on the demo instance (INV-AUDIT-1). It MUST tell the operator that
  the database is to be dropped and recreated by its owner.
- **FR-012**: After teardown, the tool MUST check that no object it created is left on GitHub or
  in the identity provider.

**Safety rules for every action**

- **FR-013**: Every object the tool creates MUST carry a marker that identifies the demo instance.
  The tool MUST delete or modify only objects that carry that marker.
- **FR-014**: The tool MUST refuse, before any write, a realm that has a user-federation provider.
- **FR-015**: The tool MUST refuse, before any write, any GitHub organization other than the
  configured demo organization, and any organization on a built-in deny list that covers the
  Eclipse Foundation's real organizations, whatever the configuration says.
- **FR-016**: Provisioning and teardown MUST be idempotent and resumable: a repeated run, or a run
  after a partial failure, converges to the same result and creates no duplicate.
- **FR-017**: When an object with a demo name exists without the marker, the tool MUST stop and
  report it, and MUST NOT adopt, overwrite or delete it.
- **FR-018**: Provisioning and teardown MUST each offer a dry run that lists every intended
  creation or deletion and modifies no system.
- **FR-019**: The tool MUST offer a status report: per system, the demo objects that exist against
  those the catalogue expects.
- **FR-020**: Credentials given to the tool MUST NOT appear in its output, its dry-run listing or
  its error messages (Principle V).

**Demo password**

- **FR-021**: All demo users, the admin included, MUST share the public default password of the
  development stack. The runbook MUST state that anyone who can reach the instance can log in as
  any demo user.

**Project registry (PMI) stopgap**

- **FR-022**: The demo instance MUST work with the security-team roster sync switched off and with
  the project registry unreachable: no stand-in service and no demo-only behaviour in the
  application.
- **FR-023**: The seeded link between demo projects and repositories MUST survive the failing
  periodic repository lookup, so that GitHub advisory sync keeps finding the demo repositories.
- **FR-024**: The demo instance MUST NOT contact the Eclipse Foundation's production project
  registry or account services.

**Documentation**

- **FR-025**: A runbook MUST describe the prerequisites and who provides each, provisioning,
  teardown and who resets the database, the shared-password caveat and its later fix, the
  rationale with references for never publishing demo advisories on GitHub, and the known
  differences from production: a separate realm without directory federation, one public
  password, no project-registry connection (a permanent sync error per demo project, no roster
  and no notification-only users, no registry-driven move of an advisory to another project, the
  registry and account clients not exercised by a penetration test), demo GitHub organization and
  App, no GitHub-driven publication, mail to a sink.

### Key Entities

- **Demo catalogue**: the single list of demo projects, demo users with their team memberships,
  demo repositories per project, and demo GitHub advisories with their target state (draft or
  triage).
- **Demo instance**: one dedicated AdvisoryHub deployment with its own database, realm, GitHub
  organization and GitHub App, identified by an instance id.
- **Ownership marker**: the instance id attached to every object the tool creates, which decides
  what teardown may delete.
- **Demo user and demo group**: identity-provider accounts and groups; a group stands for the
  global admins or for one project's security team.
- **Demo repository**: a public, near-empty repository in the demo organization, with private
  vulnerability reporting, that carries demo advisories. The **publication repository** is a
  private one that receives the advisories published from AdvisoryHub.
- **Demo GitHub advisory**: a fictitious repository security advisory, in draft or triage only.
- **Project-to-repository link**: AdvisoryHub's record of which repositories belong to a project;
  normally mirrored from the project registry, seeded on the demo instance.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: On an instance that meets the prerequisites, one provisioning run yields a complete
  demo: 100% of the catalogue's users, groups, repositories, GitHub advisories, projects and
  project-to-repository links exist, as the tool's own verification and the status report show.
- **SC-002**: An operator who follows the runbook provisions a prepared instance in under 15
  minutes, without editing anything by hand in the identity provider, on GitHub or in the
  database.
- **SC-003**: After provisioning, the demo admin, a demo team member and a demo user without
  rights can each log in at the first attempt and see exactly what their role allows.
- **SC-004**: After teardown, zero objects created by the tool remain on GitHub and in the
  identity provider, and zero objects not created by it were changed or deleted.
- **SC-005**: A second provisioning run and a second teardown run each change zero objects.
- **SC-006**: Against a realm with user federation, a non-demo GitHub organization or an
  unprepared instance, 100% of provisioning and teardown runs stop with zero writes.
- **SC-007**: Across provisioning, demonstration use as described in the runbook, and teardown, no
  demo advisory becomes public on GitHub.
- **SC-008**: An instance can go through provisioning, teardown, database reset and provisioning
  again, with the second demo identical to the first.
- **SC-009**: A penetration tester can find every known difference from production in the runbook.

## Assumptions

- **Service deployment is a prerequisite.** The deployer provides a running AdvisoryHub release
  on the production image with an empty, migrated database and a way to run a management command
  in it; a realm used only by this instance, without user federation, with a confidential client
  and a group mapping that sends full group paths; a demo GitHub organization with the demo App
  installed and a token that may create and delete repositories in it.
- **Instance settings are the deployer's.** Plain group names with a matching allow pattern (the
  group-claim handling of issue #79, which this feature depends on), the GitHub advisory feature
  on with the demo App, roster sync off, the project-registry address on an unresolvable host,
  mail to a sink.
- **The database reset belongs to the database owner.** The dev-only reset of demo seeding
  disables audit protections and is never used on this instance.
- **The public password is accepted for now.** If it becomes a problem, the later fix is one
  shared password supplied at provisioning time and kept with the team's secrets; it is out of
  scope here.
- **The project-registry stopgap is temporary.** It is to be revisited together with issue #79.
- **Deleting a repository removes its draft and triage advisories.** GitHub offers no other way
  to delete them. To be confirmed during planning; if it does not hold, teardown needs another
  approach and the spec is amended.
- **The provisioning identity can file a private vulnerability report on its own repository.** To
  be confirmed during planning; if not, triage-state demo advisories need a second demo GitHub
  account, which becomes a prerequisite.
- **GitHub-driven publication is not demonstrated.** Publication is shown with a native advisory
  published from AdvisoryHub to the demo publication repository.
- **Out of scope**: deploying any service, a stand-in for the project registry, random or
  per-user passwords, a secrets manager, any change to how AdvisoryHub behaves in production.
- **Shared infrastructure needs a go-ahead.** Before the tool runs against a real realm or
  cluster, a maintainer sees the dry-run listing and approves.
