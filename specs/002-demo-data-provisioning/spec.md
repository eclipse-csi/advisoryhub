# Feature Specification: Demo data provisioning for a production-like deployment

**Feature Branch**: `002-demo-data-provisioning`

**Created**: 2026-12-15

**Revised**: 2026-12-17, fifth revision (answers the fourth red-team run, decided with the
maintainer; see Clarifications)

**Status**: Draft

**Input**: User description: "Demo mode for a production-like AdvisoryHub deployment, as described
in the shared Claude Doc 'Demo mode for a production-like AdvisoryHub deployment'
(https://claude.ai/artifact/GpeCnfsF4JSJMfdzzCn4ms, revision 27 of 2026-12-15): provision and tear
down demo data (Keycloak, GitHub, AdvisoryHub database) on a dedicated instance."

**Canonical specification affected**:

- [`invariant.md`](../../docs/specification/invariant.md) gains one invariant, **INV-SEED-1**,
  as the first commit of the implementing pull request, before any code relies on it
  (Principle II). Maintainer decisions of 2026-12-16 and 2026-12-17. No existing statement is
  reworded.
  - INV-SEED-1 says: demo seeding is the only writer around the application's operations. It
    may write directly only on a fresh database, in one transaction that also records "demo
    data seeded", and outside development only on an instance bound to the demo. It may insert
    advisories in the triage and published states (the latter without a publication task or a
    push); create projects without an audit entry; write group memberships that equal the realm
    definition; and insert audit entries that are marked as seeded and carry a past date. It
    may not update or delete an audit entry, update an append-only row, or switch off a
    protection.
  - INV-SEED-1 states that, within these limits, it prevails over the invariants it names:
    [INV-LIFECYCLE-2](../../docs/specification/invariant.md#inv-lifecycle-2),
    [INV-LIFECYCLE-3](../../docs/specification/invariant.md#inv-lifecycle-3),
    [INV-OIDC-1](../../docs/specification/invariant.md#inv-oidc-1),
    [INV-AUDIT-1](../../docs/specification/invariant.md#inv-audit-1) and
    [INV-AUDIT-3](../../docs/specification/invariant.md#inv-audit-3).
  - The section "How to use this document" gains one paragraph: the invariants bind the
    application in operation; demo seeding on a fresh database is governed by INV-SEED-1 alone.
  - Each of the five named invariants gains INV-SEED-1 in its **Related** line.
  - INV-SEED-1 also defines the two audit records "demo data seeded" and "demo ready", and
    states that the development-only reset of demo data refuses to run under the production
    settings. INV-IMPL-1 keeps its wording.
- [`requirements.md`](../../docs/specification/requirements.md) and
  [`architecture.md`](../../docs/specification/architecture.md): the description of demo seeding
  gains the mode for real external integrations.
- Unchanged and relied on: [INV-CONF-2](../../docs/specification/invariant.md#inv-conf-2),
  [INV-GHSA-1](../../docs/specification/invariant.md#inv-ghsa-1),
  [INV-OIDC-5](../../docs/specification/invariant.md#inv-oidc-5) and
  [INV-ROSTER-1](../../docs/specification/invariant.md#inv-roster-1).
- Depends on the configurable group-claim handling of issue #79, which rewrites
  [INV-OIDC-4](../../docs/specification/invariant.md#inv-oidc-4). Without it no demo user gets
  any rights.

**Red-team reports**: three runs attacked the earlier revisions
([first](./red-team-findings-2026-12-15.md), [second](./red-team-findings-2026-12-16.md),
[third](./red-team-findings-2026-12-16-02.md)). Their requirement numbers refer to those
revisions. All findings were dispositioned on 2026-12-17:
[`red-team-dispositions-2026-12-17.md`](./red-team-dispositions-2026-12-17.md).

## Clarifications

### Sessions 2026-12-16 and 2026-12-17

- Q: Who resets the demo, and how? → A: Nobody resets a running instance. A reset is a redeploy:
  the release and its data are removed and the instance is deployed again.
- Q: Which database and identity provider does the demo use? → A: Ones that are bundled with the
  deployment and live and die with it. The people who run the demo have no permission to create
  or delete databases or realms on the externally provisioned services.
- Q: Does the same design work with an external database and identity provider? → A: Yes, when
  the operator may create and delete the demo database and the demo realm. That variant is
  described but not built here.
- Q: When is the demo data created? → A: At deployment. Users and groups are part of the realm
  definition; the database is seeded by an opt-in deployment step; GitHub is provisioned once by
  a separate script.
- Q: Who provides the publication repository? → A: The deployer. It lives in the same GitHub
  organization as the demo repositories, and the seeding step checks that.
- Q: What may the demo instance reach outside the deployment? → A: GitHub and its own
  publication repository, nothing else. Mail is written to the instance's log, not delivered.
  Publishing to AdvisoryHub what is published on GitHub (auto-publication) is off.
- Q: When may the database be seeded? → A: Only when it is fresh: no users, no advisories, and no
  project other than the one that schema setup creates. Rows the instance writes by itself do not
  count.
- Q: How does the seeding step know that a database is already seeded? → A: By a record it wrote
  itself in the audit log, in the same transaction as the demo data. Not by comparing contents,
  which change as soon as the demo is used.
- Q: When may the instance start to serve? → A: When a second record exists, "demo ready". The
  seeding step writes it only after the import from GitHub ran without errors and the
  verification passed. Until then every run repeats import and verification. The deployment
  keeps the instance closed; the application gets no demo-only behaviour for this.
- Q: What happens to jobs that seeding queues (notification mail, publication pushes)? → A: They
  are discarded and never run.
- Q: What if demo data is switched off later on a seeded database? → A: Not supported. A seeded
  database is never used for anything but the demo; the runbook says so.
- Q: How does seeding relate to the invariants? → A: It works as demo seeding does today on the
  development stack: it creates the demo users with their group memberships and calls the
  application's own operations as those users, so the audit log names demo users for actions at
  seeding time. That is accepted. Where seeding writes around the application's operations, one
  new invariant, INV-SEED-1, lists what it may do and prevails over the invariants it names (see
  above). No existing invariant is reworded.
- Q: Does seeding backdate? → A: Yes, as today, with one change. Ordinary rows are backdated by
  updating them. The audit entries that feed the Stats page are no longer changed after the
  fact; they are inserted with their past date and marked as seeded. Every other audit entry
  carries the time of seeding. No append-only row is updated and no protection is switched off.
- Q: Can the instance's database role switch off the audit protection? → A: Yes. The bundled role
  is not a superuser but owns its tables, as in the shipped production default. The feature adds
  no path that does so, and the development-only reset now refuses under the production
  settings, which the image and every deployment use.
- Q: Which protections does the seeding step verify? → A: Before its first write and at its end:
  the two protections of the audit log (no update, no delete), the delete protection of
  advisories, and row-level security switched on and forced for the advisory tables.
- Q: May audit pruning run on a demo? → A: No. It could remove the two records the seeding step
  relies on. The runbook says so; no exemption is built.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Deployer brings up a complete demo by deploying (Priority: P1)

A deployer installs the dedicated demo instance with its bundled database and identity provider
and enables demo data. When the deployment has finished, the demo is complete: the demo users can
log in, the demo projects and advisories exist, and the advisories from the demo GitHub
organization have been imported. Nobody edits anything by hand.

**Why this priority**: This is the demo. Creating the data during deployment removes every tool
that would otherwise have to change a running instance.

**Independent Test**: With the demo GitHub organization already provisioned (User Story 2),
deploy the instance with demo data enabled. Then log in as the demo admin, as a member of a demo
security team and as a user with no rights, and check that each sees what their role allows and
that the GitHub-linked advisories match the demo advisories on GitHub.

**Acceptance Scenarios**:

1. **Given** a deployment with demo data enabled, **When** the identity provider starts, **Then**
   it holds the demo admin group, one group per demo security team and every demo user with a
   verified email, group memberships and the demo password.
2. **Given** the same deployment and a fresh database, **When** the seeding step runs, **Then**
   the database holds the demo projects, users and native advisories, the link between each demo
   project and its repositories, one GitHub-linked advisory per demo advisory on GitHub, and the
   two audit entries "demo data seeded" and "demo ready".
3. **Given** a deployment in progress, **When** the "demo ready" record does not exist, **Then**
   the instance accepts no login, no public report and no webhook, and runs no periodic job.
4. **Given** a deployed demo, **When** a demo team member logs in, **Then** their seeded group
   memberships are replaced by those the identity provider gives, and they own their project's
   advisories; the demo admin is a global admin; a demo user in no group sees no advisory.
5. **Given** the database role the bundled database gives the instance (owner of its tables, not
   a superuser, row-level security in force), **When** the seeding step runs, **Then** it
   succeeds, the database protections of FR-017 are in force before and after, and every audit
   entry it wrote either carries the time of the run or is marked as seeded.
6. **Given** a deployment without demo data enabled, **Then** no seeding step runs, and the
   deployment does not load the demo realm definition.

---

### User Story 2 - Operator provisions the demo objects on GitHub (Priority: P1)

GitHub does not live with the deployment. Once, before the first deployment, an operator runs a
script that creates the demo repositories and their draft and triage security advisories in the
demo organization. The operator can ask what exists, and can delete the demo objects again.

**Why this priority**: Without the repositories and advisories on GitHub, the GitHub part of the
demo is empty and the seeding step has nothing to import.

**Independent Test**: Run the script against an empty demo organization, then ask for the status:
it reports every catalogue object as present. Run it again: nothing changes. Add an unrelated
repository by hand and run the cleanup: the demo repositories are gone and the unrelated one
remains.

**Acceptance Scenarios**:

1. **Given** a demo organization without demo objects, **When** the operator runs provisioning,
   **Then** every demo repository exists with private vulnerability reporting enabled and the
   marker, and every demo advisory exists in the draft or triage state the catalogue gives it.
2. **Given** a provisioned organization, **When** provisioning runs again, or after a run that
   failed halfway, **Then** the result equals that of one successful run and no repository or
   advisory exists twice.
3. **Given** any state, **When** the operator asks for the status, **Then** the script reports
   the catalogue objects that exist, those that are missing, those in another state than the
   catalogue gives, and repositories and advisories it found beyond the catalogue.
4. **Given** an advisory on a demo repository that carries a catalogue key but was not created by
   the provisioning identity, **Then** provisioning does not take it for the demo advisory,
   status reports it as foreign, and the demo advisory is created as usual.
5. **Given** a provisioned organization, **When** the operator runs the cleanup, **Then** exactly
   the repositories that are named in the catalogue and carry the marker are deleted, with their
   advisories, and every other repository is untouched.
6. **Given** any state, **When** provisioning or cleanup runs as a dry run, **Then** the script
   lists every object it would create or delete and changes nothing.
7. **Given** an organization that is not the configured demo organization, or one on the built-in
   deny list, or a credential that can reach other organizations, **When** provisioning or
   cleanup runs, **Then** it stops before any write.

---

### User Story 3 - Deployer resets the demo by redeploying (Priority: P1)

After a demonstration or a penetration test, the deployer removes the release together with its
data and deploys it again. The new instance is the same demo as the first one. Nothing is cleaned
inside a running instance. The objects on GitHub stay and are imported again.

**Why this priority**: A penetration test leaves the data in an unknown state, and the demo must
be repeatable. A redeploy needs no rights on shared services and removes nothing from a live
system.

**Independent Test**: Deploy the demo, change it (create an advisory, change a user's groups in
the identity provider), remove the release with its data, and deploy again. The changes are gone
and the demo equals the first one.

**Acceptance Scenarios**:

1. **Given** a used demo, **When** the release and its data (database, identity provider, task
   queue) are removed and the instance is deployed again, **Then** the database and the identity
   provider hold exactly the demo data of a first deployment.
2. **Given** a running demo that has been used, **When** the instance is upgraded or a component
   restarts without its data being removed, **Then** the seeding step finds both of its records,
   writes no demo data, and reports success.
3. **Given** a running demo, **When** the identity provider restarts, **Then** the demo users and
   groups are as the realm definition gives them, and accounts created during use are gone.
4. **Given** a redeployed demo, **Then** the GitHub-linked advisories are those on GitHub at that
   time, because the objects on GitHub were not touched.

---

### User Story 4 - Demo data never reaches an instance that is not a demo (Priority: P1)

Someone enables demo data on the wrong deployment, or points the GitHub script at a real
organization. The seeding step and the script stop before they write anything and say why.

**Why this priority**: The demo has a global admin with a public password, and the script deletes
repositories. Neither may ever act on a real instance or organization.

**Independent Test**: Run the seeding step against a database that holds one user, against one
that holds only an advisory submitted through the public form, and on an instance with each
setting the demo forbids. Each time it stops with an error that names the reason, and the
database is unchanged.

**Acceptance Scenarios**:

1. **Given** a database that is not fresh and holds no seeding record, **When** the seeding step
   runs, **Then** it stops before any write and the deployment fails.
2. **Given** an instance that is not bound to the demo (its login does not point at the bundled
   demo realm, its admin group is not the demo admin group, its GitHub App is installed anywhere
   but on the catalogue's organization, or its publication repository is not in that
   organization), **When** the seeding step runs, **Then** it stops before any write.
3. **Given** an instance with a setting the demo forbids, **When** the seeding step runs on a
   fresh or on an already seeded database, **Then** it stops, lists every such setting, and the
   deployment fails.
4. **Given** a fresh database in which periodic jobs or webhooks have already written their own
   records, **When** the seeding step runs, **Then** it treats the database as fresh.
5. **Given** the demo repositories do not exist on GitHub, **When** the seeding step runs,
   **Then** it stops with an error that says to provision GitHub first, and it has written
   nothing.
6. **Given** any instance that runs with the production settings, **When** someone runs the
   development-only reset of demo data, **Then** it refuses.

---

### User Story 5 - Presenter and penetration tester know how the demo differs from production (Priority: P3)

A presenter or a penetration tester reads one runbook that says how the demo is deployed and
reset, and where it differs from production, so that they do not show, or report as a finding,
something that is a known property of the demo.

**Why this priority**: The differences are deliberate, but only useful when written down.

**Independent Test**: A person who did not take part in the design follows the runbook, deploys
the demo without help, and names the known differences.

**Acceptance Scenarios**:

1. **Given** the runbook, **Then** it covers everything FR-038 and FR-039 list.

---

### Edge Cases

- The seeding step fails after the seeding transaction but before the import from GitHub has
  finished, or the import meets an error on GitHub: the deployment fails and the instance stays
  closed. The next run finds "demo data seeded" without "demo ready", repeats import and
  verification, and writes "demo ready" only when both pass.
- GitHub is unreachable from the deployment, or the GitHub App is not installed on the demo
  organization: the seeding step fails with a clear error and has written nothing.
- Data of an earlier release survives the removal (a storage volume that was kept): a database
  with a seeding record is taken as an already seeded demo, with its old data. The runbook says
  what must be removed for a reset, and the step reports the date of the seeding record so that
  the deployer notices.
- A task queue that survives the removal holds jobs of the earlier round. The runbook lists the
  queue among the data to remove.
- Testers changed objects on GitHub (closed a draft, edited a repository): a redeploy imports
  that state and the seeding step reports the differences without failing. The operator restores
  the catalogue state by running the cleanup and the provisioning again.
- A demo advisory was published on GitHub by hand, or by someone who obtained the GitHub App's
  key: nothing can withdraw it from GitHub's public database. AdvisoryHub does not publish it in
  turn, because auto-publication is off on the demo. Status reports it, and the verification of
  a later deployment fails on it (FR-023). The runbook warns against it; nothing in this feature
  can prevent it.
- Somebody outside the demo files a private vulnerability report on a public demo repository,
  possibly with the text of a catalogue key: the instance imports it as a triage advisory.
  Provisioning and verification do not take it for a demo advisory; status lists it as foreign;
  the cleanup removes it with the repository.
- A repository with a demo name exists without the marker: provisioning stops and reports it; the
  cleanup leaves it and ends with an error. The operator may delete it by naming it explicitly.
- A create request to GitHub succeeds but its answer is lost: the next provisioning run
  recognises the advisory by its catalogue key and author and does not create it again.
- The periodic lookup of project repositories fails for every demo project, because the registry
  address cannot be resolved: the seeded links stay in place.
- The provisioning identity is not allowed to file a private vulnerability report on its own
  repository: triage-state demo advisories then need a second demo account (see Assumptions).
- Advisories published during a demo stay in the publication repository after a redeploy. The
  runbook makes clearing that repository a step of the reset.

## Requirements *(mandatory)*

### Functional Requirements

**Scope**

- **FR-001**: The feature MUST create demo data only. It MUST NOT remove or reset anything in a
  running instance, its database or its identity provider.
- **FR-002**: The demo projects, users, groups, repositories and GitHub advisories MUST come from
  one catalogue, used by the realm definition, by database seeding and by the GitHub script.

**Demo users and groups (realm definition)**

- **FR-003**: A realm definition for the bundled identity provider MUST be generated from the
  catalogue. It MUST contain the demo admin group, one group per demo security team, and every
  demo user (the admin included) with a verified email, the right group memberships and the demo
  password, usable without a forced change.
- **FR-004**: A check MUST fail when the realm definition in the repository differs from what the
  catalogue generates.
- **FR-005**: The group names MUST be ones the instance's group handling accepts. The demo admin
  group MUST have a name that is used by the demo only and differs from the default admin group
  name of the application.
- **FR-006**: The realm definition MUST NOT contain the secret of the instance's login client or
  any other secret besides the public demo password.
- **FR-007**: The realm definition MUST switch off self-registration and every way for a user to
  change their own account (password, second factor, email, profile). A test MUST try each of
  these against the generated realm. Should one prove impossible to switch off, restarting the
  identity provider restores the demo accounts; the runbook then names it as the recovery.
- **FR-008**: The realm definition MUST be loaded only into the identity provider that is bundled
  with the demo deployment. The deployment MUST load it exactly when demo data is enabled: one
  switch selects both the realm definition and the seeding step.

**Database seeding at deployment**

- **FR-009**: The deployment MUST offer a seeding step that is off by default. Its arguments are
  fixed by the feature and MUST NOT be changeable through deployment settings.
- **FR-010**: While demo data is enabled and the "demo ready" record (FR-023) does not exist,
  the instance MUST NOT accept logins, public reports or webhooks and MUST NOT run periodic or
  queued jobs. The deployment enforces this, as it does for a pending schema setup; the
  application gets no demo-only behaviour for it. Jobs that the seeding step queues MUST be
  discarded and MUST NOT run, neither during the step nor after the instance opens. The step
  MUST NOT push to the publication repository.
- **FR-011**: Before any write, at every run, the seeding step MUST check that the instance is
  bound to the demo, and stop otherwise:
  - its login points at the bundled demo realm;
  - its admin group is the demo admin group;
  - every installation of its GitHub App, as GitHub reports them, is on the catalogue's
    organization, and the App talks to GitHub's own service;
  - its publication repository is in the catalogue's organization.
- **FR-012**: The demo instance MUST hold no setting that carries a credential for, or a
  destination at, anything outside the deployment, except GitHub and its publication
  repository. Before any write, at every run (also on an already seeded database), the seeding
  step MUST stop and name each setting that breaks this rule or the demo's other requirements:
  - the GitHub advisory feature is on, and auto-publication of advisories published on GitHub
    is off;
  - the security-team roster sync is off, and no credential for the Eclipse Foundation's account
    or registry services is set;
  - the project-registry address is a reserved name that can never be resolved;
  - LLM duplicate detection is off and no provider key is set;
  - mail is written to the instance's log and not delivered;
  - no address for error reports or browser security reports outside the deployment is set.

  A check in the project's test suite MUST fail when a setting that holds an address or a secret
  is in neither this list nor a list of settings known to be harmless.
- **FR-013**: The seeding step MUST write demo data only to a fresh database: no user, no
  advisory, and no project other than the one schema setup creates. Records the instance writes
  by itself MUST NOT count. The freshness check and all demo data MUST be one transaction.
- **FR-014**: In that transaction the seeding step MUST write one audit entry "demo data seeded"
  that names the catalogue version. A database is "already seeded" exactly when that entry
  exists. On an already seeded database the step MUST write no demo data.
- **FR-015**: A database that is neither fresh nor already seeded MUST make the step stop before
  any write.
- **FR-016**: Every read and write of the seeding step MUST run as the application's trusted
  system principal, so that row-level security hides nothing from its checks. This is the
  intended use of that principal and no weakening of INV-CONF-2.
- **FR-017**: The seeding step MUST NOT update or delete an audit entry, MUST NOT update an
  append-only row (advisory versions), and MUST NOT switch off or weaken any database
  protection. Before its first write and at its end it MUST verify, and fail otherwise, that
  the two protections of the audit log (no update, no delete) and the delete protection of
  advisories exist and are enabled, and that row-level security is switched on and forced for
  the advisory tables.
- **FR-018**: Seeding in this mode MUST work as demo seeding does on the development stack: it
  creates the demo users with their group memberships and performs the application's own
  operations as those users. The memberships MUST equal those in the realm definition, so that
  the first login changes nothing.
- **FR-019**: Seeding MAY write around the application's operations only as INV-SEED-1 allows:
  advisories inserted in the triage and published states, projects created without an audit
  entry, group memberships, and marked audit entries with a past date (FR-020). The "demo data
  seeded" entry MUST list the identifiers of the advisories inserted as published, so that they
  stay recognisable as seeded.
- **FR-020**: Seeding MAY backdate the ordinary rows it creates (advisories, intake reports,
  invitations), as today. For the Stats page it MAY write audit entries for the promotion and
  dismissal of the synthetic reports it inserts. Each such entry MUST be inserted with its past
  date, not changed afterwards, and MUST be marked as seeded. Every other audit entry MUST carry
  the time of its creation. The application's audit operation MUST stay unable to write a date
  other than the current time.
- **FR-021**: Seeding in this mode MUST NOT create fictitious GitHub installations, repositories
  or advisories in the database.
- **FR-022**: The step MUST run in this order: the checks of FR-011 and FR-012; discovery of the
  GitHub App's installation; the seeding transaction (FR-013), which includes the link between
  each demo project and its demo repositories; the application's ordinary GitHub import for
  these repositories; the verification (FR-023). The records that discovery writes count as
  written by the instance itself. The step MUST stop before the seeding transaction, with an
  error that says to provision GitHub first, when the demo repositories do not exist or the
  GitHub App cannot reach them. Any error that the import meets on GitHub MUST make the step
  fail.
- **FR-023**: As long as no "demo ready" record exists, the step MUST verify the database
  against the catalogue (users, projects, project-to-repository links, one GitHub-linked
  advisory per catalogue advisory, recognised as in FR-028) and fail when something is missing
  or when a catalogue advisory is published on GitHub.
  When the verification passes, the step MUST write the audit entry "demo ready"; only then may
  the instance open. A different state of an advisory on GitHub, and advisories beyond the
  catalogue, MUST be reported and MUST NOT make it fail. Once "demo ready" exists, the step MUST
  only check FR-011 and FR-012 and report.
- **FR-024**: The seeding step MUST pass everything it prints through the application's secret
  redaction, MUST NOT print an answer of GitHub verbatim, and MUST make control characters in
  values read from GitHub harmless (INV-AUDIT-2, Principle V).
- **FR-025**: The development-only reset of demo data, and the two helpers that switch off
  database protections for it, MUST refuse to run under the production settings, which the
  image and every deployment use. They stay available on the development stack and in the test
  suite.

**GitHub script**

- **FR-026**: The script MUST create, in the demo GitHub organization, every demo repository with
  private vulnerability reporting enabled, and every demo advisory in the draft or triage state
  the catalogue gives it.
- **FR-027**: Every repository the script creates MUST carry a marker that only an owner of the
  organization, or the script's credential, can set or remove.
- **FR-028**: Every demo advisory MUST carry its catalogue key. An advisory counts as the demo
  advisory only when it carries the key and was created by the provisioning identity, as GitHub
  reports it. The script
  MUST use this to create no duplicate on a repeated or resumed run. Two such advisories with
  one key MUST be reported as an error.
- **FR-029**: The script MUST NOT publish any advisory on GitHub, and MUST NOT offer an option to
  do so.
- **FR-030**: The cleanup MUST delete exactly the repositories that are both named in the
  catalogue and carry the marker. A repository with a demo name and no marker MUST be reported,
  and MUST be deleted only when the operator names it explicitly. The catalogue MUST NOT name
  the publication repository, and the script MUST refuse to delete it.
- **FR-031**: The script MUST act only on the configured demo organization; MUST refuse any
  organization on a built-in deny list that covers the Eclipse Foundation's real organizations;
  and MUST refuse a credential that can reach any other organization, as far as GitHub lets it
  tell.
- **FR-032**: Provisioning and cleanup MUST each offer a dry run that changes nothing and lists
  every intended creation or deletion. A status report MUST list the catalogue objects present,
  missing and in another state, and repositories and advisories found beyond the catalogue,
  marking those that carry a catalogue key from another author as foreign.
- **FR-033**: The script MUST NOT show its credential in any output or write it into anything it
  creates. Values it reads from GitHub MUST be shown with control characters made harmless.

**Reset**

- **FR-034**: Removing the release together with its data (database, identity provider, task
  queue) and deploying again MUST yield the same demo as a first deployment. This MUST need no
  permission on a database server or identity provider outside the deployment, and MUST NOT
  require the GitHub objects to be provisioned again.

**Demo password and secrets**

- **FR-035**: All demo users, the admin included, MUST share the public default password of the
  development stack. Anyone who can reach the instance can therefore act as any demo user. The
  demo MUST be built so that this gives no reach beyond the demo (FR-012, FR-036).
- **FR-036**: Every secret on the demo instance MUST grant nothing outside the demo: the GitHub
  App is private and installed on the demo organization only (checked, FR-011); the publication
  credential can write to the demo's publication repository only; the others (login client
  secret, webhook
  secret, application secret key, database and task-queue passwords, the identity provider's
  administrator password, monitoring passwords) exist for this deployment only. Of the
  identity provider, only the demo realm's login, token, key and logout addresses MUST be
  reachable from outside the deployment: no administration console or interface, no other
  realm, no account self-service. The
  script's credential MUST NOT be stored on the instance. The runbook MUST name the residual
  risk of the App's key: whoever holds it can publish a demo advisory on GitHub for good.

**Project registry (PMI) stopgap**

- **FR-037**: The demo instance MUST work with the security-team roster sync off and the project
  registry unreachable: no stand-in service and no demo-only behaviour in the application. The
  seeded project-to-repository links MUST survive the failing periodic lookup. The instance MUST
  NOT contact the Eclipse Foundation's production registry or account services.

**Documentation**

- **FR-038**: A runbook MUST describe the prerequisites and who provides each; the one-off GitHub
  provisioning, its status and cleanup; deployment with demo data; the reset by redeploy, what
  must be removed for it (including the task queue) and clearing the publication repository; the
  variant with an external database and identity provider; that audit pruning is not run on a
  demo and that a seeded database is used for the demo only; the secrets on the instance, that
  they count as compromised after a penetration test, and how each is replaced; the
  shared-password caveat, for whom the instance is meant to be reachable, and the later fix; and
  the rationale with references for never publishing demo advisories on GitHub.
- **FR-039**: The runbook MUST list the known differences from production: a bundled database and
  identity provider of development grade; a database role that owns its tables and could switch
  off the audit protections, as in the shipped production default; demo users and groups defined
  in the realm definition, with one public password, no self-service and no directory
  federation; no project-registry connection (a permanent sync error per demo project, no roster
  and no notification-only users, no registry-driven move of an advisory, the registry and
  account clients not exercised by a penetration test); LLM duplicate detection off and not
  exercised; mail written to the log and not delivered; GitHub auto-publication off; demo
  GitHub organization and App, public demo repositories on
  which outsiders can file reports; no GitHub-driven publication; seeded advisories marked
  published without having been pushed; notifications of seeded actions never sent; audit
  entries that name demo users for actions at
  seeding time; a Stats page whose history comes from backdated rows and from audit entries
  marked as seeded.

### Key Entities

- **Demo catalogue**: the single, versioned list of demo projects, demo users with their team
  memberships, demo repositories per project, and demo GitHub advisories with their catalogue key
  and target state (draft or triage).
- **Demo instance**: one dedicated AdvisoryHub deployment with a bundled database, identity
  provider and task queue that live and die with it, and its own GitHub organization and App.
- **Realm definition**: the description of the demo realm that the bundled identity provider
  loads when it starts. Generated from the catalogue.
- **Seeding step**: an opt-in part of the deployment that fills a fresh database, imports the
  demo advisories from GitHub, and only then lets the instance serve.
- **Fresh database**: a database with its schema and without users, advisories or projects other
  than the baseline one, whatever the instance has logged by itself.
- **Seeding record**: the audit entry "demo data seeded". Its presence defines an already seeded
  database.
- **Ready record**: the audit entry "demo ready", written after import and verification passed.
  Its presence is the condition for the instance to serve.
- **GitHub script**: the operator's tool for the demo organization: provision, status, cleanup.
- **Demo repository**: a public, near-empty repository in the demo organization, with private
  vulnerability reporting, that carries demo advisories and the **repository marker**.
- **Demo GitHub advisory**: a fictitious repository security advisory, in draft or triage only,
  that carries its catalogue key and was created by the provisioning identity.
- **Project-to-repository link**: AdvisoryHub's record of which repositories belong to a project;
  normally mirrored from the project registry, seeded on the demo instance.
- **Publication repository**: the private repository, in the demo GitHub organization, that
  receives advisories published from AdvisoryHub. Provided and cleared by the deployer; neither
  created nor deleted by this feature.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: A deployment with demo data enabled yields a complete demo without any manual step
  after it: 100% of the catalogue's users, groups, projects and project-to-repository links
  exist, and every catalogue advisory on GitHub has its GitHub-linked advisory.
- **SC-002**: A deployer who follows the runbook has a usable demo within 20 minutes of starting
  the deployment, and a reset demo within 30 minutes of deciding to reset.
- **SC-003**: After deployment, the demo admin, a demo team member and a demo user without rights
  can each log in at the first attempt and see exactly what their role allows.
- **SC-004**: A reset demo is identical to a first deployment in its users, groups, projects and
  native advisories.
- **SC-005**: Upgrading or restarting a used demo writes zero demo rows. A second run of GitHub
  provisioning creates zero objects.
- **SC-006**: 100% of seeding runs against a database that is neither fresh nor already seeded,
  on an instance not bound to the demo, or with a forbidden setting, stop with zero writes. 100%
  of script runs against another organization or a deny-listed one stop with zero writes.
- **SC-007**: Before the "demo ready" record exists, zero logins, public reports and webhooks
  are accepted, and no job that the seeding step queued ever runs.
- **SC-008**: The cleanup deletes zero repositories outside the catalogue or without the marker,
  unless the operator named one explicitly.
- **SC-009**: Across provisioning, deployment, demonstration use as described in the runbook, and
  reset, no demo advisory becomes public on GitHub, and zero mail leaves the deployment.
- **SC-010**: After every seeding run the database protections of FR-017 are in force, and every
  audit entry the run wrote either carries a time inside the run or is marked as seeded.
- **SC-011**: With a sentinel value in place of every secret of FR-036 and of the script's
  credential, each in the form the real secret has (also inside connection addresses), and
  forced failures of every external call, no sentinel appears in the output of the seeding step
  or of the script.
- **SC-012**: A reset needs zero permissions on services outside the deployment.
- **SC-013**: A penetration tester can find every known difference from production in the
  runbook.

## Assumptions

- **The demo runs on bundled, short-lived services.** The deployment brings its own database,
  identity provider and task queue (the development and evaluation variants of the deployment
  package, which is being extended upstream at the time of writing). The people who run the demo
  have no permission to create or delete databases or realms on the externally provisioned
  services, which is why the demo does not use them.
- **The bundled identity provider loads its realm definition at every start** and keeps nothing
  else. Whether the realm definition can switch off all self-service is to be confirmed during
  planning.
- **The bundled database gives the instance a role that owns its tables and is not a superuser,
  with row-level security in force** (stated by the deployment package; not yet tried). Today's
  demo seeding cannot run there unchanged: it sets no system principal, and it backdates audit
  entries by changing them under a bypass that needs a superuser. Whether a past-dated insert
  passes every protection on the audit table is to be confirmed during planning.
- **The deployment package can hold the instance closed until the seeding step has succeeded**
  (FR-010). How is left to planning and to agreement with the package's maintainers.
- **A seeded database is used for the demo only.** Switching demo data off on a seeded
  database, or pointing another instance at it, is not supported; the runbook says so.
- **Removing the data is part of a reset.** Bundled services may keep their storage when the
  release is removed; the runbook says what to remove.
- **The same design works with an external database and identity provider** when the operator may
  create and delete the demo database and the demo realm. The reset then removes the release,
  recreates the database and the realm (from the same realm definition, with the login client's
  secret filled in), and deploys again. That variant needs three things this feature does not
  build: a check that only the demo's database and realm are named; a database role that is not
  a superuser; and a place outside the dropped database where resets are recorded. Loading the
  realm definition into a shared identity provider is excluded until then (FR-008).
- **The deployment can reach GitHub during the seeding step**, and the demo GitHub App is
  installed on the demo organization before the first deployment.
- **The publication repository exists** in the demo organization, is initialised, and the
  instance can push to it.
- **Instance settings are the deployer's.** The seeding step checks those listed in FR-011 and
  FR-012 and cannot check what lies outside the application, such as network exposure.
- **The GitHub script's credential is limited to the demo organization** and held by the
  operator; the script checks this as far as GitHub allows (FR-031).
- **The public password is accepted for now.** If it becomes a problem, the later fix is one
  shared password supplied at deployment; out of scope here.
- **The project-registry stopgap is temporary.** It is to be revisited together with issue #79.
- **Deleting a repository removes its draft and triage advisories.** To be confirmed during
  planning.
- **The provisioning identity can file a private vulnerability report on its own repository.** To
  be confirmed during planning; if not, triage-state demo advisories need a second demo GitHub
  account, which then counts as a provisioning identity.
- **GitHub-driven publication is not demonstrated.** Publication is shown with a native advisory
  published from AdvisoryHub to the publication repository.
- **Out of scope**: resetting or cleaning a running instance, its database or its identity
  provider; the publication repository; the external-services variant; a stand-in for the
  project registry; random or per-user passwords; any change to how
  AdvisoryHub behaves when demo data is not enabled, other than FR-025; an exemption of the
  seeding records from audit pruning.
- **Shared infrastructure needs a go-ahead.** Before the script runs against the real demo
  organization, or the demo is deployed to a shared cluster, a maintainer sees what will run and
  approves.
