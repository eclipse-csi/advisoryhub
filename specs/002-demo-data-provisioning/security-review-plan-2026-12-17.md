---
document_type: security-review
review_type: plan
assessment_date: 2026-12-17
codebase_analyzed: advisoryhub (specs/002-demo-data-provisioning)
total_files_analyzed: 10
total_findings: 14
overall_risk: HIGH
critical_count: 0
high_count: 4
medium_count: 4
low_count: 6
informational_count: 0
owasp_categories: []
cwe_ids: [CWE-862, CWE-532]
asvs_requirements: []
mitre_techniques: []
field_summaries:
  document_type: "Always 'security-review'. Allows indexers to skip non-review documents."
  review_type: "Which command generated this document: audit, branch, staged, plan, tasks, followup, or export."
  assessment_date: "ISO 8601 date the review was performed (YYYY-MM-DD)."
  overall_risk: "Highest severity tier with active findings (CRITICAL, HIGH, MEDIUM, LOW, INFORMATIONAL), or NONE when no active findings exist."
  critical_count: "Number of Critical findings (CVSS 9.0-10.0)."
  high_count: "Number of High findings (CVSS 7.0-8.9)."
  medium_count: "Number of Medium findings (CVSS 4.0-6.9)."
  low_count: "Number of Low findings (CVSS 0.1-3.9)."
  informational_count: "Number of Informational findings."
  owasp_categories: "OWASP Top 10 2025 categories (A01-A10) that have at least one finding."
  cwe_ids: "CWE identifiers referenced in this document."
  asvs_requirements: "ASVS v4.0 requirements mapped to findings."
  mitre_techniques: "MITRE ATT&CK techniques applicable to findings."
  finding_id: "Unique finding identifier (SEC-NNN) for cross-referencing and task linkage."
  location: "Artifact or code path and line number supporting the finding (path/to/artifact:line)."
  owasp_category: "OWASP Top 10 2025 category for this finding (AXX:2025-Name)."
  cwe: "Common Weakness Enumeration identifier with short name (CWE-NNN: Name)."
  cvss_score: "CVSS v3.1 base score (0.0-10.0). 9.0+=Critical, 7.0-8.9=High, 4.0-6.9=Medium, 0.1-3.9=Low."
  security_task: "Security task ID for backlog tracking and remediation follow-up (TASK-SEC-NNN). Supports legacy spec_kit_task as alias."
---

# Security review of the plan: demo data provisioning

## Executive summary

The plan as first written was not ready to implement: 14 findings, 4 high, 4 medium, 6 low,
none critical. The review was done by an independent reviewer that received the artifacts and
the project's rules (`docs/specification/invariant.md`, `permissions.md`, the constitution), not
the planner's reasoning. It read code and ran nothing. Severities are the reviewer's judgement;
no CVSS score was computed, and OWASP categories are left out because no mapping was confident.

All findings were then answered by changes to the plan's artifacts (column "Result"). SEC-003
was closed by the maintainer's decision of 2026-12-17 to hardcode the demo organization (plan,
D3). No finding is recorded as an
accepted risk. Nothing is implemented or tested.

No project security memory exists (`flash-mem` is not installed and the memory directory is
absent), so there was no earlier status to revalidate.

## Artifacts reviewed

`plan.md`, `research.md`, `data-model.md`, `quickstart.md`, `contracts/provision-demo-command.md`,
`contracts/github-demo-script.md`, `contracts/realm-definition.md`,
`contracts/chart-demo-values.md`, against `spec.md` (fifth revision) and
`red-team-dispositions-2026-12-17.md`.

## Findings

Paths in "Evidence" are relative to the repository root; `3a92306` is the head of upstream pull
request #109.

| ID | Severity | Class | Finding and scenario | Evidence | Invariants | Result in the plan | Task |
|---|---|---|---|---|---|---|---|
| SEC-001 | HIGH | missing control | `seed_demo` without `--reset` had no guard. Run in a production pod, it adds the demo admin to the real admin group, creates 39 users, inserts published advisories and, with the planned plain insert, past-dated audit rows, on a database that is not fresh. (CWE-862) | `admin_console/management/commands/seed_demo.py:454-528`, `:1091`; `audit/migrations/0002_append_only_trigger.py:27-32`; `Dockerfile:183` | INV-SEED-1 (new), INV-AUDIT-1, INV-OIDC-1, INV-LIFECYCLE-3 (Critical) | Whole command guarded by `ALLOW_DEV_SEED`; seeding functions need a token; insert helper limited to two actions, same-transaction advisories, marked rows | TASK-SEC-001 |
| SEC-002 | HIGH | design gap | Checks ran only in the Job. A forbidden setting in `worker.extraEnv` (SMTP, LLM key) is never seen; after "demo ready", an upgrade with a forbidden setting fails its Job but the pods still open. | `3a92306:charts/advisoryhub/templates/_env.tpl:1-8,133-167,262-270` | INV-SIM-2 (Critical) | `demo_ready` repeats the local checks in each pod; per-workload `extraEnv` refused for checked names | TASK-SEC-002 |
| SEC-003 | HIGH | unsafe assumption | The demo organization was whatever owns `PUB_REPO_URL`. A real organization not on the deny list passes every check, and the public admin password then publishes to its repository. Also: installation rows written before the account check; no rule for the API address; URL forms unspecified; deny list not case-folded and probably incomplete. | plan D3; research R8 | FR-011 | Marker check on every catalogue repository before any write; read, check, then write; exact API address; strict parser; case-folded comparison. Then closed by decision D3 (2026-12-17): the organization is a constant of the catalogue, and the publication repository and every installation must be on it. The deny list is now a check on the constant. | TASK-SEC-003 |
| SEC-004 | HIGH | design gap | In state *ready* the GitHub check was skipped. An upgrade that swaps the App for one installed on a real organization passes. | contract, "Running it again" | FR-011, FR-023 | Read-only GitHub check at every run | TASK-SEC-004 |
| SEC-005 | MEDIUM | missing control | Verification did not fail on a catalogue advisory published on GitHub, and drafts were recognised by key alone: an outsider's keyed private report becomes a draft once accepted. | contract steps 7, 8; research R9 | FR-023, FR-028 | Published check added; key and author; owner-only property for the provisioning login. After decision D4 the catalogue holds drafts only, so a keyed triage advisory is always foreign | TASK-SEC-005 |
| SEC-006 | MEDIUM | design gap | The outbound table covered settings only. `SENTRY_DSN`, proxy variables and `GIT_CONFIG_*` are read from the environment; database, cache and broker addresses were unclassified. | `common/sentry.py:18`; `config/settings/base.py:340,708`; `publication/git_service.py:220` | FR-012 | Environment entries; effective values; second drift test | TASK-SEC-006 |
| SEC-007 | MEDIUM | verified gap in patterns, design gap | Output was redacted by pattern only. The patterns miss fine-grained tokens (`github_pat_`), `postgres://` and `redis://` addresses and opaque secrets; tracebacks were not covered. (CWE-532) | `audit/services.py:25,46` | INV-AUDIT-2, INV-SECRET-1 (Critical) | Redaction by value over all output; no traceback; `github_pat_` added to `redact_secrets` | TASK-SEC-007 |
| SEC-008 | MEDIUM | design gap | Keycloak was exposed by prefix with exceptions, and nothing refused an ingress path `/`. The bootstrap admin would then be reachable on the public host. A standard Ingress has no "deny". | `3a92306:charts/advisoryhub/templates/NOTES.txt:63` | FR-036 | Exact allow-list; render refusals; outside test with path variants | TASK-SEC-008 |
| SEC-009 | LOW | unsafe assumption | The application part ships `provision_demo` without what keeps the instance closed; run by hand, the instance serves during seeding. | plan "Delivery" | FR-010 | Release gate; `wait-for-demo` has no own switch | TASK-SEC-009 |
| SEC-010 | LOW | unsafe assumption | The reset guard follows `DJANGO_SETTINGS_MODULE`; a demo on the dev settings would allow the reset and show debug pages. | `manage.py:7`; `config/celery.py:17` | FR-025 | `provision_demo` requires `DEBUG` and `ALLOW_DEV_SEED` false; chart refuses the variable. Residual outside the chart, stated in research R7 | TASK-SEC-010 |
| SEC-011 | LOW | design gap | No lock: two Jobs can both see *fresh*. Two definitions of "ready" in two artifacts. | data model; contract | — | Advisory lock; one definition (both records, same catalogue version) | TASK-SEC-011 |
| SEC-012 | LOW | design gap | `discard_enqueues()` was a public helper; reused elsewhere it drops jobs silently. Dropped jobs can leave queued rows that are retried after opening. | `ghsa/services.py:1095-1117`; nine direct `.delay()` in `ghsa/views.py`, `ghsa/webhooks.py:133` | FR-010 | Private, import test, `ContextVar`; verification covers every task table | TASK-SEC-012 |
| SEC-013 | LOW | missing control | Token kind was a deny list; the reporter token was unchecked; deletion by name follows renames; `--keep` unchecked. | script contract | FR-031, FR-033 | Fine-grained token only; delete by id; `--keep` validated. The reporter token was removed by decision D4 | TASK-SEC-013 |
| SEC-014 | LOW | unsafe assumption | An unresolved placeholder may leave the client secret as public literal text; client fields unspecified; any `${` in a catalogue string is replaced from Keycloak's environment. | realm contract | FR-006 | Placeholder count test; exact redirect address; flows off; render refusal. Keycloak's behaviour not verified | TASK-SEC-014 |

## Confirmed secure patterns

1. The audit service is unchanged and takes no date (`audit/services.py:71-123`); seeding stops
   using the trigger bypass.
2. The audit table has only update and delete triggers
   (`audit/migrations/0002_append_only_trigger.py:27-32`), so a past-dated insert switches off no
   protection.
3. `provision_demo` takes no arguments, and the chart schema allows no other key under `demo`.
4. Both commands run inside `rls_system()`, which resets fail-closed (`common/rls.py:111-125`).
5. Settings are checked at their effective value in the instance, which covers the `.env` file
   and Secrets the chart render cannot see.
6. Jobs are discarded explicitly, not by the accident of a missing broker address.
7. A failing registry lookup removes no repository link (`ghsa/services.py:71-81`).
8. The script reads tokens from the environment only, deletes only what is both named and
   marked, never adopts an unmarked repository, and has a dry run.

## Not verified

- Any Keycloak behaviour (placeholders, required actions, feature switches, import at pod
  replacement) and the subchart's ingress defaults.
- Any GitHub behaviour (author per token kind, custom-property permissions, redirects on delete).
- The completeness of the Eclipse organization deny list.
- Whether branch `001-oidc-group-format` adds a setting the binding must check.
- The final text of INV-SEED-1, which is not yet in `invariant.md`.
- Architecture Guard is not installed; that integration was skipped.
