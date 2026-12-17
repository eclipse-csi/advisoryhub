"""Service-layer orchestration for the GHSA integration.

The shape mirrors ``publication.services``: thin Celery wrappers in
``tasks.py``, side-effect-bearing logic here, no DB writes in
``client.py`` / ``translator.py``. Every external-system call goes
through a redacted audit entry so a leaked token never lands in the
audit table.
"""

from __future__ import annotations

import logging
from collections.abc import Iterable
from datetime import datetime, timedelta
from functools import partial

from django.conf import settings
from django.core.exceptions import PermissionDenied
from django.db import transaction
from django.db.models import Q
from django.utils import timezone

from advisories import permissions as advisory_permissions
from advisories import services as advisory_services
from advisories.models import Advisory, GhsaCvePushStatus, GhsaState, Kind, State
from audit.models import Action
from audit.services import record, redact_secrets
from common.enqueue import safe_enqueue
from common.users import actor_or_none
from projects.models import Project, ProjectGitHubRepository

from .client import GitHubApiError, get_client
from .models import (
    GhsaCvePushTask,
    GhsaCvePushTaskStatus,
    GhsaSyncRun,
    GhsaSyncRunScope,
    GhsaSyncRunStatus,
    GitHubAppAccountType,
    GitHubAppInstallation,
    WebhookDelivery,
    WebhookDeliveryStatus,
)
from .pmi import PmiApiError, fetch_project_repos
from .translator import apply_ghsa_to_advisory

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# PMI mirror
# ---------------------------------------------------------------------------


@transaction.atomic
def sync_project_repos_from_pmi(project: Project, *, by) -> int:
    """Mirror PMI's GitHub-repo list for ``project`` into the local table.

    Returns the number of *active* repo rows after the sync. Rows that
    disappear from PMI are soft-removed (``soft_removed_at`` set) so that
    historical advisories that still reference them keep a valid lookup.
    Rows that reappear are reactivated.

    PMI failures don't raise — they're recorded on the project (so the
    project page can surface a "stale" banner) and re-tried on the next
    beat tick.
    """
    now = timezone.now()
    try:
        repos = fetch_project_repos(project.slug)
    except PmiApiError as exc:
        project.last_pmi_sync_error = redact_secrets(str(exc))[:8000]
        project.save(update_fields=["last_pmi_sync_error"])
        record(
            action=Action.PMI_PROJECT_REPOS_SYNCED,
            actor=by,
            metadata={"project_slug": project.slug, "status": "failed"},
            new_value={"error": project.last_pmi_sync_error},
        )
        logger.warning("PMI sync failed for %s: %s", project.slug, project.last_pmi_sync_error)
        return project.github_repositories.filter(soft_removed_at__isnull=True).count()

    fresh: set[tuple[str, str]] = set(repos)
    existing = {(r.owner, r.name): r for r in project.github_repositories.all()}
    seen_keys: set[tuple[str, str]] = set()
    for owner, name in fresh:
        key = (owner, name)
        seen_keys.add(key)
        row = existing.get(key)
        if row is None:
            ProjectGitHubRepository.objects.create(
                project=project,
                owner=owner,
                name=name,
                last_seen_in_pmi_at=now,
            )
        else:
            row.last_seen_in_pmi_at = now
            row.soft_removed_at = None
            row.save(update_fields=["last_seen_in_pmi_at", "soft_removed_at"])

    # Anything previously known but absent now → soft-remove (idempotent).
    for key, row in existing.items():
        if key not in seen_keys and row.soft_removed_at is None:
            row.soft_removed_at = now
            row.save(update_fields=["soft_removed_at"])

    # PMI is authoritative for the repo↔project mapping. Now that the mirror
    # reflects the current mapping, re-home any GHSA-linked advisory whose repo
    # PMI now lists under this project but that still sits elsewhere — the only
    # sanctioned project change for a GHSA-linked advisory (INV-GHSA-1).
    reassigned = _reassign_ghsa_advisories_following_pmi(project, fresh, by=by, now=now)

    project.last_pmi_sync_at = now
    project.last_pmi_sync_error = ""
    project.save(update_fields=["last_pmi_sync_at", "last_pmi_sync_error"])

    record(
        action=Action.PMI_PROJECT_REPOS_SYNCED,
        actor=by,
        metadata={
            "project_slug": project.slug,
            "status": "succeeded",
            "active_repos": len(fresh),
            "advisories_reassigned": reassigned,
        },
    )
    return project.github_repositories.filter(soft_removed_at__isnull=True).count()


def _reassign_ghsa_advisories_following_pmi(
    project: Project, fresh_keys: set[tuple[str, str]], *, by, now
) -> int:
    """Re-home GHSA-linked advisories whose repo PMI now maps to ``project``.

    For each ``(owner, name)`` PMI currently lists under ``project``, move any
    GHSA-linked advisory bound to that repo whose project differs — *unless*
    the advisory's current project still actively mirrors the same repo. That
    last case is a transient mid-move state (the old project's stale row hasn't
    been soft-removed yet) or a genuine PMI double-listing; either way we defer
    rather than tug-of-war, and it reconciles on a later tick once the stale
    claim clears.

    This is the sole sanctioned project change for a GHSA-linked advisory
    (INV-GHSA-1). It saves via ``update_fields`` so it bypasses the
    ``Advisory.clean`` guard that blocks human/admin edits, and mirrors the
    side-effects of :func:`advisories.services.reassign_triage_project`:
    append a version (``project_slug`` is payload-visible), stamp the
    access-review banner, and flag ``republish_required`` when published. The
    review approval is intentionally preserved — the security content is
    unchanged, only the owning project moved. ``by`` is the system actor
    (``None``) on the beat path.
    """
    reassigned = 0
    for owner, name in fresh_keys:
        movers = (
            Advisory.objects.select_for_update()
            .filter(kind=Kind.GHSA_LINKED, ghsa_owner=owner, ghsa_repo=name)
            .exclude(project=project)
        )
        for advisory in movers:
            if ProjectGitHubRepository.objects.filter(
                project=advisory.project_id,
                owner=owner,
                name=name,
                soft_removed_at__isnull=True,
            ).exists():
                logger.info(
                    "PMI re-home deferred for %s: repo %s/%s still active under %s",
                    advisory.advisory_id,
                    owner,
                    name,
                    advisory.project.slug,
                )
                continue
            previous_project = advisory.project
            advisory.project = project
            if advisory.state == State.PUBLISHED:
                advisory.republish_required = True
            advisory.access_review_required_at = now
            advisory.save(
                update_fields=[
                    "project",
                    "republish_required",
                    "access_review_required_at",
                    "modified_at",
                ]
            )
            advisory_services.record_advisory_version(advisory, editor=by, if_changed=True)
            record(
                action=Action.ADVISORY_PROJECT_CHANGED,
                actor=by,
                advisory=advisory,
                previous_value={"project_slug": previous_project.slug},
                new_value={"project_slug": project.slug},
                metadata={
                    "advisory_id": advisory.advisory_id,
                    "reason": "pmi_repo_reassignment",
                },
            )
            transaction.on_commit(
                partial(advisory_services.queue_advisory_created_notification, advisory.pk)
            )
            reassigned += 1
            logger.info(
                "PMI re-homed %s from %s to %s (repo %s/%s)",
                advisory.advisory_id,
                previous_project.slug,
                project.slug,
                owner,
                name,
            )
    return reassigned


# ---------------------------------------------------------------------------
# Single-advisory sync
# ---------------------------------------------------------------------------


def record_ghsa_sync_error(advisory: Advisory, exc: Exception) -> None:
    """Persist a redacted GHSA sync failure onto the advisory.

    Called from the *callers* of :func:`sync_single_ghsa` — never from inside
    it, since that function is ``@transaction.atomic`` and a failing fetch
    rolls its transaction back, so an error write there would be discarded.
    The ``update_fields`` guard scopes the write to the one column we own here,
    leaving any other (possibly dirty) in-memory fields untouched. Redacted
    per INV-SECRET-*; cleared to ``""`` by the next successful
    :func:`sync_single_ghsa`.
    """
    advisory.ghsa_sync_error = redact_secrets(str(exc))[:8000]
    advisory.save(update_fields=["ghsa_sync_error", "modified_at"])


@transaction.atomic
def sync_single_ghsa(advisory: Advisory, *, by) -> dict:
    """Re-fetch the linked GHSA and project its content onto the advisory.

    Returns a small summary dict ``{changed: [...], conflict: bool}``.
    Raises if the advisory is not GHSA-linked or the GHSA was deleted.
    The caller decides whether to ``raise_for_publish`` afterwards.
    """
    if advisory.kind != Kind.GHSA_LINKED:
        raise ValueError("sync_single_ghsa called on a non-GHSA-linked advisory")
    if not (advisory.ghsa_id and advisory.ghsa_owner and advisory.ghsa_repo):
        raise ValueError("GHSA-linked advisory is missing ghsa_id/owner/repo")

    client = get_client()
    payload = client.get_advisory(advisory.ghsa_owner, advisory.ghsa_repo, advisory.ghsa_id)
    if payload is None:
        # GHSA was deleted upstream. Record it as a state change here; the
        # *observing* caller (react_to_ghsa_state) decides whether to
        # auto-dismiss — sync itself stays a pure observer (no recursion).
        previous_state = advisory.ghsa_state
        advisory.ghsa_state = GhsaState.CLOSED
        advisory.ghsa_metadata = {"missing_upstream": True}
        advisory.ghsa_metadata_synced_at = timezone.now()
        # Reaching GitHub succeeded (the advisory is simply gone upstream), so
        # clear any stale sync error from a previous failed attempt.
        advisory.ghsa_sync_error = ""
        advisory.save(
            update_fields=[
                "ghsa_state",
                "ghsa_metadata",
                "ghsa_metadata_synced_at",
                "ghsa_sync_error",
                "modified_at",
            ]
        )
        record(
            action=Action.GHSA_METADATA_FETCHED,
            actor=by,
            advisory=advisory,
            previous_value={"ghsa_state": previous_state},
            new_value={"ghsa_state": advisory.ghsa_state, "missing_upstream": True},
            metadata={"ghsa_id": advisory.ghsa_id},
        )
        return {"changed": [], "conflict": False, "missing_upstream": True}

    result = apply_ghsa_to_advisory(advisory, payload)
    previous_ghsa_state = advisory.ghsa_state
    advisory.ghsa_state = result.ghsa_state
    advisory.ghsa_metadata = payload
    advisory.ghsa_metadata_synced_at = timezone.now()

    # CVE conflict detection. We never overwrite our own assigned_cve_id;
    # if GHSA carries something else, flag it and let an admin reconcile.
    conflict = False
    upstream_cve = result.cve_id_from_ghsa or ""
    if advisory.assigned_cve_id:
        if upstream_cve and upstream_cve != advisory.assigned_cve_id:
            conflict = True
            advisory.ghsa_cve_conflict_detected_at = timezone.now()
            advisory.ghsa_cve_conflict_ghsa_value = upstream_cve[:64]
        elif upstream_cve == advisory.assigned_cve_id and advisory.ghsa_cve_conflict_detected_at:
            # Conflict resolved (e.g. our push back to GHSA finally landed).
            advisory.ghsa_cve_conflict_detected_at = None
            advisory.ghsa_cve_conflict_ghsa_value = ""
    else:
        # AdvisoryHub has no assigned CVE yet. We deliberately *do not*
        # auto-import the GHSA's cve_id into our authoritative slot —
        # ``assigned_cve_id`` is reserved for values that came out of the
        # EF CNA workflow. If admins want to adopt the GHSA value, they
        # can run the request_cve flow and pick the same id.
        pass

    # If the advisory is already published and synced content changed, flag
    # for re-publication so the dashboard surfaces the action.
    if result.changed_field_names and advisory.state == State.PUBLISHED:
        advisory.republish_required = True

    # A successful sync clears any stale error from a previous failed attempt.
    advisory.ghsa_sync_error = ""
    advisory.save()

    # Append a new AdvisoryVersion when synced GHSA content moved an
    # OSV-shaped field. ``changed_field_names`` is the authoritative
    # signal here — using a raw payload diff would record a fresh row on
    # every poll because ``ghsa_metadata_synced_at`` is part of the
    # payload and changes on every sync.
    if result.changed_field_names:
        advisory_services.record_advisory_version(advisory, editor=by)

    record(
        action=Action.GHSA_METADATA_FETCHED,
        actor=by,
        advisory=advisory,
        previous_value={"ghsa_state": previous_ghsa_state},
        new_value={
            "ghsa_state": advisory.ghsa_state,
            "changed_fields": result.changed_field_names,
            "conflict": conflict,
        },
        metadata={"ghsa_id": advisory.ghsa_id},
    )
    if conflict:
        record(
            action=Action.GHSA_CVE_CONFLICT_DETECTED,
            actor=by,
            advisory=advisory,
            previous_value={"assigned_cve_id": advisory.assigned_cve_id},
            new_value={"ghsa_cve_id": upstream_cve},
            metadata={"ghsa_id": advisory.ghsa_id},
        )
    return {
        "changed": result.changed_field_names,
        "conflict": conflict,
        "missing_upstream": False,
    }


def react_to_ghsa_state(advisory: Advisory, summary: dict, *, by) -> None:
    """React to a freshly-observed GHSA state — the inbound-only lifecycle.

    GitHub is the source of truth for a GHSA-linked advisory's lifecycle;
    AdvisoryHub mirrors it. Called by the *observing* entry points (the webhook
    dispatcher, the manual single-sync, the periodic reconcile) immediately
    after :func:`sync_single_ghsa`. It is deliberately **not** called from
    :func:`refresh_for_publish`: that path also syncs, and reacting there would
    recurse through ``publish()``.

    Auto-publish: when GitHub has published the advisory, mirror it to the EF
    feed (export OSV/CSAF/CVE). Keyed off the *current* state — not a delta —
    so a missed ``published`` event self-heals on the next sync; the
    ``state in (DRAFT, TRIAGE)`` guard plus ``publish()``'s in-flight lock keep
    it idempotent and dedupe a webhook-vs-reconcile double fire. A dismissed
    advisory is never auto-published.

    Auto-re-publish: when the advisory is already ``published`` and a sync moved
    its content (``republish_required`` set), re-export to push the update —
    publication strictly follows the GHSA, so there is no human re-publish step
    (INV-GHSA-3). Same task and in-flight lock as auto-publish, gated on the GHSA
    still being ``published`` upstream so it never collides with the ``gone``
    branch.

    Forward triage promotion: when GitHub accepts a privately-reported GHSA into
    a draft (``triage`` → ``draft`` upstream), promote the mirrored row from
    ``triage`` to ``draft`` too. Forward-only — a ``draft`` row is never demoted
    back to ``triage`` (GitHub's lifecycle doesn't, and a demotion would be
    surprising). A state-only flip appends no version (INV-VERSION-1).

    Auto-dismiss: when GitHub closes/withdraws the advisory or deletes it (404,
    ``missing_upstream``), dismiss the AdvisoryHub draft/triage row. Skipped for
    ``published`` advisories (they can't be dismissed, and the EF feed isn't
    retracted here — surfaced for manual handling) and for advisories holding an
    assigned CVE (orphaning a CVE is an admin/CNA action — ``can_dismiss`` keeps
    that path admin-only, so the system never does it).
    """
    if advisory.kind != Kind.GHSA_LINKED:
        return
    if (
        getattr(settings, "GHSA_AUTO_PUBLISH_ENABLED", True)
        and advisory.state in (State.DRAFT, State.TRIAGE)
        and not summary.get("missing_upstream")
        and advisory.ghsa_state == GhsaState.PUBLISHED
    ):
        from .tasks import run_ghsa_auto_publish

        transaction.on_commit(partial(safe_enqueue, run_ghsa_auto_publish, advisory.advisory_id))
        return

    # Auto-re-publish: an already-published advisory whose synced GHSA content
    # changed (``sync_single_ghsa`` set ``republish_required`` and appended a
    # version) — push the update to the EF feed without a human. Mutually
    # exclusive with the auto-dismiss/withdraw ``gone`` branch below: this
    # requires the GHSA still ``published`` upstream. Reuses the same task and
    # in-flight lock, so it's idempotent; ``run_publication`` clears
    # ``republish_required`` on success.
    if (
        getattr(settings, "GHSA_AUTO_PUBLISH_ENABLED", True)
        and advisory.state == State.PUBLISHED
        and advisory.ghsa_state == GhsaState.PUBLISHED
        and not summary.get("missing_upstream")
        and advisory.republish_required
    ):
        from .tasks import run_ghsa_auto_publish

        transaction.on_commit(partial(safe_enqueue, run_ghsa_auto_publish, advisory.advisory_id))
        return

    # GitHub accepted a privately-reported GHSA into a draft: mirror the
    # triage → draft promotion (forward-only, system actor). The standard
    # workflow then takes over from draft.
    if advisory.ghsa_state == GhsaState.DRAFT and advisory.state == State.TRIAGE:
        previous_state = advisory.state
        advisory.state = State.DRAFT
        advisory.save(update_fields=["state", "modified_at"])
        record(
            action=Action.ADVISORY_STATE_CHANGED,
            actor=by,
            advisory=advisory,
            previous_value={"state": previous_state},
            new_value={"state": advisory.state},
            metadata={"ghsa_id": advisory.ghsa_id, "reason": "ghsa_accepted_to_draft"},
        )
        return

    gone = bool(summary.get("missing_upstream")) or advisory.ghsa_state in (
        GhsaState.CLOSED,
        GhsaState.WITHDRAWN,
    )
    if not gone or advisory.state not in (State.DRAFT, State.TRIAGE, State.PUBLISHED):
        return
    if advisory.assigned_cve_id:
        # Orphaning a CVE is a CNA action (admin-only); the system never does it.
        logger.info(
            "GHSA %s gone upstream but advisory %s holds CVE %s — leaving for an admin",
            advisory.ghsa_id,
            advisory.advisory_id,
            advisory.assigned_cve_id,
        )
        return
    cause = "deleted" if summary.get("missing_upstream") else advisory.ghsa_state
    reason = f"Linked GHSA was {cause} on GitHub."
    if advisory.state == State.PUBLISHED:
        # A published advisory is *withdrawn* (OSV/CSAF re-exported marked
        # withdrawn, doc not deleted), not dismissed in place — INV-WITHDRAW.
        advisory_services.withdraw_advisory(advisory, by=by, reason=reason)
    else:
        advisory_services.dismiss_advisory(advisory, by=by, reason=reason)


def reconcile_ghsa_linked_advisories(*, by=None) -> dict:
    """Periodic backstop: re-sync every non-terminal (draft/triage/published)
    GHSA-linked advisory and react to its current GitHub state.

    GitHub does not reliably emit webhooks for withdrawal / closure / deletion,
    so this poll is the authoritative path for catching them — auto-dismissing a
    draft/triage row or auto-*withdrawing* a published one (INV-WITHDRAW) — and
    for picking up a missed ``published`` event (auto-publish). One observing
    call per row: ``sync_single_ghsa`` then :func:`react_to_ghsa_state`. Per-advisory failures
    ``sync_single_ghsa`` then :func:`react_to_ghsa_state`. Per-advisory failures
    are logged and skipped so one bad row never aborts the sweep. No-op while
    ``GHSA_FEATURE_ENABLED`` is off ([INV-GHSA-3](#inv-ghsa-3)).
    """
    if not getattr(settings, "GHSA_FEATURE_ENABLED", False):
        return {"skipped": "GHSA_FEATURE_ENABLED is False"}
    checked = 0
    errors = 0
    # draft/triage → auto-publish (when GitHub publishes) or auto-dismiss (gone);
    # published → auto-withdraw when GitHub withdraws/deletes it (INV-WITHDRAW).
    advisories = Advisory.objects.filter(
        kind=Kind.GHSA_LINKED, state__in=[State.DRAFT, State.TRIAGE, State.PUBLISHED]
    ).order_by("pk")
    for advisory in advisories:
        try:
            summary = sync_single_ghsa(advisory, by=by)
            react_to_ghsa_state(advisory, summary, by=by)
            checked += 1
        except GitHubApiError as exc:
            errors += 1
            record_ghsa_sync_error(advisory, exc)
            logger.warning(
                "reconcile sync failed for %s: %s",
                advisory.advisory_id,
                redact_secrets(str(exc)),
            )
    return {"checked": checked, "errors": errors}


# ---------------------------------------------------------------------------
# Discovery / create
# ---------------------------------------------------------------------------


@transaction.atomic
def create_ghsa_linked_advisory(
    *,
    project: Project,
    ghsa_id: str,
    owner: str,
    repo: str,
    by,
) -> Advisory:
    """Create a draft GHSA-linked advisory and run an initial sync.

    The GHSA id is globally unique; if an advisory already exists for it,
    we return the existing row (idempotent — important for project-wide
    discovery sync).
    """
    existing = Advisory.objects.filter(ghsa_id=ghsa_id).first()
    if existing is not None:
        return existing
    advisory = Advisory.objects.create(
        project=project,
        state=State.DRAFT,
        kind=Kind.GHSA_LINKED,
        ghsa_id=ghsa_id,
        ghsa_owner=owner,
        ghsa_repo=repo,
        created_by=actor_or_none(by),
    )
    # v1 is seeded by the advisories.signals post_save hook. The initial
    # GHSA sync below may append v2 once metadata arrives from GitHub.
    record(
        action=Action.GHSA_LINKED_ADVISORY_CREATED,
        actor=by,
        advisory=advisory,
        new_value={"ghsa_id": ghsa_id, "owner": owner, "repo": repo},
        metadata={"project_slug": project.slug},
    )
    try:
        summary = sync_single_ghsa(advisory, by=by)
    except GitHubApiError as exc:
        # We've created the row but couldn't sync. Record the redacted error
        # on ``ghsa_sync_error`` so the GHSA panel surfaces a "Last sync
        # failed" banner; the row itself is still useful (admins can retry).
        record_ghsa_sync_error(advisory, exc)
        summary = None
    # A brand-new advisory that GitHub has already published auto-publishes
    # (inbound-only lifecycle). Skipped when the initial sync failed.
    if summary is not None:
        # Mirror GitHub's pre-publication state: a GHSA still in *triage*
        # upstream (a private report not yet accepted into a draft) lands as a
        # read-only triage row, not a draft (INV-GHSA-3). Set before
        # react_to_ghsa_state so its state-keyed guards see the mirrored state.
        # A state-only flip appends no new version (INV-VERSION-1).
        if advisory.ghsa_state == GhsaState.TRIAGE and advisory.state == State.DRAFT:
            advisory.state = State.TRIAGE
            advisory.save(update_fields=["state", "modified_at"])
        react_to_ghsa_state(advisory, summary, by=by)
    # Best-effort duplicate detection on the freshly synced content (no-op
    # while disabled, never fails the sync). The idempotent `return existing`
    # above keeps re-discovered GHSAs from re-triggering checks.
    from similarity.services import request_check_safe

    request_check_safe(advisory, by=by)
    return advisory


# ---------------------------------------------------------------------------
# Move to GHSA — the one sanctioned *outbound create* + in-place kind flip.
#
# Used when a vulnerability was filed as a native AdvisoryHub report (public
# intake → triage, or a native draft) when it should have been a private
# vulnerability report on the project's GitHub repo. The owner picks a repo of
# the advisory's own project that has private vulnerability reporting (PVR)
# enabled; we author the GHSA there from the report content and convert this
# row in place to GHSA-linked, after which the normal inbound lifecycle takes
# over (INV-GHSA-3 carve-out, INV-GHSA-4).
# ---------------------------------------------------------------------------


# OSV ecosystem identifiers (Title-case) → GitHub's create-advisory ecosystem
# enum (lowercase). Inverse of translator._ECOSYSTEM_MAP; anything unknown
# falls back to "other" (the only enum value that allows a null package name).
_OSV_TO_GHSA_ECOSYSTEM = {
    "npm": "npm",
    "pypi": "pip",
    "maven": "maven",
    "rubygems": "rubygems",
    "go": "go",
    "packagist": "composer",
    "nuget": "nuget",
    "crates.io": "rust",
    "pub": "pub",
    "hex": "erlang",
    "swifturl": "swift",
    "github actions": "actions",
}


def _ghsa_ecosystem(osv_ecosystem: str | None) -> str:
    return _OSV_TO_GHSA_ECOSYSTEM.get((osv_ecosystem or "").strip().lower(), "other")


def _ghsa_version_range(entry: dict) -> tuple[str, str]:
    """Best-effort OSV ``affected`` entry → (vulnerable_version_range, patched).

    Inverse of translator._parse_vulnerable_range. Reads the first usable OSV
    range's events; if none are derivable, falls back to a single explicit
    version (``= X``). Returns empty strings when nothing maps.
    """
    introduced = fixed = last_affected = None
    for rng in entry.get("ranges") or []:
        for event in rng.get("events") or []:
            if "introduced" in event:
                introduced = event["introduced"]
            elif "fixed" in event:
                fixed = event["fixed"]
            elif "last_affected" in event:
                last_affected = event["last_affected"]
    parts: list[str] = []
    if introduced and str(introduced) != "0":
        parts.append(f">= {introduced}")
    if fixed:
        parts.append(f"< {fixed}")
    elif last_affected:
        parts.append(f"<= {last_affected}")
    version_range = ", ".join(parts)
    if not version_range:
        versions = entry.get("versions") or []
        if len(versions) == 1:
            version_range = f"= {versions[0]}"
    return version_range, (fixed or "")


def _ghsa_vulnerabilities(advisory: Advisory) -> list[dict]:
    """Map ``Advisory.affected`` (OSV) onto GitHub's ``vulnerabilities`` array."""
    out: list[dict] = []
    for entry in advisory.affected or []:
        if not isinstance(entry, dict):
            continue
        pkg = entry.get("package") or {}
        name = (pkg.get("name") or "").strip()
        ecosystem = _ghsa_ecosystem(pkg.get("ecosystem"))
        if not name and ecosystem == "other":
            continue  # nothing meaningful to send
        vuln: dict = {"package": {"ecosystem": ecosystem}}
        if name:
            vuln["package"]["name"] = name
        version_range, patched = _ghsa_version_range(entry)
        if version_range:
            vuln["vulnerable_version_range"] = version_range
        if patched:
            vuln["patched_versions"] = patched
        out.append(vuln)
    return out


def _ghsa_cvss_vector(advisory: Advisory) -> str:
    for sev in advisory.severity or []:
        if isinstance(sev, dict) and str(sev.get("type", "")).upper().startswith("CVSS"):
            score = (sev.get("score") or "").strip()
            if score:
                return score
    return ""


def build_repository_advisory_payload(advisory: Advisory) -> dict:
    """Build the GitHub ``POST /security-advisories`` body from an advisory.

    ``summary`` and ``description`` are GitHub's only required fields and are
    always sent (with safe fallbacks), so the create never fails for lack of
    them. CWEs, a CVSS vector, mapped ``vulnerabilities``, and our assigned CVE
    are added best-effort when present. Credits are omitted in v1 (GitHub needs
    GitHub logins, which AdvisoryHub credits don't carry).
    """
    summary = (advisory.summary or "").strip() or f"Security advisory {advisory.advisory_id}"
    description = (advisory.details or "").strip() or summary
    payload: dict = {"summary": summary[:1024], "description": description}
    cwe_ids = [c for c in (advisory.cwe_ids or []) if isinstance(c, str) and c.strip()]
    if cwe_ids:
        payload["cwe_ids"] = cwe_ids
    vulnerabilities = _ghsa_vulnerabilities(advisory)
    if vulnerabilities:
        payload["vulnerabilities"] = vulnerabilities
    vector = _ghsa_cvss_vector(advisory)
    if vector:
        payload["cvss_vector_string"] = vector
    if advisory.assigned_cve_id:
        # EF is the CNA — record our CVE on the GHSA at creation. The follow-up
        # sync then sees a matching cve_id and raises no conflict.
        payload["cve_id"] = advisory.assigned_cve_id
    return payload


def refresh_pvr_status(project: Project) -> dict:
    """Refresh the cached PVR flag on each active repo of ``project``.

    Best-effort: per-repo GitHub failures are logged and skipped (the cached
    flag is left untouched) so one bad repo never aborts the sweep. No-op while
    ``GHSA_FEATURE_ENABLED`` is off. Returns ``{checked, enabled, errors}``.
    """
    if not getattr(settings, "GHSA_FEATURE_ENABLED", False):
        return {"skipped": "GHSA_FEATURE_ENABLED is False"}
    client = get_client()
    now = timezone.now()
    checked = enabled = errors = 0
    for repo in project.github_repositories.filter(soft_removed_at__isnull=True):
        try:
            is_enabled = client.get_private_vulnerability_reporting(repo.owner, repo.name)
        except GitHubApiError as exc:
            errors += 1
            logger.warning(
                "PVR check failed for %s/%s: %s",
                repo.owner,
                repo.name,
                redact_secrets(str(exc)),
            )
            continue
        repo.pvr_enabled = is_enabled
        repo.pvr_checked_at = now
        repo.save(update_fields=["pvr_enabled", "pvr_checked_at"])
        checked += 1
        if is_enabled:
            enabled += 1
    return {"checked": checked, "enabled": enabled, "errors": errors}


@transaction.atomic
def move_advisory_to_ghsa(advisory: Advisory, *, owner: str, repo: str, by) -> Advisory:
    """Author a GHSA on GitHub from a native report and link this row to it.

    The one sanctioned outbound *create* in the GHSA bridge and the one
    sanctioned ``kind`` flip (native → ghsa_linked). The target repo must be an
    active repo of the advisory's *own* project (so the GHSA-linked project
    stays PMI-consistent, INV-GHSA-1) and must have private vulnerability
    reporting enabled right now. An assigned CVE does not block the move — it is
    carried into the create payload. After linking, the advisory follows the
    inbound lifecycle (content synced from GitHub, publication GitHub-driven).

    Raises:
        PermissionDenied: the caller may not move this advisory.
        ValueError: advisory not eligible, repo not in project, or PVR off.
        GitHubApiError: the GitHub create call failed (advisory left untouched).
    """
    if not getattr(settings, "GHSA_FEATURE_ENABLED", False):
        raise ValueError("GHSA integration is not enabled.")

    locked = Advisory.objects.select_for_update().get(pk=advisory.pk)
    if not advisory_permissions.can_move_to_ghsa(by, locked):
        raise PermissionDenied("You may not move this advisory to GHSA.")
    if locked.kind != Kind.NATIVE:
        raise ValueError("Only native advisories can be moved to GHSA.")
    if locked.state not in (State.TRIAGE, State.DRAFT):
        raise ValueError(f"Advisory is not in triage or draft state (currently {locked.state}).")

    repo_row = locked.project.github_repositories.filter(
        owner=owner, name=repo, soft_removed_at__isnull=True
    ).first()
    if repo_row is None:
        raise ValueError("The selected repository is not an active repository of this project.")

    client = get_client()
    if not client.get_private_vulnerability_reporting(owner, repo):
        raise ValueError(
            "Private vulnerability reporting is not enabled on the selected repository."
        )

    # --- the outbound create (only raise point after this is GitHub itself) ---
    payload = build_repository_advisory_payload(locked)
    created = client.create_repository_advisory(owner, repo, payload=payload)
    new_ghsa_id = (created.get("ghsa_id") or "").strip()
    if not new_ghsa_id:
        raise GitHubApiError("GitHub repository-advisory create returned no ghsa_id")

    previous_state = locked.state
    locked.kind = Kind.GHSA_LINKED
    locked.ghsa_id = new_ghsa_id
    locked.ghsa_owner = owner
    locked.ghsa_repo = repo
    locked.save(update_fields=["kind", "ghsa_id", "ghsa_owner", "ghsa_repo", "modified_at"])

    record(
        action=Action.ADVISORY_MOVED_TO_GHSA,
        actor=by,
        advisory=locked,
        previous_value={"kind": Kind.NATIVE.value, "state": previous_state},
        new_value={"ghsa_id": new_ghsa_id, "owner": owner, "repo": repo},
        metadata={"advisory_id": locked.advisory_id, "project_slug": locked.project.slug},
    )

    # Native-only workflow state has no meaning on a GHSA-linked row (review and
    # reassignment are refused for GHSA-linked advisories) — clear any pending
    # bits so nothing dangles in the admin inbox.
    from workflows.services import cancel_pending_review

    cancel_pending_review(locked, by=by, reason="Moved to GHSA.")
    advisory_services.clear_reassignment_request_if_pending(locked, by=by, cause="moved_to_ghsa")

    # Pull GitHub's representation back so content + state mirror upstream. A
    # GitHub create failure here is non-fatal (the row is already linked); the
    # GHSA panel surfaces the recorded ``ghsa_sync_error`` and a
    # refresh/reconcile retries (clearing it on success).
    try:
        summary = sync_single_ghsa(locked, by=by)
    except GitHubApiError as exc:
        record_ghsa_sync_error(locked, exc)
        summary = None
    if summary is not None:
        # Mirror GitHub's pre-publication state exactly as
        # create_ghsa_linked_advisory does: a GHSA still in triage upstream
        # lands as a read-only triage row. react_to_ghsa_state then forward-
        # promotes triage → draft when the GHSA is a draft.
        if locked.ghsa_state == GhsaState.TRIAGE and locked.state == State.DRAFT:
            locked.state = State.TRIAGE
            locked.save(update_fields=["state", "modified_at"])
        react_to_ghsa_state(locked, summary, by=by)

    # Capture the kind/ghsa flip as one new immutable version. ``if_changed``
    # makes this a no-op when sync_single_ghsa already appended a version that
    # picked up the same payload fields.
    advisory_services.record_advisory_version(locked, editor=by, if_changed=True)

    # Best-effort duplicate detection on the now-synced content (no-op while
    # disabled, never fails the move).
    from similarity.services import request_check_safe

    request_check_safe(locked, by=by)
    return locked


@transaction.atomic
def sync_ghsas_for_project(project: Project, *, by) -> GhsaSyncRun:
    """List every GHSA in every active repo of ``project`` and reconcile.

    Discovers new GHSAs (auto-creates draft GHSA-linked advisories) and
    refreshes metadata for those already linked. Reports a
    :class:`GhsaSyncRun` row with counters so the dashboard can render the
    last run's outcome.

    ``transaction.atomic`` is load-bearing beyond write consistency: the
    RUNNING run row commits only together with its finalisation, so an
    interrupted sync (worker hard-kill or an escaping exception) rolls the
    row back instead of stranding a forever-"Running" entry in the
    dashboard history — which is why ``GhsaSyncRun`` needs no stale-row
    reaper (INV-GHSA-2 covers only ``GhsaCvePushTask``).
    """
    run = GhsaSyncRun.objects.create(
        scope=GhsaSyncRunScope.PROJECT,
        project=project,
        requested_by=actor_or_none(by),
        status=GhsaSyncRunStatus.RUNNING,
    )
    record(
        action=Action.GHSA_SYNC_RUN_STARTED,
        actor=by,
        metadata={"scope": run.scope, "project_slug": project.slug, "run_id": run.pk},
    )
    repos = list(project.github_repositories.filter(soft_removed_at__isnull=True))
    created = 0
    updated = 0
    errors = 0
    last_error = ""
    client = get_client()
    for repo_row in repos:
        try:
            for item in client.list_repo_advisories(
                repo_row.owner,
                repo_row.name,
                state="draft,triage,published,closed,withdrawn",
            ):
                ghsa_id = (item.get("ghsa_id") or "").strip()
                if not ghsa_id:
                    continue
                existing = Advisory.objects.filter(ghsa_id=ghsa_id).first()
                if existing is None:
                    create_ghsa_linked_advisory(
                        project=project,
                        ghsa_id=ghsa_id,
                        owner=repo_row.owner,
                        repo=repo_row.name,
                        by=by,
                    )
                    created += 1
                else:
                    try:
                        sync_single_ghsa(existing, by=by)
                        updated += 1
                    except GitHubApiError as exc:
                        errors += 1
                        last_error = redact_secrets(str(exc))
        except GitHubApiError as exc:
            errors += 1
            last_error = redact_secrets(str(exc))
            logger.warning(
                "GHSA listing failed for %s/%s: %s", repo_row.owner, repo_row.name, last_error
            )
    run.advisories_created = created
    run.advisories_updated = updated
    run.errors_count = errors
    run.last_error = (last_error or "")[:8000]
    run.finished_at = timezone.now()
    run.status = (
        GhsaSyncRunStatus.FAILED
        if errors and created == 0 and updated == 0
        else (GhsaSyncRunStatus.PARTIAL if errors else GhsaSyncRunStatus.SUCCEEDED)
    )
    run.save()
    record(
        action=Action.GHSA_SYNC_RUN_FINISHED,
        actor=by,
        metadata={
            "scope": run.scope,
            "project_slug": project.slug,
            "run_id": run.pk,
            "status": run.status,
            "created": created,
            "updated": updated,
            "errors": errors,
        },
    )
    return run


@transaction.atomic
def sync_ghsas_for_all_projects(*, by, projects: Iterable[Project] | None = None) -> GhsaSyncRun:
    """Org-wide sync. Iterates every project that has at least one repo.

    Same load-bearing atomicity as :func:`sync_ghsas_for_project`: an
    interrupted run rolls back rather than stranding a RUNNING row.
    """
    run = GhsaSyncRun.objects.create(
        scope=GhsaSyncRunScope.ALL,
        requested_by=actor_or_none(by),
        status=GhsaSyncRunStatus.RUNNING,
    )
    record(
        action=Action.GHSA_SYNC_RUN_STARTED,
        actor=by,
        metadata={"scope": run.scope, "run_id": run.pk},
    )
    if projects is None:
        projects = Project.objects.filter(
            github_repositories__soft_removed_at__isnull=True
        ).distinct()
    created = 0
    updated = 0
    errors = 0
    last_error = ""
    for project in projects:
        try:
            child = sync_ghsas_for_project(project, by=by)
        except Exception as exc:  # pragma: no cover — defensive
            errors += 1
            last_error = redact_secrets(str(exc))
            logger.exception("project sync failed for %s", project.slug)
            continue
        created += child.advisories_created
        updated += child.advisories_updated
        errors += child.errors_count
        if child.last_error:
            last_error = child.last_error
    run.advisories_created = created
    run.advisories_updated = updated
    run.errors_count = errors
    run.last_error = (last_error or "")[:8000]
    run.finished_at = timezone.now()
    run.status = (
        GhsaSyncRunStatus.FAILED
        if errors and created == 0 and updated == 0
        else (GhsaSyncRunStatus.PARTIAL if errors else GhsaSyncRunStatus.SUCCEEDED)
    )
    run.save()
    record(
        action=Action.GHSA_SYNC_RUN_FINISHED,
        actor=by,
        metadata={
            "scope": run.scope,
            "run_id": run.pk,
            "status": run.status,
            "created": created,
            "updated": updated,
            "errors": errors,
        },
    )
    return run


# ---------------------------------------------------------------------------
# CVE id push-back to GHSA
# ---------------------------------------------------------------------------


@transaction.atomic
def enqueue_cve_push(advisory: Advisory, cve_id: str, *, by) -> GhsaCvePushTask:
    """Create a queued :class:`GhsaCvePushTask` and audit the request.

    The Celery worker (``ghsa.tasks.run_cve_push``) picks it up and calls
    :func:`push_reserved_cve_to_ghsa`. Caller is responsible for
    wrapping the ``transaction.on_commit`` enqueue.
    """
    if advisory.kind != Kind.GHSA_LINKED:
        raise ValueError("CVE push only applies to GHSA-linked advisories")
    advisory.ghsa_cve_push_status = GhsaCvePushStatus.PENDING
    advisory.save(update_fields=["ghsa_cve_push_status", "modified_at"])
    task = GhsaCvePushTask.objects.create(
        advisory=advisory,
        cve_id=cve_id,
        requested_by=actor_or_none(by),
        status=GhsaCvePushTaskStatus.QUEUED,
    )
    record(
        action=Action.GHSA_CVE_PUSH_REQUESTED,
        actor=by,
        advisory=advisory,
        new_value={"cve_id": cve_id, "task_id": task.pk},
        metadata={"ghsa_id": advisory.ghsa_id},
    )
    return task


def push_reserved_cve_to_ghsa(task: GhsaCvePushTask) -> GhsaCvePushTask:
    """Run a single CVE push attempt — invoked by the Celery worker.

    On success: stamps ``Advisory.ghsa_cve_push_status=succeeded`` and the
    task status. On failure: marks the task failed with a redacted error
    message; AdvisoryHub's internal ``assigned_cve_id`` is **not** rolled
    back — the EF CVE allocation stands regardless of GitHub reachability.
    """
    task.refresh_from_db()
    advisory = task.advisory
    if task.status not in (GhsaCvePushTaskStatus.QUEUED, GhsaCvePushTaskStatus.FAILED):
        return task
    task.status = GhsaCvePushTaskStatus.RUNNING
    task.attempts = (task.attempts or 0) + 1
    task.started_at = timezone.now()
    task.save(update_fields=["status", "attempts", "started_at"])

    try:
        client = get_client()
        client.update_advisory_cve(
            advisory.ghsa_owner, advisory.ghsa_repo, advisory.ghsa_id, task.cve_id
        )
    except GitHubApiError as exc:
        msg = redact_secrets(str(exc))[:8000]
        task.status = GhsaCvePushTaskStatus.FAILED
        task.finished_at = timezone.now()
        task.last_error = msg
        task.save(update_fields=["status", "finished_at", "last_error"])
        advisory.ghsa_cve_push_status = GhsaCvePushStatus.FAILED
        advisory.ghsa_cve_push_attempted_at = timezone.now()
        advisory.save(
            update_fields=["ghsa_cve_push_status", "ghsa_cve_push_attempted_at", "modified_at"]
        )
        record(
            action=Action.GHSA_CVE_PUSH_FAILED,
            actor=task.requested_by,
            advisory=advisory,
            new_value={"task_id": task.pk, "cve_id": task.cve_id},
            metadata={"ghsa_id": advisory.ghsa_id, "error": msg},
        )
        return task

    task.status = GhsaCvePushTaskStatus.SUCCEEDED
    task.finished_at = timezone.now()
    task.last_error = ""
    task.save(update_fields=["status", "finished_at", "last_error"])
    advisory.ghsa_cve_push_status = GhsaCvePushStatus.SUCCEEDED
    advisory.ghsa_cve_push_attempted_at = timezone.now()
    # A successful push resolves any previously-flagged conflict.
    advisory.ghsa_cve_conflict_detected_at = None
    advisory.ghsa_cve_conflict_ghsa_value = ""
    advisory.save(
        update_fields=[
            "ghsa_cve_push_status",
            "ghsa_cve_push_attempted_at",
            "ghsa_cve_conflict_detected_at",
            "ghsa_cve_conflict_ghsa_value",
            "modified_at",
        ]
    )
    record(
        action=Action.GHSA_CVE_PUSH_SUCCEEDED,
        actor=task.requested_by,
        advisory=advisory,
        new_value={"task_id": task.pk, "cve_id": task.cve_id},
        metadata={"ghsa_id": advisory.ghsa_id},
    )
    return task


def retry_all_failed_cve_pushes(*, by) -> int:
    """Re-queue every ``GhsaCvePushTask`` currently in ``failed``.

    The bulk counterpart of the per-task retry in ``ghsa.views.retry_cve_push``:
    reset each row to ``queued`` and clear its (redacted) ``last_error``, then
    fan the work back out via ``run_cve_push`` (broker-safe — a transient
    outage leaves the rows queued for the next manual retry, mirroring
    :func:`common.enqueue.safe_enqueue`). No bulk audit entry is emitted; each
    push records its own ``GHSA_CVE_PUSH_*`` outcome when it runs, exactly as
    the single-task path does. ``by`` is accepted for call-site symmetry with
    the other operations and is unused — re-queued tasks keep their original
    ``requested_by`` so the eventual outcome audit stays attributed correctly.
    Returns the number of tasks re-queued.
    """
    from ghsa.tasks import run_cve_push  # lazy: tasks imports this module

    failed = list(GhsaCvePushTask.objects.filter(status=GhsaCvePushTaskStatus.FAILED))
    for task in failed:
        task.status = GhsaCvePushTaskStatus.QUEUED
        task.last_error = ""
        task.save(update_fields=["status", "last_error"])
    for task in failed:
        safe_enqueue(run_cve_push, task.pk)
    return len(failed)


def reap_stale_cve_push_tasks(*, now: datetime | None = None) -> dict:
    """Fail ``GhsaCvePushTask`` rows orphaned in queued/running (INV-GHSA-2).

    ``run_cve_push`` is a plain task (no ``acks_late``): the broker message
    is acked at pickup, so a worker hard-killed mid-push (SIGKILL, OOM
    kill, pod eviction) leaves the row ``running`` with no redelivery — and
    the advisory's ``ghsa_cve_push_status`` badge stuck at "Pending" on the
    GHSA panel. An enqueue swallowed by ``safe_enqueue`` during a broker
    outage strands ``queued`` rows the same way. Nothing blocks (there is
    no in-flight guard), so unlike the publication/similarity reapers
    (INV-PUB-7 / INV-SIM-5) this is display truth, not deadlock recovery.

    The badge flip is guarded: ``ghsa_cve_push_status`` is advisory-scoped
    and overwritten by every new enqueue, so the reaper flips it to
    ``failed`` only while it still reads ``pending`` AND no other
    queued/running push task exists for the advisory.

    Thresholds, not locks, are the real defense: a push is one GitHub API
    call of at most 3 attempts bounded by the client's connect/read timeouts
    (10s/30s) plus backoff or a ``Retry-After`` wait capped at 60s (280s at
    worst with the installation token), so a ``running`` row older than
    ``GHSA_CVE_PUSH_STALE_RUNNING_AFTER_SECONDS`` (default 1800s) cannot
    belong to a live attempt; ``queued`` rows use
    ``GHSA_CVE_PUSH_STALE_QUEUED_AFTER_SECONDS`` (default 7200s, 2× the
    broker's visibility_timeout). DB-only — no GitHub egress — so the
    reaper runs even while ``GHSA_FEATURE_ENABLED`` is off.
    """
    now = now or timezone.now()
    running_cutoff = now - timedelta(seconds=settings.GHSA_CVE_PUSH_STALE_RUNNING_AFTER_SECONDS)
    queued_cutoff = now - timedelta(seconds=settings.GHSA_CVE_PUSH_STALE_QUEUED_AFTER_SECONDS)
    # started_at is stamped by the same UPDATE that flips a row to running,
    # so the isnull arm is belt-and-braces for rows written by older code.
    candidates = list(
        GhsaCvePushTask.objects.filter(
            (
                Q(status=GhsaCvePushTaskStatus.RUNNING)
                & (
                    Q(started_at__lt=running_cutoff)
                    | Q(started_at__isnull=True, created_at__lt=running_cutoff)
                )
            )
            | Q(status=GhsaCvePushTaskStatus.QUEUED, created_at__lt=queued_cutoff)
        ).values_list("pk", "status")
    )
    reaped = {GhsaCvePushTaskStatus.RUNNING.value: 0, GhsaCvePushTaskStatus.QUEUED.value: 0}
    for task_pk, status in candidates:
        if _reap_one_push(task_pk, expected_status=status, now=now) is not None:
            reaped[status] += 1
    result = {
        "reaped_push_running": reaped[GhsaCvePushTaskStatus.RUNNING.value],
        "reaped_push_queued": reaped[GhsaCvePushTaskStatus.QUEUED.value],
    }
    if result["reaped_push_running"] or result["reaped_push_queued"]:
        logger.info(
            "reap_stale_cve_push_tasks: running=%s queued=%s",
            result["reaped_push_running"],
            result["reaped_push_queued"],
        )
    return result


def _reap_one_push(task_pk: int, *, expected_status: str, now: datetime) -> GhsaCvePushTask | None:
    """Compare-and-set one stale push task to failed; ``None`` if it moved on.

    The status filter under ``select_for_update`` means a row finalised
    between the candidate query and this lock no longer matches and is
    never clobbered; ``skip_locked`` turns a finalisation mid-commit (or an
    overlapping reaper run) into a skip, not a wait.
    """
    with transaction.atomic():
        task = (
            GhsaCvePushTask.objects.select_for_update(skip_locked=True)
            .select_related("advisory")
            .filter(pk=task_pk, status=expected_status)
            .first()
        )
        if task is None:
            return None
        age = _push_stale_age_seconds(task, now=now)
        if age is None:
            return None
        stale_after = (
            settings.GHSA_CVE_PUSH_STALE_RUNNING_AFTER_SECONDS
            if expected_status == GhsaCvePushTaskStatus.RUNNING
            else settings.GHSA_CVE_PUSH_STALE_QUEUED_AFTER_SECONDS
        )
        cause = (
            "worker likely lost mid-run"
            if expected_status == GhsaCvePushTaskStatus.RUNNING
            else "enqueue likely lost to a broker outage"
        )
        task.status = GhsaCvePushTaskStatus.FAILED
        task.finished_at = timezone.now()
        task.last_error = redact_secrets(
            f"reaped: push stuck in '{expected_status}' for {age}s ({cause})"
        )[:8000]
        task.save(update_fields=["status", "finished_at", "last_error"])

        # Guarded badge flip: the advisory-level status may already belong
        # to a NEWER push task (every enqueue overwrites it to 'pending');
        # flip it only while it still reads 'pending' and no other live
        # task exists for this advisory. Conflict fields are never touched.
        advisory = task.advisory
        other_live = (
            GhsaCvePushTask.objects.filter(
                advisory=advisory,
                status__in=[GhsaCvePushTaskStatus.QUEUED, GhsaCvePushTaskStatus.RUNNING],
            )
            .exclude(pk=task.pk)
            .exists()
        )
        advisory_status_updated = False
        if advisory.ghsa_cve_push_status == GhsaCvePushStatus.PENDING and not other_live:
            advisory.ghsa_cve_push_status = GhsaCvePushStatus.FAILED
            advisory.ghsa_cve_push_attempted_at = timezone.now()
            advisory.save(
                update_fields=[
                    "ghsa_cve_push_status",
                    "ghsa_cve_push_attempted_at",
                    "modified_at",
                ]
            )
            advisory_status_updated = True
        record(
            action=Action.GHSA_CVE_PUSH_REAPED,
            advisory=advisory,
            new_value={"task_id": task.pk, "cve_id": task.cve_id},
            metadata={
                "ghsa_id": advisory.ghsa_id,
                "task_id": task.pk,
                "previous_status": expected_status,
                "age_seconds": age,
                "stale_after_seconds": stale_after,
                "advisory_status_updated": advisory_status_updated,
                "error": task.last_error,
            },
        )
        return task


def _push_stale_age_seconds(task: GhsaCvePushTask, *, now: datetime) -> int | None:
    """Seconds the row has been stuck, or ``None`` while it is still fresh."""
    if task.status == GhsaCvePushTaskStatus.RUNNING:
        anchor = task.started_at or task.created_at
        threshold = settings.GHSA_CVE_PUSH_STALE_RUNNING_AFTER_SECONDS
    elif task.status == GhsaCvePushTaskStatus.QUEUED:
        anchor = task.created_at
        threshold = settings.GHSA_CVE_PUSH_STALE_QUEUED_AFTER_SECONDS
    else:
        return None
    age = int((now - anchor).total_seconds())
    return age if age > threshold else None


# ---------------------------------------------------------------------------
# GitHub App installation registry
# ---------------------------------------------------------------------------


def _extract_installation_fields(payload: dict) -> dict | None:
    """Pull (installation_id, account_login, account_type, app_slug) out of payload.

    Handles both the ``GET /app/installations`` response shape (top-level
    keys) and the webhook ``installation`` event shape (nested under
    ``installation.account``).
    """
    if not payload:
        return None
    installation_id = payload.get("id") or payload.get("installation_id")
    account = payload.get("account") or {}
    account_login = account.get("login") or payload.get("account_login")
    account_type = account.get("type") or payload.get("account_type") or "Organization"
    app_slug = payload.get("app_slug", "") or ""
    if not installation_id or not account_login:
        return None
    if account_type not in dict(GitHubAppAccountType.choices):
        account_type = GitHubAppAccountType.ORGANIZATION
    return {
        "installation_id": int(installation_id),
        "account_login": account_login,
        "account_type": account_type,
        "app_slug": app_slug,
    }


@transaction.atomic
def upsert_installation(payload: dict, *, by=None) -> GitHubAppInstallation | None:
    """Create or refresh a ``GitHubAppInstallation`` row from a GitHub payload.

    Returns the row (or ``None`` if the payload was unusable). Audits
    ``GHSA_INSTALLATION_REGISTERED`` only on first create — subsequent
    upserts just bump ``last_seen_at``.
    """
    fields = _extract_installation_fields(payload)
    if fields is None:
        return None
    now = timezone.now()
    row, created = GitHubAppInstallation.objects.get_or_create(
        installation_id=fields["installation_id"],
        defaults={
            "account_login": fields["account_login"],
            "account_type": fields["account_type"],
            "app_slug": fields["app_slug"],
            "last_seen_at": now,
        },
    )
    if not created:
        update_fields = ["last_seen_at"]
        row.last_seen_at = now
        # Keep the row in sync if GitHub renamed the account or our
        # earlier discovery filled in fewer fields. ``installation_id``
        # never changes for an installation, so it stays the lookup key.
        if row.account_login != fields["account_login"]:
            row.account_login = fields["account_login"]
            update_fields.append("account_login")
        if row.account_type != fields["account_type"]:
            row.account_type = fields["account_type"]
            update_fields.append("account_type")
        if not row.app_slug and fields["app_slug"]:
            row.app_slug = fields["app_slug"]
            update_fields.append("app_slug")
        if row.suspended_at is not None:
            # Re-appearing in /app/installations or a new webhook means
            # the install is active again.
            row.suspended_at = None
            update_fields.append("suspended_at")
        row.save(update_fields=update_fields)
    else:
        record(
            action=Action.GHSA_INSTALLATION_REGISTERED,
            actor=by,
            new_value={
                "installation_id": row.installation_id,
                "account_login": row.account_login,
                "account_type": row.account_type,
            },
        )
    return row


@transaction.atomic
def mark_installation_suspended(installation_id: int, *, suspended: bool, by=None) -> None:
    row = GitHubAppInstallation.objects.filter(installation_id=installation_id).first()
    if row is None:
        return
    if suspended:
        if row.suspended_at is None:
            row.suspended_at = timezone.now()
            row.save(update_fields=["suspended_at"])
            record(
                action=Action.GHSA_INSTALLATION_SUSPENDED,
                actor=by,
                metadata={"installation_id": installation_id, "account_login": row.account_login},
            )
    else:
        if row.suspended_at is not None:
            row.suspended_at = None
            row.save(update_fields=["suspended_at"])
            record(
                action=Action.GHSA_INSTALLATION_REGISTERED,
                actor=by,
                metadata={
                    "installation_id": installation_id,
                    "account_login": row.account_login,
                    "unsuspended": True,
                },
            )


@transaction.atomic
def remove_installation(installation_id: int, *, by=None) -> None:
    """Soft-remove an installation row by stamping ``suspended_at``.

    We don't hard-delete so historical advisories that still reference
    repos under this account retain a valid (if suspended) lookup row.
    """
    row = GitHubAppInstallation.objects.filter(installation_id=installation_id).first()
    if row is None:
        return
    if row.suspended_at is None:
        row.suspended_at = timezone.now()
        row.save(update_fields=["suspended_at"])
    record(
        action=Action.GHSA_INSTALLATION_REMOVED,
        actor=by,
        metadata={"installation_id": installation_id, "account_login": row.account_login},
    )


def discover_installations(*, by=None) -> list[GitHubAppInstallation]:
    """Pull every installation of the App from GitHub and upsert them.

    The backstop / cold-start path for the installation registry; the
    webhook listener keeps the registry fresh during normal operation.
    """
    client = get_client()
    payloads = client.list_installations()
    rows: list[GitHubAppInstallation] = []
    for payload in payloads:
        row = upsert_installation(payload, by=by)
        if row is not None:
            rows.append(row)
    return rows


# ---------------------------------------------------------------------------
# Webhook dispatch
# ---------------------------------------------------------------------------


def _mark_delivery(delivery: WebhookDelivery, status: str, *, error: str = "") -> None:
    delivery.status = status
    delivery.last_error = redact_secrets(error or "")[:8000]
    delivery.processed_at = timezone.now()
    delivery.save(update_fields=["status", "last_error", "processed_at"])


def dispatch_webhook(delivery: WebhookDelivery, payload: dict) -> None:
    """Apply a verified webhook payload to local state.

    Called from the ``process_webhook`` Celery task. Errors are captured
    on the delivery row (redacted) so retries are visible in the
    dashboard; raising would let Celery retry and double-process.
    """
    try:
        event = delivery.event
        action = (payload.get("action") or "").lower()
        if event == "installation":
            _dispatch_installation_event(action, payload)
        elif event == "installation_repositories":
            # PMI is the source-of-truth for project↔repo; we just log.
            logger.info(
                "installation_repositories.%s ignored (delivery=%s)",
                action,
                delivery.delivery_id,
            )
        elif event == "repository_advisory":
            _dispatch_repository_advisory_event(action, payload)
        else:
            _mark_delivery(delivery, WebhookDeliveryStatus.SKIPPED)
            return
        _mark_delivery(delivery, WebhookDeliveryStatus.PROCESSED)
    except Exception as exc:  # pragma: no cover — defensive
        logger.exception("webhook %s dispatch failed", delivery.delivery_id)
        _mark_delivery(delivery, WebhookDeliveryStatus.FAILED, error=str(exc))


def _dispatch_installation_event(action: str, payload: dict) -> None:
    install_payload = payload.get("installation") or {}
    if action in ("created", "unsuspend", "new_permissions_accepted"):
        upsert_installation(install_payload)
        # ``unsuspend`` also clears the suspended_at marker explicitly
        # (upsert_installation already handles the re-appearing case,
        # but be defensive in case GitHub's payload shape varies).
        installation_id = install_payload.get("id")
        if action == "unsuspend" and installation_id:
            mark_installation_suspended(int(installation_id), suspended=False)
    elif action == "suspend":
        installation_id = install_payload.get("id")
        if installation_id:
            mark_installation_suspended(int(installation_id), suspended=True)
    elif action == "deleted":
        installation_id = install_payload.get("id")
        if installation_id:
            remove_installation(int(installation_id))
    else:
        logger.info("installation.%s ignored", action)


def _dispatch_repository_advisory_event(action: str, payload: dict) -> None:
    advisory_payload = payload.get("repository_advisory") or {}
    repository = payload.get("repository") or {}
    ghsa_id = (advisory_payload.get("ghsa_id") or "").strip()
    full_name = (repository.get("full_name") or "").strip()
    if not ghsa_id or not full_name or "/" not in full_name:
        logger.info("repository_advisory.%s missing ghsa_id/repo, skipping", action)
        return
    owner, name = full_name.split("/", 1)

    existing = Advisory.objects.filter(ghsa_id=ghsa_id).first()
    if existing is not None:
        try:
            summary = sync_single_ghsa(existing, by=None)
        except GitHubApiError as exc:
            logger.warning("webhook refresh for %s failed: %s", ghsa_id, redact_secrets(str(exc)))
            return
        react_to_ghsa_state(existing, summary, by=None)
        return

    # Auto-create only when the repo is actively mirrored from PMI.
    if action not in ("published", "updated", "edited", "reopened", "reported"):
        # withdrawn/closed events for unknown GHSAs aren't worth a row.
        # ``reported`` is GitHub's private-vulnerability-report event: the GHSA
        # enters *triage* upstream, and we mirror it as a triage row (the
        # initial state is derived from the synced ``ghsa_state`` in
        # ``create_ghsa_linked_advisory``).
        return
    repo_row = ProjectGitHubRepository.objects.filter(
        owner=owner, name=name, soft_removed_at__isnull=True
    ).first()
    if repo_row is None:
        logger.info(
            "repository_advisory.%s for %s/%s skipped — not in PMI mirror",
            action,
            owner,
            name,
        )
        return
    try:
        create_ghsa_linked_advisory(
            project=repo_row.project,
            ghsa_id=ghsa_id,
            owner=owner,
            repo=name,
            by=None,
        )
    except GitHubApiError as exc:
        logger.warning("webhook auto-create for %s failed: %s", ghsa_id, redact_secrets(str(exc)))


# ---------------------------------------------------------------------------
# Publish-time hook
# ---------------------------------------------------------------------------


def refresh_for_publish(advisory: Advisory, *, by) -> None:
    """Pre-flight check called by ``publication.services.publish``.

    For a GHSA-linked advisory we refresh metadata from GitHub *before*
    the publication pins the version, so the OSV/CSAF export reflects
    the GHSA's current state. The refresh appends a new
    ``AdvisoryVersion`` if any synced content changed, so the publication
    task picks that up as the latest version. Blocks publication when:

    * the GHSA was deleted upstream (404),
    * the GHSA is not in ``published`` state,
    * a CVE conflict is currently flagged.

    Native advisories pass through unchanged.
    """
    if advisory.kind != Kind.GHSA_LINKED:
        return
    summary = sync_single_ghsa(advisory, by=by)
    if summary.get("missing_upstream"):
        raise PermissionDenied("Linked GHSA no longer exists on GitHub; cannot publish.")
    if advisory.ghsa_state != GhsaState.PUBLISHED:
        raise PermissionDenied(
            "Linked GHSA must be published on GitHub before AdvisoryHub can publish."
        )
    if advisory.ghsa_cve_conflict_detected_at is not None:
        raise PermissionDenied(
            "CVE id conflict between AdvisoryHub and the linked GHSA — reconcile first."
        )
