"""OIDC authentication backend.

Maps OIDC claims to AdvisoryHub users and rebuilds Django group membership
from the configured group claim on every login. The DB ``groups`` mirror is
considered cache-only — never trusted from form data.
"""

from __future__ import annotations

import logging
from typing import Any
from urllib.parse import urlencode

from django.conf import settings
from django.contrib.auth.models import Group
from django.core.exceptions import SuspiciousOperation
from django.http import HttpRequest
from django.shortcuts import resolve_url
from django.utils.http import url_has_allowed_host_and_scheme
from mozilla_django_oidc.auth import OIDCAuthenticationBackend
from mozilla_django_oidc.utils import absolutify
from mozilla_django_oidc.views import OIDCAuthenticationCallbackView

from .models import User
from .step_up import step_up_callback_redirect

log = logging.getLogger(__name__)


def _email_is_verified(claims: dict[str, Any]) -> bool:
    """Whether the OIDC ``email`` claim may be trusted to establish identity.

    Gates *both* the email-linking fallback (:meth:`filter_users_by_claims`)
    and account creation (:meth:`create_user`) — an unverified email must never
    link to an existing account, create a new one, or redeem invitations
    addressed to it (INV-OIDC-6). The stable ``sub`` match is unaffected; this
    only gates the email path.

    When the OP **omits** ``email_verified`` the result follows
    ``OIDC_REQUIRE_EMAIL_VERIFIED``: it defaults to ``False`` so an absent claim
    stays trusted (e.g. Kanidm, our single trusted IdP, never emits it). Set the
    setting ``True`` for an OP that allows unverified-email signup or federates an
    upstream that forwards ``email`` without re-verification, to reject the absent
    case too. An *explicit* falsey value (``false``, ``"false"``, ``null``) blocks,
    regardless of that setting.

    ``OIDC_TRUST_EMAIL`` is the operator override of INV-OIDC-6: it declares
    every email the OP sends verified, whatever ``email_verified`` says, for an
    OP whose addresses are all verified upstream but marked unverified — e.g. a
    Keycloak realm federating an LDAP directory. Unlike Keycloak's per-provider
    *Trust email* it covers every account the OP serves, so the invariant's
    guarantee then rests on the OP letting no account carry an unproven address.
    """
    if settings.OIDC_TRUST_EMAIL:
        return True
    if "email_verified" not in claims:
        return not settings.OIDC_REQUIRE_EMAIL_VERIFIED
    verified = claims.get("email_verified")
    if isinstance(verified, str):
        return verified.strip().lower() in ("true", "1", "yes")
    return bool(verified)


class AdvisoryHubOIDCBackend(OIDCAuthenticationBackend):
    """OIDC backend that syncs group membership from a configurable claim."""

    def filter_users_by_claims(self, claims: dict[str, Any]):
        sub = claims.get("sub")
        if sub:
            users = self.UserModel.objects.filter(oidc_subject=sub)
            if users.exists():
                return users
        email = claims.get("email")
        if email and _email_is_verified(claims):
            return self.UserModel.objects.filter(email__iexact=email)
        return self.UserModel.objects.none()

    def create_user(self, claims: dict[str, Any]) -> User:
        email = claims.get("email")
        # Symmetric with the email fallback in filter_users_by_claims: an
        # unverified email is never trusted to establish identity (INV-OIDC-6),
        # unless the operator trusts the OP's emails (OIDC_TRUST_EMAIL).
        # Refusing here — rather than creating the row — prevents squatting the
        # unique address and redeeming PendingInvitations addressed to it via
        # _post_login_hooks. SuspiciousOperation is caught by the library's
        # authenticate() and routed to our audited login_failure override.
        if email and not _email_is_verified(claims):
            raise SuspiciousOperation(
                "OIDC email claim is not verified; refusing account creation."
            )
        user = User.objects.create_user(email=email)
        self._apply_claims(user, claims)
        self._post_login_hooks(user, claims)
        return user

    def update_user(self, user: User, claims: dict[str, Any]) -> User:
        self._apply_claims(user, claims)
        self._post_login_hooks(user, claims)
        return user

    def get_user(self, user_id):
        """Drop the session of a banned (``is_active=False``) account.

        mozilla-django-oidc overrides Django's ``ModelBackend.get_user`` and
        returns the user *without* the standard ``user_can_authenticate``
        (``is_active``) check, so a session opened before a ban would otherwise
        survive. Re-instating that check makes ``AuthenticationMiddleware``
        resolve a banned user to ``AnonymousUser`` on their very next request —
        the live-session half of INV-AUTH-8. (New logins are already refused by
        the OIDC callback view's own ``is_active`` gate.)
        """
        user = super().get_user(user_id)
        if user is not None and not user.is_active:
            return None
        return user

    # --- internals -----------------------------------------------------------

    def _apply_claims(self, user: User, claims: dict[str, Any]) -> None:
        user.oidc_subject = claims.get("sub", "") or user.oidc_subject
        user.display_name = claims.get("name") or user.display_name
        user.first_name = claims.get("given_name", "") or user.first_name
        user.last_name = claims.get("family_name", "") or user.last_name
        # Only an OP-verified (or operator-trusted, OIDC_TRUST_EMAIL) email is
        # ever written onto a user (INV-OIDC-6).
        if not user.email and claims.get("email") and _email_is_verified(claims):
            user.email = claims["email"]
        # First login of a pre-provisioned shadow user (security-team roster
        # sync): clear the flag so it is no longer treated as notification-only.
        # Authorization now comes entirely from the OIDC group claim synced
        # below — roster membership never confers access (INV-OIDC-5).
        was_provisioned = user.is_provisioned
        if was_provisioned:
            user.is_provisioned = False
        user.save()
        if was_provisioned:
            self._link_security_roster(user)
        sync_groups_from_claims(user, claims)
        # OIDC admin group is the source of truth for Django admin access.
        # Re-evaluate on every login so a demotion in the IdP cleanly revokes
        # /admin/, matching the one-way group-sync rule in CLAUDE.md.
        desired = user.is_global_admin
        if user.is_staff != desired or user.is_superuser != desired:
            user.is_staff = desired
            user.is_superuser = desired
            user.save(update_fields=["is_staff", "is_superuser"])

    def _link_security_roster(self, user: User) -> None:
        """Promote a shadow user to a real one on their first login.

        The roster sync already points the member's ``SecurityTeamRosterEntry``
        rows at this (formerly shadow) user, so there is usually nothing to
        re-link; we additionally adopt any *orphaned* active rows for this email
        (``user=None`` after a prior hard-delete) for robustness, then audit the
        one-time promotion. Emits a durable ``SHADOW_USER_LINKED`` entry so the
        shadow→real transition is in the ledger; no PII beyond the actor FK.
        """
        from audit.models import Action
        from audit.services import record
        from projects.models import SecurityTeamRosterEntry

        SecurityTeamRosterEntry.objects.filter(
            user__isnull=True, email__iexact=user.email, soft_removed_at__isnull=True
        ).update(user=user)
        projects = sorted(
            set(
                SecurityTeamRosterEntry.objects.filter(
                    user=user, soft_removed_at__isnull=True
                ).values_list("project__slug", flat=True)
            )
        )
        record(
            action=Action.SHADOW_USER_LINKED,
            actor=user,
            metadata={"projects": projects},
        )

    def _post_login_hooks(self, user: User, claims: dict[str, Any]) -> None:
        # Redeem any pending invitations addressed to this user's email.
        from access.services import redeem_invitations_for_user

        redeem_invitations_for_user(user)


def sync_groups_from_claims(user: User, claims: dict[str, Any]) -> None:
    """Replace ``user.groups`` with groups listed in the configured claim.

    The set is fully replaced on every login, so a removed claim cleanly
    drops the membership. Unknown groups are auto-created.

    Two Kanidm-driven filters keep noise out of Django's ``auth_group``:

    * **Require SPN form** (``name@domain``). Kanidm emits each group twice
      — once by UUID and once by SPN — so without this we'd end up with
      duplicate ``Group`` rows named like
      ``65767ecb-6ad3-480f-9b2b-ab9fe51c2378``. Stripping the SPN suffix
      yields the bare name that the rest of the codebase compares against
      (e.g. ``OIDC_ADMIN_GROUP`` is configured as ``advisoryhub-security``).
    * **Drop the ``idm_*`` prefix** after stripping. These are Kanidm's
      internal IDM groups (``idm_all_persons``, ``idm_all_accounts``,
      ``idm_people_self_name_write``) which leak into the claim but are
      meaningless to AdvisoryHub.

    OPs other than Kanidm must therefore also emit groups in SPN form to be
    picked up. If we ever wire a new IdP that emits bare-name groups, this
    function needs revisiting.
    """
    claim_name = settings.OIDC_GROUP_CLAIM
    claimed = claims.get(claim_name) or []
    if isinstance(claimed, str):
        claimed = [claimed]
    if not isinstance(claimed, (list, tuple, set)):
        log.warning("OIDC group claim %r has unexpected type %s", claim_name, type(claimed))
        claimed = []

    desired_names: set[str] = set()
    for name in claimed:
        if not name:
            continue
        text = str(name).strip()
        if "@" not in text:
            continue  # drop UUIDs and other non-SPN entries
        bare = text.split("@", 1)[0]
        if not bare or bare.startswith("idm_"):
            continue  # drop Kanidm internal IDM machinery
        desired_names.add(bare)

    groups: list[Group] = []
    for name in desired_names:
        group, _ = Group.objects.get_or_create(name=name)
        groups.append(group)
    user.groups.set(groups)


def provider_logout(request: HttpRequest) -> str:
    """Build an RP-initiated logout URL for the configured OIDC OP.

    Wired in via ``OIDC_OP_LOGOUT_URL_METHOD`` so mozilla-django-oidc's
    :class:`OIDCLogoutView` redirects the browser to the OP's
    ``end_session_endpoint`` after clearing the local Django session. Without
    this the OP-side SSO session survives, so the next protected page silently
    re-authenticates the user and "Sign out" appears to do nothing.

    Returns the OP end-session URL with ``id_token_hint`` and
    ``post_logout_redirect_uri`` parameters. Falls back to
    ``LOGOUT_REDIRECT_URL`` when the OP logout endpoint isn't configured.
    """
    end_session = getattr(settings, "OIDC_OP_LOGOUT_ENDPOINT", "")
    logout_redirect = resolve_url(getattr(settings, "LOGOUT_REDIRECT_URL", "/"))
    if not end_session:
        return logout_redirect

    params: dict[str, str] = {
        "post_logout_redirect_uri": absolutify(request, logout_redirect),
    }
    id_token = request.session.get("oidc_id_token")
    if id_token:
        params["id_token_hint"] = id_token
    return f"{end_session}?{urlencode(params)}"


class AdvisoryHubOIDCCallbackView(OIDCAuthenticationCallbackView):
    """OIDC callback that audits failed sign-in attempts.

    ``login_failure`` is mozilla-django-oidc's single choke point for "the
    callback ran but produced no session" — it covers both IdP-returned errors
    (``?error=access_denied`` …) and our backend rejecting the claims (e.g. an
    unverified email with no matching ``sub``). We record one
    ``auth.login_failed`` access-log entry (actor unknown — that is the point)
    before deferring to the library's redirect. A few very early failures (e.g.
    a tampered ``state``) raise ``SuspiciousOperation`` before this runs, so the
    coverage is best-effort by design.

    Wired ahead of ``mozilla_django_oidc.urls`` in :mod:`config.urls` under the
    library's own URL name, so it wins resolution without depending on a library
    setting — the same override pattern as :class:`accounts.step_up.StepUpAuthRequestView`.
    """

    def login_failure(self):
        from audit.models import Action
        from audit.services import record_from_request

        record_from_request(
            self.request,
            action=Action.AUTH_LOGIN_FAILED,
            actor=None,  # no identity on a failed sign-in
            metadata={
                "error": self.request.GET.get("error", ""),
                "error_description": self.request.GET.get("error_description", ""),
            },
        )
        return super().login_failure()

    @property
    def success_url(self):
        """Return the user to the page that required step-up, else the default.

        ``require_step_up_or_redirect`` stashes the originating path under
        ``STEP_UP_NEXT_KEY`` before the IdP round-trip; this is the single OIDC
        callback, so it is consumed here (the ``user_logged_in`` receiver runs
        earlier and only handles the freshness stamp). The stashed value is a
        server-produced local path, but it is re-validated as same-host to keep
        the redirect closed to open-redirect regressions. Ordinary sign-ins
        never set the key and fall through to the library default
        (``LOGIN_REDIRECT_URL``).
        """
        next_url = step_up_callback_redirect(self.request)
        if next_url and url_has_allowed_host_and_scheme(
            next_url,
            allowed_hosts={self.request.get_host()},
            require_https=self.request.is_secure(),
        ):
            return next_url
        return super().success_url
