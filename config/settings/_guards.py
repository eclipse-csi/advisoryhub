"""Startup guards for settings.

Kept dependency-light (only ``django.core.exceptions``) and free of any
settings import so it can be pulled into both ``base`` (for the sentinel
default and the guards every environment runs) and ``prod`` (for the
production-only guard) without an import cycle, and unit-tested in isolation.
"""

from __future__ import annotations

from django.core.exceptions import ImproperlyConfigured

# The development / unset default for ``DJANGO_SECRET_KEY``. Single source of
# truth: ``base.py`` uses it as the env() default so a bare-metal deploy that
# forgets to set the var lands on exactly this value, and the production guard
# below rejects it. Keep the two in lockstep by importing this constant rather
# than duplicating the literal.
INSECURE_SECRET_KEY_DEFAULT = "insecure-change-me"


def require_production_secret_key(secret_key: str) -> None:
    """Refuse to boot production with the dev-default / empty ``SECRET_KEY``.

    Running with the well-known development key lets anyone forge session
    cookies, CSRF tokens, and other signed values (auth bypass). Django's
    ``security.W009`` only *warns*, and only under ``check --deploy`` — nothing
    fails the actual boot — so we fail closed here instead.
    """
    if not secret_key or secret_key == INSECURE_SECRET_KEY_DEFAULT:
        raise ImproperlyConfigured(
            "DJANGO_SECRET_KEY must be set to a unique, secret value in "
            "production; the development default is not permitted."
        )


_FORM_ACTION_SOURCE_SCHEMES = ("https://", "http://")
_FORM_ACTION_SOURCE_FORBIDDEN = frozenset(";,'\"")


def require_valid_form_action_sources(sources: list[str]) -> list[str]:
    """Refuse a ``CSP_FORM_ACTION_EXTRA_SOURCES`` entry that could corrupt the CSP.

    The entries go into the ``form-action`` directive verbatim, so this is a
    syntax guard against header injection, not a host parser: an entry must be
    an ``http(s)://`` host-source and must not contain whitespace or a
    character that ends a source or a directive (``;``, ``,``, quotes).
    Anything else (underscore or IPv6 hosts, a port, a ``*.`` wildcard) is the
    operator's to get right. A bad entry would otherwise yield a policy the
    browser half-ignores, which only shows as a blocked sign-out: fail the boot
    instead.
    """
    for source in sources:
        scheme = next((s for s in _FORM_ACTION_SOURCE_SCHEMES if source.startswith(s)), None)
        if (
            scheme is None
            or len(source) == len(scheme)
            or any(c.isspace() or c in _FORM_ACTION_SOURCE_FORBIDDEN for c in source)
        ):
            raise ImproperlyConfigured(
                f"CSP_FORM_ACTION_EXTRA_SOURCES entry {source!r} is not a valid CSP "
                "host-source: expected a comma-separated list of origins such as "
                "https://idp.example.org, without whitespace, quotes, ';' or ','."
            )
    return sources


def require_consistent_email_trust(*, require_verified: bool, trust: bool) -> None:
    """Refuse ``OIDC_TRUST_EMAIL`` together with ``OIDC_REQUIRE_EMAIL_VERIFIED``.

    The first declares every email the OP sends verified; the second distrusts
    even an email without ``email_verified`` (INV-OIDC-6). Together they say
    opposite things about the OP, and the override would silently win: fail the
    boot instead of guessing which one the operator meant.
    """
    if require_verified and trust:
        raise ImproperlyConfigured(
            "OIDC_TRUST_EMAIL and OIDC_REQUIRE_EMAIL_VERIFIED cannot both be True: "
            "the first trusts every email the OP sends, the second distrusts even "
            "an email without email_verified (INV-OIDC-6)."
        )
