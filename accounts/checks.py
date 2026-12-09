"""Deployment system checks for the OIDC integration."""

from __future__ import annotations

from typing import Any

from django.conf import settings
from django.core.checks import CheckMessage, Tags, Warning, register

W001 = "accounts.W001"


@register(Tags.security, deploy=True)
def check_form_action_allows_provider(app_configs: Any, **kwargs: Any) -> list[CheckMessage]:
    """Warn when an OIDC provider is configured but the CSP ``form-action`` is ``'self'`` only.

    Chromium and WebKit apply ``form-action`` to the redirects that follow a
    form POST, so sign-out, step-up and re-login after a form submission are
    blocked in the browser unless the provider's origin is listed. Nothing on
    the server fails, hence this check. It compares no URLs: a provider served
    from this application's own origin needs no entry, and that deployment
    silences the check.
    """
    if not getattr(settings, "OIDC_OP_AUTHORIZATION_ENDPOINT", ""):
        return []
    if getattr(settings, "CSP_FORM_ACTION_EXTRA_SOURCES", []):
        return []
    return [
        Warning(
            "CSP_FORM_ACTION_EXTRA_SOURCES is empty while an OIDC provider is configured.",
            hint=(
                "Chromium and WebKit block the redirect to the provider after a form "
                "POST (sign-out, step-up, re-login) unless its origin is in the CSP "
                "form-action. Set CSP_FORM_ACTION_EXTRA_SOURCES to the provider's "
                "origin(s), or silence accounts.W001 if the provider shares this "
                "application's origin."
            ),
            id=W001,
        )
    ]
