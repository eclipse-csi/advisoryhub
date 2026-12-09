"""Tests for the OIDC deployment system checks (``accounts.checks``)."""

from __future__ import annotations

from django.core.checks import Tags, registry
from django.test import override_settings

from accounts.checks import W001, check_form_action_allows_provider


@override_settings(
    OIDC_OP_AUTHORIZATION_ENDPOINT="https://idp.example.org/auth",
    CSP_FORM_ACTION_EXTRA_SOURCES=[],
)
def test_warns_when_a_provider_is_configured_and_no_source_is_listed():
    messages = check_form_action_allows_provider(None)
    assert [m.id for m in messages] == [W001]
    assert "CSP_FORM_ACTION_EXTRA_SOURCES" in messages[0].msg


@override_settings(
    OIDC_OP_AUTHORIZATION_ENDPOINT="https://idp.example.org/auth",
    CSP_FORM_ACTION_EXTRA_SOURCES=["https://idp.example.org"],
)
def test_silent_when_a_source_is_listed():
    assert check_form_action_allows_provider(None) == []


@override_settings(OIDC_OP_AUTHORIZATION_ENDPOINT="", CSP_FORM_ACTION_EXTRA_SOURCES=[])
def test_silent_when_no_provider_is_configured():
    assert check_form_action_allows_provider(None) == []


def test_registered_as_a_deploy_security_check():
    # The check only helps if `check --deploy` runs it.
    deploy_checks = registry.registry.get_checks(include_deployment_checks=True)
    assert check_form_action_allows_provider in deploy_checks
    assert check_form_action_allows_provider not in registry.registry.get_checks()
    assert Tags.security in check_form_action_allows_provider.tags
