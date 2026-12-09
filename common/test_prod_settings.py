"""Tests for the production startup guards in ``config.settings._guards``.

A bare-metal / docker-compose-prod deploy that forgets to set
``DJANGO_SECRET_KEY`` lands on the well-known development default (the env()
default in ``base.py``). Booting production with that key lets anyone forge
session cookies, CSRF tokens, and other signed values, so ``prod.py`` calls
``require_production_secret_key`` at import time to fail closed. Django's
``security.W009`` only warns (under ``check --deploy``, advisory-only) and
never fails the boot, which is why this guard exists.

These exercise the pure guards directly — no DB, no settings reload — so they
run under any settings module. The one exception boots the real settings in a
fresh interpreter, to check that ``base.py`` calls its guard at all.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest
from django.core.exceptions import ImproperlyConfigured

from config.settings._guards import (
    INSECURE_SECRET_KEY_DEFAULT,
    require_consistent_email_trust,
    require_production_secret_key,
    require_valid_form_action_sources,
)


@pytest.mark.parametrize("bad_key", ["", INSECURE_SECRET_KEY_DEFAULT])
def test_rejects_empty_and_default_secret_key(bad_key: str):
    with pytest.raises(ImproperlyConfigured, match="DJANGO_SECRET_KEY"):
        require_production_secret_key(bad_key)


def test_accepts_a_real_secret_key():
    # A genuine, unique key passes without raising.
    require_production_secret_key("x" * 50)


# --- OIDC email trust (INV-OIDC-6): base.py runs this guard in every environment ---


def test_rejects_trust_email_with_require_email_verified():
    with pytest.raises(ImproperlyConfigured, match="OIDC_TRUST_EMAIL"):
        require_consistent_email_trust(require_verified=True, trust=True)


@pytest.mark.parametrize(
    ("require_verified", "trust"), [(False, False), (True, False), (False, True)]
)
def test_accepts_consistent_email_trust(require_verified: bool, trust: bool):
    require_consistent_email_trust(require_verified=require_verified, trust=trust)


# --- CSP form-action sources: base.py runs this guard in every environment ---


def test_accepts_form_action_sources_verbatim():
    # A syntax guard, not a host parser: hosts a stricter pattern would refuse
    # (underscore, IPv6 literal, trailing dot, wildcard) pass through unchanged.
    sources = [
        "https://idp.example.org",
        "https://my_idp:8080",
        "https://[2001:db8::1]:8443",
        "https://idp.example.org.",
        "https://*.example.org",
        "http://localhost:8443",
    ]
    assert require_valid_form_action_sources(sources) == sources
    assert require_valid_form_action_sources([]) == []


@pytest.mark.parametrize(
    "bad_source",
    [
        "idp.example.org",  # no scheme
        "https://",  # no host
        "https:",  # scheme-source: would allow every https origin
        "*",
        "'unsafe-inline'",
        "https://a.example; script-src *",  # directive injection
        "https://a.example;script-src",
        "https://a.example https://b.example",  # two sources in one entry
        "https://a.example\thttps://b.example",
        'https://a.example"',
    ],
)
def test_rejects_malformed_form_action_source(bad_source: str):
    with pytest.raises(ImproperlyConfigured, match="CSP_FORM_ACTION_EXTRA_SOURCES"):
        require_valid_form_action_sources(["https://ok.example", bad_source])


def _boot_settings(**env: str) -> subprocess.CompletedProcess[str]:
    """Import ``config.settings.test`` (hence ``base``) in a fresh interpreter."""
    return subprocess.run(
        [sys.executable, "-c", "import config.settings.test"],
        cwd=Path(__file__).resolve().parent.parent,
        env={**os.environ, **env},
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


def test_base_settings_refuse_trust_email_with_require_email_verified():
    # The guard only protects if base.py calls it: boot the real settings. The
    # accepted case first, so a boot failing for another reason fails here.
    accepted = _boot_settings(OIDC_TRUST_EMAIL="True", OIDC_REQUIRE_EMAIL_VERIFIED="False")
    assert accepted.returncode == 0, accepted.stderr

    refused = _boot_settings(OIDC_TRUST_EMAIL="True", OIDC_REQUIRE_EMAIL_VERIFIED="True")
    assert refused.returncode != 0
    assert "ImproperlyConfigured" in refused.stderr
    assert "OIDC_TRUST_EMAIL" in refused.stderr


def test_base_settings_refuse_malformed_form_action_source():
    # Same shape as above: accepted first, then the refusal. A ";" would
    # otherwise end the form-action directive and start an injected one.
    accepted = _boot_settings(
        CSP_FORM_ACTION_EXTRA_SOURCES="https://idp.example.org, https://login.example.org"
    )
    assert accepted.returncode == 0, accepted.stderr

    refused = _boot_settings(CSP_FORM_ACTION_EXTRA_SOURCES="https://idp.example.org; script-src *")
    assert refused.returncode != 0
    assert "ImproperlyConfigured" in refused.stderr
    assert "CSP_FORM_ACTION_EXTRA_SOURCES" in refused.stderr
