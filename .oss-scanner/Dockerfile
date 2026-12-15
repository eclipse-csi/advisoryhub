# syntax=docker/dockerfile:1
# Build environment for Anthropic's OSS Scanner (https://github.com/anthropics/oss-scanner).
# The scanner builds this file with the repository as the build context, with network access, and then audits the
# image offline: every dependency the code and the tests need is installed here.
#
# Unlike the production Dockerfile this uses the public python image (no dhi.io login) and bundles a local
# PostgreSQL server for the test suite, which keeps its data in $PGDATA. The build, the tests and the server run as
# the unprivileged user "scanner", which is also the user of this image on its own:
#   pg_ctl -w -l /tmp/postgres.log start && pytest
# The scanner's shell runs as root (with HOME=/root), where PostgreSQL refuses to start: switch to "scanner", with
# its home and git identity, for both:
#   su scanner -c 'pg_ctl -w -l /tmp/postgres.log start && pytest'
FROM ghcr.io/astral-sh/uv:0.13.15@sha256:9e1afff0fa28872489c48436636abdb8b81f1a7cb4ad2052e73cb28b834f0027 AS uv-dist

FROM python:3.14.11-slim@sha256:03d49e06b761277805c529646a538515c22d7b1e2240fc62b704b0e027a2ae2e

COPY --from=uv-dist /uv /usr/local/bin/uv

RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl git openssh-client postgresql \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 1000 scanner \
    # the scanner audits as root, and git refuses a repository owned by another user
    && git config --system --add safe.directory /src

# scanner contract: the whole checkout lives inside the image, at /src (Dockerfile.dockerignore leaves out local
# secrets, local configuration and host build output; the repository's .dockerignore, which BuildKit does not use for
# this file, would leave out the tests)
# NOSONAR docker:S6470 - the scanner needs the whole checkout; Dockerfile.dockerignore excludes secrets
COPY --chown=scanner:scanner . /src
WORKDIR /src

# the build and the tests run as an unprivileged user (the scanner audits the image as root)
USER scanner

# Dockerfile.dockerignore is only used by BuildKit: the repository's .dockerignore would leave out the tests
RUN [ -f conftest.py ] && [ -d tests ] \
    || { echo "ERROR: the tests are missing, build with BuildKit" >&2; exit 1; }

ENV UV_PYTHON_DOWNLOADS=never \
    UV_PROJECT_ENVIRONMENT=/src/.venv \
    PATH="/src/.venv/bin:/usr/lib/postgresql/17/bin:$PATH" \
    DJANGO_SETTINGS_MODULE=config.settings.test \
    PGDATA=/home/scanner/postgres \
    PGHOST=localhost \
    PGUSER=advisoryhub

# - PostgreSQL with the role and database the test settings use by default (config/settings/test.py). The server only
#   listens on localhost and on a socket in /tmp, so it trusts its local clients and needs no password.
# - the git identity the publication tests need (as in CI)
# - runtime and development dependencies (pytest, ruff, mypy) as in CI, from wheels only
# - the tests: failing tests (exit code 1) do not fail the build, a broken test environment does (an interruption, an
#   internal or usage error, or no tests collected)
RUN initdb --username="$PGUSER" --auth=trust >/dev/null \
    && echo "unix_socket_directories = '/tmp'" >> "$PGDATA/postgresql.conf" \
    && pg_ctl -w -l /tmp/postgres.log start \
    && createdb --owner="$PGUSER" advisoryhub \
    && pg_ctl -w stop \
    && git config --global user.email "ci@example.org" \
    && git config --global user.name "CI" \
    && git config --global commit.gpgsign false \
    && git config --global tag.gpgsign false \
    && git config --global init.defaultBranch main \
    && uv sync --locked --extra dev --no-build --python 3.14 \
    && pg_ctl -w -l /tmp/postgres.log start \
    && { pytest -q; status=$?; pg_ctl -w stop; } \
    && if [ "$status" -eq 1 ]; then \
         echo "WARNING: pytest reported failures"; \
       elif [ "$status" -ne 0 ]; then \
         exit "$status"; \
       fi
