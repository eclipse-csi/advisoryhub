---
name: adversarial-review
description: Review the changes of an AdvisoryHub branch adversarially before a pull request is opened. Try to disprove the assumptions of the change against the invariants and the permission model, verify each finding on the state reviewed, and give a verdict (ready, blocked or inconclusive). Read-only by default; confirmed bugs are fixed only when the user asks for a fix pass. Use it before opening or preparing a pull request, and when asked for a self-review, a pre-PR review or a critical review of the current changes. Nothing is posted to GitHub.
---

# Adversarial review before a pull request

The conventions, commands and commit policy are in `CLAUDE.md`. The rules the change is judged against are the
specification set in `docs/specification/` (authoritative), above all `invariant.md` and `permissions.md`, and the
constitution in `.specify/memory/constitution.md`. This review posts nothing to GitHub and does not replace the review
of a maintainer, nor the Spec Kit reviews the constitution makes mandatory (Principles VIII and IX): those check the
change against the rules, this one tries to break it. It ends with a verdict, and a pull request is not opened while
the verdict is `blocked`.

## Ground rules

- **The spec states the rules; this skill only says where to attack.** The `INV-*` IDs, files and symbols named below
  are entry points, not the rules: read the entry in the spec before judging the change against it, and judge against
  the spec. If a reference of this skill no longer exists (an `INV-*` ID, a file, a symbol, a test), or the spec now
  says something the question that points at it does not expect, report it as a `skill defect` (step 3) and carry on
  with the spec.
- **Try to disprove the assumptions of the change.** For everything the change takes for granted (the caller is
  authorized, the advisory is in a given state, the request comes from the UI, a Celery task runs once and in order,
  the push succeeds, an external API answers completely, the input is well formed, a feature flag is on), look for the
  role, the state, the input or the sequence of requests where it does not hold. When the change relies on how an
  external tool behaves (Dependabot, Renovate, BuildKit, GitHub Actions, a library), check that behaviour in the
  tool's documentation or source instead of trusting the comment that states it. Zero findings is a valid outcome: do
  not manufacture any.
- **Read-only by default.** The review changes no file of the checkout. Fix the confirmed bugs only when the user asks
  for a fix pass (step 5). A `blocked` verdict stands even if the review changed nothing.
- **Checks that do not fix.** `prek` rewrites files (the ruff fixer and formatter, the whitespace, end-of-file and
  line-ending fixers). During the review, run it in a separate temporary worktree checked out at `HEAD`, not in the
  one of question 11, which holds `<base>`. The hooks call `uv run --no-sync --python .venv`, a path relative to the
  worktree, which has no virtual environment: link the one of the checkout first,
  `ln -s <checkout>/.venv <tmp-dir>/.venv && cd <tmp-dir> && prek run --files <files>`, add `--hook-stage pre-push`
  for the push-stage hooks, and remove the worktree afterwards with `git worktree remove --force <tmp-dir>`. A
  worktree at `HEAD` leaves out uncommitted changes: check those on the checkout with the non-fixing form of the
  checks `CLAUDE.md` lists (`ruff check --no-fix`, `ruff format --check`, mypy, `makemigrations --check --dry-run`,
  the `dev/check_*` guards, pytest). If a check rewrote a file anyway, report it rather than keep the change.
- **Review with fresh eyes.** If your tool can run a separate agent or session, give it the diff, the goal of the
  change and this skill, but not your own analysis, so that it does not inherit your assumptions. Otherwise, re-read
  the diff from the start, file by file, as if someone else had written it.
- **No finding without evidence.** Keep a finding only with a concrete failure scenario (actor, role and advisory
  state, or input, then wrong result) checked on the state you reviewed (step 1), or better, reproduced by a test.
  When the finding breaks an invariant, name its `INV-*` ID and the tier the spec gives it: a Critical one is a
  release blocker.
- **Never touch a real external system.** No push to a real publication repository, and no call to GitHub, the PMI
  API, an LLM provider, an OIDC provider or a mail server. Scenarios run on the test setup: the local bare repository
  of `publication/tests/test_pipeline.py`, `CELERY_TASK_ALWAYS_EAGER`, the locmem mail backend, mocked HTTP. Leave the
  user's dev stack and its database as they are: no `docker compose down -v`, `migrate`, `seed_demo` or `forget_user`
  on them.

## 1. Define the state under review

`<base>` is the branch the pull request will target, usually `main` of `eclipse-csi/advisoryhub`, kept up to date.

When the branch under review is not the one checked out, do not switch the checkout: review it in a temporary
worktree, `git worktree add --detach <tmp-dir> <branch>`, run the commands below and the checks there (it can also
serve as the worktree at `HEAD` of the ground rules), and remove it at the end. It has no local changes, and the
checkout's own local changes are not part of the review.

```shell
git status --short                         # staged, unstaged and untracked files
git diff <base>...HEAD --stat              # the commits of the branch: what the pull request will contain
git diff <base>...HEAD
git diff HEAD                              # local changes to tracked files
git ls-files --others --exclude-standard   # untracked files, which no git diff shows
```

- Keep the branch diff and the local changes apart. If the worktree is not clean, include a local change only if it
  will be committed with the pull request; when that is unclear, ask the user.
- Read the untracked files that are part of the change.
- Read the issue or the request, to know what the change must do. If the change was planned with Spec Kit, read
  `specs/<feature>/` (`spec.md`, `plan.md`, `tasks.md`, the red-team findings) and check that the steps the
  constitution makes mandatory ran: the red-team gate decision or its waiver in `plan.md` (Principle VIII), and the
  security reviews when the change touches an area of a Critical-tier invariant (Principle IX).
- Find the invariants that govern the touched code from the spec, not from this skill:
  `grep -n '<touched file or symbol>' docs/specification/invariant.md` lists the entries whose `Enforced in` names it,
  and their `Tests` field points at the tests. Read those entries in full, and the matching sections of
  `permissions.md`, `advisory-lifecycle.md` and `architecture.md`. The questions below name more entries: read each
  one before using it.
- Then read in full the files the change touches, the callers of every changed function, the other views, services
  and tasks that follow the same pattern, and the tests that cover them.

## 2. Attack the change

Answer each question that applies to the files touched, and say in the report which ones did not apply, in a few
words (for example "no application code: questions 1 to 6 and 8 do not apply"). A "no" or an "I don't know" is a
lead to verify, not a finding. The IDs in parentheses say which entries of the spec to read for the question.

1. **Who can reach it, and is it checked on the server?** (`INV-AUTH-*`, `INV-OIDC-2`, `INV-OIDC-5`, `INV-PRIVACY-1`,
   and `permissions.md`.) For every new or changed view, HTMX endpoint, API handler, form, Celery task and management
   command, find the predicate of `advisories/permissions.py` that gates it, and check that it also runs on the `POST`
   path, on the form-error re-render, in HTMX partials (see `advisories/tests/test_authz_error_disclosure.py`), and in
   a task when it runs, not only when it is enqueued. Hiding a button in a template is not a check. Walk every actor
   of the capability matrix, the shadow and banned users included, through every state-conditioned override. Look
   for IDOR: a nested id (comment, grant, invitation, task, version) looked up without checking that it belongs to
   the advisory in the URL. Look for leaks through counts, search results, pagination totals, and an error that tells
   "does not exist" from "not allowed". Look for a decision taken from a client-submitted value (a permission, a group
   name, a project id, a flag) instead of the database. The generic sweep of `tests/test_authorization_matrix.py` only
   finds the routes whose only argument is `advisory_id`: any other route needs explicit cases there.
2. **Does it still hold below the application?** (`INV-CONF-2`: its entry names the policy, the migration, the
   principal context managers and the tests.) Row-level security is dormant in dev and CI, because the bootstrap
   Postgres role is a superuser: a bug here passes every test that does not switch role the way the RLS test of that
   entry does. A Celery task, a management command or a data migration that reads advisories or their child tables
   without the RLS principal sees no rows in production: it reports "nothing to do" instead of failing. A new table
   with an `advisory_id` foreign key that holds advisory content needs a decision recorded in the spec: a deferring
   child policy, added by a new migration, or the application layer only. A change to `visible_to` needs the same
   change to the policy. RLS catches a forgotten filter, not a wrong predicate.
3. **Is every mutation versioned, audited and paused?** (`INV-VERSION-*`, `INV-REVIEW-4`, `INV-AUDIT-*`,
   `INV-ACCESS-5`, `INV-IMPL-*`, `INV-MAINT-1`.) Look for the writes that skip the service layer, and with it the
   version, the audit entry and the approval reset: `QuerySet.update()`, `bulk_create()`, `bulk_update()`, a direct
   `.save()`, raw SQL. A new field in `Advisory.to_payload()` is versioned automatically: follow what it then changes
   in the OSV and CSAF exports, the version diff and `republish_required`; a field left out of it that changes
   published content is a bug. Look for a mutation reachable by `GET` or under a path that the maintenance middleware
   exempts: it escapes maintenance mode and CSRF.
4. **Does each transition match `advisory-lifecycle.md`, even under concurrency?** (`INV-LIFECYCLE-*`,
   `INV-REVIEW-*`, `INV-CONCURRENCY-*`.) For each new or changed transition: is it in the transition table, from which
   states, and who may trigger it? Then replay it twice: two tabs, a double click, the back button, two workers.
   Celery delivers at least once, so a task may run twice, or after the state changed: it must re-read and re-check
   under `select_for_update` when it runs. A uniqueness or write-once rule (for example `INV-ACCESS-1`, `INV-CVE-*`,
   `INV-ID-*`) must be held by a database constraint or a lock, not by a check-then-insert. Look for any path that
   deletes an advisory (`INV-IMPL-1`, `INV-WITHDRAW`).
5. **Does the publication stay consistent with the Git repository when a step fails?** (`INV-LIFECYCLE-3`,
   `INV-PUB-*`, `INV-VERSION-3`, `INV-CONCURRENCY-1`, and the pipeline in `architecture.md` §4.) Make each step fail
   in turn: build, schema validation, clone, write, commit, a push rejected because another publication pushed
   first, and a push that landed while the worker died before the finalisation. Each time, compare the advisory, the
   `PublicationTask` and the repository with what those entries require, then retry: the retry must converge (a new
   task, no duplicate commit), and a retry that finds the files already in the repository ("nothing to commit") must
   not stay failed forever. Try an advisory id or a path template that would write outside the clone. Withdrawal,
   un-withdrawal, the system publish and GHSA auto-publish follow the same rules. Check it with the local bare
   repository and a monkeypatched failure, as the tests of `publication/tests/test_pipeline.py` do.
6. **What does it do when an external system fails or answers partially?** GitHub (GHSA), the PMI API (roster sync),
   the OIDC claims, the LLM provider, the mail server, Valkey and the publication remote may answer 403, 404, 5xx, time
   out or fail on one page of a paginated list. An empty answer that the system confirms and an incomplete read are
   different cases. An incomplete read must never become a removal: no shadow user, group membership, grant, project
   link or GHSA state dropped because a read failed. Every outbound call has a timeout, so a request never hangs on
   it. An unexpected status fails explicitly instead of passing as an empty result, and its error is redacted. In a
   batch (beat jobs, roster sync, backfills), check whether one failing project or advisory stops the others when it
   should not. The user sees a message, not a traceback or a bare 500, including in HTMX partials.
7. **Can outside input reach it, and can a secret or content leave?** (`INV-INTAKE-*`, `INV-RATELIMIT-1`,
   `INV-AUDIT-2`, `INV-SECRET-*`, `INV-SIM-*`, `INV-PRIVACY-*`, `INV-COMMENT-2`.) Follow each untrusted input to its
   sinks: the public intake `/report/`, GHSA webhook payloads, PMI roster data, advisory and comment content rendered
   in templates (`|safe`, `mark_safe`, Markdown) or written into OSV/CSAF, commit messages and file paths, and LLM
   output in `similarity/`, which may carry injected instructions: check that it never drives authorization or state.
   Look for a user- or CI-supplied string that reaches a log, audit metadata, a task error, an artifact or a
   notification without the redaction those entries require, and for an exception whose message embeds a URL, a token
   or a header. Look for content that leaves without the checks those entries require: notification recipients and
   bodies, internal comments, other users' emails, the LLM provider. In `.github/workflows/`, check the `${{ }}`
   expressions in `run:` steps, the job permissions, and the workflow conventions of `CLAUDE.md`.
8. **Does the page still work under the enforced CSP?** (Principle VII, and the "Frontend / CSP" rules of
   `CLAUDE.md`.) A violation fails no test, it breaks the page in the browser:
   `git diff <base>...HEAD -- '*.html' '*.js' | grep -nE '^\+.*(style=|<style|[[:space:]]on[a-z]+=|hx-on|hx-headers|<script)'`
   finds the candidates. If the dev stack is running, load the changed pages and read the browser console; otherwise
   say in the report that the CSP was checked statically only.
9. **Do all the homes of the change agree?** One forgotten home is the most common bug.
   - Behaviour: the canonical spec in the same pull request (Principle I), with the `Enforced in` and `Tests` fields
     of `invariant.md` still naming existing files and symbols; then the manual in `docs/manual/`, `CLAUDE.md`, and
     the hand-written project skills of `.claude/skills/` (not the generated `speckit-*`) that cite what changed.
   - An endpoint under `/api/` or another machine-consumable endpoint: `openapi.yaml`, drift-guarded by
     `api/tests/test_openapi_spec.py`.
   - A configuration knob: `config/settings/base.py`, `.env.example`, the Helm chart (values, schema, environment
     mapping, README; a secret only as an expected key of the env Secret, never in the ConfigMap),
     `docs/operations/configuration.md`, and the `x-django-env` anchor of `docker-compose.yml` when dev needs it.
   - Personal data in a new model or field: `forget_user` and the retention pruning reach it.
   - A new guard, hook or CI gate: every procedure a contributor or an operator follows still passes it, and the
     places that list the guards (`CLAUDE.md`, `mise.toml`, `.pre-commit-config.yaml`, `.github/workflows/ci.yml`)
     name it.
   - Vendored and generated files change only through the tool `CLAUDE.md` names for them, never by hand.
10. **Does every existing deployment upgrade cleanly?** A migration runs on a production database with rows: a new
    non-null column, a backfill or a data migration on a large table, a constraint that existing rows violate. A data
    migration that reads advisories needs the RLS principal (question 2). No migration drops or replaces the
    append-only triggers or the RLS policies without restoring them. Say whether it can be reversed. A renamed
    setting, a changed default or a new required setting breaks operators: the migration path goes in the pull request
    description, and the commit is marked breaking so that the release notes report it. A change to the OSV or CSAF
    builders changes the files of every published advisory at its next republish: check that this is intended and
    that the output still validates against the vendored schemas.
11. **Does each new test fail without the change, for the expected reason?** Run it against the old implementation in
    an isolated environment that leaves the shared checkout and its test database untouched, for example a temporary
    worktree with its own test database. Breaking the code by hand instead can make the test fail for another reason.

    ```shell
    git worktree add --detach <tmp-dir> <base>                # outside the checkout
    cp <new test files and fixtures> <tmp-dir>/<same paths>
    cd <tmp-dir> && TEST_DATABASE_URL=postgres://advisoryhub:advisoryhub@localhost:5432/advisoryhub_base \
        <checkout>/.venv/bin/python -m pytest --create-db <test files>
    git worktree remove --force <tmp-dir>
    ```

    The virtual environment of the checkout is reused: the project is not installed in it, and `python -m pytest`
    puts the current directory first on `sys.path`, so the old code is tested. The other database name gives the old
    code its own test database (`test_advisoryhub_base`), built from the old migrations, and `--create-db` overrides
    the `--reuse-db` of `addopts`; the `test_advisoryhub` database of the checkout is not touched. Postgres must be up
    (`docker compose up -d postgres`). The test must fail on the assertion that targets the regression, not on an
    import error, a missing migration or a missing fixture. When the test exercises a module or a tool that the change
    adds (a new guard, helper or service), copy it into the worktree too: what must fail is the check of the old tree
    (for example the new guard run on the old `Dockerfile`), while the self-tests of the new tool cannot fail without
    it; say which tests are which. When a test cannot run against the old code, say exactly why in the report.
    Check also that the tests cover the denied roles, the other states and the failure paths above, not only the
    expected path, that they run on PostgreSQL, and that they reach no network, real OIDC provider, mail server or
    Git remote.
12. **Does the branch hold only this change, and do its commits follow the policy?** No unrelated change, no debug
    leftover (`print`, `breakpoint()`), no generated or vendored file edited by hand, no key or `.env` file, and no
    file forced past `.gitignore` (`git ls-files -ci --exclude-standard` lists them). Check each commit against the
    commit policy of `CLAUDE.md`, and that it cites the `INV-*` IDs it touches:
    `git log --format='%h %G? %s%n%(trailers:key=Signed-off-by,key=Assisted-by,key=Co-Authored-By)' <base>..HEAD`
    (`%G?` is `N` for an unsigned commit, and `E` for a signature that cannot be verified locally).

## 3. Classify the findings

- **Confirmed**: traced through the code or reproduced by a test, on the state reviewed. Each one is either
  **blocking** (wrong behaviour, a broken invariant, a failing required check, a security gap) or **minor** (nothing
  breaks: a documentation gap, an unclear message, an optional hardening).
- **Open hypothesis**: credible but not reproduced. Say what is missing to settle it.
- **Dismissed**: the lead did not hold.
- **Skill defect**: a reference of this skill that no longer exists, or that the spec now contradicts (ground rules).
  It is about the skill, not the change, and never changes the verdict.

## 4. Verdict and report

The verdict comes first, with its reason:

- **`ready`**: no confirmed blocking finding against the change, and the checks it needs ran and passed, including
  the Spec Kit reviews the constitution makes mandatory for it. Minor findings do not change the verdict: list them,
  so that they are fixed in the pull request.
- **`blocked`**: at least one confirmed blocking finding, or a required check fails. The pull request is not opened
  until it is fixed.
- **`inconclusive`**: a point that decides could not be settled (a check could not run, a scenario could not be
  reproduced, the scope is unclear). Say what is missing, and let the user decide.

Then:

- the state reviewed: the commit, and the local changes included;
- the confirmed findings, blocking first, then minor: `file:line`, failure scenario, evidence (test or trace), the
  `INV-*` ID and tier when one is broken, and whether the finding concerns only local changes;
- the questions that did not apply, with the reason;
- the open hypotheses, only if they change the decision to open the pull request;
- the dismissed leads only when their explanation helps the reviewer of the pull request;
- the checks that ran and their results, and the checks that were skipped, with the reason;
- the skill defects, if any: the stale reference and what the spec says now, so that the skill gets fixed;
- the points for the description of the pull request: the `INV-*` IDs and spec sections touched, the risky areas, the
  open hypotheses, and what was not tested (for example RLS under a non-superuser role, the CSP in a browser, a real
  OIDC provider or Git remote).

## 5. Fix pass, on request

When the user asks for the confirmed findings to be fixed:

1. Fix them and add a regression test for each blocking one, checked as in question 11. When the fix changes
   behaviour, update the canonical spec in the same change. When the branch is not the one checked out, fix it in a
   worktree of that branch, `git worktree add <tmp-dir> <branch>` (not detached, so that a commit lands on it), and
   remove the worktree at the end.
2. Leave design and behaviour choices to the user: describe the options instead of choosing one silently. A fix
   never works around an invariant or deviates from the spec: when the right fix would, stop and raise it, since that
   needs maintainer confirmation first (Principles I and II).
3. Run the checks of `CLAUDE.md` again for the files touched, review the new diff, and give a new verdict.

Commit, push or open the pull request only when the user asks, following the commit policy of `CLAUDE.md`.
