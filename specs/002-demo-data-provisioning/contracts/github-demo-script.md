# Contract: `dev/demo/github_demo.py`

Operator script for the demo GitHub organization (FR-026 to FR-033). It runs on the operator's
machine, not on the instance. It needs Python and `requests` only.

## Invocation

```text
python dev/demo/github_demo.py provision
python dev/demo/github_demo.py status
python dev/demo/github_demo.py cleanup --keep <repo> [--include-unmarked <repo> ...] [--yes]
```

There is no option for the organization: the script acts on `DEMO_GITHUB_ORG` of the catalogue
only (maintainer decision, 2026-12-17). Using another organization means changing that constant
in the code; the runbook says so.

`--dry-run` on `provision` and `cleanup` prints the calls it would make and makes none.

## Credentials

| Variable | Use | Required for |
|---|---|---|
| `DEMO_GITHUB_TOKEN` | fine-grained token, resource owner = the demo organization; repository Administration, Contents, Custom properties and Security advisories: write; organization Custom properties: admin | all commands |

The token is read from the environment only, never from an argument. Every line the script
prints or raises has the token value replaced by `***`.

## Refusals (before any call that writes)

- `DEMO_GITHUB_ORG` matches the deny list, compared case-folded (`eclipse`, `eclipse-*`,
  `eclipsefdn`, `adoptium`, `jakartaee`, `locationtech`, `polarsys`, `openhwgroup`,
  `oniro-project`). With a hardcoded organization this guards against a wrong edit of the
  constant; a test checks the same.
- The token does not start with `github_pat_` (fine-grained). Every other kind is refused, not
  only the known classic prefixes (SEC-013).
- The token cannot administer the organization, or `GET /user/repos` lists a repository the
  token can write to outside it.
- A catalogue repository name exists in the organization without the marker: `provision` stops and names
  it. It never adopts it.

## `provision`

Idempotent. For each catalogue repository:

1. create it if absent (public, one README), set the marker `advisoryhub-demo = true`;
2. enable private vulnerability reporting;
3. for each catalogue advisory of that repository, list the repository's advisories and look for
   the catalogue key; create the draft only when absent;
4. never publish, never request a CVE.

An advisory counts as present only when it is a draft, carries the key **and** its `author` is
the login stored in the organization-only property `advisoryhub-demo-provisioner` (SEC-005). A
keyed advisory by another author, or in another state, is reported as foreign and left alone.

## `status`

Read-only. Prints, per catalogue repository: exists, marked, reporting enabled; per catalogue
advisory: present, state, GHSA id; then advisories without a catalogue key, and repositories of
the organization that carry the marker but are not in the catalogue. Exit code `0` when the
organization matches the catalogue, `1` otherwise.

## `cleanup`

Deletes repositories that are **both** named in the catalogue **and** marked. An unmarked
repository with a catalogue name is deleted only when named with `--include-unmarked`. Before
deleting, it prints the list and asks for the organization name to be typed, unless `--yes`.

Deletion goes by repository id, with redirects off: just before each delete the script reads
the repository by id again and checks owner, name and marker (SEC-013).

It never deletes: the repository `PUB_REPO_URL` points at (passed as `--keep <repo>`, required;
the script refuses when that repository does not exist in the organization or has a catalogue name), a
repository outside the catalogue, the organization's custom properties.

## Exit codes

`0` done; `1` the organization's content differs from the catalogue (`status`) or a call failed;
`2` refused.

## Tests

All tests mock HTTP. No test calls GitHub.
