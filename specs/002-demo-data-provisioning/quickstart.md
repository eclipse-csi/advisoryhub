# Quickstart: checking the demo provisioning

How to check that the feature works. Contracts: [contracts/](./contracts/). Data:
[data-model.md](./data-model.md).

**Rules for every check below**: nothing here touches a shared cluster, a real identity
provider or an Eclipse organization. The steps of part C act on GitHub and on a cluster and
need the maintainer's go-ahead each time.

## A. Without any external system (CI)

Prerequisite: `docker compose up -d postgres` (or `mise run up`).

```sh
DJANGO_SETTINGS_MODULE=config.settings.test pytest \
    admin_console/test_demo_data.py admin_console/test_demo_checks.py \
    admin_console/test_provision_demo.py admin_console/test_seed_demo.py \
    tests/test_demo_realm.py tests/test_github_demo.py
python dev/check_demo_realm.py
mise run helm-validate          # after the chart part exists
```

Expected:

| Check | Result |
|---|---|
| Fresh database, mocked GitHub | `provision_demo` exits 0; `DEMO_DATA_SEEDED` and `DEMO_READY` exist; counts equal the catalogue |
| Second run | exits 0, writes nothing |
| Database with one extra user and no seeding record | exits 2, nothing written |
| One setting violated (for example SMTP mail backend) | exits 1 at step 1, nothing written; the message names the setting |
| An installation on another account | exits 1 at step 5a, no demo data written |
| `PUB_REPO_URL` owned by another organization than `DEMO_GITHUB_ORG` | exits 1 at step 2 |
| `DEMO_GITHUB_ORG` matching the deny list | the catalogue test fails |
| GitHub error during import | exits 1 at step 7; `DEMO_READY` absent; a second run resumes at the import |
| Audit trigger dropped in the test | exits 1 at step 3 |
| Stats page after seeding | time to first response and reverted figures are filled; no audit row was updated |
| Under a non-superuser role (the row-level-security test setup) | same results |
| `seed_demo`, with or without `--reset`, with `ALLOW_DEV_SEED = False` | refused |
| `provision_demo` with `DEBUG` or `ALLOW_DEV_SEED` true | exits 1 at step 1 |
| State *ready*, then the App is installed on another account | exits 1 at step 5a, writes nothing |
| A catalogue repository without the marker | exits 1 at step 5a, no demo data written |
| A keyed draft whose author is not the provisioning login, or a keyed advisory in triage | counted as foreign; verification fails when the catalogue advisory itself is missing |
| A catalogue advisory published on GitHub | exits 1 at step 8 |
| Two runs at once | the second exits 1 (lock) |
| An exception whose text holds the database password or a `github_pat_` token | the output shows neither |
| `demo_ready` in a pod with an SMTP mail backend | exits 1 although both records exist |
| New address or secret setting not in the outbound table | the test fails |
| Realm file edited by hand | `dev/check_demo_realm.py` fails |

## B. On the development stack

`seed_demo` behaves as before for a developer (`docker compose exec web python manage.py
seed_demo`), now with the anchor advisories on a fresh database.

## C. On a demo deployment (manual, needs a go-ahead)

1. One-time test in the demo GitHub organization, on a throwaway repository (research R9): the
   `author` of a draft created with the provisioning token, and what repository deletion does
   to its advisories.
2. `python dev/demo/github_demo.py provision --dry-run`, then without `--dry-run`,
   then `status` (exit 0).
3. Install the chart with `demo.enabled=true` on a local cluster (minikube flow of the chart).
   While the seeding Job runs, the web address does not answer. After it, log in as a catalogue
   user with the public password.
4. Check: the Audit log shows "demo data seeded" and "demo ready"; the GitHub page shows the
   three imported advisories. From outside, none of these answers: `/admin/`, `/realms/master/`,
   `/realms/advisoryhub-demo/account`, `/realms/advisoryhub-demo/clients-registrations`, each
   also with a doubled slash and with an encoded character.
5. Reset: remove the release and its volume claims, clear the publication repository, install
   again. The result equals step 4.
6. `python dev/demo/github_demo.py cleanup --keep <publication-repo>`; then
   `status` reports no demo repository.
