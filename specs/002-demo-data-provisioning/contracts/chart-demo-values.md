# Contract: Helm chart, demo mode

Depends on upstream pull request #109 (bundled Postgres, Valkey and Keycloak, plain migration
Job, `wait-for-migrations`). Not buildable before it is merged.

## Values

| Value | Default | Effect |
|---|---|---|
| `demo.enabled` | `false` | Renders the seeding Job and the `wait-for-demo` init containers, and selects the demo realm definition. One switch for both (FR-008). |
| `demo.realm.existingSecret` | `""` | Secret with key `realm.json`; alternative to `--set-file keycloak.realm.configFile=dev/demo/realm.json`. |

`values.schema.json` allows no other key under `demo`. There is no value for the seeding
command's arguments (FR-009).

## Render refusals when `demo.enabled` is true

The render fails, naming the value, unless all hold:

- `postgres.enabled`, `valkey.enabled`, `keycloak.enabled` are true;
- `keycloak.realm.import` is true and `oidc.keycloakRealm` is `advisoryhub-demo`;
- `oidc.adminGroup` is `demo-admins`;
- `keycloak.features.disabled` contains `account` and `account-api`;
- `ghsa.autoPublish` is false; `pmi.rosterSync.enabled` is false; `similarity.enabled` is false;
- the mail backend is the console backend;
- none of `extraEnv`, `web.extraEnv`, `worker.extraEnv`, `beat.extraEnv` sets a name the
  outbound table marks as *checked*, nor `DJANGO_SETTINGS_MODULE` (SEC-002, SEC-010);
- the Keycloak ingress paths equal the list below, and the Keycloak pod receives
  `OIDC_RP_CLIENT_SECRET` and `ADVISORYHUB_BASE_URL` (SEC-008, SEC-014);
- the Keycloak bootstrap admin password is not a chart default.

These repeat the checks of `provision_demo` at render time; the command stays the authority,
and `demo_ready` repeats the local checks in every pod.

## Resources when `demo.enabled` is true

| Resource | Behaviour |
|---|---|
| Job `<fullname>-demo-seed-<revision>` | Runs `python manage.py provision_demo`. Init containers: wait for Postgres, wait for migrations. Same image, environment and Secret as the migration Job. `backoffLimit: 0`, `restartPolicy: Never`. |
| Init container `wait-for-demo` on web, worker, beat | Loops `python manage.py demo_ready` until exit 0, with a deadline. Placed after `wait-for-migrations`. It runs with the workload's own environment. It has no switch other than `demo.enabled` (SEC-009). |
| Keycloak ingress | An allow-list of paths and nothing else (SEC-008): under `/realms/advisoryhub-demo/` the exact paths `protocol/openid-connect/auth`, `token`, `certs`, `userinfo`, `logout`, `.well-known/openid-configuration`, and the prefix `login-actions/`; plus the prefix `/resources/`. No path `/`. Everything else, including `/admin/`, `/realms/master/`, `account` and `clients-registrations`, has no route. |

When `demo.enabled` is false, the rendered manifests are byte-identical to today's (checked by
`dev/validate_chart.sh`).

## Validation

`dev/validate_chart.sh` gains `ci/demo-values.yaml` (renders and passes kubeconform) and one
refusal case per rule above. The reachability of the denied paths, with encoded and
double-slash variants, is tested from outside on a local cluster (quickstart C4), because path
matching differs between ingress controllers.
