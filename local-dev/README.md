# Local development stack + test console

A self-contained local environment for `awgment-app-account` v2: Postgres 16, Keycloak 26.0.5 (with the repo's realm blueprints auto-imported), Mailpit, the app, and a small browser console to exercise every endpoint.

Requirements: Docker with Compose v2, Java 21, `curl`, `jq`, `python3`. Nothing else to install.

## What runs

| Service | URL / port | Login |
| :--- | :--- | :--- |
| Postgres 16 | `localhost:5433` (avoids a host Postgres on 5432) | app: `awgment` / `awgment_local_dev_password`, DB `awgment_account` |
| Keycloak 26.0.5 | http://localhost:8080 | admin console: `admin` / `admin_local_dev_password` |
| Mailpit | http://localhost:8025 (SMTP 1025) | none (all Keycloak emails land here) |
| App | http://localhost:8081 · Swagger http://localhost:8081/swagger-ui.html | JWT from `get-token.sh` |
| Test console | http://localhost:3000 | persona buttons |

Realms `platform`, `acme` and `mock-entra` are imported from `../src/test/resources/keycloak/`, the same blueprints the integration tests use.

## Quick start

```bash
cd local-dev
docker compose up -d       # Postgres + Keycloak + Mailpit (wait until healthy: docker compose ps)
./run-app.sh               # builds the jar once (REBUILD=1 to force), runs the app on :8081
./start-ui.sh              # test console on http://localhost:3000 (in another terminal)
```

First time, or after `docker compose down -v`: open the console → **Setup & security checks** → *Provision tenant acme* → *Seed personas*. From the shell:

```bash
P=$(./get-token.sh platform-admin)
curl -s -X POST localhost:8081/accounts/v2/tenants -H "Authorization: Bearer $P" \
  -H 'Content-Type: application/json' -d '{"tenantId":"acme","displayName":"Acme Corp"}' | jq
./seed-personas.sh   # links acme-approver/operator/acl-admin/user to ACTIVE rows (else 403 ACCESS_PENDING_APPROVAL)
```

## Test console

- **Personas:** one click to sign in as platform-admin, approver, operator, acl-admin, user or service (tokens auto-refresh). You can also log in as any user you created, or paste a JWT. The panel shows decoded claims and role tiers.
- **Every implemented endpoint**, grouped by domain, with path/query fields and prefilled JSON bodies.
- **Click-to-reuse:** click an `id` / `tenantId` in a response to fill path fields, or a `version` to put it into the body.
- **Error explanations, request history,** and one-click setup / security re-check.

`ui/server.py` (Python stdlib, binds 127.0.0.1:3000) serves the page, proxies `/app/*` → `:8081` (same origin, so no CORS is needed), and fetches tokens server-side so dev secrets stay out of the browser. **Local use only.**

## Personas (from the realm blueprints)

| Persona | Realm | Username / password | Role |
| :--- | :--- | :--- | :--- |
| platform-admin | platform | `platform-admin` / `PlatformAdminDev!` | `awgment-platform-admin` |
| approver | acme | `acme-approver` / `ApproverDev!` | `awgment-account-admin` (Tier 1) |
| operator | acme | `acme-operator` / `OperatorDev!` | `awgment-account-all` (Tier 2) |
| acl-admin | acme | `acme-acl-admin` / `AclAdminDev!` | `awgment-acl-*` (Tier 2) |
| user | acme | `acme-user` / `MemberDev!` | `awgment-user` |
| service | acme | client `awgment-service-client` (client credentials) | system/ACL service roles |
| SSO users | mock-entra | `corp-employee` / `CorpUserDev!`, `external-org-user` / `OtherOrgDev!` | brokered into acme as `entra-acme` |

Browser SSO via mock-entra redirects to `keycloak:8080`; add `127.0.0.1 keycloak` to `/etc/hosts` if you need that flow.

## Security re-check

```bash
./repro-findings.sh   # FIXED / STILL VULNERABLE per item of README > "Security Hardening", plus sanity rejections
```

It creates throwaway users and clients (timestamp suffix) in the local stack. Reset everything with `docker compose down -v`.

## Automated tests

```bash
cd ..   # repo root
./gradlew check              # unit + VAPT + contract tests + 85% coverage gate
./gradlew integrationTest    # Testcontainers: real Postgres 16 + Keycloak 26 + Mailpit
```

## Stop / reset

```bash
docker compose down        # keep data
docker compose down -v     # wipe data (realms re-import on next start)
```
