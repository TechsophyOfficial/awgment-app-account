# Awgment Account Service (`awgment-app-account`)

Headless, multi-tenant Identity & Access Management (IAM) backend API (`/accounts/v2`) for the Awgment Platform.

* **Authoritative Functional & Security Spec:** [USE_CASES.md](./USE_CASES.md) (`v2.3` — 44 Use Cases)
* **Phased Implementation Roadmap:** [IMPLEMENTATION_PLAN.md](./IMPLEMENTATION_PLAN.md)
* **Legacy App & Data Migration Guide:** [MIGRATION_GUIDE.md](../MIGRATION_GUIDE.md)

---

## 1. Tech Stack & Architectural Boundaries

| Component | Version / Standard |
| :--- | :--- |
| **Runtime** | Java 21 LTS |
| **Framework** | Spring Boot `3.3.5` (Web, Security OAuth2 Resource Server, Data JPA, Validation, Actuator) |
| **Database** | PostgreSQL `16` (Schema-per-tenant `tenant_<id>` + Flyway migrations) |
| **Identity Provider** | Keycloak `26.8.3` (Quarkus) + `keycloak-admin-client:26.0.5` |
| **Build Tool** | Gradle `8.10.2` (wrapper included) |
| **API Docs** | SpringDoc OpenAPI `2.6.0` (RFC 7807 `ProblemDetail` error responses) |
| **Test Harness** | JUnit 5, Spring MockMvc, H2, Testcontainers `1.21.4` (`postgres:16-alpine` + `keycloak:26.8.3`), Mailpit, JaCoCo (`>= 85%` gate) |

**Explicit Architectural Exclusions (v2):**
* **No MongoDB** (100% PostgreSQL 16 + Flyway)
* **No Workflow Engine** (no Camunda, Flowable, Zeebe, or Temporal)
* **No FormIO / UI Modules** (strictly headless JSON API)
* **No Spring Cloud Config** (100% standalone `application.yml` + environment variables)
* **No Server-Side `Accept-Language` Translation Bundles:** REST endpoints return locale-neutral machine-readable RFC 7807 `errorCode`s with English diagnostic fallbacks so client applications localize UI copy directly; end-user login & `execute-actions-email` i18n is delegated to Keycloak 26 via the synced `locale` user attribute (`tp_user.locale`).

---

## 2. Prerequisites

* **JDK 21 LTS** (e.g., Microsoft OpenJDK 21 / Eclipse Temurin 21). If using SDKMAN, run from the repository root:
  ```bash
  sdk env install
  ```
* **Docker Desktop / Docker Engine** (`24+`; Docker Engine `29+` supported out of the box via Testcontainers `1.21.4`) with **Docker Compose v2** (`docker compose`).
* **IDE:** IntelliJ IDEA (recommended) or VS Code with Java Extension Pack.
* **Optional CLI tools:** `curl` and `jq` for local API smoke testing.

---

## 3. Environment Variables Reference

All runtime settings are configured in [src/main/resources/application.yml](./src/main/resources/application.yml) with environment-variable overrides (see [docker.env](./docker.env) for a local Docker template).

| Variable | Default | Required in Prod | Description |
| :--- | :--- | :---: | :--- |
| `SPRING_PROFILES_ACTIVE` | *(none)* | No | Set `local` in local development to activate [application-local.yml](./src/main/resources/application-local.yml) dev password defaults. Outside `local`/`test`, `StartupSecurityValidator` fails fast on blank or dev-default secrets. |
| `SERVER_PORT` | `8081` | No | HTTP listen port for the service. |
| `AWGMENT_NODE_ID` | `-1` | Recommended | Deterministic Snowflake node ID (`0..1023`) for multi-replica pods (e.g., StatefulSet ordinal); `-1` auto-derives from NIC MAC (risks collision on identical container virtual NICs). |
| `AWGMENT_DB_URL` | `jdbc:postgresql://localhost:5432/awgment_account` | **Yes** | PostgreSQL 16 JDBC URL (use `?sslmode=require` in production). |
| `AWGMENT_DB_USERNAME` | `awgment` | **Yes** | PostgreSQL username (needs `CREATE` schema privilege on `awgment_account` for tenant provisioning). |
| `AWGMENT_DB_PASSWORD` | *(none; `local` profile only)* | **Yes** | PostgreSQL password (inject via secret manager / Kubernetes Secret; dev default exists only in `local` profile). |
| `AWGMENT_DB_POOL_MAX` | `20` | No | HikariCP maximum pool size. |
| `AWGMENT_DB_POOL_MIN_IDLE` | `5` | No | HikariCP minimum idle connections. |
| `AWGMENT_DB_CONN_TIMEOUT_MS` | `9500` | No | HikariCP connection acquisition timeout (ms). |
| `AWGMENT_DB_LEAK_THRESHOLD_MS` | `0` | No | HikariCP leak detection threshold (ms; `0` disabled by default to avoid false alarms during migrations/bulk imports). |
| `AWGMENT_FLYWAY_ENABLED` | `true` | No | Enables Spring Boot Flyway migrations on `public` schema at startup. |
| `AWGMENT_FLYWAY_MIGRATE_ON_STARTUP` | `true` | No | Enables `TenantFlywayMigrator` startup migration of all `ACTIVE` tenant schemas (`SUSPENDED` and `PROVISIONING_FAILED` tenants are skipped; per-tenant startup failures quarantine only the broken tenant). |
| `AWGMENT_MULTITENANCY_ENABLED` | `true` | No | Enables Hibernate 6 schema-per-tenant connection routing (`SET search_path TO tenant_<id>`). |
| `AWGMENT_TENANT_STATUS_CACHE_TTL_SECONDS` | `60` | No | Bounded TTL (seconds, capped at `60`) for `TenantLookupService` local status cache. |
| `AWGMENT_MULTITENANCY_PROVISIONING_STALE_TTL_SECONDS` | `300` | No | Age (seconds, min `30`) after which a crashed `PROVISIONING` row can be reclaimed by `POST /retry-provisioning`. |
| `AWGMENT_KEYCLOAK_URL` | `http://localhost:8080` | **Yes** | External public base URL of Keycloak 26 used for strict JWT `iss` validation (no trailing slash). |
| `AWGMENT_KEYCLOAK_INTERNAL_URL` | *(blank)* | Recommended | Optional internal ClusterIP/Docker base URL for split-horizon JWKS fetches (validates JWT `iss` against `AWGMENT_KEYCLOAK_URL` while fetching JWKS internally). |
| `AWGMENT_PLATFORM_REALM` | `platform` | **Yes** | Dedicated Platform Control Realm authorized for `/accounts/v2/tenants/**`. |
| `AWGMENT_EXPECTED_AUDIENCE` | `awgment-account` | **Yes** | Mandatory JWT `aud` claim verified on every bearer token. |
| `AWGMENT_TRUSTED_CLIENT_ID` | `awgment-account` | **Yes** | Single trusted Keycloak client from which Awgment RBAC roles are extracted. |
| `AWGMENT_SERVICE_ACCOUNT_CLIENTS` | `awgment-service-client` | No | Comma-separated allowlist of confidential client IDs accepted by `ServiceAccountPrincipalDetector`. |
| `AWGMENT_TRUSTED_HUMAN_CLIENTS` | `awgment-web,awgment-platform-cli` | **Yes** | Comma-separated front-end clients allowed to mint human tokens. Every token's `azp` must be in this list or in `AWGMENT_SERVICE_ACCOUNT_CLIENTS`; tokens minted for any other realm client are rejected (`401`) even if Keycloak's audience-resolve mapper added `aud=awgment-account`. |
| `AWGMENT_ONBOARDING_RATE_LIMIT_PER_MINUTE` | `30` | No | Per-(tenant, user) limit on `POST /accounts/v2/onboarding/session` (`429` + `Retry-After`). `0` disables. Normal polling (every 5s) stays well below it. |
| `AWGMENT_MANAGEABLE_CLIENTS` | `awgment-app-client` | No | Comma-separated allowlist of tenant application client IDs eligible for `POST /accounts/v2/keycloak/{clientName}/roles` (`UC-KC-02`, excluding `AWGMENT_TRUSTED_CLIENT_ID` and built-in Keycloak clients). |
| `AWGMENT_SECURITY_DECODER_CACHE_MAX_SIZE` | `500` | No | Bounded LRU capacity for cached per-issuer `JwtDecoder` managers. |
| `AWGMENT_SECURITY_DECODER_CACHE_TTL_SECONDS` | `300` | No | TTL (seconds) before cached per-issuer `JwtDecoder` managers refresh JWKS metadata. |
| `AWGMENT_SECURITY_OIDC_CONNECT_TIMEOUT_MS` | `5000` | No | Bounded non-redirecting HTTP connect timeout (ms, min `100`) for OIDC discovery/JWKS calls. |
| `AWGMENT_SECURITY_OIDC_READ_TIMEOUT_MS` | `8000` | No | Bounded non-redirecting HTTP read timeout (ms, min `100`) for OIDC discovery/JWKS calls. |
| `AWGMENT_SECURITY_MAX_JSON_BODY_SIZE` | `256KB` | No | Maximum accepted HTTP JSON request payload size enforced by `JsonRequestSizeLimitFilter` & Jackson `StreamReadConstraints` (`413 PAYLOAD_TOO_LARGE`). |
| `AWGMENT_KEYCLOAK_ADMIN_URL` | `AWGMENT_KEYCLOAK_INTERNAL_URL` or `AWGMENT_KEYCLOAK_URL` | **Yes** | Internal or external Keycloak Admin REST base URL used by `KeycloakAdminRealmClient`. |
| `AWGMENT_KEYCLOAK_ADMIN_REALM` | `master` | **Yes** | Realm used by `KeycloakAdminRealmClient` when inspecting/updating tenant realms. |
| `AWGMENT_KEYCLOAK_ADMIN_CLIENT_ID` | `admin-cli` | **Yes** | Client ID for Keycloak Admin REST access. |
| `AWGMENT_KEYCLOAK_ADMIN_CLIENT_SECRET` | *(blank)* | Conditional | Confidential client secret; when non-blank uses `client_credentials` grant, otherwise uses `password` grant. |
| `AWGMENT_KEYCLOAK_ADMIN_USERNAME` | `admin` | Conditional | Admin username when using `password` grant (`AWGMENT_KEYCLOAK_ADMIN_CLIENT_SECRET` blank). |
| `AWGMENT_KEYCLOAK_ADMIN_PASSWORD` | *(none; `local` profile only)* | Conditional | Admin password when using `password` grant (dev default exists only in `local` profile; inject via secret manager in production). |
| `AWGMENT_KEYCLOAK_CONNECT_TIMEOUT_MS` | `5000` | No | Bounded HTTP connect timeout (ms, min `100`) for Keycloak Admin REST calls. |
| `AWGMENT_KEYCLOAK_READ_TIMEOUT_MS` | `8000` | No | Bounded HTTP read timeout (ms, min `100`) for Keycloak Admin REST calls. |
| `AWGMENT_OUTBOX_WORKER_ENABLED` | `true` | No | Enables the scheduled coalesced outbox poller (`CoalescedOutboxWorker`). |
| `AWGMENT_OUTBOX_POLL_INTERVAL_MS` | `2000` | No | Fixed delay (ms, min `100`) between outbox polling passes across `ACTIVE` tenants. |
| `AWGMENT_OUTBOX_LEASE_TTL_SECONDS` | `60` | No | Distributed lease duration (seconds, min `5`, strictly `>>` Keycloak HTTP timeout) before an `IN_PROGRESS` job is reclaimable. |
| `AWGMENT_OUTBOX_VERIFICATION_DELAY_SECONDS` | `15` | No | Forced verification reconcile delay (seconds, min `1`) scheduled after reclaiming an expired lease. |
| `AWGMENT_OUTBOX_SYNC_REVOKE_TIMEOUT_MS` | `5000` | No | Bounded synchronous Keycloak revocation deadline (ms, `500..10000`) on `DELETE /accounts/v2/users/{id}`. |
| `AWGMENT_OUTBOX_MAX_RETRIES` | `5` | No | Maximum retry attempts (min `1`) before an outbox row transitions to `FAILED`. |
| `AWGMENT_OUTBOX_BATCH_SIZE` | `20` | No | Maximum outbox rows claimed per tenant poll (`1..200`). |
| `AWGMENT_OUTBOX_BASE_BACKOFF_SECONDS` | `5` | No | Initial exponential retry backoff delay (seconds, min `1`). |
| `AWGMENT_OUTBOX_MAX_BACKOFF_SECONDS` | `300` | No | Maximum exponential retry backoff delay (seconds, min `5`). |
| `AWGMENT_OUTBOX_ACTION_EMAIL_DELIVERY_ENABLED` | `true` | No | Enables live Keycloak `execute-actions-email` SMTP delivery for `SEND_ACTION_EMAIL` outbox jobs (set `false` in offline test profiles without SMTP/Mailpit). |
| `AWGMENT_OUTBOX_ACTION_EMAIL_COOLDOWN_SECONDS` | `60` | No | Per-user cooldown window (seconds, min `1`) enforced atomically via `FOR UPDATE` across `UC-KC-05..07` (`429 RATE_LIMIT_EXCEEDED` + `Retry-After`). |
| `AWGMENT_OUTBOX_ACTION_EMAIL_LIFESPAN_SECONDS` | `3600` | No | Keycloak `execute-actions-email` token lifespan (seconds, min `60`). |
| `AWGMENT_OUTBOX_WORKER_ID` | *(hostname/UUID)* | No | Optional worker identifier stamped onto `tp_keycloak_outbox.locked_by` (truncated to 100 chars). |
| `AWGMENT_OPENAPI_ENABLED` | `false` | No | Exposes `/v3/api-docs` & `/swagger-ui.html`. **Must remain `false` in production.** |

### Implemented Phase 1 Endpoints (`/accounts/v2/tenants/**`)

All tenant management endpoints strictly require a valid bearer JWT issued by `AWGMENT_PLATFORM_REALM` (`iss` prefix-validated before any JWKS fetch), containing `aud = AWGMENT_EXPECTED_AUDIENCE`, and holding the `awgment-platform-admin` role on `AWGMENT_TRUSTED_CLIENT_ID`. Tenant-realm tokens are rejected with `403 TENANT_NOT_ACTIVE`.

| Use Case | Method & Path | Description |
| :--- | :--- | :--- |
| `UC-TENANT-01` | `POST /accounts/v2/tenants` | Validates `tenantId` (`^[a-z][a-z0-9_]{1,49}$` + reserved denylist), creates `tenant_<tenantId>`, runs Flyway migrations, seeds `system` + optional bootstrap approver, verifies Keycloak 26 Section 3 realm security contract, and activates tenant (`201 Created`). Commits `PROVISIONING_FAILED` on downstream error. |
| `UC-TENANT-02` | `POST /accounts/v2/tenants/{tenantId}/retry-provisioning` | Idempotently resumes a `PROVISIONING_FAILED` tenant (`200 OK`; `409 INVALID_STATE_TRANSITION` for other states). |
| `UC-TENANT-03` | `GET /accounts/v2/tenants` | Paginated tenant listing with optional `status` filter, bounded `page >= 0` & `size` (`1..100`), and allowlisted `sort` fields (`tenantId`, `displayName`, `status`, `createdAt`, `updatedAt`). |
| `UC-TENANT-04` | `PATCH /accounts/v2/tenants/{tenantId}/status` | Optimistic-locked (`version`) platform-wide suspension (`ACTIVE -> SUSPENDED`, disabling the Keycloak realm & evicting caches) or reactivation (`SUSPENDED -> ACTIVE`, executing pending Flyway migrations & Section 3 realm verification before admitting traffic). |

### Implemented Phase 2 Endpoints (`/accounts/v2/users/**` & `/accounts/v2/sync/outbox/**`)

Tenant user and outbox endpoints require an `ACTIVE` tenant JWT (`iss` prefix-validated, `aud = AWGMENT_EXPECTED_AUDIENCE`), run inside schema-isolated `tenant_<id>` connections, and enforce 4-tier `RoleGovernancePolicy` with recursive composite-role closure.

| Use Case | Method & Path | Description |
| :--- | :--- | :--- |
| `UC-USER-01` | `POST /accounts/v2/users` | Operator (`awgment-account-create-or-update` / `awgment-account-all`) user provisioning (`201 Created`): validates `service-account*` ban, active/disabled email & username uniqueness, `tp_trusted_idp` admission for `EXTERNAL_IDP`, 4-tier `RoleGovernancePolicy`, and enqueues coalesced `RECONCILE_USER` (+ `SEND_ACTION_EMAIL` for `KEYCLOAK_LOCAL`). |
| `UC-USER-01` | `PUT /accounts/v2/users/{id}` | Operator update (`200 OK`) enforcing `@Version` (`409 CONCURRENT_MODIFICATION`), higher-tier target protection across desired + live Keycloak roles, and strict immutability of `userName`/`emailId`/`identitySource`/`idpAlias`/`status`/`roles`/`groups` (`400 IMMUTABLE_FIELD_MODIFICATION`). |
| `UC-USER-02` | `GET /accounts/v2/users/{id}` | Fetches user profile (`awgment-account-read` / `all` / `admin`), supporting `onlyMandatoryFields=true`. |
| `UC-USER-03` | `GET /accounts/v2/users` | Indexed JPA Specification search/filter (`q`, `status`, `identitySource`, `idpAlias`, `department`, `loginId`, `createdFrom` / `createdTo` (ISO `yyyy-MM-dd`, inclusive UTC days: "users registered within a date range"), `onlyMandatoryFields`, `page >= 0`, `size` `1..200`, allowlisted `sort`); hides `system` user unless verified service account or `loginId=system`. |
| `UC-USER-04` | `DELETE /accounts/v2/users/{id}` | Deactivates user (`awgment-account-delete` / `all`): guards self-disable (`403 SELF_ACTION_FORBIDDEN`) & higher-tier targets (`403 ROLE_ESCALATION_FORBIDDEN`), commits PostgreSQL `DISABLED` + coalesced `RECONCILE_USER`, and runs synchronous-first Keycloak `disable+logout` (`204 No Content` on success, `202 Accepted` `{ status: "DISABLED", syncStatus: "PENDING_SYNC" }` + `awgment_revocation_sync_failed_total` on failure). |
| `UC-USER-05` | `POST /accounts/v2/users/{id}/reactivate` | Approver-only (`awgment-account-admin`) transition `DISABLED -> ACTIVE` (`200 OK`; `409 INVALID_STATE_TRANSITION` otherwise) with coalesced `RECONCILE_USER` sync. |
| `UC-USER-06` | `GET /accounts/v2/users/me` | Self-service profile read (`isAuthenticated()`) resolved strictly by `jwt.sub`; blocks `DISABLED`/`PENDING_APPROVAL`/`REJECTED` (`403 ACCESS_*`). |
| `UC-USER-07` | `PUT /accounts/v2/users/me` | Self-service non-ACL profile update (`isAuthenticated()`): rejects admin/identity fields (`department`, `attributes`, `status`, `roles`, `groups`) and `EXTERNAL_IDP` name edits (`400 IMMUTABLE_FIELD_MODIFICATION`); syncs `locale`/local name changes to Keycloak. |
| `UC-USER-08` | `POST/GET/DELETE /accounts/v2/users/{id}/erasure` | Right to erasure (DPDPA / GDPR), `awgment-account-admin` only. `POST` disables the user and schedules erasure after `awgment.erasure.cooling-off` (default `P30D`); `DELETE` cancels during the cooling-off period; `GET` shows status. A worker then anonymises the user in place, scrubs bulk rows, outbox payloads and ACL rules, and deletes the Keycloak user (retried until it succeeds). Erased users are hidden from the user APIs. |
| `UC-SYNC-01` | `GET /accounts/v2/sync/outbox` | Paginated inspection of `tp_keycloak_outbox` (`status`, `aggregateType`, `page >= 0`, `size` `1..100`) for `awgment-account-read` / `all` / `admin`. |
| `UC-SYNC-02` | `POST /accounts/v2/sync/outbox/{id}/retry` | Resets a `FAILED` `RECONCILE_*` outbox job to `PENDING` (`200 OK`) and triggers immediate dispatch; blocks ambiguous `SEND_ACTION_EMAIL` retries (`409 INVALID_STATE_TRANSITION`). |

> [!NOTE]
> **Implemented Scope (`44 / 44` Use Cases — Phases 1 to 6 Complete):**
> * **Phase 1 (`5 / 44`):** Multi-tenancy (`tenant_<id>`), JWT `iss` + `aud` validation, and tenant lifecycle (`UC-TENANT-01..04`, `UC-AUTH-01`).
> * **Phase 2 (`9 / 44`):** User profile lifecycle, `/users/me`, and coalesced Keycloak outbox (`UC-USER-01..07`, `UC-SYNC-01..02`).
> * **Phase 3 (`7 / 44`):** Dual-identity JIT onboarding (`UC-AUTH-02`), global fail-closed `UserApprovalGatekeeperFilter` (`UC-AUTH-03`), approval queue & attested approve / sync-first reject (`UC-AUTH-04..06`), and trusted IdPs / domain allowlists (`UC-AUTH-07..08`).
> * **Phase 4A (`7 / 44`):** 4-tier governed role discovery, allowlisted client role creation, composite-checked user role assignment, ancestor-checked user group assignment, and rate-limited at-most-once action emails (`UC-KC-01..07`).
> * **Phase 4B (`6 / 44`):** Unified enterprise group CRUD, bidirectional descendant/member governance, tombstone non-resurrection with atomic `tp_user.desired_groups` scrubbing, Keycloak realm group sync, and `UC-KC-04` group tombstone/unsynced interop (`UC-GRP-01..06`).
> * **Phase 5 (`6 / 44`):** Fine-grained ACL CRUD, caller evaluation, and delegated evaluate-for-subject (`UC-ACL-01..06`).
> * **Phase 6 (`4 / 44`):** Durable bulk CSV onboarding with Keycloak partial import (`UC-BULK-01..04`).
> * **Groups:** can be given on user create (`UC-USER-01`) and approval (`UC-AUTH-05`, standard access only). Change them later with `PUT /accounts/v2/keycloak/users/{id}/groups`.
> * **Mobile numbers** are unique per tenant among active and disabled users (spaces, brackets, dots and hyphens ignored); pending and rejected sign-ups do not reserve them. `+91…` and the same number without it count as different.

### Bulk User Onboarding (`/accounts/v2/bulk-users/**`)

| Endpoint | Access | Result |
| :--- | :--- | :--- |
| `POST /upload` (multipart field `file`) | `awgment-account-create-or-update` / `all` | `202`, rows are queued; invalid rows are reported with a reason |
| `GET /{documentId}/status` | `awgment-account-read` / `all` / `admin` | Counts, `failures` and `syncFailures` |
| `GET ?documentId=&status=&page=&size=` | same as above | Paginated rows |
| `DELETE /{id}` | `awgment-account-delete` / `all` | `204`; only `CREATED`, `FAILED` or `CANCELLED` rows (else `409`) |
| `POST /{documentId}/retry-failed` | `awgment-account-create-or-update` / `all` | `202`; re-queues `FAILED` and `CANCELLED` rows |

**CSV format** (UTF-8, at most 5 MB and 5,000 rows):

```csv
userName,emailId,firstName,lastName,department,mobileNumber,roles,groups,identitySource,idpAlias
jane.doe,jane.doe@acme.com,Jane,Doe,Sales,+91 98765 43210,role-a;role-b,sales-team,,
```

* `userName` and `emailId` are required. Separate several `roles` or `groups` (group **names**) with `;`.
* `userName`, `emailId` and `mobileNumber` must be unique, both within the file and against active or disabled users. Spaces, brackets, dots and hyphens are ignored when comparing mobile numbers.
* Cells starting with `=`, `+`, `-` or `@` fail the row (formula injection), except international mobile numbers.
* A background worker processes 100 rows at a time (`awgment.bulk.poll-interval-ms`, `awgment.bulk.worker-enabled`).
* A failed row does not stop the others. Retry Keycloak sync failures with `POST /accounts/v2/sync/outbox/{id}/retry`.

### Implemented Phase 3 Endpoints (`/accounts/v2/onboarding/**`, `/accounts/v2/users/approvals/**`, `/accounts/v2/trusted-idps/**`, `/accounts/v2/domain-allowlist/**`)

All human tenant API requests outside `POST /accounts/v2/onboarding/session` and `/accounts/v2/tenants/**` pass through the fail-closed `UserApprovalGatekeeperFilter`, requiring `tp_user.status == 'ACTIVE'` and active trusted-IdP admission (`EXTERNAL_IDP`). Approval queue, approval/rejection decisions, trusted IdPs, and domain allowlists strictly require `awgment-account-admin` (separated from `awgment-account-all`).

| Use Case | Method & Path | Description |
| :--- | :--- | :--- |
| `UC-AUTH-02` | `POST /accounts/v2/onboarding/session` | Sole Gateway human-JWT exception when `awgment_status` is absent or non-`ACTIVE`: binds pre-staged verified `EXTERNAL_IDP` users, auto-approves verified allowlisted domains, quarantines unverified/local signups (`403 ACCESS_PENDING_APPROVAL`), and returns `200 OK` (`SYNCED`, `tokenRefreshRequired`) or `202 Accepted` (`PENDING_SYNC`, `retryAfterSeconds: 5`). |
| `UC-AUTH-03` | *(Filter across tenant `/accounts/v2/**`)* | Enforces fail-closed `ACTIVE` user status (`403 ACCESS_PENDING_APPROVAL` / `ACCESS_REJECTED` / `ACCESS_DISABLED`) and active trusted-IdP pinning (`403 IDP_TRUST_REVOKED` / `IDENTITY_SOURCE_MISMATCH`) while allowing verified service accounts and `/onboarding/session`. |
| `UC-AUTH-04` | `GET /accounts/v2/users/approvals` | Paginated approval queue (`status=PENDING_APPROVAL|REJECTED`, `page >= 0`, `size` `1..100`, deterministic `createdAt DESC, id DESC`) exposing `emailVerifiedAtStaging`, `idpVerifiedAtStaging`, and `rejectionReason`. |
| `UC-AUTH-05` | `POST /accounts/v2/users/{id}/approve` | Approves `PENDING_APPROVAL` / `REJECTED` users (`200 OK`): enforces `@Version` (`409`), active email/username anti-squatting (`409 EMAIL_ALREADY_CLAIMED`), unverified identity attestation (`400 UNVERIFIED_IDENTITY_ATTESTATION_REQUIRED`), strictly Tier 3 composite-checked roles (`403 ROLE_ESCALATION_FORBIDDEN`), and immediate coalesced outbox dispatch. |
| `UC-AUTH-06` | `POST /accounts/v2/users/{id}/reject` | Rejects `PENDING_APPROVAL` users (`400` if blank reason, `403` on self-reject) and executes synchronous-first Keycloak `disable + logout` (`200 OK` `{ status: "REJECTED", syncStatus: "SYNCED" }` or `202 Accepted` `PENDING_SYNC` + `awgment_revocation_sync_failed_total`). |
| `UC-AUTH-07` | `GET/POST/PUT/DELETE /accounts/v2/trusted-idps` | Manages `tp_trusted_idp` pins (`idpAlias` verified against Keycloak realm outside DB TX; **`externalTenantId` is mandatory** on create and an unpinned IdP is never treated as verified; disabling `enabled=false` immediately revokes trust across new & returning logins). |
| `UC-AUTH-08` | `GET/POST/PUT/DELETE /accounts/v2/domain-allowlist` | Manages `tp_domain_allowlist` auto-approval rules bound to enabled `tp_trusted_idp` entries with strictly Tier 3 `defaultRoles` enforced via transitive composite closure. |

### Implemented Phase 4A Endpoints (`/accounts/v2/keycloak/**` & `/accounts/v2/users/{id}/resend-invite`)

Phase 4A enforces 4-tier `RoleGovernancePolicy` with recursive composite-role expansion and full Keycloak group ancestor-chain inspection (`UC-KC-01..04`) alongside row-locked, rate-limited, at-most-once `SEND_ACTION_EMAIL` delivery (`UC-KC-05..07`) via Keycloak 26 `execute-actions-email` (zero plaintext passwords anywhere).

| Use Case | Method & Path | Description |
| :--- | :--- | :--- |
| `UC-KC-01` | `GET /accounts/v2/keycloak/roles` | Paginated realm and manageable client roles annotated with effective `RoleTier` (`0..3`) via recursive composite closure and `assignableByCaller`. |
| `UC-KC-02` | `POST /accounts/v2/keycloak/{clientName}/roles` | Creates a non-composite client role (`201 Created`) strictly on `AWGMENT_MANAGEABLE_CLIENTS` (`403 FORBIDDEN_CLIENT`), blocking reserved prefixes (`awgment-*`, `default-roles-*`, `offline_access`, `uma_authorization` -> `403 RESERVED_ROLE_NAME`). |
| `UC-KC-03` | `PUT /accounts/v2/keycloak/users/{id}/roles` | Updates `tp_user.desired_roles` (`@Version` locked, `200 OK`) after checking target protection, role existence, and recursive composite closures across added and removed roles; enqueues coalesced `RECONCILE_USER`. |
| `UC-KC-04` | `PUT /accounts/v2/keycloak/users/{id}/groups` | Updates `tp_user.desired_groups` (`@Version` locked, `200 OK`) after cycle-safe ancestor-chain + composite-role inspection across added and removed groups; enqueues coalesced `RECONCILE_USER`. |
| `UC-KC-05` | `POST /accounts/v2/keycloak/users/change-password` | Self-service `UPDATE_PASSWORD` action email (`202 Accepted`) for `ACTIVE` `KEYCLOAK_LOCAL` human users (`400 PASSWORD_MANAGED_BY_EXTERNAL_IDP` for `EXTERNAL_IDP`; `429 RATE_LIMIT_EXCEEDED` + `Retry-After` on cooldown). |
| `UC-KC-06` | `POST /accounts/v2/keycloak/users/{id}/password-reset` | Admin/approver `UPDATE_PASSWORD` action email (`202 Accepted`) enforcing `system` block, higher-tier target guard (`403`), `EXTERNAL_IDP` block (`400`), `ACTIVE` state check (`409`), and atomic `FOR UPDATE` cooldown (`429`). |
| `UC-KC-07` | `POST /accounts/v2/users/{id}/resend-invite` | Admin/approver `UPDATE_PASSWORD` + `VERIFY_EMAIL` invite email (`202 Accepted`) with the same governance/cooldown guards; waits on `keycloak_sub != NULL`, cancels if disabled before send, and fails closed (`ambiguousDelivery=true`) on ambiguous SMTP errors. |

### Implemented Phase 4B Endpoints (`/accounts/v2/groups/**`)

Phase 4B delivers unified PostgreSQL + Keycloak 26 group lifecycle (`tp_group`) with bidirectional descendant/member protection (`403 HIGHER_TIER_MEMBER_AFFECTED`), bottom-up subgroup enforcement (`409 GROUP_HAS_SUBGROUPS`), coalesced `RECONCILE_GROUP` outbox synchronization, and atomic `tp_user.desired_groups` scrubbing (`UC-GRP-01..06`). Approver admins (`awgment-account-admin`) hold read-only `GET` access and are denied (`403`) on group mutations.

| Use Case | Method & Path | Description |
| :--- | :--- | :--- |
| `UC-GRP-01` | `POST /accounts/v2/groups` | Creates an `AWGMENT_MANAGED` active group (`201 Created`), enforcing unique active `LOWER(name)` (`409 DUPLICATE_RESOURCE`) and enqueuing coalesced `RECONCILE_GROUP`. |
| `UC-GRP-01` | `PUT /accounts/v2/groups/{id}` | Updates group `name` / `description` (`200 OK`) enforcing `@Version` (`409 CONCURRENT_MODIFICATION`), `protected_group`, and descendant higher-tier member checks (`403 HIGHER_TIER_MEMBER_AFFECTED`). |
| `UC-GRP-02` | `GET /accounts/v2/groups` | Paginated search/filter (`q` LIKE-escaped prefix, `ids` batch lookup `<= 100`, `origin`, `page >= 0`, `size` `1..200`, allowlisted `sort`) across `ACTIVE` groups. |
| `UC-GRP-03` | `GET /accounts/v2/groups/{id}` | Fetches an `ACTIVE` group (`404` on missing or `DELETED` tombstone) enriched with live Keycloak direct roles (`liveRoles`). |
| `UC-GRP-04` | `DELETE /accounts/v2/groups/{id}` | Evaluates bidirectional governance FIRST (`403 HIGHER_TIER_MEMBER_AFFECTED` / `SELF_ACTION_FORBIDDEN` / `ROLE_ESCALATION_FORBIDDEN`), then checks active subgroups (`409 GROUP_HAS_SUBGROUPS`), tombstones `tp_group` (`DELETED`), atomically scrubs `tp_user.desired_groups`, and enqueues Keycloak deletion (`204 No Content`). |
| `UC-GRP-05` | `PUT /accounts/v2/groups/{id}/roles` | Validates roles (`400` on unknown/ambiguous), inspects ancestor + descendant + member closures, enforces `assertCanUpdateGroupRoles`, persists `desired_roles` (`@Version`), and dispatches `RECONCILE_GROUP` (`200 OK`). |
| `UC-GRP-06` | `POST /accounts/v2/groups/sync` | Synchronizes Keycloak realm groups in $O(G)$ (`origin = KEYCLOAK_IMPORTED`, `autoProtected` for Tier 0/1 or `awgment_protected_group`), disambiguating duplicate names (`<= 100` chars) and skipping `DELETED` or `sync_status != SYNCED` rows (`skippedPendingSync`), and marking fully synced groups that no longer exist in Keycloak as `DELETED` (`removed`). |

### Implemented Phase 5 Endpoints (`/accounts/v2/acl/**`)

Phase 5 delivers tenant-scoped ACLs (`tp_acl`) with ordered first-match rules. An unmatched evaluation returns `decision="undefined", effectiveAllowed=false`, and evaluation errors fail closed.

| Use Case | Method & Path | Description |
| :--- | :--- | :--- |
| `UC-ACL-01` | `POST /accounts/v2/acl` | Creates an ACL (`201 Created`) with ordered read/update/delete rules and a context schema (`awgment-acl-create-or-update`). |
| `UC-ACL-02` | `PUT /accounts/v2/acl/{id}` | Replaces an ACL definition with optimistic locking (`awgment-acl-create-or-update`). |
| `UC-ACL-03` | `GET /accounts/v2/acl`, `GET /accounts/v2/acl/{id}` | Searches by name prefix (`q`, `page`, `size` `1..200`, `sort`) or fetches by id (`awgment-acl-read` / `awgment-acl-create-or-update`). |
| `UC-ACL-04` | `DELETE /accounts/v2/acl/{id}` | Deletes an ACL (`204 No Content`, `awgment-acl-create-or-update`). |
| `UC-ACL-05` | `POST /accounts/v2/acl/{id}/evaluate` | Evaluates for the authenticated caller. Passing `context` requires a trusted service (`400 UNTRUSTED_ACL_CONTEXT` otherwise). |
| `UC-ACL-06` | `POST /accounts/v2/acl/{id}/evaluate-for-subject` | Evaluates on behalf of a user. Either a service account with `awgment-acl-evaluate-delegated` names `subjectUserId`, or an allowlisted service client (`AWGMENT_ACL_DELEGATION_ACTOR_CLIENTS`, off by default) sends an RFC 8693 `act` token for the user, or an exchange-only service client (`AWGMENT_ACL_DELEGATION_EXCHANGE_ACTOR_CLIENTS`, off by default) sends the user's token obtained by standard token exchange (`azp` names the client, no `act` claim), and `subjectUserId` is optional. Exchange-only clients must have every login flow off in Keycloak (see awgment-keycloak `docs/TOKEN_EXCHANGE.md`). |

### Security Hardening (security review of the v2 rewrite)

| Area | Behaviour |
| :--- | :--- |
| **Keycloak account adoption** | When syncing an unbound `KEYCLOAK_LOCAL` user, an existing Keycloak account with the same username is adopted **only** if its `userId` attribute equals this user, or if it has no `userId`, **no credentials and no federated identity**. Otherwise sync fails with `DUPLICATE_RESOURCE` (visible in `/sync/outbox`). This prevents pre-account takeover by squatting a username (including the bootstrap tenant admin). An email change always resets `emailVerified`. |
| **Token client pinning (`azp`)** | Tokens must be issued to a client in `AWGMENT_TRUSTED_HUMAN_CLIENTS` or `AWGMENT_SERVICE_ACCOUNT_CLIENTS`. Tokens minted by any other client of the same realm are rejected even though they carry `aud=awgment-account`. |
| **Trusted IdP tenant pin** | `externalTenantId` is required, and `TrustedIdpEvaluator` fails closed for unpinned rows. This blocks "nOAuth"-style email spoofing from foreign directories of multi-tenant IdPs (Keycloak `trustEmail=true` makes `email_verified` alone insufficient). |
| **Peer operators (Tier 2)** | Lifecycle actions on another Tier 2 user (update, disable, reactivate, password reset, resend invite) require the caller to hold every Tier 2 role the target holds (`awgment-account-all` covers the granular `awgment-account-*` roles). A delete-only operator can no longer disable an `-all` operator or an ACL admin. Tier 3 role/group edits keep the plain tier rule. |
| **Self-edit** | `PUT /accounts/v2/users/{id}` on your own account returns `403 SELF_ACTION_FORBIDDEN` (`department` / `attributes` are admin-managed ACL inputs; use `PUT /users/me`). |
| **Metrics** | `/actuator/prometheus` accepts only **platform-realm** tokens holding `awgment-platform-admin` or `awgment-ops-metrics`. Series are tagged with tenant ids, so tenant users must not read them. |
| **Startup checks (non-`local`/`test`)** | The public `AWGMENT_KEYCLOAK_URL` must be `https://`. The Keycloak admin must use **client credentials** with a dedicated client (not `admin-cli`, never username/password). The `local`/`test` profile refuses to start inside Kubernetes (`KUBERNETES_SERVICE_HOST` set) unless `awgment.security.allow-dev-profile-in-cluster=true`. |
| **Onboarding rate limit** | `POST /onboarding/session` is limited per (tenant, user) (`AWGMENT_ONBOARDING_RATE_LIMIT_PER_MINUTE`, default 30). A gateway limit is still recommended. |
| **Snowflake ids as strings** | All 64-bit ids in responses (`id`, `userId`, `aggregateId`, `outboxEventId`) are JSON **strings**, because JavaScript loses precision above 2^53. Path parameters are unchanged. |

#### Keycloak admin client (least privilege)

Create a confidential client (e.g. `awgment-admin-sync`) with **service accounts enabled** and no other flows. Grant its service-account user only these client roles of each tenant realm's management client (`<realm>-realm` in `master`, or `realm-management` when the client lives in the realm itself): `manage-users`, `view-users`, `query-users`, `query-groups`, `view-realm`, `manage-realm` (tenant suspend/reactivate), `view-clients`, `manage-clients` (UC-KC-02 client roles), `view-identity-providers`. Never grant the master `admin` role. Set `AWGMENT_KEYCLOAK_ADMIN_CLIENT_ID` / `AWGMENT_KEYCLOAK_ADMIN_CLIENT_SECRET`.

---

## 4. Developer Setup & Running in IDE

### Step 1: Start Local Infrastructure (PostgreSQL 16 + Keycloak 26 + Mailpit)

From the **workspace root** (`Awgment-OSS/`):

```bash
docker compose up -d
```

Wait for all three containers to report healthy (`docker compose ps`):

| Service | Container | Host Port(s) | Purpose |
| :--- | :--- | :--- | :--- |
| PostgreSQL 16 | `awgment-postgres` | `5432` | Hosts `keycloak` and `awgment_account` databases (initialized by `docker/init-db.sh`). |
| Keycloak 26.8.3 | `awgment-keycloak` | `8080` | Auto-imports 3 pre-wired realms from `src/test/resources/keycloak/`: `platform`, `acme`, and `mock-entra`. Admin console: `http://localhost:8080` (`admin` / `admin_local_dev_password`). |
| Mailpit | `awgment-mailpit` | `1025` (SMTP), `8025` (UI) | Captures Keycloak `execute-actions-email` invites & password resets locally at `http://localhost:8025`. |

Fetch a local dev JWT for any persona using the helper script from the workspace root:

```bash
export TOKEN=$(./docker/scripts/get-token.sh operator)
# Supported personas: platform-admin | approver | operator | acl-admin | user | service
```

---

### Step 2A: IntelliJ IDEA Setup

1. **Open Project:**
   * Launch IntelliJ IDEA → **File → Open** → select `awgment-app-account/build.gradle` → choose **Open as Project**.
2. **Configure JDK 21:**
   * **File → Project Structure → Project:** set **SDK** to **Java 21** and **Language level** to **21**.
   * **Settings → Build, Execution, Deployment → Build Tools → Gradle:** set **Gradle JVM** to **Project SDK (Java 21)** and **Build and run using** to **Gradle**.
3. **Enable Lombok Annotation Processing:**
   * Install the **Lombok** plugin (bundled in modern IntelliJ IDEA).
   * Go to **Settings → Build, Execution, Deployment → Compiler → Annotation Processors** → check **Enable annotation processing**.
4. **Create Run Configuration:**
   * **Run → Edit Configurations → `+` → Application** (or Spring Boot):
     * **Name:** `AwgmentAccountLocal`
     * **Main class:** `com.techsophy.tsf.account.TechsophyPlatformAccountApplication`
     * **Module:** `awgment-app-account.main`
     * **Environment variables:**
       ```text
       SPRING_PROFILES_ACTIVE=local;SERVER_PORT=8081;AWGMENT_DB_URL=jdbc:postgresql://localhost:5432/awgment_account;AWGMENT_DB_USERNAME=awgment;AWGMENT_DB_PASSWORD=awgment_local_dev_password;AWGMENT_KEYCLOAK_URL=http://localhost:8080;AWGMENT_OPENAPI_ENABLED=true
       ```
5. **Run / Debug:**
   * Click **Run** or **Debug** on `AwgmentAccountLocal`.
   * Verify health probes & local Swagger UI:
     * Liveness: `http://localhost:8081/actuator/health/liveness`
     * Readiness: `http://localhost:8081/actuator/health/readiness`
     * Swagger UI (dev only): `http://localhost:8081/swagger-ui.html`

---

### Step 2B: VS Code Setup

1. Install extensions: **Extension Pack for Java** (`vscjava.vscode-java-pack`), **Gradle for Java** (`vscjava.vscode-gradle`), and **Lombok Annotations Support** (`GabrielBB.vscode-lombok`).
2. Open the `awgment-app-account` folder in VS Code and ensure JDK 21 is selected (`Java: Configure Java Runtime`).
3. Add `.vscode/launch.json` (do not commit personal secrets):
   ```json
   {
     "version": "0.2.0",
     "configurations": [
       {
         "type": "java",
         "name": "AwgmentAccountLocal",
         "request": "launch",
         "mainClass": "com.techsophy.tsf.account.TechsophyPlatformAccountApplication",
         "projectName": "awgment-app-account",
         "env": {
           "SPRING_PROFILES_ACTIVE": "local",
           "SERVER_PORT": "8081",
           "AWGMENT_DB_URL": "jdbc:postgresql://localhost:5432/awgment_account",
           "AWGMENT_DB_USERNAME": "awgment",
           "AWGMENT_DB_PASSWORD": "awgment_local_dev_password",
           "AWGMENT_KEYCLOAK_URL": "http://localhost:8080",
           "AWGMENT_OPENAPI_ENABLED": "true"
         }
       }
     ]
   }
   ```
4. Press `F5` to start debugging.

---

### Step 2C: Running from Terminal (`./gradlew bootRun`)

```bash
cd awgment-app-account
SPRING_PROFILES_ACTIVE=local AWGMENT_OPENAPI_ENABLED=true ./gradlew bootRun
```

Verify the service is responding:

```bash
curl -s http://localhost:8081/actuator/health/readiness
# {"status":"UP"}
```

---

## 5. Testing & Quality Gates

The project enforces **Test-Driven Development (TDD)** and a **3-layer verification harness**:

| Layer | Command | Requires Docker? | What It Runs |
| :--- | :--- | :---: | :--- |
| **Layer 1 (Unit, MockMvc & Coverage Gate)** | `./gradlew check` | No | Fast offline JUnit 5 tests, `TestJwtFactory` RSA JWT tests, Keycloak blueprint validation, `compileIntegrationTestJava`, and **JaCoCo `>= 85%` coverage verification**. |
| **Layer 2 (Live Container Integration)** | `./gradlew integrationTest` | **Yes** | Testcontainers spinning up real `postgres:16-alpine` + `quay.io/keycloak/keycloak:26.8.3` (override with `KC_IMAGE`) + `axllent/mailpit` importing `platform`, `acme`, and `mock-entra` realms (`TenantProvisioningIT`, `CoalescedOutboxConcurrencyIT`, `UserRevocationIT`, `OnboardingSessionIT`, `TrustedIdpAndSquattingIT`, `ApprovalWorkflowIT`, `KeycloakRolesAndGroupsIT`, `ActionEmailOutboxIT`, `GroupBidirectionalGovernanceIT`, `GroupSyncIT`). |
| **Layer 3 (Full Local Stack)** | `docker compose up -d` | **Yes** | Persistent local PostgreSQL 16 + Keycloak 26 + Mailpit for manual `curl`/Swagger testing. |

Run everything together before opening a PR:

```bash
./gradlew check integrationTest
```

HTML reports are generated at:
* Unit tests: `build/reports/tests/test/index.html`
* Integration tests: `build/reports/tests/integrationTest/index.html`
* JaCoCo coverage: `build/reports/jacoco/test/html/index.html`

### Postman Collection (v2.1)

Import both files into Postman (or run via Newman):
* **Collection:** [docs/postman/awgment-app-account-v2.postman_collection.json](./docs/postman/awgment-app-account-v2.postman_collection.json)
* **Local Environment:** [docs/postman/awgment-local.postman_environment.json](./docs/postman/awgment-local.postman_environment.json)

Fill in the local dev secret fields in your Postman environment (left blank in git), run **00 - Auth → Get Platform Admin Token**, and execute the domain folders in sequence. Every request includes `pm.test(...)` assertions and RFC 7807 response examples, verified automatically by `PostmanCollectionContractTest`.

---

## 6. Standalone Server Deployment Guide

This guide covers deploying `awgment-app-account` onto a standalone Linux server (Ubuntu/RHEL VM or bare-metal host) behind a TLS-terminating reverse proxy.

### 6.1 Pre-Deployment Prerequisites

1. **PostgreSQL 16 Database:**
   * Create the dedicated `awgment_account` database and a least-privilege application role that owns `awgment_account` (so Flyway can create `tenant_<id>` schemas on demand) without `SUPERUSER` privileges:
     ```sql
     CREATE ROLE awgment_app WITH LOGIN PASSWORD '<STRONG_GENERATED_PASSWORD>';
     CREATE DATABASE awgment_account OWNER awgment_app;
     REVOKE ALL ON DATABASE awgment_account FROM PUBLIC;
     ```
   * Enforce TLS (`sslmode=require`) and restrict network access (`pg_hba.conf` / firewall) to the application host only.
2. **Flyway Tenant Migrations (`V1..V6`):**
   * `V1`..`V5` execute inside Flyway's per-schema migration transaction (`V4__create_tp_domain_allowlist.sql` and `V5__create_tp_group.sql` create indexes on newly provisioned tables).
   * `V6__create_tp_user_desired_groups_gin.sql` sets `-- flyway:executeInTransaction=false` and builds `idx_tp_user_desired_groups_gin` using `CREATE INDEX CONCURRENTLY IF NOT EXISTS` so live upgrades of populated tenant schemas never take a blocking `SHARE` lock on `tp_user` writes.
3. **Keycloak 26.8.3 (Hardened per `USE_CASES.md` Section 3):**
   * Provision a dedicated **Platform Control Realm** (`platform`) containing `awgment-platform-admin` on client `awgment-account` (with `aud=awgment-account` mapper).
   * Ensure tenant realms enforce:
     * Zero default Awgment roles on new users.
     * Short access-token lifespan (`accessTokenLifespan <= 300`).
     * Declarative User Profile locking `awgment_status`, `userId`, `awgment_sync_version`, and `locale` to `edit = ["admin"]` with unmanaged attributes disabled (omit `unmanagedAttributePolicy`).
     * First Broker Login automatic email linking disabled.
     * Note: On Keycloak `26.0.5`, set `KC_FEATURES_DISABLED=organization` if importing realms containing service-account clients at startup.
3. **Production Security Rules:**
   * Keep `AWGMENT_OPENAPI_ENABLED=false` (Swagger & `/v3/api-docs` stay disabled).
   * Expose `/actuator/health/liveness` and `/actuator/health/readiness` **only** to internal health probes/load balancers — block `/actuator/**` on the public reverse proxy.
   * Never store secrets in git or world-readable files.

---

### 6.2 Option A — Standalone Docker Deployment (Recommended)

#### 1. Build the Application JAR & Image

On your build machine or CI pipeline:

```bash
cd awgment-app-account
./gradlew clean check bootJar
docker build -t awgment-app-account:2.0.0 .
```

*(Alternatively, push to your container registry and `docker pull` on the target server.)*

#### 2. Create Protected Production Environment File

On the standalone server:

```bash
sudo mkdir -p /etc/awgment
sudo tee /etc/awgment/account.env > /dev/null <<'EOF'
SERVER_PORT=8081
AWGMENT_NODE_ID=0
AWGMENT_DB_URL=jdbc:postgresql://db.internal.example.com:5432/awgment_account?sslmode=require
AWGMENT_DB_USERNAME=awgment_app
AWGMENT_DB_PASSWORD=<STRONG_DB_PASSWORD>
AWGMENT_DB_POOL_MAX=20
AWGMENT_DB_POOL_MIN_IDLE=5
AWGMENT_DB_CONN_TIMEOUT_MS=9500
AWGMENT_DB_LEAK_THRESHOLD_MS=0
AWGMENT_FLYWAY_ENABLED=true
AWGMENT_FLYWAY_MIGRATE_ON_STARTUP=true
AWGMENT_MULTITENANCY_ENABLED=true
AWGMENT_TENANT_STATUS_CACHE_TTL_SECONDS=60
AWGMENT_KEYCLOAK_URL=https://auth.example.com
AWGMENT_KEYCLOAK_INTERNAL_URL=https://auth.internal.example.com
AWGMENT_PLATFORM_REALM=platform
AWGMENT_EXPECTED_AUDIENCE=awgment-account
AWGMENT_TRUSTED_CLIENT_ID=awgment-account
AWGMENT_SERVICE_ACCOUNT_CLIENTS=awgment-service-client
AWGMENT_KEYCLOAK_ADMIN_URL=https://auth.internal.example.com
AWGMENT_KEYCLOAK_ADMIN_REALM=master
AWGMENT_KEYCLOAK_ADMIN_CLIENT_ID=awgment-admin-sync
AWGMENT_KEYCLOAK_ADMIN_CLIENT_SECRET=<STRONG_KEYCLOAK_ADMIN_CLIENT_SECRET>
AWGMENT_OPENAPI_ENABLED=false
EOF
sudo chmod 600 /etc/awgment/account.env
```

#### 3. Run the Hardened Container

Publish port `8081` (restrict external ingress to port `8081` via host firewall/security group or bind to the loopback IP so all external traffic passes through the TLS reverse proxy):

```bash
docker run -d \
  --name awgment-app-account \
  --restart unless-stopped \
  --env-file /etc/awgment/account.env \
  -p 8081:8081 \
  --read-only \
  --tmpfs /tmp:noexec,nosuid,size=128m \
  --cap-drop ALL \
  --security-opt no-new-privileges:true \
  --memory 1g \
  awgment-app-account:2.0.0
```

Verify startup & logs:

```bash
docker logs -f --tail 50 awgment-app-account
curl -fsS http://localhost:8081/actuator/health/readiness
```

---

### 6.3 Option B — Native Bare-Metal `systemd` Deployment (No Docker)

#### 1. Install Java 21 & Provision Service User

```bash
# Example on Ubuntu 22.04/24.04 (Temurin 21 or distro openjdk-21-jre-headless)
sudo apt-get update && sudo apt-get install -y openjdk-21-jre-headless

# Dedicated non-login system user
sudo useradd --system --home /opt/awgment/account --shell /usr/sbin/nologin awgment
sudo mkdir -p /opt/awgment/account /etc/awgment
```

#### 2. Deploy the Bootable JAR & Environment File

Build locally (`./gradlew clean check bootJar`) and copy `build/libs/awgment-app-account-*.jar` to the server:

```bash
sudo cp awgment-app-account-2.0.0-SNAPSHOT.jar /opt/awgment/account/awgment-app-account.jar
sudo chown -R awgment:awgment /opt/awgment/account
sudo chmod 550 /opt/awgment/account/awgment-app-account.jar

# Create /etc/awgment/account.env using the template from Section 6.2
sudo chown root:awgment /etc/awgment/account.env
sudo chmod 640 /etc/awgment/account.env
```

#### 3. Create the Hardened `systemd` Unit

```bash
sudo tee /etc/systemd/system/awgment-account.service > /dev/null <<'EOF'
[Unit]
Description=Awgment Headless IAM Account Service (v2)
After=network-online.target postgresql.service
Wants=network-online.target

[Service]
Type=simple
User=awgment
Group=awgment
WorkingDirectory=/opt/awgment/account
EnvironmentFile=/etc/awgment/account.env
ExecStart=/usr/bin/java -XX:MaxRAMPercentage=75.0 -Djava.security.egd=file:/dev/./urandom -jar /opt/awgment/account/awgment-app-account.jar
Restart=on-failure
RestartSec=5
TimeoutStopSec=30

# OS-level hardening
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ProtectKernelTunables=true
ProtectControlGroups=true
RestrictSUIDSGID=true
LockPersonality=true

[Install]
WantedBy=multi-user.target
EOF
```

#### 4. Enable, Start & Verify

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now awgment-account
sudo systemctl status awgment-account
sudo journalctl -u awgment-account -f
```

Confirm local probes:

```bash
curl -fsS http://localhost:8081/actuator/health/liveness
curl -fsS http://localhost:8081/actuator/health/readiness
```

---

### 6.4 Reverse Proxy & TLS Termination (Nginx Example)

Terminate TLS at Nginx (or Envoy/Caddy/Kong) and forward only `/accounts/v2/` to `localhost:8081`, keeping `/actuator/**` internal-only:

```nginx
server {
    listen 443 ssl http2;
    server_name api.example.com;

    ssl_certificate     /etc/letsencrypt/live/api.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/api.example.com/privkey.pem;
    ssl_protocols       TLSv1.2 TLSv1.3;

    client_max_body_size 6m; # Supports 5 MB bulk CSV limit + multipart overhead

    # Block Actuator from public internet
    location /actuator/ {
        return 404;
    }

    location /accounts/v2/ {
        proxy_pass http://localhost:8081;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_connect_timeout 5s;
        proxy_read_timeout 30s;
    }
}
```

---

### 6.5 Upgrade & Rollback Runbook

1. **Backup PostgreSQL** (`pg_dump -Fc awgment_account > awgment_account_$(date +%F).dump`) before every release containing Flyway schema migrations.
2. **Deploy new artifact:**
   * **Docker:** `docker stop awgment-app-account && docker rm awgment-app-account`, then run the new versioned image tag.
   * **`systemd`:** Replace `/opt/awgment/account/awgment-app-account.jar` atomically (`mv` from staged file) and run `sudo systemctl restart awgment-account`.
3. **Verify readiness:** Confirm `GET http://localhost:8081/actuator/health/readiness` returns `{"status":"UP"}` and inspect logs for zero Flyway or startup errors.
4. **Rollback:** Restore the previous JAR/image tag (and restore the `pg_dump` snapshot if a schema migration must be reverted).

---

## 7. Troubleshooting

* **Testcontainers fails with `BadRequestException (Status 400)` on Docker Desktop 4.55+ / Docker Engine 29+:**
  * Docker Engine 29 requires minimum API `1.44`. This repo pins `testcontainers.version = 1.21.4` in [build.gradle](./build.gradle) to support Docker 29 natively. Run `./gradlew --refresh-dependencies integrationTest` if your Gradle cache holds older artifacts.
* **Keycloak `26.0.5` fails during `--import-realm` with `Session not bound to a realm`:**
  * Known upstream `26.0.5` bug in `DirImportProvider` with the `organization` feature enabled. Ensure `KC_FEATURES_DISABLED=organization` is set (already configured in `../docker-compose.yml` and `PostgresKeycloakContainersIT`).
* **Lombok getters/loggers show red in IntelliJ IDEA:**
  * Enable **Annotation Processing** in IntelliJ settings and re-import the Gradle project.
* **Swagger UI returns `401` / `404`:**
  * Swagger UI is intentionally disabled by default (`AWGMENT_OPENAPI_ENABLED=false`). Set `AWGMENT_OPENAPI_ENABLED=true` in local development only.
* **Edited Keycloak realm blueprint JSONs are not picked up by `docker compose up -d`:**
  * Keycloak `--import-realm` skips realms that already exist in the persistent PostgreSQL `postgres_data` volume. Run `docker compose down -v && docker compose up -d` to re-import updated blueprints cleanly.
