package com.techsophy.tsf.account.it;

import com.techsophy.tsf.account.KeycloakTestImage;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.techsophy.idgenerator.IdGeneratorImpl;
import com.techsophy.tsf.account.multitenancy.TenantContext;
import com.techsophy.tsf.account.user.IdentitySource;
import com.techsophy.tsf.account.user.ProvisioningMode;
import com.techsophy.tsf.account.user.SyncStatus;
import com.techsophy.tsf.account.user.UserEntity;
import com.techsophy.tsf.account.user.UserRepository;
import com.techsophy.tsf.account.user.UserStatus;
import dasniko.testcontainers.keycloak.KeycloakContainer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Layer-2 Testcontainers IT (PostgreSQL 16 + Keycloak 26.8.3) for Phase 5: ACL CRUD with {@code awgment-acl-*} RBAC
 * ({@code UC-ACL-01..04}) and USE_CASES.md Section 10 Scenario 5 - strict first-match ordering, fail-closed
 * {@code undefined}, narrowed {@code Rules.SYSTEM}, trusted-only {@code context} validated against
 * {@code allowedContextKeys}, delegated evaluation as a subject, and leaf-by-leaf template rendering.
 */
@Testcontainers(disabledWithoutDocker = true)
@ActiveProfiles("local")
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class AclIT {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final HttpClient HTTP = HttpClient.newHttpClient();

    @Container
    static final PostgreSQLContainer<?> POSTGRES = new PostgreSQLContainer<>("postgres:16-alpine")
            .withDatabaseName("awgment_account").withUsername("awgment").withPassword("awgment_test_pw");

    @Container
    static final KeycloakContainer KEYCLOAK = new KeycloakContainer(KeycloakTestImage.name())
            .withFeaturesDisabled("organization")
            .withRealmImportFiles("keycloak/platform-realm.json", "keycloak/acme-realm.json",
                    "keycloak/beta-realm.json", "keycloak/mock-entra-realm.json");

    @DynamicPropertySource
    static void configureProperties(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", POSTGRES::getJdbcUrl);
        registry.add("spring.datasource.username", POSTGRES::getUsername);
        registry.add("spring.datasource.password", POSTGRES::getPassword);
        registry.add("spring.datasource.driver-class-name", () -> "org.postgresql.Driver");
        registry.add("spring.jpa.hibernate.ddl-auto", () -> "none");
        registry.add("spring.flyway.enabled", () -> "true");
        registry.add("spring.flyway.locations", () -> "classpath:db/migration/public");
        registry.add("spring.flyway.schemas", () -> "public");
        registry.add("spring.flyway.default-schema", () -> "public");
        registry.add("awgment.multitenancy.enabled", () -> "true");
        registry.add("awgment.flyway.migrate-on-startup", () -> "false");
        registry.add("awgment.outbox.worker-enabled", () -> "false");
        registry.add("awgment.outbox.action-email-delivery-enabled", () -> "false");
        registry.add("awgment.security.keycloak-base-url", KEYCLOAK::getAuthServerUrl);
        registry.add("awgment.security.platform-realm", () -> "platform");
        registry.add("awgment.security.expected-audience", () -> "awgment-account");
        registry.add("awgment.security.trusted-client-id", () -> "awgment-account");
        registry.add("awgment.security.manageable-clients", () -> "awgment-app-client");
        registry.add("awgment.security.service-account-clients",
                () -> "awgment-service-client,awgment-reader-service");
        registry.add("awgment.security.delegation-actor-clients",
                () -> "awgment-delegation-actor,awgment-mismatched-actor");
        registry.add("awgment.security.delegation-exchange-actor-clients", () -> "awgment-exchange-actor");
        registry.add("awgment.keycloak.admin.server-url", KEYCLOAK::getAuthServerUrl);
        registry.add("awgment.keycloak.admin.realm", () -> "master");
        registry.add("awgment.keycloak.admin.client-id", () -> "admin-cli");
        registry.add("awgment.keycloak.admin.client-secret", () -> "");
        registry.add("awgment.keycloak.admin.username", KEYCLOAK::getAdminUsername);
        registry.add("awgment.keycloak.admin.password", KEYCLOAK::getAdminPassword);
    }

    @LocalServerPort
    private int port;
    @Autowired
    private UserRepository userRepository;
    @Autowired
    private IdGeneratorImpl idGenerator;

    // fixture shared across test methods (seeded once; instances are per-method so Spring starts after containers)
    private static volatile boolean seeded;
    private static String aclAdminToken;
    private static String operatorToken;
    private static String memberToken;
    private static String systemServiceToken;
    private static String readerServiceToken;
    private static long memberId;
    private static long hostileUserId;
    private static long disabledUserId;
    private static long financeGroupId;
    private static String betaAdminToken;
    private static String betaServiceToken;
    private static long betaAdminId;

    @AfterEach
    void clearTenantContext() {
        TenantContext.clear();
    }

    @BeforeEach
    synchronized void seedOnce() throws Exception {
        if (seeded) {
            return;
        }
        String platformToken = token("platform", Map.of("grant_type", "password", "client_id", "awgment-platform-cli",
                "client_secret", "platform-cli-dev-secret", "username", "platform-admin",
                "password", "PlatformAdminDev!"));
        assertThat(api("POST", "/accounts/v2/tenants", platformToken,
                "{\"tenantId\":\"acme\",\"displayName\":\"Acme\"}").statusCode()).isEqualTo(201);

        var realm = KEYCLOAK.getKeycloakAdminClient().realm("acme");
        String adminSub = sub(realm, "acme-acl-admin");
        String operatorSub = sub(realm, "acme-operator");
        String memberSub = sub(realm, "acme-user");
        seedUser(adminSub, "acme-acl-admin", "acl.admin@acme.invalid", List.of("awgment-acl-create-or-update"),
                null, null, UserStatus.ACTIVE);
        seedUser(operatorSub, "acme-operator", "operator@acme.invalid", List.of("awgment-account-all"),
                null, null, UserStatus.ACTIVE);
        aclAdminToken = userToken("acme-acl-admin", "AclAdminDev!");
        operatorToken = userToken("acme-operator", "OperatorDev!");
        memberToken = userToken("acme-user", "MemberDev!");

        HttpResponse<String> group = api("POST", "/accounts/v2/groups", operatorToken,
                "{\"name\":\"finance-team\",\"description\":\"finance\"}");
        assertThat(group.statusCode()).as(group.body()).isEqualTo(201);
        financeGroupId = Long.parseLong(JSON.readTree(group.body()).path("id").asText());

        Map<String, Object> attrs = new LinkedHashMap<>();
        attrs.put("tier", "gold");
        memberId = seedUser(memberSub, "acme-user", "member@acme.invalid", List.of("awgment-user", "viewer"),
                "finance", attrs, UserStatus.ACTIVE, List.of(String.valueOf(financeGroupId)));
        hostileUserId = seedUser(null, "x\",\"admin\":true,\"y\":\"}{", "hostile@acme.invalid",
                List.of("viewer"), "ops\"}", Map.of(), UserStatus.ACTIVE);
        disabledUserId = seedUser(null, "gone-user", "gone@acme.invalid", List.of("viewer"), "finance",
                Map.of(), UserStatus.DISABLED);

        systemServiceToken = token("acme", Map.of("grant_type", "client_credentials",
                "client_id", "awgment-service-client", "client_secret", "awgment-service-dev-secret"));
        readerServiceToken = token("acme", Map.of("grant_type", "client_credentials",
                "client_id", "awgment-reader-service", "client_secret", "reader-service-dev-secret"));

        assertThat(api("POST", "/accounts/v2/tenants", platformToken,
                "{\"tenantId\":\"beta\",\"displayName\":\"Beta\"}").statusCode()).isEqualTo(201);
        String betaSub = sub(KEYCLOAK.getKeycloakAdminClient().realm("beta"), "beta-acl-admin");
        betaAdminId = seedUser("beta", betaSub, "beta-acl-admin", "acl.admin@beta.invalid",
                List.of("awgment-acl-create-or-update"), null, null, UserStatus.ACTIVE, List.of());
        betaAdminToken = token("beta", Map.of("grant_type", "password", "client_id", "awgment-web",
                "client_secret", "awgment-web-dev-secret", "username", "beta-acl-admin",
                "password", "AclAdminDev!"));
        betaServiceToken = token("beta", Map.of("grant_type", "client_credentials",
                "client_id", "awgment-service-client", "client_secret", "awgment-service-dev-secret"));
        seeded = true;
    }

    // ------------------------------------------------------------------ CRUD (UC-ACL-01..04)

    private String aclBody(String name, String read, String update, String delete) {
        return "{\"name\":\"" + name + "\",\"description\":\"it\","
                + "\"allowedContextKeys\":{\"region\":\"STRING\",\"amount\":\"NUMBER\"},"
                + "\"read\":" + read + ",\"update\":" + update + ",\"delete\":" + delete + "}";
    }

    private long createAcl(String name, String read, String update, String delete) throws Exception {
        HttpResponse<String> r = api("POST", "/accounts/v2/acl", aclAdminToken, aclBody(name, read, update, delete));
        assertThat(r.statusCode()).as(r.body()).isEqualTo(201);
        return Long.parseLong(JSON.readTree(r.body()).path("id").asText());
    }

    @Test
    void crudEnforcesRbacUniquenessOptimisticLockingAndValidation() throws Exception {
        String rules = "[{\"decision\":\"allow\",\"ruleType\":\"ALL\"}]";

        // RBAC: only awgment-acl-* roles may manage ACLs (operator with account-all and a plain member may not)
        for (String t : List.of(operatorToken, memberToken, systemServiceToken, readerServiceToken)) {
            assertThat(api("POST", "/accounts/v2/acl", t, aclBody("rbac", rules, "[]", "[]")).statusCode())
                    .isEqualTo(403);
            assertThat(api("GET", "/accounts/v2/acl", t, null).statusCode()).isEqualTo(403);
            assertThat(api("DELETE", "/accounts/v2/acl/1", t, null).statusCode()).isEqualTo(403);
        }
        assertThat(api("POST", "/accounts/v2/acl", null, aclBody("rbac", rules, "[]", "[]")).statusCode())
                .isEqualTo(401);

        // create -> 201, string id, version 0; duplicate (case-insensitive) -> 409
        HttpResponse<String> created = api("POST", "/accounts/v2/acl", aclAdminToken,
                aclBody("Payroll-CRUD", rules, "[]", "[]"));
        assertThat(created.statusCode()).isEqualTo(201);
        JsonNode body = JSON.readTree(created.body());
        assertThat(body.path("id").isTextual()).isTrue();
        assertThat(body.path("version").asLong()).isZero();
        assertThat(body.path("read").get(0).path("decision").asText()).isEqualTo("allow");
        String id = body.path("id").asText();
        assertErrorCode(api("POST", "/accounts/v2/acl", aclAdminToken,
                aclBody("PAYROLL-crud", rules, "[]", "[]")), 409, "DUPLICATE_RESOURCE");

        // read / list
        assertThat(api("GET", "/accounts/v2/acl/" + id, aclAdminToken, null).statusCode()).isEqualTo(200);
        HttpResponse<String> list = api("GET", "/accounts/v2/acl?q=payroll-c&size=5", aclAdminToken, null);
        assertThat(list.statusCode()).isEqualTo(200);
        assertThat(JSON.readTree(list.body()).path("content").get(0).path("id").asText()).isEqualTo(id);
        assertThat(api("GET", "/accounts/v2/acl?sort=password,asc", aclAdminToken, null).statusCode())
                .isEqualTo(400);

        // update: correct version -> 200 and version bump; stale version -> 409
        // (an identical PUT is an idempotent no-op that does not bump the version, so change the content)
        String update = "{\"version\":0," + aclBody("Payroll-CRUD", rules, "[]", "[]")
                .replace("\"description\":\"it\"", "\"description\":\"changed\"").substring(1);
        HttpResponse<String> updated = api("PUT", "/accounts/v2/acl/" + id, aclAdminToken, update);
        assertThat(updated.statusCode()).as(updated.body()).isEqualTo(200);
        assertThat(JSON.readTree(updated.body()).path("version").asLong()).isEqualTo(1L);
        assertErrorCode(api("PUT", "/accounts/v2/acl/" + id, aclAdminToken, update), 409, "CONCURRENT_MODIFICATION");

        // validation: bad template (reflection gadget), bad rule shape, unknown field -> 400
        assertErrorCode(api("POST", "/accounts/v2/acl", aclAdminToken, aclBody("bad-template",
                "[{\"decision\":\"allow\",\"ruleType\":\"ALL\",\"additionalDetails\":{\"x\":\"<request.username.class>\"}}]",
                "[]", "[]")), 400, "VALIDATION_FAILED");
        assertErrorCode(api("POST", "/accounts/v2/acl", aclAdminToken, aclBody("bad-rule",
                "[{\"decision\":\"allow\",\"ruleType\":\"USERS\"}]", "[]", "[]")), 400, "VALIDATION_FAILED");
        assertErrorCode(api("POST", "/accounts/v2/acl", aclAdminToken, aclBody("bad-decision",
                "[{\"decision\":\"maybe\",\"ruleType\":\"ALL\"}]", "[]", "[]")), 400, "VALIDATION_FAILED");
        assertThat(api("POST", "/accounts/v2/acl", aclAdminToken,
                aclBody("extra", rules, "[]", "[]").replace("{\"name\"", "{\"id\":1,\"name\"")).statusCode())
                .isEqualTo(400);

        // delete -> 204, then 404
        HttpResponse<String> deleted = api("DELETE", "/accounts/v2/acl/" + id, aclAdminToken, null);
        assertThat(deleted.statusCode()).isEqualTo(204);
        assertThat(deleted.body()).as("delete returns no body").isEmpty();
        assertErrorCode(api("GET", "/accounts/v2/acl/" + id, aclAdminToken, null), 404, "RESOURCE_NOT_FOUND");
        assertErrorCode(api("DELETE", "/accounts/v2/acl/" + id, aclAdminToken, null), 404, "RESOURCE_NOT_FOUND");
    }

    // ------------------------------------------------------------------ Scenario 5

    private long standardAcl(String name) throws Exception {
        String read = "[{\"decision\":\"deny\",\"ruleType\":\"USERS\",\"data\":[\"blocked-user\"]},"
                + "{\"decision\":\"allow\",\"ruleType\":\"GROUPS\",\"data\":[\"" + financeGroupId + "\"],"
                + "\"additionalDetails\":{\"who\":\"<request.username>\",\"dept\":\"<request.department>\","
                + "\"roles\":\"<request.roles>\",\"tier\":\"<request.attributes.tier>\"}},"
                + "{\"decision\":\"allow\",\"ruleType\":\"SYSTEM\"}]";
        String update = "[{\"decision\":\"allow\",\"ruleType\":\"ROLES\",\"data\":[\"viewer\"],"
                + "\"additionalDetails\":{\"region\":\"<request.context.region>\",\"user\":\"<request.username>\"}}]";
        return createAcl(name, read, update, "[]");
    }

    @Test
    void humanEvaluationUsesAdminManagedFieldsFirstMatchAndFailClosedUndefined() throws Exception {
        long acl = standardAcl("scenario5-human");
        HttpResponse<String> r = api("POST", "/accounts/v2/acl/" + acl + "/evaluate", memberToken, "{}");
        assertThat(r.statusCode()).as(r.body()).isEqualTo(200);
        JsonNode n = JSON.readTree(r.body());

        JsonNode read = n.path("read");
        assertThat(read.path("decision").asText()).isEqualTo("allow");
        assertThat(read.path("effectiveAllowed").asBoolean()).isTrue();
        JsonNode details = read.path("additionalDetails");
        assertThat(details.path("who").asText()).isEqualTo("acme-user");
        assertThat(details.path("dept").asText()).isEqualTo("finance");
        assertThat(details.path("tier").asText()).isEqualTo("gold");
        assertThat(details.path("roles").isArray()).as("roles must be a real JSON array").isTrue();
        assertThat(JSON.convertValue(details.path("roles"), List.class)).contains("viewer", "awgment-user");

        // update rule matched by role, context not supplied -> template renders the missing key as empty
        assertThat(n.path("update").path("decision").asText()).isEqualTo("allow");
        // delete has no rules -> undefined, never allowed
        assertThat(n.path("delete").path("decision").asText()).isEqualTo("undefined");
        assertThat(n.path("delete").path("effectiveAllowed").asBoolean()).isFalse();
    }

    @Test
    void strictFirstMatchOrderingDecidesBetweenAllowAndDeny() throws Exception {
        long denyFirst = createAcl("order-deny-first",
                "[{\"decision\":\"deny\",\"ruleType\":\"ALL\"},{\"decision\":\"allow\",\"ruleType\":\"ALL\"}]",
                "[{\"decision\":\"allow\",\"ruleType\":\"ALL\"},{\"decision\":\"deny\",\"ruleType\":\"ALL\"}]",
                "[{\"decision\":\"allow\",\"ruleType\":\"USERS\",\"data\":[\"nobody\"]}]");
        JsonNode n = JSON.readTree(api("POST", "/accounts/v2/acl/" + denyFirst + "/evaluate", memberToken, "{}").body());
        assertThat(n.path("read").path("decision").asText()).isEqualTo("deny");
        assertThat(n.path("read").path("effectiveAllowed").asBoolean()).isFalse();
        assertThat(n.path("update").path("decision").asText()).isEqualTo("allow");
        assertThat(n.path("delete").path("decision").asText()).isEqualTo("undefined");
    }

    @Test
    void endUserAndUnprivilegedServiceCannotPassContext() throws Exception {
        long acl = standardAcl("scenario5-context-untrusted");
        String ctx = "{\"context\":{\"region\":\"eu\"}}";
        // human (even an ACL admin) and a service WITHOUT awgment-acl-evaluate-context -> 400
        for (String t : List.of(memberToken, aclAdminToken, readerServiceToken)) {
            assertErrorCode(api("POST", "/accounts/v2/acl/" + acl + "/evaluate", t, ctx),
                    400, "UNTRUSTED_ACL_CONTEXT");
        }
    }

    @Test
    void systemRuleMatchesOnlyVerifiedServiceHoldingSystemAuthority() throws Exception {
        long acl = standardAcl("scenario5-system");
        JsonNode privileged = JSON.readTree(
                api("POST", "/accounts/v2/acl/" + acl + "/evaluate", systemServiceToken, "{}").body());
        assertThat(privileged.path("read").path("decision").asText()).isEqualTo("allow");

        HttpResponse<String> unprivilegedResp = api("POST", "/accounts/v2/acl/" + acl + "/evaluate",
                readerServiceToken, "{}");
        assertThat(unprivilegedResp.statusCode()).as(unprivilegedResp.body()).isEqualTo(200);
        JsonNode unprivileged = JSON.readTree(unprivilegedResp.body());
        assertThat(unprivileged.path("read").path("decision").asText()).isEqualTo("undefined");
        assertThat(unprivileged.path("read").path("effectiveAllowed").asBoolean()).isFalse();

        // a generic client-credentials token from a client that is NOT an allowlisted service account is no service
        String adminSyncToken = token("acme", Map.of("grant_type", "client_credentials",
                "client_id", "awgment-admin-sync", "client_secret", "awgment-admin-sync-dev-secret"));
        assertThat(api("POST", "/accounts/v2/acl/" + acl + "/evaluate", adminSyncToken, "{}").statusCode())
                .isIn(401, 403);
    }

    @Test
    void trustedServiceContextIsValidatedAgainstAllowedKeysAndTypes() throws Exception {
        long acl = standardAcl("scenario5-context-schema");
        String path = "/accounts/v2/acl/" + acl + "/evaluate";
        // valid context accepted (privileged service); the ROLES update rule does not match a service principal
        HttpResponse<String> ok = api("POST", path, systemServiceToken,
                "{\"context\":{\"region\":\"eu\",\"amount\":12.5}}");
        assertThat(ok.statusCode()).as(ok.body()).isEqualTo(200);
        // unknown key, wrong types, over-long string, bad key name -> 400 UNTRUSTED_ACL_CONTEXT
        for (String bad : List.of(
                "{\"context\":{\"unknown\":\"x\"}}",
                "{\"context\":{\"region\":5}}",
                "{\"context\":{\"amount\":\"12\"}}",
                "{\"context\":{\"region\":\"" + "x".repeat(1025) + "\"}}",
                "{\"context\":{\"bad key\":\"x\"}}")) {
            assertErrorCode(api("POST", path, systemServiceToken, bad), 400, "UNTRUSTED_ACL_CONTEXT");
        }
    }

    private String actToken(String client, String secret, String user, String password) throws Exception {
        return token("acme", Map.of("grant_type", "password", "client_id", client, "client_secret", secret,
                "username", user, "password", password));
    }

    @Test
    void actTokenFromAnAllowedServiceClientEvaluatesAsTheTokensUser() throws Exception {
        long acl = standardAcl("scenario5-act");
        String path = "/accounts/v2/acl/" + acl + "/evaluate-for-subject";
        String actor = actToken("awgment-delegation-actor", "delegation-actor-dev-secret", "acme-user", "MemberDev!");

        // no subjectUserId needed: the token's own user is evaluated, with the service's trusted context
        HttpResponse<String> r = api("POST", path, actor, "{\"context\":{\"region\":\"us\"}}");
        assertThat(r.statusCode()).as(r.body()).isEqualTo(200);
        JsonNode n = JSON.readTree(r.body());
        assertThat(n.path("read").path("additionalDetails").path("who").asText()).isEqualTo("acme-user");
        assertThat(n.path("update").path("additionalDetails").path("region").asText()).isEqualTo("us");

        // naming the same user is fine, naming anyone else is refused
        assertThat(api("POST", path, actor, "{\"subjectUserId\":" + memberId + "}").statusCode()).isEqualTo(200);
        assertThat(api("POST", path, actor, "{\"subjectUserId\":" + hostileUserId + "}").statusCode())
                .isEqualTo(403);
        // the context is still checked
        assertErrorCode(api("POST", path, actor, "{\"context\":{\"nope\":1}}"), 400, "UNTRUSTED_ACL_CONTEXT");
        // the plain evaluate endpoint does not trust context from this token
        assertThat(api("POST", "/accounts/v2/acl/" + acl + "/evaluate", actor,
                "{\"context\":{\"region\":\"us\"}}").statusCode()).isEqualTo(400);
    }

    /** Real RFC 8693 exchange: the user's token (issued to a front-end style client) is traded in by a service client. */
    private String exchangedToken(String actorClient, String actorSecret, String user, String password) throws Exception {
        String subject = token("acme", Map.of("grant_type", "password", "client_id", "awgment-exchange-subject",
                "client_secret", "exchange-subject-dev-secret", "username", user, "password", password));
        return token("acme", Map.of("grant_type", "urn:ietf:params:oauth:grant-type:token-exchange",
                "client_id", actorClient, "client_secret", actorSecret, "subject_token", subject,
                "subject_token_type", "urn:ietf:params:oauth:token-type:access_token",
                "requested_token_type", "urn:ietf:params:oauth:token-type:access_token"));
    }

    @Test
    void exchangedTokenFromAnExchangeOnlyActorEvaluatesAsTheTokensUser() throws Exception {
        long acl = standardAcl("scenario5-exchange");
        String path = "/accounts/v2/acl/" + acl + "/evaluate-for-subject";
        String exchanged = exchangedToken("awgment-exchange-actor", "exchange-actor-dev-secret", "acme-user", "MemberDev!");
        JsonNode claims = JSON.readTree(Base64.getUrlDecoder().decode(exchanged.split("\\.")[1]));
        assertThat(claims.has("act")).as("Keycloak plain exchange emits no act claim").isFalse();
        assertThat(claims.path("azp").asText()).isEqualTo("awgment-exchange-actor");

        HttpResponse<String> r = api("POST", path, exchanged, "{\"context\":{\"region\":\"us\"}}");
        assertThat(r.statusCode()).as(r.body()).isEqualTo(200);
        JsonNode n = JSON.readTree(r.body());
        assertThat(n.path("read").path("additionalDetails").path("who").asText()).isEqualTo("acme-user");
        assertThat(n.path("update").path("additionalDetails").path("region").asText()).isEqualTo("us");

        assertThat(api("POST", path, exchanged, "{\"subjectUserId\":" + memberId + "}").statusCode()).isEqualTo(200);
        assertThat(api("POST", path, exchanged, "{\"subjectUserId\":" + hostileUserId + "}").statusCode())
                .isEqualTo(403);
        assertErrorCode(api("POST", path, exchanged, "{\"context\":{\"nope\":1}}"), 400, "UNTRUSTED_ACL_CONTEXT");
        assertThat(api("POST", "/accounts/v2/acl/" + acl + "/evaluate", exchanged,
                "{\"context\":{\"region\":\"us\"}}").statusCode()).isEqualTo(400);
    }

    @Test
    void exchangeRouteRefusesUnlistedActorsDirectLoginsAndPlainPeople() throws Exception {
        long acl = standardAcl("scenario5-exchange-refused");
        String path = "/accounts/v2/acl/" + acl + "/evaluate-for-subject";
        // an exchange-capable client that is not on the exchange-only list is stopped before the endpoint
        assertThat(api("POST", path, exchangedToken("awgment-exchange-unlisted", "exchange-unlisted-dev-secret",
                "acme-user", "MemberDev!"), "{}").statusCode()).isEqualTo(401);
        // the exchange-only actor has no login flow, so a person cannot get a token through it any other way
        HttpResponse<String> direct = tokenResponse("acme", Map.of("grant_type", "password",
                "client_id", "awgment-exchange-actor", "client_secret", "exchange-actor-dev-secret",
                "username", "acme-user", "password", "MemberDev!"));
        assertThat(direct.statusCode()).isGreaterThanOrEqualTo(400);
        // the user's own token (azp is the front-end client) and the subject token are not delegation tokens
        assertThat(api("POST", path, memberToken, "{}").statusCode()).isEqualTo(403);
        String subjectOnly = token("acme", Map.of("grant_type", "password", "client_id", "awgment-exchange-subject",
                "client_secret", "exchange-subject-dev-secret", "username", "acme-user", "password", "MemberDev!"));
        assertThat(api("POST", path, subjectOnly, "{}").statusCode()).isIn(401, 403);
    }

    @Test
    void actTokensFromUnlistedOrMismatchedClientsAndPlainPeopleAreRefused() throws Exception {
        long acl = standardAcl("scenario5-act-refused");
        String path = "/accounts/v2/acl/" + acl + "/evaluate-for-subject";
        // a client that is not trusted at all is stopped before the endpoint
        assertThat(api("POST", path, actToken("awgment-unlisted-actor", "unlisted-actor-dev-secret",
                "acme-user", "MemberDev!"), "{}").statusCode()).isEqualTo(401);
        // act names one allowed actor but the token was issued to another client
        assertThat(api("POST", path, actToken("awgment-mismatched-actor", "mismatched-actor-dev-secret",
                "acme-user", "MemberDev!"), "{}").statusCode()).isEqualTo(403);
        // an ordinary person's token, with or without a subject
        assertThat(api("POST", path, memberToken, "{}").statusCode()).isEqualTo(403);
        assertThat(api("POST", path, aclAdminToken, "{}").statusCode()).isEqualTo(403);
        // a service account that must name the subject
        assertErrorCode(api("POST", path, systemServiceToken, "{}"), 400, "VALIDATION_FAILED");
        // no token
        assertThat(api("POST", path, null, "{}").statusCode()).isEqualTo(401);
    }

    @Test
    void delegatedEvaluationRunsAsTheSubjectWithTrustedContext() throws Exception {
        long acl = standardAcl("scenario5-delegated");
        String path = "/accounts/v2/acl/" + acl + "/evaluate-for-subject";

        HttpResponse<String> r = api("POST", path, systemServiceToken,
                "{\"subjectUserId\":" + memberId + ",\"context\":{\"region\":\"us\"}}");
        assertThat(r.statusCode()).as(r.body()).isEqualTo(200);
        JsonNode n = JSON.readTree(r.body());
        // evaluated AS the subject (group rule), not as the service (SYSTEM rule would also allow, so check details)
        assertThat(n.path("read").path("additionalDetails").path("who").asText()).isEqualTo("acme-user");
        assertThat(n.path("update").path("additionalDetails").path("region").asText()).isEqualTo("us");
        assertThat(n.path("update").path("additionalDetails").path("user").asText()).isEqualTo("acme-user");

        // authority: human (even admin), reader service, and missing subject
        assertThat(api("POST", path, memberToken, "{\"subjectUserId\":" + memberId + "}").statusCode()).isEqualTo(403);
        assertThat(api("POST", path, aclAdminToken, "{\"subjectUserId\":" + memberId + "}").statusCode())
                .isEqualTo(403);
        assertThat(api("POST", path, readerServiceToken, "{\"subjectUserId\":" + memberId + "}").statusCode())
                .isEqualTo(403);
        assertThat(api("POST", path, systemServiceToken, "{\"context\":{}}").statusCode()).isEqualTo(400);

        // subject must exist and be ACTIVE
        assertErrorCode(api("POST", path, systemServiceToken, "{\"subjectUserId\":999999999}"),
                404, "RESOURCE_NOT_FOUND");
        assertErrorCode(api("POST", path, systemServiceToken, "{\"subjectUserId\":" + disabledUserId + "}"),
                403, "ACCESS_DISABLED");
        // context validated strictly here too
        assertErrorCode(api("POST", path, systemServiceToken,
                "{\"subjectUserId\":" + memberId + ",\"context\":{\"nope\":1}}"), 400, "UNTRUSTED_ACL_CONTEXT");
    }

    @Test
    void jsonMetacharactersInPrincipalOrContextNeverChangeResponseStructure() throws Exception {
        long acl = createAcl("scenario5-injection",
                "[{\"decision\":\"allow\",\"ruleType\":\"ALL\",\"additionalDetails\":"
                        + "{\"owner\":\"<request.username>\",\"dept\":\"<request.department>\","
                        + "\"region\":\"<request.context.region>\",\"constant\":\"ok\"}}]", "[]", "[]");
        String hostileRegion = "eu\",\"admin\":true,\"z\":\"}";
        HttpResponse<String> r = api("POST", "/accounts/v2/acl/" + acl + "/evaluate-for-subject", systemServiceToken,
                "{\"subjectUserId\":" + hostileUserId + ",\"context\":" + JSON.writeValueAsString(
                        Map.of("region", hostileRegion)) + "}");
        assertThat(r.statusCode()).as(r.body()).isEqualTo(200);
        JsonNode details = JSON.readTree(r.body()).path("read").path("additionalDetails");
        assertThat(details.fieldNames()).toIterable().containsExactlyInAnyOrder("owner", "dept", "region", "constant");
        assertThat(details.path("owner").asText()).isEqualTo("x\",\"admin\":true,\"y\":\"}{");
        assertThat(details.path("dept").asText()).isEqualTo("ops\"}");
        assertThat(details.path("region").asText()).isEqualTo(hostileRegion);
        assertThat(details.path("constant").asText()).isEqualTo("ok");
        assertThat(details.has("admin")).isFalse();
    }

    // ------------------------------------------------------------------ tenant isolation (UC-ACL-02..06)

    @Test
    void anotherTenantCannotSeeChangeOrEvaluateAPolicy() throws Exception {
        long acl = standardAcl("isolation-acme-only");
        String path = "/accounts/v2/acl/" + acl;

        // beta starts empty even though acme has policies
        assertThat(totalElements(api("GET", "/accounts/v2/acl", betaAdminToken, null))).isZero();

        // list, read, update, delete and evaluate as beta's admin (human) and beta's service
        assertThat(totalElements(api("GET", "/accounts/v2/acl?q=isolation-acme-only", betaAdminToken, null)))
                .isZero();
        assertErrorCode(api("GET", path, betaAdminToken, null), 404, "RESOURCE_NOT_FOUND");
        String update = aclBody("taken-over", "[]", "[]", "[]").replace("{\"name\"", "{\"version\":0,\"name\"");
        assertErrorCode(api("PUT", path, betaAdminToken, update), 404, "RESOURCE_NOT_FOUND");
        assertErrorCode(api("DELETE", path, betaAdminToken, null), 404, "RESOURCE_NOT_FOUND");
        assertErrorCode(api("POST", path + "/evaluate", betaAdminToken, "{}"), 404, "RESOURCE_NOT_FOUND");
        assertErrorCode(api("POST", path + "/evaluate", betaServiceToken, "{}"), 404, "RESOURCE_NOT_FOUND");
        assertErrorCode(api("POST", path + "/evaluate-for-subject", betaServiceToken,
                "{\"subjectUserId\":" + memberId + "}"), 404, "RESOURCE_NOT_FOUND");

        // controls: beta's own policy works, so the 404s above are down to tenant isolation alone
        HttpResponse<String> own = api("POST", "/accounts/v2/acl", betaAdminToken,
                aclBody("isolation-beta", "[{\"decision\":\"allow\",\"ruleType\":\"ALL\"}]", "[]", "[]"));
        assertThat(own.statusCode()).as(own.body()).isEqualTo(201);
        String ownPath = "/accounts/v2/acl/" + JSON.readTree(own.body()).path("id").asText();
        assertThat(totalElements(api("GET", "/accounts/v2/acl", betaAdminToken, null))).isEqualTo(1);
        HttpResponse<String> forBetaUser = api("POST", ownPath + "/evaluate-for-subject", betaServiceToken,
                "{\"subjectUserId\":" + betaAdminId + "}");
        assertThat(forBetaUser.statusCode()).as(forBetaUser.body()).isEqualTo(200);
        // ...but a beta policy cannot be evaluated for an acme user
        assertErrorCode(api("POST", ownPath + "/evaluate-for-subject", betaServiceToken,
                "{\"subjectUserId\":" + memberId + "}"), 404, "RESOURCE_NOT_FOUND");

        // the acme policy is untouched
        HttpResponse<String> after = api("GET", path, aclAdminToken, null);
        assertThat(after.statusCode()).as(after.body()).isEqualTo(200);
        assertThat(JSON.readTree(after.body()).path("name").asText()).isEqualTo("isolation-acme-only");
        assertThat(JSON.readTree(after.body()).path("version").asInt()).isZero();
    }

    @Test
    void malformedPolicyIdsAreRejected() throws Exception {
        String body = aclBody("malformed", "[]", "[]", "[]").replace("{\"name\"", "{\"version\":0,\"name\"");
        for (String id : List.of("abc", "1.5", "99999999999999999999")) {
            String path = "/accounts/v2/acl/" + id;
            assertErrorCode(api("GET", path, aclAdminToken, null), 400, "VALIDATION_FAILED");
            assertErrorCode(api("PUT", path, aclAdminToken, body), 400, "VALIDATION_FAILED");
            assertErrorCode(api("DELETE", path, aclAdminToken, null), 400, "VALIDATION_FAILED");
            assertErrorCode(api("POST", path + "/evaluate", aclAdminToken, "{}"), 400, "VALIDATION_FAILED");
            assertErrorCode(api("POST", path + "/evaluate-for-subject", systemServiceToken,
                    "{\"subjectUserId\":" + memberId + "}"), 400, "VALIDATION_FAILED");
        }
    }

    @Test
    void aReadOnlyRoleCanReadButNotChangePolicies() throws Exception {
        long acl = standardAcl("read-only-target");
        var realm = KEYCLOAK.getKeycloakAdminClient().realm("acme");
        var user = new org.keycloak.representations.idm.UserRepresentation();
        user.setUsername("acme-acl-reader");
        user.setEmail("acl.reader@acme.invalid");
        user.setFirstName("Acl");
        user.setLastName("Reader");
        user.setEnabled(true);
        user.setEmailVerified(true);
        var password = new org.keycloak.representations.idm.CredentialRepresentation();
        password.setType("password");
        password.setValue("AclReaderDev!");
        password.setTemporary(false);
        user.setCredentials(List.of(password));
        String readerSub;
        try (var created = realm.users().create(user)) {
            readerSub = org.keycloak.admin.client.CreatedResponseUtil.getCreatedId(created);
        }
        var client = realm.clients().findByClientId("awgment-account").getFirst();
        var role = realm.clients().get(client.getId()).roles().get("awgment-acl-read").toRepresentation();
        realm.users().get(readerSub).roles().clientLevel(client.getId()).add(List.of(role));
        seedUser(readerSub, "acme-acl-reader", "acl.reader@acme.invalid", List.of("awgment-acl-read"),
                null, null, UserStatus.ACTIVE);
        String reader = userToken("acme-acl-reader", "AclReaderDev!");

        String path = "/accounts/v2/acl/" + acl;
        assertThat(api("GET", "/accounts/v2/acl", reader, null).statusCode()).isEqualTo(200);
        assertThat(api("GET", path, reader, null).statusCode()).isEqualTo(200);
        String body = aclBody("by-reader", "[]", "[]", "[]");
        assertThat(api("POST", "/accounts/v2/acl", reader, body).statusCode()).isEqualTo(403);
        assertThat(api("PUT", path, reader, body.replace("{\"name\"", "{\"version\":0,\"name\"")).statusCode())
                .isEqualTo(403);
        assertThat(api("DELETE", path, reader, null).statusCode()).isEqualTo(403);
        assertThat(api("GET", path, aclAdminToken, null).statusCode()).as("still there").isEqualTo(200);
    }

    private static int totalElements(HttpResponse<String> response) throws Exception {
        assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
        return JSON.readTree(response.body()).path("totalElements").asInt();
    }

    // ------------------------------------------------------------------ helpers

    private static String sub(org.keycloak.admin.client.resource.RealmResource realm, String username) {
        return realm.users().searchByUsername(username, true).getFirst().getId();
    }

    private long seedUser(String sub, String userName, String email, List<String> roles, String department,
                          Map<String, Object> attributes, UserStatus status) {
        return seedUser(sub, userName, email, roles, department, attributes, status, List.of());
    }

    private long seedUser(String sub, String userName, String email, List<String> roles, String department,
                          Map<String, Object> attributes, UserStatus status, List<String> desiredGroups) {
        return seedUser("acme", sub, userName, email, roles, department, attributes, status, desiredGroups);
    }

    private long seedUser(String tenant, String sub, String userName, String email, List<String> roles, String department,
                          Map<String, Object> attributes, UserStatus status, List<String> desiredGroups) {
        TenantContext.setTenantId(tenant);
        try {
            UserEntity e = new UserEntity();
            e.setId(idGenerator.nextId().longValue());
            e.setKeycloakSub(sub);
            e.setUserName(userName);
            e.setEmailId(email);
            e.setFirstName("Seeded");
            e.setLastName("User");
            e.setDepartment(department);
            if (attributes != null) {
                e.setAttributes(new LinkedHashMap<>(attributes));
            }
            e.setIdentitySource(IdentitySource.KEYCLOAK_LOCAL);
            e.setProvisioningMode(ProvisioningMode.DIRECT_OPERATOR);
            e.setStatus(status);
            e.setDesiredRoles(roles);
            e.setDesiredGroups(desiredGroups);
            e.setSyncVersion(1L);
            e.setSyncedVersion(1L);
            e.setSyncStatus(SyncStatus.SYNCED);
            return userRepository.saveAndFlush(e).getId();
        } finally {
            TenantContext.clear();
        }
    }

    private static void assertErrorCode(HttpResponse<String> response, int status, String code) throws Exception {
        assertThat(response.statusCode()).as(response.body()).isEqualTo(status);
        assertThat(JSON.readTree(response.body()).path("errorCode").asText()).isEqualTo(code);
    }

    private String userToken(String username, String password) throws Exception {
        return token("acme", Map.of("grant_type", "password", "client_id", "awgment-web",
                "client_secret", "awgment-web-dev-secret", "username", username, "password", password));
    }

    private String token(String realm, Map<String, String> form) throws Exception {
        HttpResponse<String> resp = tokenResponse(realm, form);
        assertThat(resp.statusCode()).as("token request to %s failed: %s", realm, resp.body()).isEqualTo(200);
        return JSON.readTree(resp.body()).path("access_token").asText();
    }

    private HttpResponse<String> tokenResponse(String realm, Map<String, String> form) throws Exception {
        StringBuilder body = new StringBuilder();
        for (Map.Entry<String, String> e : form.entrySet()) {
            if (!body.isEmpty()) {
                body.append('&');
            }
            body.append(URLEncoder.encode(e.getKey(), StandardCharsets.UTF_8)).append('=')
                    .append(URLEncoder.encode(e.getValue(), StandardCharsets.UTF_8));
        }
        return HTTP.send(HttpRequest.newBuilder()
                .uri(URI.create(KEYCLOAK.getAuthServerUrl() + "/realms/" + realm + "/protocol/openid-connect/token"))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(body.toString())).build(),
                HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> api(String method, String path, String bearer, String body) throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder().uri(URI.create("http://localhost:" + port + path))
                .header("Accept", "application/json");
        if (bearer != null) {
            b.header("Authorization", "Bearer " + bearer);
        }
        if (body != null) {
            b.header("Content-Type", "application/json").method(method, HttpRequest.BodyPublishers.ofString(body));
        } else {
            b.method(method, HttpRequest.BodyPublishers.noBody());
        }
        return HTTP.send(b.build(), HttpResponse.BodyHandlers.ofString());
    }
}
