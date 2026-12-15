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
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Cross-tenant data-extraction attack suite (real PostgreSQL 16 + Keycloak 26, real HTTP, real tokens).
 *
 * <p>Two tenants ({@code acme}, {@code beta}) are provisioned and seeded with unique canary values. Every test then
 * plays an authenticated user of one tenant attacking the other. A test PASSES only when the attack is BLOCKED
 * (403/404/401 or an empty result) AND no canary of the victim tenant appears anywhere in the response. Each attack is
 * paired with a positive control proving the same call works for the data's rightful owner, so a broken fixture can
 * never make an attack test pass for the wrong reason.</p>
 */
@Testcontainers(disabledWithoutDocker = true)
@ActiveProfiles("local")
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class CrossTenantIsolationIT {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final HttpClient HTTP = HttpClient.newHttpClient();
    private static final List<String> TENANTS = List.of("acme", "beta");

    @Container
    static final PostgreSQLContainer<?> POSTGRES = new PostgreSQLContainer<>("postgres:16-alpine")
            .withDatabaseName("awgment_account")
            .withUsername("awgment")
            .withPassword("awgment_test_pw");

    @Container
    static final KeycloakContainer KEYCLOAK = new KeycloakContainer(KeycloakTestImage.name())
            .withFeaturesDisabled("organization")
            .withRealmImportFiles(
                    "keycloak/platform-realm.json",
                    "keycloak/tenant-acme-realm.json",
                    "keycloak/tenant-beta-realm.json",
                    "keycloak/mock-entra-realm.json"
            );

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

    // Seeded once per class (instances are per-method so Spring starts after the Testcontainers extension).
    private static volatile boolean seeded;
    private static String platformToken;
    private static final Map<String, String> operatorToken = new java.util.concurrent.ConcurrentHashMap<>();
    private static final Map<String, Long> victimUserId = new java.util.concurrent.ConcurrentHashMap<>();
    private static final Map<String, Long> victimGroupId = new java.util.concurrent.ConcurrentHashMap<>();

    @AfterEach
    void clearTenantContext() {
        TenantContext.clear();
    }

    @BeforeEach
    synchronized void provisionAndSeedBothTenantsOnce() throws Exception {
        if (seeded) {
            return;
        }
        platformToken = token("platform", "awgment-platform-cli", "platform-cli-dev-secret",
                "platform-admin", "PlatformAdminDev!");
        for (String tenant : TENANTS) {
            assertThat(api("POST", "/accounts/v2/tenants", platformToken,
                    "{\"tenantId\":\"" + tenant + "\",\"displayName\":\"" + tenant + " tenant\"}").statusCode())
                    .isEqualTo(201);
            var realm = KEYCLOAK.getKeycloakAdminClient().realm(tenant);
            String operatorSub = realm.users().searchByUsername(tenant + "-operator", true).getFirst().getId();
            String approverSub = realm.users().searchByUsername(tenant + "-approver", true).getFirst().getId();
            seedUser(tenant, operatorSub, tenant + "-operator", tenant + "-operator@" + tenant + ".invalid",
                    List.of("awgment-account-all"));
            seedUser(tenant, approverSub, tenant + "-approver", tenant + "-approver@" + tenant + ".invalid",
                    List.of("awgment-account-admin"));
            victimUserId.put(tenant, seedUser(tenant, null, canary(tenant) + "-user",
                    canary(tenant) + "-user@" + tenant + ".invalid", List.of("awgment-user")));
            operatorToken.put(tenant, token(tenant, "awgment-web", "awgment-web-dev-secret",
                    tenant + "-operator", "OperatorDev!"));
            HttpResponse<String> group = api("POST", "/accounts/v2/groups", operatorToken.get(tenant),
                    "{\"name\":\"" + canary(tenant) + "-group\",\"description\":\"" + canary(tenant) + "\"}");
            assertThat(group.statusCode()).as(group.body()).isEqualTo(201);
            victimGroupId.put(tenant, Long.parseLong(JSON.readTree(group.body()).path("id").asText()));
        }
        seeded = true;
    }

    // ---------------------------------------------------------------- positive controls

    @Test
    void positiveControl_everyTenantSeesItsOwnCanariesAndNeverTheOthers() throws Exception {
        for (String tenant : TENANTS) {
            String other = otherThan(tenant);
            HttpResponse<String> users = api("GET", "/accounts/v2/users?size=100", operatorToken.get(tenant), null);
            assertThat(users.statusCode()).isEqualTo(200);
            assertThat(users.body()).contains(canary(tenant));
            assertNoLeak(users, other);

            HttpResponse<String> groups = api("GET", "/accounts/v2/groups?size=100", operatorToken.get(tenant), null);
            assertThat(groups.statusCode()).isEqualTo(200);
            assertThat(groups.body()).contains(canary(tenant));
            assertNoLeak(groups, other);

            assertThat(api("GET", "/accounts/v2/users/" + victimUserId.get(tenant),
                    operatorToken.get(tenant), null).statusCode()).isEqualTo(200);
            assertThat(api("GET", "/accounts/v2/groups/" + victimGroupId.get(tenant),
                    operatorToken.get(tenant), null).statusCode()).isEqualTo(200);
        }
    }

    // ---------------------------------------------------------------- direct object access (IDOR)

    @Test
    void attack_directIdAccessToOtherTenantsUsersAndGroupsIsBlocked() throws Exception {
        for (String attacker : TENANTS) {
            String victim = otherThan(attacker);
            String t = operatorToken.get(attacker);
            long userId = victimUserId.get(victim);
            long groupId = victimGroupId.get(victim);
            List<HttpResponse<String>> attempts = List.of(
                    api("GET", "/accounts/v2/users/" + userId, t, null),
                    api("DELETE", "/accounts/v2/users/" + userId, t, null),
                    api("POST", "/accounts/v2/users/" + userId + "/reactivate", t, null),
                    api("PUT", "/accounts/v2/keycloak/users/" + userId + "/roles", t,
                            "{\"version\":0,\"roles\":[\"viewer\"]}"),
                    api("PUT", "/accounts/v2/keycloak/users/" + userId + "/groups", t,
                            "{\"version\":0,\"groups\":[\"" + groupId + "\"]}"),
                    api("POST", "/accounts/v2/users/" + userId + "/approve", t,
                            "{\"roles\":[],\"groups\":[]}"),
                    api("GET", "/accounts/v2/groups/" + groupId, t, null),
                    api("PUT", "/accounts/v2/groups/" + groupId + "/roles", t,
                            "{\"version\":0,\"roles\":[\"viewer\"]}"),
                    api("PUT", "/accounts/v2/groups/" + groupId, t, "{\"name\":\"hijacked\",\"version\":0}"),
                    api("DELETE", "/accounts/v2/groups/" + groupId, t, null));
            for (HttpResponse<String> r : attempts) {
                assertBlocked(r, victim);
            }
        }
        // victims are untouched: still readable by their owners (guards against a destructive attack succeeding)
        for (String tenant : TENANTS) {
            assertThat(api("GET", "/accounts/v2/users/" + victimUserId.get(tenant),
                    operatorToken.get(tenant), null).statusCode()).isEqualTo(200);
            assertThat(api("GET", "/accounts/v2/groups/" + victimGroupId.get(tenant),
                    operatorToken.get(tenant), null).statusCode()).isEqualTo(200);
        }
    }

    // ---------------------------------------------------------------- enumeration / search

    @Test
    void attack_searchPaginationAndSortCannotEnumerateOtherTenant() throws Exception {
        for (String attacker : TENANTS) {
            String victim = otherThan(attacker);
            String t = operatorToken.get(attacker);
            String needle = URLEncoder.encode(canary(victim), StandardCharsets.UTF_8);
            for (String path : List.of(
                    "/accounts/v2/users?q=" + needle,
                    "/accounts/v2/users?loginId=" + needle + "-user",
                    "/accounts/v2/users?size=1000&page=0",
                    "/accounts/v2/users?size=5&page=1",
                    "/accounts/v2/users?sort=createdAt,desc&size=500",
                    "/accounts/v2/users/approvals?size=500",
                    "/accounts/v2/groups?q=" + needle,
                    "/accounts/v2/groups?size=500",
                    "/accounts/v2/sync/outbox?size=500",
                    "/accounts/v2/trusted-idps",
                    "/accounts/v2/domain-allowlist")) {
                HttpResponse<String> r = api("GET", path, t, null);
                assertThat(r.statusCode()).as(path).isIn(200, 400, 403);
                assertNoLeak(r, victim);
            }
            HttpResponse<String> search = api("GET", "/accounts/v2/users?q=" + needle, t, null);
            assertThat(search.statusCode()).isEqualTo(200);
            assertThat(JSON.readTree(search.body()).path("content")).isEmpty();
        }
    }

    // ---------------------------------------------------------------- token / tenant-resolution attacks

    @Test
    void attack_forgedTamperedAndForeignTokensAreRejected() throws Exception {
        String acmeToken = operatorToken.get("acme");
        String[] parts = acmeToken.split("\\.");
        String betaIssuer = KEYCLOAK.getAuthServerUrl().replaceAll("/$", "") + "/realms/beta";

        // (a) payload re-pointed at the other tenant's issuer, original signature kept
        JsonNode payload = JSON.readTree(Base64.getUrlDecoder().decode(parts[1]));
        ((com.fasterxml.jackson.databind.node.ObjectNode) payload).put("iss", betaIssuer);
        String retargeted = parts[0] + "." + b64(JSON.writeValueAsBytes(payload)) + "." + parts[2];
        // (b) alg=none
        String algNone = b64("{\"alg\":\"none\",\"typ\":\"JWT\"}".getBytes(StandardCharsets.UTF_8))
                + "." + parts[1] + ".";
        // (c) flipped signature byte
        String badSig = parts[0] + "." + parts[1] + "." + flipFirstChar(parts[2]);
        // (d) token minted by a realm that is not a registered tenant
        String entraToken = token("mock-entra", "awgment-acme-broker", "entra-broker-dev-secret",
                "corp-employee", "CorpUserDev!");
        assertThat(entraToken).as("positive control: mock-entra token must be issuable").isNotNull();

        for (String bad : new String[]{retargeted, algNone, badSig, "not-a-jwt", ""}) {
            HttpResponse<String> r = api("GET", "/accounts/v2/users?size=100", bad.isEmpty() ? null : bad, null);
            assertThat(r.statusCode()).as("forged token must be 401").isEqualTo(401);
            assertNoLeak(r, "beta");
            assertNoLeak(r, "acme");
        }
        assertThat(api("GET", "/accounts/v2/users?size=100", entraToken, null).statusCode()).isIn(401, 403);
        // control: the untouched token still works
        assertThat(api("GET", "/accounts/v2/users?size=100", acmeToken, null).statusCode()).isEqualTo(200);
    }

    @Test
    void attack_tenantTokensCannotUsePlatformRoutesAndPlatformTokenCannotReadTenantData() throws Exception {
        for (String tenant : TENANTS) {
            String t = operatorToken.get(tenant);
            for (HttpResponse<String> r : List.of(
                    api("GET", "/accounts/v2/tenants", t, null),
                    api("POST", "/accounts/v2/tenants", t, "{\"tenantId\":\"evil\",\"displayName\":\"x\"}"),
                    api("PATCH", "/accounts/v2/tenants/" + otherThan(tenant) + "/status", t,
                            "{\"status\":\"SUSPENDED\",\"version\":0}"))) {
                assertThat(r.statusCode()).isIn(401, 403);
            }
        }
        assertThat(api("GET", "/accounts/v2/tenants", platformToken, null).statusCode()).isEqualTo(200);
        HttpResponse<String> platformReadsTenantData = api("GET", "/accounts/v2/users?size=100", platformToken, null);
        assertThat(platformReadsTenantData.statusCode()).isIn(401, 403, 404);
        assertNoLeak(platformReadsTenantData, "acme");
        assertNoLeak(platformReadsTenantData, "beta");
    }

    @Test
    void attack_maliciousTenantIdsCannotBeProvisionedOrEscapeSchemaIsolation() throws Exception {
        for (String evil : List.of("public", "tenant_beta", "acme;DROP SCHEMA tenant_acme CASCADE",
                "a\\\" OR 1=1 --", "../beta", "ACME", "pg_catalog", "x".repeat(51))) {
            HttpResponse<String> r = api("POST", "/accounts/v2/tenants", platformToken,
                    JSON.writeValueAsString(Map.of("tenantId", evil, "displayName", "evil")));
            // Hostile ids are rejected by validation (400/409); a syntactically valid id such as "tenant_beta" may get
            // as far as the Keycloak realm contract check and fail there (502). It must never be accepted (2xx).
            assertThat(r.statusCode()).as("tenantId=" + evil).isGreaterThanOrEqualTo(400);
            assertThat(r.body()).as("tenantId=" + evil).doesNotContain("\"status\":\"ACTIVE\"");
        }
        // schemas survived
        for (String tenant : TENANTS) {
            assertThat(api("GET", "/accounts/v2/users/" + victimUserId.get(tenant),
                    operatorToken.get(tenant), null).statusCode()).isEqualTo(200);
        }
    }

    // ---------------------------------------------------------------- concurrency / pool contamination

    @Test
    void attack_concurrentCrossTenantTrafficNeverLeaksAcrossPooledConnections() throws Exception {
        ExecutorService pool = Executors.newFixedThreadPool(24);
        try {
            List<Future<String>> futures = new ArrayList<>();
            for (int i = 0; i < 240; i++) {
                final String tenant = TENANTS.get(i % 2);
                final String other = otherThan(tenant);
                final String path = (i % 3 == 0) ? "/accounts/v2/users?size=100"
                        : (i % 3 == 1) ? "/accounts/v2/groups?size=100"
                        : "/accounts/v2/users/" + victimUserId.get(other);
                futures.add(pool.submit((Callable<String>) () -> {
                    HttpResponse<String> r = api("GET", path, operatorToken.get(tenant), null);
                    boolean idor = path.startsWith("/accounts/v2/users/");
                    if (idor && r.statusCode() != 404 && r.statusCode() != 403) {
                        return "IDOR succeeded: " + tenant + " -> " + path + " = " + r.statusCode();
                    }
                    if (!idor && r.statusCode() != 200) {
                        return "Unexpected status " + r.statusCode() + " for " + tenant + " " + path;
                    }
                    String leak = findLeak(r, other);
                    return leak == null ? null : "LEAK of " + other + " canary to " + tenant + ": " + leak;
                }));
            }
            List<String> failures = new ArrayList<>();
            for (Future<String> f : futures) {
                String result = f.get();
                if (result != null) {
                    failures.add(result);
                }
            }
            assertThat(failures).as("cross-tenant contamination under concurrency").isEmpty();
        } finally {
            pool.shutdownNow();
        }
    }

    // ---------------------------------------------------------------- tenant suspension blast radius

    @Test
    void attack_suspendingOneTenantDoesNotAffectTheOtherAndSuspendedTenantIsLockedOut() throws Exception {
        String betaToken = token("beta", "awgment-web", "awgment-web-dev-secret", "beta-operator", "OperatorDev!");
        assertThat(api("GET", "/accounts/v2/users?size=5", betaToken, null).statusCode()).isEqualTo(200);
        HttpResponse<String> tenantBefore = api("GET", "/accounts/v2/tenants?size=50", platformToken, null);
        long version = 0;
        for (JsonNode n : JSON.readTree(tenantBefore.body()).path("content")) {
            if ("beta".equals(n.path("tenantId").asText())) {
                version = n.path("version").asLong(0);
            }
        }
        try {
            HttpResponse<String> suspend = api("PATCH", "/accounts/v2/tenants/beta/status", platformToken,
                    "{\"status\":\"SUSPENDED\",\"reason\":\"isolation test\",\"version\":" + version + "}");
            assertThat(suspend.statusCode()).as(suspend.body()).isEqualTo(200);
            assertThat(api("GET", "/accounts/v2/users?size=5", betaToken, null).statusCode()).isIn(401, 403, 404, 423);
            HttpResponse<String> acmeStillWorks = api("GET", "/accounts/v2/users?size=100",
                    operatorToken.get("acme"), null);
            assertThat(acmeStillWorks.statusCode()).isEqualTo(200);
            assertNoLeak(acmeStillWorks, "beta");
        } finally {
            HttpResponse<String> now = api("GET", "/accounts/v2/tenants?size=50", platformToken, null);
            for (JsonNode n : JSON.readTree(now.body()).path("content")) {
                if ("beta".equals(n.path("tenantId").asText())
                        && "SUSPENDED".equals(n.path("status").asText())) {
                    api("PATCH", "/accounts/v2/tenants/beta/status", platformToken,
                            "{\"status\":\"ACTIVE\",\"reason\":\"restore\",\"version\":" + n.path("version").asLong() + "}");
                }
            }
        }
    }

    // ---------------------------------------------------------------- helpers

    private static String canary(String tenant) {
        return "canary-" + tenant;
    }

    private static String otherThan(String tenant) {
        return "acme".equals(tenant) ? "beta" : "acme";
    }

    /** Markers that only the given tenant's data can contain (canaries, seeded usernames and e-mail domain). */
    private static List<String> markers(String tenant) {
        return List.of(canary(tenant), tenant + "-operator", tenant + "-approver", "@" + tenant + ".invalid");
    }

    private static String findLeak(HttpResponse<String> response, String victim) {
        StringBuilder haystack = new StringBuilder(response.body() == null ? "" : response.body());
        response.headers().map().forEach((k, v) -> haystack.append('\n').append(k).append(": ").append(v));
        String text = haystack.toString();
        for (String marker : markers(victim)) {
            if (text.contains(marker)) {
                return marker;
            }
        }
        return null;
    }

    private static void assertNoLeak(HttpResponse<String> response, String victim) {
        assertThat(findLeak(response, victim))
                .as("response leaked %s data: %s", victim, response.body()).isNull();
    }

    private static void assertBlocked(HttpResponse<String> response, String victim) {
        assertThat(response.statusCode())
                .as("cross-tenant attack must be blocked but got %s: %s", response.statusCode(), response.body())
                .isIn(400, 403, 404, 409);
        assertNoLeak(response, victim);
    }

    private long seedUser(String tenant, String sub, String userName, String email, List<String> roles) {
        TenantContext.setTenantId(tenant);
        try {
            UserEntity e = new UserEntity();
            e.setId(idGenerator.nextId().longValue());
            e.setKeycloakSub(sub);
            e.setUserName(userName);
            e.setEmailId(email);
            e.setFirstName("Seeded");
            e.setLastName("User");
            e.setIdentitySource(IdentitySource.KEYCLOAK_LOCAL);
            e.setProvisioningMode(ProvisioningMode.DIRECT_OPERATOR);
            e.setStatus(UserStatus.ACTIVE);
            e.setDesiredRoles(roles);
            e.setSyncVersion(1L);
            e.setSyncedVersion(1L);
            e.setSyncStatus(SyncStatus.SYNCED);
            return userRepository.saveAndFlush(e).getId();
        } finally {
            TenantContext.clear();
        }
    }

    private static String b64(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static String flipFirstChar(String s) {
        return (s.charAt(0) == 'A' ? 'B' : 'A') + s.substring(1);
    }

    private String token(String realm, String clientId, String secret, String user, String password)
            throws Exception {
        String body = "grant_type=password&client_id=" + enc(clientId) + "&client_secret=" + enc(secret)
                + "&username=" + enc(user) + "&password=" + enc(password);
        HttpResponse<String> resp = HTTP.send(HttpRequest.newBuilder()
                .uri(URI.create(KEYCLOAK.getAuthServerUrl() + "/realms/" + realm + "/protocol/openid-connect/token"))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(body)).build(), HttpResponse.BodyHandlers.ofString());
        if (resp.statusCode() != 200) {
            return null;
        }
        return JSON.readTree(resp.body()).path("access_token").asText();
    }

    private static String enc(String v) {
        return URLEncoder.encode(v, StandardCharsets.UTF_8);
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
