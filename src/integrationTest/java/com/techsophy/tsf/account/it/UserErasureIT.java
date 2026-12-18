package com.techsophy.tsf.account.it;

import com.techsophy.tsf.account.KeycloakTestImage;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.techsophy.idgenerator.IdGeneratorImpl;
import com.techsophy.tsf.account.erasure.UserErasureRequestEntity;
import com.techsophy.tsf.account.erasure.UserErasureRequestRepository;
import com.techsophy.tsf.account.erasure.UserErasureWorker;
import com.techsophy.tsf.account.multitenancy.TenantContext;
import com.techsophy.tsf.account.outbox.KeycloakOutboxRepository;
import com.techsophy.tsf.account.outbox.OutboxAggregateType;
import com.techsophy.tsf.account.outbox.OutboxJobType;
import com.techsophy.tsf.account.outbox.OutboxStatus;
import com.techsophy.tsf.account.outbox.OutboxService;
import com.techsophy.tsf.account.user.IdentitySource;
import com.techsophy.tsf.account.user.ProvisioningMode;
import com.techsophy.tsf.account.user.SyncStatus;
import com.techsophy.tsf.account.user.UserEntity;
import com.techsophy.tsf.account.user.UserRepository;
import com.techsophy.tsf.account.user.UserStatus;
import dasniko.testcontainers.keycloak.KeycloakContainer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestMethodOrder;
import org.keycloak.representations.idm.UserRepresentation;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.boot.test.web.server.LocalServerPort;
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
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * End-to-end Right-to-erasure Testcontainers IT against real PostgreSQL 16 + Keycloak 26.8.3
 * verifying the admin-only erasure API, its cooling-off period, and that the personal data is gone from both
 * PostgreSQL and Keycloak afterwards.
 */
@Testcontainers(disabledWithoutDocker = true)
@ActiveProfiles("local")
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
class UserErasureIT {

    private static final ObjectMapper OBJECT_MAPPER = new ObjectMapper();
    private static final HttpClient HTTP_CLIENT = HttpClient.newHttpClient();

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
                    "keycloak/acme-realm.json",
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
        registry.add("awgment.erasure.worker-enabled", () -> "false");
        registry.add("awgment.erasure.cooling-off", () -> "P30D");
        registry.add("awgment.outbox.action-email-delivery-enabled", () -> "false");

        registry.add("awgment.security.keycloak-base-url", KEYCLOAK::getAuthServerUrl);
        registry.add("awgment.security.platform-realm", () -> "platform");
        registry.add("awgment.security.expected-audience", () -> "awgment-account");
        registry.add("awgment.security.trusted-client-id", () -> "awgment-account");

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
    private UserErasureRequestRepository erasureRequests;

    @Autowired
    private UserErasureWorker erasureWorker;

    @Autowired
    private KeycloakOutboxRepository outboxRepository;

    @Autowired
    private OutboxService outboxService;

    @Autowired
    private IdGeneratorImpl idGenerator;

    @AfterEach
    void cleanContext() {
        TenantContext.clear();
    }

    @Test
    @Order(1)
    void adminErasesAUserAfterTheCoolingOffAndNoPersonalDataSurvives() throws Exception {
        String platformToken = fetchToken("platform", Map.of(
                "grant_type", "password",
                "client_id", "awgment-platform-cli",
                "client_secret", "platform-cli-dev-secret",
                "username", "platform-admin",
                "password", "PlatformAdminDev!"
        ));
        assertThat(sendApi("POST", "/accounts/v2/tenants", platformToken,
                "{\"tenantId\":\"acme\",\"displayName\":\"Acme Corporation\"}").statusCode()).isEqualTo(201);

        String operatorToken = fetchToken("acme", Map.of(
                "grant_type", "password", "client_id", "awgment-web", "client_secret", "awgment-web-dev-secret",
                "username", "acme-operator", "password", "OperatorDev!"));
        String approverToken = fetchToken("acme", Map.of(
                "grant_type", "password", "client_id", "awgment-web", "client_secret", "awgment-web-dev-secret",
                "username", "acme-approver", "password", "ApproverDev!"));

        var kcAdmin = KEYCLOAK.getKeycloakAdminClient();
        String opSub = kcAdmin.realm("acme").users().searchByUsername("acme-operator", true).getFirst().getId();
        String appSub = kcAdmin.realm("acme").users().searchByUsername("acme-approver", true).getFirst().getId();
        seedExistingUserInTenant("acme", opSub, "acme-operator", "op" + "@" + "acme.invalid",
                List.of("awgment-account-all"));
        long approverId = seedExistingUserInTenant("acme", appSub, "acme-approver", "app" + "@" + "acme.invalid",
                List.of("awgment-account-admin"));

        // A user with personal data, synced to the real Keycloak
        String email = "bob.erase" + "@" + "acme.invalid";
        String createBody = "{\"userName\":\"bob.erase\",\"emailId\":\"" + email + "\","
                + "\"firstName\":\"Bob\",\"lastName\":\"Erase\",\"department\":\"Finance\","
                + "\"mobileNumber\":\"+1-555-0199\",\"locale\":\"en\",\"roles\":[\"awgment-user\"]}";
        HttpResponse<String> created = sendApi("POST", "/accounts/v2/users", operatorToken, createBody);
        assertThat(created.statusCode()).isEqualTo(201);
        long bobId = OBJECT_MAPPER.readTree(created.body()).path("id").asLong();
        outboxService.dispatchPendingBatch("acme", 5);
        String bobSub = loadUserInTenant("acme", bobId).getKeycloakSub();
        assertThat(bobSub).isNotBlank();
        assertThat(kcAdmin.realm("acme").users().searchByUsername("bob.erase", true)).hasSize(1);

        String erasure = "/accounts/v2/users/" + bobId + "/erasure";

        // 1. Admin only: an operator without the admin authority is refused, and nothing changes
        assertThat(sendApi("POST", erasure, operatorToken, null).statusCode()).isEqualTo(403);
        assertThat(sendApi("GET", erasure, operatorToken, null).statusCode()).isEqualTo(403);
        assertThat(loadUserInTenant("acme", bobId).getStatus()).isEqualTo(UserStatus.ACTIVE);

        // 2. An admin cannot erase themselves
        assertThat(sendApi("POST", "/accounts/v2/users/" + approverId + "/erasure", approverToken, null).statusCode())
                .isEqualTo(403);

        // 3. Requesting erasure disables the user right away and schedules it after the cooling-off period
        HttpResponse<String> scheduled = sendApi("POST", erasure, approverToken, null);
        assertThat(scheduled.statusCode()).isEqualTo(202);
        JsonNode scheduledJson = OBJECT_MAPPER.readTree(scheduled.body());
        assertThat(scheduledJson.path("status").asText()).isEqualTo("SCHEDULED");
        assertThat(scheduledJson.path("userId").isTextual()).as("ids are JSON strings").isTrue();
        assertThat(scheduledJson.path("userId").asText()).isEqualTo(String.valueOf(bobId));
        Instant requestedAt = Instant.parse(scheduledJson.path("requestedAt").asText());
        Instant scheduledFor = Instant.parse(scheduledJson.path("scheduledFor").asText());
        assertThat(Duration.between(requestedAt, scheduledFor)).isEqualTo(Duration.ofDays(30));
        assertThat(loadUserInTenant("acme", bobId).getStatus()).isEqualTo(UserStatus.DISABLED);
        assertThat(sendApi("POST", erasure, approverToken, null).statusCode()).isEqualTo(409); // already open

        // 4. During the cooling-off period nothing is erased, even when the worker runs
        erasureWorker.processTenant("acme");
        UserEntity stillThere = loadUserInTenant("acme", bobId);
        assertThat(stillThere.getUserName()).isEqualTo("bob.erase");
        assertThat(stillThere.getEmailId()).isEqualTo(email);
        assertThat(kcAdmin.realm("acme").users().searchByUsername("bob.erase", true)).hasSize(1);

        // 5. Cancel: data is kept, the user stays disabled, and a new request can be made later
        HttpResponse<String> cancelled = sendApi("DELETE", erasure, approverToken, null);
        assertThat(cancelled.statusCode()).isEqualTo(200);
        assertThat(OBJECT_MAPPER.readTree(cancelled.body()).path("status").asText()).isEqualTo("CANCELLED");
        assertThat(loadUserInTenant("acme", bobId).getStatus()).isEqualTo(UserStatus.DISABLED);
        assertThat(sendApi("POST", erasure, approverToken, null).statusCode()).isEqualTo(202);

        // 6. The cooling-off period ends (move the due date into the past) and the worker erases
        makeErasureDue("acme", bobId);
        erasureWorker.processTenant("acme");

        UserEntity erased = loadUserInTenant("acme", bobId);
        assertThat(erased.getStatus()).isEqualTo(UserStatus.ERASED);
        assertThat(erased.getUserName()).isEqualTo("erased-" + bobId);
        assertThat(erased.getEmailId()).isEqualTo("erased-" + bobId + "@erased.invalid");
        assertThat(erased.getFirstName()).isNull();
        assertThat(erased.getLastName()).isNull();
        assertThat(erased.getMobileNumber()).isNull();
        assertThat(erased.getDepartment()).isNull();
        assertThat(erased.getKeycloakSub()).isNull();
        assertThat(kcAdmin.realm("acme").users().searchByUsername("bob.erase", true)).isEmpty();
        assertThat(kcAdmin.realm("acme").users().searchByEmail(email, true)).isEmpty();

        HttpResponse<String> status = sendApi("GET", erasure, approverToken, null);
        assertThat(status.statusCode()).isEqualTo(200);
        assertThat(OBJECT_MAPPER.readTree(status.body()).path("status").asText()).isEqualTo("COMPLETED");
        assertThat(status.body()).doesNotContain("bob.erase").doesNotContain(email).doesNotContain(bobSub);
        assertThat(loadErasureRequest("acme", bobId).getKeycloakSub()).isNull();

        // 7. Erased users are invisible to the normal user APIs
        assertThat(sendApi("GET", "/accounts/v2/users/" + bobId, operatorToken, null).statusCode()).isEqualTo(404);
        assertThat(sendApi("GET", "/accounts/v2/users?q=erased", operatorToken, null).body())
                .doesNotContain("erased-" + bobId);
        assertThat(sendApi("POST", erasure, approverToken, null).statusCode()).isEqualTo(404);

        // 8. A leftover sync job can never bring the user back into Keycloak
        try {
            TenantContext.setTenantId("acme");
            outboxService.enqueueUserReconcile(bobId, 99L);
        } finally {
            TenantContext.clear();
        }
        outboxService.dispatchPendingBatch("acme", 5);
        assertThat(kcAdmin.realm("acme").users().searchByUsername("bob.erase", true)).isEmpty();
        assertThat(kcAdmin.realm("acme").users().searchByUsername("erased-" + bobId, true)).isEmpty();
        // ... and the job is cancelled, not left to be retried forever
        try {
            TenantContext.setTenantId("acme");
            assertThat(outboxRepository.findByAggregateTypeAndAggregateIdAndJobType(
                    OutboxAggregateType.USER, bobId, OutboxJobType.RECONCILE_USER).orElseThrow().getStatus())
                    .isEqualTo(OutboxStatus.CANCELLED);
        } finally {
            TenantContext.clear();
        }

        // 9. The same email, user name and mobile number can sign up again
        HttpResponse<String> again = sendApi("POST", "/accounts/v2/users", operatorToken, createBody);
        assertThat(again.statusCode()).isEqualTo(201);
        assertThat(OBJECT_MAPPER.readTree(again.body()).path("id").asLong()).isNotEqualTo(bobId);
    }

    private void makeErasureDue(String tenantId, long userId) {
        try {
            TenantContext.setTenantId(tenantId);
            UserErasureRequestEntity request = erasureRequests.findFirstByUserIdOrderByRequestedAtDesc(userId)
                    .orElseThrow();
            request.setScheduledFor(Instant.now().minusSeconds(60));
            erasureRequests.saveAndFlush(request);
        } finally {
            TenantContext.clear();
        }
    }

    private UserErasureRequestEntity loadErasureRequest(String tenantId, long userId) {
        try {
            TenantContext.setTenantId(tenantId);
            return erasureRequests.findFirstByUserIdOrderByRequestedAtDesc(userId).orElseThrow();
        } finally {
            TenantContext.clear();
        }
    }

    private UserEntity loadUserInTenant(String tenantId, long userId) {
        try {
            TenantContext.setTenantId(tenantId);
            return userRepository.findById(userId).orElseThrow();
        } finally {
            TenantContext.clear();
        }
    }

    private long seedExistingUserInTenant(
            String tenantId, String sub, String userName, String email, List<String> roles) {
        try {
            TenantContext.setTenantId(tenantId);
            UserEntity existing = userRepository.findByKeycloakSub(sub).orElse(null);
            if (existing != null) {
                return existing.getId();
            }
            UserEntity entity = new UserEntity();
            entity.setId(idGenerator.nextId().longValue());
            entity.setKeycloakSub(sub);
            entity.setUserName(userName);
            entity.setEmailId(email);
            entity.setFirstName(userName);
            entity.setLastName("Test");
            entity.setLocale("en");
            entity.setSelfServicePreferences(new LinkedHashMap<>());
            entity.setAttributes(new LinkedHashMap<>());
            entity.setIdentitySource(IdentitySource.KEYCLOAK_LOCAL);
            entity.setProvisioningMode(ProvisioningMode.DIRECT_OPERATOR);
            entity.setStatus(UserStatus.ACTIVE);
            entity.setDesiredRoles(roles);
            entity.setSyncVersion(1L);
            entity.setSyncedVersion(1L);
            entity.setSyncStatus(SyncStatus.SYNCED);
            return userRepository.saveAndFlush(entity).getId();
        } finally {
            TenantContext.clear();
        }
    }

    private HttpResponse<String> sendApi(String method, String path, String token, String body) throws Exception {
        HttpRequest.Builder builder = HttpRequest.newBuilder()
                .uri(URI.create("http://localhost:" + port + path))
                .header("Accept", "application/json");
        if (token != null) {
            builder.header("Authorization", "Bearer " + token);
        }
        if (body != null) {
            builder.header("Content-Type", "application/json");
            builder.method(method, HttpRequest.BodyPublishers.ofString(body));
        } else if ("POST".equals(method) || "PUT".equals(method) || "PATCH".equals(method) || "DELETE".equals(method)) {
            builder.method(method, HttpRequest.BodyPublishers.noBody());
        } else {
            builder.GET();
        }
        return HTTP_CLIENT.send(builder.build(), HttpResponse.BodyHandlers.ofString());
    }

    private static String fetchToken(String realm, Map<String, String> formParams) throws Exception {
        StringBuilder form = new StringBuilder();
        for (Map.Entry<String, String> entry : formParams.entrySet()) {
            if (!form.isEmpty()) {
                form.append('&');
            }
            form.append(URLEncoder.encode(entry.getKey(), StandardCharsets.UTF_8))
                    .append('=')
                    .append(URLEncoder.encode(entry.getValue(), StandardCharsets.UTF_8));
        }
        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(KEYCLOAK.getAuthServerUrl() + "/realms/" + realm + "/protocol/openid-connect/token"))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(form.toString()))
                .build();
        HttpResponse<String> response = HTTP_CLIENT.send(request, HttpResponse.BodyHandlers.ofString());
        assertThat(response.statusCode())
                .as("Token request failed on realm %s: %s", realm, response.body())
                .isEqualTo(200);
        return OBJECT_MAPPER.readTree(response.body()).path("access_token").asText();
    }
}
