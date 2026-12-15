package com.techsophy.tsf.account.it;

import com.techsophy.tsf.account.KeycloakTestImage;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.techsophy.idgenerator.IdGeneratorImpl;
import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import com.techsophy.tsf.account.keycloak.KeycloakUserSyncClient;
import com.techsophy.tsf.account.multitenancy.TenantContext;
import com.techsophy.tsf.account.outbox.CoalescedOutboxWorker;
import com.techsophy.tsf.account.outbox.KeycloakOutboxEventEntity;
import com.techsophy.tsf.account.outbox.KeycloakOutboxRepository;
import com.techsophy.tsf.account.outbox.OutboxJobType;
import com.techsophy.tsf.account.outbox.OutboxService;
import com.techsophy.tsf.account.outbox.OutboxStatus;
import com.techsophy.tsf.account.outbox.OutboxStore;
import com.techsophy.tsf.account.user.IdentitySource;
import com.techsophy.tsf.account.user.ProvisioningMode;
import com.techsophy.tsf.account.user.SyncStatus;
import com.techsophy.tsf.account.user.UserEntity;
import com.techsophy.tsf.account.user.UserRepository;
import com.techsophy.tsf.account.user.UserStatus;
import dasniko.testcontainers.keycloak.KeycloakContainer;
import io.micrometer.core.instrument.MeterRegistry;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.keycloak.representations.idm.RealmRepresentation;
import org.keycloak.representations.idm.UserRepresentation;
import org.mockito.Mockito;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.boot.test.mock.mockito.SpyBean;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.Network;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import javax.sql.DataSource;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.time.Duration;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;

/**
 * Layer-2 Testcontainers IT (PostgreSQL 16 + Keycloak 26.0.5 + Mailpit) verifying Phase 4A
 * UC-KC-05..07 end-to-end:
 * - Live Mailpit SMTP delivery for change-password, password-reset, and resend-invite
 * - 60s per-user cooldown (429 RATE_LIMIT_EXCEEDED + Retry-After header)
 * - EXTERNAL_IDP guard (400 PASSWORD_MANAGED_BY_EXTERNAL_IDP)
 * - Higher-tier target protection (403 ROLE_ESCALATION_FORBIDDEN)
 * - SEND_ACTION_EMAIL waiting when keycloak_sub == NULL until RECONCILE_USER binds sub
 * - SEND_ACTION_EMAIL auto-canceling (CANCELLED) when user is disabled before send
 * - At-most-once timeout guard: DISPATCHED pre-stamp -> FAILED + ambiguousDelivery=true,
 *   awgment_outbox_sync_failed_total{job_type=SEND_ACTION_EMAIL}, and blocked UC-SYNC-02 retry (409)
 */
@Testcontainers(disabledWithoutDocker = true)
@ActiveProfiles("local")
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class ActionEmailOutboxIT {

    private static final ObjectMapper OBJECT_MAPPER = new ObjectMapper();
    private static final HttpClient HTTP_CLIENT = HttpClient.newHttpClient();
    private static final Network NETWORK = Network.newNetwork();

    @Container
    static final PostgreSQLContainer<?> POSTGRES = new PostgreSQLContainer<>("postgres:16-alpine")
            .withDatabaseName("awgment_account")
            .withUsername("awgment")
            .withPassword("awgment_test_pw");

    @Container
    static final GenericContainer<?> MAILPIT = new GenericContainer<>("axllent/mailpit:v1.21")
            .withNetwork(NETWORK)
            .withNetworkAliases("mailpit")
            .withExposedPorts(1025, 8025)
            .waitingFor(Wait.forHttp("/api/v1/messages").forPort(8025).withStartupTimeout(Duration.ofSeconds(30)));

    @Container
    static final KeycloakContainer KEYCLOAK = new KeycloakContainer(KeycloakTestImage.name())
            .withNetwork(NETWORK)
            .withFeaturesDisabled("organization")
            .withRealmImportFiles(
                    "keycloak/platform-realm.json",
                    "keycloak/tenant-acme-realm.json",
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
        registry.add("awgment.outbox.action-email-delivery-enabled", () -> "true");
        registry.add("awgment.outbox.action-email-cooldown-seconds", () -> "60");
        registry.add("awgment.outbox.action-email-lifespan-seconds", () -> "3600");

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
    private KeycloakOutboxRepository outboxRepository;

    @Autowired
    private OutboxService outboxService;

    @Autowired
    private OutboxStore outboxStore;

    @Autowired
    private CoalescedOutboxWorker worker;

    @Autowired
    private IdGeneratorImpl idGenerator;

    @Autowired
    private DataSource dataSource;

    @Autowired
    private MeterRegistry meterRegistry;

    @SpyBean
    private KeycloakUserSyncClient keycloakUserSyncClient;

    @AfterEach
    void tearDown() {
        Mockito.reset(keycloakUserSyncClient);
        TenantContext.clear();
    }

    @Test
    void actionEmailsMailpitSmtpCooldownExternalIdpGatingCancelAndAtMostOnceShouldWorkEndToEnd()
            throws Exception {
        String platformToken = fetchToken("platform", Map.of(
                "grant_type", "password",
                "client_id", "awgment-platform-cli",
                "client_secret", "platform-cli-dev-secret",
                "username", "platform-admin",
                "password", "PlatformAdminDev!"
        ));
        assertThat(sendApi("POST", "/accounts/v2/tenants", platformToken, """
                {
                  "tenantId": "acme",
                  "displayName": "Acme Corporation"
                }
                """).statusCode()).isEqualTo(201);

        var kcAdmin = KEYCLOAK.getKeycloakAdminClient();
        var acmeRealmResource = kcAdmin.realm("acme");

        // Ensure Keycloak SMTP 'from' address is a valid RFC address pointing to Mailpit
        RealmRepresentation acmeRep = acmeRealmResource.toRepresentation();
        acmeRep.setSmtpServer(Map.of(
                "host", "mailpit",
                "port", "1025",
                "from", "noreply" + "@" + "acme.invalid",
                "auth", "false",
                "ssl", "false",
                "starttls", "false"
        ));
        acmeRealmResource.update(acmeRep);

        String memberSub = acmeRealmResource.users().searchByUsername("acme-user", true).getFirst().getId();
        String operatorSub = acmeRealmResource.users().searchByUsername("acme-operator", true).getFirst().getId();
        String approverSub = acmeRealmResource.users().searchByUsername("acme-approver", true).getFirst().getId();

        String memberEmail = "member" + "@" + "acme.invalid";
        UserRepresentation kcMember = acmeRealmResource.users().get(memberSub).toRepresentation();
        kcMember.setEmail(memberEmail);
        kcMember.setEmailVerified(true);
        acmeRealmResource.users().get(memberSub).update(kcMember);

        long approverId = seedActiveUser("acme", approverSub, "acme-approver",
                "approver" + "@" + "acme.invalid", IdentitySource.KEYCLOAK_LOCAL, List.of("awgment-account-admin"));
        seedActiveUser("acme", operatorSub, "acme-operator",
                "operator" + "@" + "acme.invalid", IdentitySource.KEYCLOAK_LOCAL, List.of("awgment-account-all"));
        long memberId = seedActiveUser("acme", memberSub, "acme-user",
                memberEmail, IdentitySource.KEYCLOAK_LOCAL, List.of("awgment-user"));
        long extId = seedActiveUser("acme", "ext-sub-1", "ext.member",
                "ext.member" + "@" + "acme.invalid", IdentitySource.EXTERNAL_IDP, List.of("awgment-user"));

        String operatorToken = fetchToken("acme", Map.of(
                "grant_type", "password",
                "client_id", "awgment-web",
                "client_secret", "awgment-web-dev-secret",
                "username", "acme-operator",
                "password", "OperatorDev!"
        ));
        String approverToken = fetchToken("acme", Map.of(
                "grant_type", "password",
                "client_id", "awgment-web",
                "client_secret", "awgment-web-dev-secret",
                "username", "acme-approver",
                "password", "ApproverDev!"
        ));
        String memberToken = fetchToken("acme", Map.of(
                "grant_type", "password",
                "client_id", "awgment-web",
                "client_secret", "awgment-web-dev-secret",
                "username", "acme-user",
                "password", "MemberDev!"
        ));

        clearMailpit();

        // 1. UC-KC-05: Self-service change-password -> 202 + live Mailpit email receipt
        HttpResponse<String> changePwResp = sendApi(
                "POST", "/accounts/v2/keycloak/users/change-password", memberToken, null);
        assertThat(changePwResp.statusCode()).isEqualTo(202);
        JsonNode changePwJson = OBJECT_MAPPER.readTree(changePwResp.body());
        long changePwOutboxId = changePwJson.path("outboxEventId").asLong();
        assertThat(changePwJson.path("actions")).hasSize(1);
        assertThat(changePwJson.path("actions").get(0).asText()).isEqualTo("UPDATE_PASSWORD");
        assertThat(changePwJson.path("cooldownSeconds").asLong()).isEqualTo(60L);

        outboxService.dispatchPendingBatch("acme", 3);
        JsonNode memberMail = awaitMailpitMessageFor(memberEmail, 1);
        assertThat(memberMail.path("To").get(0).path("Address").asText()).isEqualTo(memberEmail);
        TenantContext.setTenantId("acme");
        assertThat(outboxRepository.findById(changePwOutboxId).orElseThrow().getStatus())
                .isEqualTo(OutboxStatus.DISPATCHED);
        TenantContext.clear();

        // 2. 60s Cooldown -> 429 RATE_LIMIT_EXCEEDED + Retry-After header; zero extra Mailpit emails
        HttpResponse<String> rateLimitedResp = sendApi(
                "POST", "/accounts/v2/keycloak/users/change-password", memberToken, "{}");
        assertThat(rateLimitedResp.statusCode()).isEqualTo(429);
        assertThat(rateLimitedResp.headers().firstValue("Retry-After")).isPresent();
        assertThat(OBJECT_MAPPER.readTree(rateLimitedResp.body()).path("errorCode").asText())
                .isEqualTo("RATE_LIMIT_EXCEEDED");
        assertThat(fetchMailpitMessages().size()).isEqualTo(1);

        // 3. Higher-tier protection: Tier 2 operator blocked (403 ROLE_ESCALATION_FORBIDDEN) on Tier 1 approver
        HttpResponse<String> tierEscResp = sendApi(
                "POST", "/accounts/v2/keycloak/users/" + approverId + "/password-reset", operatorToken, null);
        assertThat(tierEscResp.statusCode()).isEqualTo(403);
        assertThat(OBJECT_MAPPER.readTree(tierEscResp.body()).path("errorCode").asText())
                .isEqualTo("ROLE_ESCALATION_FORBIDDEN");

        // 4. EXTERNAL_IDP rejected with 400 PASSWORD_MANAGED_BY_EXTERNAL_IDP
        HttpResponse<String> extResetResp = sendApi(
                "POST", "/accounts/v2/keycloak/users/" + extId + "/password-reset", operatorToken, null);
        assertThat(extResetResp.statusCode()).isEqualTo(400);
        assertThat(OBJECT_MAPPER.readTree(extResetResp.body()).path("errorCode").asText())
                .isEqualTo("PASSWORD_MANAGED_BY_EXTERNAL_IDP");

        // 5. keycloak_sub == NULL gating: seed unbound local user (keycloakSub == null) + SEND_ACTION_EMAIL,
        //    verify worker defers in PENDING (retryCount == 0) until RECONCILE_USER binds keycloak_sub, then delivers to Mailpit!
        String resetEmail = "reset.target" + "@" + "acme.invalid";
        long resetTargetId = seedActiveUser("acme", null, "reset.target",
                resetEmail, IdentitySource.KEYCLOAK_LOCAL, List.of("awgment-user"));
        TenantContext.setTenantId("acme");
        long gatedEmailId = outboxStore.enqueueActionEmail(resetTargetId, List.of("UPDATE_PASSWORD"), 3600);
        TenantContext.clear();

        assertThat(worker.processTenantQueue("acme", 20)).isEqualTo(1);
        TenantContext.setTenantId("acme");
        KeycloakOutboxEventEntity deferredEmail = outboxRepository.findById(gatedEmailId).orElseThrow();
        assertThat(deferredEmail.getStatus()).isEqualTo(OutboxStatus.PENDING);
        assertThat(deferredEmail.getRetryCount()).isZero();

        // Now enqueue RECONCILE_USER and fast-forward deferred email -> reconciles keycloak_sub then sends to Mailpit!
        outboxStore.upsertUserReconcile(resetTargetId, 1L);
        TenantContext.clear();
        assertThat(worker.processTenantQueue("acme", 20)).isGreaterThanOrEqualTo(1);
        try (Connection conn = dataSource.getConnection();
             PreparedStatement ps = conn.prepareStatement(
                     "UPDATE tenant_acme.tp_keycloak_outbox SET next_retry_at = NOW() - INTERVAL '1 second' "
                             + "WHERE id = ? AND status = 'PENDING'")) {
            ps.setLong(1, gatedEmailId);
            ps.executeUpdate();
        }
        worker.processTenantQueue("acme", 20);
        awaitMailpitMessageFor(resetEmail, 1);

        // UC-KC-06: Admin password-reset triggers 2nd live Mailpit email
        expireActionEmailCooldown(resetTargetId);
        HttpResponse<String> pwResetResp = sendApi(
                "POST", "/accounts/v2/keycloak/users/" + resetTargetId + "/password-reset", approverToken, null);
        assertThat(pwResetResp.statusCode()).isEqualTo(202);
        outboxService.dispatchPendingBatch("acme", 3);
        awaitMailpitMessageFor(resetEmail, 2);

        // 6. UC-KC-07: Resend invite for another local user -> Mailpit receives invite email
        String inviteEmail = "invite.target" + "@" + "acme.invalid";
        HttpResponse<String> createInviteTarget = sendApi("POST", "/accounts/v2/users", operatorToken,
                "{\"userName\":\"invite.target\",\"emailId\":\"" + inviteEmail + "\","
                        + "\"firstName\":\"Invite\",\"lastName\":\"Target\",\"roles\":[\"awgment-user\"]}");
        assertThat(createInviteTarget.statusCode()).isEqualTo(201);
        long inviteTargetId = OBJECT_MAPPER.readTree(createInviteTarget.body()).path("id").asLong();
        outboxService.dispatchPendingBatch("acme", 5);
        awaitMailpitMessageFor(inviteEmail, 1);

        // PR-10: Immediate resend-invite right after createUserTx is rate-limited (429 + Retry-After)
        HttpResponse<String> immediateResend = sendApi(
                "POST", "/accounts/v2/users/" + inviteTargetId + "/resend-invite", operatorToken, null);
        assertThat(immediateResend.statusCode()).isEqualTo(429);
        assertThat(immediateResend.headers().firstValue("Retry-After")).isPresent();
        assertThat(OBJECT_MAPPER.readTree(immediateResend.body()).path("errorCode").asText())
                .isEqualTo("RATE_LIMIT_EXCEEDED");

        expireActionEmailCooldown(inviteTargetId);
        HttpResponse<String> resendResp = sendApi(
                "POST", "/accounts/v2/users/" + inviteTargetId + "/resend-invite", operatorToken, null);
        assertThat(resendResp.statusCode()).isEqualTo(202);
        JsonNode resendJson = OBJECT_MAPPER.readTree(resendResp.body());
        assertThat(resendJson.path("actions")).hasSize(2);
        outboxService.dispatchPendingBatch("acme", 3);
        awaitMailpitMessageFor(inviteEmail, 2);

        // 7. Disabled-before-send -> SEND_ACTION_EMAIL auto-cancels (CANCELLED) with zero extra emails
        TenantContext.setTenantId("acme");
        long cancelledEmailOutboxId = outboxStore.enqueueActionEmail(
                inviteTargetId, List.of("UPDATE_PASSWORD"), 3600);
        TenantContext.clear();

        assertThat(sendApi("DELETE", "/accounts/v2/users/" + inviteTargetId, operatorToken, null).statusCode())
                .isEqualTo(204);
        worker.processTenantQueue("acme", 20);
        TenantContext.setTenantId("acme");
        assertThat(outboxRepository.findById(cancelledEmailOutboxId).orElseThrow().getStatus())
                .isEqualTo(OutboxStatus.CANCELLED);
        TenantContext.clear();
        assertThat(countMailpitMessagesFor(inviteEmail)).isEqualTo(2);

        // 8. At-most-once timeout guard: FAILED + ambiguousDelivery=true + metric + blocked on UC-SYNC-02 retry
        expireActionEmailCooldown(memberId);
        double failMetricBefore = meterRegistry.counter(
                "awgment_outbox_sync_failed_total", "tenant", "acme", "job_type", "SEND_ACTION_EMAIL").count();
        doThrow(new ApiException(ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR, "Simulated SMTP read timeout"))
                .when(keycloakUserSyncClient)
                .sendActionEmail(eq("acme"), eq(memberSub), anyList(), anyInt());

        HttpResponse<String> ambiguousTrigger = sendApi(
                "POST", "/accounts/v2/keycloak/users/" + memberId + "/password-reset", approverToken, null);
        assertThat(ambiguousTrigger.statusCode()).isEqualTo(202);
        long ambiguousOutboxId = OBJECT_MAPPER.readTree(ambiguousTrigger.body()).path("outboxEventId").asLong();

        outboxService.dispatchPendingBatch("acme", 3);
        worker.processTenantQueue("acme", 20);
        TenantContext.setTenantId("acme");
        KeycloakOutboxEventEntity failedAmbiguous = outboxRepository.findById(ambiguousOutboxId).orElseThrow();
        assertThat(failedAmbiguous.getStatus()).isEqualTo(OutboxStatus.FAILED);
        assertThat(failedAmbiguous.isAmbiguousDelivery()).isTrue();
        TenantContext.clear();

        double failMetricAfter = meterRegistry.counter(
                "awgment_outbox_sync_failed_total", "tenant", "acme", "job_type", "SEND_ACTION_EMAIL").count();
        assertThat(failMetricAfter).isGreaterThanOrEqualTo(failMetricBefore + 1.0d);

        // UC-SYNC-02 retry must refuse ambiguous SEND_ACTION_EMAIL with 409 INVALID_STATE_TRANSITION
        HttpResponse<String> retryAmbiguous = sendApi(
                "POST", "/accounts/v2/sync/outbox/" + ambiguousOutboxId + "/retry", operatorToken, null);
        assertThat(retryAmbiguous.statusCode()).isEqualTo(409);
        assertThat(OBJECT_MAPPER.readTree(retryAmbiguous.body()).path("errorCode").asText())
                .isEqualTo("INVALID_STATE_TRANSITION");
    }

    private void expireActionEmailCooldown(long userId) throws Exception {
        try (Connection conn = dataSource.getConnection();
             PreparedStatement ps = conn.prepareStatement(
                     "UPDATE tenant_acme.tp_user SET last_action_email_at = NOW() - INTERVAL '120 seconds' WHERE id = ?")) {
            ps.setLong(1, userId);
            ps.executeUpdate();
        }
    }

    private long seedActiveUser(
            String tenantId,
            String sub,
            String userName,
            String email,
            IdentitySource source,
            List<String> roles) {
        TenantContext.setTenantId(tenantId);
        try {
            UserEntity entity = new UserEntity();
            entity.setId(idGenerator.nextId().longValue());
            entity.setKeycloakSub(sub);
            entity.setUserName(userName);
            entity.setEmailId(email);
            entity.setFirstName("Seeded");
            entity.setLastName("User");
            entity.setLocale("en");
            entity.setIdentitySource(source);
            if (source == IdentitySource.EXTERNAL_IDP) {
                entity.setIdpAlias("entra-acme");
            }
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

    private void clearMailpit() throws Exception {
        HttpRequest deleteReq = HttpRequest.newBuilder()
                .uri(URI.create(mailpitBaseUrl() + "/api/v1/messages"))
                .DELETE()
                .build();
        HttpResponse<String> resp = HTTP_CLIENT.send(deleteReq, HttpResponse.BodyHandlers.ofString());
        assertThat(resp.statusCode()).isBetween(200, 299);
    }

    private JsonNode fetchMailpitMessages() throws Exception {
        HttpRequest req = HttpRequest.newBuilder()
                .uri(URI.create(mailpitBaseUrl() + "/api/v1/messages"))
                .GET()
                .build();
        HttpResponse<String> resp = HTTP_CLIENT.send(req, HttpResponse.BodyHandlers.ofString());
        assertThat(resp.statusCode()).isEqualTo(200);
        return OBJECT_MAPPER.readTree(resp.body()).path("messages");
    }

    private int countMailpitMessagesFor(String email) throws Exception {
        int count = 0;
        for (JsonNode msg : fetchMailpitMessages()) {
            for (JsonNode to : msg.path("To")) {
                if (email.equalsIgnoreCase(to.path("Address").asText())) {
                    count++;
                }
            }
        }
        return count;
    }

    private JsonNode awaitMailpitMessageFor(String email, int expectedCount) throws Exception {
        long deadline = System.currentTimeMillis() + 15000L;
        JsonNode latestMatch = null;
        while (System.currentTimeMillis() < deadline) {
            int count = 0;
            for (JsonNode msg : fetchMailpitMessages()) {
                for (JsonNode to : msg.path("To")) {
                    if (email.equalsIgnoreCase(to.path("Address").asText())) {
                        count++;
                        latestMatch = msg;
                    }
                }
            }
            if (count >= expectedCount && latestMatch != null) {
                return latestMatch;
            }
            Thread.sleep(200L);
        }
        throw new AssertionError("Timed out waiting for " + expectedCount + " Mailpit message(s) for " + email);
    }

    private static String mailpitBaseUrl() {
        return "http://" + MAILPIT.getHost() + ":" + MAILPIT.getMappedPort(8025);
    }

    private String fetchToken(String realm, Map<String, String> formParams) throws Exception {
        StringBuilder body = new StringBuilder();
        for (Map.Entry<String, String> entry : formParams.entrySet()) {
            if (!body.isEmpty()) {
                body.append('&');
            }
            body.append(URLEncoder.encode(entry.getKey(), StandardCharsets.UTF_8))
                    .append('=')
                    .append(URLEncoder.encode(entry.getValue(), StandardCharsets.UTF_8));
        }
        HttpRequest req = HttpRequest.newBuilder()
                .uri(URI.create(KEYCLOAK.getAuthServerUrl() + "/realms/" + realm + "/protocol/openid-connect/token"))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(body.toString()))
                .build();
        HttpResponse<String> resp = HTTP_CLIENT.send(req, HttpResponse.BodyHandlers.ofString());
        assertThat(resp.statusCode()).as("Token request failed: %s", resp.body()).isEqualTo(200);
        return OBJECT_MAPPER.readTree(resp.body()).path("access_token").asText();
    }

    private HttpResponse<String> sendApi(String method, String path, String bearerToken, String jsonBody)
            throws Exception {
        HttpRequest.Builder builder = HttpRequest.newBuilder()
                .uri(URI.create("http://localhost:" + port + path))
                .header("Accept", "application/json");
        if (bearerToken != null) {
            builder.header("Authorization", "Bearer " + bearerToken);
        }
        if (jsonBody != null) {
            builder.header("Content-Type", "application/json");
            builder.method(method, HttpRequest.BodyPublishers.ofString(jsonBody));
        } else {
            builder.method(method, HttpRequest.BodyPublishers.noBody());
        }
        return HTTP_CLIENT.send(builder.build(), HttpResponse.BodyHandlers.ofString());
    }
}
