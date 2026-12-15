package com.techsophy.tsf.account.it;

import com.techsophy.tsf.account.KeycloakTestImage;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.techsophy.idgenerator.IdGeneratorImpl;
import com.techsophy.tsf.account.multitenancy.TenantContext;
import com.techsophy.tsf.account.outbox.OutboxService;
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
import org.keycloak.admin.client.CreatedResponseUtil;
import org.keycloak.representations.idm.CredentialRepresentation;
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
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Layer-2 Testcontainers IT (PostgreSQL 16 + Keycloak 26.0.5) verifying UC-AUTH-04..06 end-to-end:
 * - Strict separation of duties (awgment-account-all rejected with 403 ACCESS_DENIED)
 * - Approval queue verification signals (emailVerifiedAtStaging, idpVerifiedAtStaging)
 * - Attested approval precondition (400 UNVERIFIED_IDENTITY_ATTESTATION_REQUIRED -> 200 ACTIVE + Tier 3 roles synced)
 * - Email squatting prevention on approval (409 EMAIL_ALREADY_CLAIMED)
 * - Tier 0/1/2 escalation prevention (403 ROLE_ESCALATION_FORBIDDEN)
 * - Synchronous-first rejection (200 OK SYNCED + KC logout) & degraded 202 + awgment_revocation_sync_failed_total metric
 */
@Testcontainers(disabledWithoutDocker = true)
@ActiveProfiles("local")
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class ApprovalWorkflowIT {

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
    private OutboxService outboxService;

    @Autowired
    private IdGeneratorImpl idGenerator;

    @Autowired
    private MeterRegistry meterRegistry;

    @AfterEach
    void tearDown() {
        TenantContext.clear();
    }

    @Test
    void approvalQueueAttestedApprovalDuplicateRejectionAndSyncFirstRevocationShouldWorkEndToEnd() throws Exception {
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
        String approverSub = kcAdmin.realm("acme").users().searchByUsername("acme-approver", true).getFirst().getId();
        String operatorSub = kcAdmin.realm("acme").users().searchByUsername("acme-operator", true).getFirst().getId();
        seedActiveUser("acme", approverSub, "acme-approver", "approver" + "@" + "acme.invalid",
                List.of("awgment-account-admin"));
        seedActiveUser("acme", operatorSub, "acme-operator", "operator" + "@" + "acme.invalid",
                List.of("awgment-account-all"));

        String approverToken = fetchToken("acme", Map.of(
                "grant_type", "password",
                "client_id", "awgment-web",
                "client_secret", "awgment-web-dev-secret",
                "username", "acme-approver",
                "password", "ApproverDev!"
        ));
        String operatorToken = fetchToken("acme", Map.of(
                "grant_type", "password",
                "client_id", "awgment-web",
                "client_secret", "awgment-web-dev-secret",
                "username", "acme-operator",
                "password", "OperatorDev!"
        ));

        // Stage squatter FIRST claiming alice's corporate email -> PENDING_APPROVAL, remove stale KC squatter user,
        // then operator provisions real ACTIVE alice.active (squatting never blocks real employee provisioning!)
        String aliceEmail = "alice.active" + "@" + "acme.invalid";
        String squatSub = createKcUser(kcAdmin, "alice.squatter", aliceEmail, true, "SquatDev1!");
        String squatToken = fetchToken("acme", Map.of(
                "grant_type", "password",
                "client_id", "awgment-web",
                "client_secret", "awgment-web-dev-secret",
                "username", "alice.squatter",
                "password", "SquatDev1!"
        ));
        assertThat(sendApi("POST", "/accounts/v2/onboarding/session", squatToken, null).statusCode()).isEqualTo(403);
        kcAdmin.realm("acme").users().get(squatSub).remove();

        assertThat(sendApi("POST", "/accounts/v2/users", operatorToken,
                "{\"userName\":\"alice.active\",\"emailId\":\"" + aliceEmail + "\","
                        + "\"firstName\":\"Alice\",\"lastName\":\"Active\",\"roles\":[\"awgment-user\"]}")
                .statusCode()).isEqualTo(201);
        outboxService.dispatchPendingBatch("acme", 5);

        // Create remaining local Keycloak users for onboarding staging:
        // (1) unverified signup (emailVerified=false) -> temporarily toggle verifyEmail=false so KC issues JWT with email_verified=false
        var acmeRealmRep = kcAdmin.realm("acme").toRepresentation();
        acmeRealmRep.setVerifyEmail(false);
        kcAdmin.realm("acme").update(acmeRealmRep);
        String unvSub = createKcUser(kcAdmin, "unv.signup", "unv.signup" + "@" + "acme.invalid", false, "UnvDev1!");
        String unvToken = fetchToken("acme", Map.of(
                "grant_type", "password",
                "client_id", "awgment-web",
                "client_secret", "awgment-web-dev-secret",
                "username", "unv.signup",
                "password", "UnvDev1!"
        ));
        acmeRealmRep.setVerifyEmail(true);
        kcAdmin.realm("acme").update(acmeRealmRep);
        assertThat(sendApi("POST", "/accounts/v2/onboarding/session", unvToken, null).statusCode()).isEqualTo(403);

        // (2) verified signup -> will test UC-AUTH-06 sync-first 200 OK rejection + re-approval
        String rejSub = createKcUser(kcAdmin, "rej.signup", "rej.signup" + "@" + "acme.invalid", true, "RejDev1!");
        String rejToken = fetchToken("acme", Map.of(
                "grant_type", "password",
                "client_id", "awgment-web",
                "client_secret", "awgment-web-dev-secret",
                "username", "rej.signup",
                "password", "RejDev1!"
        ));
        assertThat(sendApi("POST", "/accounts/v2/onboarding/session", rejToken, null).statusCode()).isEqualTo(403);

        // (3) degraded rejection target -> KC user removed prior to reject to verify 202 + SLA metric
        String degSub = createKcUser(kcAdmin, "deg.reject", "deg.reject" + "@" + "acme.invalid", true, "DegDev1!");
        String degToken = fetchToken("acme", Map.of(
                "grant_type", "password",
                "client_id", "awgment-web",
                "client_secret", "awgment-web-dev-secret",
                "username", "deg.reject",
                "password", "DegDev1!"
        ));
        assertThat(sendApi("POST", "/accounts/v2/onboarding/session", degToken, null).statusCode()).isEqualTo(403);

        // 1. Separation of duties: operator (awgment-account-all) receives 403 ACCESS_DENIED
        assertThat(sendApi("GET", "/accounts/v2/users/approvals", operatorToken, null).statusCode()).isEqualTo(403);

        // 2. UC-AUTH-04: Approver inspects queue & finds all 4 staged users with accurate verification flags
        HttpResponse<String> queueResp = sendApi(
                "GET", "/accounts/v2/users/approvals?status=PENDING_APPROVAL&page=0&size=20", approverToken, null);
        assertThat(queueResp.statusCode()).isEqualTo(200);
        JsonNode queueContent = OBJECT_MAPPER.readTree(queueResp.body()).path("content");
        assertThat(queueContent).hasSize(4);

        long unvId = findUserIdByUserName(queueContent, "unv.signup");
        long rejId = findUserIdByUserName(queueContent, "rej.signup");
        long squatId = findUserIdByUserName(queueContent, "alice.squatter");
        long degId = findUserIdByUserName(queueContent, "deg.reject");

        assertThat(findItemByUserName(queueContent, "unv.signup").path("emailVerifiedAtStaging").asBoolean())
                .isFalse();
        assertThat(findItemByUserName(queueContent, "rej.signup").path("emailVerifiedAtStaging").asBoolean())
                .isTrue();

        // 3. UC-AUTH-05: Unverified user rejected without attestation (400 UNVERIFIED_IDENTITY_ATTESTATION_REQUIRED)
        HttpResponse<String> missingAttestResp = sendApi(
                "POST", "/accounts/v2/users/" + unvId + "/approve", approverToken, """
                        {
                          "version": 0,
                          "roles": ["awgment-user", "viewer"]
                        }
                        """);
        assertThat(missingAttestResp.statusCode()).isEqualTo(400);
        assertThat(OBJECT_MAPPER.readTree(missingAttestResp.body()).path("errorCode").asText())
                .isEqualTo("UNVERIFIED_IDENTITY_ATTESTATION_REQUIRED");

        // Tier 2 role assignment rejected (403 ROLE_ESCALATION_FORBIDDEN)
        HttpResponse<String> tier2EscalationResp = sendApi(
                "POST", "/accounts/v2/users/" + unvId + "/approve", approverToken, """
                        {
                          "version": 0,
                          "roles": ["awgment-account-all"],
                          "confirmUnverifiedIdentity": true,
                          "attestationNote": "Escalation attempt"
                        }
                        """);
        assertThat(tier2EscalationResp.statusCode()).isEqualTo(403);
        assertThat(OBJECT_MAPPER.readTree(tier2EscalationResp.body()).path("errorCode").asText())
                .isEqualTo("ROLE_ESCALATION_FORBIDDEN");

        // Attested approval with Tier 3 roles succeeds -> 200 OK + KC enabled/ACTIVE + Tier 3 roles converged
        HttpResponse<String> approveUnvResp = sendApi(
                "POST", "/accounts/v2/users/" + unvId + "/approve", approverToken, """
                        {
                          "version": 0,
                          "roles": ["awgment-user", "viewer"],
                          "confirmUnverifiedIdentity": true,
                          "attestationNote": "Verified phone callback with manager"
                        }
                        """);
        assertThat(approveUnvResp.statusCode()).isEqualTo(200);
        JsonNode approvedJson = OBJECT_MAPPER.readTree(approveUnvResp.body());
        assertThat(approvedJson.path("status").asText()).isEqualTo("ACTIVE");
        assertThat(approvedJson.path("syncStatus").asText()).isEqualTo("SYNCED");
        assertThat(approvedJson.path("provisioningMode").asText()).isEqualTo("JIT_ADMIN_APPROVED");

        UserEntity approvedPg = loadUser("acme", unvId);
        assertThat(approvedPg.getApprovalAttestation()).isEqualTo("Verified phone callback with manager");
        UserRepresentation kcApproved = kcAdmin.realm("acme").users().get(unvSub).toRepresentation();
        assertThat(kcApproved.isEnabled()).isTrue();
        assertThat(kcApproved.getAttributes().get("awgment_status")).containsExactly("ACTIVE");
        List<String> kcClientRoles = kcAdmin.realm("acme").users().get(unvSub).roles().getAll()
                .getClientMappings().get("awgment-account").getMappings()
                .stream().map(r -> r.getName()).toList();
        assertThat(kcClientRoles).contains("awgment-user");

        // 4. Squatting protection: approving pending duplicate email fails with 409 EMAIL_ALREADY_CLAIMED
        HttpResponse<String> squatApprove = sendApi(
                "POST", "/accounts/v2/users/" + squatId + "/approve", approverToken, """
                        {
                          "version": 0,
                          "roles": ["awgment-user"]
                        }
                        """);
        assertThat(squatApprove.statusCode()).isEqualTo(409);
        assertThat(OBJECT_MAPPER.readTree(squatApprove.body()).path("errorCode").asText())
                .isEqualTo("EMAIL_ALREADY_CLAIMED");

        // 5. UC-AUTH-06: Sync-first rejection returns 200 SYNCED, disables KC user + logs out, and shows in REJECTED queue
        assertThat(kcAdmin.realm("acme").users().get(rejSub).getUserSessions()).isNotEmpty();
        HttpResponse<String> rejectSyncResp = sendApi(
                "POST", "/accounts/v2/users/" + rejId + "/reject", approverToken, """
                        {
                          "version": 0,
                          "reason": "Contractor onboarding request withdrawn"
                        }
                        """);
        assertThat(rejectSyncResp.statusCode()).isEqualTo(200);
        JsonNode rejectSyncJson = OBJECT_MAPPER.readTree(rejectSyncResp.body());
        assertThat(rejectSyncJson.path("status").asText()).isEqualTo("REJECTED");
        assertThat(rejectSyncJson.path("syncStatus").asText()).isEqualTo("SYNCED");
        assertThat(rejectSyncJson.path("rejectionReason").asText())
                .isEqualTo("Contractor onboarding request withdrawn");

        UserRepresentation kcRejected = kcAdmin.realm("acme").users().get(rejSub).toRepresentation();
        assertThat(kcRejected.isEnabled()).isFalse();
        assertThat(kcRejected.getAttributes().get("awgment_status")).containsExactly("REJECTED");
        assertThat(kcAdmin.realm("acme").users().get(rejSub).getUserSessions()).isEmpty();

        HttpResponse<String> rejectedQueueResp = sendApi(
                "GET", "/accounts/v2/users/approvals?status=REJECTED&page=0&size=20", approverToken, null);
        assertThat(rejectedQueueResp.statusCode()).isEqualTo(200);
        JsonNode rejectedItem = findItemByUserName(OBJECT_MAPPER.readTree(rejectedQueueResp.body()).path("content"), "rej.signup");
        assertThat(rejectedItem.path("rejectionReason").asText()).isEqualTo("Contractor onboarding request withdrawn");

        // Re-approving a REJECTED user clears rejectionReason, activates in KC, and permits /users/me login
        long rejVersion = rejectedItem.path("version").asLong();
        HttpResponse<String> reApproveResp = sendApi(
                "POST", "/accounts/v2/users/" + rejId + "/approve", approverToken,
                "{\"version\":" + rejVersion + ",\"roles\":[\"awgment-user\"]}");
        assertThat(reApproveResp.statusCode()).isEqualTo(200);
        assertThat(loadUser("acme", rejId).getRejectionReason()).isNull();
        assertThat(kcAdmin.realm("acme").users().get(rejSub).toRepresentation().isEnabled()).isTrue();
        String refreshedRejToken = fetchToken("acme", Map.of(
                "grant_type", "password",
                "client_id", "awgment-web",
                "client_secret", "awgment-web-dev-secret",
                "username", "rej.signup",
                "password", "RejDev1!"
        ));
        assertThat(sendApi("GET", "/accounts/v2/users/me", refreshedRejToken, null).statusCode()).isEqualTo(200);

        // 6. UC-AUTH-06 Degraded mode: KC failure during reject returns 202 PENDING_SYNC & increments SLA metric
        double failBefore = meterRegistry.counter("awgment_revocation_sync_failed_total", "tenant", "acme").count();
        kcAdmin.realm("acme").users().get(degSub).remove();

        HttpResponse<String> degradedReject = sendApi(
                "POST", "/accounts/v2/users/" + degId + "/reject", approverToken, """
                        {
                          "version": 0,
                          "reason": "Revoked during KC degradation"
                        }
                        """);
        assertThat(degradedReject.statusCode()).isEqualTo(202);
        JsonNode degradedJson = OBJECT_MAPPER.readTree(degradedReject.body());
        assertThat(degradedJson.path("status").asText()).isEqualTo("REJECTED");
        assertThat(degradedJson.path("syncStatus").asText()).isEqualTo("PENDING_SYNC");

        double failAfter = meterRegistry.counter("awgment_revocation_sync_failed_total", "tenant", "acme").count();
        assertThat(failAfter).isGreaterThanOrEqualTo(failBefore + 1.0d);
    }

    private String createKcUser(
            org.keycloak.admin.client.Keycloak kcAdmin,
            String username,
            String email,
            boolean emailVerified,
            String password) {
        UserRepresentation rep = new UserRepresentation();
        rep.setUsername(username);
        rep.setEmail(email);
        rep.setFirstName("Test");
        rep.setLastName("Candidate");
        rep.setEnabled(true);
        rep.setEmailVerified(emailVerified);
        String sub = CreatedResponseUtil.getCreatedId(kcAdmin.realm("acme").users().create(rep));
        CredentialRepresentation cred = new CredentialRepresentation();
        cred.setType(CredentialRepresentation.PASSWORD);
        cred.setValue(password);
        cred.setTemporary(false);
        kcAdmin.realm("acme").users().get(sub).resetPassword(cred);
        return sub;
    }

    private void seedActiveUser(
            String tenantId, String sub, String userName, String email, List<String> roles) {
        TenantContext.setTenantId(tenantId);
        try {
            UserEntity entity = new UserEntity();
            entity.setId(idGenerator.nextId().longValue());
            entity.setKeycloakSub(sub);
            entity.setUserName(userName);
            entity.setEmailId(email);
            entity.setFirstName("Seeded");
            entity.setLastName("User");
            entity.setIdentitySource(IdentitySource.KEYCLOAK_LOCAL);
            entity.setProvisioningMode(ProvisioningMode.DIRECT_OPERATOR);
            entity.setStatus(UserStatus.ACTIVE);
            entity.setDesiredRoles(roles);
            entity.setSyncVersion(1L);
            entity.setSyncedVersion(1L);
            entity.setSyncStatus(SyncStatus.SYNCED);
            userRepository.saveAndFlush(entity);
        } finally {
            TenantContext.clear();
        }
    }

    private UserEntity loadUser(String tenantId, long userId) {
        TenantContext.setTenantId(tenantId);
        try {
            return userRepository.findById(userId).orElseThrow();
        } finally {
            TenantContext.clear();
        }
    }

    private static long findUserIdByUserName(JsonNode content, String userName) {
        return findItemByUserName(content, userName).path("id").asLong();
    }

    private static JsonNode findItemByUserName(JsonNode content, String userName) {
        for (JsonNode item : content) {
            if (userName.equals(item.path("userName").asText())) {
                return item;
            }
        }
        throw new AssertionError("Expected userName '" + userName + "' in approval queue: " + content);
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
        assertThat(resp.statusCode()).as("Token request to realm %s failed: %s", realm, resp.body()).isEqualTo(200);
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
