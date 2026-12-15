package com.techsophy.tsf.account.it;

import com.techsophy.tsf.account.KeycloakTestImage;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.techsophy.idgenerator.IdGeneratorImpl;
import com.techsophy.tsf.account.group.GroupEntity;
import com.techsophy.tsf.account.group.GroupOrigin;
import com.techsophy.tsf.account.group.GroupRepository;
import com.techsophy.tsf.account.group.GroupStatus;
import com.techsophy.tsf.account.multitenancy.TenantContext;
import com.techsophy.tsf.account.outbox.OutboxService;
import com.techsophy.tsf.account.user.IdentitySource;
import com.techsophy.tsf.account.user.ProvisioningMode;
import com.techsophy.tsf.account.user.SyncStatus;
import com.techsophy.tsf.account.user.UserEntity;
import com.techsophy.tsf.account.user.UserRepository;
import com.techsophy.tsf.account.user.UserStatus;
import dasniko.testcontainers.keycloak.KeycloakContainer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.keycloak.admin.client.CreatedResponseUtil;
import org.keycloak.representations.idm.GroupRepresentation;
import org.keycloak.representations.idm.RoleRepresentation;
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
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Layer-2 Testcontainers IT (PostgreSQL 16 + Keycloak 26.0.5) verifying UC-GRP-01..06:
 * - Nested Keycloak group sync (origin = KEYCLOAK_IMPORTED) & duplicate subgroup name disambiguation
 * - Skipping PENDING_SYNC & DELETED rows on re-sync (skippedPendingSync)
 * - POST /groups -> unsynced 409 guard -> RECONCILE_GROUP -> PUT /groups/{id}/roles -> GET /groups/{id} liveRoles
 * - Approver (awgment-account-admin) read-only GET allowed & mutations denied (403)
 */
@Testcontainers(disabledWithoutDocker = true)
@ActiveProfiles("local")
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class GroupSyncIT {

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
    private GroupRepository groupRepository;

    @Autowired
    private OutboxService outboxService;

    @Autowired
    private IdGeneratorImpl idGenerator;

    @AfterEach
    void tearDown() {
        TenantContext.clear();
    }

    @Test
    void groupSyncDuplicateSubgroupDisambiguationPendingSkipAndCreateReconcileRolesShouldWorkEndToEnd()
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
        var acmeRealm = kcAdmin.realm("acme");
        String approverSub = acmeRealm.users().searchByUsername("acme-approver", true).getFirst().getId();
        String operatorSub = acmeRealm.users().searchByUsername("acme-operator", true).getFirst().getId();
        String userSub = acmeRealm.users().searchByUsername("acme-user", true).getFirst().getId();

        seedActiveUser("acme", approverSub, "acme-approver", "approver" + "@" + "acme.invalid",
                List.of("awgment-account-admin"));
        seedActiveUser("acme", operatorSub, "acme-operator", "operator" + "@" + "acme.invalid",
                List.of("awgment-account-all"));
        long targetUserId = seedActiveUser("acme", userSub, "acme-user", "member" + "@" + "acme.invalid",
                List.of("awgment-user"));

        String appClientUuid = acmeRealm.clients().findByClientId("awgment-app-client").getFirst().getId();
        RoleRepresentation viewerRole = acmeRealm.clients().get(appClientUuid).roles().get("viewer").toRepresentation();
        RoleRepresentation editorRole = acmeRealm.clients().get(appClientUuid).roles().get("editor").toRepresentation();

        // Create nested KC groups with duplicate subgroup names ("shared-leads")
        GroupRepresentation alpha = new GroupRepresentation();
        alpha.setName("dept-alpha");
        String alphaId = CreatedResponseUtil.getCreatedId(acmeRealm.groups().add(alpha));
        GroupRepresentation alphaLeads = new GroupRepresentation();
        alphaLeads.setName("shared-leads");
        String alphaLeadsId = CreatedResponseUtil.getCreatedId(acmeRealm.groups().group(alphaId).subGroup(alphaLeads));
        acmeRealm.groups().group(alphaLeadsId).roles().clientLevel(appClientUuid).add(List.of(viewerRole));

        GroupRepresentation beta = new GroupRepresentation();
        beta.setName("dept-beta");
        String betaId = CreatedResponseUtil.getCreatedId(acmeRealm.groups().add(beta));
        GroupRepresentation betaLeads = new GroupRepresentation();
        betaLeads.setName("shared-leads");
        String betaLeadsId = CreatedResponseUtil.getCreatedId(acmeRealm.groups().group(betaId).subGroup(betaLeads));
        acmeRealm.groups().group(betaLeadsId).roles().clientLevel(appClientUuid).add(List.of(editorRole));

        GroupRepresentation pendingTarget = new GroupRepresentation();
        pendingTarget.setName("pending-preserve");
        String pendingKcId = CreatedResponseUtil.getCreatedId(acmeRealm.groups().add(pendingTarget));

        GroupRepresentation deleteTarget = new GroupRepresentation();
        deleteTarget.setName("delete-preserve");
        String deleteKcId = CreatedResponseUtil.getCreatedId(acmeRealm.groups().add(deleteTarget));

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

        // 1. Initial sync imports all 6 KC groups with origin=KEYCLOAK_IMPORTED & safe disambiguation
        HttpResponse<String> firstSync = sendApi("POST", "/accounts/v2/groups/sync", operatorToken, null);
        assertThat(firstSync.statusCode()).isEqualTo(200);
        JsonNode firstSyncJson = OBJECT_MAPPER.readTree(firstSync.body());
        assertThat(firstSyncJson.path("created").asInt()).isEqualTo(6);
        assertThat(firstSyncJson.path("updated").asInt()).isZero();
        assertThat(firstSyncJson.path("skippedPendingSync").asInt()).isZero();
        assertThat(firstSyncJson.path("removed").asInt()).isZero();
        assertThat(firstSyncJson.path("total").asInt()).isEqualTo(6);

        TenantContext.setTenantId("acme");
        GroupEntity importedAlphaLeads = groupRepository.findByGroupId(alphaLeadsId).orElseThrow();
        GroupEntity importedBetaLeads = groupRepository.findByGroupId(betaLeadsId).orElseThrow();
        GroupEntity importedPending = groupRepository.findByGroupId(pendingKcId).orElseThrow();
        GroupEntity importedDeleted = groupRepository.findByGroupId(deleteKcId).orElseThrow();
        TenantContext.clear();

        assertThat(importedAlphaLeads.getOrigin()).isEqualTo(GroupOrigin.KEYCLOAK_IMPORTED);
        assertThat(importedBetaLeads.getOrigin()).isEqualTo(GroupOrigin.KEYCLOAK_IMPORTED);
        assertThat(importedAlphaLeads.getName()).isNotEqualTo(importedBetaLeads.getName());
        assertThat(importedAlphaLeads.getName().length()).isLessThanOrEqualTo(100);
        assertThat(importedBetaLeads.getName().length()).isLessThanOrEqualTo(100);

        // 2. Deterministically mark importedPending as PENDING_SYNC (local rename) and importedDeleted as DELETED
        //    without running async outbox dispatch yet, verifying sync skips both (skippedPendingSync == 2)
        TenantContext.setTenantId("acme");
        importedPending.setName("pending-local-rename");
        importedPending.setSyncStatus(SyncStatus.PENDING_SYNC);
        importedPending.setSyncVersion(2L);
        groupRepository.saveAndFlush(importedPending);

        importedDeleted.setStatus(GroupStatus.DELETED);
        importedDeleted.setSyncStatus(SyncStatus.PENDING_SYNC);
        importedDeleted.setSyncVersion(2L);
        groupRepository.saveAndFlush(importedDeleted);
        TenantContext.clear();

        // Re-sync must skip both PENDING_SYNC and DELETED rows (skippedPendingSync == 2)
        HttpResponse<String> secondSync = sendApi("POST", "/accounts/v2/groups/sync", operatorToken, null);
        assertThat(secondSync.statusCode()).isEqualTo(200);
        JsonNode secondSyncJson = OBJECT_MAPPER.readTree(secondSync.body());
        assertThat(secondSyncJson.path("skippedPendingSync").asInt()).isEqualTo(2);
        assertThat(secondSyncJson.path("created").asInt()).isZero();

        // 2b. A group deleted directly in Keycloak: until the next sync it is still listed, so creating a user
        //     with it must fail cleanly (400, not 404); the next sync marks it DELETED and reports it as removed.
        GroupRepresentation vanishing = new GroupRepresentation();
        vanishing.setName("vanishing-group");
        String vanishingId = CreatedResponseUtil.getCreatedId(acmeRealm.groups().add(vanishing));
        assertThat(OBJECT_MAPPER.readTree(sendApi("POST", "/accounts/v2/groups/sync", operatorToken, null).body())
                .path("created").asInt()).isEqualTo(1);
        acmeRealm.groups().group(vanishingId).remove();

        String createWithVanishing = "{\"userName\":\"needs.group\",\"emailId\":\"needs.group@acme.invalid\","
                + "\"groups\":[\"" + vanishingId + "\"]}";
        HttpResponse<String> staleGroupCreate = sendApi("POST", "/accounts/v2/users", operatorToken, createWithVanishing);
        assertThat(staleGroupCreate.statusCode()).isEqualTo(400);
        assertThat(OBJECT_MAPPER.readTree(staleGroupCreate.body()).path("errorCode").asText())
                .isEqualTo("VALIDATION_FAILED");

        JsonNode removalSync = OBJECT_MAPPER.readTree(
                sendApi("POST", "/accounts/v2/groups/sync", operatorToken, null).body());
        assertThat(removalSync.path("removed").asInt()).isEqualTo(1);
        TenantContext.setTenantId("acme");
        GroupEntity vanished = groupRepository.findByGroupId(vanishingId).orElseThrow();
        TenantContext.clear();
        assertThat(vanished.getStatus()).isEqualTo(GroupStatus.DELETED);
        assertThat(vanished.getSyncStatus()).isEqualTo(SyncStatus.SYNCED);
        assertThat(OBJECT_MAPPER.readTree(
                sendApi("POST", "/accounts/v2/groups/sync", operatorToken, null).body())
                .path("removed").asInt()).isZero();
        HttpResponse<String> deletedGroupCreate = sendApi("POST", "/accounts/v2/users", operatorToken, createWithVanishing);
        assertThat(deletedGroupCreate.statusCode()).isEqualTo(409);

        TenantContext.setTenantId("acme");
        assertThat(groupRepository.findById(importedPending.getId()).orElseThrow().getName())
                .isEqualTo("pending-local-rename");
        assertThat(groupRepository.findById(importedDeleted.getId()).orElseThrow().getStatus())
                .isEqualTo(GroupStatus.DELETED);

        // Deterministically verify unsynced Snowflake-only group (groupId == null) is rejected with 409 INVALID_STATE_TRANSITION
        GroupEntity unsyncedGroup = new GroupEntity();
        unsyncedGroup.setId(idGenerator.nextId().longValue());
        unsyncedGroup.setName("unsynced-snowflake-only");
        unsyncedGroup.setOrigin(GroupOrigin.AWGMENT_MANAGED);
        unsyncedGroup.setStatus(GroupStatus.ACTIVE);
        unsyncedGroup.setSyncStatus(SyncStatus.PENDING_SYNC);
        long unsyncedId = groupRepository.saveAndFlush(unsyncedGroup).getId();
        TenantContext.clear();

        HttpResponse<String> unsyncedAssignResp = sendApi(
                "PUT", "/accounts/v2/keycloak/users/" + targetUserId + "/groups", operatorToken,
                "{\"version\":0,\"groups\":[\"" + unsyncedId + "\"]}");
        assertThat(unsyncedAssignResp.statusCode()).isEqualTo(409);
        assertThat(OBJECT_MAPPER.readTree(unsyncedAssignResp.body()).path("errorCode").asText())
                .isEqualTo("INVALID_STATE_TRANSITION");

        // 3. Create Awgment-managed group via POST /groups -> RECONCILE_GROUP -> PUT /roles -> GET liveRoles
        HttpResponse<String> createResp = sendApi("POST", "/accounts/v2/groups", operatorToken, """
                {
                  "name": "platform-squad",
                  "description": "Awgment managed engineering squad"
                }
                """);
        assertThat(createResp.statusCode()).isEqualTo(201);
        JsonNode createdJson = OBJECT_MAPPER.readTree(createResp.body());
        assertThat(createdJson.path("id").isTextual()).isTrue();
        long createdId = Long.parseLong(createdJson.path("id").asText());
        assertThat(createdJson.path("origin").asText()).isEqualTo("AWGMENT_MANAGED");

        // Reconcile group creation to Keycloak
        outboxService.dispatchPendingBatch("acme", 10);

        // Fetch current version (in case async dispatch completed before explicit dispatch)
        HttpResponse<String> afterCreateGet = sendApi("GET", "/accounts/v2/groups/" + createdId, operatorToken, null);
        assertThat(afterCreateGet.statusCode()).isEqualTo(200);
        long createdVersion = OBJECT_MAPPER.readTree(afterCreateGet.body()).path("version").asLong();

        // Assign governed roles via PUT /groups/{id}/roles and reconcile
        HttpResponse<String> rolesResp = sendApi(
                "PUT", "/accounts/v2/groups/" + createdId + "/roles", operatorToken,
                "{\"version\":" + createdVersion + ",\"roles\":[\"editor\",\"viewer\"]}");
        assertThat(rolesResp.statusCode()).isEqualTo(200);
        outboxService.dispatchPendingBatch("acme", 10);

        // GET /groups/{id} returns SYNCED + Keycloak groupId + liveRoles
        HttpResponse<String> getResp = sendApi("GET", "/accounts/v2/groups/" + createdId, operatorToken, null);
        assertThat(getResp.statusCode()).isEqualTo(200);
        JsonNode getJson = OBJECT_MAPPER.readTree(getResp.body());
        assertThat(getJson.path("syncStatus").asText()).isEqualTo("SYNCED");
        assertThat(getJson.path("groupId").asText()).isNotBlank();
        assertThat(getJson.path("liveRoles")).hasSize(2);
        assertThat(List.of(
                getJson.path("liveRoles").get(0).asText(),
                getJson.path("liveRoles").get(1).asText()))
                .containsExactlyInAnyOrder("editor", "viewer");

        // Approver (awgment-account-admin) read-only GET allowed, mutations denied 403
        assertThat(sendApi("GET", "/accounts/v2/groups?origin=AWGMENT_MANAGED", approverToken, null).statusCode())
                .isEqualTo(200);
        assertThat(sendApi("GET", "/accounts/v2/groups/" + createdId, approverToken, null).statusCode())
                .isEqualTo(200);
        assertThat(sendApi("POST", "/accounts/v2/groups", approverToken, "{\"name\":\"denied\"}").statusCode())
                .isEqualTo(403);
        assertThat(sendApi("POST", "/accounts/v2/groups/sync", approverToken, null).statusCode())
                .isEqualTo(403);
    }

    private long seedActiveUser(
            String tenantId,
            String sub,
            String userName,
            String email,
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
