package com.techsophy.tsf.account.it;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.techsophy.idgenerator.IdGeneratorImpl;
import com.techsophy.tsf.account.group.GroupEntity;
import com.techsophy.tsf.account.group.GroupRepository;
import com.techsophy.tsf.account.group.GroupStatus;
import com.techsophy.tsf.account.keycloak.GroupReconcilePayload;
import com.techsophy.tsf.account.keycloak.KeycloakGroupSyncClient;
import com.techsophy.tsf.account.keycloak.ReconcileResult;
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
 * Layer-2 Testcontainers IT (PostgreSQL 16 + Keycloak 26.0.5) verifying USE_CASES.md Section 10 Scenario 4
 * (Bidirectional Group Escalation Guard, Tombstone Non-Resurrection, Atomic User Scrubbing, and Phase 4A Interop).
 */
@Testcontainers(disabledWithoutDocker = true)
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class GroupBidirectionalGovernanceIT {

    private static final ObjectMapper OBJECT_MAPPER = new ObjectMapper();
    private static final HttpClient HTTP_CLIENT = HttpClient.newHttpClient();

    @Container
    static final PostgreSQLContainer<?> POSTGRES = new PostgreSQLContainer<>("postgres:16-alpine")
            .withDatabaseName("awgment_account")
            .withUsername("awgment")
            .withPassword("awgment_test_pw");

    @Container
    static final KeycloakContainer KEYCLOAK = new KeycloakContainer("quay.io/keycloak/keycloak:26.0.5")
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
    private KeycloakGroupSyncClient keycloakGroupSyncClient;

    @Autowired
    private IdGeneratorImpl idGenerator;

    @AfterEach
    void tearDown() {
        TenantContext.clear();
    }

    @Test
    void bidirectionalGovernanceSubgroupCheckTombstoneScrubAndPhase4AInteropShouldWorkEndToEnd() throws Exception {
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

        String awgmentClientUuid = acmeRealm.clients().findByClientId("awgment-account").getFirst().getId();
        String appClientUuid = acmeRealm.clients().findByClientId("awgment-app-client").getFirst().getId();
        RoleRepresentation appViewer = acmeRealm.clients().get(appClientUuid).roles().get("viewer").toRepresentation();
        RoleRepresentation tier2OpAll = acmeRealm.clients().get(awgmentClientUuid)
                .roles().get("awgment-account-all").toRepresentation();

        // 1. Parent -> Child hierarchy with Tier 1 awgment-account-admin member inside Child
        GroupRepresentation govParentRep = new GroupRepresentation();
        govParentRep.setName("gov-parent");
        String govParentKcId = CreatedResponseUtil.getCreatedId(acmeRealm.groups().add(govParentRep));
        acmeRealm.groups().group(govParentKcId).roles().clientLevel(appClientUuid).add(List.of(appViewer));

        GroupRepresentation govChildRep = new GroupRepresentation();
        govChildRep.setName("gov-child");
        String govChildKcId = CreatedResponseUtil.getCreatedId(
                acmeRealm.groups().group(govParentKcId).subGroup(govChildRep));
        acmeRealm.users().get(approverSub).joinGroup(govChildKcId);

        // 2. Protected group flagged via attribute awgment_protected_group=true
        GroupRepresentation protectedRep = new GroupRepresentation();
        protectedRep.setName("protected-exec");
        protectedRep.setAttributes(Map.of("awgment_protected_group", List.of("true")));
        String protectedKcId = CreatedResponseUtil.getCreatedId(acmeRealm.groups().add(protectedRep));

        // 3. Operator self-authority group
        GroupRepresentation selfOpRep = new GroupRepresentation();
        selfOpRep.setName("self-op-group");
        String selfOpKcId = CreatedResponseUtil.getCreatedId(acmeRealm.groups().add(selfOpRep));
        acmeRealm.groups().group(selfOpKcId).roles().clientLevel(awgmentClientUuid).add(List.of(tier2OpAll));
        acmeRealm.users().get(operatorSub).joinGroup(selfOpKcId);

        String operatorToken = fetchToken("acme", Map.of(
                "grant_type", "password",
                "client_id", "awgment-web",
                "client_secret", "awgment-web-dev-secret",
                "username", "acme-operator",
                "password", "OperatorDev!"
        ));

        // Sync groups from Keycloak into tp_group
        HttpResponse<String> syncResp = sendApi("POST", "/accounts/v2/groups/sync", operatorToken, null);
        assertThat(syncResp.statusCode()).isEqualTo(200);
        assertThat(OBJECT_MAPPER.readTree(syncResp.body()).path("created").asInt()).isEqualTo(4);

        long parentId = findGroupIdByName(operatorToken, "gov-parent");
        long childId = findGroupIdByName(operatorToken, "gov-child");
        long protectedId = findGroupIdByName(operatorToken, "protected-exec");
        long selfOpId = findGroupIdByName(operatorToken, "self-op-group");

        // Scenario 4a: Operator blocked with 403 HIGHER_TIER_MEMBER_AFFECTED on Parent (descendant has Tier 1 member)
        HttpResponse<String> putParentRolesResp = sendApi(
                "PUT", "/accounts/v2/groups/" + parentId + "/roles", operatorToken,
                "{\"version\":0,\"roles\":[\"editor\"]}");
        assertThat(putParentRolesResp.statusCode()).isEqualTo(403);
        assertThat(OBJECT_MAPPER.readTree(putParentRolesResp.body()).path("errorCode").asText())
                .isEqualTo("HIGHER_TIER_MEMBER_AFFECTED");

        HttpResponse<String> putParentResp = sendApi(
                "PUT", "/accounts/v2/groups/" + parentId, operatorToken,
                "{\"name\":\"gov-parent-renamed\",\"version\":0}");
        assertThat(putParentResp.statusCode()).isEqualTo(403);
        assertThat(OBJECT_MAPPER.readTree(putParentResp.body()).path("errorCode").asText())
                .isEqualTo("HIGHER_TIER_MEMBER_AFFECTED");

        HttpResponse<String> deleteParentBlockedResp = sendApi(
                "DELETE", "/accounts/v2/groups/" + parentId, operatorToken, null);
        assertThat(deleteParentBlockedResp.statusCode()).isEqualTo(403);
        assertThat(OBJECT_MAPPER.readTree(deleteParentBlockedResp.body()).path("errorCode").asText())
                .isEqualTo("HIGHER_TIER_MEMBER_AFFECTED");

        // Scenario 4b: Protected group blocked with 403 HIGHER_TIER_MEMBER_AFFECTED on PUT /roles, PUT, DELETE
        assertErrorCode(sendApi("PUT", "/accounts/v2/groups/" + protectedId + "/roles", operatorToken,
                "{\"version\":0,\"roles\":[\"viewer\"]}"), 403, "HIGHER_TIER_MEMBER_AFFECTED");
        assertErrorCode(sendApi("PUT", "/accounts/v2/groups/" + protectedId, operatorToken,
                "{\"name\":\"protected-renamed\",\"version\":0}"), 403, "HIGHER_TIER_MEMBER_AFFECTED");
        assertErrorCode(sendApi("DELETE", "/accounts/v2/groups/" + protectedId, operatorToken, null),
                403, "HIGHER_TIER_MEMBER_AFFECTED");

        // Scenario 4c: Self-action governance strip -> 403 SELF_ACTION_FORBIDDEN
        assertErrorCode(sendApi("PUT", "/accounts/v2/groups/" + selfOpId + "/roles", operatorToken,
                "{\"version\":0,\"roles\":[\"viewer\"]}"), 403, "SELF_ACTION_FORBIDDEN");
        assertErrorCode(sendApi("DELETE", "/accounts/v2/groups/" + selfOpId, operatorToken, null),
                403, "SELF_ACTION_FORBIDDEN");

        // Remove Tier 1 approver from gov-child so we can test GROUP_HAS_SUBGROUPS & leaf deletion + scrub
        acmeRealm.users().get(approverSub).leaveGroup(govChildKcId);

        // Assign gov-child to targetUser via Phase 4A UC-KC-04 using Snowflake ID
        HttpResponse<String> assignGroupResp = sendApi(
                "PUT", "/accounts/v2/keycloak/users/" + targetUserId + "/groups", operatorToken,
                "{\"version\":0,\"groups\":[\"" + childId + "\"]}");
        assertThat(assignGroupResp.statusCode()).isEqualTo(200);
        outboxService.dispatchPendingBatch("acme", 5);
        assertThat(acmeRealm.users().get(userSub).groups())
                .extracting(GroupRepresentation::getId)
                .containsExactly(govChildKcId);

        // Scenario 4d: Deleting parent with active subgroups returns 409 GROUP_HAS_SUBGROUPS
        assertErrorCode(sendApi("DELETE", "/accounts/v2/groups/" + parentId, operatorToken, null),
                409, "GROUP_HAS_SUBGROUPS");

        // Scenario 4e: Leaf DELETE returns 204, tombstones tp_group, atomically scrubs tp_user.desired_groups
        HttpResponse<String> deleteChildResp = sendApi(
                "DELETE", "/accounts/v2/groups/" + childId, operatorToken, null);
        assertThat(deleteChildResp.statusCode()).isEqualTo(204);
        assertThat(deleteChildResp.body()).isEmpty();

        TenantContext.setTenantId("acme");
        GroupEntity deletedChild = groupRepository.findById(childId).orElseThrow();
        assertThat(deletedChild.getStatus()).isEqualTo(GroupStatus.DELETED);
        UserEntity scrubbedUser = userRepository.findById(targetUserId).orElseThrow();
        assertThat(scrubbedUser.getDesiredGroups()).isEmpty();
        TenantContext.clear();

        // GET on tombstoned group returns 404; Phase 4A UC-KC-04 rejects tombstoned Snowflake ID & KC UUID with 409
        assertErrorCode(sendApi("GET", "/accounts/v2/groups/" + childId, operatorToken, null),
                404, "RESOURCE_NOT_FOUND");
        assertErrorCode(sendApi("PUT", "/accounts/v2/keycloak/users/" + targetUserId + "/groups", operatorToken,
                "{\"version\":1,\"groups\":[\"" + childId + "\"]}"), 409, "INVALID_STATE_TRANSITION");
        assertErrorCode(sendApi("PUT", "/accounts/v2/keycloak/users/" + targetUserId + "/groups", operatorToken,
                "{\"version\":1,\"groups\":[\"" + govChildKcId + "\"]}"), 409, "INVALID_STATE_TRANSITION");

        // Dispatch outbox -> removes gov-child from Keycloak
        outboxService.dispatchPendingBatch("acme", 5);
        assertThat(acmeRealm.groups().group(govParentKcId).getSubGroups(0, 20, false)).isEmpty();

        // Stale active-payload reconcile or re-sync never resurrects tombstoned gov-child
        ReconcileResult staleDeleteReconcile = keycloakGroupSyncClient.reconcileGroup(
                "acme", new GroupReconcilePayload(
                        childId, govChildKcId, "gov-child", null, false, GroupStatus.DELETED, List.of(), 2L));
        assertThat(staleDeleteReconcile.fenced()).isFalse();
        assertThat(acmeRealm.groups().group(govParentKcId).getSubGroups(0, 20, false)).isEmpty();

        HttpResponse<String> resyncResp = sendApi("POST", "/accounts/v2/groups/sync", operatorToken, null);
        assertThat(resyncResp.statusCode()).isEqualTo(200);
        TenantContext.setTenantId("acme");
        assertThat(groupRepository.findById(childId).orElseThrow().getStatus()).isEqualTo(GroupStatus.DELETED);
        TenantContext.clear();

        // Now parent has no subgroups -> DELETE parent succeeds with 204 and removes parent from KC on dispatch
        assertThat(sendApi("DELETE", "/accounts/v2/groups/" + parentId, operatorToken, null).statusCode())
                .isEqualTo(204);
        outboxService.dispatchPendingBatch("acme", 5);
        List<GroupRepresentation> remainingTopGroups = acmeRealm.groups().groups(0, 50);
        assertThat(remainingTopGroups).extracting(GroupRepresentation::getId)
                .doesNotContain(govParentKcId)
                .contains(protectedKcId);
    }

    private long findGroupIdByName(String token, String name) throws Exception {
        HttpResponse<String> resp = sendApi(
                "GET",
                "/accounts/v2/groups?q=" + URLEncoder.encode(name, StandardCharsets.UTF_8) + "&size=50",
                token,
                null
        );
        assertThat(resp.statusCode()).isEqualTo(200);
        for (JsonNode node : OBJECT_MAPPER.readTree(resp.body()).path("content")) {
            if (name.equals(node.path("name").asText())) {
                return node.path("id").asLong();
            }
        }
        throw new AssertionError("Group '" + name + "' not found in response: " + resp.body());
    }

    private static void assertErrorCode(HttpResponse<String> response, int expectedStatus, String expectedCode)
            throws Exception {
        assertThat(response.statusCode()).isEqualTo(expectedStatus);
        assertThat(OBJECT_MAPPER.readTree(response.body()).path("errorCode").asText()).isEqualTo(expectedCode);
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
