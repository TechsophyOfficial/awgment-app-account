package com.techsophy.tsf.account.it;

import com.techsophy.tsf.account.KeycloakTestImage;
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
 * Layer-2 Testcontainers IT (PostgreSQL 16 + Keycloak 26.0.5) verifying USE_CASES.md Section 10 Scenario 4
 * (Bidirectional Group Escalation Guard, Tombstone Non-Resurrection, Atomic User Scrubbing, and Phase 4A Interop).
 */
@Testcontainers(disabledWithoutDocker = true)
@ActiveProfiles("local")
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

        // P1-2: Paused RECONCILE_GROUP(ACTIVE, v1) executing AFTER DELETE /groups/{id} (DELETED, v2)
        // must fence and leave ZERO orphan group in Keycloak!
        HttpResponse<String> createPausedResp = sendApi("POST", "/accounts/v2/groups", operatorToken, """
                {"name": "paused-worker-group", "description": "pause test"}
                """);
        assertThat(createPausedResp.statusCode()).isEqualTo(201);
        JsonNode pausedCreatedJson = OBJECT_MAPPER.readTree(createPausedResp.body());
        assertThat(pausedCreatedJson.path("id").isTextual()).isTrue();
        long pausedGroupId = Long.parseLong(pausedCreatedJson.path("id").asText());
        outboxService.dispatchPendingBatch("acme", 10);

        TenantContext.setTenantId("acme");
        GroupEntity pausedSynced = groupRepository.findById(pausedGroupId).orElseThrow();
        String pausedKcId = pausedSynced.getGroupId();
        TenantContext.clear();
        assertThat(pausedKcId).isNotBlank();

        // Tombstone group -> DELETED (v2) and reconcile delete to KC
        assertThat(sendApi("DELETE", "/accounts/v2/groups/" + pausedGroupId, operatorToken, null).statusCode())
                .isEqualTo(204);
        outboxService.dispatchPendingBatch("acme", 10);
        assertThat(acmeRealm.groups().groups(0, 50))
                .extracting(GroupRepresentation::getName)
                .doesNotContain("paused-worker-group");

        // Now paused worker wakes up with stale ACTIVE v1 payload referencing deleted pausedKcId -> MUST fence, zero KC orphan!
        ReconcileResult staleActiveResult = keycloakGroupSyncClient.reconcileGroup(
                "acme", new GroupReconcilePayload(
                        pausedGroupId, pausedKcId, "paused-worker-group", "pause test",
                        false, GroupStatus.ACTIVE, List.of(), 1L));
        assertThat(staleActiveResult.fenced()).isTrue();
        assertThat(acmeRealm.groups().groups(0, 50))
                .extracting(GroupRepresentation::getName)
                .doesNotContain("paused-worker-group");

        // P1-3: Pending/unsynced RECONCILE_USER & pre-staged EXTERNAL_IDP Tier 1 admin in tp_user.desired_groups
        // block operator with 403 HIGHER_TIER_MEMBER_AFFECTED BEFORE outbox syncs to Keycloak!
        HttpResponse<String> createPendTargetResp = sendApi("POST", "/accounts/v2/groups", operatorToken, """
                {"name": "pending-gov-target", "description": "pending member guard"}
                """);
        assertThat(createPendTargetResp.statusCode()).isEqualTo(201);
        JsonNode pendCreatedJson = OBJECT_MAPPER.readTree(createPendTargetResp.body());
        assertThat(pendCreatedJson.path("id").isTextual()).isTrue();
        long pendTargetId = Long.parseLong(pendCreatedJson.path("id").asText());
        outboxService.dispatchPendingBatch("acme", 10);
        TenantContext.setTenantId("acme");
        String pendTargetKcId = groupRepository.findById(pendTargetId).orElseThrow().getGroupId();
        TenantContext.clear();

        // Pre-staged EXTERNAL_IDP Tier 1 admin (keycloak_sub == null) assigned to pending-gov-target
        TenantContext.setTenantId("acme");
        UserEntity preStagedExtAdmin = new UserEntity();
        preStagedExtAdmin.setId(idGenerator.nextId().longValue());
        preStagedExtAdmin.setKeycloakSub(null);
        preStagedExtAdmin.setUserName("ext.tier1.admin");
        preStagedExtAdmin.setEmailId("ext.tier1" + "@" + "acme.invalid");
        preStagedExtAdmin.setFirstName("Ext");
        preStagedExtAdmin.setLastName("Admin");
        preStagedExtAdmin.setIdentitySource(IdentitySource.EXTERNAL_IDP);
        preStagedExtAdmin.setIdpAlias("entra-id");
        preStagedExtAdmin.setProvisioningMode(ProvisioningMode.DIRECT_OPERATOR);
        preStagedExtAdmin.setStatus(UserStatus.ACTIVE);
        preStagedExtAdmin.setDesiredRoles(List.of("awgment-account-admin"));
        preStagedExtAdmin.setDesiredGroups(List.of(pendTargetKcId));
        preStagedExtAdmin.setSyncVersion(1L);
        preStagedExtAdmin.setSyncedVersion(1L);
        preStagedExtAdmin.setSyncStatus(SyncStatus.SYNCED);
        long preStagedId = userRepository.saveAndFlush(preStagedExtAdmin).getId();
        TenantContext.clear();

        assertErrorCode(sendApi("PUT", "/accounts/v2/groups/" + pendTargetId + "/roles", operatorToken,
                "{\"version\":1,\"roles\":[\"viewer\"]}"), 403, "HIGHER_TIER_MEMBER_AFFECTED");
        assertErrorCode(sendApi("DELETE", "/accounts/v2/groups/" + pendTargetId, operatorToken, null),
                403, "HIGHER_TIER_MEMBER_AFFECTED");

        // Clean up pre-staged Tier 1 user so we can test P2-1 & P3-5 cleanly
        TenantContext.setTenantId("acme");
        userRepository.deleteById(preStagedId);
        TenantContext.clear();

        // P2-1: Subgroup with ancestor carrying Tier 2 unowned role (awgment-acl-read) allows Tier 3 child role update!
        RoleRepresentation aclReadRole = acmeRealm.clients().get(awgmentClientUuid)
                .roles().get("awgment-acl-read").toRepresentation();
        GroupRepresentation p2AncRep = new GroupRepresentation();
        p2AncRep.setName("p2-anc-acl");
        String p2AncKcId = CreatedResponseUtil.getCreatedId(acmeRealm.groups().add(p2AncRep));
        acmeRealm.groups().group(p2AncKcId).roles().clientLevel(awgmentClientUuid).add(List.of(aclReadRole));

        GroupRepresentation p2ChildRep = new GroupRepresentation();
        p2ChildRep.setName("p2-child-tier3");
        String p2ChildKcId = CreatedResponseUtil.getCreatedId(
                acmeRealm.groups().group(p2AncKcId).subGroup(p2ChildRep));
        acmeRealm.groups().group(p2ChildKcId).roles().clientLevel(appClientUuid).add(List.of(appViewer));

        assertThat(sendApi("POST", "/accounts/v2/groups/sync", operatorToken, null).statusCode()).isEqualTo(200);
        long p2ChildId = findGroupIdByName(operatorToken, "p2-child-tier3");
        HttpResponse<String> p2ChildUpdateResp = sendApi(
                "PUT", "/accounts/v2/groups/" + p2ChildId + "/roles", operatorToken,
                "{\"version\":0,\"roles\":[\"viewer\",\"editor\"]}");
        assertThat(p2ChildUpdateResp.statusCode()).isEqualTo(200);

        // P3-5: Live PG16 test exercising PG_SCRUB_SINGLE_ID_SQL on an unsynced group (group_id == null)
        TenantContext.setTenantId("acme");
        GroupEntity unsyncedScrubGroup = new GroupEntity();
        unsyncedScrubGroup.setId(idGenerator.nextId().longValue());
        unsyncedScrubGroup.setName("unsynced-single-scrub");
        unsyncedScrubGroup.setGroupId(null);
        unsyncedScrubGroup.setOrigin(com.techsophy.tsf.account.group.GroupOrigin.AWGMENT_MANAGED);
        unsyncedScrubGroup.setStatus(GroupStatus.ACTIVE);
        unsyncedScrubGroup.setSyncStatus(SyncStatus.PENDING_SYNC);
        long unsyncedScrubId = groupRepository.saveAndFlush(unsyncedScrubGroup).getId();

        UserEntity scrubTargetUser = userRepository.findById(targetUserId).orElseThrow();
        scrubTargetUser.setDesiredGroups(List.of(String.valueOf(unsyncedScrubId), "keep-me-marker"));
        userRepository.saveAndFlush(scrubTargetUser);
        TenantContext.clear();

        assertThat(sendApi("DELETE", "/accounts/v2/groups/" + unsyncedScrubId, operatorToken, null).statusCode())
                .isEqualTo(204);
        TenantContext.setTenantId("acme");
        assertThat(userRepository.findById(targetUserId).orElseThrow().getDesiredGroups())
                .containsExactly("keep-me-marker");
        TenantContext.clear();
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
                assertThat(node.path("id").isTextual()).isTrue();
                return Long.parseLong(node.path("id").asText());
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
