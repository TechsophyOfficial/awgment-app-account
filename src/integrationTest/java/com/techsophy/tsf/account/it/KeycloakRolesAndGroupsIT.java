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
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.keycloak.admin.client.CreatedResponseUtil;
import org.keycloak.representations.idm.GroupRepresentation;
import org.keycloak.representations.idm.RoleRepresentation;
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
import java.util.Set;
import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Layer-2 Testcontainers IT (PostgreSQL 16 + Keycloak 26.0.5) verifying Phase 4A UC-KC-01..04 end-to-end:
 * - UC-KC-01: Paginated role listing with recursive composite closure tiers & assignableByCaller
 * - UC-KC-02: Governed client role creation on manageable clients (awgment-app-client)
 * - UC-KC-03: Governed user role assignment + coalesced outbox reconciliation to Keycloak 26
 * - UC-KC-04: Governed user group assignment with ancestor-chain + composite-role inspection,
 *   joinGroup/leaveGroup reconciliation, and null desiredGroups preservation
 */
@Testcontainers(disabledWithoutDocker = true)
@ActiveProfiles("local")
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class KeycloakRolesAndGroupsIT {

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
    private OutboxService outboxService;

    @Autowired
    private IdGeneratorImpl idGenerator;

    @AfterEach
    void tearDown() {
        TenantContext.clear();
    }

    @Test
    void governedRolesClientRoleCreationUserRolesAndAncestorGroupsShouldWorkEndToEnd() throws Exception {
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
        String operatorSub = acmeRealm.users().searchByUsername("acme-operator", true).getFirst().getId();
        String userSub = acmeRealm.users().searchByUsername("acme-user", true).getFirst().getId();
        String approverSub = acmeRealm.users().searchByUsername("acme-approver", true).getFirst().getId();

        seedActiveUser("acme", approverSub, "acme-approver", "approver" + "@" + "acme.invalid",
                IdentitySource.KEYCLOAK_LOCAL, List.of("awgment-account-admin"));
        long opId = seedActiveUser("acme", operatorSub, "acme-operator", "operator" + "@" + "acme.invalid",
                IdentitySource.KEYCLOAK_LOCAL, List.of("awgment-account-all"));
        long targetId = seedActiveUser("acme", userSub, "acme-user", "member" + "@" + "acme.invalid",
                IdentitySource.KEYCLOAK_LOCAL, List.of("awgment-user"));

        // Setup composite roles & parent/child group hierarchy in live Keycloak 26
        String awgmentClientUuid = acmeRealm.clients().findByClientId("awgment-account").getFirst().getId();
        String appClientUuid = acmeRealm.clients().findByClientId("awgment-app-client").getFirst().getId();
        RoleRepresentation tier1Admin = acmeRealm.clients().get(awgmentClientUuid)
                .roles().get("awgment-account-admin").toRepresentation();
        RoleRepresentation tier2AclRead = acmeRealm.clients().get(awgmentClientUuid)
                .roles().get("awgment-acl-read").toRepresentation();
        RoleRepresentation appEditor = acmeRealm.clients().get(appClientUuid)
                .roles().get("editor").toRepresentation();
        RoleRepresentation appViewer = acmeRealm.clients().get(appClientUuid)
                .roles().get("viewer").toRepresentation();

        RoleRepresentation tier1Bridge = new RoleRepresentation("app-tier1-bridge", "Composite Tier 1 bridge", true);
        acmeRealm.clients().get(appClientUuid).roles().create(tier1Bridge);
        acmeRealm.clients().get(appClientUuid).roles().get("app-tier1-bridge").addComposites(List.of(tier1Admin));

        RoleRepresentation tier2Bridge = new RoleRepresentation("realm-acl-bridge", "Composite ACL read", true);
        acmeRealm.roles().create(tier2Bridge);
        acmeRealm.roles().get("realm-acl-bridge").addComposites(List.of(tier2AclRead));

        // Parent group holding composite Tier 1 role -> child subgroup holding Tier 3 viewer
        GroupRepresentation secParent = new GroupRepresentation();
        secParent.setName("security-parent");
        String secParentId = CreatedResponseUtil.getCreatedId(acmeRealm.groups().add(secParent));
        RoleRepresentation createdBridge = acmeRealm.clients().get(appClientUuid)
                .roles().get("app-tier1-bridge").toRepresentation();
        acmeRealm.groups().group(secParentId).roles().clientLevel(appClientUuid).add(List.of(createdBridge));

        GroupRepresentation secChild = new GroupRepresentation();
        secChild.setName("engineering-child");
        String secChildId = CreatedResponseUtil.getCreatedId(
                acmeRealm.groups().group(secParentId).subGroup(secChild));
        acmeRealm.groups().group(secChildId).roles().clientLevel(appClientUuid).add(List.of(appViewer));

        // Pure Tier 3 parent -> child group hierarchy
        GroupRepresentation appParent = new GroupRepresentation();
        appParent.setName("app-parent");
        String appParentId = CreatedResponseUtil.getCreatedId(acmeRealm.groups().add(appParent));
        acmeRealm.groups().group(appParentId).roles().clientLevel(appClientUuid).add(List.of(appViewer));

        GroupRepresentation appChild = new GroupRepresentation();
        appChild.setName("app-child");
        String appChildId = CreatedResponseUtil.getCreatedId(
                acmeRealm.groups().group(appParentId).subGroup(appChild));
        acmeRealm.groups().group(appChildId).roles().clientLevel(appClientUuid).add(List.of(appEditor));

        String operatorToken = fetchToken("acme", Map.of(
                "grant_type", "password",
                "client_id", "awgment-web",
                "client_secret", "awgment-web-dev-secret",
                "username", "acme-operator",
                "password", "OperatorDev!"
        ));
        String userToken = fetchToken("acme", Map.of(
                "grant_type", "password",
                "client_id", "awgment-web",
                "client_secret", "awgment-web-dev-secret",
                "username", "acme-user",
                "password", "MemberDev!"
        ));

        // 1. UC-KC-01: List roles with tiers & assignableByCaller
        HttpResponse<String> listResp = sendApi(
                "GET", "/accounts/v2/keycloak/roles?page=0&size=50", operatorToken, null);
        assertThat(listResp.statusCode()).isEqualTo(200);
        JsonNode rolesContent = OBJECT_MAPPER.readTree(listResp.body()).path("content");
        JsonNode bridgeNode = findByName(rolesContent, "app-tier1-bridge");
        assertThat(bridgeNode.path("tier").asInt()).isEqualTo(1);
        assertThat(bridgeNode.path("assignableByCaller").asBoolean()).isFalse();
        assertThat(bridgeNode.path("composite").asBoolean()).isTrue();

        JsonNode aclBridgeNode = findByName(rolesContent, "realm-acl-bridge");
        assertThat(aclBridgeNode.path("tier").asInt()).isEqualTo(2);
        assertThat(aclBridgeNode.path("assignableByCaller").asBoolean()).isFalse();

        JsonNode editorNode = findByName(rolesContent, "editor");
        assertThat(editorNode.path("tier").asInt()).isEqualTo(3);
        assertThat(editorNode.path("assignableByCaller").asBoolean()).isTrue();

        // 2. UC-KC-02: Create client role on manageable client; reject reserved & forbidden clients
        assertThat(sendApi("POST", "/accounts/v2/keycloak/awgment-account/roles", operatorToken,
                "{\"name\":\"blocked-role\"}").statusCode()).isEqualTo(403);
        assertThat(sendApi("POST", "/accounts/v2/keycloak/awgment-app-client/roles", operatorToken,
                "{\"name\":\"awgment-reserved\"}").statusCode()).isEqualTo(403);

        HttpResponse<String> createRoleResp = sendApi(
                "POST", "/accounts/v2/keycloak/awgment-app-client/roles", operatorToken,
                "{\"name\":\"qa-reviewer\",\"description\":\"QA Reviewer\"}");
        assertThat(createRoleResp.statusCode()).isEqualTo(201);
        assertThat(OBJECT_MAPPER.readTree(createRoleResp.body()).path("tier").asInt()).isEqualTo(3);
        assertThat(sendApi("POST", "/accounts/v2/keycloak/awgment-app-client/roles", operatorToken,
                "{\"name\":\"qa-reviewer\"}").statusCode()).isEqualTo(409);

        // 3. UC-KC-03: Update user roles -> rejects Tier 1 composite, unknown role, self-action, stale version;
        //    commits valid Tier 3 roles and reconciles to Keycloak 26
        assertThat(sendApi("PUT", "/accounts/v2/keycloak/users/" + targetId + "/roles", operatorToken,
                "{\"version\":0,\"roles\":[\"app-tier1-bridge\"]}").statusCode()).isEqualTo(403);
        assertThat(sendApi("PUT", "/accounts/v2/keycloak/users/" + targetId + "/roles", operatorToken,
                "{\"version\":0,\"roles\":[\"no-such-role\"]}").statusCode()).isEqualTo(400);
        assertThat(sendApi("PUT", "/accounts/v2/keycloak/users/" + opId + "/roles", operatorToken,
                "{\"version\":0,\"roles\":[\"viewer\"]}").statusCode()).isEqualTo(403);
        assertThat(sendApi("PUT", "/accounts/v2/keycloak/users/" + targetId + "/roles", userToken,
                "{\"version\":0,\"roles\":[\"viewer\"]}").statusCode()).isEqualTo(403);

        HttpResponse<String> updateRolesResp = sendApi(
                "PUT", "/accounts/v2/keycloak/users/" + targetId + "/roles", operatorToken,
                "{\"version\":0,\"roles\":[\"awgment-user\",\"qa-reviewer\"]}");
        assertThat(updateRolesResp.statusCode()).isEqualTo(200);
        long vAfterRoles = OBJECT_MAPPER.readTree(updateRolesResp.body()).path("version").asLong();

        // Stale version fails with 409
        assertThat(sendApi("PUT", "/accounts/v2/keycloak/users/" + targetId + "/roles", operatorToken,
                "{\"version\":0,\"roles\":[\"viewer\"]}").statusCode()).isEqualTo(409);

        outboxService.dispatchPendingBatch("acme", 5);
        Set<String> kcAppRoles = acmeRealm.users().get(userSub).roles().clientLevel(appClientUuid).listAll()
                .stream().map(RoleRepresentation::getName).collect(Collectors.toSet());
        assertThat(kcAppRoles).containsExactlyInAnyOrder("qa-reviewer");

        // 4. UC-KC-04: Ancestor-checked user group assignment + join/leave reconciliation + null preservation
        // Child subgroup whose parent holds Tier 1 composite must be rejected with 403 ROLE_ESCALATION_FORBIDDEN
        HttpResponse<String> badGroupResp = sendApi(
                "PUT", "/accounts/v2/keycloak/users/" + targetId + "/groups", operatorToken,
                "{\"version\":" + vAfterRoles + ",\"groups\":[\"" + secChildId + "\"]}");
        assertThat(badGroupResp.statusCode()).isEqualTo(403);
        assertThat(OBJECT_MAPPER.readTree(badGroupResp.body()).path("errorCode").asText())
                .isEqualTo("ROLE_ESCALATION_FORBIDDEN");

        // Missing group UUID -> 404 RESOURCE_NOT_FOUND
        assertThat(sendApi("PUT", "/accounts/v2/keycloak/users/" + targetId + "/groups", operatorToken,
                "{\"version\":" + vAfterRoles + ",\"groups\":[\"00000000-0000-0000-0000-000000000000\"]}")
                .statusCode()).isEqualTo(404);

        // Assign Tier 3 child group -> 200 OK & reconciled to Keycloak via joinGroup
        HttpResponse<String> goodGroupResp = sendApi(
                "PUT", "/accounts/v2/keycloak/users/" + targetId + "/groups", operatorToken,
                "{\"version\":" + vAfterRoles + ",\"groups\":[\"" + appChildId + "\"]}");
        assertThat(goodGroupResp.statusCode()).isEqualTo(200);
        long vAfterGroup = OBJECT_MAPPER.readTree(goodGroupResp.body()).path("version").asLong();

        outboxService.dispatchPendingBatch("acme", 5);
        Set<String> kcGroupIds = acmeRealm.users().get(userSub).groups()
                .stream().map(GroupRepresentation::getId).collect(Collectors.toSet());
        assertThat(kcGroupIds).containsExactly(appChildId);

        // Clear desiredGroups -> reconciled via leaveGroup
        HttpResponse<String> clearGroupResp = sendApi(
                "PUT", "/accounts/v2/keycloak/users/" + targetId + "/groups", operatorToken,
                "{\"version\":" + vAfterGroup + ",\"groups\":[]}");
        assertThat(clearGroupResp.statusCode()).isEqualTo(200);
        outboxService.dispatchPendingBatch("acme", 5);
        assertThat(acmeRealm.users().get(userSub).groups()).isEmpty();

        // PR-9: Non-higher-tier user with desiredGroups == null keeps KC-side group membership untouched during profile reconcile
        org.keycloak.representations.idm.UserRepresentation nullGroupsKcUser =
                new org.keycloak.representations.idm.UserRepresentation();
        nullGroupsKcUser.setUsername("null-groups-user");
        nullGroupsKcUser.setEmail("null.groups" + "@" + "acme.invalid");
        nullGroupsKcUser.setFirstName("Null");
        nullGroupsKcUser.setLastName("Groups");
        nullGroupsKcUser.setEnabled(true);
        String nullGroupsSub = CreatedResponseUtil.getCreatedId(acmeRealm.users().create(nullGroupsKcUser));
        long nullGroupsUserId = seedActiveUser("acme", nullGroupsSub, "null-groups-user",
                "null.groups" + "@" + "acme.invalid", IdentitySource.KEYCLOAK_LOCAL, List.of("awgment-user"));

        acmeRealm.users().get(nullGroupsSub).joinGroup(appParentId);
        HttpResponse<String> updateNullGroupsUserResp = sendApi(
                "PUT", "/accounts/v2/users/" + nullGroupsUserId, operatorToken,
                "{\"firstName\":\"Updated\",\"version\":0}");
        assertThat(updateNullGroupsUserResp.statusCode()).isEqualTo(200);
        outboxService.dispatchPendingBatch("acme", 5);
        assertThat(acmeRealm.users().get(nullGroupsSub).groups())
                .extracting(GroupRepresentation::getId).containsExactly(appParentId);
        TenantContext.setTenantId("acme");
        assertThat(userRepository.findById(nullGroupsUserId).orElseThrow().getDesiredGroups()).isNull();
        TenantContext.clear();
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
            entity.setIdentitySource(source);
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

    private static JsonNode findByName(JsonNode content, String name) {
        for (JsonNode item : content) {
            if (name.equals(item.path("name").asText())) {
                return item;
            }
        }
        throw new AssertionError("Expected role '" + name + "' in response: " + content);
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
