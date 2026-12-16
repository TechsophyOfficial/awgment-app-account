package com.techsophy.tsf.account.it;

import com.techsophy.tsf.account.KeycloakTestImage;
import com.techsophy.tsf.account.group.GroupStatus;
import com.techsophy.tsf.account.keycloak.GroupReconcilePayload;
import com.techsophy.tsf.account.keycloak.KeycloakGroupSyncClient;
import com.techsophy.tsf.account.keycloak.KeycloakRealmClient;
import com.techsophy.tsf.account.keycloak.KeycloakRealmContractVerifier;
import com.techsophy.tsf.account.keycloak.KeycloakUserSyncClient;
import com.techsophy.tsf.account.keycloak.ReconcileResult;
import com.techsophy.tsf.account.keycloak.UserReconcilePayload;
import com.techsophy.tsf.account.user.IdentitySource;
import com.techsophy.tsf.account.user.UserStatus;
import dasniko.testcontainers.keycloak.KeycloakContainer;
import org.junit.jupiter.api.Test;
import jakarta.ws.rs.core.Response;
import org.keycloak.admin.client.CreatedResponseUtil;
import org.keycloak.representations.idm.GroupRepresentation;
import org.keycloak.representations.idm.UserRepresentation;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Proves the least-privilege per-realm service client of awgment-keycloak (awgment-admin-sync, client credentials, realm
 * acme) can run this service's real KeycloakRealmContractVerifier and user and group sync clients, and that its token
 * cannot be used on another tenant realm. The realms are the ones awgment-keycloak renders from its own templates.
 * Run through the keycloakCompatTest Gradle task; it needs AWGMENT_KEYCLOAK_DIR (and optionally KC_IMAGE).
 */
@Testcontainers(disabledWithoutDocker = true)
@ActiveProfiles("local")
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.NONE)
class AwgmentKeycloakAdminSyncCompat {

    private static final String BASE = "http://localhost:3000";

    @Container
    static final PostgreSQLContainer<?> POSTGRES = new PostgreSQLContainer<>("postgres:16-alpine")
            .withDatabaseName("awgment_account")
            .withUsername("awgment")
            .withPassword("awgment_test_pw");

    @Container
    static final KeycloakContainer KEYCLOAK = new KeycloakContainer(KeycloakTestImage.name())
            .withFeaturesDisabled("organization")
            .withEnv("AWGMENT_WEB_REDIRECT_URI", BASE + "/*")
            .withEnv("AWGMENT_WEB_ORIGIN", BASE)
            .withEnv("AWGMENT_SERVICE_CLIENT_SECRET", "compat-service-secret")
            .withEnv("AWGMENT_ADMIN_SYNC_SECRET", "compat-sync-secret")
            .withEnv("MOCK_ENTRA_CLIENT_SECRET", "compat-mock-secret")
            .withEnv("MOCK_ENTRA_USER_PASSWORD", "Compat-Mock-Pass-1")
            .withEnv("AWGMENT_BRAND_ALLOWED_ORIGINS", "https://cdn.brand.test")
            .withRealmImportFiles(
                    "awgment-realms/platform-realm.json",
                    "awgment-realms/acme-realm.json",
                    "awgment-realms/beta-realm.json",
                    "awgment-realms/mock-entra-realm.json",
                    "awgment-realms/mock-entra-b-realm.json"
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
        // The same credentials the service uses in production: the per-realm awgment-admin-sync client (client credentials).
        registry.add("awgment.keycloak.admin.realm", () -> "acme");
        registry.add("awgment.keycloak.admin.client-id", () -> "awgment-admin-sync");
        registry.add("awgment.keycloak.admin.client-secret", () -> "compat-sync-secret");
        registry.add("awgment.keycloak.admin.username", () -> "");
        registry.add("awgment.keycloak.admin.password", () -> "");
    }

    @Autowired
    private KeycloakRealmClient realmClient;

    @Autowired
    private KeycloakRealmContractVerifier verifier;

    @Autowired
    private KeycloakUserSyncClient userSyncClient;

    @Autowired
    private KeycloakGroupSyncClient groupSyncClient;

    @Test
    void adminSyncClientRunsTheContractVerifierOnItsOwnRealm() {
        assertThatCode(() -> verifier.verify(realmClient.fetchRealmContract("acme"))).doesNotThrowAnyException();
    }

    @Test
    void adminSyncClientReconcilesAndRevokesAUser() {
        UserReconcilePayload payload = new UserReconcilePayload(
                990101L, null, "sync.user", "sync.user@acme.test", "Sync", "User", "en",
                UserStatus.ACTIVE, IdentitySource.KEYCLOAK_LOCAL, List.of(), 1L);
        ReconcileResult result = userSyncClient.reconcileUser("acme", payload);
        assertThat(result.keycloakSub()).isNotBlank();
        assertThat(result.fenced()).isFalse();
        assertThat(userSyncClient.fetchUserEffectiveRoles("acme", result.keycloakSub())).isNotNull();
        assertThat(userSyncClient.revokeUserSynchronously("acme", result.keycloakSub(), 2L, "REJECTED")).isTrue();
    }

    @Test
    void adminSyncClientReadsInspectsAndDeletesAGroup() {
        // The group is created with the master admin: creating through the sync client also consults this service's own
        // database (tombstones), which this test does not set up. Everything below uses the awgment-admin-sync credentials.
        GroupRepresentation group = new GroupRepresentation();
        group.setName("compat-sync-group");
        group.setAttributes(Map.of("awgment_group_id", List.of("990201"), "awgment_sync_version", List.of("1")));
        String groupId;
        try (Response created = KEYCLOAK.getKeycloakAdminClient().realm("acme").groups().add(group)) {
            assertThat(created.getStatus()).isEqualTo(201);
            groupId = CreatedResponseUtil.getCreatedId(created);
        }

        assertThat(groupSyncClient.fetchAllRealmGroups("acme")).anySatisfy(g -> assertThat(g.toString()).contains("compat-sync-group"));
        assertThat(groupSyncClient.fetchGroupDirectRoles("acme", groupId)).isNotNull();
        assertThat(groupSyncClient.inspectGroupGovernance("acme", groupId)).isNotNull();

        GroupReconcilePayload tombstone = new GroupReconcilePayload(
                990201L, groupId, "compat-sync-group", null, false, GroupStatus.DELETED, List.of(), 2L);
        ReconcileResult result = groupSyncClient.reconcileGroup("acme", tombstone);
        assertThat(result.fenced()).isFalse();
        assertThat(KEYCLOAK.getKeycloakAdminClient().realm("acme").groups().groups("compat-sync-group", 0, 5)).isEmpty();
    }

    @Test
    void adminSyncTokenOfOneRealmCannotReadAnotherTenantRealm() {
        assertThatThrownBy(() -> realmClient.fetchRealmContract("beta")).isInstanceOf(RuntimeException.class);
    }
}
