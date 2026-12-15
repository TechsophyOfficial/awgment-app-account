package com.techsophy.tsf.account.it;

import com.techsophy.tsf.account.KeycloakTestImage;
import com.techsophy.tsf.account.keycloak.KeycloakRealmClient;
import com.techsophy.tsf.account.keycloak.KeycloakRealmContractVerifier;
import com.techsophy.tsf.account.keycloak.KeycloakUserSyncClient;
import com.techsophy.tsf.account.keycloak.ReconcileResult;
import com.techsophy.tsf.account.keycloak.UserReconcilePayload;
import com.techsophy.tsf.account.user.IdentitySource;
import com.techsophy.tsf.account.user.UserStatus;
import dasniko.testcontainers.keycloak.KeycloakContainer;
import org.junit.jupiter.api.Test;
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

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;

/**
 * Runs this service's real KeycloakRealmContractVerifier and Keycloak sync client against the realms that
 * awgment-keycloak renders from its own templates (not this repo's copies in src/test/resources/keycloak).
 * Run through the keycloakCompatTest Gradle task; it needs AWGMENT_KEYCLOAK_DIR (and optionally KC_IMAGE).
 */
@Testcontainers(disabledWithoutDocker = true)
@ActiveProfiles("local")
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.NONE)
class AwgmentKeycloakRealmsCompat {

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
        registry.add("awgment.keycloak.admin.realm", () -> "master");
        registry.add("awgment.keycloak.admin.client-id", () -> "admin-cli");
        registry.add("awgment.keycloak.admin.client-secret", () -> "");
        registry.add("awgment.keycloak.admin.username", KEYCLOAK::getAdminUsername);
        registry.add("awgment.keycloak.admin.password", KEYCLOAK::getAdminPassword);
    }

    @Autowired
    private KeycloakRealmClient realmClient;

    @Autowired
    private KeycloakRealmContractVerifier verifier;

    @Autowired
    private KeycloakUserSyncClient userSyncClient;

    @Test
    void tenantRealmsRenderedByAwgmentKeycloakPassTheContractVerifier() {
        assertThatCode(() -> verifier.verify(realmClient.fetchRealmContract("acme"))).doesNotThrowAnyException();
        assertThatCode(() -> verifier.verify(realmClient.fetchRealmContract("beta"))).doesNotThrowAnyException();
    }

    @Test
    void platformRealmIsRefusedAsATenantRealm() {
        assertThatCode(() -> verifier.verify(realmClient.fetchRealmContract("platform")))
                .hasMessageContaining("reserved platform");
    }

    @Test
    void tenantRealmExposesItsSingleTenantIdps() {
        assertThat(realmClient.existsIdentityProvider("acme", "mock-entra")).isTrue();
        assertThat(realmClient.existsIdentityProvider("acme", "mock-entra-b")).isTrue();
        assertThat(realmClient.existsIdentityProvider("acme", "does-not-exist")).isFalse();
    }

    @Test
    void realmCanBeSuspendedAndReactivatedWithAdminCredentials() {
        realmClient.setRealmEnabled("beta", false);
        assertThat(KEYCLOAK.getKeycloakAdminClient().realm("beta").toRepresentation().isEnabled()).isFalse();
        realmClient.setRealmEnabled("beta", true);
        assertThat(KEYCLOAK.getKeycloakAdminClient().realm("beta").toRepresentation().isEnabled()).isTrue();
        assertThatCode(() -> verifier.verify(realmClient.fetchRealmContract("beta"))).doesNotThrowAnyException();
    }

    @Test
    void syncClientReconcilesAUserIntoARealmImportedFromAwgmentKeycloak() {
        UserReconcilePayload payload = new UserReconcilePayload(
                990001L, null, "compat.user", "compat.user@acme.test", "Compat", "User", "en",
                UserStatus.ACTIVE, IdentitySource.KEYCLOAK_LOCAL, List.of(), 1L);
        ReconcileResult result = userSyncClient.reconcileUser("acme", payload);
        assertThat(result.keycloakSub()).isNotBlank();
        assertThat(result.fenced()).isFalse();

        UserRepresentation stored = KEYCLOAK.getKeycloakAdminClient().realm("acme").users()
                .get(result.keycloakSub()).toRepresentation();
        assertThat(stored.getUsername()).isEqualTo("compat.user");
        assertThat(stored.isEnabled()).isTrue();
        assertThat(stored.getAttributes().get("awgment_status")).containsExactly("ACTIVE");

        assertThat(userSyncClient.revokeUserSynchronously("acme", result.keycloakSub(), 2L, "REJECTED")).isTrue();
    }
}
