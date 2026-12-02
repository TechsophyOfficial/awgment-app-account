package com.techsophy.tsf.account.config;

import com.techsophy.tsf.account.keycloak.KeycloakAdminProperties;
import com.techsophy.tsf.account.security.AwgmentSecurityProperties;
import org.junit.jupiter.api.Test;
import org.springframework.mock.env.MockEnvironment;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class StartupSecurityValidatorTest {

    private static AwgmentSecurityProperties prodSecurity() {
        AwgmentSecurityProperties secProps = new AwgmentSecurityProperties();
        secProps.setKeycloakBaseUrl("https://auth.example.com");
        secProps.setKeycloakInternalBaseUrl("http://keycloak.internal:8080");
        return secProps;
    }

    private static KeycloakAdminProperties prodKeycloakAdmin() {
        KeycloakAdminProperties kcProps = new KeycloakAdminProperties();
        kcProps.setServerUrl("http://keycloak.internal:8080");
        kcProps.setClientId("awgment-admin-sync");
        kcProps.setClientSecret("ProdClientSecret!");
        return kcProps;
    }

    private static MockEnvironment prodEnv() {
        return new MockEnvironment().withProperty("spring.datasource.password", "StrongProdDbPw!");
    }

    @Test
    void shouldPassInProductionWithHttpsIssuerStrongDbPasswordAndServiceAccountClient() {
        assertThatCode(() -> new StartupSecurityValidator(prodEnv(), prodSecurity(), prodKeycloakAdmin()).validate())
                .doesNotThrowAnyException();

        // Service-account client living in master is allowed (warning only) as long as it is not admin-cli
        KeycloakAdminProperties masterClient = prodKeycloakAdmin();
        masterClient.setRealm("master");
        assertThatCode(() -> new StartupSecurityValidator(prodEnv(), prodSecurity(), masterClient).validate())
                .doesNotThrowAnyException();
        KeycloakAdminProperties realmClient = prodKeycloakAdmin();
        realmClient.setRealm("platform");
        assertThatCode(() -> new StartupSecurityValidator(prodEnv(), prodSecurity(), realmClient).validate())
                .doesNotThrowAnyException();
    }

    @Test
    void shouldFailFastInProductionOnBlankOrDevDbPassword() {
        for (String badPw : new String[]{"   ", "awgment_local_dev_password"}) {
            MockEnvironment env = new MockEnvironment().withProperty("spring.datasource.password", badPw);
            assertThatThrownBy(() -> new StartupSecurityValidator(env, prodSecurity(), prodKeycloakAdmin()).validate())
                    .isInstanceOf(IllegalStateException.class)
                    .hasMessageContaining("AWGMENT_DB_PASSWORD");
        }
        assertThatThrownBy(() -> new StartupSecurityValidator(
                new MockEnvironment(), prodSecurity(), prodKeycloakAdmin()).validate())
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("AWGMENT_DB_PASSWORD");
    }

    @Test
    void shouldRequirePublicIssuerOverHttpsInProduction() {
        AwgmentSecurityProperties httpIssuer = prodSecurity();
        httpIssuer.setKeycloakBaseUrl("http://auth.example.com");
        assertThatThrownBy(() -> new StartupSecurityValidator(prodEnv(), httpIssuer, prodKeycloakAdmin()).validate())
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("https://");
    }

    @Test
    void shouldRejectPasswordGrantAdminCliAndDevSecretsForKeycloakAdminInProduction() {
        // Username/password admin login (full admin of every realm) is refused, even with a strong password
        KeycloakAdminProperties passwordMode = prodKeycloakAdmin();
        passwordMode.setClientSecret("");
        passwordMode.setUsername("admin");
        passwordMode.setPassword("StrongProdKcPw!");
        assertThatThrownBy(() -> new StartupSecurityValidator(prodEnv(), prodSecurity(), passwordMode).validate())
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("client credentials");
        passwordMode.setClientSecret(null);
        assertThatThrownBy(() -> new StartupSecurityValidator(prodEnv(), prodSecurity(), passwordMode).validate())
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("client credentials");

        KeycloakAdminProperties devSecret = prodKeycloakAdmin();
        devSecret.setClientSecret(" awgment_local_dev_password ");
        assertThatThrownBy(() -> new StartupSecurityValidator(prodEnv(), prodSecurity(), devSecret).validate())
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("client secret");

        KeycloakAdminProperties adminCli = prodKeycloakAdmin();
        adminCli.setClientId("admin-cli");
        assertThatThrownBy(() -> new StartupSecurityValidator(prodEnv(), prodSecurity(), adminCli).validate())
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("admin-cli");
    }

    @Test
    void localAndTestProfilesSkipSecretChecksButAreRefusedInsideKubernetesUnlessExplicitlyAllowed() {
        AwgmentSecurityProperties devSec = new AwgmentSecurityProperties(); // http://localhost:8080
        KeycloakAdminProperties devKc = new KeycloakAdminProperties();       // admin-cli, password mode
        devKc.setPassword("admin_local_dev_password");

        for (String profile : new String[]{"local", "test"}) {
            MockEnvironment laptop = new MockEnvironment()
                    .withProperty("spring.datasource.password", "awgment_local_dev_password");
            laptop.setActiveProfiles(profile);
            assertThatCode(() -> new StartupSecurityValidator(laptop, devSec, devKc).validate())
                    .doesNotThrowAnyException();

            MockEnvironment blankMarker = new MockEnvironment().withProperty("KUBERNETES_SERVICE_HOST", " ");
            blankMarker.setActiveProfiles(profile);
            assertThatCode(() -> new StartupSecurityValidator(blankMarker, devSec, devKc).validate())
                    .doesNotThrowAnyException();

            MockEnvironment inCluster = new MockEnvironment().withProperty("KUBERNETES_SERVICE_HOST", "10.96.0.1");
            inCluster.setActiveProfiles(profile);
            assertThatThrownBy(() -> new StartupSecurityValidator(inCluster, devSec, devKc).validate())
                    .isInstanceOf(IllegalStateException.class)
                    .hasMessageContaining("Kubernetes");

            MockEnvironment allowedDevCluster = new MockEnvironment()
                    .withProperty("KUBERNETES_SERVICE_HOST", "10.96.0.1")
                    .withProperty(StartupSecurityValidator.ALLOW_DEV_PROFILE_PROPERTY, "true");
            allowedDevCluster.setActiveProfiles(profile);
            assertThatCode(() -> new StartupSecurityValidator(allowedDevCluster, devSec, devKc).validate())
                    .doesNotThrowAnyException();
        }
    }

    @Test
    void shouldRejectInvalidKeycloakUrlsInEveryProfile() {
        MockEnvironment localEnv = new MockEnvironment();
        localEnv.setActiveProfiles("local");
        KeycloakAdminProperties kcProps = new KeycloakAdminProperties();

        AwgmentSecurityProperties badInternal = new AwgmentSecurityProperties();
        badInternal.setKeycloakInternalBaseUrl("http://user" + "@" + "keycloak:8080");
        assertThatThrownBy(() -> new StartupSecurityValidator(localEnv, badInternal, kcProps).validate())
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("keycloak-internal-base-url");
        badInternal.setKeycloakInternalBaseUrl("http://keycloak:8080");
        assertThatCode(() -> new StartupSecurityValidator(localEnv, badInternal, kcProps).validate())
                .doesNotThrowAnyException();

        for (String badUrl : new String[]{"ftp://keycloak:8080", "https://keycloak:8080?x=1", "https://keycloak:8080#frag", "keycloak:8080"}) {
            AwgmentSecurityProperties badSec = new AwgmentSecurityProperties();
            badSec.setKeycloakBaseUrl(badUrl);
            assertThatThrownBy(() -> new StartupSecurityValidator(localEnv, badSec, kcProps).validate())
                    .isInstanceOf(IllegalStateException.class)
                    .hasMessageContaining("keycloak-base-url");
        }

        KeycloakAdminProperties badAdmin = new KeycloakAdminProperties();
        badAdmin.setServerUrl("https://kc?x=1");
        assertThatThrownBy(() -> new StartupSecurityValidator(localEnv, new AwgmentSecurityProperties(), badAdmin).validate())
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("admin.server-url");

        // Blank admin serverUrl falls back to the internal URL, then to the public base URL
        KeycloakAdminProperties fallbackAdmin = prodKeycloakAdmin();
        fallbackAdmin.setServerUrl("  ");
        assertThatCode(() -> new StartupSecurityValidator(prodEnv(), prodSecurity(), fallbackAdmin).validate())
                .doesNotThrowAnyException();
        AwgmentSecurityProperties noInternal = prodSecurity();
        noInternal.setKeycloakInternalBaseUrl(null);
        assertThatCode(() -> new StartupSecurityValidator(prodEnv(), noInternal, fallbackAdmin).validate())
                .doesNotThrowAnyException();
        fallbackAdmin.setServerUrl(null);
        assertThatCode(() -> new StartupSecurityValidator(prodEnv(), noInternal, fallbackAdmin).validate())
                .doesNotThrowAnyException();

        AwgmentSecurityProperties nullOrBlankSec = org.mockito.Mockito.mock(AwgmentSecurityProperties.class);
        org.mockito.Mockito.when(nullOrBlankSec.normalizedKeycloakBaseUrl()).thenReturn(null, "  ");
        org.mockito.Mockito.when(nullOrBlankSec.normalizedKeycloakInternalBaseUrl()).thenReturn("");
        for (int i = 0; i < 2; i++) {
            assertThatThrownBy(() -> new StartupSecurityValidator(localEnv, nullOrBlankSec, kcProps).validate())
                    .isInstanceOf(IllegalStateException.class)
                    .hasMessageContaining("keycloak-base-url");
        }
    }
}
