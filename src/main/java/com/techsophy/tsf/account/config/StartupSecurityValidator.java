package com.techsophy.tsf.account.config;

import com.techsophy.tsf.account.keycloak.KeycloakAdminProperties;
import com.techsophy.tsf.account.security.AwgmentSecurityProperties;
import jakarta.annotation.PostConstruct;
import lombok.extern.slf4j.Slf4j;
import org.springframework.core.env.Environment;
import org.springframework.core.env.Profiles;
import org.springframework.stereotype.Component;

import java.util.Set;

/**
 * Fail-fast startup validator ensuring non-local/non-test deployments never boot with blank or default development
 * secrets, password-grant Keycloak admin credentials, a plain-HTTP public token issuer, or a development profile
 * accidentally activated inside Kubernetes.
 */
@Slf4j
@Component
public class StartupSecurityValidator {

    static final String ALLOW_DEV_PROFILE_PROPERTY = "awgment.security.allow-dev-profile-in-cluster";
    private static final String KUBERNETES_MARKER = "KUBERNETES_SERVICE_HOST";
    private static final String DEV_DB_PASSWORD = "awgment_local_dev_password";
    private static final Set<String> DISALLOWED_PROD_KC_SECRETS = Set.of(
            "admin_local_dev_password",
            "awgment_local_dev_password",
            "admin_test_password"
    );

    private final Environment environment;
    private final AwgmentSecurityProperties securityProperties;
    private final KeycloakAdminProperties keycloakAdminProperties;

    public StartupSecurityValidator(
            Environment environment,
            AwgmentSecurityProperties securityProperties,
            KeycloakAdminProperties keycloakAdminProperties) {
        this.environment = environment;
        this.securityProperties = securityProperties;
        this.keycloakAdminProperties = keycloakAdminProperties;
    }

    @PostConstruct
    public void validate() {
        validateCleanBaseUrl(securityProperties.normalizedKeycloakBaseUrl(), "awgment.security.keycloak-base-url");
        String internalUrl = securityProperties.normalizedKeycloakInternalBaseUrl();
        if (!internalUrl.isEmpty()) {
            validateCleanBaseUrl(internalUrl, "awgment.security.keycloak-internal-base-url");
        }
        String adminUrl = resolveEffectiveAdminUrl();
        validateCleanBaseUrl(adminUrl, "awgment.keycloak.admin.server-url");

        if (environment.acceptsProfiles(Profiles.of("local", "test"))) {
            rejectDevProfileInsideKubernetes();
            return;
        }

        // Tokens are bearer credentials: the public issuer (what browsers and clients talk to) must be HTTPS.
        // The internal/admin URLs may stay plain HTTP inside the cluster network.
        if (!securityProperties.normalizedKeycloakBaseUrl().startsWith("https://")) {
            throw new IllegalStateException(
                    "awgment.security.keycloak-base-url (AWGMENT_KEYCLOAK_URL) must use https:// outside local/test profiles."
            );
        }

        String dbPassword = environment.getProperty("spring.datasource.password");
        if (dbPassword == null || dbPassword.isBlank() || DEV_DB_PASSWORD.equals(dbPassword)) {
            throw new IllegalStateException(
                    "AWGMENT_DB_PASSWORD must be explicitly configured with a non-default secret outside local/test profiles."
            );
        }

        // Least privilege: production must authenticate as a confidential service-account client (client credentials),
        // never as a human Keycloak admin via username/password (that is full admin of every realm).
        String kcClientSecret = keycloakAdminProperties.getClientSecret();
        if (kcClientSecret == null || kcClientSecret.isBlank()) {
            throw new IllegalStateException(
                    "Keycloak admin credentials must use client credentials outside local/test profiles: set "
                            + "AWGMENT_KEYCLOAK_ADMIN_CLIENT_ID / AWGMENT_KEYCLOAK_ADMIN_CLIENT_SECRET for a dedicated, "
                            + "least-privilege service-account client (username/password admin login is not allowed)."
            );
        }
        if (DISALLOWED_PROD_KC_SECRETS.contains(kcClientSecret.trim())) {
            throw new IllegalStateException(
                    "Keycloak admin client secret must not use a development default outside local/test profiles."
            );
        }
        if ("admin-cli".equals(keycloakAdminProperties.getClientId())) {
            throw new IllegalStateException(
                    "AWGMENT_KEYCLOAK_ADMIN_CLIENT_ID must be a dedicated service-account client, not 'admin-cli', "
                            + "outside local/test profiles."
            );
        }
        if ("master".equals(keycloakAdminProperties.getRealm())) {
            log.warn("Keycloak admin client authenticates in the 'master' realm. Grant it ONLY the per-realm "
                    + "'<realm>-realm' management roles it needs (manage-users, view-realm, manage-realm for tenant "
                    + "suspension, view-clients, manage-clients for UC-KC-02, view-identity-providers), never the "
                    + "'admin' role. See README > Keycloak admin client.");
        }
    }

    private void rejectDevProfileInsideKubernetes() {
        String k8sHost = environment.getProperty(KUBERNETES_MARKER);
        boolean insideKubernetes = k8sHost != null && !k8sHost.isBlank();
        boolean explicitlyAllowed = Boolean.parseBoolean(environment.getProperty(ALLOW_DEV_PROFILE_PROPERTY, "false"));
        if (insideKubernetes && !explicitlyAllowed) {
            throw new IllegalStateException(
                    "The 'local'/'test' Spring profile disables production secret checks and must not be active inside "
                            + "Kubernetes. Remove SPRING_PROFILES_ACTIVE=local (e.g. a copied docker.env) or set "
                            + ALLOW_DEV_PROFILE_PROPERTY + "=true for a throwaway dev cluster."
            );
        }
    }

    private String resolveEffectiveAdminUrl() {
        String configured = keycloakAdminProperties.getServerUrl();
        if (configured != null && !configured.isBlank()) {
            return configured.trim();
        }
        String internal = securityProperties.normalizedKeycloakInternalBaseUrl();
        return !internal.isEmpty() ? internal : securityProperties.normalizedKeycloakBaseUrl();
    }

    private static void validateCleanBaseUrl(String url, String propertyName) {
        if (url == null || url.isBlank()
                || (!url.startsWith("http://") && !url.startsWith("https://"))
                || url.indexOf('@') >= 0
                || url.indexOf('?') >= 0
                || url.indexOf('#') >= 0) {
            throw new IllegalStateException(propertyName + " must be a clean http/https base URL.");
        }
    }
}
