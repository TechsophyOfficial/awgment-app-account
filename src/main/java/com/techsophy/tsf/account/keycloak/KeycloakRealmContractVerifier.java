package com.techsophy.tsf.account.keycloak;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import com.techsophy.tsf.account.error.ProblemDetailFactory;
import com.techsophy.tsf.account.keycloak.KeycloakRealmContractSnapshot.ClientContract;
import com.techsophy.tsf.account.keycloak.KeycloakRealmContractSnapshot.IdpContract;
import com.techsophy.tsf.account.keycloak.KeycloakRealmContractSnapshot.IdpMapperContract;
import com.techsophy.tsf.account.keycloak.KeycloakRealmContractSnapshot.ProtocolMapperContract;
import com.techsophy.tsf.account.keycloak.KeycloakRealmContractSnapshot.UserProfileContract;
import com.techsophy.tsf.account.security.AwgmentSecurityProperties;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Verifies that a tenant's Keycloak 26 realm enforces all USE_CASES.md Section 3 security controls
 * prior to admitting traffic on tenant provisioning or reactivation.
 */
@Component
public class KeycloakRealmContractVerifier {

    private static final String PLATFORM_ADMIN_ROLE = "awgment-platform-admin";
    private static final int MAX_ACCESS_TOKEN_LIFESPAN_SECONDS = 300;
    private static final Set<String> REQUIRED_ADMIN_LOCKED_ATTRIBUTES = Set.of(
            "awgment_status",
            "userId",
            "awgment_sync_version",
            "locale"
    );
    private static final Set<String> FORBIDDEN_BROKER_AUTHENTICATORS = Set.of(
            "idp-auto-link",
            "idp-confirm-link",
            "idp-detect-existing-broker-user",
            "idp-email-verification"
    );
    private static final Set<String> BUILTIN_KEYCLOAK_CLIENTS = Set.of(
            "account",
            "account-console",
            "admin-cli",
            "broker",
            "realm-management",
            "security-admin-console"
    );
    private static final ObjectMapper OBJECT_MAPPER = new ObjectMapper();
    private static final List<String> FORBIDDEN_ISSUER_FRAGMENTS = List.of(
            "/common",
            "/organizations",
            "/consumers"
    );

    private final String expectedAudience;
    private final String platformRealm;

    @Autowired
    public KeycloakRealmContractVerifier(AwgmentSecurityProperties securityProperties) {
        this(securityProperties.getExpectedAudience(), securityProperties.getPlatformRealm());
    }

    KeycloakRealmContractVerifier(String expectedAudience, String platformRealm) {
        this.expectedAudience = expectedAudience;
        this.platformRealm = platformRealm;
    }

    public void verify(KeycloakRealmContractSnapshot snapshot) {
        if (snapshot == null) {
            throw new ApiException(
                    ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR,
                    "Keycloak realm contract snapshot must not be null."
            );
        }

        List<String> violations = new ArrayList<>();
        verifyRealmSettings(snapshot, violations);
        Set<String> idpTenantNoteKeys = verifyIdentityProviders(snapshot, violations);
        verifyUserProfile(snapshot, violations);
        verifyClients(snapshot, idpTenantNoteKeys, violations);

        if (!violations.isEmpty()) {
            throw new ApiException(
                    ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR,
                    "Keycloak realm '" + ProblemDetailFactory.sanitizeForLog(snapshot.realmName())
                            + "' violates Section 3 security contract: " + String.join("; ", violations)
            );
        }
    }

    private void verifyRealmSettings(KeycloakRealmContractSnapshot snapshot, List<String> violations) {
        String realm = snapshot.realmName();
        if (realm == null || realm.isBlank()) {
            violations.add("realmName must not be blank");
        } else if (realm.equals(platformRealm) || "master".equals(realm)) {
            violations.add("tenant realm cannot be reserved platform/master realm '" + realm + "'");
        }
        if (!snapshot.enabled()) {
            violations.add("realm must be enabled");
        }
        if (snapshot.accessTokenLifespan() == null
                || snapshot.accessTokenLifespan() <= 0
                || snapshot.accessTokenLifespan() > MAX_ACCESS_TOKEN_LIFESPAN_SECONDS) {
            violations.add("accessTokenLifespan must be between 1 and " + MAX_ACCESS_TOKEN_LIFESPAN_SECONDS + " seconds");
        }
        if (snapshot.duplicateEmailsAllowed()) {
            violations.add("duplicateEmailsAllowed must be false");
        }
        if (snapshot.registrationAllowed() && !snapshot.verifyEmail()) {
            violations.add("verifyEmail must be true when registrationAllowed is true");
        }
        if (!snapshot.internationalizationEnabled()) {
            violations.add("internationalizationEnabled must be true");
        }
        if (snapshot.defaultLocale() == null || snapshot.defaultLocale().isBlank()) {
            violations.add("defaultLocale must not be blank");
        }
        if (snapshot.defaultRoleName() != null
                && snapshot.defaultRoleName().toLowerCase(Locale.ROOT).startsWith("awgment-")) {
            violations.add("default role must not be Awgment role '" + snapshot.defaultRoleName() + "'");
        }
        for (String role : snapshot.defaultRoleComposites()) {
            if (role != null && role.toLowerCase(Locale.ROOT).startsWith("awgment-")) {
                violations.add("default role composites must not include Awgment role '" + role + "'");
            }
        }
        for (String role : snapshot.defaultGroupRoles()) {
            if (role != null && role.toLowerCase(Locale.ROOT).startsWith("awgment-")) {
                violations.add("default groups must not grant Awgment role '" + role + "'");
            }
        }
        if (containsRoleIgnoreCase(snapshot.realmRoles(), PLATFORM_ADMIN_ROLE)) {
            violations.add("tenant realm must not define realm role '" + PLATFORM_ADMIN_ROLE + "'");
        }
        if (containsRoleIgnoreCase(snapshot.trustedClientRoles(), PLATFORM_ADMIN_ROLE)) {
            violations.add("tenant realm trusted client must not define role '" + PLATFORM_ADMIN_ROLE + "'");
        }
    }

    private Set<String> verifyIdentityProviders(KeycloakRealmContractSnapshot snapshot, List<String> violations) {
        Map<String, List<String>> flows = snapshot.authFlowExecutions();
        Set<String> idpTenantNoteKeys = new LinkedHashSet<>();
        for (IdpContract idp : snapshot.identityProviders()) {
            if (!idp.enabled()) {
                continue;
            }
            String alias = idp.alias() != null ? idp.alias() : "unknown";
            String provider = idp.providerId() != null ? idp.providerId().trim().toLowerCase(Locale.ROOT) : "";
            switch (provider) {
                case "oidc", "keycloak-oidc" -> verifyOidcIdp(idp, alias, violations);
                case "microsoft" -> verifyMicrosoftIdp(idp, alias, violations);
                case "google" -> verifyGoogleIdp(idp, alias, violations);
                case "saml" -> verifySamlIdp(idp, alias, violations);
                default -> {
                    violations.add("Enabled IdP '" + alias + "' uses unsupported provider '" + idp.providerId() + "'");
                    continue;
                }
            }

            Set<String> mapperClaimKeys = extractIdpTenantNoteKeys(idp.mappers());
            if (mapperClaimKeys.isEmpty()) {
                violations.add("IdP '" + alias
                        + "' must define an oidc-user-session-note-idp-mapper with syncMode=FORCE and valid claims JSON for idp_tenant_id");
            } else {
                idpTenantNoteKeys.addAll(mapperClaimKeys);
            }

            String flowAlias = idp.firstBrokerLoginFlowAlias();
            if (flowAlias == null || flowAlias.isBlank() || !flows.containsKey(flowAlias)) {
                violations.add("IdP '" + alias + "' must bind an existing firstBrokerLoginFlowAlias");
            } else {
                List<String> executions = flows.get(flowAlias);
                if (executions == null || executions.isEmpty()) {
                    violations.add("firstBrokerLoginFlowAlias '" + flowAlias + "' for IdP '" + alias + "' has no executions");
                } else {
                    for (String execution : executions) {
                        if (execution != null && FORBIDDEN_BROKER_AUTHENTICATORS.contains(execution.toLowerCase(Locale.ROOT))) {
                            violations.add("firstBrokerLoginFlowAlias '" + flowAlias + "' must not execute '" + execution + "'");
                        }
                    }
                }
            }
        }
        return idpTenantNoteKeys;
    }

    private static void verifyOidcIdp(IdpContract idp, String alias, List<String> violations) {
        String issuer = idp.issuer();
        if (issuer == null || issuer.isBlank()) {
            violations.add("OIDC IdP '" + alias + "' must configure a non-blank issuer");
        } else {
            checkForbiddenFragments(issuer, "OIDC IdP '" + alias + "' issuer", violations);
        }
        if (!"true".equalsIgnoreCase(idp.config().get("validateSignature"))) {
            violations.add("OIDC IdP '" + alias + "' must set validateSignature=true");
        }
        verifyForceSyncMode(idp, alias, violations);
    }

    private static void verifyMicrosoftIdp(IdpContract idp, String alias, List<String> violations) {
        Map<String, String> cfg = idp.config();
        String issuer = idp.issuer();
        String tenantId = cfg.get("tenantId");
        String authUrl = cfg.get("authorizationUrl");
        String tokenUrl = cfg.get("tokenUrl");
        if (issuer != null && !issuer.isBlank()) {
            checkForbiddenFragments(issuer, "Microsoft IdP '" + alias + "' issuer", violations);
        }
        if (authUrl != null && !authUrl.isBlank()) {
            checkForbiddenFragments(authUrl, "Microsoft IdP '" + alias + "' authorizationUrl", violations);
        }
        if (tokenUrl != null && !tokenUrl.isBlank()) {
            checkForbiddenFragments(tokenUrl, "Microsoft IdP '" + alias + "' tokenUrl", violations);
        }
        if (tenantId != null && !tenantId.isBlank()) {
            String lowerTid = tenantId.trim().toLowerCase(Locale.ROOT);
            if ("common".equals(lowerTid) || "organizations".equals(lowerTid) || "consumers".equals(lowerTid)) {
                violations.add("Microsoft IdP '" + alias + "' must be single-tenant (tenantId='" + tenantId + "')");
            }
        }
        if ((issuer == null || issuer.isBlank())
                && (tenantId == null || tenantId.isBlank())
                && (authUrl == null || authUrl.isBlank())) {
            violations.add("Microsoft IdP '" + alias + "' must configure a single-tenant issuer or tenantId");
        }
        verifyForceSyncMode(idp, alias, violations);
    }

    private static void verifyGoogleIdp(IdpContract idp, String alias, List<String> violations) {
        String hostedDomain = idp.config().get("hostedDomain");
        if (hostedDomain == null || hostedDomain.isBlank() || "*".equals(hostedDomain.trim())) {
            violations.add("Google IdP '" + alias + "' must configure a non-blank single-tenant hostedDomain");
        }
        verifyForceSyncMode(idp, alias, violations);
    }

    private static void verifySamlIdp(IdpContract idp, String alias, List<String> violations) {
        Map<String, String> cfg = idp.config();
        String entityOrIssuer = firstNonBlank(
                idp.issuer(),
                cfg.get("idpEntityId"),
                cfg.get("entityId"),
                cfg.get("singleSignOnServiceUrl")
        );
        if (entityOrIssuer == null) {
            violations.add("SAML IdP '" + alias + "' must configure a non-blank entityId or issuer");
        } else {
            checkForbiddenFragments(entityOrIssuer, "SAML IdP '" + alias + "' entityId/issuer", violations);
        }
        verifyForceSyncMode(idp, alias, violations);
    }

    private static void verifyForceSyncMode(IdpContract idp, String alias, List<String> violations) {
        if (!"FORCE".equalsIgnoreCase(idp.config().get("syncMode"))) {
            violations.add("IdP '" + alias + "' must configure syncMode=FORCE");
        }
    }

    private static void checkForbiddenFragments(String value, String label, List<String> violations) {
        String lower = value.toLowerCase(Locale.ROOT);
        for (String fragment : FORBIDDEN_ISSUER_FRAGMENTS) {
            if (lower.contains(fragment)) {
                violations.add(label + " must be single-tenant (contains '" + fragment + "')");
            }
        }
    }

    private static String firstNonBlank(String... candidates) {
        for (String candidate : candidates) {
            if (candidate != null && !candidate.isBlank()) {
                return candidate;
            }
        }
        return null;
    }

    private void verifyUserProfile(KeycloakRealmContractSnapshot snapshot, List<String> violations) {
        UserProfileContract userProfile = snapshot.userProfile();
        if (userProfile == null) {
            violations.add("Declarative UserProfile configuration is missing");
            return;
        }
        String policy = userProfile.unmanagedAttributePolicy();
        if (policy != null && !"ADMIN_EDIT".equals(policy)) {
            violations.add("UserProfile unmanagedAttributePolicy must be null or ADMIN_EDIT, found '" + policy + "'");
        }
        Map<String, Set<String>> permissions = userProfile.attributeEditPermissions();
        for (String requiredAttr : REQUIRED_ADMIN_LOCKED_ATTRIBUTES) {
            Set<String> editRoles = permissions.get(requiredAttr);
            if (editRoles == null || !Set.of("admin").equals(editRoles)) {
                violations.add("UserProfile attribute '" + requiredAttr + "' must exist with edit permissions [admin]");
            }
        }
    }

    private void verifyClients(
            KeycloakRealmContractSnapshot snapshot,
            Set<String> idpTenantNoteKeys,
            List<String> violations
    ) {
        int interactiveCount = 0;
        for (ClientContract client : snapshot.clients()) {
            String clientId = client.clientId() != null ? client.clientId() : "unknown";
            if (!client.enabled() || client.bearerOnly() || BUILTIN_KEYCLOAK_CLIENTS.contains(clientId)) {
                continue;
            }
            boolean isInteractive = client.standardFlowEnabled() || client.directAccessGrantsEnabled();
            if (isInteractive) {
                interactiveCount++;
                if (!hasAudienceMapper(client, expectedAudience)) {
                    violations.add("Interactive client '" + clientId
                            + "' must define oidc-audience-mapper for '" + expectedAudience + "'");
                }
                if (!hasIdentityProviderSessionNoteMapper(client)) {
                    violations.add("Interactive client '" + clientId
                            + "' must define oidc-usersessionmodel-note-mapper for 'identity_provider'");
                }
                if (!hasAlignedTenantIdSessionNoteMapper(client, idpTenantNoteKeys)) {
                    violations.add("Interactive client '" + clientId
                            + "' must define oidc-usersessionmodel-note-mapper for 'idp_tenant_id'");
                }
                if (!hasUserAttributeMapper(client, "awgment_status")) {
                    violations.add("Interactive client '" + clientId
                            + "' must define oidc-usermodel-attribute-mapper for 'awgment_status'");
                }
                if (!hasUserAttributeMapper(client, "userId")) {
                    violations.add("Interactive client '" + clientId
                            + "' must define oidc-usermodel-attribute-mapper for 'userId'");
                }
            } else if (client.serviceAccountsEnabled() && !"awgment-admin-sync".equals(clientId)) {
                if (!hasAudienceMapper(client, expectedAudience)) {
                    violations.add("Service-account client '" + clientId
                            + "' must define oidc-audience-mapper for '" + expectedAudience + "'");
                }
            }
        }
        if (interactiveCount == 0) {
            violations.add("Realm must configure at least one enabled interactive login client");
        }
    }

    private static Set<String> extractIdpTenantNoteKeys(List<IdpMapperContract> mappers) {
        Set<String> extractedKeys = new LinkedHashSet<>();
        for (IdpMapperContract mapper : mappers) {
            if (!"oidc-user-session-note-idp-mapper".equalsIgnoreCase(mapper.mapperType())) {
                continue;
            }
            Map<String, String> cfg = mapper.config();
            if (!"FORCE".equalsIgnoreCase(cfg.get("syncMode"))) {
                continue;
            }
            String claimsJson = cfg.get("claims");
            if (claimsJson == null || claimsJson.isBlank()) {
                continue;
            }
            extractedKeys.addAll(parseClaimKeys(claimsJson));
        }
        return extractedKeys;
    }

    private static Set<String> parseClaimKeys(String claimsJson) {
        try {
            JsonNode root = OBJECT_MAPPER.readTree(claimsJson);
            if (!root.isArray() || root.isEmpty()) {
                return Set.of();
            }
            Set<String> keys = new LinkedHashSet<>();
            for (JsonNode entry : root) {
                if (!entry.isObject()) {
                    return Set.of();
                }
                JsonNode keyNode = entry.get("key");
                if (keyNode == null || !keyNode.isTextual() || keyNode.asText().isBlank()) {
                    return Set.of();
                }
                keys.add(keyNode.asText().trim());
            }
            return keys;
        } catch (JsonProcessingException ex) {
            return Set.of();
        }
    }

    private static boolean hasAudienceMapper(ClientContract client, String expectedAudience) {
        for (ProtocolMapperContract pm : client.protocolMappers()) {
            if (!"oidc-audience-mapper".equals(pm.protocolMapper())) {
                continue;
            }
            Map<String, String> cfg = pm.config();
            String clientAud = cfg.get("included.client.audience");
            String customAud = cfg.get("included.custom.audience");
            boolean matchesAudience = expectedAudience.equals(clientAud) || expectedAudience.equals(customAud);
            if (matchesAudience && "true".equalsIgnoreCase(cfg.get("access.token.claim"))) {
                return true;
            }
        }
        return false;
    }

    private static boolean hasIdentityProviderSessionNoteMapper(ClientContract client) {
        for (ProtocolMapperContract pm : client.protocolMappers()) {
            if (!"oidc-usersessionmodel-note-mapper".equals(pm.protocolMapper())) {
                continue;
            }
            Map<String, String> cfg = pm.config();
            if ("identity_provider".equals(cfg.get("user.session.note"))
                    && "identity_provider".equals(cfg.get("claim.name"))
                    && "true".equalsIgnoreCase(cfg.get("access.token.claim"))) {
                return true;
            }
        }
        return false;
    }

    private static boolean hasAlignedTenantIdSessionNoteMapper(ClientContract client, Set<String> idpTenantNoteKeys) {
        Set<String> mappedSessionNotes = new LinkedHashSet<>();
        for (ProtocolMapperContract pm : client.protocolMappers()) {
            if (!"oidc-usersessionmodel-note-mapper".equals(pm.protocolMapper())) {
                continue;
            }
            Map<String, String> cfg = pm.config();
            String sessionNote = cfg.get("user.session.note");
            if (sessionNote != null && !sessionNote.isBlank()
                    && "idp_tenant_id".equals(cfg.get("claim.name"))
                    && "true".equalsIgnoreCase(cfg.get("access.token.claim"))) {
                mappedSessionNotes.add(sessionNote.trim());
            }
        }
        if (mappedSessionNotes.isEmpty()) {
            return false;
        }
        if (idpTenantNoteKeys.isEmpty()) {
            return true;
        }
        return mappedSessionNotes.containsAll(idpTenantNoteKeys);
    }

    private static boolean hasUserAttributeMapper(ClientContract client, String attributeAndClaimName) {
        for (ProtocolMapperContract pm : client.protocolMappers()) {
            if (!"oidc-usermodel-attribute-mapper".equals(pm.protocolMapper())) {
                continue;
            }
            Map<String, String> cfg = pm.config();
            if (attributeAndClaimName.equals(cfg.get("user.attribute"))
                    && attributeAndClaimName.equals(cfg.get("claim.name"))
                    && "true".equalsIgnoreCase(cfg.get("access.token.claim"))) {
                return true;
            }
        }
        return false;
    }

    private static boolean containsRoleIgnoreCase(Set<String> roles, String targetRole) {
        if (roles == null || roles.isEmpty()) {
            return false;
        }
        for (String role : roles) {
            if (targetRole.equalsIgnoreCase(role)) {
                return true;
            }
        }
        return false;
    }
}
