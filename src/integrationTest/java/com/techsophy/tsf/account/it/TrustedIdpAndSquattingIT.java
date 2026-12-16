package com.techsophy.tsf.account.it;

import com.techsophy.tsf.account.KeycloakTestImage;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.techsophy.idgenerator.IdGeneratorImpl;
import com.techsophy.tsf.account.multitenancy.TenantContext;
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
import org.keycloak.representations.idm.ClientRepresentation;
import org.keycloak.representations.idm.CredentialRepresentation;
import org.keycloak.representations.idm.IdentityProviderRepresentation;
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

import java.net.CookieManager;
import java.net.CookiePolicy;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Layer-2 Testcontainers IT (PostgreSQL 16 + Keycloak 26.8.3) verifying USE_CASES.md Section 10 Scenario 7a:
 * verified EXTERNAL_IDP pre-staged binding + external_tenant_id match, mismatched external_tenant_id &
 * email_verified=false quarantine, unverified squatter non-blocking partial unique index guarantee,
 * live tp_trusted_idp.enabled=false revocation (403 IDP_TRUST_REVOKED), and IdP/method switch block (403 IDENTITY_SOURCE_MISMATCH).
 */
@Testcontainers(disabledWithoutDocker = true)
@ActiveProfiles("local")
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class TrustedIdpAndSquattingIT {

    private static final ObjectMapper OBJECT_MAPPER = new ObjectMapper();
    private static final HttpClient HTTP_CLIENT = HttpClient.newHttpClient();
    private static final Pattern FORM_ACTION_PATTERN = Pattern.compile("<form[^>]*action=\"([^\"]+)\"");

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
                    "keycloak/acme-realm.json",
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
    private IdGeneratorImpl idGenerator;

    @AfterEach
    void clearContext() {
        TenantContext.clear();
    }

    @Test
    void scenario7a_preStagedExternalBindSquattingQuarantineTrustRevocationAndMethodMismatch() throws Exception {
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
        seedActiveUser("acme", approverSub, "acme-approver", "approver" + "@" + "acme.invalid");
        seedActiveUser("acme", operatorSub, "acme-operator", "operator" + "@" + "acme.invalid");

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

        HttpResponse<String> idpCreate = sendApi("POST", "/accounts/v2/trusted-idps", approverToken, """
                {
                  "idpAlias": "entra-acme",
                  "externalTenantId": "acme-entra-tenant-uuid",
                  "tenantClaimName": "idp_tenant_id",
                  "enabled": true
                }
                """);
        assertThat(idpCreate.statusCode()).isEqualTo(201);
        long idpId = OBJECT_MAPPER.readTree(idpCreate.body()).path("id").asLong();

        assertThat(sendApi("POST", "/accounts/v2/domain-allowlist", approverToken, """
                {
                  "domainName": "acme.invalid",
                  "idpAlias": "entra-acme",
                  "autoApprove": true,
                  "defaultRoles": ["awgment-user", "viewer"]
                }
                """).statusCode()).isEqualTo(201);

        configureEntraBrokerInKeycloak(kcAdmin);

        // 1. Pre-staged EXTERNAL_IDP binding (Path B)
        String preStagedEmail = "prestaged.emp" + "@" + "acme.invalid";
        HttpResponse<String> preStageResp = sendApi("POST", "/accounts/v2/users", operatorToken,
                "{\"userName\":\"prestaged.emp\",\"emailId\":\"" + preStagedEmail + "\","
                        + "\"firstName\":\"Pre\",\"lastName\":\"Staged\","
                        + "\"identitySource\":\"EXTERNAL_IDP\",\"idpAlias\":\"entra-acme\","
                        + "\"roles\":[\"awgment-user\",\"editor\"]}");
        assertThat(preStageResp.statusCode()).isEqualTo(201);
        long preStagedId = OBJECT_MAPPER.readTree(preStageResp.body()).path("id").asLong();

        UserRepresentation mockCorp = kcAdmin.realm("mock-entra").users()
                .searchByUsername("corp-employee", true).getFirst();
        mockCorp.setEmail(preStagedEmail);
        mockCorp.setEmailVerified(true);
        kcAdmin.realm("mock-entra").users().get(mockCorp.getId()).update(mockCorp);

        String preStagedBrokerToken = performEntraBrokerLogin("corp-employee", "CorpUserDev!");
        HttpResponse<String> preStagedOnboard = sendApi(
                "POST", "/accounts/v2/onboarding/session", preStagedBrokerToken, null);
        assertThat(preStagedOnboard.statusCode()).isEqualTo(200);
        assertThat(OBJECT_MAPPER.readTree(preStagedOnboard.body()).path("userId").asLong()).isEqualTo(preStagedId);

        String refreshedPreStagedToken = performEntraBrokerLogin("corp-employee", "CorpUserDev!");
        assertThat(sendApi("GET", "/accounts/v2/users/me", refreshedPreStagedToken, null).statusCode()).isEqualTo(200);

        // 2. Squatting prevention: local PENDING_APPROVAL signup must NOT block real verified employee
        String targetEmployeeEmail = "real.corp" + "@" + "acme.invalid";
        String squatterSub = createLocalKeycloakUser(kcAdmin, "squatter.user", targetEmployeeEmail, true, "SquatDev1!");
        String squatterToken = fetchToken("acme", Map.of(
                "grant_type", "password",
                "client_id", "awgment-web",
                "client_secret", "awgment-web-dev-secret",
                "username", "squatter.user",
                "password", "SquatDev1!"
        ));
        HttpResponse<String> squatterResp = sendApi(
                "POST", "/accounts/v2/onboarding/session", squatterToken, null);
        assertThat(squatterResp.statusCode()).isEqualTo(403);
        assertThat(OBJECT_MAPPER.readTree(squatterResp.body()).path("errorCode").asText())
                .isEqualTo("ACCESS_PENDING_APPROVAL");
        // Remove stale local KC account while leaving PENDING_APPROVAL row in tp_user to prove PG partial unique index does not squat real.corp's email
        kcAdmin.realm("acme").users().get(squatterSub).remove();

        createMockEntraUser(kcAdmin, "real.corp", targetEmployeeEmail, true, "acme-entra-tenant-uuid", "RealCorpDev1!");
        String realCorpToken = performEntraBrokerLogin("real.corp", "RealCorpDev1!");
        HttpResponse<String> realCorpResp = sendApi(
                "POST", "/accounts/v2/onboarding/session", realCorpToken, null);
        assertThat(realCorpResp.statusCode())
                .as("Unexpected real.corp onboarding response: %s", realCorpResp.body())
                .isEqualTo(200);
        JsonNode realCorpJson = OBJECT_MAPPER.readTree(realCorpResp.body());
        assertThat(realCorpJson.path("status").asText()).isEqualTo("ACTIVE");
        String refreshedRealCorpToken = performEntraBrokerLogin("real.corp", "RealCorpDev1!");
        assertThat(sendApi("GET", "/accounts/v2/users/me", refreshedRealCorpToken, null).statusCode()).isEqualTo(200);

        // Verify squatter remained quarantined while real employee succeeded
        try {
            TenantContext.setTenantId("acme");
            assertThat(userRepository.findByKeycloakSub(squatterSub).orElseThrow().getStatus())
                    .isEqualTo(UserStatus.PENDING_APPROVAL);
        } finally {
            TenantContext.clear();
        }

        // 3. Mismatched external_tenant_id (idp_tenant_id) & email_verified=false are both quarantined PENDING_APPROVAL
        UserRepresentation externalOrgUser = kcAdmin.realm("mock-entra").users()
                .searchByUsername("external-org-user", true).getFirst();
        externalOrgUser.setEmail("other.org" + "@" + "acme.invalid");
        externalOrgUser.setEmailVerified(true);
        kcAdmin.realm("mock-entra").users().get(externalOrgUser.getId()).update(externalOrgUser);

        String wrongTidToken = performEntraBrokerLogin("external-org-user", "OtherOrgDev!");
        HttpResponse<String> wrongTidResp = sendApi(
                "POST", "/accounts/v2/onboarding/session", wrongTidToken, null);
        assertThat(wrongTidResp.statusCode()).isEqualTo(403);
        assertThat(OBJECT_MAPPER.readTree(wrongTidResp.body()).path("errorCode").asText())
                .isEqualTo("ACCESS_PENDING_APPROVAL");

        // Unverified email on external IdP (defense-in-depth even if realm omits verifyEmail on brokered login) -> quarantined
        var acmeRealmRep = kcAdmin.realm("acme").toRepresentation();
        acmeRealmRep.setVerifyEmail(false);
        kcAdmin.realm("acme").update(acmeRealmRep);
        IdentityProviderRepresentation idpRep = kcAdmin.realm("acme").identityProviders().get("entra-acme").toRepresentation();
        idpRep.setTrustEmail(false);
        kcAdmin.realm("acme").identityProviders().get("entra-acme").update(idpRep);
        createMockEntraUser(kcAdmin, "unverified.ext", "unverified.ext" + "@" + "acme.invalid",
                false, "acme-entra-tenant-uuid", "UnverifiedExt1!");
        String unverifiedExtToken = performEntraBrokerLogin("unverified.ext", "UnverifiedExt1!");
        acmeRealmRep.setVerifyEmail(true);
        kcAdmin.realm("acme").update(acmeRealmRep);
        HttpResponse<String> unverifiedExtResp = sendApi(
                "POST", "/accounts/v2/onboarding/session", unverifiedExtToken, null);
        assertThat(unverifiedExtResp.statusCode()).isEqualTo(403);
        assertThat(OBJECT_MAPPER.readTree(unverifiedExtResp.body()).path("errorCode").asText())
                .isEqualTo("ACCESS_PENDING_APPROVAL");

        // 4. Disabling tp_trusted_idp.enabled=false immediately blocks returning EXTERNAL_IDP users (403 IDP_TRUST_REVOKED)
        HttpResponse<String> disableIdpResp = sendApi("PUT", "/accounts/v2/trusted-idps/" + idpId, approverToken, """
                {
                  "externalTenantId": "acme-entra-tenant-uuid",
                  "tenantClaimName": "idp_tenant_id",
                  "enabled": false,
                  "version": 0
                }
                """);
        assertThat(disableIdpResp.statusCode()).isEqualTo(200);

        HttpResponse<String> revokedMe = sendApi("GET", "/accounts/v2/users/me", refreshedRealCorpToken, null);
        assertThat(revokedMe.statusCode()).isEqualTo(403);
        assertThat(OBJECT_MAPPER.readTree(revokedMe.body()).path("errorCode").asText())
                .isEqualTo("IDP_TRUST_REVOKED");

        HttpResponse<String> revokedOnboard = sendApi(
                "POST", "/accounts/v2/onboarding/session", refreshedRealCorpToken, null);
        assertThat(revokedOnboard.statusCode()).isEqualTo(403);
        assertThat(OBJECT_MAPPER.readTree(revokedOnboard.body()).path("errorCode").asText())
                .isEqualTo("IDP_TRUST_REVOKED");

        // 5. Re-enable IdP and verify local login on an EXTERNAL_IDP user -> 403 IDENTITY_SOURCE_MISMATCH
        assertThat(sendApi("PUT", "/accounts/v2/trusted-idps/" + idpId, approverToken, """
                {
                  "externalTenantId": "acme-entra-tenant-uuid",
                  "tenantClaimName": "idp_tenant_id",
                  "enabled": true,
                  "version": 1
                }
                """).statusCode()).isEqualTo(200);
        assertThat(sendApi("GET", "/accounts/v2/users/me", refreshedRealCorpToken, null).statusCode()).isEqualTo(200);

        String realCorpAcmeSub = kcAdmin.realm("acme").users().searchByUsername("real.corp", true).getFirst().getId();
        CredentialRepresentation localCred = new CredentialRepresentation();
        localCred.setType(CredentialRepresentation.PASSWORD);
        localCred.setValue("DirectPassword1!");
        localCred.setTemporary(false);
        kcAdmin.realm("acme").users().get(realCorpAcmeSub).resetPassword(localCred);
        String switchedToLocalToken = fetchToken("acme", Map.of(
                "grant_type", "password",
                "client_id", "awgment-web",
                "client_secret", "awgment-web-dev-secret",
                "username", "real.corp",
                "password", "DirectPassword1!"
        ));
        HttpResponse<String> mismatchResp = sendApi("GET", "/accounts/v2/users/me", switchedToLocalToken, null);
        assertThat(mismatchResp.statusCode()).isEqualTo(403);
        assertThat(OBJECT_MAPPER.readTree(mismatchResp.body()).path("errorCode").asText())
                .isEqualTo("IDENTITY_SOURCE_MISMATCH");
    }

    private void configureEntraBrokerInKeycloak(org.keycloak.admin.client.Keycloak kcAdmin) {
        var mockEntraRealm = kcAdmin.realm("mock-entra").toRepresentation();
        Map<String, String> realmAttrs = new java.util.HashMap<>(
                mockEntraRealm.getAttributes() == null ? Map.of() : mockEntraRealm.getAttributes());
        realmAttrs.put("frontendUrl", KEYCLOAK.getAuthServerUrl());
        mockEntraRealm.setAttributes(realmAttrs);
        kcAdmin.realm("mock-entra").update(mockEntraRealm);

        IdentityProviderRepresentation idp = kcAdmin.realm("acme").identityProviders().get("entra-acme").toRepresentation();
        Map<String, String> cfg = idp.getConfig();
        cfg.put("issuer", KEYCLOAK.getAuthServerUrl() + "/realms/mock-entra");
        cfg.put("authorizationUrl", KEYCLOAK.getAuthServerUrl() + "/realms/mock-entra/protocol/openid-connect/auth");
        cfg.put("tokenUrl", "http://localhost:8080/realms/mock-entra/protocol/openid-connect/token");
        cfg.put("userInfoUrl", "http://localhost:8080/realms/mock-entra/protocol/openid-connect/userinfo");
        cfg.put("jwksUrl", "http://localhost:8080/realms/mock-entra/protocol/openid-connect/certs");
        // Keycloak 26.8.1+ requires the secret to be re-entered when the IdP's destination URLs change.
        cfg.put("clientSecret", "entra-broker-dev-secret");
        idp.setConfig(cfg);
        kcAdmin.realm("acme").identityProviders().get("entra-acme").update(idp);

        ClientRepresentation brokerClient = kcAdmin.realm("mock-entra").clients()
                .findByClientId("awgment-acme-broker").getFirst();
        brokerClient.setRedirectUris(List.of(KEYCLOAK.getAuthServerUrl() + "/realms/acme/broker/entra-acme/endpoint*"));
        kcAdmin.realm("mock-entra").clients().get(brokerClient.getId()).update(brokerClient);

        ClientRepresentation webClient = kcAdmin.realm("acme").clients()
                .findByClientId("awgment-web").getFirst();
        webClient.setRedirectUris(List.of("http://localhost:" + port + "/*"));
        kcAdmin.realm("acme").clients().get(webClient.getId()).update(webClient);
    }

    private static String createLocalKeycloakUser(
            org.keycloak.admin.client.Keycloak kcAdmin,
            String username,
            String email,
            boolean emailVerified,
            String password) {
        UserRepresentation rep = new UserRepresentation();
        rep.setUsername(username);
        rep.setEmail(email);
        rep.setFirstName("Local");
        rep.setLastName("User");
        rep.setEnabled(true);
        rep.setEmailVerified(emailVerified);
        String userId = CreatedResponseUtil.getCreatedId(kcAdmin.realm("acme").users().create(rep));
        CredentialRepresentation cred = new CredentialRepresentation();
        cred.setType(CredentialRepresentation.PASSWORD);
        cred.setValue(password);
        cred.setTemporary(false);
        kcAdmin.realm("acme").users().get(userId).resetPassword(cred);
        return userId;
    }

    private static void createMockEntraUser(
            org.keycloak.admin.client.Keycloak kcAdmin,
            String username,
            String email,
            boolean emailVerified,
            String entraTid,
            String password) {
        UserRepresentation rep = new UserRepresentation();
        rep.setUsername(username);
        rep.setEmail(email);
        rep.setFirstName("Corp");
        rep.setLastName("Member");
        rep.setEnabled(true);
        rep.setEmailVerified(emailVerified);
        rep.setAttributes(Map.of("entra_tid", List.of(entraTid)));
        String userId = CreatedResponseUtil.getCreatedId(kcAdmin.realm("mock-entra").users().create(rep));
        CredentialRepresentation cred = new CredentialRepresentation();
        cred.setType(CredentialRepresentation.PASSWORD);
        cred.setValue(password);
        cred.setTemporary(false);
        kcAdmin.realm("mock-entra").users().get(userId).resetPassword(cred);
    }

    private String performEntraBrokerLogin(String username, String password) throws Exception {
        CookieManager cookieDelegate = new CookieManager(null, CookiePolicy.ACCEPT_ALL);
        java.net.CookieHandler cookies = new java.net.CookieHandler() {
            @Override
            public Map<String, List<String>> get(URI uri, Map<String, List<String>> requestHeaders) throws java.io.IOException {
                return cookieDelegate.get(uri, requestHeaders);
            }

            @Override
            public void put(URI uri, Map<String, List<String>> responseHeaders) throws java.io.IOException {
                Map<String, List<String>> normalized = new java.util.HashMap<>();
                for (Map.Entry<String, List<String>> entry : responseHeaders.entrySet()) {
                    if ("set-cookie".equalsIgnoreCase(entry.getKey())) {
                        normalized.put("Set-Cookie", entry.getValue().stream()
                                .map(v -> v.replaceAll("(?i);\\s*Secure", "")
                                        .replaceAll("(?i);\\s*SameSite=[^;]*", "")
                                        .replaceAll("(?i);\\s*Partitioned", ""))
                                .toList());
                    } else {
                        normalized.put(entry.getKey(), entry.getValue());
                    }
                }
                cookieDelegate.put(uri, normalized);
            }
        };
        HttpClient browser = HttpClient.newBuilder()
                .cookieHandler(cookies)
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();

        String redirectUri = "http://localhost:" + port + "/cb";
        String authUrl = KEYCLOAK.getAuthServerUrl()
                + "/realms/acme/protocol/openid-connect/auth?client_id=awgment-web"
                + "&response_type=code&scope=" + URLEncoder.encode("openid profile email", StandardCharsets.UTF_8)
                + "&redirect_uri=" + URLEncoder.encode(redirectUri, StandardCharsets.UTF_8)
                + "&kc_idp_hint=entra-acme";

        StringBuilder trace = new StringBuilder();
        HttpResponse<String> resp = browser.send(
                HttpRequest.newBuilder().uri(URI.create(authUrl)).GET().build(),
                HttpResponse.BodyHandlers.ofString()
        );
        trace.append(resp.statusCode()).append(" ").append(resp.uri()).append("\n");
        while (resp.statusCode() >= 300 && resp.statusCode() < 400) {
            String location = resp.headers().firstValue("Location").orElseThrow();
            URI nextUri = resp.uri().resolve(location);
            trace.append(" -> ").append(nextUri).append("\n");
            if (nextUri.toString().startsWith(redirectUri)) {
                return exchangeAuthorizationCode(nextUri.toString(), redirectUri);
            }
            resp = browser.send(
                    HttpRequest.newBuilder().uri(nextUri).GET().build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            trace.append(resp.statusCode()).append(" ").append(resp.uri()).append("\n");
        }

        Matcher actionMatcher = FORM_ACTION_PATTERN.matcher(resp.body());
        assertThat(actionMatcher.find())
                .as("Expected Keycloak login form after trace:%n%s%nbody:%n%s", trace, resp.body())
                .isTrue();
        String formAction = actionMatcher.group(1).replace("&amp;", "&");
        String formBody = "username=" + URLEncoder.encode(username, StandardCharsets.UTF_8)
                + "&password=" + URLEncoder.encode(password, StandardCharsets.UTF_8);

        resp = browser.send(
                HttpRequest.newBuilder()
                        .uri(resp.uri().resolve(formAction))
                        .header("Content-Type", "application/x-www-form-urlencoded")
                        .POST(HttpRequest.BodyPublishers.ofString(formBody))
                        .build(),
                HttpResponse.BodyHandlers.ofString()
        );
        trace.append("POST ").append(resp.statusCode()).append(" ").append(resp.uri()).append("\n");
        while (resp.statusCode() >= 300 && resp.statusCode() < 400) {
            String location = resp.headers().firstValue("Location").orElseThrow();
            URI nextUri = resp.uri().resolve(location);
            trace.append(" -> ").append(nextUri).append("\n");
            if (nextUri.toString().startsWith(redirectUri)) {
                return exchangeAuthorizationCode(nextUri.toString(), redirectUri);
            }
            resp = browser.send(
                    HttpRequest.newBuilder().uri(nextUri).GET().build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            trace.append(resp.statusCode()).append(" ").append(resp.uri()).append("\n");
        }
        throw new AssertionError("OIDC broker login did not redirect back with auth code; status=" + resp.statusCode() + " trace:\n" + trace);
    }

    private String exchangeAuthorizationCode(String callbackUrl, String redirectUri) throws Exception {
        String query = URI.create(callbackUrl).getRawQuery();
        String code = null;
        for (String param : query.split("&")) {
            String[] kv = param.split("=", 2);
            if ("code".equals(kv[0]) && kv.length == 2) {
                code = kv[1];
                break;
            }
        }
        assertThat(code).isNotBlank();
        return fetchToken("acme", Map.of(
                "grant_type", "authorization_code",
                "client_id", "awgment-web",
                "client_secret", "awgment-web-dev-secret",
                "code", code,
                "redirect_uri", redirectUri
        ));
    }

    private void seedActiveUser(String tenantId, String sub, String userName, String email) {
        try {
            TenantContext.setTenantId(tenantId);
            UserEntity entity = new UserEntity();
            entity.setId(idGenerator.nextId().longValue());
            entity.setKeycloakSub(sub);
            entity.setUserName(userName);
            entity.setEmailId(email);
            entity.setFirstName(userName);
            entity.setLastName("Test");
            entity.setLocale("en");
            entity.setIdentitySource(IdentitySource.KEYCLOAK_LOCAL);
            entity.setProvisioningMode(ProvisioningMode.DIRECT_OPERATOR);
            entity.setStatus(UserStatus.ACTIVE);
            entity.setSyncVersion(1L);
            entity.setSyncedVersion(1L);
            entity.setSyncStatus(SyncStatus.SYNCED);
            userRepository.saveAndFlush(entity);
        } finally {
            TenantContext.clear();
        }
    }

    private HttpResponse<String> sendApi(String method, String path, String token, String body) throws Exception {
        HttpRequest.Builder builder = HttpRequest.newBuilder()
                .uri(URI.create("http://localhost:" + port + path))
                .header("Accept", "application/json");
        if (token != null) {
            builder.header("Authorization", "Bearer " + token);
        }
        if (body != null) {
            builder.header("Content-Type", "application/json");
            builder.method(method, HttpRequest.BodyPublishers.ofString(body));
        } else if ("POST".equals(method)) {
            builder.method(method, HttpRequest.BodyPublishers.noBody());
        } else {
            builder.GET();
        }
        return HTTP_CLIENT.send(builder.build(), HttpResponse.BodyHandlers.ofString());
    }

    private static String fetchToken(String realm, Map<String, String> formParams) throws Exception {
        StringBuilder form = new StringBuilder();
        for (Map.Entry<String, String> entry : formParams.entrySet()) {
            if (!form.isEmpty()) {
                form.append('&');
            }
            form.append(URLEncoder.encode(entry.getKey(), StandardCharsets.UTF_8))
                    .append('=')
                    .append(URLEncoder.encode(entry.getValue(), StandardCharsets.UTF_8));
        }
        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(KEYCLOAK.getAuthServerUrl() + "/realms/" + realm + "/protocol/openid-connect/token"))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(form.toString()))
                .build();
        HttpResponse<String> response = HTTP_CLIENT.send(request, HttpResponse.BodyHandlers.ofString());
        assertThat(response.statusCode())
                .as("Token request failed on realm %s: %s", realm, response.body())
                .isEqualTo(200);
        return OBJECT_MAPPER.readTree(response.body()).path("access_token").asText();
    }
}
