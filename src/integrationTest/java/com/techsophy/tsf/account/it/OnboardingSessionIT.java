package com.techsophy.tsf.account.it;

import com.techsophy.tsf.account.KeycloakTestImage;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.techsophy.idgenerator.IdGeneratorImpl;
import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import com.techsophy.tsf.account.keycloak.KeycloakUserSyncClient;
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
import org.keycloak.representations.idm.ClientRepresentation;
import org.keycloak.representations.idm.CredentialRepresentation;
import org.keycloak.representations.idm.IdentityProviderRepresentation;
import org.keycloak.representations.idm.UserRepresentation;
import org.mockito.Mockito;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.boot.test.mock.mockito.SpyBean;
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
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;

/**
 * Layer-2 Testcontainers IT (PostgreSQL 16 + Keycloak 26.8.3) verifying USE_CASES.md Section 10 Scenario 3:
 * unstaged human JWT blocked 403 ACCESS_PENDING_APPROVAL on /users/me, accepted on POST /onboarding/session,
 * returns 202 PENDING_SYNC while Keycloak convergence is delayed, then 200 SYNCED { tokenRefreshRequired: true }
 * once Keycloak confirms awgment_status=ACTIVE and refreshed OIDC tokens return tokenRefreshRequired=false.
 */
@Testcontainers(disabledWithoutDocker = true)
@ActiveProfiles("local")
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class OnboardingSessionIT {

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
    private OutboxService outboxService;

    @Autowired
    private IdGeneratorImpl idGenerator;

    @SpyBean
    private KeycloakUserSyncClient keycloakUserSyncClient;

    @AfterEach
    void tearDown() {
        Mockito.reset(keycloakUserSyncClient);
        TenantContext.clear();
    }

    @Test
    void scenario3_gatewayOnboardingReachabilityDelayed202SyncAndTokenRefreshConvergence() throws Exception {
        String platformToken = fetchToken("platform", Map.of(
                "grant_type", "password",
                "client_id", "awgment-platform-cli",
                "client_secret", "platform-cli-dev-secret",
                "username", "platform-admin",
                "password", "PlatformAdminDev!"
        ));

        HttpResponse<String> provisionResp = sendApi("POST", "/accounts/v2/tenants", platformToken, """
                {
                  "tenantId": "acme",
                  "displayName": "Acme Corporation"
                }
                """);
        assertThat(provisionResp.statusCode()).isEqualTo(201);

        var kcAdmin = KEYCLOAK.getKeycloakAdminClient();
        String approverSub = kcAdmin.realm("acme").users().searchByUsername("acme-approver", true).getFirst().getId();
        seedActiveUser("acme", approverSub, "acme-approver", "approver" + "@" + "acme.invalid");

        String approverToken = fetchToken("acme", Map.of(
                "grant_type", "password",
                "client_id", "awgment-web",
                "client_secret", "awgment-web-dev-secret",
                "username", "acme-approver",
                "password", "ApproverDev!"
        ));

        // Configure trusted IdP + auto-approve domain allowlist
        assertThat(sendApi("POST", "/accounts/v2/trusted-idps", approverToken, """
                {
                  "idpAlias": "entra-acme",
                  "externalTenantId": "acme-entra-tenant-uuid",
                  "tenantClaimName": "idp_tenant_id",
                  "enabled": true
                }
                """).statusCode()).isEqualTo(201);

        assertThat(sendApi("POST", "/accounts/v2/domain-allowlist", approverToken, """
                {
                  "domainName": "acme.invalid",
                  "idpAlias": "entra-acme",
                  "autoApprove": true,
                  "defaultRoles": ["awgment-user", "viewer"]
                }
                """).statusCode()).isEqualTo(201);

        // Wire mock-entra OIDC brokering URLs for container <-> host execution
        configureEntraBrokerInKeycloak(kcAdmin);
        String corpEmail = "corp.employee" + "@" + "acme.invalid";
        UserRepresentation mockCorpUser = kcAdmin.realm("mock-entra").users()
                .searchByUsername("corp-employee", true).getFirst();
        mockCorpUser.setEmail(corpEmail);
        mockCorpUser.setEmailVerified(true);
        kcAdmin.realm("mock-entra").users().get(mockCorpUser.getId()).update(mockCorpUser);

        String brokeredToken = performEntraBrokerLogin("corp-employee", "CorpUserDev!");
        JsonNode brokeredClaims = decodeJwtPayload(brokeredToken);
        assertThat(brokeredClaims.path("identity_provider").asText()).isEqualTo("entra-acme");
        assertThat(brokeredClaims.path("idp_tenant_id").asText()).isEqualTo("acme-entra-tenant-uuid");
        assertThat(brokeredClaims.has("awgment_status")).isFalse();

        // 1. Unstaged JWT missing awgment_status is blocked (403 ACCESS_PENDING_APPROVAL) on /users/me
        HttpResponse<String> blockedMe = sendApi("GET", "/accounts/v2/users/me", brokeredToken, null);
        assertThat(blockedMe.statusCode()).isEqualTo(403);
        assertThat(OBJECT_MAPPER.readTree(blockedMe.body()).path("errorCode").asText())
                .isEqualTo("ACCESS_PENDING_APPROVAL");

        // 2. Simulate delayed Keycloak sync on first POST /onboarding/session -> returns 202 PENDING_SYNC
        doThrow(new ApiException(ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR, "Simulated KC delay"))
                .when(keycloakUserSyncClient).reconcileUser(eq("acme"), any());

        HttpResponse<String> onboarding202 = sendApi(
                "POST", "/accounts/v2/onboarding/session", brokeredToken, null);
        assertThat(onboarding202.statusCode()).isEqualTo(202);
        JsonNode json202 = OBJECT_MAPPER.readTree(onboarding202.body());
        long userId = json202.path("userId").asLong();
        assertThat(userId).isPositive();
        assertThat(json202.path("status").asText()).isEqualTo("ACTIVE");
        assertThat(json202.path("syncStatus").asText()).isEqualTo("PENDING_SYNC");
        assertThat(json202.path("tokenRefreshRequired").asBoolean()).isFalse();
        assertThat(json202.path("retryAfterSeconds").asInt()).isEqualTo(5);

        // 3. Once KC recovers, polling POST /onboarding/session converges synchronously -> 200 SYNCED { tokenRefreshRequired: true }
        Mockito.reset(keycloakUserSyncClient);
        HttpResponse<String> onboarding200 = sendApi(
                "POST", "/accounts/v2/onboarding/session", brokeredToken, null);
        assertThat(onboarding200.statusCode()).isEqualTo(200);
        JsonNode json200 = OBJECT_MAPPER.readTree(onboarding200.body());
        assertThat(json200.path("userId").asLong()).isEqualTo(userId);
        assertThat(json200.path("status").asText()).isEqualTo("ACTIVE");
        assertThat(json200.path("syncStatus").asText()).isEqualTo("SYNCED");
        assertThat(json200.path("tokenRefreshRequired").asBoolean()).isTrue();
        assertThat(json200.has("retryAfterSeconds")).isFalse();

        String kcSub = brokeredClaims.path("sub").asText();
        UserRepresentation kcSyncedUser = kcAdmin.realm("acme").users().get(kcSub).toRepresentation();
        assertThat(kcSyncedUser.isEnabled()).isTrue();
        assertThat(kcSyncedUser.getAttributes().get("awgment_status")).containsExactly("ACTIVE");
        assertThat(kcSyncedUser.getAttributes().get("userId")).containsExactly(String.valueOf(userId));
        assertThat(kcSyncedUser.getAttributes().get("awgment_sync_version")).containsExactly("1");

        // 4. Refreshing OIDC token now includes awgment_status=ACTIVE -> tokenRefreshRequired=false & /users/me returns 200
        String refreshedToken = performEntraBrokerLogin("corp-employee", "CorpUserDev!");
        JsonNode refreshedClaims = decodeJwtPayload(refreshedToken);
        assertThat(refreshedClaims.path("awgment_status").asText()).isEqualTo("ACTIVE");
        assertThat(refreshedClaims.path("userId").asText()).isEqualTo(String.valueOf(userId));

        HttpResponse<String> postRefreshOnboard = sendApi(
                "POST", "/accounts/v2/onboarding/session", refreshedToken, null);
        assertThat(postRefreshOnboard.statusCode()).isEqualTo(200);
        assertThat(OBJECT_MAPPER.readTree(postRefreshOnboard.body()).path("tokenRefreshRequired").asBoolean()).isFalse();

        HttpResponse<String> me200 = sendApi("GET", "/accounts/v2/users/me", refreshedToken, null);
        assertThat(me200.statusCode()).isEqualTo(200);
        assertThat(OBJECT_MAPPER.readTree(me200.body()).path("emailId").asText()).isEqualTo(corpEmail);

        // 5. Unstaged KEYCLOAK_LOCAL self-signup -> blocked 403 on /users/me, staged PENDING_APPROVAL via /onboarding/session
        UserRepresentation localNew = new UserRepresentation();
        localNew.setUsername("local.signup");
        localNew.setEmail("local.signup" + "@" + "acme.invalid");
        localNew.setFirstName("Local");
        localNew.setLastName("Signup");
        localNew.setEnabled(true);
        localNew.setEmailVerified(true);
        String localSub = CreatedResponseUtil.getCreatedId(kcAdmin.realm("acme").users().create(localNew));
        CredentialRepresentation cred = new CredentialRepresentation();
        cred.setType(CredentialRepresentation.PASSWORD);
        cred.setValue("LocalDev1!");
        cred.setTemporary(false);
        kcAdmin.realm("acme").users().get(localSub).resetPassword(cred);
        String localToken = fetchToken("acme", Map.of(
                "grant_type", "password",
                "client_id", "awgment-web",
                "client_secret", "awgment-web-dev-secret",
                "username", "local.signup",
                "password", "LocalDev1!"
        ));
        assertThat(sendApi("GET", "/accounts/v2/users/me", localToken, null).statusCode()).isEqualTo(403);
        HttpResponse<String> localStage = sendApi("POST", "/accounts/v2/onboarding/session", localToken, null);
        assertThat(localStage.statusCode()).isEqualTo(403);
        assertThat(OBJECT_MAPPER.readTree(localStage.body()).path("errorCode").asText())
                .isEqualTo("ACCESS_PENDING_APPROVAL");
        outboxService.dispatchPendingBatch("acme", 3);
        UserRepresentation kcLocalPending = kcAdmin.realm("acme").users().get(localSub).toRepresentation();
        assertThat(kcLocalPending.isEnabled()).isFalse();
        assertThat(kcLocalPending.getAttributes().get("awgment_status")).containsExactly("PENDING_APPROVAL");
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
            entity.setFirstName("Acme");
            entity.setLastName("Approver");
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

    private static JsonNode decodeJwtPayload(String jwt) throws Exception {
        String[] parts = jwt.split("\\.");
        return OBJECT_MAPPER.readTree(Base64.getUrlDecoder().decode(parts[1]));
    }
}
