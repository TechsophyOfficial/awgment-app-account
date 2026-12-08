package com.techsophy.tsf.account.docs;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.techsophy.tsf.account.error.ApiErrorCode;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.servlet.mvc.method.RequestMappingInfo;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.Set;
import java.util.TreeSet;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Verifies Postman Collection v2.1 schema compliance, zero hardcoded secrets/tokens,
 * valid JSON & RFC 7807 ApiErrorCode parity in saved examples, and strict 1:1 endpoint
 * parity with all Spring MVC {@code /accounts/v2/**} controller mappings.
 */
@SpringBootTest
@ActiveProfiles("test")
class PostmanCollectionContractTest {

    private static final Path COLLECTION_PATH =
            Path.of("docs/postman/awgment-app-account-v2.postman_collection.json");
    private static final Path ENVIRONMENT_PATH =
            Path.of("docs/postman/awgment-local.postman_environment.json");

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    @Qualifier("requestMappingHandlerMapping")
    private RequestMappingHandlerMapping handlerMapping;

    @Test
    void postmanCollectionShouldConformToV21SchemaAndContainZeroHardcodedSecrets() throws IOException {
        String rawJson = Files.readString(COLLECTION_PATH);
        JsonNode root = objectMapper.readTree(rawJson);

        assertThat(root.path("info").path("schema").asText())
                .isEqualTo("https://schema.getpostman.com/json/collection/v2.1.0/collection.json");
        assertThat(root.path("info").path("name").asText()).isNotBlank();

        // Zero hardcoded JWTs, bearer literals, dev passwords, or synthetic emails
        assertThat(rawJson).doesNotContain("eyJhbGci");
        assertThat(rawJson).doesNotContain("PlatformAdminDev!");
        assertThat(rawJson).doesNotContain("OperatorDev!");
        assertThat(rawJson).doesNotContain("ApproverDev!");
        assertThat(rawJson).doesNotContain("MemberDev!");
        assertThat(rawJson).doesNotContain("platform-cli-dev-secret");
        assertThat(rawJson).doesNotContain("awgment-web-dev-secret");
        assertThat(rawJson).doesNotContain("awgment-service-dev-secret");
    }

    @Test
    void postmanCollectionShouldCoverAllPhase1AndPhase2EndpointsWithValidExamplesAndScripts() throws IOException {
        JsonNode root = objectMapper.readTree(Files.readString(COLLECTION_PATH));
        Set<String> endpoints = new HashSet<>();
        validateItemsRecursively(root.path("item"), endpoints);

        assertThat(endpoints).contains(
                "GET /actuator/health/liveness",
                "GET /actuator/health/readiness",
                "POST /accounts/v2/tenants",
                "POST /accounts/v2/tenants/{{tenantId}}/retry-provisioning",
                "GET /accounts/v2/tenants",
                "PATCH /accounts/v2/tenants/{{tenantId}}/status",
                "POST /accounts/v2/users",
                "PUT /accounts/v2/users/{{userId}}",
                "GET /accounts/v2/users/{{userId}}",
                "GET /accounts/v2/users",
                "DELETE /accounts/v2/users/{{userId}}",
                "POST /accounts/v2/users/{{userId}}/reactivate",
                "GET /accounts/v2/users/me",
                "PUT /accounts/v2/users/me",
                "GET /accounts/v2/sync/outbox",
                "POST /accounts/v2/sync/outbox/{{outboxId}}/retry",
                "POST /accounts/v2/onboarding/session",
                "GET /accounts/v2/users/approvals",
                "POST /accounts/v2/users/{{pendingUserId}}/approve",
                "POST /accounts/v2/users/{{pendingUserId}}/reject",
                "GET /accounts/v2/trusted-idps",
                "GET /accounts/v2/trusted-idps/{{trustedIdpId}}",
                "POST /accounts/v2/trusted-idps",
                "PUT /accounts/v2/trusted-idps/{{trustedIdpId}}",
                "DELETE /accounts/v2/trusted-idps/{{trustedIdpId}}",
                "GET /accounts/v2/domain-allowlist",
                "GET /accounts/v2/domain-allowlist/{{domainAllowlistId}}",
                "POST /accounts/v2/domain-allowlist",
                "PUT /accounts/v2/domain-allowlist/{{domainAllowlistId}}",
                "DELETE /accounts/v2/domain-allowlist/{{domainAllowlistId}}",
                "GET /accounts/v2/keycloak/roles",
                "POST /accounts/v2/keycloak/{{clientName}}/roles",
                "PUT /accounts/v2/keycloak/users/{{userId}}/roles",
                "PUT /accounts/v2/keycloak/users/{{userId}}/groups",
                "POST /accounts/v2/keycloak/users/change-password",
                "POST /accounts/v2/keycloak/users/{{userId}}/password-reset",
                "POST /accounts/v2/users/{{userId}}/resend-invite",
                "POST /accounts/v2/groups",
                "PUT /accounts/v2/groups/{{groupId}}",
                "GET /accounts/v2/groups",
                "GET /accounts/v2/groups/{{groupId}}",
                "DELETE /accounts/v2/groups/{{groupId}}",
                "PUT /accounts/v2/groups/{{groupId}}/roles",
                "POST /accounts/v2/groups/sync",
                "POST /accounts/v2/bulk-users/upload",
                "GET /accounts/v2/bulk-users/{{documentId}}/status",
                "GET /accounts/v2/bulk-users",
                "POST /accounts/v2/bulk-users/{{documentId}}/retry-failed",
                "DELETE /accounts/v2/bulk-users/{{bulkRowId}}"
        );

        // Every Phase 6 request documents a success and a problem response
        for (JsonNode item : root.path("item")) {
            if (item.path("name").asText().startsWith("11 - Bulk")) {
                for (JsonNode request : item.path("item")) {
                    assertThat(request.path("response")).anyMatch(r -> r.path("code").asInt() < 300);
                    assertThat(request.path("response")).anyMatch(r -> r.path("code").asInt() >= 400);
                    assertThat(request.path("response")).allMatch(r -> !r.path("status").asText().isBlank());
                }
            }
        }
        assertThat(Files.readString(ENVIRONMENT_PATH)).contains("\"documentId\"", "\"bulkRowId\"");

        // Verify saved example parity for 401 INVALID_TOKEN detail & 200 TenantResponse fields
        JsonNode securityFolder = root.path("item").get(3);
        String unauth401Body = securityFolder.path("item").get(1).path("response").get(0).path("body").asText();
        JsonNode unauth401Json = objectMapper.readTree(unauth401Body);
        assertThat(unauth401Json.path("detail").asText())
                .isEqualTo("Authentication is required to access this resource.");

        JsonNode tenantFolder = root.path("item").get(2);
        String list200Body = tenantFolder.path("item").get(2).path("response").get(0).path("body").asText();
        JsonNode list200Json = objectMapper.readTree(list200Body);
        assertThat(list200Json.path("content").get(0).has("keycloakContractVerified")).isTrue();
        assertThat(list200Json.path("content").get(0).has("displayName")).isTrue();

        String suspend200Body = tenantFolder.path("item").get(3).path("response").get(0).path("body").asText();
        JsonNode suspend200Json = objectMapper.readTree(suspend200Body);
        assertThat(suspend200Json.has("displayName")).isTrue();
        assertThat(suspend200Json.path("keycloakContractVerified").asBoolean()).isFalse();

        // Verify saved example parity for Phase 2 Users (202 deactivation) & Sync Outbox
        JsonNode usersFolder = root.path("item").get(4);
        String deactivate202Body = usersFolder.path("item").get(4).path("response").get(1).path("body").asText();
        JsonNode deactivate202Json = objectMapper.readTree(deactivate202Body);
        assertThat(deactivate202Json.path("status").asText()).isEqualTo("DISABLED");
        assertThat(deactivate202Json.path("syncStatus").asText()).isEqualTo("PENDING_SYNC");

        JsonNode outboxFolder = root.path("item").get(5);
        String outbox200Body = outboxFolder.path("item").get(0).path("response").get(0).path("body").asText();
        JsonNode outbox200Json = objectMapper.readTree(outbox200Body);
        assertThat(outbox200Json.path("content").get(0).path("jobType").asText()).isEqualTo("RECONCILE_USER");

        JsonNode syncRetryItem = outboxFolder.path("item").get(1);
        JsonNode retry200Json = objectMapper.readTree(syncRetryItem.path("response").get(0).path("body").asText());
        assertThat(retry200Json.path("status").asText()).isEqualTo("COMPLETED");
        JsonNode retry409Json = objectMapper.readTree(syncRetryItem.path("response").get(1).path("body").asText());
        assertThat(retry409Json.path("detail").asText())
                .isEqualTo("Outbox action-email event '3001' has ambiguous delivery state; trigger explicit resend-invite instead.");

        // Verify saved example parity for Phase 3 Onboarding, Approvals, Trusted IdPs & Domain Allowlist
        JsonNode onboardingFolder = root.path("item").get(6);
        JsonNode onboarding200Json = objectMapper.readTree(
                onboardingFolder.path("item").get(0).path("response").get(0).path("body").asText());
        assertThat(onboarding200Json.path("syncStatus").asText()).isEqualTo("SYNCED");
        assertThat(onboarding200Json.path("tokenRefreshRequired").asBoolean()).isTrue();

        JsonNode queue200Json = objectMapper.readTree(
                onboardingFolder.path("item").get(1).path("response").get(0).path("body").asText());
        assertThat(queue200Json.path("content").get(0).has("emailVerifiedAtStaging")).isTrue();
        assertThat(queue200Json.path("content").get(0).has("idpVerifiedAtStaging")).isTrue();

        JsonNode approve400Json = objectMapper.readTree(
                onboardingFolder.path("item").get(2).path("response").get(1).path("body").asText());
        assertThat(approve400Json.path("errorCode").asText())
                .isEqualTo("UNVERIFIED_IDENTITY_ATTESTATION_REQUIRED");

        JsonNode reject202Json = objectMapper.readTree(
                onboardingFolder.path("item").get(3).path("response").get(1).path("body").asText());
        assertThat(reject202Json.path("status").asText()).isEqualTo("REJECTED");
        assertThat(reject202Json.path("syncStatus").asText()).isEqualTo("PENDING_SYNC");

        JsonNode idpFolder = root.path("item").get(7);
        JsonNode allowlist403Json = objectMapper.readTree(
                idpFolder.path("item").get(7).path("response").get(1).path("body").asText());
        assertThat(allowlist403Json.path("errorCode").asText()).isEqualTo("ROLE_ESCALATION_FORBIDDEN");

        // Verify saved example parity for Phase 4A Governed Roles & Action Emails
        JsonNode kcFolder = root.path("item").get(8);
        assertThat(kcFolder.path("name").asText()).isEqualTo("08 - Governed Roles & Action Emails (UC-KC-01..07)");
        JsonNode createRole403Client = objectMapper.readTree(
                kcFolder.path("item").get(1).path("response").get(1).path("body").asText());
        assertThat(createRole403Client.path("errorCode").asText()).isEqualTo("FORBIDDEN_CLIENT");
        assertThat(createRole403Client.path("detail").asText())
                .isEqualTo("Client 'realm-management' is not manageable.");
        JsonNode createRole403Reserved = objectMapper.readTree(
                kcFolder.path("item").get(1).path("response").get(2).path("body").asText());
        assertThat(createRole403Reserved.path("errorCode").asText()).isEqualTo("RESERVED_ROLE_NAME");
        assertThat(createRole403Reserved.path("detail").asText())
                .isEqualTo("Role name 'awgment-shadow-admin' uses a reserved prefix or built-in name.");

        JsonNode changePw400External = objectMapper.readTree(
                kcFolder.path("item").get(4).path("response").get(1).path("body").asText());
        assertThat(changePw400External.path("errorCode").asText()).isEqualTo("PASSWORD_MANAGED_BY_EXTERNAL_IDP");
        JsonNode changePw429 = objectMapper.readTree(
                kcFolder.path("item").get(4).path("response").get(2).path("body").asText());
        assertThat(changePw429.path("errorCode").asText()).isEqualTo("RATE_LIMIT_EXCEEDED");

        JsonNode reset202 = objectMapper.readTree(
                kcFolder.path("item").get(5).path("response").get(0).path("body").asText());
        assertThat(reset202.path("actions").get(0).asText()).isEqualTo("UPDATE_PASSWORD");
        JsonNode resend202 = objectMapper.readTree(
                kcFolder.path("item").get(6).path("response").get(0).path("body").asText());
        assertThat(resend202.path("actions")).hasSize(2);

        // Verify saved example parity for Phase 4B Unified Enterprise Groups
        JsonNode groupsFolder = root.path("item").get(9);
        assertThat(groupsFolder.path("name").asText()).isEqualTo("09 - Unified Enterprise Groups (UC-GRP-01..06)");
        JsonNode groupUpdate403 = objectMapper.readTree(
                groupsFolder.path("item").get(1).path("response").get(1).path("body").asText());
        assertThat(groupUpdate403.path("errorCode").asText()).isEqualTo("HIGHER_TIER_MEMBER_AFFECTED");
        JsonNode groupGet200 = objectMapper.readTree(
                groupsFolder.path("item").get(3).path("response").get(0).path("body").asText());
        assertThat(groupGet200.path("liveRoles")).isNotEmpty();
        JsonNode groupSync200 = objectMapper.readTree(
                groupsFolder.path("item").get(5).path("response").get(0).path("body").asText());
        assertThat(groupSync200.has("skippedPendingSync")).isTrue();
        JsonNode groupDelete409 = objectMapper.readTree(
                groupsFolder.path("item").get(6).path("response").get(1).path("body").asText());
        assertThat(groupDelete409.path("errorCode").asText()).isEqualTo("GROUP_HAS_SUBGROUPS");
    }

    @Test
    void postmanCollectionShouldHave1To1ParityWithAllAccountsV2ControllerEndpoints() throws IOException {
        Set<String> controllerApiEndpoints = new TreeSet<>();
        for (RequestMappingInfo info : handlerMapping.getHandlerMethods().keySet()) {
            Set<RequestMethod> methods = info.getMethodsCondition().getMethods();
            for (String pattern : info.getPatternValues()) {
                if (!pattern.startsWith("/accounts/v2")) {
                    continue;
                }
                String normalizedPath = pattern.replaceAll("\\{[^}]+\\}", "{var}");
                for (RequestMethod method : methods) {
                    controllerApiEndpoints.add(method.name() + " " + normalizedPath);
                }
            }
        }

        JsonNode root = objectMapper.readTree(Files.readString(COLLECTION_PATH));
        Set<String> rawPostmanEndpoints = new HashSet<>();
        validateItemsRecursively(root.path("item"), rawPostmanEndpoints);

        Set<String> postmanApiEndpoints = new TreeSet<>();
        for (String entry : rawPostmanEndpoints) {
            int spaceIdx = entry.indexOf(' ');
            String method = entry.substring(0, spaceIdx);
            String path = entry.substring(spaceIdx + 1);
            if (path.startsWith("/accounts/v2")) {
                postmanApiEndpoints.add(method + " " + path.replaceAll("\\{\\{[^}]+\\}\\}", "{var}"));
            }
        }

        assertThat(controllerApiEndpoints).isNotEmpty();
        assertThat(postmanApiEndpoints)
                .as("Postman collection /accounts/v2 endpoints must match Spring controllers 1:1")
                .containsExactlyInAnyOrderElementsOf(controllerApiEndpoints);
    }

    @Test
    void localEnvironmentTemplateShouldKeepAllSecretVariablesBlank() throws IOException {
        JsonNode env = objectMapper.readTree(Files.readString(ENVIRONMENT_PATH));
        assertThat(env.path("_postman_variable_scope").asText()).isEqualTo("environment");

        Set<String> keys = new HashSet<>();
        for (JsonNode entry : env.path("values")) {
            String key = entry.path("key").asText();
            keys.add(key);
            if ("secret".equals(entry.path("type").asText())) {
                assertThat(entry.path("value").asText())
                        .as("Secret variable '%s' must be blank in git-tracked template", key)
                        .isEmpty();
            }
        }
        assertThat(keys).contains(
                "baseUrl", "keycloakUrl", "platformToken", "accessToken", "approverToken",
                "tenantId", "userId", "pendingUserId", "trustedIdpId", "domainAllowlistId", "outboxId",
                "clientName", "groupId", "groupVersion"
        );
    }

    private void validateItemsRecursively(JsonNode items, Set<String> endpoints) throws IOException {
        for (JsonNode item : items) {
            if (item.has("item")) {
                validateItemsRecursively(item.path("item"), endpoints);
                continue;
            }
            String requestName = item.path("name").asText();
            JsonNode req = item.path("request");
            String method = req.path("method").asText();
            String rawUrl = req.path("url").path("raw").asText();

            // Request URLs must always use parameterized host variables, never hardcoded localhost/http hosts
            assertThat(rawUrl)
                    .as("Request '%s' must parameterize host via {{baseUrl}} or {{keycloakUrl}}", requestName)
                    .doesNotContain("http://")
                    .doesNotContain("https://");

            String normalizedPath = rawUrl
                    .replace("{{baseUrl}}", "")
                    .replaceAll("\\?.*$", "");
            endpoints.add(method + " " + normalizedPath);

            // Every request must include at least one pm.test(...) assertion
            boolean hasPmTest = false;
            for (JsonNode event : item.path("event")) {
                if ("test".equals(event.path("listen").asText())) {
                    String joined = event.path("script").path("exec").toString();
                    if (joined.contains("pm.test(")) {
                        hasPmTest = true;
                    }
                }
            }
            assertThat(hasPmTest)
                    .as("Request '%s' must include a pm.test(...) script", requestName)
                    .isTrue();

            // Validate every saved response example body is valid JSON and 4xx/5xx examples match ApiErrorCode
            for (JsonNode responseExample : item.path("response")) {
                int code = responseExample.path("code").asInt();
                String body = responseExample.path("body").asText();
                if (code != 204 && !body.isBlank()) {
                    JsonNode parsedBody = objectMapper.readTree(body);
                    if (code >= 400) {
                        String errorCode = parsedBody.path("errorCode").asText();
                        assertThat(errorCode)
                                .as("Error example '%s' on '%s' must declare errorCode",
                                        responseExample.path("name").asText(), requestName)
                                .isNotBlank();
                        ApiErrorCode enumValue = ApiErrorCode.valueOf(errorCode);
                        assertThat(enumValue.status().value())
                                .as("Example HTTP code must match ApiErrorCode.%s", errorCode)
                                .isEqualTo(code);

                        boolean hasProblemJsonHeader = false;
                        for (JsonNode header : responseExample.path("header")) {
                            if ("Content-Type".equalsIgnoreCase(header.path("key").asText())
                                    && header.path("value").asText().contains("application/problem+json")) {
                                hasProblemJsonHeader = true;
                            }
                        }
                        assertThat(hasProblemJsonHeader)
                                .as("Error example '%s' must use application/problem+json",
                                        responseExample.path("name").asText())
                                .isTrue();
                    }
                }
            }
        }
    }
}
