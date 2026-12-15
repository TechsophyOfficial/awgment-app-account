package com.techsophy.tsf.account.it;

import com.techsophy.tsf.account.KeycloakTestImage;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.techsophy.idgenerator.IdGeneratorImpl;
import com.techsophy.tsf.account.bulk.BulkBatchEntity;
import com.techsophy.tsf.account.bulk.BulkBatchRepository;
import com.techsophy.tsf.account.bulk.BulkRowStatus;
import com.techsophy.tsf.account.bulk.BulkRowWriter;
import com.techsophy.tsf.account.bulk.BulkUserEntity;
import com.techsophy.tsf.account.bulk.BulkUserRepository;
import com.techsophy.tsf.account.bulk.BulkBatchStatus;
import com.techsophy.tsf.account.bulk.BulkUserWorker;
import com.techsophy.tsf.account.idp.TrustedIdpEntity;
import com.techsophy.tsf.account.idp.TrustedIdpRepository;
import com.techsophy.tsf.account.multitenancy.TenantContext;
import com.techsophy.tsf.account.user.IdentitySource;
import com.techsophy.tsf.account.user.ProvisioningMode;
import com.techsophy.tsf.account.user.SyncStatus;
import com.techsophy.tsf.account.user.UserEntity;
import com.techsophy.tsf.account.user.UserRepository;
import com.techsophy.tsf.account.user.UserStatus;
import com.techsophy.tsf.account.user.dto.CreateUserRequest;
import dasniko.testcontainers.keycloak.KeycloakContainer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.jdbc.core.JdbcTemplate;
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
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/** Bulk upload status and row listing ({@code UC-BULK-02}) against real PostgreSQL and Keycloak. */
@Testcontainers(disabledWithoutDocker = true)
@ActiveProfiles("local")
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class BulkUserStatusIT {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final HttpClient HTTP = HttpClient.newHttpClient();

    @Container
    static final PostgreSQLContainer<?> POSTGRES = new PostgreSQLContainer<>("postgres:16-alpine")
            .withDatabaseName("awgment_account").withUsername("awgment").withPassword("awgment_test_pw");

    @Container
    static final KeycloakContainer KEYCLOAK = new KeycloakContainer(KeycloakTestImage.name())
            .withFeaturesDisabled("organization")
            .withRealmImportFiles("keycloak/platform-realm.json", "keycloak/tenant-acme-realm.json",
                    "keycloak/tenant-beta-realm.json", "keycloak/mock-entra-realm.json");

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
        registry.add("awgment.security.service-account-clients",
                () -> "awgment-service-client,awgment-reader-service");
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
    private BulkBatchRepository batchRepository;
    @Autowired
    private BulkUserRepository bulkUserRepository;
    @Autowired
    private IdGeneratorImpl idGenerator;

    @AfterEach
    void clearTenantContext() {
        TenantContext.clear();
    }

    @Autowired
    private BulkUserWorker worker;
    @Autowired
    private TrustedIdpRepository trustedIdpRepository;
    @Autowired
    private BulkRowWriter rowWriter;
    @Autowired
    private JdbcTemplate jdbc;

    @Test
    void statusReportsCountsAndFailureReasonsAndIsRestricted() throws Exception {
        String platformToken = token("platform", Map.of("grant_type", "password", "client_id", "awgment-platform-cli",
                "client_secret", "platform-cli-dev-secret", "username", "platform-admin",
                "password", "PlatformAdminDev!"));
        assertThat(api("POST", "/accounts/v2/tenants", platformToken,
                "{\"tenantId\":\"acme\",\"displayName\":\"Acme\"}").statusCode()).isEqualTo(201);
        var realm = KEYCLOAK.getKeycloakAdminClient().realm("acme");
        seedUser(realm.users().searchByUsername("acme-operator", true).getFirst().getId(),
                "acme-operator", List.of("awgment-account-all"));
        seedUser(realm.users().searchByUsername("acme-user", true).getFirst().getId(),
                "acme-user", List.of("awgment-user"));
        String operatorToken = userToken("acme-operator", "OperatorDev!");
        String memberToken = userToken("acme-user", "MemberDev!");

        long documentId = idGenerator.nextId().longValue();
        TenantContext.setTenantId("acme");
        BulkBatchEntity batch = new BulkBatchEntity();
        batch.setDocumentId(documentId);
        batch.setFileName("users.csv");
        batch.setTotalRows(2);
        batch.setOperatorId(1L);
        batchRepository.saveAndFlush(batch);
        seedRow(documentId, 1, "ok.user", BulkRowStatus.COMPLETED, null);
        seedRow(documentId, 2, "dup.user", BulkRowStatus.FAILED, "Email already exists.");
        TenantContext.clear();

        String statusPath = "/accounts/v2/bulk-users/" + documentId + "/status";
        HttpResponse<String> status = api("GET", statusPath, operatorToken, null);
        assertThat(status.statusCode()).as(status.body()).isEqualTo(200);
        JsonNode json = JSON.readTree(status.body());
        assertThat(json.path("completed").asInt()).isEqualTo(1);
        assertThat(json.path("failed").asInt()).isEqualTo(1);
        assertThat(json.path("failures").get(0).path("userName").asText()).isEqualTo("dup.user");
        assertThat(json.path("failures").get(0).path("reason").asText()).isEqualTo("Email already exists.");

        HttpResponse<String> rows = api("GET",
                "/accounts/v2/bulk-users?documentId=" + documentId + "&status=FAILED", operatorToken, null);
        assertThat(rows.statusCode()).as(rows.body()).isEqualTo(200);
        assertThat(JSON.readTree(rows.body()).path("totalElements").asInt()).isEqualTo(1);

        // upload: one good row, then a duplicate, unknown role, privileged role and formula
        String csv = "userName,emailId,roles\n"
                + "new.user,new.user@acme.invalid,\n"
                + "NEW.user,other@acme.invalid,\n"
                + "acme-user,someone@acme.invalid,\n"
                + "r.one,r1@acme.invalid,no-such-role\n"
                + "r.two,r2@acme.invalid,awgment-account-admin\n"
                + "=cmd,f@acme.invalid,\n";
        HttpResponse<String> uploaded = upload(operatorToken, "users.csv", csv);
        assertThat(uploaded.statusCode()).as(uploaded.body()).isEqualTo(202);
        JsonNode result = JSON.readTree(uploaded.body());
        assertThat(result.path("created").asInt()).as(uploaded.body()).isEqualTo(1);
        assertThat(result.path("failed").asInt()).isEqualTo(5);
        assertThat(upload(memberToken, "users.csv", csv).statusCode()).isEqualTo(403);
        assertErrorCode(upload(operatorToken, "../users.csv", csv), 400, "INVALID_CSV_UPLOAD");
        assertErrorCode(upload(operatorToken, "big.csv", "userName,emailId\n" + "a".repeat(5 * 1024 * 1024 + 10)),
                413, "PAYLOAD_TOO_LARGE");
        String list = "/accounts/v2/bulk-users?documentId=" + documentId;
        for (String bad : List.of("&page=-1", "&size=0", "&size=201", "&status=NOPE")) {
            assertThat(api("GET", list + bad, operatorToken, null).statusCode()).as(bad).isEqualTo(400);
        }
        otherTenantCannotTouchAnUpload(platformToken, documentId,
                JSON.readTree(rows.body()).path("content").get(0).path("id").asText());

        String rowId = result.path("failures").get(0).path("id").asText();
        assertThat(api("DELETE", "/accounts/v2/bulk-users/" + rowId, memberToken, null).statusCode()).isEqualTo(403);
        assertThat(api("DELETE", "/accounts/v2/bulk-users/" + rowId, operatorToken, null).statusCode())
                .isEqualTo(204);
        assertThat(api("DELETE", "/accounts/v2/bulk-users/" + rowId, operatorToken, null).statusCode())
                .isEqualTo(404);

        assertThat(api("GET", statusPath, memberToken, null).statusCode()).isEqualTo(403);
        assertThat(api("GET", statusPath, null, null).statusCode()).isEqualTo(401);
        assertErrorCode(api("GET", "/accounts/v2/bulk-users/1/status", operatorToken, null),
                404, "RESOURCE_NOT_FOUND");

        crashedWorkerRowsAreRecoveredWithoutDuplicates(operatorToken);
        deletingTheOnlyFailedRowCompletesTheUpload(operatorToken);
        singleUserGroupsAndUniqueMobile(operatorToken);
        // last, because it ends by disabling the operator
        workerCreatesUsersAndRetryHandlesFailures(operatorToken, memberToken);
    }

    private void otherTenantCannotTouchAnUpload(String platformToken, long documentId, String rowId)
            throws Exception {
        assertThat(api("POST", "/accounts/v2/tenants", platformToken,
                "{\"tenantId\":\"beta\",\"displayName\":\"Beta\"}").statusCode()).isEqualTo(201);
        var realm = KEYCLOAK.getKeycloakAdminClient().realm("beta");
        String sub = realm.users().searchByUsername("beta-operator", true).getFirst().getId();
        seedUser("beta", sub, "beta-operator", List.of("awgment-account-all"));
        String beta = token("beta", Map.of("grant_type", "password", "client_id", "awgment-web",
                "client_secret", "awgment-web-dev-secret", "username", "beta-operator", "password", "OperatorDev!"));
        String base = "/accounts/v2/bulk-users";
        assertErrorCode(api("GET", base + "/" + documentId + "/status", beta, null), 404, "RESOURCE_NOT_FOUND");
        assertErrorCode(api("GET", base + "?documentId=" + documentId, beta, null), 404, "RESOURCE_NOT_FOUND");
        assertErrorCode(api("POST", base + "/" + documentId + "/retry-failed", beta, null),
                404, "RESOURCE_NOT_FOUND");
        assertErrorCode(api("DELETE", base + "/" + rowId, beta, null), 404, "RESOURCE_NOT_FOUND");
        // an upload by one tenant is created in that tenant only
        String own = JSON.readTree(upload(beta, "beta.csv", "userName,emailId\nb.one,b.one@beta.invalid\n").body())
                .path("documentId").asText();
        String acme = userToken("acme-operator", "OperatorDev!");
        assertErrorCode(api("GET", base + "/" + own + "/status", acme, null), 404, "RESOURCE_NOT_FOUND");
    }

    private void deletingTheOnlyFailedRowCompletesTheUpload(String operatorToken) throws Exception {
        JsonNode uploaded = JSON.readTree(upload(operatorToken, "onebad.csv",
                "userName,emailId\nd.ok,d.ok@acme.invalid\n=bad,d.bad@acme.invalid\n").body());
        String id = uploaded.path("documentId").asText();
        worker.processTenant("acme");
        assertThat(batchStatus(operatorToken, id).path("status").asText()).isEqualTo("COMPLETED_WITH_ERRORS");
        assertErrorCode(api("POST", "/accounts/v2/bulk-users/" + id + "/retry-failed", operatorToken, null),
                409, "INVALID_STATE_TRANSITION");
        assertThat(api("GET", "/accounts/v2/bulk-users?documentId=" + id, operatorToken, null).body())
                .doesNotContain("_parseError");
        assertThat(api("DELETE", "/accounts/v2/bulk-users/" + uploaded.path("failures").get(0).path("id").asText(),
                operatorToken, null).statusCode()).isEqualTo(204);
        JsonNode after = batchStatus(operatorToken, id);
        assertThat(after.path("status").asText()).as(after.toString()).isEqualTo("COMPLETED");
        assertThat(after.path("totalRows").asInt()).isEqualTo(1);
    }

    private void singleUserGroupsAndUniqueMobile(String operatorToken) throws Exception {
        HttpResponse<String> group = api("POST", "/accounts/v2/groups", operatorToken, "{\"name\":\"solo-team\"}");
        String groupId = JSON.readTree(group.body()).path("id").asText();
        for (int i = 0; i < 30 && !"SYNCED".equals(JSON.readTree(api("GET", "/accounts/v2/groups/" + groupId,
                operatorToken, null).body()).path("syncStatus").asText()); i++) {
            api("POST", "/accounts/v2/groups/sync", operatorToken, null);
            Thread.sleep(500);
        }
        HttpResponse<String> first = api("POST", "/accounts/v2/users", operatorToken,
                "{\"userName\":\"s.one\",\"emailId\":\"s.one@acme.invalid\",\"mobileNumber\":\"+44 20-1234 5678\","
                        + "\"groups\":[\"" + groupId + "\"]}");
        assertThat(first.statusCode()).as(first.body()).isEqualTo(201);
        assertThat(JSON.readTree(first.body()).path("desiredGroups")).hasSize(1);
        assertErrorCode(api("POST", "/accounts/v2/users", operatorToken,
                "{\"userName\":\"s.two\",\"emailId\":\"s.two@acme.invalid\",\"mobileNumber\":\"+442012345678\"}"),
                409, "DUPLICATE_RESOURCE");
        HttpResponse<String> second = api("POST", "/accounts/v2/users", operatorToken,
                "{\"userName\":\"s.two\",\"emailId\":\"s.two@acme.invalid\"}");
        assertThat(second.statusCode()).as(second.body()).isEqualTo(201);
        long secondId = JSON.readTree(second.body()).path("id").asLong();
        long version = JSON.readTree(second.body()).path("version").asLong();
        assertErrorCode(api("PUT", "/accounts/v2/users/" + secondId, operatorToken,
                "{\"mobileNumber\":\"+44 (20) 1234.5678\",\"version\":" + version + "}"), 409, "DUPLICATE_RESOURCE");

        // the database itself refuses a duplicate, so two simultaneous requests cannot both win
        org.assertj.core.api.Assertions.assertThatThrownBy(() -> jdbc.update(
                        "UPDATE tenant_acme.tp_user SET mobile_number = '+442012345678' WHERE id = ?", secondId))
                .hasMessageContaining("mobile number already in use");
    }

    private void crashedWorkerRowsAreRecoveredWithoutDuplicates(String operatorToken) throws Exception {
        String id = JSON.readTree(upload(operatorToken, "crash.csv",
                "userName,emailId\nc.one,c.one@acme.invalid\n").body()).path("documentId").asText();
        long documentId = Long.parseLong(id);

        TenantContext.setTenantId("acme");
        BulkUserEntity crashed = rowWriter.claim(documentId).getFirst();
        assertThat(rowWriter.claim(documentId)).as("a live lease is not taken over").isEmpty();
        expireLease(documentId);
        BulkUserEntity reclaimed = rowWriter.claim(documentId).getFirst();
        CreateUserRequest request = new CreateUserRequest("c.one", "c.one@acme.invalid", null, null, null, null,
                null, null, null, IdentitySource.EXTERNAL_IDP, "any", List.of(), List.of());

        assertThat(rowWriter.provision(crashed, request, "test")).as("stale worker creates nothing").isNull();
        assertThat(userRepository.findByProvisioningKey(reclaimed.getProvisioningKey())).isEmpty();
        assertThat(rowWriter.provision(reclaimed, request, "test")).isNotNull();
        Long userId = userRepository.findByProvisioningKey(reclaimed.getProvisioningKey()).orElseThrow().getId();

        TenantContext.clear();

        // replaying a row whose user already exists recovers the id instead of reporting a duplicate
        jdbc.update("UPDATE tenant_acme.tp_bulk_user SET status = 'CREATED', created_user_id = NULL "
                + "WHERE document_id = ?", documentId);
        worker.processTenant("acme");
        TenantContext.setTenantId("acme");
        BulkUserEntity replayed = bulkUserRepository.findById(reclaimed.getId()).orElseThrow();
        assertThat(replayed.getStatus()).as(replayed.getErrorMessage()).isEqualTo(BulkRowStatus.COMPLETED);
        assertThat(replayed.getCreatedUserId()).isEqualTo(userId);
        TenantContext.clear();

        // the real worker picks up rows left IN_PROGRESS by a dead one
        String orphaned = JSON.readTree(upload(operatorToken, "orphan.csv",
                "userName,emailId\nc.two,c.two@acme.invalid\n").body()).path("documentId").asText();
        TenantContext.setTenantId("acme");
        rowWriter.claim(Long.parseLong(orphaned));
        expireLease(Long.parseLong(orphaned));
        TenantContext.clear();
        worker.processTenant("acme");
        assertThat(batchStatus(operatorToken, orphaned).path("status").asText()).isEqualTo("COMPLETED");
        assertThat(KEYCLOAK.getKeycloakAdminClient().realm("acme").users().searchByUsername("c.two", true))
                .hasSize(1);
    }

    private void expireLease(long documentId) {
        jdbc.update("UPDATE tenant_acme.tp_bulk_user SET locked_at = now() - interval '1 hour' "
                + "WHERE document_id = ? AND status = 'IN_PROGRESS'", documentId);
    }

    private void workerCreatesUsersAndRetryHandlesFailures(String operatorToken, String memberToken)
            throws Exception {
        var realm = KEYCLOAK.getKeycloakAdminClient().realm("acme");
        var viewer = new org.keycloak.representations.idm.RoleRepresentation();
        viewer.setName("bulk-viewer");
        realm.roles().create(viewer);
        HttpResponse<String> group = api("POST", "/accounts/v2/groups", operatorToken, "{\"name\":\"bulk-team\"}");
        assertThat(group.statusCode()).as(group.body()).isEqualTo(201);
        String groupId = JSON.readTree(group.body()).path("id").asText();
        for (int i = 0; i < 30; i++) {
            if ("SYNCED".equals(JSON.readTree(api("GET", "/accounts/v2/groups/" + groupId, operatorToken, null)
                    .body()).path("syncStatus").asText())) {
                break;
            }
            api("POST", "/accounts/v2/groups/sync", operatorToken, null);
            Thread.sleep(500);
        }

        StringBuilder csv = new StringBuilder("userName,emailId,firstName,roles,groups\n"
                + "w.full,w.full@acme.invalid,Full,bulk-viewer,bulk-team\n"
                + "w.late,w.late@acme.invalid,Late,,\n");
        for (int i = 0; i < 118; i++) {
            csv.append("w.many").append(i).append(",w.many").append(i).append("@acme.invalid,M,,\n");
        }
        JsonNode uploaded = JSON.readTree(upload(operatorToken, "worker.csv", csv.toString()).body());
        assertThat(uploaded.path("created").asInt()).as(uploaded.toString()).isEqualTo(120);
        String id = uploaded.path("documentId").asText();

        // someone creates the same account directly in Keycloak between upload and processing
        var late = new org.keycloak.representations.idm.UserRepresentation();
        late.setUsername("w.late");
        late.setEmail("w.late@acme.invalid");
        realm.users().create(late).close();

        worker.processTenant("acme");
        assertThat(batchStatus(operatorToken, id).path("status").asText()).isEqualTo("IN_PROGRESS");
        worker.processTenant("acme");
        JsonNode done = batchStatus(operatorToken, id);
        assertThat(done.path("completed").asInt()).as(done.toString()).isEqualTo(119);
        assertThat(done.path("failed").asInt()).isEqualTo(1);
        assertThat(done.path("status").asText()).isEqualTo("COMPLETED_WITH_ERRORS");
        assertThat(done.path("failures").get(0).path("reason").asText()).contains("already exists in Keycloak");

        var full = realm.users().searchByUsername("w.full", true).getFirst();
        var resource = realm.users().get(full.getId());
        assertThat(resource.roles().realmLevel().listAll()).extracting(r -> r.getName())
                .contains("bulk-viewer", "default-roles-acme");
        assertThat(resource.groups()).extracting(g -> g.getName()).containsExactly("bulk-team");
        assertThat(full.getAttributes()).containsKeys("userId", "awgment_status");
        assertThat(full.isEnabled()).isTrue();
        TenantContext.setTenantId("acme");
        assertThat(userRepository.findByKeycloakSub(full.getId())).get()
                .extracting(UserEntity::getSyncStatus).isEqualTo(SyncStatus.SYNCED);
        TenantContext.clear();

        // retry: forbidden for a member; succeeds once the conflicting account is gone
        String retryPath = "/accounts/v2/bulk-users/" + id + "/retry-failed";
        assertThat(api("POST", retryPath, memberToken, null).statusCode()).isEqualTo(403);
        realm.users().delete(realm.users().searchByUsername("w.late", true).getFirst().getId()).close();
        assertThat(api("POST", retryPath, operatorToken, null).statusCode()).isEqualTo(202);
        worker.processTenant("acme");
        assertThat(batchStatus(operatorToken, id).path("status").asText()).isEqualTo("COMPLETED");
        assertErrorCode(api("POST", retryPath, operatorToken, null), 409, "INVALID_STATE_TRANSITION");
        assertErrorCode(api("POST", "/accounts/v2/bulk-users/1/retry-failed", operatorToken, null),
                404, "RESOURCE_NOT_FOUND");
        String completedRow = JSON.readTree(api("GET", "/accounts/v2/bulk-users?documentId=" + id, operatorToken,
                null).body()).path("content").get(0).path("id").asText();
        assertErrorCode(api("DELETE", "/accounts/v2/bulk-users/" + completedRow, operatorToken, null),
                409, "INVALID_STATE_TRANSITION");

        // mobile numbers: stored, and duplicates caught within the file and against existing users
        JsonNode phones = JSON.readTree(upload(operatorToken, "phones.csv", "userName,emailId,mobileNumber\n"
                + "m.one,m.one@acme.invalid,+91 98765-43210\n"
                + "m.two,m.two@acme.invalid,+919876543210\n"
                + "m.bad,m.bad@acme.invalid,12ab\n").body());
        assertThat(phones.path("created").asInt()).as(phones.toString()).isEqualTo(1);
        assertThat(phones.path("failures").get(0).path("reason").asText()).contains("Duplicate mobileNumber");
        worker.processTenant("acme");
        JsonNode again = JSON.readTree(upload(operatorToken, "phones2.csv", "userName,emailId,mobileNumber\n"
                + "m.three,m.three@acme.invalid,+91 (98765) 43210\n").body());
        assertThat(again.path("failures").get(0).path("reason").asText()).contains("mobileNumber already exists");

        // external IdP rows are saved without a Keycloak account; untrusted aliases are rejected
        TenantContext.setTenantId("acme");
        TrustedIdpEntity idp = new TrustedIdpEntity();
        idp.setId(idGenerator.nextId().longValue());
        idp.setIdpAlias("entra-bulk");
        idp.setExternalTenantId("tenant-x");
        idp.setEnabled(true);
        trustedIdpRepository.saveAndFlush(idp);
        TenantContext.clear();
        JsonNode sso = JSON.readTree(upload(operatorToken, "sso.csv", "userName,emailId,identitySource,idpAlias\n"
                + "sso.ok,sso.ok@acme.invalid,EXTERNAL_IDP,entra-bulk\n"
                + "sso.bad,sso.bad@acme.invalid,EXTERNAL_IDP,nope\n").body());
        assertThat(sso.path("created").asInt()).as(sso.toString()).isEqualTo(1);
        worker.processTenant("acme");
        assertThat(batchStatus(operatorToken, sso.path("documentId").asText()).path("completed").asInt())
                .isEqualTo(1);
        assertThat(realm.users().searchByUsername("sso.ok", true)).isEmpty();

        // the operator's Keycloak role is revoked while their account stays active
        JsonNode demoted = JSON.readTree(upload(operatorToken, "demoted.csv",
                "userName,emailId\nw.demoted,w.demoted@acme.invalid\n").body());
        var operatorKc = realm.users().get(realm.users().searchByUsername("acme-operator", true).getFirst().getId());
        var disabled = operatorKc.toRepresentation();
        disabled.setEnabled(false);
        operatorKc.update(disabled);
        worker.processTenant("acme");
        assertThat(batchStatus(operatorToken, demoted.path("documentId").asText()).path("status").asText())
                .isEqualTo("CANCELLED_AUTH_REVOKED");
        assertThat(realm.users().searchByUsername("w.demoted", true)).isEmpty();
        disabled.setEnabled(true);
        operatorKc.update(disabled);

        // operator loses their role between upload and processing: nothing more is created
        JsonNode revoked = JSON.readTree(upload(operatorToken, "revoked.csv",
                "userName,emailId\nw.never,w.never@acme.invalid\n").body());
        var operator = realm.users().get(realm.users().searchByUsername("acme-operator", true).getFirst().getId());
        TenantContext.setTenantId("acme");
        UserEntity operatorRow = userRepository.findByKeycloakSub(operator.toRepresentation().getId()).orElseThrow();
        operatorRow.setStatus(UserStatus.DISABLED);
        userRepository.saveAndFlush(operatorRow);
        TenantContext.clear();
        worker.processTenant("acme");
        TenantContext.setTenantId("acme");
        assertThat(batchRepository.findById(revoked.path("documentId").asLong())).get()
                .extracting(BulkBatchEntity::getStatus).isEqualTo(BulkBatchStatus.CANCELLED_AUTH_REVOKED);
        TenantContext.clear();
        assertThat(realm.users().searchByUsername("w.never", true)).isEmpty();
    }

    private JsonNode batchStatus(String bearer, String documentId) throws Exception {
        return JSON.readTree(api("GET", "/accounts/v2/bulk-users/" + documentId + "/status", bearer, null).body());
    }

    private HttpResponse<String> upload(String bearer, String fileName, String csv) throws Exception {
        String body = "--XX\r\nContent-Disposition: form-data; name=\"file\"; filename=\"" + fileName
                + "\"\r\nContent-Type: text/csv\r\n\r\n" + csv + "\r\n--XX--\r\n";
        return HTTP.send(HttpRequest.newBuilder()
                .uri(URI.create("http://localhost:" + port + "/accounts/v2/bulk-users/upload"))
                .header("Authorization", "Bearer " + bearer)
                .header("Content-Type", "multipart/form-data; boundary=XX")
                .POST(HttpRequest.BodyPublishers.ofString(body)).build(),
                HttpResponse.BodyHandlers.ofString());
    }

    private void seedRow(long documentId, int rowNumber, String userName, BulkRowStatus status, String error) {
        BulkUserEntity row = new BulkUserEntity();
        row.setId(idGenerator.nextId().longValue());
        row.setDocumentId(documentId);
        row.setRowNumber(rowNumber);
        row.setProvisioningKey("bulk:" + documentId + ":" + rowNumber);
        row.setIdentitySource(IdentitySource.KEYCLOAK_LOCAL);
        row.setUserData(Map.of("userName", userName));
        row.setStatus(status);
        row.setErrorMessage(error);
        bulkUserRepository.saveAndFlush(row);
    }

    private void seedUser(String sub, String userName, List<String> roles) {
        seedUser("acme", sub, userName, roles);
    }

    private void seedUser(String tenant, String sub, String userName, List<String> roles) {
        TenantContext.setTenantId(tenant);
        try {
            UserEntity e = new UserEntity();
            e.setId(idGenerator.nextId().longValue());
            e.setKeycloakSub(sub);
            e.setUserName(userName);
            e.setEmailId(userName + "@" + tenant + ".invalid");
            e.setFirstName("Seeded");
            e.setLastName("User");
            e.setIdentitySource(IdentitySource.KEYCLOAK_LOCAL);
            e.setProvisioningMode(ProvisioningMode.DIRECT_OPERATOR);
            e.setStatus(UserStatus.ACTIVE);
            e.setDesiredRoles(roles);
            e.setSyncVersion(1L);
            e.setSyncedVersion(1L);
            e.setSyncStatus(SyncStatus.SYNCED);
            userRepository.saveAndFlush(e);
        } finally {
            TenantContext.clear();
        }
    }

    private static void assertErrorCode(HttpResponse<String> response, int status, String code) throws Exception {
        assertThat(response.statusCode()).as(response.body()).isEqualTo(status);
        assertThat(JSON.readTree(response.body()).path("errorCode").asText()).isEqualTo(code);
    }

    private String userToken(String username, String password) throws Exception {
        return token("acme", Map.of("grant_type", "password", "client_id", "awgment-web",
                "client_secret", "awgment-web-dev-secret", "username", username, "password", password));
    }

    private String token(String realm, Map<String, String> form) throws Exception {
        StringBuilder body = new StringBuilder();
        for (Map.Entry<String, String> e : form.entrySet()) {
            if (!body.isEmpty()) {
                body.append('&');
            }
            body.append(URLEncoder.encode(e.getKey(), StandardCharsets.UTF_8)).append('=')
                    .append(URLEncoder.encode(e.getValue(), StandardCharsets.UTF_8));
        }
        HttpResponse<String> resp = HTTP.send(HttpRequest.newBuilder()
                .uri(URI.create(KEYCLOAK.getAuthServerUrl() + "/realms/" + realm + "/protocol/openid-connect/token"))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(body.toString())).build(),
                HttpResponse.BodyHandlers.ofString());
        assertThat(resp.statusCode()).as("token request to %s failed: %s", realm, resp.body()).isEqualTo(200);
        return JSON.readTree(resp.body()).path("access_token").asText();
    }

    private HttpResponse<String> api(String method, String path, String bearer, String body) throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder().uri(URI.create("http://localhost:" + port + path))
                .header("Accept", "application/json");
        if (bearer != null) {
            b.header("Authorization", "Bearer " + bearer);
        }
        if (body != null) {
            b.header("Content-Type", "application/json").method(method, HttpRequest.BodyPublishers.ofString(body));
        } else {
            b.method(method, HttpRequest.BodyPublishers.noBody());
        }
        return HTTP.send(b.build(), HttpResponse.BodyHandlers.ofString());
    }
}
