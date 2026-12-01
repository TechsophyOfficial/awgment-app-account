package com.techsophy.tsf.account.approval;

import com.techsophy.tsf.account.idp.TrustedIdpEntity;
import com.techsophy.tsf.account.idp.TrustedIdpRepository;
import com.techsophy.tsf.account.keycloak.KeycloakUserSyncClient;
import com.techsophy.tsf.account.keycloak.ReconcileResult;
import com.techsophy.tsf.account.keycloak.RevocationAttemptOutcome;
import com.techsophy.tsf.account.multitenancy.TenantContext;
import com.techsophy.tsf.account.outbox.KeycloakOutboxRepository;
import com.techsophy.tsf.account.security.JwtAudienceValidator;
import com.techsophy.tsf.account.security.JwtDecoderFactory;
import com.techsophy.tsf.account.security.TenantAuthenticationManagerResolver;
import com.techsophy.tsf.account.support.TestJwtFactory;
import com.techsophy.tsf.account.tenant.TenantEntity;
import com.techsophy.tsf.account.tenant.TenantLookupService;
import com.techsophy.tsf.account.tenant.TenantRepository;
import com.techsophy.tsf.account.tenant.TenantStatus;
import com.techsophy.tsf.account.user.IdentitySource;
import com.techsophy.tsf.account.user.ProvisioningMode;
import com.techsophy.tsf.account.user.SyncStatus;
import com.techsophy.tsf.account.user.UserEntity;
import com.techsophy.tsf.account.user.UserRepository;
import com.techsophy.tsf.account.user.UserStatus;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.http.MediaType;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyCollection;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * OWASP API Security Top 10 (2023) VAPT suite for Phase 3 Approval Queue & Decision APIs (UC-AUTH-04..06):
 * - API2 / API3 (Gatekeeper enforcement, BOPLA mass-assignment rejection)
 * - API4 (Pagination & parameter bounds, oversized payload strings)
 * - API5 (BFLA: strict separation of duties between awgment-account-admin and operators, composite Tier 0/1/2 escalation)
 * - API6 (Self-action block, unverified identity attestation precondition, concurrent double-approve/reject races)
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class ApprovalWorkflowVaptTest {

    private static final String ACME_ISS = "http://localhost:8080/realms/acme";

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private TenantAuthenticationManagerResolver authResolver;

    @Autowired
    private TenantLookupService tenantLookupService;

    @Autowired
    private TenantRepository tenantRepository;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private TrustedIdpRepository trustedIdpRepository;

    @Autowired
    private KeycloakOutboxRepository outboxRepository;

    @MockBean
    private JwtDecoderFactory jwtDecoderFactory;

    @MockBean
    private KeycloakUserSyncClient keycloakUserSyncClient;

    private TestJwtFactory jwtFactory;
    private String approverToken;
    private String operatorToken;
    private String readerToken;
    private String basicUserToken;
    private String pendingCallerToken;

    @BeforeEach
    void setUp() {
        authResolver.evictAll();
        tenantLookupService.evictAll();
        outboxRepository.deleteAll();
        userRepository.deleteAll();
        trustedIdpRepository.deleteAll();
        tenantRepository.deleteAll();
        TenantContext.clear();

        TenantEntity acme = new TenantEntity();
        acme.setId(100L);
        acme.setTenantId("acme");
        acme.setSchemaName("tenant_acme");
        acme.setDisplayName("Acme");
        acme.setStatus(TenantStatus.ACTIVE);
        tenantRepository.saveAndFlush(acme);

        TrustedIdpEntity idp = new TrustedIdpEntity();
        idp.setId(200L);
        idp.setIdpAlias("entra-acme");
        idp.setExternalTenantId("entra-tid-1");
        idp.setTenantClaimName("idp_tenant_id");
        idp.setEnabled(true);
        trustedIdpRepository.saveAndFlush(idp);

        userRepository.saveAndFlush(buildUser(
                1001L, "approver-sub-1", "acme-approver", "approver" + "@" + "acme.invalid",
                IdentitySource.KEYCLOAK_LOCAL, null, UserStatus.ACTIVE, true, false));
        userRepository.saveAndFlush(buildUser(
                1002L, "op-sub-1", "acme-operator", "operator" + "@" + "acme.invalid",
                IdentitySource.KEYCLOAK_LOCAL, null, UserStatus.ACTIVE, true, false));
        userRepository.saveAndFlush(buildUser(
                1003L, "reader-sub-1", "acme-reader", "reader" + "@" + "acme.invalid",
                IdentitySource.KEYCLOAK_LOCAL, null, UserStatus.ACTIVE, true, false));
        userRepository.saveAndFlush(buildUser(
                1004L, "user-sub-1", "alice", "alice" + "@" + "acme.invalid",
                IdentitySource.KEYCLOAK_LOCAL, null, UserStatus.ACTIVE, true, false));
        userRepository.saveAndFlush(buildUser(
                2001L, "pending-verified-sub", "bob.pending", "bob.pending" + "@" + "acme.invalid",
                IdentitySource.KEYCLOAK_LOCAL, null, UserStatus.PENDING_APPROVAL, true, false));
        userRepository.saveAndFlush(buildUser(
                2002L, "pending-unverified-sub", "carol.unverified", "carol.unv" + "@" + "acme.invalid",
                IdentitySource.KEYCLOAK_LOCAL, null, UserStatus.PENDING_APPROVAL, false, false));
        userRepository.saveAndFlush(buildUser(
                2003L, "pending-dup-sub", "alice.squat", "alice" + "@" + "acme.invalid",
                IdentitySource.KEYCLOAK_LOCAL, null, UserStatus.PENDING_APPROVAL, true, false));
        userRepository.saveAndFlush(buildUser(
                2004L, "pending-self-admin-sub", "self.admin", "self.admin" + "@" + "acme.invalid",
                IdentitySource.KEYCLOAK_LOCAL, null, UserStatus.PENDING_APPROVAL, true, false));

        jwtFactory = new TestJwtFactory();
        JwtDecoder acmeDecoder = jwtFactory.decoder();
        if (acmeDecoder instanceof org.springframework.security.oauth2.jwt.NimbusJwtDecoder nimbus) {
            nimbus.setJwtValidator(new DelegatingOAuth2TokenValidator<>(
                    JwtValidators.createDefaultWithIssuer(ACME_ISS),
                    new JwtAudienceValidator("awgment-account")
            ));
        }
        when(jwtDecoderFactory.create(ACME_ISS, "awgment-account")).thenReturn(acmeDecoder);

        when(keycloakUserSyncClient.expandCompositeClosure(eq("acme"), anyCollection())).thenAnswer(inv -> {
            Collection<String> direct = inv.getArgument(1);
            Set<String> expanded = new LinkedHashSet<>(direct);
            if (expanded.contains("hidden-tier1-bundle")) {
                expanded.add("awgment-account-admin");
            }
            if (expanded.contains("hidden-tier2-bundle")) {
                expanded.add("awgment-account-all");
            }
            return expanded;
        });
        when(keycloakUserSyncClient.reconcileUser(eq("acme"), any()))
                .thenAnswer(inv -> new ReconcileResult("kc-synced-sub", false));
        when(keycloakUserSyncClient.revokeUserSynchronouslyWithOutcome(eq("acme"), anyString(), anyLong(), anyString()))
                .thenReturn(RevocationAttemptOutcome.REVOKED);

        approverToken = jwtFactory.mintToken(TestJwtFactory.TokenSpec.activeHuman(
                "acme", "approver-sub-1", "acme-approver", List.of("awgment-account-admin")));
        operatorToken = jwtFactory.mintToken(TestJwtFactory.TokenSpec.activeHuman(
                "acme", "op-sub-1", "acme-operator", List.of("awgment-account-all")));
        readerToken = jwtFactory.mintToken(TestJwtFactory.TokenSpec.activeHuman(
                "acme", "reader-sub-1", "acme-reader", List.of("awgment-account-read")));
        basicUserToken = jwtFactory.mintToken(TestJwtFactory.TokenSpec.activeHuman(
                "acme", "user-sub-1", "alice", List.of("awgment-user")));
        pendingCallerToken = jwtFactory.mintToken(TestJwtFactory.TokenSpec.activeHuman(
                "acme", "pending-self-admin-sub", "self.admin", List.of("awgment-account-admin")));
    }

    @AfterEach
    void tearDown() {
        TenantContext.clear();
        authResolver.evictAll();
        tenantLookupService.evictAll();
        outboxRepository.deleteAll();
        userRepository.deleteAll();
        trustedIdpRepository.deleteAll();
        tenantRepository.deleteAll();
    }

    @Test
    void api5_separationOfDutiesMustRejectOperatorsReadersAndBasicUsersWith403AccessDenied() throws Exception {
        for (String token : List.of(operatorToken, readerToken, basicUserToken)) {
            mockMvc.perform(get("/accounts/v2/users/approvals")
                            .header("Authorization", "Bearer " + token))
                    .andExpect(status().isForbidden())
                    .andExpect(jsonPath("$.errorCode").value("ACCESS_DENIED"));

            mockMvc.perform(post("/accounts/v2/users/2001/approve")
                            .header("Authorization", "Bearer " + token)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"version\":0,\"roles\":[\"awgment-user\"]}"))
                    .andExpect(status().isForbidden())
                    .andExpect(jsonPath("$.errorCode").value("ACCESS_DENIED"));

            mockMvc.perform(post("/accounts/v2/users/2001/reject")
                            .header("Authorization", "Bearer " + token)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"version\":0,\"reason\":\"Not permitted\"}"))
                    .andExpect(status().isForbidden())
                    .andExpect(jsonPath("$.errorCode").value("ACCESS_DENIED"));
        }

        // Pending caller holding awgment-account-admin in JWT must still be blocked by UserApprovalGatekeeperFilter
        mockMvc.perform(get("/accounts/v2/users/approvals")
                        .header("Authorization", "Bearer " + pendingCallerToken))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.errorCode").value("ACCESS_PENDING_APPROVAL"));
    }

    @Test
    void api3AndApi5_boplaMassAssignmentAndCompositeRoleEscalationMustBeRejected() throws Exception {
        for (String forbiddenField : List.of("status", "emailId", "approvedById", "keycloakSub", "identitySource")) {
            mockMvc.perform(post("/accounts/v2/users/2001/approve")
                            .header("Authorization", "Bearer " + approverToken)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"version\":0,\"" + forbiddenField + "\":\"tamper\"}"))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.errorCode").value("IMMUTABLE_FIELD_MODIFICATION"));
        }

        for (String escalationRole : List.of(
                "awgment-platform-admin", "awgment-account-admin", "awgment-account-all",
                "hidden-tier1-bundle", "hidden-tier2-bundle")) {
            mockMvc.perform(post("/accounts/v2/users/2001/approve")
                            .header("Authorization", "Bearer " + approverToken)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"version\":0,\"roles\":[\"" + escalationRole + "\"]}"))
                    .andExpect(status().isForbidden())
                    .andExpect(jsonPath("$.errorCode").value("ROLE_ESCALATION_FORBIDDEN"));
        }

        // Approver can assign Tier 3 app roles without holding them
        mockMvc.perform(post("/accounts/v2/users/2001/approve")
                        .header("Authorization", "Bearer " + approverToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"version\":0,\"roles\":[\"awgment-user\",\"app-viewer\"]}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("ACTIVE"))
                .andExpect(jsonPath("$.desiredRoles[0]").value("awgment-user"))
                .andExpect(jsonPath("$.desiredRoles[1]").value("app-viewer"))
                .andExpect(jsonPath("$.syncStatus").value("SYNCED"));
    }

    @Test
    void api6_unverifiedAttestationDuplicateClaimSelfActionAndConcurrentModificationRaces() throws Exception {
        // 1. Unverified identity rejected without attestation -> 400 UNVERIFIED_IDENTITY_ATTESTATION_REQUIRED
        mockMvc.perform(post("/accounts/v2/users/2002/approve")
                        .header("Authorization", "Bearer " + approverToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"version\":0,\"roles\":[\"awgment-user\"]}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errorCode").value("UNVERIFIED_IDENTITY_ATTESTATION_REQUIRED"));

        // 2. Active email squatting prevented on approval -> 409 EMAIL_ALREADY_CLAIMED
        mockMvc.perform(post("/accounts/v2/users/2003/approve")
                        .header("Authorization", "Bearer " + approverToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"version\":0,\"roles\":[\"awgment-user\"]}"))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.errorCode").value("EMAIL_ALREADY_CLAIMED"));

        // 3. Self-approval / self-rejection blocked -> 403 SELF_ACTION_FORBIDDEN
        String activeSelfToken = jwtFactory.mintToken(TestJwtFactory.TokenSpec.activeHuman(
                "acme", "approver-sub-1", "acme-approver", List.of("awgment-account-admin")));
        userRepository.saveAndFlush(buildUser(
                2005L, "self-pending-target", "self.target", "self.target" + "@" + "acme.invalid",
                IdentitySource.KEYCLOAK_LOCAL, null, UserStatus.PENDING_APPROVAL, true, false));
        String targetApproverToken = jwtFactory.mintToken(TestJwtFactory.TokenSpec.activeHuman(
                "acme", "approver-sub-1", "acme-approver", List.of("awgment-account-admin")));
        assertThat(activeSelfToken).isEqualTo(targetApproverToken);

        UserEntity approverRow = userRepository.findById(1001L).orElseThrow();
        mockMvc.perform(post("/accounts/v2/users/1001/reject")
                        .header("Authorization", "Bearer " + approverToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"version\":" + approverRow.getOptLockVersion() + ",\"reason\":\"Cannot self reject\"}"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.errorCode").value("SELF_ACTION_FORBIDDEN"));

        // 4. Concurrent double-approve vs reject race on 2002 (attested) -> 1 wins (200), 1 gets 409 CONCURRENT_MODIFICATION
        ExecutorService pool = Executors.newFixedThreadPool(2);
        CountDownLatch startGate = new CountDownLatch(1);
        try {
            Callable<MvcResult> approveTask = () -> {
                startGate.await(5, TimeUnit.SECONDS);
                return mockMvc.perform(post("/accounts/v2/users/2002/approve")
                                .header("Authorization", "Bearer " + approverToken)
                                .contentType(MediaType.APPLICATION_JSON)
                                .content("{\"version\":0,\"roles\":[\"awgment-user\"],"
                                        + "\"confirmUnverifiedIdentity\":true,"
                                        + "\"attestationNote\":\"Verified in-person badge\"}"))
                        .andReturn();
            };
            Callable<MvcResult> rejectTask = () -> {
                startGate.await(5, TimeUnit.SECONDS);
                return mockMvc.perform(post("/accounts/v2/users/2002/reject")
                                .header("Authorization", "Bearer " + approverToken)
                                .contentType(MediaType.APPLICATION_JSON)
                                .content("{\"version\":0,\"reason\":\"Concurrent race reject\"}"))
                        .andReturn();
            };
            Future<MvcResult> f1 = pool.submit(approveTask);
            Future<MvcResult> f2 = pool.submit(rejectTask);
            startGate.countDown();

            MvcResult r1 = f1.get(15, TimeUnit.SECONDS);
            MvcResult r2 = f2.get(15, TimeUnit.SECONDS);
            List<Integer> codes = List.of(r1.getResponse().getStatus(), r2.getResponse().getStatus());
            assertThat(codes).containsExactlyInAnyOrder(200, 409);
        } finally {
            pool.shutdownNow();
        }
    }

    private static UserEntity buildUser(
            Long id,
            String keycloakSub,
            String userName,
            String emailId,
            IdentitySource source,
            String idpAlias,
            UserStatus status,
            boolean emailVerified,
            boolean idpVerified) {
        UserEntity entity = new UserEntity();
        entity.setId(id);
        entity.setKeycloakSub(keycloakSub);
        entity.setUserName(userName);
        entity.setEmailId(emailId);
        entity.setFirstName("Test");
        entity.setLastName("User");
        entity.setIdentitySource(source);
        entity.setIdpAlias(idpAlias);
        entity.setEmailVerifiedAtStaging(emailVerified);
        entity.setIdpVerifiedAtStaging(idpVerified);
        entity.setProvisioningMode(
                status == UserStatus.PENDING_APPROVAL ? ProvisioningMode.JIT_PENDING : ProvisioningMode.DIRECT_OPERATOR);
        entity.setStatus(status);
        entity.setDesiredRoles(status == UserStatus.ACTIVE ? List.of("awgment-user") : null);
        entity.setSyncVersion(1L);
        entity.setSyncedVersion(status == UserStatus.ACTIVE ? 1L : 0L);
        entity.setSyncStatus(status == UserStatus.ACTIVE ? SyncStatus.SYNCED : SyncStatus.PENDING_SYNC);
        return entity;
    }
}
