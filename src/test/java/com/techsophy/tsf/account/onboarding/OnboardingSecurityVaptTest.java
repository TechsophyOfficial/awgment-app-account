package com.techsophy.tsf.account.onboarding;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.techsophy.idgenerator.IdGeneratorImpl;
import com.techsophy.tsf.account.audit.SecurityAuditLogRepository;
import com.techsophy.tsf.account.idp.DomainAllowlistEntity;
import com.techsophy.tsf.account.idp.DomainAllowlistRepository;
import com.techsophy.tsf.account.idp.TrustedIdpEntity;
import com.techsophy.tsf.account.idp.TrustedIdpRepository;
import com.techsophy.tsf.account.keycloak.KeycloakUserSyncClient;
import com.techsophy.tsf.account.keycloak.ReconcileResult;
import com.techsophy.tsf.account.keycloak.UserReconcilePayload;
import com.techsophy.tsf.account.multitenancy.TenantContext;
import com.techsophy.tsf.account.outbox.KeycloakOutboxRepository;
import com.techsophy.tsf.account.outbox.OutboxService;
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
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtValidationException;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.transaction.support.TransactionSynchronizationManager;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Full Spring Security filter-chain OWASP API Security Top 10 (2023) VAPT suite for
 * UC-AUTH-02 (Dedicated JIT Onboarding) & UC-AUTH-03 (Fail-Closed Approval Gatekeeper Filter).
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class OnboardingSecurityVaptTest {

    private static final String ACME_ISS = "http://localhost:8080/realms/acme";
    private static final ObjectMapper OBJECT_MAPPER = new ObjectMapper();

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private TenantAuthenticationManagerResolver authResolver;

    @Autowired
    private TenantLookupService tenantLookupService;

    @Autowired
    private TenantRepository tenantRepository;

    @Autowired
    private TrustedIdpRepository trustedIdpRepository;

    @Autowired
    private DomainAllowlistRepository domainAllowlistRepository;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private KeycloakOutboxRepository outboxRepository;

    @Autowired
    private OutboxService outboxService;

    @Autowired
    private SecurityAuditLogRepository auditLogRepository;

    @Autowired
    private IdGeneratorImpl idGenerator;

    @MockBean
    private JwtDecoderFactory jwtDecoderFactory;

    @MockBean
    private KeycloakUserSyncClient keycloakUserSyncClient;

    private final AtomicReference<Boolean> empTxActiveDuringKcIo = new AtomicReference<>();
    private TestJwtFactory jwtFactory;

    @BeforeEach
    void setUp() {
        authResolver.evictAll();
        tenantLookupService.evictAll();
        auditLogRepository.deleteAll();
        outboxRepository.deleteAll();
        userRepository.deleteAll();
        domainAllowlistRepository.deleteAll();
        trustedIdpRepository.deleteAll();
        tenantRepository.deleteAll();
        TenantContext.clear();
        empTxActiveDuringKcIo.set(null);

        // Stub Keycloak sync once before any async outbox dispatch can race with Mockito stubbing.
        when(keycloakUserSyncClient.reconcileUser(anyString(), any(UserReconcilePayload.class))).thenAnswer(inv -> {
            UserReconcilePayload payload = inv.getArgument(1);
            if ("emp-sub-1".equals(payload.keycloakSub())) {
                empTxActiveDuringKcIo.set(TransactionSynchronizationManager.isActualTransactionActive());
            }
            String sub = payload.keycloakSub() != null ? payload.keycloakSub() : "kc-" + payload.userId();
            return new ReconcileResult(sub, false);
        });

        TenantEntity acme = new TenantEntity();
        acme.setId(100L);
        acme.setTenantId("acme");
        acme.setSchemaName("tenant_acme");
        acme.setDisplayName("Acme");
        acme.setStatus(TenantStatus.ACTIVE);
        tenantRepository.saveAndFlush(acme);

        TrustedIdpEntity entra = new TrustedIdpEntity();
        entra.setId(200L);
        entra.setIdpAlias("entra-acme");
        entra.setExternalTenantId("tid-acme-1");
        entra.setTenantClaimName("idp_tenant_id");
        entra.setEnabled(true);
        trustedIdpRepository.saveAndFlush(entra);

        DomainAllowlistEntity allowlist = new DomainAllowlistEntity();
        allowlist.setId(300L);
        allowlist.setDomainName("acme.invalid");
        allowlist.setIdpAlias("entra-acme");
        allowlist.setAutoApprove(true);
        allowlist.setDefaultRoles(List.of("awgment-user", "viewer"));
        domainAllowlistRepository.saveAndFlush(allowlist);

        jwtFactory = new TestJwtFactory();
        when(jwtDecoderFactory.create(ACME_ISS, "awgment-account"))
                .thenReturn(withAudValidator(jwtFactory.decoder(), ACME_ISS));
    }

    @AfterEach
    void tearDown() {
        try {
            outboxService.dispatchPendingBatch("acme", 1);
        } catch (RuntimeException ignored) {
            // Drain any in-flight async dispatch before wiping tables / resetting mocks.
        }
        TenantContext.clear();
        authResolver.evictAll();
        tenantLookupService.evictAll();
        auditLogRepository.deleteAll();
        outboxRepository.deleteAll();
        userRepository.deleteAll();
        domainAllowlistRepository.deleteAll();
        trustedIdpRepository.deleteAll();
        tenantRepository.deleteAll();
    }

    @Test
    void api2_api5_serviceAccountRejectionSpoofGuardAndPathNormalizationBypassAttempts() throws Exception {
        // 1. Real service account cannot onboard as human -> 400 VALIDATION_FAILED
        String realSvcToken = jwtFactory.mintToken(TestJwtFactory.TokenSpec.serviceAccount(
                "acme", "awgment-service-client", List.of("awgment-account-read")));
        mockMvc.perform(post("/accounts/v2/onboarding/session")
                        .header("Authorization", "Bearer " + realSvcToken))
                .andExpect(status().isBadRequest())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
                .andExpect(jsonPath("$.errorCode").value("VALIDATION_FAILED"));

        // 2. Spoofed preferred_username="service-account-*" human is blocked by Gatekeeper on /users/me & /users,
        //    and if onboarded, never gets a "service-account*" username
        String spoofToken = jwtFactory.mintToken(new TestJwtFactory.TokenSpec(
                ACME_ISS, "spoof-human-sub", List.of("awgment-account"),
                "awgment-web", "service-account-awgment-service-client",
                "spoof" + "@" + "external.invalid", true, null, null, "ACTIVE",
                null, null, Map.of("awgment-account", Map.of("roles", List.of("awgment-account-read"))),
                List.of(), 300
        ));
        mockMvc.perform(get("/accounts/v2/users/me")
                        .header("Authorization", "Bearer " + spoofToken))
                .andExpect(status().isForbidden())
                .andExpect(header().string("X-Content-Type-Options", "nosniff"))
                .andExpect(jsonPath("$.errorCode").value("ACCESS_PENDING_APPROVAL"));

        mockMvc.perform(get("/accounts/v2/users")
                        .header("Authorization", "Bearer " + spoofToken))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.errorCode").value("ACCESS_PENDING_APPROVAL"));

        // 3. GET /onboarding/session & /onboarding/session/extra never bypass gatekeeper
        mockMvc.perform(get("/accounts/v2/onboarding/session")
                        .header("Authorization", "Bearer " + spoofToken))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.errorCode").value("ACCESS_PENDING_APPROVAL"));

        mockMvc.perform(post("/accounts/v2/onboarding/session/extra")
                        .header("Authorization", "Bearer " + spoofToken))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.errorCode").value("ACCESS_PENDING_APPROVAL"));

        // 4. Local onboarding stages PENDING_APPROVAL and never preserves "service-account*" username
        mockMvc.perform(post("/accounts/v2/onboarding/session")
                        .header("Authorization", "Bearer " + spoofToken))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.errorCode").value("ACCESS_PENDING_APPROVAL"));

        UserEntity staged = userRepository.findByKeycloakSub("spoof-human-sub").orElseThrow();
        assertThat(staged.getUserName()).doesNotStartWith("service-account");
        assertThat(staged.getStatus()).isEqualTo(UserStatus.PENDING_APPROVAL);
    }

    @Test
    void api6_api7_squattingIsolationTrustRevocationMethodSwitchingAndConcurrentOnboardingReplay()
            throws Exception {
        // 1. Unverified PENDING_APPROVAL squatter for employee email does NOT block verified external employee
        String targetEmail = "real.employee" + "@" + "acme.invalid";
        String squatterToken = jwtFactory.mintToken(new TestJwtFactory.TokenSpec(
                ACME_ISS, "squatter-sub", List.of("awgment-account"),
                "awgment-web", "squatter",
                targetEmail, false, null, null, null,
                null, null, Map.of(), List.of(), 300
        ));
        mockMvc.perform(post("/accounts/v2/onboarding/session")
                        .header("Authorization", "Bearer " + squatterToken))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.errorCode").value("ACCESS_PENDING_APPROVAL"));

        // 2. Mismatched external_tenant_id quarantined to PENDING_APPROVAL even when email_verified=true
        String wrongTidToken = jwtFactory.mintToken(new TestJwtFactory.TokenSpec(
                ACME_ISS, "wrong-tid-sub", List.of("awgment-account"),
                "awgment-web", "wrong.tid",
                "outsider" + "@" + "acme.invalid", true, "entra-acme", "tid-wrong-org", null,
                null, null, Map.of(), List.of(), 300
        ));
        mockMvc.perform(post("/accounts/v2/onboarding/session")
                        .header("Authorization", "Bearer " + wrongTidToken))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.errorCode").value("ACCESS_PENDING_APPROVAL"));
        assertThat(userRepository.findByKeycloakSub("wrong-tid-sub").orElseThrow().isIdpVerifiedAtStaging())
                .isFalse();

        // 3. Verified external employee auto-approves concurrently (no 500s, KC I/O strictly outside TX)
        String employeeToken = jwtFactory.mintToken(new TestJwtFactory.TokenSpec(
                ACME_ISS, "emp-sub-1", List.of("awgment-account"),
                "awgment-web", "real.employee",
                targetEmail, true, "entra-acme", "tid-acme-1", null,
                null, null, Map.of(), List.of(), 300
        ));

        ExecutorService pool = Executors.newFixedThreadPool(4);
        try {
            CountDownLatch ready = new CountDownLatch(4);
            CountDownLatch go = new CountDownLatch(1);
            List<Callable<MvcResult>> tasks = new ArrayList<>();
            for (int i = 0; i < 4; i++) {
                tasks.add(() -> {
                    ready.countDown();
                    assertThat(go.await(5, TimeUnit.SECONDS)).isTrue();
                    return mockMvc.perform(post("/accounts/v2/onboarding/session")
                                    .header("Authorization", "Bearer " + employeeToken))
                            .andReturn();
                });
            }
            List<Future<MvcResult>> futures = new ArrayList<>();
            for (Callable<MvcResult> t : tasks) {
                futures.add(pool.submit(t));
            }
            assertThat(ready.await(5, TimeUnit.SECONDS)).isTrue();
            go.countDown();
            for (Future<MvcResult> f : futures) {
                MvcResult res = f.get(15, TimeUnit.SECONDS);
                assertThat(res.getResponse().getStatus()).isIn(200, 202);
                JsonNode json = OBJECT_MAPPER.readTree(res.getResponse().getContentAsString());
                assertThat(json.path("status").asText()).isEqualTo("ACTIVE");
            }
        } finally {
            pool.shutdownNow();
        }
        assertThat(empTxActiveDuringKcIo.get()).isFalse();
        assertThat(userRepository.findByKeycloakSub("emp-sub-1")).isPresent();

        // 4. Local vs External switching blocked with 403 IDENTITY_SOURCE_MISMATCH
        String employeeLocalToken = jwtFactory.mintToken(new TestJwtFactory.TokenSpec(
                ACME_ISS, "emp-sub-1", List.of("awgment-account"),
                "awgment-web", "real.employee",
                targetEmail, true, null, null, "ACTIVE",
                null, null, Map.of(), List.of(), 300
        ));
        mockMvc.perform(get("/accounts/v2/users/me")
                        .header("Authorization", "Bearer " + employeeLocalToken))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.errorCode").value("IDENTITY_SOURCE_MISMATCH"));

        // 5. Disabling tp_trusted_idp immediately revokes returning user on both /users/me and /onboarding/session
        TrustedIdpEntity idp = trustedIdpRepository.findByIdpAlias("entra-acme").orElseThrow();
        idp.setEnabled(false);
        trustedIdpRepository.saveAndFlush(idp);

        mockMvc.perform(get("/accounts/v2/users/me")
                        .header("Authorization", "Bearer " + employeeToken))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.errorCode").value("IDP_TRUST_REVOKED"));

        mockMvc.perform(post("/accounts/v2/onboarding/session")
                        .header("Authorization", "Bearer " + employeeToken))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.errorCode").value("IDP_TRUST_REVOKED"));

        // 6. Seeded local user switching to external IdP also gets 403 IDENTITY_SOURCE_MISMATCH
        UserEntity localUser = new UserEntity();
        localUser.setId(idGenerator.nextId().longValue());
        localUser.setKeycloakSub("local-sub-1");
        localUser.setUserName("local.one");
        localUser.setEmailId("local.one" + "@" + "acme.invalid");
        localUser.setIdentitySource(IdentitySource.KEYCLOAK_LOCAL);
        localUser.setProvisioningMode(ProvisioningMode.DIRECT_OPERATOR);
        localUser.setStatus(UserStatus.ACTIVE);
        localUser.setSyncStatus(SyncStatus.SYNCED);
        userRepository.saveAndFlush(localUser);

        String switchedToEntra = jwtFactory.mintToken(new TestJwtFactory.TokenSpec(
                ACME_ISS, "local-sub-1", List.of("awgment-account"),
                "awgment-web", "local.one",
                "local.one" + "@" + "acme.invalid", true, "entra-acme", "tid-acme-1", "ACTIVE",
                null, null, Map.of(), List.of(), 300
        ));
        mockMvc.perform(get("/accounts/v2/users/me")
                        .header("Authorization", "Bearer " + switchedToEntra))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.errorCode").value("IDENTITY_SOURCE_MISMATCH"));
    }

    private static JwtDecoder withAudValidator(JwtDecoder baseDecoder, String issuer) {
        DelegatingOAuth2TokenValidator<Jwt> validator = new DelegatingOAuth2TokenValidator<>(
                JwtValidators.createDefaultWithIssuer(issuer),
                new JwtAudienceValidator("awgment-account")
        );
        return token -> {
            Jwt jwt = baseDecoder.decode(token);
            var res = validator.validate(jwt);
            if (res.hasErrors()) {
                throw new JwtValidationException("invalid", res.getErrors());
            }
            return jwt;
        };
    }
}
