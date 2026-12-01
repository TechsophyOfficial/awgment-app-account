package com.techsophy.tsf.account.actionemail;

import com.techsophy.tsf.account.idp.TrustedIdpEntity;
import com.techsophy.tsf.account.idp.TrustedIdpRepository;
import com.techsophy.tsf.account.keycloak.KeycloakUserSyncClient;
import com.techsophy.tsf.account.multitenancy.TenantContext;
import com.techsophy.tsf.account.outbox.KeycloakOutboxRepository;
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
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.util.List;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * OWASP API Security Top 10 (2023) VAPT suite for Phase 4A Action Emails (UC-KC-05..07):
 * - API1 (BOLA/IDOR): cross-tenant rejection, missing target 404
 * - API2 (Broken Auth): unauthenticated 401, service account blocked on change-password, EXTERNAL_IDP 400
 * - API3 (BOPLA): mass-assignment / unknown JSON properties rejected; zero plaintext password exposure
 * - API4 (Resource Consumption): 60s per-user cooldown returning 429 RATE_LIMIT_EXCEEDED + Retry-After
 * - API5 (BFLA): strict RBAC separation, higher-tier target 403 ROLE_ESCALATION_FORBIDDEN, system user 403
 * - API6 (Sensitive Flows): disabled/pending user gatekeeper block & non-ACTIVE admin target 409
 * - API10 (Injection): path parameter SQLi / non-numeric ID rejection
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class ActionEmailSecurityVaptTest {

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
    private KeycloakOutboxRepository outboxRepository;

    @Autowired
    private TrustedIdpRepository trustedIdpRepository;

    @MockBean
    private JwtDecoderFactory jwtDecoderFactory;

    @MockBean
    private KeycloakUserSyncClient keycloakUserSyncClient;

    private TestJwtFactory jwtFactory;
    private String operatorToken;
    private String createUpdateToken;
    private String approverToken;
    private String readerToken;
    private String deleterToken;
    private String localUserToken;
    private String externalUserToken;
    private String disabledUserToken;
    private String serviceToken;
    private String betaToken;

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

        TrustedIdpEntity trustedIdp = new TrustedIdpEntity();
        trustedIdp.setId(4001L);
        trustedIdp.setIdpAlias("entra-acme");
        trustedIdp.setExternalTenantId("acme-entra-tenant-uuid");
        trustedIdp.setTenantClaimName("idp_tenant_id");
        trustedIdp.setEnabled(true);
        trustedIdpRepository.saveAndFlush(trustedIdp);

        userRepository.saveAndFlush(user(1L, null, "system", IdentitySource.KEYCLOAK_LOCAL, UserStatus.ACTIVE, List.of()));
        userRepository.saveAndFlush(user(2001L, "op-sub-1", "acme-operator", IdentitySource.KEYCLOAK_LOCAL, UserStatus.ACTIVE, List.of("awgment-account-all")));
        userRepository.saveAndFlush(user(2002L, "cu-sub-1", "acme-cu", IdentitySource.KEYCLOAK_LOCAL, UserStatus.ACTIVE, List.of("awgment-account-create-or-update")));
        userRepository.saveAndFlush(user(2003L, "approver-sub-1", "acme-approver", IdentitySource.KEYCLOAK_LOCAL, UserStatus.ACTIVE, List.of("awgment-account-admin")));
        userRepository.saveAndFlush(user(2004L, "reader-sub-1", "acme-reader", IdentitySource.KEYCLOAK_LOCAL, UserStatus.ACTIVE, List.of("awgment-account-read")));
        userRepository.saveAndFlush(user(2005L, "deleter-sub-1", "acme-deleter", IdentitySource.KEYCLOAK_LOCAL, UserStatus.ACTIVE, List.of("awgment-account-delete")));
        userRepository.saveAndFlush(user(2006L, "local-user-sub", "alice.local", IdentitySource.KEYCLOAK_LOCAL, UserStatus.ACTIVE, List.of("awgment-user")));
        userRepository.saveAndFlush(user(2007L, "ext-user-sub", "bob.external", IdentitySource.EXTERNAL_IDP, UserStatus.ACTIVE, List.of("awgment-user")));
        userRepository.saveAndFlush(user(2008L, "disabled-user-sub", "carol.disabled", IdentitySource.KEYCLOAK_LOCAL, UserStatus.DISABLED, List.of("awgment-user")));

        jwtFactory = new TestJwtFactory();
        when(jwtDecoderFactory.create(ACME_ISS, "awgment-account")).thenReturn(jwtFactory.decoder());

        operatorToken = jwtFactory.mintToken(TestJwtFactory.TokenSpec.activeHuman(
                "acme", "op-sub-1", "acme-operator", List.of("awgment-account-all")));
        createUpdateToken = jwtFactory.mintToken(TestJwtFactory.TokenSpec.activeHuman(
                "acme", "cu-sub-1", "acme-cu", List.of("awgment-account-create-or-update")));
        approverToken = jwtFactory.mintToken(TestJwtFactory.TokenSpec.activeHuman(
                "acme", "approver-sub-1", "acme-approver", List.of("awgment-account-admin")));
        readerToken = jwtFactory.mintToken(TestJwtFactory.TokenSpec.activeHuman(
                "acme", "reader-sub-1", "acme-reader", List.of("awgment-account-read")));
        deleterToken = jwtFactory.mintToken(TestJwtFactory.TokenSpec.activeHuman(
                "acme", "deleter-sub-1", "acme-deleter", List.of("awgment-account-delete")));
        localUserToken = jwtFactory.mintToken(TestJwtFactory.TokenSpec.activeHuman(
                "acme", "local-user-sub", "alice.local", List.of("awgment-user")));
        externalUserToken = jwtFactory.mintToken(new TestJwtFactory.TokenSpec(
                ACME_ISS,
                "ext-user-sub",
                List.of("awgment-account"),
                "awgment-web",
                "bob.external",
                "bob.external" + "@" + "acme.invalid",
                true,
                "entra-acme",
                "acme-entra-tenant-uuid",
                "ACTIVE",
                null,
                null,
                java.util.Map.of("awgment-account", java.util.Map.of("roles", List.of("awgment-user"))),
                List.of(),
                300
        ));
        disabledUserToken = jwtFactory.mintToken(TestJwtFactory.TokenSpec.activeHuman(
                "acme", "disabled-user-sub", "carol.disabled", List.of("awgment-user")));
        serviceToken = jwtFactory.mintToken(TestJwtFactory.TokenSpec.serviceAccount(
                "acme", "awgment-service-client", List.of("awgment-system-service", "awgment-account-all")));
        betaToken = jwtFactory.mintToken(TestJwtFactory.TokenSpec.activeHuman(
                "beta", "beta-sub-1", "beta-op", List.of("awgment-account-all")));

        when(keycloakUserSyncClient.fetchUserEffectiveRoles("acme", "local-user-sub")).thenReturn(Set.of("awgment-user"));
        when(keycloakUserSyncClient.fetchUserEffectiveRoles("acme", "ext-user-sub")).thenReturn(Set.of("awgment-user"));
        when(keycloakUserSyncClient.fetchUserEffectiveRoles("acme", "disabled-user-sub")).thenReturn(Set.of("awgment-user"));
        when(keycloakUserSyncClient.fetchUserEffectiveRoles("acme", "approver-sub-1"))
                .thenReturn(Set.of("awgment-account-admin"));
    }

    @AfterEach
    void tearDown() {
        TenantContext.clear();
        outboxRepository.deleteAll();
        userRepository.deleteAll();
        trustedIdpRepository.deleteAll();
        tenantRepository.deleteAll();
    }

    @Test
    void shouldEnforceAuthTenantIsolationRbacAndGatekeeperGuards() throws Exception {
        // API2: Unauthenticated -> 401
        mockMvc.perform(post("/accounts/v2/keycloak/users/change-password"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.errorCode").value("INVALID_TOKEN"));

        // API1: Cross-tenant / inactive tenant -> 403 TENANT_NOT_ACTIVE
        mockMvc.perform(post("/accounts/v2/keycloak/users/change-password")
                        .header("Authorization", "Bearer " + betaToken))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.errorCode").value("TENANT_NOT_ACTIVE"));

        // API2: Service account rejected on self change-password
        mockMvc.perform(post("/accounts/v2/keycloak/users/change-password")
                        .header("Authorization", "Bearer " + serviceToken))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errorCode").value("VALIDATION_FAILED"));

        // API6: Disabled user blocked at gatekeeper -> 403 ACCESS_DISABLED
        mockMvc.perform(post("/accounts/v2/keycloak/users/change-password")
                        .header("Authorization", "Bearer " + disabledUserToken))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.errorCode").value("ACCESS_DISABLED"));

        // API5: Insufficient authorities rejected on admin routes
        for (String deniedToken : List.of(localUserToken, readerToken, deleterToken)) {
            mockMvc.perform(post("/accounts/v2/keycloak/users/2006/password-reset")
                            .header("Authorization", "Bearer " + deniedToken))
                    .andExpect(status().isForbidden())
                    .andExpect(jsonPath("$.errorCode").value("ACCESS_DENIED"));

            mockMvc.perform(post("/accounts/v2/users/2006/resend-invite")
                            .header("Authorization", "Bearer " + deniedToken))
                    .andExpect(status().isForbidden())
                    .andExpect(jsonPath("$.errorCode").value("ACCESS_DENIED"));
        }

        // API5: Higher-tier target (Tier 1 approver) protected from Tier 2 operators
        mockMvc.perform(post("/accounts/v2/keycloak/users/2003/password-reset")
                        .header("Authorization", "Bearer " + operatorToken))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.errorCode").value("ROLE_ESCALATION_FORBIDDEN"));

        mockMvc.perform(post("/accounts/v2/users/2003/resend-invite")
                        .header("Authorization", "Bearer " + createUpdateToken))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.errorCode").value("ROLE_ESCALATION_FORBIDDEN"));

        // PR-2 VAPT: Unbound user holding Tier 1 group in desiredGroups must be protected (403)
        UserEntity unboundT1Group = user(
                2090L, null, "unbound.t1", IdentitySource.KEYCLOAK_LOCAL, UserStatus.ACTIVE, List.of("awgment-user"));
        unboundT1Group.setDesiredGroups(List.of("g-t1"));
        unboundT1Group.setSyncStatus(SyncStatus.PENDING_SYNC);
        userRepository.saveAndFlush(unboundT1Group);
        when(keycloakUserSyncClient.inspectGroupWithAncestors("acme", "g-t1"))
                .thenReturn(new com.techsophy.tsf.account.keycloak.KeycloakGroupInspection(
                        "g-t1", "sec", "/sec", List.of(), Set.of("awgment-account-admin"), Set.of("awgment-account-admin")));
        when(keycloakUserSyncClient.inspectGroupsWithAncestors("acme", Set.of("g-t1")))
                .thenReturn(java.util.Map.of("g-t1", new com.techsophy.tsf.account.keycloak.KeycloakGroupInspection(
                        "g-t1", "sec", "/sec", List.of(), Set.of("awgment-account-admin"), Set.of("awgment-account-admin"))));

        mockMvc.perform(post("/accounts/v2/keycloak/users/2090/password-reset")
                        .header("Authorization", "Bearer " + operatorToken))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.errorCode").value("ROLE_ESCALATION_FORBIDDEN"));
        mockMvc.perform(post("/accounts/v2/users/2090/resend-invite")
                        .header("Authorization", "Bearer " + createUpdateToken))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.errorCode").value("ROLE_ESCALATION_FORBIDDEN"));

        // API5: System user protected
        mockMvc.perform(post("/accounts/v2/keycloak/users/1/password-reset")
                        .header("Authorization", "Bearer " + approverToken))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.errorCode").value("ACCESS_DENIED"));

        // API1: Missing target user -> 404
        mockMvc.perform(post("/accounts/v2/users/999999/resend-invite")
                        .header("Authorization", "Bearer " + approverToken))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.errorCode").value("RESOURCE_NOT_FOUND"));
    }

    @Test
    void shouldEnforceIdpGuardStateGuardBoplaInjectionAndCooldownRateLimit() throws Exception {
        // EXTERNAL_IDP rejected on change-password, password-reset, and resend-invite
        mockMvc.perform(post("/accounts/v2/keycloak/users/change-password")
                        .header("Authorization", "Bearer " + externalUserToken))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errorCode").value("PASSWORD_MANAGED_BY_EXTERNAL_IDP"));

        mockMvc.perform(post("/accounts/v2/keycloak/users/2007/password-reset")
                        .header("Authorization", "Bearer " + operatorToken))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errorCode").value("PASSWORD_MANAGED_BY_EXTERNAL_IDP"));

        mockMvc.perform(post("/accounts/v2/users/2007/resend-invite")
                        .header("Authorization", "Bearer " + approverToken))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errorCode").value("PASSWORD_MANAGED_BY_EXTERNAL_IDP"));

        // Non-ACTIVE local user -> 409 INVALID_STATE_TRANSITION
        mockMvc.perform(post("/accounts/v2/keycloak/users/2008/password-reset")
                        .header("Authorization", "Bearer " + approverToken))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.errorCode").value("INVALID_STATE_TRANSITION"));

        // API3 (BOPLA): unknown fields rejected cleanly
        mockMvc.perform(post("/accounts/v2/keycloak/users/change-password")
                        .header("Authorization", "Bearer " + localUserToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"lastActionEmailAt\":\"2000-01-01T00:00:00Z\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errorCode").value("IMMUTABLE_FIELD_MODIFICATION"));

        // API10: Injection / non-numeric ID rejected
        mockMvc.perform(post("/accounts/v2/keycloak/users/1-or-1=1/password-reset")
                        .header("Authorization", "Bearer " + operatorToken))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errorCode").value("VALIDATION_FAILED"));

        // API4 / API6: First change-password succeeds 202 with zero password fields, immediate second returns 429 + Retry-After
        MvcResult first = mockMvc.perform(post("/accounts/v2/keycloak/users/change-password")
                        .header("Authorization", "Bearer " + localUserToken))
                .andExpect(status().isAccepted())
                .andExpect(jsonPath("$.userId").value(2006))
                .andExpect(jsonPath("$.actions[0]").value("UPDATE_PASSWORD"))
                .andReturn();
        assertThat(first.getResponse().getContentAsString()).doesNotContain("password", "secret");

        mockMvc.perform(post("/accounts/v2/keycloak/users/change-password")
                        .header("Authorization", "Bearer " + localUserToken))
                .andExpect(status().isTooManyRequests())
                .andExpect(header().exists(HttpHeaders.RETRY_AFTER))
                .andExpect(jsonPath("$.errorCode").value("RATE_LIMIT_EXCEEDED"));

        // Admin password-reset on same user also shares cooldown window -> 429
        mockMvc.perform(post("/accounts/v2/keycloak/users/2006/password-reset")
                        .header("Authorization", "Bearer " + createUpdateToken))
                .andExpect(status().isTooManyRequests())
                .andExpect(header().exists(HttpHeaders.RETRY_AFTER))
                .andExpect(jsonPath("$.errorCode").value("RATE_LIMIT_EXCEEDED"));
    }

    private static UserEntity user(
            Long id,
            String sub,
            String userName,
            IdentitySource source,
            UserStatus status,
            List<String> roles) {
        UserEntity entity = new UserEntity();
        entity.setId(id);
        entity.setKeycloakSub(sub);
        entity.setUserName(userName);
        entity.setEmailId(userName + "@" + "acme.invalid");
        entity.setFirstName("Test");
        entity.setLastName("User");
        entity.setLocale("en");
        entity.setIdentitySource(source);
        if (source == IdentitySource.EXTERNAL_IDP) {
            entity.setIdpAlias("entra-acme");
        }
        entity.setProvisioningMode(ProvisioningMode.DIRECT_OPERATOR);
        entity.setStatus(status);
        entity.setDesiredRoles(roles);
        entity.setSyncVersion(1L);
        entity.setSyncedVersion(1L);
        entity.setSyncStatus(SyncStatus.SYNCED);
        return entity;
    }
}
