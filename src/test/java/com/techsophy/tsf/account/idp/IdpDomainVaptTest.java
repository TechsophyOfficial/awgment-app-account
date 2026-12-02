package com.techsophy.tsf.account.idp;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.techsophy.tsf.account.audit.SecurityAuditLogEntity;
import com.techsophy.tsf.account.audit.SecurityAuditLogRepository;
import com.techsophy.tsf.account.keycloak.KeycloakRealmClient;
import com.techsophy.tsf.account.keycloak.KeycloakUserSyncClient;
import com.techsophy.tsf.account.multitenancy.TenantContext;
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
import org.springframework.transaction.support.TransactionSynchronizationManager;

import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyCollection;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * OWASP API Security Top 10 (2023) VAPT suite for Phase 3 Trusted IdPs (UC-AUTH-07)
 * and Domain Allowlist (UC-AUTH-08):
 * - Separation of duties (strictly awgment-account-admin; awgment-account-all denied 403)
 * - No Keycloak Admin REST network I/O inside @Transactional
 * - BOPLA immutable field rejection (400 IMMUTABLE_FIELD_MODIFICATION)
 * - Transitive composite Tier 0/1/2 role escalation block (403 ROLE_ESCALATION_FORBIDDEN)
 * - Optimistic locking (409 CONCURRENT_MODIFICATION), FK delete guard (409 INVALID_STATE_TRANSITION),
 *   disabled IdP revocation enforcement (403 IDP_TRUST_REVOKED), security headers & SQLi safety.
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class IdpDomainVaptTest {

    private static final String ACME_ISS = "http://localhost:8080/realms/acme";
    private static final String PLATFORM_ISS = "http://localhost:8080/realms/platform";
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
    private UserRepository userRepository;

    @Autowired
    private TrustedIdpRepository trustedIdpRepository;

    @Autowired
    private DomainAllowlistRepository domainAllowlistRepository;

    @Autowired
    private SecurityAuditLogRepository auditLogRepository;

    @MockBean
    private JwtDecoderFactory jwtDecoderFactory;

    @MockBean
    private KeycloakRealmClient keycloakRealmClient;

    @MockBean
    private KeycloakUserSyncClient keycloakUserSyncClient;

    private String approverToken;
    private String operatorToken;
    private String readerToken;
    private String userToken;
    private String platformAdminToken;

    @BeforeEach
    void setUp() {
        authResolver.evictAll();
        tenantLookupService.evictAll();
        auditLogRepository.deleteAll();
        domainAllowlistRepository.deleteAll();
        trustedIdpRepository.deleteAll();
        userRepository.deleteAll();
        tenantRepository.deleteAll();
        TenantContext.clear();

        TenantEntity acme = new TenantEntity();
        acme.setId(100L);
        acme.setTenantId("acme");
        acme.setSchemaName("tenant_acme");
        acme.setDisplayName("Acme");
        acme.setStatus(TenantStatus.ACTIVE);
        tenantRepository.saveAndFlush(acme);

        // Seed ACTIVE tp_user rows for all human callers so suite stays green once Gatekeeper filter lands
        userRepository.saveAndFlush(activeUser(2001L, "approver-sub-1", "acme-approver",
                "approver" + "@" + "acme.invalid", List.of("awgment-account-admin")));
        userRepository.saveAndFlush(activeUser(2002L, "op-sub-1", "acme-operator",
                "operator" + "@" + "acme.invalid", List.of("awgment-account-all")));
        userRepository.saveAndFlush(activeUser(2003L, "reader-sub-1", "acme-reader",
                "reader" + "@" + "acme.invalid", List.of("awgment-account-read")));
        userRepository.saveAndFlush(activeUser(2004L, "user-sub-1", "alice",
                "alice" + "@" + "acme.invalid", List.of("awgment-user")));

        TestJwtFactory jwtFactory = new TestJwtFactory();
        when(jwtDecoderFactory.create(ACME_ISS, "awgment-account"))
                .thenReturn(withAudValidator(jwtFactory.decoder(), ACME_ISS));
        when(jwtDecoderFactory.create(PLATFORM_ISS, "awgment-account"))
                .thenReturn(withAudValidator(jwtFactory.decoder(), PLATFORM_ISS));

        approverToken = jwtFactory.mintToken(TestJwtFactory.TokenSpec.activeHuman(
                "acme", "approver-sub-1", "acme-approver", List.of("awgment-account-admin")));
        operatorToken = jwtFactory.mintToken(TestJwtFactory.TokenSpec.activeHuman(
                "acme", "op-sub-1", "acme-operator", List.of("awgment-account-all")));
        readerToken = jwtFactory.mintToken(TestJwtFactory.TokenSpec.activeHuman(
                "acme", "reader-sub-1", "acme-reader", List.of("awgment-account-read")));
        userToken = jwtFactory.mintToken(TestJwtFactory.TokenSpec.activeHuman(
                "acme", "user-sub-1", "alice", List.of("awgment-user")));
        platformAdminToken = jwtFactory.mintToken(TestJwtFactory.TokenSpec.activeHuman(
                "platform", "plat-sub-1", "platform-admin", List.of("awgment-platform-admin")));
    }

    @AfterEach
    void tearDown() {
        TenantContext.clear();
        authResolver.evictAll();
        tenantLookupService.evictAll();
        auditLogRepository.deleteAll();
        domainAllowlistRepository.deleteAll();
        trustedIdpRepository.deleteAll();
        userRepository.deleteAll();
        tenantRepository.deleteAll();
    }

    @Test
    void api2_api5_rbacMustEnforceStrictApproverSeparationOfDutiesAndHeaders() throws Exception {
        for (String path : List.of("/accounts/v2/trusted-idps", "/accounts/v2/domain-allowlist")) {
            mockMvc.perform(get(path))
                    .andExpect(status().isUnauthorized())
                    .andExpect(header().string("X-Content-Type-Options", "nosniff"))
                    .andExpect(header().string("X-Frame-Options", "DENY"))
                    .andExpect(jsonPath("$.errorCode").value("INVALID_TOKEN"));

            mockMvc.perform(get(path).header("Authorization", "Bearer " + platformAdminToken))
                    .andExpect(status().isForbidden())
                    .andExpect(jsonPath("$.errorCode").value("TENANT_NOT_ACTIVE"));

            for (String nonApproverToken : List.of(operatorToken, readerToken, userToken)) {
                mockMvc.perform(get(path).header("Authorization", "Bearer " + nonApproverToken))
                        .andExpect(status().isForbidden())
                        .andExpect(jsonPath("$.errorCode").value("ACCESS_DENIED"));
            }
        }

        // Operator (awgment-account-all) also denied on POST/PUT/DELETE for both endpoints
        mockMvc.perform(post("/accounts/v2/trusted-idps")
                        .header("Authorization", "Bearer " + operatorToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"idpAlias\":\"entra-acme\"}"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.errorCode").value("ACCESS_DENIED"));

        mockMvc.perform(post("/accounts/v2/domain-allowlist")
                        .header("Authorization", "Bearer " + operatorToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"domainName\":\"acme.invalid\",\"idpAlias\":\"entra-acme\"}"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.errorCode").value("ACCESS_DENIED"));
    }

    @Test
    void fullEndToEndIdpAndAllowlistLifecycleWithNoTxKeycloakIoEscalationBoplaConcurrencyAndRevocation()
            throws Exception {
        AtomicReference<Boolean> txActiveDuringKcIdpCheck = new AtomicReference<>();
        when(keycloakRealmClient.existsIdentityProvider("acme", "entra-acme")).thenAnswer(inv -> {
            txActiveDuringKcIdpCheck.set(TransactionSynchronizationManager.isActualTransactionActive());
            return true;
        });

        AtomicReference<Boolean> txActiveDuringRoleExpand = new AtomicReference<>();
        when(keycloakUserSyncClient.expandCompositeClosure(eq("acme"), anyCollection())).thenAnswer(inv -> {
            txActiveDuringRoleExpand.set(TransactionSynchronizationManager.isActualTransactionActive());
            Collection<String> direct = inv.getArgument(1);
            Set<String> expanded = new LinkedHashSet<>(direct);
            if (expanded.contains("hidden-tier1-bundle")) {
                expanded.add("awgment-account-admin");
            }
            return expanded;
        });

        // 1. Create Trusted IdP -> 201 Created, KC I/O outside TX
        MvcResult createIdpResult = mockMvc.perform(post("/accounts/v2/trusted-idps")
                        .header("Authorization", "Bearer " + approverToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"idpAlias\":\"entra-acme\",\"externalTenantId\":\"tid-acme-1\"}"))
                .andExpect(status().isCreated())
                .andExpect(header().string("X-Content-Type-Options", "nosniff"))
                .andExpect(jsonPath("$.idpAlias").value("entra-acme"))
                .andExpect(jsonPath("$.tenantClaimName").value("idp_tenant_id"))
                .andReturn();
        assertThat(txActiveDuringKcIdpCheck.get()).isFalse();

        JsonNode idpJson = OBJECT_MAPPER.readTree(createIdpResult.getResponse().getContentAsString());
        long idpId = idpJson.path("id").asLong();

        // Unpinned Trusted IdP (no externalTenantId) -> 400 VALIDATION_FAILED
        mockMvc.perform(post("/accounts/v2/trusted-idps")
                        .header("Authorization", "Bearer " + approverToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"idpAlias\":\"entra-acme\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errorCode").value("VALIDATION_FAILED"));

        // Duplicate Trusted IdP -> 409 DUPLICATE_RESOURCE
        mockMvc.perform(post("/accounts/v2/trusted-idps")
                        .header("Authorization", "Bearer " + approverToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"idpAlias\":\"entra-acme\",\"externalTenantId\":\"tid-acme-1\"}"))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.errorCode").value("DUPLICATE_RESOURCE"));

        // 2. BOPLA on PUT /trusted-idps/{id} -> 400 IMMUTABLE_FIELD_MODIFICATION
        mockMvc.perform(put("/accounts/v2/trusted-idps/" + idpId)
                        .header("Authorization", "Bearer " + approverToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"idpAlias\":\"evil\",\"enabled\":true,\"version\":0}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errorCode").value("IMMUTABLE_FIELD_MODIFICATION"));

        // 3. Create Domain Allowlist with composite Tier 1 role -> 403 ROLE_ESCALATION_FORBIDDEN
        mockMvc.perform(post("/accounts/v2/domain-allowlist")
                        .header("Authorization", "Bearer " + approverToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"domainName\":\"Acme.Invalid\",\"idpAlias\":\"entra-acme\",\"autoApprove\":true,\"defaultRoles\":[\"hidden-tier1-bundle\"]}"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.errorCode").value("ROLE_ESCALATION_FORBIDDEN"));
        assertThat(txActiveDuringRoleExpand.get()).isFalse();

        // Valid Tier 3 Domain Allowlist -> 201 Created, normalized lowercase, KC role expansion outside TX
        txActiveDuringRoleExpand.set(null);
        MvcResult createAllowResult = mockMvc.perform(post("/accounts/v2/domain-allowlist")
                        .header("Authorization", "Bearer " + approverToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"domainName\":\"Acme.Invalid\",\"idpAlias\":\"entra-acme\",\"autoApprove\":true,\"defaultRoles\":[\"editor\"]}"))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.domainName").value("acme.invalid"))
                .andExpect(jsonPath("$.defaultRoles[0]").value("editor"))
                .andReturn();
        assertThat(txActiveDuringRoleExpand.get()).isFalse();

        long allowId = OBJECT_MAPPER.readTree(createAllowResult.getResponse().getContentAsString()).path("id").asLong();

        // BOPLA on PUT /domain-allowlist/{id} -> 400 IMMUTABLE_FIELD_MODIFICATION
        mockMvc.perform(put("/accounts/v2/domain-allowlist/" + allowId)
                        .header("Authorization", "Bearer " + approverToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"domainName\":\"other.invalid\",\"autoApprove\":false,\"version\":0}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errorCode").value("IMMUTABLE_FIELD_MODIFICATION"));

        // 4. Cannot delete Trusted IdP while Domain Allowlist references it -> 409 INVALID_STATE_TRANSITION
        mockMvc.perform(delete("/accounts/v2/trusted-idps/" + idpId)
                        .header("Authorization", "Bearer " + approverToken))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.errorCode").value("INVALID_STATE_TRANSITION"));

        // 5. Disable Trusted IdP (true -> false) -> audits TRUSTED_IDP_REVOKED, bumps version
        mockMvc.perform(put("/accounts/v2/trusted-idps/" + idpId)
                        .header("Authorization", "Bearer " + approverToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"enabled\":false,\"version\":0}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.enabled").value(false))
                .andExpect(jsonPath("$.version").value(1L));

        // Stale version on PUT /trusted-idps/{id} -> 409 CONCURRENT_MODIFICATION
        mockMvc.perform(put("/accounts/v2/trusted-idps/" + idpId)
                        .header("Authorization", "Bearer " + approverToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"enabled\":true,\"version\":0}"))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.errorCode").value("CONCURRENT_MODIFICATION"));

        // Disabled Trusted IdP blocks new allowlist creation & enabling autoApprove -> 403 IDP_TRUST_REVOKED
        mockMvc.perform(post("/accounts/v2/domain-allowlist")
                        .header("Authorization", "Bearer " + approverToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"domainName\":\"sub.acme.invalid\",\"idpAlias\":\"entra-acme\",\"autoApprove\":true,\"defaultRoles\":[\"viewer\"]}"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.errorCode").value("IDP_TRUST_REVOKED"));

        mockMvc.perform(put("/accounts/v2/domain-allowlist/" + allowId)
                        .header("Authorization", "Bearer " + approverToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"autoApprove\":true,\"defaultRoles\":[\"viewer\"],\"version\":0}"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.errorCode").value("IDP_TRUST_REVOKED"));

        // 6. SQLi path variable rejected safely -> 400 VALIDATION_FAILED
        mockMvc.perform(get("/accounts/v2/trusted-idps/1'OR'1'='1")
                        .header("Authorization", "Bearer " + approverToken))
                .andExpect(status().isBadRequest())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON))
                .andExpect(jsonPath("$.errorCode").value("VALIDATION_FAILED"));

        // 7. Delete allowlist then delete IdP -> both 204 No Content
        mockMvc.perform(delete("/accounts/v2/domain-allowlist/" + allowId)
                        .header("Authorization", "Bearer " + approverToken))
                .andExpect(status().isNoContent());

        mockMvc.perform(delete("/accounts/v2/trusted-idps/" + idpId)
                        .header("Authorization", "Bearer " + approverToken))
                .andExpect(status().isNoContent());

        List<SecurityAuditLogEntity> logs = auditLogRepository.findAll();
        assertThat(logs).extracting(SecurityAuditLogEntity::getAction)
                .contains("TRUSTED_IDP_CREATED", "DOMAIN_ALLOWLIST_CREATED",
                        "TRUSTED_IDP_REVOKED", "DOMAIN_ALLOWLIST_DELETED", "TRUSTED_IDP_DELETED");
    }

    private static JwtDecoder withAudValidator(JwtDecoder baseDecoder, String issuer) {
        DelegatingOAuth2TokenValidator<org.springframework.security.oauth2.jwt.Jwt> validator =
                new DelegatingOAuth2TokenValidator<>(
                        JwtValidators.createDefaultWithIssuer(issuer),
                        new JwtAudienceValidator("awgment-account")
                );
        return token -> {
            org.springframework.security.oauth2.jwt.Jwt jwt = baseDecoder.decode(token);
            var res = validator.validate(jwt);
            if (res.hasErrors()) {
                throw new org.springframework.security.oauth2.jwt.JwtValidationException("invalid", res.getErrors());
            }
            return jwt;
        };
    }

    private static UserEntity activeUser(
            Long id, String sub, String userName, String emailId, List<String> roles) {
        UserEntity entity = new UserEntity();
        entity.setId(id);
        entity.setKeycloakSub(sub);
        entity.setUserName(userName);
        entity.setEmailId(emailId);
        entity.setFirstName("First");
        entity.setLastName("Last");
        entity.setLocale("en");
        entity.setSelfServicePreferences(new LinkedHashMap<>());
        entity.setAttributes(new LinkedHashMap<>());
        entity.setIdentitySource(IdentitySource.KEYCLOAK_LOCAL);
        entity.setProvisioningMode(ProvisioningMode.DIRECT_OPERATOR);
        entity.setStatus(UserStatus.ACTIVE);
        entity.setDesiredRoles(roles);
        entity.setSyncVersion(1L);
        entity.setSyncedVersion(1L);
        entity.setSyncStatus(SyncStatus.SYNCED);
        entity.setOptLockVersion(0L);
        return entity;
    }
}
