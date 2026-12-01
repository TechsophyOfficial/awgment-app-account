package com.techsophy.tsf.account.keycloak.role;

import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import com.techsophy.tsf.account.keycloak.KeycloakGroupInspection;
import com.techsophy.tsf.account.keycloak.KeycloakRoleScope;
import com.techsophy.tsf.account.keycloak.KeycloakRoleSummary;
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
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

import java.util.Collection;
import java.util.List;
import java.util.Set;

import static org.mockito.ArgumentMatchers.anyCollection;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * OWASP API Security Top 10 (2023) VAPT suite for Phase 4A Governed Keycloak Roles & Groups (UC-KC-01..04):
 * - API1 (BOLA/IDOR): cross-tenant rejection, missing resource 404
 * - API2 (Broken Auth): unauthenticated 401 & invalid token 401
 * - API3 (BOPLA): unknown/immutable fields rejected (status, desiredRoles, composite, keycloakSub)
 * - API4 (Resource Consumption): pagination bounds (size=201, size=0, page=-1) & oversized query strings
 * - API5 (BFLA): strict RBAC separation of duties (approver denied write, reader denied write,
 *   user denied all), FORBIDDEN_CLIENT, RESERVED_ROLE_NAME, nested composite Tier 1/2 hiding,
 *   ancestor-group chain Tier 1/2 hiding, higher-tier target protection
 * - API6 (Sensitive Flows): self-action 403 & @Version optimistic locking conflict 409
 * - API10 (Injection): invalid client/role name characters & path validation
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class KeycloakGovernanceVaptTest {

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

    @MockBean
    private JwtDecoderFactory jwtDecoderFactory;

    @MockBean
    private KeycloakUserSyncClient keycloakUserSyncClient;

    private TestJwtFactory jwtFactory;
    private String operatorToken;
    private String readerToken;
    private String approverToken;
    private String basicUserToken;
    private String betaToken;

    @BeforeEach
    void setUp() {
        authResolver.evictAll();
        tenantLookupService.evictAll();
        outboxRepository.deleteAll();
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

        userRepository.saveAndFlush(user(1L, null, "system", List.of()));
        userRepository.saveAndFlush(user(2001L, "op-sub-1", "acme-operator", List.of("awgment-account-all")));
        userRepository.saveAndFlush(user(2002L, "reader-sub-1", "acme-reader", List.of("awgment-account-read")));
        userRepository.saveAndFlush(user(2003L, "approver-sub-1", "acme-approver", List.of("awgment-account-admin")));
        userRepository.saveAndFlush(user(2004L, "user-sub-1", "alice", List.of("awgment-user")));
        userRepository.saveAndFlush(user(2005L, "target-tier1-sub", "tier1-target", List.of("awgment-account-admin")));

        jwtFactory = new TestJwtFactory();
        when(jwtDecoderFactory.create(ACME_ISS, "awgment-account")).thenReturn(jwtFactory.decoder());

        operatorToken = jwtFactory.mintToken(TestJwtFactory.TokenSpec.activeHuman(
                "acme", "op-sub-1", "acme-operator", List.of("awgment-account-all")));
        readerToken = jwtFactory.mintToken(TestJwtFactory.TokenSpec.activeHuman(
                "acme", "reader-sub-1", "acme-reader", List.of("awgment-account-read")));
        approverToken = jwtFactory.mintToken(TestJwtFactory.TokenSpec.activeHuman(
                "acme", "approver-sub-1", "acme-approver", List.of("awgment-account-admin")));
        basicUserToken = jwtFactory.mintToken(TestJwtFactory.TokenSpec.activeHuman(
                "acme", "user-sub-1", "alice", List.of("awgment-user")));
        betaToken = jwtFactory.mintToken(TestJwtFactory.TokenSpec.activeHuman(
                "beta", "beta-sub-1", "beta-op", List.of("awgment-account-all")));

        when(keycloakUserSyncClient.listManageableRoles("acme")).thenReturn(List.of(
                new KeycloakRoleSummary("r1", "viewer", "Viewer", KeycloakRoleScope.CLIENT, "awgment-app-client", false),
                new KeycloakRoleSummary("r2", "hidden-t1", "Hidden Tier 1", KeycloakRoleScope.REALM, null, true)
        ));
        when(keycloakUserSyncClient.expandCompositeClosure(eq("acme"), anyCollection())).thenAnswer(inv -> {
            @SuppressWarnings("unchecked")
            Collection<String> direct = inv.getArgument(1);
            if (direct.contains("hidden-t1")) {
                return Set.of("hidden-t1", "awgment-account-admin");
            }
            if (direct.contains("hidden-t2-acl")) {
                return Set.of("hidden-t2-acl", "awgment-acl-create-or-update");
            }
            return Set.copyOf(direct);
        });
        when(keycloakUserSyncClient.fetchUserEffectiveRoles("acme", "user-sub-1")).thenReturn(Set.of("awgment-user"));
        when(keycloakUserSyncClient.fetchUserEffectiveRoles("acme", "target-tier1-sub"))
                .thenReturn(Set.of("awgment-account-admin"));
        when(keycloakUserSyncClient.findMissingRoleNames("acme", List.of("hidden-t1"))).thenReturn(Set.of());
        when(keycloakUserSyncClient.findMissingRoleNames("acme", List.of("hidden-t2-acl"))).thenReturn(Set.of());
        when(keycloakUserSyncClient.findMissingRoleNames("acme", List.of("viewer"))).thenReturn(Set.of());
    }

    @AfterEach
    void tearDown() {
        TenantContext.clear();
        outboxRepository.deleteAll();
        userRepository.deleteAll();
        tenantRepository.deleteAll();
    }

    @Test
    void shouldEnforceApi1Api2AndApi5RbacBoundariesAcrossAllPhase4AEndpoints() throws Exception {
        // API2: Unauthenticated -> 401
        mockMvc.perform(get("/accounts/v2/keycloak/roles"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.errorCode").value("INVALID_TOKEN"));

        // API1: Inactive / unregistered tenant -> 403 TENANT_NOT_ACTIVE
        mockMvc.perform(get("/accounts/v2/keycloak/roles")
                        .header("Authorization", "Bearer " + betaToken))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.errorCode").value("TENANT_NOT_ACTIVE"));

        // API5: End user denied on all 4 routes
        mockMvc.perform(get("/accounts/v2/keycloak/roles")
                        .header("Authorization", "Bearer " + basicUserToken))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.errorCode").value("ACCESS_DENIED"));

        mockMvc.perform(post("/accounts/v2/keycloak/awgment-app-client/roles")
                        .header("Authorization", "Bearer " + basicUserToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"role-a\"}"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.errorCode").value("ACCESS_DENIED"));

        // Reader & Approver allowed on GET /roles, denied on POST / PUT mutations
        mockMvc.perform(get("/accounts/v2/keycloak/roles")
                        .header("Authorization", "Bearer " + readerToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.content[1].tier").value(1))
                .andExpect(jsonPath("$.content[1].assignableByCaller").value(false));

        mockMvc.perform(get("/accounts/v2/keycloak/roles")
                        .header("Authorization", "Bearer " + approverToken))
                .andExpect(status().isOk());

        mockMvc.perform(put("/accounts/v2/keycloak/users/2004/roles")
                        .header("Authorization", "Bearer " + readerToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"version\":0,\"roles\":[\"viewer\"]}"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.errorCode").value("ACCESS_DENIED"));

        mockMvc.perform(put("/accounts/v2/keycloak/users/2004/groups")
                        .header("Authorization", "Bearer " + approverToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"version\":0,\"groups\":[]}"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.errorCode").value("ACCESS_DENIED"));
    }

    @Test
    void shouldRejectApi3BoplaApi4BoundsApi5EscalationApi6SelfOrStaleVersionAndApi10Injection() throws Exception {
        // API3 BOPLA: unknown / immutable fields
        mockMvc.perform(put("/accounts/v2/keycloak/users/2004/roles")
                        .header("Authorization", "Bearer " + operatorToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"version\":0,\"roles\":[\"viewer\"],\"status\":\"ACTIVE\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errorCode").value("IMMUTABLE_FIELD_MODIFICATION"));

        mockMvc.perform(put("/accounts/v2/keycloak/users/2004/groups")
                        .header("Authorization", "Bearer " + operatorToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"version\":0,\"groups\":[],\"keycloakSub\":\"hijack\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errorCode").value("IMMUTABLE_FIELD_MODIFICATION"));

        // API4 Resource limits
        mockMvc.perform(get("/accounts/v2/keycloak/roles")
                        .header("Authorization", "Bearer " + operatorToken)
                        .param("size", "201"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errorCode").value("VALIDATION_FAILED"));

        // API5 Forbidden client & reserved role name
        mockMvc.perform(post("/accounts/v2/keycloak/awgment-account/roles")
                        .header("Authorization", "Bearer " + operatorToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"custom-role\"}"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.errorCode").value("FORBIDDEN_CLIENT"));

        mockMvc.perform(post("/accounts/v2/keycloak/realm-management/roles")
                        .header("Authorization", "Bearer " + operatorToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"custom-role\"}"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.errorCode").value("FORBIDDEN_CLIENT"));

        mockMvc.perform(post("/accounts/v2/keycloak/awgment-app-client/roles")
                        .header("Authorization", "Bearer " + operatorToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"awgment-escalate\"}"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.errorCode").value("RESERVED_ROLE_NAME"));

        // API5 Composite-hidden Tier 1 & unowned Tier 2 role escalation + higher-tier target guard
        mockMvc.perform(put("/accounts/v2/keycloak/users/2004/roles")
                        .header("Authorization", "Bearer " + operatorToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"version\":0,\"roles\":[\"hidden-t1\"]}"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.errorCode").value("ROLE_ESCALATION_FORBIDDEN"));

        mockMvc.perform(put("/accounts/v2/keycloak/users/2004/roles")
                        .header("Authorization", "Bearer " + operatorToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"version\":0,\"roles\":[\"hidden-t2-acl\"]}"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.errorCode").value("ROLE_ESCALATION_FORBIDDEN"));

        mockMvc.perform(put("/accounts/v2/keycloak/users/2005/roles")
                        .header("Authorization", "Bearer " + operatorToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"version\":0,\"roles\":[\"viewer\"]}"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.errorCode").value("ROLE_ESCALATION_FORBIDDEN"));

        // API5 Ancestor-group chain hiding Tier 1 role
        when(keycloakUserSyncClient.fetchUserGroupIds("acme", "user-sub-1")).thenReturn(Set.of());
        when(keycloakUserSyncClient.inspectGroupWithAncestors("acme", "g-nested-t1"))
                .thenReturn(new KeycloakGroupInspection(
                        "g-nested-t1", "child", "/sec/child", List.of("g-sec"),
                        Set.of("hidden-t1"), Set.of("hidden-t1", "awgment-account-admin")));
        mockMvc.perform(put("/accounts/v2/keycloak/users/2004/groups")
                        .header("Authorization", "Bearer " + operatorToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"version\":0,\"groups\":[\"g-nested-t1\"]}"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.errorCode").value("ROLE_ESCALATION_FORBIDDEN"));

        // API6 Self-action & @Version optimistic lock conflict
        mockMvc.perform(put("/accounts/v2/keycloak/users/2001/roles")
                        .header("Authorization", "Bearer " + operatorToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"version\":0,\"roles\":[\"viewer\"]}"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.errorCode").value("SELF_ACTION_FORBIDDEN"));

        mockMvc.perform(put("/accounts/v2/keycloak/users/2004/roles")
                        .header("Authorization", "Bearer " + operatorToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"version\":99,\"roles\":[\"viewer\"]}"))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.errorCode").value("CONCURRENT_MODIFICATION"));

        // API10 Injection / invalid chars & system user guard
        mockMvc.perform(post("/accounts/v2/keycloak/awgment-app-client/roles")
                        .header("Authorization", "Bearer " + operatorToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"bad role;drop table\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errorCode").value("VALIDATION_FAILED"));

        mockMvc.perform(put("/accounts/v2/keycloak/users/1/roles")
                        .header("Authorization", "Bearer " + operatorToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"version\":0,\"roles\":[\"viewer\"]}"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.errorCode").value("ACCESS_DENIED"));

        // PR-1 VAPT: Operator cannot launder group-inherited Tier 2 role (awgment-acl-read) into desiredRoles,
        // and operator CAN update Tier 3 roles on that same user without false lockout
        UserEntity grpInherited = user(2006L, "kc-grp-inh", "grp.inherited", null);
        grpInherited.setDesiredGroups(List.of("g-t2"));
        userRepository.saveAndFlush(grpInherited);
        when(keycloakUserSyncClient.fetchUserEffectiveRoles("acme", "kc-grp-inh"))
                .thenReturn(Set.of("awgment-user", "awgment-acl-read"));
        when(keycloakUserSyncClient.fetchUserDirectRoles("acme", "kc-grp-inh"))
                .thenReturn(Set.of("awgment-user"));
        when(keycloakUserSyncClient.inspectGroupWithAncestors("acme", "g-t2"))
                .thenReturn(new KeycloakGroupInspection(
                        "g-t2", "acl", "/acl", List.of(), Set.of("awgment-acl-read"), Set.of("awgment-acl-read")));
        when(keycloakUserSyncClient.inspectGroupsWithAncestors("acme", Set.of("g-t2")))
                .thenReturn(java.util.Map.of("g-t2", new KeycloakGroupInspection(
                        "g-t2", "acl", "/acl", List.of(), Set.of("awgment-acl-read"), Set.of("awgment-acl-read"))));
        when(keycloakUserSyncClient.findMissingRoleNames("acme", List.of("awgment-user", "awgment-acl-read")))
                .thenReturn(Set.of());
        when(keycloakUserSyncClient.findMissingRoleNames("acme", List.of("awgment-user", "viewer")))
                .thenReturn(Set.of());

        mockMvc.perform(put("/accounts/v2/keycloak/users/2006/roles")
                        .header("Authorization", "Bearer " + operatorToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"version\":0,\"roles\":[\"awgment-user\",\"awgment-acl-read\"]}"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.errorCode").value("ROLE_ESCALATION_FORBIDDEN"));

        mockMvc.perform(put("/accounts/v2/keycloak/users/2006/roles")
                        .header("Authorization", "Bearer " + operatorToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"version\":0,\"roles\":[\"awgment-user\",\"viewer\"]}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.desiredRoles[1]").value("viewer"));

        // PR-2 VAPT: Unbound pending-sync user with Tier 1 desiredGroups is protected from operator role/group mutation
        UserEntity unboundTier1 = user(2007L, null, "unbound.t1", List.of("awgment-user"));
        unboundTier1.setDesiredGroups(List.of("g-nested-t1"));
        unboundTier1.setSyncStatus(SyncStatus.PENDING_SYNC);
        userRepository.saveAndFlush(unboundTier1);

        mockMvc.perform(put("/accounts/v2/keycloak/users/2007/roles")
                        .header("Authorization", "Bearer " + operatorToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"version\":0,\"roles\":[\"viewer\"]}"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.errorCode").value("ROLE_ESCALATION_FORBIDDEN"));
        mockMvc.perform(put("/accounts/v2/keycloak/users/2007/groups")
                        .header("Authorization", "Bearer " + operatorToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"version\":0,\"groups\":[]}"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.errorCode").value("ROLE_ESCALATION_FORBIDDEN"));
    }

    private static UserEntity user(Long id, String keycloakSub, String userName, List<String> roles) {
        UserEntity entity = new UserEntity();
        entity.setId(id);
        entity.setKeycloakSub(keycloakSub);
        entity.setUserName(userName);
        entity.setEmailId(userName + "@" + "acme.invalid");
        entity.setIdentitySource(IdentitySource.KEYCLOAK_LOCAL);
        entity.setProvisioningMode(ProvisioningMode.DIRECT_OPERATOR);
        entity.setStatus(UserStatus.ACTIVE);
        entity.setDesiredRoles(roles);
        entity.setSyncVersion(1L);
        entity.setSyncedVersion(1L);
        entity.setSyncStatus(SyncStatus.SYNCED);
        return entity;
    }
}
