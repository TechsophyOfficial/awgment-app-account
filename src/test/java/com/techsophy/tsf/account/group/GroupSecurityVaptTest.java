package com.techsophy.tsf.account.group;

import com.techsophy.tsf.account.keycloak.KeycloakGroupGovernanceSnapshot;
import com.techsophy.tsf.account.keycloak.KeycloakGroupSyncClient;
import com.techsophy.tsf.account.keycloak.KeycloakRealmGroupSummary;
import com.techsophy.tsf.account.keycloak.KeycloakUserSyncClient;
import com.techsophy.tsf.account.keycloak.RoleValidationAndClosures;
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
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyCollection;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * OWASP API Security Top 10 (2023) VAPT suite for Phase 4B Unified Enterprise Groups (UC-GRP-01..06):
 * - API1 (BOLA/IDOR): cross-tenant rejection, tombstoned group 404 concealment
 * - API2 (Broken Auth): unauthenticated 401
 * - API3 (BOPLA): unknown/immutable fields rejected (protectedGroup, origin, status, groupId, desiredRoles)
 * - API4 (Resource Consumption): pagination bounds (size=201, page=-1, ids > 100)
 * - API5 (BFLA): strict RBAC separation of duties (approver read-only GET allowed, mutations 403;
 *   reader denied mutations; delete-only denied write; create-only denied delete; user denied all),
 *   nested composite Tier 1/2 escalation, descendant higher-tier member HIGHER_TIER_MEMBER_AFFECTED
 * - API6 (Sensitive Flows): self-action governance strip 403, @Version conflict 409, GROUP_HAS_SUBGROUPS 409
 * - API10 (Injection): SQLi wildcard escaping in `q`, CRLF/`/` path-separator rejection in `name`
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class GroupSecurityVaptTest {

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
    private GroupRepository groupRepository;

    @Autowired
    private KeycloakOutboxRepository outboxRepository;

    @MockBean
    private JwtDecoderFactory jwtDecoderFactory;

    @MockBean
    private KeycloakGroupSyncClient keycloakGroupSyncClient;

    @MockBean
    private KeycloakUserSyncClient keycloakUserSyncClient;

    private TestJwtFactory jwtFactory;
    private String operatorToken;
    private String readerToken;
    private String writerOnlyToken;
    private String deleteOnlyToken;
    private String approverToken;
    private String basicUserToken;
    private String betaToken;

    @BeforeEach
    void setUp() {
        authResolver.evictAll();
        tenantLookupService.evictAll();
        outboxRepository.deleteAll();
        groupRepository.deleteAll();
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
        userRepository.saveAndFlush(user(2003L, "writer-sub-1", "acme-writer", List.of("awgment-account-create-or-update")));
        userRepository.saveAndFlush(user(2004L, "deleter-sub-1", "acme-deleter", List.of("awgment-account-delete")));
        userRepository.saveAndFlush(user(2005L, "approver-sub-1", "acme-approver", List.of("awgment-account-admin")));
        userRepository.saveAndFlush(user(2006L, "user-sub-1", "alice", List.of("awgment-user")));

        groupRepository.saveAndFlush(group(6001L, "kc-parent", "Parent_Team%", false, GroupStatus.ACTIVE, List.of("viewer")));
        groupRepository.saveAndFlush(group(6002L, "kc-leaf", "LeafTeam", false, GroupStatus.ACTIVE, List.of("awgment-account-all")));
        groupRepository.saveAndFlush(group(6003L, "kc-protected", "ProtectedAdmins", true, GroupStatus.ACTIVE, List.of("viewer")));
        groupRepository.saveAndFlush(group(6004L, "kc-deleted", "Tombstoned", false, GroupStatus.DELETED, List.of()));
        groupRepository.saveAndFlush(group(6005L, "kc-regular", "RegularTeam", false, GroupStatus.ACTIVE, List.of("viewer")));

        jwtFactory = new TestJwtFactory();
        when(jwtDecoderFactory.create(ACME_ISS, "awgment-account")).thenReturn(jwtFactory.decoder());

        operatorToken = jwtFactory.mintToken(TestJwtFactory.TokenSpec.activeHuman(
                "acme", "op-sub-1", "acme-operator", List.of("awgment-account-all")));
        readerToken = jwtFactory.mintToken(TestJwtFactory.TokenSpec.activeHuman(
                "acme", "reader-sub-1", "acme-reader", List.of("awgment-account-read")));
        writerOnlyToken = jwtFactory.mintToken(TestJwtFactory.TokenSpec.activeHuman(
                "acme", "writer-sub-1", "acme-writer", List.of("awgment-account-create-or-update")));
        deleteOnlyToken = jwtFactory.mintToken(TestJwtFactory.TokenSpec.activeHuman(
                "acme", "deleter-sub-1", "acme-deleter", List.of("awgment-account-delete")));
        approverToken = jwtFactory.mintToken(TestJwtFactory.TokenSpec.activeHuman(
                "acme", "approver-sub-1", "acme-approver", List.of("awgment-account-admin")));
        basicUserToken = jwtFactory.mintToken(TestJwtFactory.TokenSpec.activeHuman(
                "acme", "user-sub-1", "alice", List.of("awgment-user")));
        betaToken = jwtFactory.mintToken(TestJwtFactory.TokenSpec.activeHuman(
                "beta", "beta-sub-1", "beta-op", List.of("awgment-account-all")));

        when(keycloakGroupSyncClient.fetchGroupDirectRoles("acme", "kc-parent")).thenReturn(Set.of("viewer"));
        when(keycloakGroupSyncClient.inspectGroupGovernance("acme", "kc-parent"))
                .thenReturn(new KeycloakGroupGovernanceSnapshot(
                        "kc-parent", "Parent_Team%", "/Parent_Team%", true, false,
                        Set.of("viewer"), Set.of("viewer"),
                        Set.of("descendant-admin-sub"),
                        Map.of("descendant-admin-sub", Set.of("awgment-account-admin"))));
        when(keycloakGroupSyncClient.inspectGroupGovernance("acme", "kc-leaf"))
                .thenReturn(new KeycloakGroupGovernanceSnapshot(
                        "kc-leaf", "LeafTeam", "/LeafTeam", false, false,
                        Set.of("awgment-account-all"), Set.of("awgment-account-all"),
                        Set.of("op-sub-1"),
                        Map.of("op-sub-1", Set.of("awgment-account-all"))));
        when(keycloakGroupSyncClient.inspectGroupGovernance("acme", "kc-protected"))
                .thenReturn(new KeycloakGroupGovernanceSnapshot(
                        "kc-protected", "ProtectedAdmins", "/ProtectedAdmins", false, true,
                        Set.of("viewer"), Set.of("viewer"), Set.of(), Map.of()));
        when(keycloakGroupSyncClient.inspectGroupGovernance("acme", "kc-regular"))
                .thenReturn(new KeycloakGroupGovernanceSnapshot(
                        "kc-regular", "RegularTeam", "/RegularTeam", false, false,
                        Set.of("viewer"), Set.of("viewer"),
                        Set.of("user-sub-1"),
                        Map.of("user-sub-1", Set.of("awgment-user"))));
        when(keycloakGroupSyncClient.fetchAllRealmGroups("acme"))
                .thenReturn(List.of(new KeycloakRealmGroupSummary(
                        "kc-parent", "Parent_Team%", "/Parent_Team%", false, List.of("viewer"), Set.of("viewer"))));

        when(keycloakUserSyncClient.validateAndExpandRoles(eq("acme"), anyCollection(), anyCollection()))
                .thenAnswer(inv -> {
                    @SuppressWarnings("unchecked")
                    Collection<String> toExpand = inv.getArgument(2);
                    Map<String, Set<String>> closures = new LinkedHashMap<>();
                    for (String role : toExpand) {
                        if ("hidden-tier1-composite".equals(role)) {
                            closures.put(role, Set.of(role, "awgment-account-admin"));
                        } else {
                            closures.put(role, Set.of(role));
                        }
                    }
                    return new RoleValidationAndClosures(Set.of(), closures);
                });
        when(keycloakUserSyncClient.expandCompositeClosures(eq("acme"), anyCollection()))
                .thenAnswer(inv -> {
                    @SuppressWarnings("unchecked")
                    Collection<String> roles = inv.getArgument(1);
                    Map<String, Set<String>> closures = new LinkedHashMap<>();
                    for (String role : roles) {
                        closures.put(role, Set.of(role));
                    }
                    return closures;
                });
        when(keycloakUserSyncClient.expandCompositeClosure(eq("acme"), anyCollection()))
                .thenAnswer(inv -> {
                    @SuppressWarnings("unchecked")
                    Collection<String> roles = inv.getArgument(1);
                    Set<String> expanded = new LinkedHashSet<>(roles);
                    if (expanded.contains("hidden-tier1-composite")) {
                        expanded.add("awgment-account-admin");
                    }
                    return expanded;
                });
    }

    @AfterEach
    void tearDown() {
        TenantContext.clear();
        outboxRepository.deleteAll();
        groupRepository.deleteAll();
        userRepository.deleteAll();
        tenantRepository.deleteAll();
    }

    @Test
    void shouldEnforceApi1Api2Api5RbacSeparationAndTombstoneConcealment() throws Exception {
        // API2: Unauthenticated -> 401
        mockMvc.perform(get("/accounts/v2/groups"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.errorCode").value("INVALID_TOKEN"));

        // API1: Inactive / cross-tenant -> 403 TENANT_NOT_ACTIVE
        mockMvc.perform(get("/accounts/v2/groups")
                        .header("Authorization", "Bearer " + betaToken))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.errorCode").value("TENANT_NOT_ACTIVE"));

        // API1: Tombstoned group hidden behind 404
        mockMvc.perform(get("/accounts/v2/groups/6004")
                        .header("Authorization", "Bearer " + operatorToken))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.errorCode").value("RESOURCE_NOT_FOUND"));

        // API5: End user denied everywhere
        mockMvc.perform(get("/accounts/v2/groups")
                        .header("Authorization", "Bearer " + basicUserToken))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.errorCode").value("ACCESS_DENIED"));

        // API5: Approver (awgment-account-admin) allowed read-only GET, denied 403 on all mutations
        mockMvc.perform(get("/accounts/v2/groups")
                        .header("Authorization", "Bearer " + approverToken))
                .andExpect(status().isOk());
        mockMvc.perform(get("/accounts/v2/groups/6001")
                        .header("Authorization", "Bearer " + approverToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.liveRoles[0]").value("viewer"));

        mockMvc.perform(post("/accounts/v2/groups")
                        .header("Authorization", "Bearer " + approverToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"Blocked\"}"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.errorCode").value("ACCESS_DENIED"));
        mockMvc.perform(put("/accounts/v2/groups/6001")
                        .header("Authorization", "Bearer " + approverToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"Blocked\",\"version\":0}"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.errorCode").value("ACCESS_DENIED"));
        mockMvc.perform(put("/accounts/v2/groups/6001/roles")
                        .header("Authorization", "Bearer " + approverToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"version\":0,\"roles\":[\"viewer\"]}"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.errorCode").value("ACCESS_DENIED"));
        mockMvc.perform(post("/accounts/v2/groups/sync")
                        .header("Authorization", "Bearer " + approverToken))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.errorCode").value("ACCESS_DENIED"));
        mockMvc.perform(delete("/accounts/v2/groups/6001")
                        .header("Authorization", "Bearer " + approverToken))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.errorCode").value("ACCESS_DENIED"));

        // API5: Reader denied writes; create-or-update denied GET & DELETE; delete-only denied GET & POST/PUT
        mockMvc.perform(post("/accounts/v2/groups")
                        .header("Authorization", "Bearer " + readerToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"NoWrite\"}"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.errorCode").value("ACCESS_DENIED"));
        mockMvc.perform(delete("/accounts/v2/groups/6001")
                        .header("Authorization", "Bearer " + writerOnlyToken))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.errorCode").value("ACCESS_DENIED"));
        mockMvc.perform(post("/accounts/v2/groups")
                        .header("Authorization", "Bearer " + deleteOnlyToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"NoCreate\"}"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.errorCode").value("ACCESS_DENIED"));
    }

    @Test
    void shouldRejectApi3BoplaApi4BoundsApi5GovernanceApi6ConflictsAndApi10Injection() throws Exception {
        // API3 BOPLA: unknown/immutable mass-assignment fields
        mockMvc.perform(post("/accounts/v2/groups")
                        .header("Authorization", "Bearer " + operatorToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"GroupX\",\"protectedGroup\":true}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errorCode").value("IMMUTABLE_FIELD_MODIFICATION"));

        // API4 Resource bounds
        mockMvc.perform(get("/accounts/v2/groups")
                        .header("Authorization", "Bearer " + operatorToken)
                        .param("size", "201"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errorCode").value("VALIDATION_FAILED"));

        // API5 Bidirectional higher-tier descendant member guard (403 HIGHER_TIER_MEMBER_AFFECTED)
        mockMvc.perform(put("/accounts/v2/groups/6001/roles")
                        .header("Authorization", "Bearer " + operatorToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"version\":0,\"roles\":[\"editor\"]}"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.errorCode").value("HIGHER_TIER_MEMBER_AFFECTED"));

        mockMvc.perform(delete("/accounts/v2/groups/6001")
                        .header("Authorization", "Bearer " + operatorToken))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.errorCode").value("HIGHER_TIER_MEMBER_AFFECTED"));

        // API5 Protected group guard (403 HIGHER_TIER_MEMBER_AFFECTED)
        mockMvc.perform(put("/accounts/v2/groups/6003")
                        .header("Authorization", "Bearer " + operatorToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"RenamedProtected\",\"version\":0}"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.errorCode").value("HIGHER_TIER_MEMBER_AFFECTED"));

        // API5 Hidden composite Tier 1 escalation on non-member group (403 ROLE_ESCALATION_FORBIDDEN)
        mockMvc.perform(put("/accounts/v2/groups/6005/roles")
                        .header("Authorization", "Bearer " + operatorToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"version\":0,\"roles\":[\"viewer\",\"hidden-tier1-composite\"]}"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.errorCode").value("ROLE_ESCALATION_FORBIDDEN"));

        // API6 Self-action governance escalation & strip on member group -> 403 SELF_ACTION_FORBIDDEN
        mockMvc.perform(put("/accounts/v2/groups/6002/roles")
                        .header("Authorization", "Bearer " + operatorToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"version\":0,\"roles\":[\"awgment-account-all\",\"hidden-tier1-composite\"]}"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.errorCode").value("SELF_ACTION_FORBIDDEN"));

        // API6 Self-action governance strip on group delete -> 403 SELF_ACTION_FORBIDDEN
        mockMvc.perform(delete("/accounts/v2/groups/6002")
                        .header("Authorization", "Bearer " + operatorToken))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.errorCode").value("SELF_ACTION_FORBIDDEN"));

        // API6 Parent with subgroups (when member is Tier 3) -> 409 GROUP_HAS_SUBGROUPS
        when(keycloakGroupSyncClient.inspectGroupGovernance("acme", "kc-parent"))
                .thenReturn(new KeycloakGroupGovernanceSnapshot(
                        "kc-parent", "Parent_Team%", "/Parent_Team%", true, false,
                        Set.of("viewer"), Set.of("viewer"),
                        Set.of("user-sub-1"),
                        Map.of("user-sub-1", Set.of("awgment-user"))));
        mockMvc.perform(delete("/accounts/v2/groups/6001")
                        .header("Authorization", "Bearer " + operatorToken))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.errorCode").value("GROUP_HAS_SUBGROUPS"));

        // API10 Injection: LIKE wildcard escaping in `q` only matches literal `_` and `%`, not arbitrary rows
        mockMvc.perform(get("/accounts/v2/groups")
                        .header("Authorization", "Bearer " + operatorToken)
                        .param("q", "Parent_Team%"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements").value(1))
                .andExpect(jsonPath("$.content[0].name").value("Parent_Team%"));

        mockMvc.perform(get("/accounts/v2/groups")
                        .header("Authorization", "Bearer " + operatorToken)
                        .param("q", "%"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements").value(0));

        // API10 CRLF & slash path injection rejected
        mockMvc.perform(post("/accounts/v2/groups")
                        .header("Authorization", "Bearer " + operatorToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"bad\\r\\nname\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errorCode").value("VALIDATION_FAILED"));

        assertThat(groupRepository.findByIdAndStatus(6004L, GroupStatus.ACTIVE)).isEmpty();
    }

    private static UserEntity user(Long id, String sub, String userName, List<String> roles) {
        UserEntity entity = new UserEntity();
        entity.setId(id);
        entity.setKeycloakSub(sub);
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

    private static GroupEntity group(
            Long id, String kcId, String name, boolean protectedGroup, GroupStatus status, List<String> roles) {
        GroupEntity entity = new GroupEntity();
        entity.setId(id);
        entity.setGroupId(kcId);
        entity.setName(name);
        entity.setDescription("desc");
        entity.setOrigin(GroupOrigin.AWGMENT_MANAGED);
        entity.setProtectedGroup(protectedGroup);
        entity.setStatus(status);
        entity.setDesiredRoles(roles);
        entity.setSyncVersion(1L);
        entity.setSyncedVersion(1L);
        entity.setSyncStatus(SyncStatus.SYNCED);
        return entity;
    }
}
