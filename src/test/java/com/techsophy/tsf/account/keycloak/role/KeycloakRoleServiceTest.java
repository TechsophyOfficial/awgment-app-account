package com.techsophy.tsf.account.keycloak.role;

import com.techsophy.tsf.account.audit.AuditOutcome;
import com.techsophy.tsf.account.audit.SecurityAuditService;
import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import com.techsophy.tsf.account.governance.RoleCompositeExpander;
import com.techsophy.tsf.account.governance.RoleGovernancePolicy;
import com.techsophy.tsf.account.keycloak.KeycloakRoleScope;
import com.techsophy.tsf.account.keycloak.KeycloakRoleSummary;
import com.techsophy.tsf.account.keycloak.KeycloakUserSyncClient;
import com.techsophy.tsf.account.keycloak.role.dto.CreateClientRoleRequest;
import com.techsophy.tsf.account.keycloak.role.dto.KeycloakRoleResponse;
import com.techsophy.tsf.account.security.AwgmentSecurityProperties;
import com.techsophy.tsf.account.tenant.dto.PageResponse;
import com.techsophy.tsf.account.user.CallerPrincipal;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

class KeycloakRoleServiceTest {

    private KeycloakUserSyncClient keycloakUserSyncClient;
    private AwgmentSecurityProperties securityProperties;
    private SecurityAuditService securityAuditService;
    private KeycloakRoleService roleService;

    @BeforeEach
    void setUp() {
        keycloakUserSyncClient = mock(KeycloakUserSyncClient.class);
        securityProperties = new AwgmentSecurityProperties();
        securityAuditService = mock(SecurityAuditService.class);

        Map<String, List<String>> compositeGraph = Map.of(
                "tier1-bundle", List.of("awgment-account-admin"),
                "tier2-acl-bundle", List.of("awgment-acl-read", "viewer"),
                "tier3-bundle", List.of("editor", "viewer")
        );
        RoleCompositeExpander expander = (realm, directRoles) ->
                RoleGovernancePolicy.expandClosureBfs(directRoles, r -> compositeGraph.getOrDefault(r, List.of()));
        RoleGovernancePolicy policy = new RoleGovernancePolicy(expander);

        roleService = new KeycloakRoleService(
                keycloakUserSyncClient,
                policy,
                securityProperties,
                securityAuditService
        );
    }

    @Test
    void listRolesShouldFilterPaginateComputeEffectiveTiersAndAssignableFlags() {
        when(keycloakUserSyncClient.listManageableRoles("acme")).thenReturn(List.of(
                new KeycloakRoleSummary("r1", "awgment-account-admin", "Approver", KeycloakRoleScope.CLIENT, "awgment-account", false),
                new KeycloakRoleSummary("r2", "awgment-account-all", "All operator", KeycloakRoleScope.CLIENT, "awgment-account", false),
                new KeycloakRoleSummary("r3", "tier1-bundle", "Composite Tier 1", KeycloakRoleScope.REALM, null, true),
                new KeycloakRoleSummary("r4", "tier2-acl-bundle", "Composite ACL Read", KeycloakRoleScope.CLIENT, "awgment-app-client", true),
                new KeycloakRoleSummary("r5", "tier3-bundle", "Composite App", KeycloakRoleScope.CLIENT, "awgment-app-client", true),
                new KeycloakRoleSummary("r6", "viewer", "App viewer", KeycloakRoleScope.CLIENT, "awgment-app-client", false)
        ));

        CallerPrincipal operatorWithAll = new CallerPrincipal(
                "op-sub", "acme", Set.of("awgment-account-all"), false);

        PageResponse<KeycloakRoleResponse> allPage = roleService.listRoles(
                null, null, null, 0, 50, operatorWithAll);
        assertThat(allPage.totalElements()).isEqualTo(6);
        assertThat(allPage.totalPages()).isEqualTo(1);
        assertThat(allPage.content()).hasSize(6);

        Map<String, KeycloakRoleResponse> byName = allPage.content().stream()
                .collect(java.util.stream.Collectors.toMap(KeycloakRoleResponse::name, r -> r));

        assertThat(byName.get("awgment-account-admin").tier()).isEqualTo(1);
        assertThat(byName.get("awgment-account-admin").assignableByCaller()).isFalse();

        assertThat(byName.get("awgment-account-all").tier()).isEqualTo(2);
        assertThat(byName.get("awgment-account-all").assignableByCaller()).isTrue();

        assertThat(byName.get("tier1-bundle").tier()).isEqualTo(1);
        assertThat(byName.get("tier1-bundle").assignableByCaller()).isFalse();

        assertThat(byName.get("tier2-acl-bundle").tier()).isEqualTo(2);
        assertThat(byName.get("tier2-acl-bundle").assignableByCaller()).isFalse();

        assertThat(byName.get("tier3-bundle").tier()).isEqualTo(3);
        assertThat(byName.get("tier3-bundle").assignableByCaller()).isTrue();

        assertThat(byName.get("viewer").tier()).isEqualTo(3);
        assertThat(byName.get("viewer").assignableByCaller()).isTrue();

        // Filter by scope, clientName, q, and paginate
        PageResponse<KeycloakRoleResponse> filtered = roleService.listRoles(
                KeycloakRoleScope.CLIENT, "  awgment-app-client ", "bundle", 0, 1, operatorWithAll);
        assertThat(filtered.totalElements()).isEqualTo(2);
        assertThat(filtered.totalPages()).isEqualTo(2);
        assertThat(filtered.content()).hasSize(1);

        // Out-of-range page returns empty content cleanly
        PageResponse<KeycloakRoleResponse> emptyTail = roleService.listRoles(
                KeycloakRoleScope.REALM, "awgment-app-client", null, 5, 10, operatorWithAll);
        assertThat(emptyTail.content()).isEmpty();
        assertThat(emptyTail.totalElements()).isZero();
        assertThat(emptyTail.totalPages()).isZero();

        // Blank clientName / blank q and matching by description (with null description edge case)
        when(keycloakUserSyncClient.listManageableRoles("acme")).thenReturn(List.of(
                new KeycloakRoleSummary("r1", "alpha", null, KeycloakRoleScope.CLIENT, "awgment-app-client", false),
                new KeycloakRoleSummary("r2", "special-role", "Special desc match", KeycloakRoleScope.REALM, null, false)
        ));
        PageResponse<KeycloakRoleResponse> byDesc = roleService.listRoles(
                null, "   ", "special", 0, 50, operatorWithAll);
        assertThat(byDesc.content()).hasSize(1);
        assertThat(byDesc.content().getFirst().id()).isEqualTo("r2");

        PageResponse<KeycloakRoleResponse> blankQuery = roleService.listRoles(
                null, null, "   ", 0, 50, operatorWithAll);
        assertThat(blankQuery.content()).hasSize(2);

        // Nit-2: Blank/null summary names must be filtered BEFORE pagination slicing so page size is not under-filled
        when(keycloakUserSyncClient.listManageableRoles("acme")).thenReturn(List.of(
                new KeycloakRoleSummary("r-blank", "   ", "Blank", KeycloakRoleScope.REALM, null, false),
                new KeycloakRoleSummary("r-null", null, "Null", KeycloakRoleScope.REALM, null, false),
                new KeycloakRoleSummary("r-1", "alpha", "Alpha", KeycloakRoleScope.CLIENT, "awgment-app-client", false),
                new KeycloakRoleSummary("r-2", "beta", "Beta", KeycloakRoleScope.CLIENT, "awgment-app-client", false)
        ));
        PageResponse<KeycloakRoleResponse> pageZero = roleService.listRoles(
                null, null, null, 0, 2, operatorWithAll);
        assertThat(pageZero.totalElements()).isEqualTo(2);
        assertThat(pageZero.totalPages()).isEqualTo(1);
        assertThat(pageZero.content()).extracting(KeycloakRoleResponse::name)
                .containsExactly("alpha", "beta");
    }

    @Test
    void listRolesShouldRejectInvalidPaginationBounds() {
        CallerPrincipal caller = new CallerPrincipal("op-sub", "acme", Set.of("awgment-account-read"), false);

        assertThatThrownBy(() -> roleService.listRoles(null, null, null, -1, 50, caller))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.VALIDATION_FAILED);

        assertThatThrownBy(() -> roleService.listRoles(null, null, null, 0, 0, caller))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.VALIDATION_FAILED);

        assertThatThrownBy(() -> roleService.listRoles(null, null, null, 0, 201, caller))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.VALIDATION_FAILED);

        verifyNoInteractions(keycloakUserSyncClient);
    }

    @Test
    void createClientRoleShouldValidateManageableClientReservedNamesAndAuditOnSuccess() {
        CallerPrincipal operator = new CallerPrincipal(
                "op-sub", "acme", Set.of("awgment-account-create-or-update"), false);

        // Forbidden clients (trusted client, builtin clients, unlisted client, null client)
        assertThatThrownBy(() -> roleService.createClientRole(
                null, new CreateClientRoleRequest("qa-role", null), operator))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.FORBIDDEN_CLIENT);
        for (String forbiddenClient : List.of("awgment-account", "realm-management", "admin-cli", "other-client")) {
            assertThatThrownBy(() -> roleService.createClientRole(
                    forbiddenClient, new CreateClientRoleRequest("qa-role", "desc"), operator))
                    .isInstanceOf(ApiException.class)
                    .extracting(ex -> ((ApiException) ex).errorCode())
                    .isEqualTo(ApiErrorCode.FORBIDDEN_CLIENT);
        }

        // Reserved role prefixes & names
        for (String reservedRole : List.of(
                "awgment-custom", "AWGMENT-ADMIN", "default-roles-acme", "offline_access", "UMA_AUTHORIZATION")) {
            assertThatThrownBy(() -> roleService.createClientRole(
                    "awgment-app-client", new CreateClientRoleRequest(reservedRole, null), operator))
                    .isInstanceOf(ApiException.class)
                    .extracting(ex -> ((ApiException) ex).errorCode())
                    .isEqualTo(ApiErrorCode.RESERVED_ROLE_NAME);
        }
        verifyNoInteractions(keycloakUserSyncClient);

        // Happy path
        when(keycloakUserSyncClient.createClientRole("acme", "awgment-app-client", "qa-reviewer", "QA Reviewer"))
                .thenReturn(new KeycloakRoleSummary(
                        "role-id-1", "qa-reviewer", "QA Reviewer", KeycloakRoleScope.CLIENT, "awgment-app-client", false));

        KeycloakRoleResponse created = roleService.createClientRole(
                "awgment-app-client", new CreateClientRoleRequest("qa-reviewer", "  QA Reviewer  "), operator);

        assertThat(created.id()).isEqualTo("role-id-1");
        assertThat(created.name()).isEqualTo("qa-reviewer");
        assertThat(created.scope()).isEqualTo(KeycloakRoleScope.CLIENT);
        assertThat(created.clientName()).isEqualTo("awgment-app-client");
        assertThat(created.composite()).isFalse();
        assertThat(created.tier()).isEqualTo(3);
        assertThat(created.assignableByCaller()).isTrue();

        verify(securityAuditService).recordIsolated(
                eq("KEYCLOAK_CLIENT_ROLE_CREATED"),
                eq("KEYCLOAK_ROLE"),
                eq("qa-reviewer"),
                eq(AuditOutcome.SUCCESS),
                eq("op-sub"),
                isNull(),
                any()
        );

        // Blank description normalizes to null
        when(keycloakUserSyncClient.createClientRole("acme", "awgment-app-client", "qa-2", null))
                .thenReturn(new KeycloakRoleSummary(
                        "role-id-2", "qa-2", null, KeycloakRoleScope.CLIENT, "awgment-app-client", false));
        KeycloakRoleResponse noDesc = roleService.createClientRole(
                "awgment-app-client", new CreateClientRoleRequest("qa-2", "   "), operator);
        assertThat(noDesc.description()).isNull();
    }
}
