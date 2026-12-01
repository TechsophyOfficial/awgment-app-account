package com.techsophy.tsf.account.keycloak.role;

import com.techsophy.tsf.account.audit.AuditOutcome;
import com.techsophy.tsf.account.audit.SecurityAuditService;
import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import com.techsophy.tsf.account.governance.RoleCompositeExpander;
import com.techsophy.tsf.account.governance.RoleGovernancePolicy;
import com.techsophy.tsf.account.keycloak.KeycloakGroupInspection;
import com.techsophy.tsf.account.keycloak.KeycloakUserSyncClient;
import com.techsophy.tsf.account.keycloak.role.dto.UpdateUserGroupsRequest;
import com.techsophy.tsf.account.keycloak.role.dto.UpdateUserRolesRequest;
import com.techsophy.tsf.account.outbox.OutboxService;
import com.techsophy.tsf.account.user.CallerPrincipal;
import com.techsophy.tsf.account.user.IdentitySource;
import com.techsophy.tsf.account.user.ProvisioningMode;
import com.techsophy.tsf.account.user.SyncStatus;
import com.techsophy.tsf.account.user.UserEntity;
import com.techsophy.tsf.account.user.UserRepository;
import com.techsophy.tsf.account.user.UserStatus;
import com.techsophy.tsf.account.user.dto.UserResponse;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.InOrder;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

class KeycloakUserSyncServiceTest {

    private UserRepository userRepository;
    private OutboxService outboxService;
    private SecurityAuditService securityAuditService;
    private KeycloakUserSyncClient keycloakUserSyncClient;
    private KeycloakUserSyncService syncService;

    @BeforeEach
    void setUp() {
        userRepository = mock(UserRepository.class);
        outboxService = mock(OutboxService.class);
        securityAuditService = mock(SecurityAuditService.class);
        keycloakUserSyncClient = mock(KeycloakUserSyncClient.class);

        Map<String, List<String>> compositeGraph = Map.of(
                "composite-tier1", List.of("awgment-account-admin"),
                "composite-tier2-acl", List.of("awgment-acl-read")
        );
        RoleCompositeExpander expander = (realm, directRoles) ->
                RoleGovernancePolicy.expandClosureBfs(directRoles, r -> compositeGraph.getOrDefault(r, List.of()));
        RoleGovernancePolicy policy = new RoleGovernancePolicy(expander);

        KeycloakUserSyncPersistenceService persistenceService = new KeycloakUserSyncPersistenceService(
                userRepository, outboxService, securityAuditService);

        syncService = new KeycloakUserSyncService(
                userRepository,
                persistenceService,
                roleGovernancePolicy(policy),
                keycloakUserSyncClient,
                outboxService
        );
    }

    private static RoleGovernancePolicy roleGovernancePolicy(RoleGovernancePolicy policy) {
        return policy;
    }

    @Test
    void updateUserRolesShouldEnforceGuardsGovernanceCanonicalOrderAndAsyncDispatch() {
        CallerPrincipal operator = new CallerPrincipal(
                "op-sub", "acme", Set.of("awgment-account-all"), false);

        // 1. Not found -> 404
        when(userRepository.findById(999L)).thenReturn(Optional.empty());
        assertThatThrownBy(() -> syncService.updateUserRoles(
                999L, new UpdateUserRolesRequest(0L, List.of("viewer")), operator))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.RESOURCE_NOT_FOUND);

        // 2. System user -> 403 ACCESS_DENIED
        UserEntity sysUser = user(1L, null, "system", List.of(), null, 0L);
        when(userRepository.findById(1L)).thenReturn(Optional.of(sysUser));
        assertThatThrownBy(() -> syncService.updateUserRoles(
                1L, new UpdateUserRolesRequest(0L, List.of("viewer")), operator))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.ACCESS_DENIED);

        // 3. Self action -> 403 SELF_ACTION_FORBIDDEN
        UserEntity selfUser = user(2001L, "op-sub", "op", List.of("awgment-account-all"), null, 0L);
        when(userRepository.findById(2001L)).thenReturn(Optional.of(selfUser));
        assertThatThrownBy(() -> syncService.updateUserRoles(
                2001L, new UpdateUserRolesRequest(0L, List.of("viewer")), operator))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.SELF_ACTION_FORBIDDEN);

        // 4. Target holding live KC Tier 1 role -> 403 ROLE_ESCALATION_FORBIDDEN
        UserEntity alice = user(2002L, "kc-alice", "alice", List.of("viewer"), null, 1L);
        when(userRepository.findById(2002L)).thenReturn(Optional.of(alice));
        when(keycloakUserSyncClient.fetchUserEffectiveRoles("acme", "kc-alice"))
                .thenReturn(Set.of("viewer", "awgment-account-admin"));
        assertThatThrownBy(() -> syncService.updateUserRoles(
                2002L, new UpdateUserRolesRequest(1L, List.of("editor")), operator))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.ROLE_ESCALATION_FORBIDDEN);

        // 5. Unknown role in KC -> 400 VALIDATION_FAILED
        when(keycloakUserSyncClient.fetchUserEffectiveRoles("acme", "kc-alice")).thenReturn(Set.of("viewer"));
        when(keycloakUserSyncClient.findMissingRoleNames("acme", List.of("editor", "missing-role")))
                .thenReturn(Set.of("missing-role"));
        assertThatThrownBy(() -> syncService.updateUserRoles(
                2002L, new UpdateUserRolesRequest(1L, List.of("editor", "missing-role")), operator))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.VALIDATION_FAILED);

        // 6. Composite-hidden Tier 1 / unowned Tier 2 -> 403 ROLE_ESCALATION_FORBIDDEN
        when(keycloakUserSyncClient.findMissingRoleNames("acme", List.of("composite-tier1"))).thenReturn(Set.of());
        assertThatThrownBy(() -> syncService.updateUserRoles(
                2002L, new UpdateUserRolesRequest(1L, List.of("composite-tier1")), operator))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.ROLE_ESCALATION_FORBIDDEN);

        when(keycloakUserSyncClient.findMissingRoleNames("acme", List.of("composite-tier2-acl"))).thenReturn(Set.of());
        assertThatThrownBy(() -> syncService.updateUserRoles(
                2002L, new UpdateUserRolesRequest(1L, List.of("composite-tier2-acl")), operator))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.ROLE_ESCALATION_FORBIDDEN);

        // 7. Optimistic lock @Version mismatch -> 409 CONCURRENT_MODIFICATION
        when(keycloakUserSyncClient.findMissingRoleNames("acme", List.of("editor"))).thenReturn(Set.of());
        assertThatThrownBy(() -> syncService.updateUserRoles(
                2002L, new UpdateUserRolesRequest(99L, List.of("editor")), operator))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.CONCURRENT_MODIFICATION);
        verifyNoInteractions(outboxService);

        // 8. Happy path: canonical lock order (enqueueUserReconcile BEFORE saveAndFlush), audit, async dispatch(3)
        when(userRepository.saveAndFlush(any(UserEntity.class))).thenAnswer(inv -> inv.getArgument(0));
        doThrow(new RuntimeException("async busy")).when(outboxService).dispatchPendingBatchAsync("acme", 3);

        UserResponse updated = syncService.updateUserRoles(
                2002L, new UpdateUserRolesRequest(1L, List.of("editor", "editor", "awgment-user")), operator);
        assertThat(updated.desiredRoles()).containsExactly("editor", "awgment-user");
        assertThat(updated.syncStatus()).isEqualTo(SyncStatus.PENDING_SYNC);

        InOrder order = inOrder(outboxService, userRepository);
        order.verify(outboxService).enqueueUserReconcile(2002L, 2L);
        order.verify(userRepository).saveAndFlush(any(UserEntity.class));
        verify(securityAuditService).record(
                eq("USER_ROLES_UPDATED"), eq("USER"), eq("2002"),
                eq(AuditOutcome.SUCCESS), eq("op-sub"), isNull(), any());
        verify(outboxService).dispatchPendingBatchAsync("acme", 3);
    }

    @Test
    void updateUserGroupsShouldInspectAddedAndRemovedAncestorsEnforceGovernanceAndPersist() {
        CallerPrincipal operator = new CallerPrincipal(
                "op-sub", "acme", Set.of("awgment-account-all"), false);

        UserEntity bob = user(2003L, "kc-bob", "bob", List.of("awgment-user"), List.of("g-keep", "g-remove"), 2L);
        when(userRepository.findById(2003L)).thenReturn(Optional.of(bob));
        when(keycloakUserSyncClient.fetchUserEffectiveRoles("acme", "kc-bob")).thenReturn(Set.of("awgment-user"));
        when(keycloakUserSyncClient.fetchUserGroupIds("acme", "kc-bob")).thenReturn(Set.of("g-keep", "g-kc-remove"));

        // 1. Missing group in KC -> 404 RESOURCE_NOT_FOUND
        when(keycloakUserSyncClient.inspectGroupWithAncestors("acme", "g-missing"))
                .thenThrow(new ApiException(ApiErrorCode.RESOURCE_NOT_FOUND, "missing group"));
        assertThatThrownBy(() -> syncService.updateUserGroups(
                2003L, new UpdateUserGroupsRequest(2L, List.of("g-keep", "g-missing")), operator))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.RESOURCE_NOT_FOUND);

        // 2. Added group inheriting Tier 1 role from ancestor -> 403 ROLE_ESCALATION_FORBIDDEN
        when(keycloakUserSyncClient.inspectGroupWithAncestors("acme", "g-add-bad"))
                .thenReturn(new KeycloakGroupInspection(
                        "g-add-bad", "child", "/parent/child", List.of("g-parent"),
                        Set.of("viewer", "composite-tier1"), Set.of("viewer", "composite-tier1", "awgment-account-admin")));
        when(keycloakUserSyncClient.inspectGroupWithAncestors("acme", "g-remove"))
                .thenReturn(new KeycloakGroupInspection(
                        "g-remove", "rem", "/rem", List.of(), Set.of("viewer"), Set.of("viewer")));
        when(keycloakUserSyncClient.inspectGroupWithAncestors("acme", "g-kc-remove"))
                .thenReturn(new KeycloakGroupInspection(
                        "g-kc-remove", "kcrem", "/kcrem", List.of(), Set.of("editor"), Set.of("editor")));

        assertThatThrownBy(() -> syncService.updateUserGroups(
                2003L, new UpdateUserGroupsRequest(2L, List.of("g-keep", "g-add-bad")), operator))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.ROLE_ESCALATION_FORBIDDEN);

        // 3. Removed group conferring unowned Tier 2 role -> 403 ROLE_ESCALATION_FORBIDDEN
        when(keycloakUserSyncClient.inspectGroupWithAncestors("acme", "g-add-ok"))
                .thenReturn(new KeycloakGroupInspection(
                        "g-add-ok", "ok", "/ok", List.of(), Set.of("editor"), Set.of("editor")));
        when(keycloakUserSyncClient.inspectGroupWithAncestors("acme", "g-kc-remove"))
                .thenReturn(new KeycloakGroupInspection(
                        "g-kc-remove", "kcrem", "/kcrem", List.of(),
                        Set.of("awgment-acl-read"), Set.of("awgment-acl-read")));

        assertThatThrownBy(() -> syncService.updateUserGroups(
                2003L, new UpdateUserGroupsRequest(2L, List.of("g-keep", "g-add-ok")), operator))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.ROLE_ESCALATION_FORBIDDEN);

        // 4. Happy path: Tier 3 added & removed groups -> enqueueUserReconcile BEFORE saveAndFlush + dispatch(3)
        when(keycloakUserSyncClient.inspectGroupWithAncestors("acme", "g-kc-remove"))
                .thenReturn(new KeycloakGroupInspection(
                        "g-kc-remove", "kcrem", "/kcrem", List.of(), Set.of("viewer"), Set.of("viewer")));
        when(userRepository.saveAndFlush(any(UserEntity.class))).thenAnswer(inv -> inv.getArgument(0));

        UserResponse updated = syncService.updateUserGroups(
                2003L, new UpdateUserGroupsRequest(2L, List.of("g-keep", "g-add-ok")), operator);
        assertThat(updated.desiredGroups()).containsExactly("g-keep", "g-add-ok");
        assertThat(updated.syncStatus()).isEqualTo(SyncStatus.PENDING_SYNC);

        InOrder order = inOrder(outboxService, userRepository);
        order.verify(outboxService).enqueueUserReconcile(2003L, 2L);
        order.verify(userRepository).saveAndFlush(any(UserEntity.class));
        verify(securityAuditService).record(
                eq("USER_GROUPS_UPDATED"), eq("USER"), eq("2003"),
                eq(AuditOutcome.SUCCESS), eq("op-sub"), isNull(), any());
        verify(outboxService).dispatchPendingBatchAsync("acme", 3);
        verify(keycloakUserSyncClient, never()).inspectGroupWithAncestors("acme", "g-keep");
    }

    @Test
    void shouldHandleNullSubNullListsBlankPublicTenantsAndPersistenceEdgeCases() {
        // DTO null list branches
        UpdateUserRolesRequest nullRolesReq = new UpdateUserRolesRequest(0L, null);
        UpdateUserGroupsRequest nullGroupsReq = new UpdateUserGroupsRequest(0L, null);
        assertThat(nullRolesReq.roles()).isNull();
        assertThat(nullGroupsReq.groups()).isNull();

        KeycloakGroupInspection nullFieldsInspection = new KeycloakGroupInspection(
                "g-1", "g", "/g", null, null, null);
        assertThat(nullFieldsInspection.ancestorIds()).isEmpty();
        assertThat(nullFieldsInspection.directAndInheritedRoles()).isEmpty();
        assertThat(nullFieldsInspection.effectiveExpandedRoles()).isEmpty();

        // Unbound user (null desiredRoles, null desiredGroups, null keycloakSub, null syncVersion) in public/blank tenant
        CallerPrincipal publicCaller = new CallerPrincipal("op-sub", "public", Set.of("awgment-account-all"), false);
        UserEntity unbound = user(3001L, null, "unbound", null, null, 0L);
        unbound.setSyncVersion(null);
        when(userRepository.findById(3001L)).thenReturn(Optional.of(unbound));
        when(keycloakUserSyncClient.findMissingRoleNames("public", List.of("viewer"))).thenReturn(Set.of());
        when(userRepository.saveAndFlush(any(UserEntity.class))).thenAnswer(inv -> inv.getArgument(0));

        UserResponse roleRes = syncService.updateUserRoles(
                3001L, new UpdateUserRolesRequest(0L, List.of("viewer")), publicCaller);
        assertThat(roleRes.desiredRoles()).containsExactly("viewer");

        // Blank tenant & null live KC returns
        CallerPrincipal blankTenantCaller = new CallerPrincipal("op-sub", "  ", Set.of("awgment-account-all"), false);
        UserEntity blankGroupUser = user(3002L, "kc-3002", "bgu", List.of(), java.util.Arrays.asList(" ", null), 0L);
        when(userRepository.findById(3002L)).thenReturn(Optional.of(blankGroupUser));
        when(keycloakUserSyncClient.fetchUserEffectiveRoles("  ", "kc-3002")).thenReturn(null);
        when(keycloakUserSyncClient.fetchUserGroupIds("  ", "kc-3002")).thenReturn(null);
        when(keycloakUserSyncClient.inspectGroupWithAncestors("  ", "g-1")).thenReturn(null);

        UserResponse grpRes = syncService.updateUserGroups(
                3002L, new UpdateUserGroupsRequest(0L, List.of("g-1")), blankTenantCaller);
        assertThat(grpRes.desiredGroups()).containsExactly("g-1");
        verify(outboxService, never()).dispatchPendingBatchAsync(any(), eq(3));

        // Persistence service direct edge cases: missing user inside TX + null assertNotSystemUser
        KeycloakUserSyncPersistenceService.assertNotSystemUser(null);
        when(userRepository.findById(404L)).thenReturn(Optional.empty());
        assertThatThrownBy(() -> new KeycloakUserSyncPersistenceService(
                userRepository, outboxService, securityAuditService)
                .updateUserRolesTx(404L, 0L, List.of(), publicCaller))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.RESOURCE_NOT_FOUND);
    }

    private static UserEntity user(
            Long id, String keycloakSub, String userName, List<String> desiredRoles, List<String> desiredGroups, Long ver) {
        UserEntity entity = new UserEntity();
        entity.setId(id);
        entity.setKeycloakSub(keycloakSub);
        entity.setUserName(userName);
        entity.setEmailId(userName + "@" + "acme.invalid");
        entity.setIdentitySource(IdentitySource.KEYCLOAK_LOCAL);
        entity.setProvisioningMode(ProvisioningMode.DIRECT_OPERATOR);
        entity.setStatus(UserStatus.ACTIVE);
        entity.setDesiredRoles(desiredRoles);
        entity.setDesiredGroups(desiredGroups);
        entity.setSyncVersion(1L);
        entity.setSyncedVersion(1L);
        entity.setSyncStatus(SyncStatus.SYNCED);
        entity.setOptLockVersion(ver);
        return entity;
    }
}
