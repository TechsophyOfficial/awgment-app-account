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
import org.springframework.test.util.ReflectionTestUtils;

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

        // 2. Added group conferring Tier 1 role from ancestor -> 403 ROLE_ESCALATION_FORBIDDEN
        when(keycloakUserSyncClient.inspectGroupWithAncestors("acme", "g-keep"))
                .thenReturn(new KeycloakGroupInspection(
                        "g-keep", "keep", "/keep", List.of(), Set.of("viewer"), Set.of("viewer")));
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
        verify(keycloakUserSyncClient, org.mockito.Mockito.atLeastOnce()).inspectGroupWithAncestors("acme", "g-keep");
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

        // Persistence service direct edge cases: missing user inside TX + version mismatch inside TX + UserEntityGuards
        com.techsophy.tsf.account.user.UserEntityGuards.assertNotSystemUser(null);
        com.techsophy.tsf.account.user.UserEntityGuards.assertNotSystemUser(null, " ");
        UserEntity sysGuardCheck = user(1L, null, "system", List.of(), null, 0L);
        assertThatThrownBy(() -> com.techsophy.tsf.account.user.UserEntityGuards.assertNotSystemUser(sysGuardCheck, null))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.ACCESS_DENIED);
        KeycloakUserSyncPersistenceService directPersistence = new KeycloakUserSyncPersistenceService(
                userRepository, outboxService, securityAuditService);
        UserEntity versionTarget = user(405L, "kc-405", "vtarget", List.of(), null, 3L);
        when(userRepository.findById(405L)).thenReturn(Optional.of(versionTarget));
        assertThatThrownBy(() -> directPersistence.updateUserRolesTx(405L, 1L, List.of(), publicCaller))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.CONCURRENT_MODIFICATION);
        when(userRepository.findById(404L)).thenReturn(Optional.empty());
        assertThatThrownBy(() -> directPersistence
                .updateUserRolesTx(404L, 0L, List.of(), publicCaller))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.RESOURCE_NOT_FOUND);

        // TargetUserGovernanceResolver edge cases (null target, blank roles/groups, null inspection)
        com.techsophy.tsf.account.governance.TargetUserGovernanceResolver resolver =
                new com.techsophy.tsf.account.governance.TargetUserGovernanceResolver(keycloakUserSyncClient);
        assertThat(resolver.resolveTargetEffectiveRoles("acme", null)).isEmpty();
        UserEntity blankEntriesTarget = user(406L, null, "blank.entries",
                java.util.Arrays.asList(null, " "), java.util.Arrays.asList(null, " "), 0L);
        assertThat(resolver.resolveTargetEffectiveRoles("acme", blankEntriesTarget)).isEmpty();
    }

    @Test
    void pr1Pr2Pr8ShouldPreventGroupRoleLaunderingFalseLockoutUnboundDesiredGroupsAndMissingCaller() {
        CallerPrincipal operator = new CallerPrincipal(
                "op-sub", "acme", Set.of("awgment-account-all"), false);
        CallerPrincipal approver = new CallerPrincipal(
                "app-sub", "acme", Set.of("awgment-account-admin"), false);

        // PR-8: Null or blank caller subject fails upfront with 401 INVALID_TOKEN before hitting DB or Keycloak
        assertThatThrownBy(() -> syncService.updateUserRoles(
                2002L, new UpdateUserRolesRequest(0L, List.of("viewer")), null))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.INVALID_TOKEN);
        assertThatThrownBy(() -> syncService.updateUserGroups(
                2002L, new UpdateUserGroupsRequest(0L, List.of()), new CallerPrincipal("  ", "acme", Set.of("awgment-account-all"), false)))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.INVALID_TOKEN);

        // PR-1 (a): Target inherits unowned Tier 2 role (awgment-acl-read) via KC group, while desiredRoles == null
        // and fetchUserDirectRoles only has ["awgment-user"]. Operator must NOT launder awgment-acl-read into direct roles!
        UserEntity groupInheritedTarget = user(4001L, "kc-grp-inherited", "grpuser", null, List.of("g-acl"), 1L);
        when(userRepository.findById(4001L)).thenReturn(Optional.of(groupInheritedTarget));
        when(keycloakUserSyncClient.fetchUserEffectiveRoles("acme", "kc-grp-inherited"))
                .thenReturn(Set.of("awgment-user", "awgment-acl-read"));
        when(keycloakUserSyncClient.fetchUserDirectRoles("acme", "kc-grp-inherited"))
                .thenReturn(Set.of("awgment-user"));
        when(keycloakUserSyncClient.inspectGroupWithAncestors("acme", "g-acl"))
                .thenReturn(new KeycloakGroupInspection(
                        "g-acl", "acl-grp", "/acl-grp", List.of(), Set.of("awgment-acl-read"), Set.of("awgment-acl-read")));
        when(keycloakUserSyncClient.inspectGroupsWithAncestors("acme", Set.of("g-acl")))
                .thenReturn(Map.of("g-acl", new KeycloakGroupInspection(
                        "g-acl", "acl-grp", "/acl-grp", List.of(), Set.of("awgment-acl-read"), Set.of("awgment-acl-read"))));
        when(keycloakUserSyncClient.findMissingRoleNames("acme", List.of("awgment-user", "awgment-acl-read")))
                .thenReturn(Set.of());

        assertThatThrownBy(() -> syncService.updateUserRoles(
                4001L, new UpdateUserRolesRequest(1L, List.of("awgment-user", "awgment-acl-read")), operator))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.ROLE_ESCALATION_FORBIDDEN);

        // PR-1 (b): Approver / Operator CAN assign Tier 3 roles to user who inherits Tier 2 role from group without false lockout!
        when(keycloakUserSyncClient.findMissingRoleNames("acme", List.of("awgment-user", "viewer")))
                .thenReturn(Set.of());
        when(userRepository.saveAndFlush(any(UserEntity.class))).thenAnswer(inv -> inv.getArgument(0));
        UserResponse noLockoutByOp = syncService.updateUserRoles(
                4001L, new UpdateUserRolesRequest(1L, List.of("awgment-user", "viewer")), operator);
        assertThat(noLockoutByOp.desiredRoles()).containsExactly("awgment-user", "viewer");

        // Reset desiredRoles back to null to also test Approver assigning Tier 3 roles without false lockout
        groupInheritedTarget.setDesiredRoles(null);
        groupInheritedTarget.setOptLockVersion(2L);
        UserResponse noLockoutByApp = syncService.updateUserRoles(
                4001L, new UpdateUserRolesRequest(2L, List.of("awgment-user", "viewer")), approver);
        assertThat(noLockoutByApp.desiredRoles()).containsExactly("awgment-user", "viewer");

        // PR-2: Unbound / pending-sync user (keycloakSub == null) holding a Tier 1 group in desiredGroups must be protected!
        UserEntity unboundTier1GroupUser = user(4002L, null, "unbound.t1grp", List.of("awgment-user"), List.of("g-t1"), 0L);
        unboundTier1GroupUser.setSyncStatus(SyncStatus.PENDING_SYNC);
        when(userRepository.findById(4002L)).thenReturn(Optional.of(unboundTier1GroupUser));
        when(keycloakUserSyncClient.inspectGroupWithAncestors("acme", "g-t1"))
                .thenReturn(new KeycloakGroupInspection(
                        "g-t1", "sec", "/sec", List.of(), Set.of("awgment-account-admin"), Set.of("awgment-account-admin")));
        when(keycloakUserSyncClient.inspectGroupsWithAncestors("acme", Set.of("g-t1")))
                .thenReturn(Map.of("g-t1", new KeycloakGroupInspection(
                        "g-t1", "sec", "/sec", List.of(), Set.of("awgment-account-admin"), Set.of("awgment-account-admin"))));
        when(keycloakUserSyncClient.findMissingRoleNames("acme", List.of("viewer"))).thenReturn(Set.of());

        assertThatThrownBy(() -> syncService.updateUserRoles(
                4002L, new UpdateUserRolesRequest(0L, List.of("viewer")), operator))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.ROLE_ESCALATION_FORBIDDEN);
        assertThatThrownBy(() -> syncService.updateUserGroups(
                4002L, new UpdateUserGroupsRequest(0L, List.of("g-t1")), operator))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.ROLE_ESCALATION_FORBIDDEN);

        // PR-8: Stale version in updateUserRoles / updateUserGroups fails BEFORE calling Keycloak
        UserEntity staleCheckUser = user(4003L, "kc-4003", "stale.check", List.of("awgment-user"), List.of(), 5L);
        when(userRepository.findById(4003L)).thenReturn(Optional.of(staleCheckUser));
        assertThatThrownBy(() -> syncService.updateUserRoles(
                4003L, new UpdateUserRolesRequest(1L, List.of("viewer")), operator))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.CONCURRENT_MODIFICATION);
        verify(keycloakUserSyncClient, never()).fetchUserEffectiveRoles("acme", "kc-4003");
        assertThatThrownBy(() -> syncService.updateUserGroups(
                4003L, new UpdateUserGroupsRequest(1L, List.of()), operator))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.CONCURRENT_MODIFICATION);
        verify(keycloakUserSyncClient, never()).fetchUserGroupIds("acme", "kc-4003");

        // validateAndExpandRoles non-null path (both missing roles and happy path)
        UserEntity batchValidatedUser = user(4004L, "kc-4004", "batch.val", List.of("awgment-user"), List.of(), 0L);
        when(userRepository.findById(4004L)).thenReturn(Optional.of(batchValidatedUser));
        when(keycloakUserSyncClient.fetchUserEffectiveRoles("acme", "kc-4004")).thenReturn(Set.of("awgment-user"));
        when(keycloakUserSyncClient.validateAndExpandRoles(eq("acme"), eq(List.of("ghost")), any()))
                .thenReturn(new com.techsophy.tsf.account.keycloak.RoleValidationAndClosures(
                        Set.of("ghost"), Map.of("awgment-account-all", Set.of("awgment-account-all"))));
        assertThatThrownBy(() -> syncService.updateUserRoles(
                4004L, new UpdateUserRolesRequest(0L, List.of("ghost")), operator))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.VALIDATION_FAILED);

        when(keycloakUserSyncClient.validateAndExpandRoles(eq("acme"), eq(List.of("viewer")), any()))
                .thenReturn(new com.techsophy.tsf.account.keycloak.RoleValidationAndClosures(
                        Set.of(), Map.of(
                                "awgment-account-all", Set.of("awgment-account-all"),
                                "awgment-user", Set.of("awgment-user"),
                                "viewer", Set.of("viewer"))));
        UserResponse batchOk = syncService.updateUserRoles(
                4004L, new UpdateUserRolesRequest(0L, List.of("viewer")), operator);
        assertThat(batchOk.desiredRoles()).containsExactly("viewer");

        // fetchUserDirectRoles returning null + updateUserGroups using batched inspectGroupsWithAncestors
        UserEntity nullDirectUser = user(4005L, "kc-4005", "null.direct", null, List.of("g-batched"), 0L);
        when(userRepository.findById(4005L)).thenReturn(Optional.of(nullDirectUser));
        when(keycloakUserSyncClient.fetchUserEffectiveRoles("acme", "kc-4005")).thenReturn(Set.of("awgment-user"));
        when(keycloakUserSyncClient.fetchUserDirectRoles("acme", "kc-4005")).thenReturn(null);
        when(keycloakUserSyncClient.findMissingRoleNames("acme", List.of("viewer"))).thenReturn(Set.of());
        when(keycloakUserSyncClient.inspectGroupsWithAncestors("acme", Set.of("g-batched")))
                .thenReturn(Map.of("g-batched", new KeycloakGroupInspection(
                        "g-batched", "gb", "/gb", List.of(), Set.of("viewer"), Set.of("viewer"))));
        when(keycloakUserSyncClient.inspectGroupsWithAncestors("acme", Set.of("g-new")))
                .thenReturn(Map.of("g-new", new KeycloakGroupInspection(
                        "g-new", "gn", "/gn", List.of(), Set.of("editor"), Set.of("editor"))));
        when(keycloakUserSyncClient.fetchUserGroupIds("acme", "kc-4005")).thenReturn(Set.of("g-batched"));

        CallerPrincipal mixedCaller = new CallerPrincipal(
                "op-sub", "acme", Set.of("awgment-account-all", "  "), false);
        assertThat(syncService.updateUserRoles(
                4005L, new UpdateUserRolesRequest(0L, List.of("viewer")), mixedCaller).desiredRoles())
                .containsExactly("viewer");
        nullDirectUser.setDesiredRoles(List.of("awgment-user"));
        nullDirectUser.setOptLockVersion(1L);
        assertThat(syncService.updateUserGroups(
                4005L, new UpdateUserGroupsRequest(1L, List.of("g-new")), mixedCaller).desiredGroups())
                .containsExactly("g-new");
    }

    @Test
    void updateUserGroupsShouldResolveActiveTpGroupsAndRejectTombstoneOrUnsyncedWith409() {
        com.techsophy.tsf.account.group.GroupRepository groupRepository =
                mock(com.techsophy.tsf.account.group.GroupRepository.class);
        @SuppressWarnings("unchecked")
        org.springframework.beans.factory.ObjectProvider<com.techsophy.tsf.account.group.GroupRepository> groupRepoProvider =
                mock(org.springframework.beans.factory.ObjectProvider.class);
        when(groupRepoProvider.getIfAvailable()).thenReturn(groupRepository);

        Map<String, List<String>> compositeGraph = Map.of();
        RoleCompositeExpander expander = (realm, directRoles) ->
                RoleGovernancePolicy.expandClosureBfs(directRoles, r -> compositeGraph.getOrDefault(r, List.of()));
        KeycloakUserSyncPersistenceService persistenceService = new KeycloakUserSyncPersistenceService(
                userRepository, outboxService, securityAuditService);
        KeycloakUserSyncService interopSyncService = new KeycloakUserSyncService(
                userRepository,
                persistenceService,
                new RoleGovernancePolicy(expander),
                keycloakUserSyncClient,
                outboxService,
                new com.techsophy.tsf.account.governance.TargetUserGovernanceResolver(keycloakUserSyncClient),
                groupRepoProvider
        );

        CallerPrincipal operator = new CallerPrincipal(
                "op-sub", "acme", Set.of("awgment-account-all"), false);
        UserEntity target = user(5001L, "kc-5001", "target.u", List.of("awgment-user"), List.of(), 0L);
        when(userRepository.findById(5001L)).thenReturn(Optional.of(target));
        when(keycloakUserSyncClient.fetchUserEffectiveRoles("acme", "kc-5001")).thenReturn(Set.of("awgment-user"));
        when(keycloakUserSyncClient.fetchUserGroupIds("acme", "kc-5001")).thenReturn(Set.of());
        when(userRepository.saveAndFlush(any(UserEntity.class))).thenAnswer(inv -> inv.getArgument(0));

        // 1. Tombstoned tp_group by Snowflake ID -> 409 INVALID_STATE_TRANSITION
        com.techsophy.tsf.account.group.GroupEntity deletedGroup = new com.techsophy.tsf.account.group.GroupEntity();
        deletedGroup.setId(6001L);
        deletedGroup.setGroupId("kc-deleted-1");
        deletedGroup.setStatus(com.techsophy.tsf.account.group.GroupStatus.DELETED);
        when(groupRepository.findAllById(any())).thenReturn(List.of(deletedGroup));
        when(groupRepository.findByGroupIdIn(any())).thenReturn(List.of());

        assertThatThrownBy(() -> interopSyncService.updateUserGroups(
                5001L, new UpdateUserGroupsRequest(0L, List.of("6001")), operator))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.INVALID_STATE_TRANSITION);

        // 2. Unsynced tp_group (groupId == null) -> 409 INVALID_STATE_TRANSITION
        com.techsophy.tsf.account.group.GroupEntity unsyncedGroup = new com.techsophy.tsf.account.group.GroupEntity();
        unsyncedGroup.setId(6002L);
        unsyncedGroup.setGroupId(null);
        unsyncedGroup.setStatus(com.techsophy.tsf.account.group.GroupStatus.ACTIVE);
        when(groupRepository.findAllById(any())).thenReturn(List.of(unsyncedGroup));

        assertThatThrownBy(() -> interopSyncService.updateUserGroups(
                5001L, new UpdateUserGroupsRequest(0L, List.of("6002")), operator))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.INVALID_STATE_TRANSITION);

        // 3. Tombstoned tp_group referenced by KC UUID -> 409 INVALID_STATE_TRANSITION
        when(groupRepository.findAllById(any())).thenReturn(List.of());
        when(groupRepository.findByGroupIdIn(any())).thenReturn(List.of(deletedGroup));
        assertThatThrownBy(() -> interopSyncService.updateUserGroups(
                5001L, new UpdateUserGroupsRequest(0L, List.of("kc-deleted-1")), operator))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.INVALID_STATE_TRANSITION);

        // 4. Active synced tp_group referenced by Snowflake ID -> resolves cleanly to KC UUID
        com.techsophy.tsf.account.group.GroupEntity activeGroup = new com.techsophy.tsf.account.group.GroupEntity();
        activeGroup.setId(6003L);
        activeGroup.setGroupId("kc-active-3");
        activeGroup.setStatus(com.techsophy.tsf.account.group.GroupStatus.ACTIVE);
        when(groupRepository.findAllById(any())).thenReturn(List.of(activeGroup));
        when(groupRepository.findByGroupIdIn(any())).thenReturn(List.of());
        when(keycloakUserSyncClient.inspectGroupsWithAncestors("acme", Set.of("kc-active-3")))
                .thenReturn(Map.of("kc-active-3", new KeycloakGroupInspection(
                        "kc-active-3", "active-grp", "/active-grp", List.of(), Set.of("viewer"), Set.of("viewer"))));

        UserResponse ok = interopSyncService.updateUserGroups(
                5001L, new UpdateUserGroupsRequest(0L, List.of("6003")), operator);
        assertThat(ok.desiredGroups()).containsExactly("kc-active-3");

        // 5. Edge inputs for resolveRequestedGroupIds: "0", overflowing digits, null repo returns, matching by active KC UUID
        when(groupRepository.findAllById(any())).thenReturn(null);
        when(groupRepository.findByGroupIdIn(any())).thenReturn(java.util.Arrays.asList(null, activeGroup));
        target.setOptLockVersion(1L);
        target.setDesiredGroups(List.of("kc-active-3"));
        UserResponse edgeOk = interopSyncService.updateUserGroups(
                5001L,
                new UpdateUserGroupsRequest(1L, List.of("0", "99999999999999999999999999", "kc-active-3")),
                operator);
        assertThat(edgeOk.desiredGroups()).containsExactly("0", "99999999999999999999999999", "kc-active-3");

        // 6. Null entries in repo lists, null findByGroupIdIn, and blank groupId on matched active tp_group
        com.techsophy.tsf.account.group.GroupEntity blankKcGroup = new com.techsophy.tsf.account.group.GroupEntity();
        blankKcGroup.setId(6004L);
        blankKcGroup.setGroupId("   ");
        blankKcGroup.setStatus(com.techsophy.tsf.account.group.GroupStatus.ACTIVE);
        when(groupRepository.findAllById(any())).thenReturn(java.util.Arrays.asList(null, blankKcGroup));
        when(groupRepository.findByGroupIdIn(any())).thenReturn(null);
        assertThatThrownBy(() -> interopSyncService.updateUserGroups(
                5001L, new UpdateUserGroupsRequest(1L, List.of("6004")), operator))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.INVALID_STATE_TRANSITION);
    }

    @Test
    void p1_1_updateUserGroupsTxShouldLockAndReverifyActiveGroupsInsideTxAgainstConcurrentTombstone() {
        com.techsophy.tsf.account.group.GroupRepository groupRepository =
                mock(com.techsophy.tsf.account.group.GroupRepository.class);
        @SuppressWarnings("unchecked")
        org.springframework.beans.factory.ObjectProvider<com.techsophy.tsf.account.group.GroupRepository> groupRepoProvider =
                mock(org.springframework.beans.factory.ObjectProvider.class);
        when(groupRepoProvider.getIfAvailable()).thenReturn(groupRepository);

        RoleGovernancePolicy policy = new RoleGovernancePolicy((r, roles) -> Set.copyOf(roles));
        KeycloakUserSyncPersistenceService persistenceService = new KeycloakUserSyncPersistenceService(
                userRepository, outboxService, securityAuditService, groupRepoProvider);
        KeycloakUserSyncService interopSyncService = new KeycloakUserSyncService(
                userRepository,
                persistenceService,
                policy,
                keycloakUserSyncClient,
                outboxService,
                new com.techsophy.tsf.account.governance.TargetUserGovernanceResolver(keycloakUserSyncClient),
                groupRepoProvider
        );

        CallerPrincipal operator = new CallerPrincipal(
                "op-sub", "acme", Set.of("awgment-account-all"), false);
        UserEntity target = user(5101L, "kc-5101", "toctou.u", List.of("awgment-user"), List.of(), 0L);
        when(userRepository.findById(5101L)).thenReturn(Optional.of(target));
        when(keycloakUserSyncClient.fetchUserEffectiveRoles("acme", "kc-5101")).thenReturn(Set.of("awgment-user"));
        when(keycloakUserSyncClient.fetchUserGroupIds("acme", "kc-5101")).thenReturn(Set.of());
        when(keycloakUserSyncClient.inspectGroupsWithAncestors("acme", Set.of("kc-race-grp")))
                .thenReturn(Map.of("kc-race-grp", new KeycloakGroupInspection(
                        "kc-race-grp", "race-grp", "/race-grp", List.of(), Set.of("viewer"), Set.of("viewer"))));

        // Pre-TX read sees ACTIVE group, but inside updateUserGroupsTx FOR SHARE sees tombstoned DELETED group
        com.techsophy.tsf.account.group.GroupEntity activePreTx = new com.techsophy.tsf.account.group.GroupEntity();
        activePreTx.setId(7001L);
        activePreTx.setGroupId("kc-race-grp");
        activePreTx.setStatus(com.techsophy.tsf.account.group.GroupStatus.ACTIVE);
        com.techsophy.tsf.account.group.GroupEntity deletedInTx = new com.techsophy.tsf.account.group.GroupEntity();
        deletedInTx.setId(7001L);
        deletedInTx.setGroupId("kc-race-grp");
        deletedInTx.setStatus(com.techsophy.tsf.account.group.GroupStatus.DELETED);

        when(groupRepository.findAllById(any())).thenReturn(List.of(activePreTx));
        when(groupRepository.findByGroupIdIn(any())).thenReturn(List.of());
        when(groupRepository.findByGroupIdInForShare(any())).thenReturn(List.of(deletedInTx));

        assertThatThrownBy(() -> interopSyncService.updateUserGroups(
                5101L, new UpdateUserGroupsRequest(0L, List.of("7001")), operator))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.INVALID_STATE_TRANSITION);

        // Must verify canonical lock order: outbox -> tp_group FOR SHARE -> never saved tp_user
        InOrder order = inOrder(outboxService, groupRepository, userRepository);
        order.verify(outboxService).enqueueUserReconcile(5101L, 2L);
        order.verify(groupRepository).findByGroupIdInForShare(any());
        verify(userRepository, never()).saveAndFlush(any());
    }

    @Test
    void p1_1_persistenceUpdateUserGroupsTxShouldCoverNullBlankNumericUnsyncedAndDeletedBranches() {
        com.techsophy.tsf.account.group.GroupRepository groupRepository =
                mock(com.techsophy.tsf.account.group.GroupRepository.class);
        @SuppressWarnings("unchecked")
        org.springframework.beans.factory.ObjectProvider<com.techsophy.tsf.account.group.GroupRepository> groupRepoProvider =
                mock(org.springframework.beans.factory.ObjectProvider.class);
        when(groupRepoProvider.getIfAvailable()).thenReturn(groupRepository);

        KeycloakUserSyncPersistenceService persistence = new KeycloakUserSyncPersistenceService(
                userRepository, outboxService, securityAuditService, groupRepoProvider);
        CallerPrincipal operator = new CallerPrincipal("op-sub", "acme", Set.of("awgment-account-all"), false);

        UserEntity u = user(5201L, "kc-5201", "u5201", List.of(), List.of(), 0L);
        when(userRepository.findById(5201L)).thenReturn(Optional.of(u));
        when(userRepository.saveAndFlush(any(UserEntity.class))).thenAnswer(inv -> inv.getArgument(0));

        // null / empty / blank-only lists bypass group locking cleanly
        assertThat(persistence.updateUserGroupsTx(5201L, 0L, null, operator).desiredGroups()).isNull();
        assertThat(persistence.updateUserGroupsTx(5201L, 0L, List.of(), operator).desiredGroups()).isEmpty();
        assertThat(persistence.updateUserGroupsTx(5201L, 0L, List.of("  "), operator).desiredGroups())
                .containsExactly("  ");
        ReflectionTestUtils.invokeMethod(
                persistence, "lockAndVerifyActiveGroups", java.util.Arrays.asList((String) null, "  "));

        // Numeric + KC IDs with active bound group (plus null entry & null repo list) -> succeeds
        com.techsophy.tsf.account.group.GroupEntity activeBound = new com.techsophy.tsf.account.group.GroupEntity();
        activeBound.setId(7101L);
        activeBound.setGroupId("kc-7101");
        activeBound.setStatus(com.techsophy.tsf.account.group.GroupStatus.ACTIVE);
        when(groupRepository.findByGroupIdInForShare(any())).thenReturn(null);
        when(groupRepository.findByIdInForShare(any())).thenReturn(java.util.Arrays.asList(null, activeBound));
        assertThat(persistence.updateUserGroupsTx(5201L, 0L, List.of("7101", "kc-ext"), operator).desiredGroups())
                .containsExactly("7101", "kc-ext");

        // Unsynced (null or blank groupId) -> 409 INVALID_STATE_TRANSITION
        com.techsophy.tsf.account.group.GroupEntity unsyncedNull = new com.techsophy.tsf.account.group.GroupEntity();
        unsyncedNull.setId(7102L);
        unsyncedNull.setGroupId(null);
        unsyncedNull.setStatus(com.techsophy.tsf.account.group.GroupStatus.ACTIVE);
        when(groupRepository.findByIdInForShare(any())).thenReturn(List.of(unsyncedNull));
        assertThatThrownBy(() -> persistence.updateUserGroupsTx(5201L, 0L, List.of("7102"), operator))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.INVALID_STATE_TRANSITION);

        com.techsophy.tsf.account.group.GroupEntity unsyncedBlank = new com.techsophy.tsf.account.group.GroupEntity();
        unsyncedBlank.setId(7103L);
        unsyncedBlank.setGroupId("   ");
        unsyncedBlank.setStatus(com.techsophy.tsf.account.group.GroupStatus.ACTIVE);
        when(groupRepository.findByIdInForShare(any())).thenReturn(List.of(unsyncedBlank));
        assertThatThrownBy(() -> persistence.updateUserGroupsTx(5201L, 0L, List.of("7103"), operator))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.INVALID_STATE_TRANSITION);

        // Deleted with null groupId -> 409 INVALID_STATE_TRANSITION
        com.techsophy.tsf.account.group.GroupEntity deletedNullKc = new com.techsophy.tsf.account.group.GroupEntity();
        deletedNullKc.setId(7104L);
        deletedNullKc.setGroupId(null);
        deletedNullKc.setStatus(com.techsophy.tsf.account.group.GroupStatus.DELETED);
        when(groupRepository.findByIdInForShare(any())).thenReturn(List.of(deletedNullKc));
        assertThatThrownBy(() -> persistence.updateUserGroupsTx(5201L, 0L, List.of("7104"), operator))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.INVALID_STATE_TRANSITION);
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
