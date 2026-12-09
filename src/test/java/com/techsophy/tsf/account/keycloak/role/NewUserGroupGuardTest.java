package com.techsophy.tsf.account.keycloak.role;

import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import com.techsophy.tsf.account.governance.RoleGovernancePolicy;
import com.techsophy.tsf.account.group.GroupEntity;
import com.techsophy.tsf.account.group.GroupRepository;
import com.techsophy.tsf.account.group.GroupStatus;
import com.techsophy.tsf.account.keycloak.KeycloakGroupInspection;
import com.techsophy.tsf.account.keycloak.KeycloakUserSyncClient;
import com.techsophy.tsf.account.user.CallerPrincipal;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class NewUserGroupGuardTest {

    private final GroupRepository groups = mock(GroupRepository.class);
    private final KeycloakUserSyncClient keycloak = mock(KeycloakUserSyncClient.class);
    private final NewUserGroupGuard guard = new NewUserGroupGuard(groups, keycloak, new RoleGovernancePolicy());
    private final CallerPrincipal operator =
            new CallerPrincipal("op", "acme", Set.of("awgment-account-all"), false);

    private void group(GroupStatus status, String... roles) {
        GroupEntity group = new GroupEntity();
        group.setId(5L);
        group.setGroupId("kc-1");
        group.setStatus(status);
        when(groups.findByGroupIdIn(List.of("kc-1"))).thenReturn(List.of(group));
        when(keycloak.inspectGroupsWithAncestors("acme", Set.of("kc-1"))).thenReturn(Map.of("kc-1",
                new KeycloakGroupInspection("kc-1", "g", "/g", List.of(), Set.of(roles), Set.of(roles))));
    }

    private ApiErrorCode failure(boolean standardRolesOnly) {
        try {
            guard.authorize(List.of("kc-1"), operator, standardRolesOnly);
            return null;
        } catch (ApiException ex) {
            return ex.errorCode();
        }
    }

    @Test
    void allowsAnOrdinaryGroupAndIgnoresAnEmptyList() {
        group(GroupStatus.ACTIVE, "viewer");
        assertThat(guard.authorize(List.of("kc-1"), operator, true)).containsExactly("kc-1");
        assertThat(guard.authorize(null, operator, true)).isNull();
    }

    @Test
    void refusesAGroupCarryingApproverPower() {
        group(GroupStatus.ACTIVE, "awgment-account-admin");
        assertThat(failure(false)).isEqualTo(ApiErrorCode.ROLE_ESCALATION_FORBIDDEN);
    }

    @Test
    void approvalRefusesPrivilegedGroupsEvenIfTheCallerHoldsThatPower() {
        group(GroupStatus.ACTIVE, "awgment-account-read");
        assertThat(failure(true)).isNotNull();
    }

    @Test
    void refusesDeletedAndUnknownGroups() {
        group(GroupStatus.DELETED, "viewer");
        assertThat(failure(false)).isEqualTo(ApiErrorCode.INVALID_STATE_TRANSITION);
        assertThatThrownBy(() -> guard.authorize(List.of("nope"), operator, false)).isInstanceOf(ApiException.class);
    }

    @Test
    void reportsAGroupMissingInKeycloakAsBadInputNotAsNotFound() {
        group(GroupStatus.ACTIVE, "viewer");
        when(keycloak.inspectGroupsWithAncestors("acme", Set.of("kc-1"))).thenThrow(
                new ApiException(ApiErrorCode.RESOURCE_NOT_FOUND, "Keycloak group 'kc-1' was not found."));
        assertThat(failure(false)).isEqualTo(ApiErrorCode.VALIDATION_FAILED);
    }

    @Test
    void otherKeycloakFailuresStillSurfaceUnchanged() {
        group(GroupStatus.ACTIVE, "viewer");
        when(keycloak.inspectGroupsWithAncestors("acme", Set.of("kc-1"))).thenThrow(
                new ApiException(ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR, "down"));
        assertThat(failure(false)).isEqualTo(ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR);
    }

    @Test
    void refusesRoleNamesThatDoNotExistInKeycloak() {
        when(keycloak.findMissingRoleNames("acme", List.of("viewer", "typo"))).thenReturn(Set.of("typo"));
        assertThatThrownBy(() -> guard.requireRolesExist("acme", List.of("viewer", "typo")))
                .isInstanceOfSatisfying(ApiException.class, ex -> {
                    assertThat(ex.errorCode()).isEqualTo(ApiErrorCode.VALIDATION_FAILED);
                    assertThat(ex.getMessage()).contains("typo");
                });
    }

    @Test
    void acceptsExistingRolesAndSkipsKeycloakWhenNoRolesAreGiven() {
        when(keycloak.findMissingRoleNames("acme", List.of("viewer"))).thenReturn(Set.of());
        guard.requireRolesExist("acme", List.of("viewer"));
        guard.requireRolesExist("acme", List.of());
        guard.requireRolesExist("acme", null);
        verify(keycloak, times(1)).findMissingRoleNames(any(), any());
    }
}
