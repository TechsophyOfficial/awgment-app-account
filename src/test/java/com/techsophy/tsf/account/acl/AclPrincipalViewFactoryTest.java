package com.techsophy.tsf.account.acl;

import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import com.techsophy.tsf.account.governance.RoleGovernancePolicy;
import com.techsophy.tsf.account.group.GroupEntity;
import com.techsophy.tsf.account.group.GroupRepository;
import com.techsophy.tsf.account.user.CallerPrincipal;
import com.techsophy.tsf.account.user.UserEntity;
import com.techsophy.tsf.account.user.UserRepository;
import com.techsophy.tsf.account.user.UserStatus;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class AclPrincipalViewFactoryTest {

    private UserRepository users;
    private GroupRepository groups;
    private RoleGovernancePolicy governance;
    private com.techsophy.tsf.account.keycloak.KeycloakUserSyncClient keycloak;
    private AclPrincipalViewFactory factory;

    @BeforeEach
    void setUp() {
        users = mock(UserRepository.class);
        groups = mock(GroupRepository.class);
        governance = mock(RoleGovernancePolicy.class);
        keycloak = mock(com.techsophy.tsf.account.keycloak.KeycloakUserSyncClient.class);
        factory = new AclPrincipalViewFactory(users, groups, governance, keycloak);
    }

    private static UserEntity user(UserStatus status) {
        UserEntity u = new UserEntity();
        u.setId(7L);
        u.setUserName("alice");
        u.setDepartment("hr");
        u.setStatus(status);
        Map<String, Object> attrs = new LinkedHashMap<>();
        attrs.put("grade", "g5");
        u.setAttributes(attrs);
        u.setSelfServicePreferences(new LinkedHashMap<>(Map.of("theme", "dark")));
        u.setDesiredRoles(List.of("viewer"));
        u.setDesiredGroups(List.of("100", "kc-2"));
        return u;
    }

    private static GroupEntity group(long id, String kcId, List<String> roles) {
        GroupEntity g = new GroupEntity();
        g.setId(id);
        g.setGroupId(kcId);
        g.setDesiredRoles(roles);
        return g;
    }

    private static CallerPrincipal human() {
        return new CallerPrincipal("sub-1", "acme", Set.of("awgment-user"), false);
    }

    @Test
    void humanViewUsesAdminManagedFieldsGroupMembershipAndExpandedRolesOnly() {
        when(users.findByKeycloakSub("sub-1")).thenReturn(Optional.of(user(UserStatus.ACTIVE)));
        when(groups.findActiveByIdOrKeycloakIdRefs(any())).thenReturn(
                List.of(group(100, "kc-1", List.of("editor")), group(200, null, null)));
        when(governance.expandEffectiveRoles(any(), any())).thenReturn(Set.of("viewer", "editor", "child"));

        AclEvaluationView view = factory.forCaller(human(), Map.of("k", "v"));

        assertThat(view.userId()).isEqualTo("7");
        assertThat(view.username()).isEqualTo("alice");
        assertThat(view.department()).isEqualTo("hr");
        assertThat(view.attributes()).containsEntry("grade", "g5");
        assertThat(view.roles()).containsExactlyInAnyOrder("viewer", "editor", "child");
        assertThat(view.groups()).containsExactlyInAnyOrder("100", "kc-1", "200");
        assertThat(view.context()).containsEntry("k", "v");
        assertThat(view.serviceAccount()).isFalse();
        assertThat(view.systemService()).isFalse();
        // self-service data never reaches the template model
        assertThat(view.templateModel().toString()).doesNotContain("dark").doesNotContain("theme");
    }

    @Test
    void rolesKeycloakHoldsForThePersonCountEvenWhenTheDatabaseHasNone() {
        UserEntity u = user(UserStatus.ACTIVE);
        u.setDesiredRoles(null);
        u.setDesiredGroups(null);
        u.setKeycloakSub("sub-1");
        when(users.findByKeycloakSub("sub-1")).thenReturn(Optional.of(u));
        when(keycloak.fetchUserEffectiveRoles("acme", "sub-1")).thenReturn(Set.of("awgment-user", "viewer"));

        assertThat(factory.forCaller(human(), Map.of()).roles()).containsExactlyInAnyOrder("awgment-user", "viewer");
        // the delegated route (user named by id) sees the same roles
        when(users.findById(7L)).thenReturn(Optional.of(u));
        assertThat(factory.forSubject("acme", 7L, Map.of()).roles()).containsExactlyInAnyOrder("awgment-user", "viewer");
    }

    @Test
    void liveRolesAreAddedToTheDatabaseRolesNotInsteadOfThem() {
        UserEntity u = user(UserStatus.ACTIVE);
        u.setKeycloakSub("sub-1");
        when(users.findByKeycloakSub("sub-1")).thenReturn(Optional.of(u));
        when(governance.expandEffectiveRoles(any(), any())).thenReturn(Set.of("viewer", "child"));
        when(keycloak.fetchUserEffectiveRoles("acme", "sub-1")).thenReturn(Set.of("awgment-user"));

        assertThat(factory.forCaller(human(), Map.of()).roles())
                .containsExactlyInAnyOrder("viewer", "child", "awgment-user");
    }

    @Test
    void anEmptyAnswerOrNoKeycloakSubjectAddsNothing() {
        UserEntity u = user(UserStatus.ACTIVE);
        u.setDesiredRoles(null);
        u.setDesiredGroups(null);
        u.setKeycloakSub("sub-1");
        when(users.findByKeycloakSub("sub-1")).thenReturn(Optional.of(u));
        when(keycloak.fetchUserEffectiveRoles("acme", "sub-1")).thenReturn(null);
        assertThat(factory.forCaller(human(), Map.of()).roles()).isEmpty();

        u.setKeycloakSub(" ");
        when(users.findByKeycloakSub("sub-1")).thenReturn(Optional.of(u));
        assertThat(factory.forCaller(human(), Map.of()).roles()).isEmpty();
    }

    @Test
    void keycloakFailureFailsClosedInsteadOfTreatingTheRolesAsNone() {
        UserEntity u = user(UserStatus.ACTIVE);
        u.setKeycloakSub("sub-1");
        when(users.findByKeycloakSub("sub-1")).thenReturn(Optional.of(u));
        when(governance.expandEffectiveRoles(any(), any())).thenReturn(Set.of("viewer"));
        when(keycloak.fetchUserEffectiveRoles("acme", "sub-1")).thenThrow(new IllegalStateException("down"));
        org.assertj.core.api.Assertions.assertThatThrownBy(() -> factory.forCaller(human(), Map.of()))
                .isInstanceOfSatisfying(com.techsophy.tsf.account.error.ApiException.class, ex ->
                        assertThat(ex.errorCode()).isEqualTo(com.techsophy.tsf.account.error.ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR));
    }

    @Test
    void userWithoutRolesOrGroupsSkipsGroupLookupAndRoleExpansion() {
        UserEntity u = user(UserStatus.ACTIVE);
        u.setDesiredRoles(null);
        u.setDesiredGroups(null);
        when(users.findByKeycloakSub("sub-1")).thenReturn(Optional.of(u));
        AclEvaluationView view = factory.forCaller(human(), Map.of());
        assertThat(view.roles()).isEmpty();
        assertThat(view.groups()).isEmpty();
        verify(groups, never()).findActiveByIdOrKeycloakIdRefs(any());
        verify(governance, never()).expandEffectiveRoles(any(), any());
    }

    @Test
    void verifiedServiceAccountViewUsesAuthoritiesAndNeverTouchesUserOrGroups() {
        CallerPrincipal svc = new CallerPrincipal("svc", "acme",
                Set.of("awgment-system-service", "awgment-acl-evaluate-context"), true);
        AclEvaluationView view = factory.forCaller(svc, Map.of());
        assertThat(view.serviceAccount()).isTrue();
        assertThat(view.systemService()).isTrue();
        assertThat(view.userId()).isNull();
        assertThat(view.roles()).contains("awgment-system-service");
        verify(users, never()).findByKeycloakSub(any());

        CallerPrincipal plain = new CallerPrincipal("svc", "acme", Set.of("awgment-account-read"), true);
        assertThat(factory.forCaller(plain, Map.of()).systemService()).isFalse();
    }

    @Test
    void callerWithoutSubjectOrProfileOrActiveStatusIsRejected() {
        assertThatThrownBy(() -> factory.forCaller(new CallerPrincipal(" ", "acme", Set.of(), false), Map.of()))
                .isInstanceOfSatisfying(ApiException.class,
                        e -> assertThat(e.errorCode()).isEqualTo(ApiErrorCode.INVALID_TOKEN));
        when(users.findByKeycloakSub("sub-1")).thenReturn(Optional.empty());
        assertThatThrownBy(() -> factory.forCaller(human(), Map.of()))
                .isInstanceOfSatisfying(ApiException.class,
                        e -> assertThat(e.errorCode()).isEqualTo(ApiErrorCode.ACCESS_DENIED));
    }

    @Test
    void nonActiveSubjectsAreMappedToSpecificForbiddenCodes() {
        Map<UserStatus, ApiErrorCode> expected = Map.of(
                UserStatus.PENDING_APPROVAL, ApiErrorCode.ACCESS_PENDING_APPROVAL,
                UserStatus.REJECTED, ApiErrorCode.ACCESS_REJECTED,
                UserStatus.DISABLED, ApiErrorCode.ACCESS_DISABLED);
        expected.forEach((status, code) -> {
            when(users.findById(7L)).thenReturn(Optional.of(user(status)));
            assertThatThrownBy(() -> factory.forSubject("acme", 7L, Map.of()))
                    .isInstanceOfSatisfying(ApiException.class, e -> assertThat(e.errorCode()).isEqualTo(code));
        });
        UserEntity nullStatus = user(null);
        when(users.findById(8L)).thenReturn(Optional.of(nullStatus));
        assertThatThrownBy(() -> factory.forSubject("acme", 8L, Map.of()))
                .isInstanceOfSatisfying(ApiException.class,
                        e -> assertThat(e.errorCode()).isEqualTo(ApiErrorCode.ACCESS_DENIED));
    }

    @Test
    void unknownSubjectIs404AndActiveSubjectResolves() {
        when(users.findById(9L)).thenReturn(Optional.empty());
        assertThatThrownBy(() -> factory.forSubject("acme", 9L, Map.of()))
                .isInstanceOfSatisfying(ApiException.class,
                        e -> assertThat(e.errorCode()).isEqualTo(ApiErrorCode.RESOURCE_NOT_FOUND));
        when(users.findById(7L)).thenReturn(Optional.of(user(UserStatus.ACTIVE)));
        when(governance.expandEffectiveRoles(any(), any())).thenReturn(Set.of("viewer"));
        assertThat(factory.forSubject("acme", 7L, Map.of()).username()).isEqualTo("alice");
    }

    @Test
    void roleResolutionFailureFailsClosedAsUpstreamErrorAndApiExceptionsPassThrough() {
        when(users.findByKeycloakSub("sub-1")).thenReturn(Optional.of(user(UserStatus.ACTIVE)));
        when(governance.expandEffectiveRoles(any(), any())).thenThrow(new IllegalStateException("kc down"));
        assertThatThrownBy(() -> factory.forCaller(human(), Map.of()))
                .isInstanceOfSatisfying(ApiException.class,
                        e -> assertThat(e.errorCode()).isEqualTo(ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR));
        org.mockito.Mockito.doThrow(new ApiException(ApiErrorCode.ACCESS_DENIED, "x"))
                .when(governance).expandEffectiveRoles(any(), any());
        assertThatThrownBy(() -> factory.forCaller(human(), Map.of()))
                .isInstanceOfSatisfying(ApiException.class,
                        e -> assertThat(e.errorCode()).isEqualTo(ApiErrorCode.ACCESS_DENIED));
    }
}
