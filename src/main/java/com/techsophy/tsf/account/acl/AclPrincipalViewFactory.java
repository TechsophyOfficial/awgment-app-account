package com.techsophy.tsf.account.acl;

import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import com.techsophy.tsf.account.governance.RoleGovernancePolicy;
import com.techsophy.tsf.account.keycloak.KeycloakUserSyncClient;
import com.techsophy.tsf.account.group.GroupEntity;
import com.techsophy.tsf.account.group.GroupRepository;
import com.techsophy.tsf.account.user.CallerPrincipal;
import com.techsophy.tsf.account.user.UserEntity;
import com.techsophy.tsf.account.user.UserRepository;
import com.techsophy.tsf.account.user.UserStatus;
import org.springframework.stereotype.Component;

import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Builds the allowlisted {@link AclEvaluationView} for a principal. Human principals are resolved from the
 * authoritative {@code tp_user} row (admin/IdP-managed fields only) plus their active groups and effective roles;
 * verified service accounts are represented by their token authorities and never have a user/group identity.
 */
@Component
public class AclPrincipalViewFactory {

    static final String SYSTEM_SERVICE_ROLE = "awgment-system-service";

    private final UserRepository userRepository;
    private final GroupRepository groupRepository;
    private final RoleGovernancePolicy roleGovernancePolicy;
    private final KeycloakUserSyncClient keycloakUserSyncClient;

    public AclPrincipalViewFactory(
            UserRepository userRepository,
            GroupRepository groupRepository,
            RoleGovernancePolicy roleGovernancePolicy,
            KeycloakUserSyncClient keycloakUserSyncClient) {
        this.userRepository = userRepository;
        this.groupRepository = groupRepository;
        this.roleGovernancePolicy = roleGovernancePolicy;
        this.keycloakUserSyncClient = keycloakUserSyncClient;
    }

    /** View of the authenticated caller itself ({@code UC-ACL-05}). */
    public AclEvaluationView forCaller(CallerPrincipal caller, Map<String, Object> validatedContext) {
        if (caller.verifiedServiceAccount()) {
            Set<String> authorities = caller.directRoles();
            return new AclEvaluationView(
                    null, null, null, Map.of(), List.copyOf(authorities), List.of(), validatedContext,
                    true, authorities.contains(SYSTEM_SERVICE_ROLE));
        }
        if (caller.subject() == null || caller.subject().isBlank()) {
            throw new ApiException(ApiErrorCode.INVALID_TOKEN, "Authenticated subject claim is missing.");
        }
        UserEntity user = userRepository.findByKeycloakSub(caller.subject().trim())
                .orElseThrow(() -> new ApiException(
                        ApiErrorCode.ACCESS_DENIED, "No active user profile exists for the authenticated subject."));
        requireActive(user);
        return forUser(caller.tenantRealm(), user, validatedContext);
    }

    /** View of a subject user evaluated on their behalf ({@code UC-ACL-06}). */
    public AclEvaluationView forSubject(String tenantRealm, Long subjectUserId, Map<String, Object> validatedContext) {
        UserEntity user = userRepository.findById(subjectUserId)
                .orElseThrow(() -> new ApiException(
                        ApiErrorCode.RESOURCE_NOT_FOUND, "User '" + subjectUserId + "' was not found."));
        requireActive(user);
        return forUser(tenantRealm, user, validatedContext);
    }

    private AclEvaluationView forUser(String tenantRealm, UserEntity user, Map<String, Object> context) {
        List<GroupEntity> groups = resolveActiveGroups(user.getDesiredGroups());

        Set<String> membership = new LinkedHashSet<>();
        Set<String> directRoles = new LinkedHashSet<>();
        if (user.getDesiredRoles() != null) {
            directRoles.addAll(user.getDesiredRoles());
        }
        for (GroupEntity group : groups) {
            membership.add(String.valueOf(group.getId()));
            if (group.getGroupId() != null && !group.getGroupId().isBlank()) {
                membership.add(group.getGroupId());
            }
            if (group.getDesiredRoles() != null) {
                directRoles.addAll(group.getDesiredRoles());
            }
        }
        Set<String> effectiveRoles = new LinkedHashSet<>(expand(tenantRealm, directRoles));
        effectiveRoles.addAll(liveKeycloakRoles(tenantRealm, user));
        return new AclEvaluationView(
                String.valueOf(user.getId()),
                user.getUserName(),
                user.getDepartment(),
                user.getAttributes(),
                List.copyOf(effectiveRoles),
                List.copyOf(membership),
                context,
                false,
                false);
    }

    /**
     * Roles Keycloak itself holds for the person (realm defaults such as {@code awgment-user}, roles granted in the
     * Keycloak console, group roles). Without them a rule on such a role would never match a person who was seeded or
     * changed outside this app. Fails closed, like {@link #expand}, when Keycloak cannot answer.
     */
    private Set<String> liveKeycloakRoles(String tenantRealm, UserEntity user) {
        String sub = user.getKeycloakSub();
        if (sub == null || sub.isBlank()) {
            return Set.of();
        }
        try {
            Set<String> live = keycloakUserSyncClient.fetchUserEffectiveRoles(tenantRealm, sub);
            return live == null ? Set.of() : live;
        } catch (ApiException ex) {
            throw ex;
        } catch (RuntimeException ex) {
            throw new ApiException(
                    ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR,
                    "Unable to resolve the principal's effective roles for ACL evaluation.");
        }
    }

    private List<GroupEntity> resolveActiveGroups(Collection<String> refs) {
        if (refs == null || refs.isEmpty()) {
            return List.of();
        }
        return groupRepository.findActiveByIdOrKeycloakIdRefs(refs);
    }

    private Set<String> expand(String tenantRealm, Set<String> directRoles) {
        if (directRoles.isEmpty()) {
            return Set.of();
        }
        try {
            return roleGovernancePolicy.expandEffectiveRoles(tenantRealm, directRoles);
        } catch (ApiException ex) {
            throw ex;
        } catch (RuntimeException ex) {
            // Fail closed: roles that cannot be resolved must never be silently treated as "none".
            throw new ApiException(
                    ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR,
                    "Unable to resolve the principal's effective roles for ACL evaluation.");
        }
    }

    private static void requireActive(UserEntity user) {
        UserStatus status = user.getStatus();
        if (status == UserStatus.ACTIVE) {
            return;
        }
        ApiErrorCode code = status == null ? ApiErrorCode.ACCESS_DENIED : switch (status) {
            case PENDING_APPROVAL -> ApiErrorCode.ACCESS_PENDING_APPROVAL;
            case REJECTED -> ApiErrorCode.ACCESS_REJECTED;
            case DISABLED -> ApiErrorCode.ACCESS_DISABLED;
            default -> ApiErrorCode.ACCESS_DENIED;
        };
        throw new ApiException(code, "The user is not ACTIVE and cannot be evaluated.");
    }
}
