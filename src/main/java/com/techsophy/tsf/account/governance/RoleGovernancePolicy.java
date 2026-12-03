package com.techsophy.tsf.account.governance;

import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import com.techsophy.tsf.account.error.ProblemDetailFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.ArrayDeque;
import java.util.Collection;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;

/**
 * Enforces the 4-tier Awgment role governance policy across recursive composite-role closures,
 * target user protection, Tier 2 strict ownership subsets, and self-action blocks.
 */
@Component
public class RoleGovernancePolicy {

    private static final String PLATFORM_ADMIN_ROLE = "awgment-platform-admin";
    private static final String ACCOUNT_ADMIN_ROLE = "awgment-account-admin";
    private static final String BASE_USER_ROLE = "awgment-user";
    private static final String RESERVED_ROLE_PREFIX = "awgment-";
    private static final String ACCOUNT_ALL_ROLE = "awgment-account-all";
    private static final Set<String> ACCOUNT_ALL_IMPLIED_ROLES = Set.of(
            "awgment-account-create-or-update",
            "awgment-account-read",
            "awgment-account-delete"
    );

    private static final Set<String> KNOWN_TIER_2_ROLES = Set.of(
            "awgment-account-all",
            "awgment-account-create-or-update",
            "awgment-account-read",
            "awgment-account-delete",
            "awgment-acl-create-or-update",
            "awgment-acl-read",
            "awgment-acl-evaluate-context",
            "awgment-acl-evaluate-delegated",
            "awgment-system-service"
    );

    private final RoleCompositeExpander compositeExpander;

    @Autowired
    public RoleGovernancePolicy(ObjectProvider<RoleCompositeExpander> compositeExpanderProvider) {
        this(compositeExpanderProvider != null ? compositeExpanderProvider.getIfAvailable() : null);
    }

    public RoleGovernancePolicy(RoleCompositeExpander compositeExpander) {
        this.compositeExpander = compositeExpander != null
                ? compositeExpander
                : RoleCompositeExpander.IDENTITY;
    }

    public RoleGovernancePolicy() {
        this(RoleCompositeExpander.IDENTITY);
    }

    /**
     * Returns a lightweight policy view backed by precomputed composite closures (falling back to
     * the underlying expander only for roles absent from {@code precomputedClosures}).
     */
    public RoleGovernancePolicy withPrecomputedClosures(Map<String, Set<String>> precomputedClosures) {
        if (precomputedClosures == null || precomputedClosures.isEmpty()) {
            return this;
        }
        RoleCompositeExpander cached = (tenantRealm, directRoles) -> {
            Set<String> normalized = normalizeRoles(directRoles);
            if (normalized.isEmpty()) {
                return Set.of();
            }
            Set<String> merged = new LinkedHashSet<>();
            List<String> missing = null;
            for (String role : normalized) {
                Set<String> precomputed = precomputedClosures.get(role);
                if (precomputed != null) {
                    merged.addAll(precomputed);
                } else {
                    if (missing == null) {
                        missing = new java.util.ArrayList<>();
                    }
                    missing.add(role);
                }
            }
            if (missing != null) {
                merged.addAll(compositeExpander.expandCompositeClosure(tenantRealm, missing));
            }
            return Set.copyOf(merged);
        };
        return new RoleGovernancePolicy(cached);
    }

    /**
     * Cycle-safe {@code O(V + E)} BFS expansion over a composite-role graph.
     */
    public static Set<String> expandClosureBfs(
            Collection<String> directRoles,
            Function<String, Collection<String>> compositeChildrenLookup) {
        if (directRoles == null || directRoles.isEmpty()) {
            return Set.of();
        }
        Set<String> visited = new LinkedHashSet<>();
        Deque<String> queue = new ArrayDeque<>();
        enqueueNonBlank(directRoles, visited, queue);
        while (!queue.isEmpty()) {
            String current = queue.poll();
            Collection<String> children = compositeChildrenLookup.apply(current);
            if (children != null && !children.isEmpty()) {
                enqueueNonBlank(children, visited, queue);
            }
        }
        return Set.copyOf(visited);
    }

    public RoleTier classifyRole(String roleName) {
        if (roleName == null || roleName.isBlank()) {
            throw new IllegalArgumentException("Role name must not be blank.");
        }
        String normalized = roleName.trim().toLowerCase(Locale.ROOT);
        if (PLATFORM_ADMIN_ROLE.equals(normalized)) {
            return RoleTier.TIER_0_PLATFORM;
        }
        if (ACCOUNT_ADMIN_ROLE.equals(normalized)) {
            return RoleTier.TIER_1_APPROVER;
        }
        if (BASE_USER_ROLE.equals(normalized)) {
            return RoleTier.TIER_3_APP_USER;
        }
        if (KNOWN_TIER_2_ROLES.contains(normalized) || normalized.startsWith(RESERVED_ROLE_PREFIX)) {
            return RoleTier.TIER_2_OPERATOR_ADMIN;
        }
        return RoleTier.TIER_3_APP_USER;
    }

    public Set<String> expandEffectiveRoles(String tenantRealm, Collection<String> directRoles) {
        Set<String> normalized = normalizeRoles(directRoles);
        if (normalized.isEmpty()) {
            return Set.of();
        }
        Set<String> expanded = compositeExpander.expandCompositeClosure(tenantRealm, normalized);
        if (expanded == null || expanded.isEmpty()) {
            return Set.copyOf(normalized);
        }
        Set<String> merged = new LinkedHashSet<>(normalized);
        merged.addAll(normalizeRoles(expanded));
        return Set.copyOf(merged);
    }

    public Map<String, Set<String>> expandEffectiveRolesBatch(
            String tenantRealm, Collection<String> roleNames) {
        Set<String> normalized = normalizeRoles(roleNames);
        if (normalized.isEmpty()) {
            return Map.of();
        }
        Map<String, Set<String>> batch = compositeExpander.expandCompositeClosures(tenantRealm, normalized);
        Map<String, Set<String>> result = new LinkedHashMap<>(normalized.size());
        if (batch != null && !batch.isEmpty()) {
            for (String role : normalized) {
                Set<String> expanded = batch.get(role);
                if (expanded == null || expanded.isEmpty()) {
                    result.put(role, expandEffectiveRoles(tenantRealm, List.of(role)));
                } else {
                    Set<String> merged = new LinkedHashSet<>();
                    merged.add(role);
                    merged.addAll(normalizeRoles(expanded));
                    result.put(role, Set.copyOf(merged));
                }
            }
            return result;
        }
        for (String role : normalized) {
            result.put(role, expandEffectiveRoles(tenantRealm, List.of(role)));
        }
        return result;
    }

    public RoleTier highestTier(Collection<String> effectiveRoles) {
        if (effectiveRoles == null || effectiveRoles.isEmpty()) {
            return RoleTier.TIER_3_APP_USER;
        }
        RoleTier highest = RoleTier.TIER_3_APP_USER;
        for (String role : effectiveRoles) {
            if (role == null || role.isBlank()) {
                continue;
            }
            RoleTier tier = classifyRole(role);
            if (tier.isHigherPrivilegeThan(highest)) {
                highest = tier;
                if (highest == RoleTier.TIER_0_PLATFORM) {
                    break;
                }
            }
        }
        return highest;
    }

    public void assertCanManageTargetUser(
            String tenantRealm,
            Collection<String> callerDirectOrEffectiveRoles,
            Collection<String> targetRoles) {
        Set<String> callerEffective = expandEffectiveRoles(tenantRealm, callerDirectOrEffectiveRoles);
        Set<String> targetEffective = expandEffectiveRoles(tenantRealm, targetRoles);
        assertCanManageTargetExpanded(callerEffective, targetEffective);
    }

    public void assertCanAssignRoles(
            String tenantRealm,
            Collection<String> callerEffectiveRoles,
            Collection<String> targetCurrentRoles,
            Collection<String> desiredRoles) {
        Set<String> callerEffective = expandEffectiveRoles(tenantRealm, callerEffectiveRoles);
        Set<String> currentEffective = expandEffectiveRoles(tenantRealm, targetCurrentRoles);
        Set<String> desiredEffective = expandEffectiveRoles(tenantRealm, desiredRoles);

        assertCanManageTargetExpanded(callerEffective, currentEffective);

        Set<String> callerLower = toLowerSet(callerEffective);
        Set<String> currentLower = toLowerSet(currentEffective);
        Set<String> desiredLower = toLowerSet(desiredEffective);

        for (String role : desiredEffective) {
            if (!currentLower.contains(role.toLowerCase(Locale.ROOT))) {
                assertRoleMutationAllowed(callerLower, role, "assign");
            }
        }
        for (String role : currentEffective) {
            if (!desiredLower.contains(role.toLowerCase(Locale.ROOT))) {
                assertRoleMutationAllowed(callerLower, role, "remove");
            }
        }
    }

    /**
     * Evaluates whether a caller holding {@code callerEffectiveRoles} is permitted to assign a role
     * whose recursive composite closure is {@code roleEffectiveClosure}.
     */
    public boolean canCallerAssignRole(
            Collection<String> callerEffectiveRoles,
            Collection<String> roleEffectiveClosure) {
        Set<String> callerSet = toLowerSet(normalizeRoles(callerEffectiveRoles));
        if (highestTier(callerSet) == RoleTier.TIER_3_APP_USER) {
            return false;
        }
        Set<String> closure = normalizeRoles(roleEffectiveClosure);
        if (closure.isEmpty()) {
            return false;
        }
        for (String role : closure) {
            RoleTier tier = classifyRole(role);
            if (tier == RoleTier.TIER_0_PLATFORM || tier == RoleTier.TIER_1_APPROVER) {
                return false;
            }
            if (tier == RoleTier.TIER_2_OPERATOR_ADMIN && !callerSet.contains(role.toLowerCase(Locale.ROOT))) {
                return false;
            }
        }
        return true;
    }

    /**
     * Enforces 4-tier governance over added and removed Keycloak group memberships, checking target
     * user protection plus every role in {@code addedGroupEffectiveRoles} and
     * {@code removedGroupEffectiveRoles} (ancestor-chain + recursive composite closures).
     */
    public void assertCanAssignGroups(
            String tenantRealm,
            Collection<String> callerDirectOrEffectiveRoles,
            Collection<String> targetCurrentRoles,
            Collection<String> addedGroupEffectiveRoles,
            Collection<String> removedGroupEffectiveRoles) {
        Set<String> callerEffective = expandEffectiveRoles(tenantRealm, callerDirectOrEffectiveRoles);
        Set<String> currentEffective = expandEffectiveRoles(tenantRealm, targetCurrentRoles);
        assertCanManageTargetExpanded(callerEffective, currentEffective);

        Set<String> callerLower = toLowerSet(callerEffective);
        for (String role : normalizeRoles(addedGroupEffectiveRoles)) {
            assertRoleMutationAllowed(callerLower, role, "assign");
        }
        for (String role : normalizeRoles(removedGroupEffectiveRoles)) {
            assertRoleMutationAllowed(callerLower, role, "remove");
        }
    }

    /**
     * Enforces bidirectional group protection: blocks non-admin callers ({@code ROLE_ESCALATION_FORBIDDEN}),
     * blocks mutations on {@code protectedGroup = true} groups ({@code HIGHER_TIER_MEMBER_AFFECTED}),
     * and blocks mutations affecting any direct or descendant-subgroup member holding a strictly higher
     * privilege tier than the caller ({@code HIGHER_TIER_MEMBER_AFFECTED}).
     */
    public void assertCanMutateGroupGovernance(
            String tenantRealm,
            Collection<String> callerDirectOrEffectiveRoles,
            boolean protectedGroup,
            Map<String, Set<String>> memberEffectiveRoles) {
        Set<String> callerEffective = expandEffectiveRoles(tenantRealm, callerDirectOrEffectiveRoles);
        RoleTier callerTier = highestTier(callerEffective);
        if (callerTier == RoleTier.TIER_3_APP_USER) {
            throw new ApiException(
                    ApiErrorCode.ROLE_ESCALATION_FORBIDDEN,
                    "Caller lacks administrative governance authority."
            );
        }
        if (protectedGroup) {
            throw new ApiException(
                    ApiErrorCode.HIGHER_TIER_MEMBER_AFFECTED,
                    "Protected groups cannot be modified or deleted."
            );
        }
        if (memberEffectiveRoles == null || memberEffectiveRoles.isEmpty()) {
            return;
        }
        for (Set<String> rawMemberRoles : memberEffectiveRoles.values()) {
            Set<String> memberEffective = expandEffectiveRoles(tenantRealm, rawMemberRoles);
            RoleTier memberTier = highestTier(memberEffective);
            if (memberTier.isHigherPrivilegeThan(callerTier)) {
                throw new ApiException(
                        ApiErrorCode.HIGHER_TIER_MEMBER_AFFECTED,
                        "Cannot mutate group affecting a member holding higher-privilege tier " + memberTier + "."
                );
            }
        }
    }

    /**
     * Enforces bidirectional governance on group deletion ({@code UC-GRP-04}):
     * 1. Higher-tier members / protected group ({@code 403 HIGHER_TIER_MEMBER_AFFECTED}),
     * 2. Self-action revoking caller's own governance role ({@code 403 SELF_ACTION_FORBIDDEN}),
     * 3. Group effective roles including ancestor & composite closures ({@code 403 ROLE_ESCALATION_FORBIDDEN}).
     */
    public void assertCanDeleteGroup(
            String tenantRealm,
            String callerSub,
            Collection<String> callerDirectOrEffectiveRoles,
            boolean protectedGroup,
            Collection<String> groupEffectiveRoles,
            Map<String, Set<String>> memberEffectiveRoles) {
        assertCanMutateGroupGovernance(tenantRealm, callerDirectOrEffectiveRoles, protectedGroup, memberEffectiveRoles);
        Set<String> callerEffective = expandEffectiveRoles(tenantRealm, callerDirectOrEffectiveRoles);
        Set<String> groupEffective = expandEffectiveRoles(tenantRealm, groupEffectiveRoles);

        if (isCallerMember(callerSub, memberEffectiveRoles) && containsGovernanceRole(groupEffective)) {
            throw new ApiException(
                    ApiErrorCode.SELF_ACTION_FORBIDDEN,
                    "Users are not permitted to delete a group that revokes their own governance role."
            );
        }

        Set<String> callerLower = toLowerSet(callerEffective);
        for (String role : groupEffective) {
            assertRoleMutationAllowed(callerLower, role, "remove");
        }
    }

    /**
     * Enforces bidirectional governance on group role updates ({@code UC-GRP-05}):
     * 1. Higher-tier members / protected group ({@code 403 HIGHER_TIER_MEMBER_AFFECTED}),
     * 2. Self-escalation or self-stripping governance roles ({@code 403 SELF_ACTION_FORBIDDEN}),
     * 3. Added and removed effective roles including ancestor & composite closures ({@code 403 ROLE_ESCALATION_FORBIDDEN}).
     */
    public void assertCanUpdateGroupRoles(
            String tenantRealm,
            String callerSub,
            Collection<String> callerDirectOrEffectiveRoles,
            boolean protectedGroup,
            Collection<String> currentGroupEffectiveRoles,
            Collection<String> desiredGroupEffectiveRoles,
            Map<String, Set<String>> memberEffectiveRoles) {
        assertCanMutateGroupGovernance(tenantRealm, callerDirectOrEffectiveRoles, protectedGroup, memberEffectiveRoles);

        Set<String> callerEffective = expandEffectiveRoles(tenantRealm, callerDirectOrEffectiveRoles);
        Set<String> currentEffective = expandEffectiveRoles(tenantRealm, currentGroupEffectiveRoles);
        Set<String> desiredEffective = expandEffectiveRoles(tenantRealm, desiredGroupEffectiveRoles);

        Set<String> currentLower = toLowerSet(currentEffective);
        Set<String> desiredLower = toLowerSet(desiredEffective);

        List<String> added = new ArrayList<>();
        for (String role : desiredEffective) {
            if (!currentLower.contains(role.toLowerCase(Locale.ROOT))) {
                added.add(role);
            }
        }
        List<String> removed = new ArrayList<>();
        for (String role : currentEffective) {
            if (!desiredLower.contains(role.toLowerCase(Locale.ROOT))) {
                removed.add(role);
            }
        }

        if (isCallerMember(callerSub, memberEffectiveRoles)) {
            if (containsGovernanceRole(added)) {
                throw new ApiException(
                        ApiErrorCode.SELF_ACTION_FORBIDDEN,
                        "Users are not permitted to escalate their own governance roles through a group."
                );
            }
            if (containsGovernanceRole(removed)) {
                throw new ApiException(
                        ApiErrorCode.SELF_ACTION_FORBIDDEN,
                        "Users are not permitted to revoke their own governance roles through a group."
                );
            }
        }

        Set<String> callerLower = toLowerSet(callerEffective);
        for (String role : added) {
            assertRoleMutationAllowed(callerLower, role, "assign");
        }
        for (String role : removed) {
            assertRoleMutationAllowed(callerLower, role, "remove");
        }
    }

    public void assertNotSelfAction(String callerSub, String targetSub, String action) {
        if (callerSub != null && !callerSub.isBlank() && callerSub.equals(targetSub)) {
            String safeAction = (action == null || action.isBlank()) ? "perform this action on" : action.trim();
            throw new ApiException(
                    ApiErrorCode.SELF_ACTION_FORBIDDEN,
                    "Users are not permitted to " + ProblemDetailFactory.sanitizeForLog(safeAction)
                            + " their own account."
            );
        }
    }

    /**
     * Enforces that all direct and transitively expanded composite roles resolve strictly to
     * {@link RoleTier#TIER_3_APP_USER}; any Tier 0/1/2 role fails closed with {@code ROLE_ESCALATION_FORBIDDEN}.
     */
    public void assertStrictlyTier3Roles(String tenantRealm, Collection<String> roles) {
        Set<String> effectiveRoles = expandEffectiveRoles(tenantRealm, roles);
        for (String role : effectiveRoles) {
            RoleTier tier = classifyRole(role);
            if (tier != RoleTier.TIER_3_APP_USER) {
                throw new ApiException(
                        ApiErrorCode.ROLE_ESCALATION_FORBIDDEN,
                        "Only Tier 3 application roles are permitted here; role '"
                                + ProblemDetailFactory.sanitizeForLog(role)
                                + "' belongs to protected tier " + tier + "."
                );
            }
        }
    }

    private void assertCanManageTargetExpanded(Set<String> callerEffective, Set<String> targetEffective) {
        RoleTier callerTier = highestTier(callerEffective);
        if (callerTier == RoleTier.TIER_3_APP_USER) {
            throw new ApiException(
                    ApiErrorCode.ROLE_ESCALATION_FORBIDDEN,
                    "Caller lacks administrative governance authority."
            );
        }
        RoleTier targetTier = highestTier(targetEffective);
        if (targetTier.isHigherPrivilegeThan(callerTier)) {
            throw new ApiException(
                    ApiErrorCode.ROLE_ESCALATION_FORBIDDEN,
                    "Cannot manage a target user holding higher-privilege tier " + targetTier + "."
            );
        }
    }

    /**
     * Governance check for account LIFECYCLE actions on another user (profile update, disable, reactivate,
     * password reset / invite). In addition to {@link #assertCanManageTargetUser}, Tier 2 is treated as a strict
     * subset tier: a peer operator may only be managed by a caller whose Tier 2 authority covers every Tier 2 role
     * the target holds (e.g. a delete-only operator cannot disable an awgment-account-all operator or an ACL admin).
     * Tier 3 role/group assignment intentionally keeps the plain tier comparison (no false lockout).
     */
    public void assertCanManageTargetLifecycle(
            String tenantRealm,
            Collection<String> callerDirectOrEffectiveRoles,
            Collection<String> targetRoles) {
        Set<String> callerEffective = expandEffectiveRoles(tenantRealm, callerDirectOrEffectiveRoles);
        Set<String> targetEffective = expandEffectiveRoles(tenantRealm, targetRoles);
        assertCanManageTargetExpanded(callerEffective, targetEffective);
        if (highestTier(callerEffective) == RoleTier.TIER_2_OPERATOR_ADMIN
                && highestTier(targetEffective) == RoleTier.TIER_2_OPERATOR_ADMIN) {
            Set<String> callerTier2 = impliedTier2Roles(callerEffective);
            for (String targetRole : impliedTier2Roles(targetEffective)) {
                if (!callerTier2.contains(targetRole)) {
                    throw new ApiException(
                            ApiErrorCode.ROLE_ESCALATION_FORBIDDEN,
                            "Cannot manage a peer operator holding Tier 2 role '"
                                    + ProblemDetailFactory.sanitizeForLog(targetRole) + "' that you do not hold."
                    );
                }
            }
        }
    }

    private Set<String> impliedTier2Roles(Set<String> effectiveRoles) {
        Set<String> tier2 = new LinkedHashSet<>();
        for (String role : effectiveRoles) {
            if (role != null && !role.isBlank() && classifyRole(role) == RoleTier.TIER_2_OPERATOR_ADMIN) {
                tier2.add(role.trim().toLowerCase(Locale.ROOT));
            }
        }
        if (tier2.contains(ACCOUNT_ALL_ROLE)) {
            tier2.addAll(ACCOUNT_ALL_IMPLIED_ROLES);
        }
        return tier2;
    }

    private void assertRoleMutationAllowed(Set<String> callerEffectiveLower, String role, String verb) {
        RoleTier tier = classifyRole(role);
        if (tier == RoleTier.TIER_0_PLATFORM || tier == RoleTier.TIER_1_APPROVER) {
            throw new ApiException(
                    ApiErrorCode.ROLE_ESCALATION_FORBIDDEN,
                    "Cannot " + verb + " protected " + tier + " role '"
                            + ProblemDetailFactory.sanitizeForLog(role) + "'."
            );
        }
        if (tier == RoleTier.TIER_2_OPERATOR_ADMIN && !callerEffectiveLower.contains(role.toLowerCase(Locale.ROOT))) {
            throw new ApiException(
                    ApiErrorCode.ROLE_ESCALATION_FORBIDDEN,
                    "Caller lacks ownership to " + verb + " Tier 2 role '"
                            + ProblemDetailFactory.sanitizeForLog(role) + "'."
            );
        }
    }

    private boolean containsGovernanceRole(Collection<String> roles) {
        for (String role : roles) {
            if (classifyRole(role) != RoleTier.TIER_3_APP_USER) {
                return true;
            }
        }
        return false;
    }

    private static boolean isCallerMember(String callerSub, Map<String, Set<String>> memberEffectiveRoles) {
        if (callerSub == null || callerSub.isBlank() || memberEffectiveRoles == null || memberEffectiveRoles.isEmpty()) {
            return false;
        }
        return memberEffectiveRoles.containsKey(callerSub.trim());
    }

    private static Set<String> toLowerSet(Collection<String> roles) {
        if (roles == null || roles.isEmpty()) {
            return Set.of();
        }
        Set<String> lower = new LinkedHashSet<>(roles.size());
        for (String role : roles) {
            if (role != null && !role.isBlank()) {
                lower.add(role.trim().toLowerCase(Locale.ROOT));
            }
        }
        return lower;
    }

    private static Set<String> normalizeRoles(Collection<String> roles) {
        if (roles == null || roles.isEmpty()) {
            return Set.of();
        }
        Set<String> normalized = new LinkedHashSet<>();
        for (String role : roles) {
            if (role != null && !role.isBlank()) {
                normalized.add(role.trim());
            }
        }
        return normalized;
    }

    private static void enqueueNonBlank(
            Collection<String> roles, Set<String> visited, Deque<String> queue) {
        for (String role : roles) {
            if (role != null && !role.isBlank()) {
                String trimmed = role.trim();
                if (visited.add(trimmed)) {
                    queue.add(trimmed);
                }
            }
        }
    }
}
