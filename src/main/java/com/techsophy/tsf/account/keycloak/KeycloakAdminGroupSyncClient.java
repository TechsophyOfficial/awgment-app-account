package com.techsophy.tsf.account.keycloak;

import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import com.techsophy.tsf.account.error.ProblemDetailFactory;
import com.techsophy.tsf.account.group.GroupStatus;
import com.techsophy.tsf.account.outbox.OutboxProperties;
import com.techsophy.tsf.account.security.AwgmentSecurityProperties;
import io.micrometer.core.instrument.MeterRegistry;
import jakarta.annotation.PreDestroy;
import jakarta.ws.rs.NotFoundException;
import jakarta.ws.rs.core.Response;
import lombok.extern.slf4j.Slf4j;
import org.keycloak.admin.client.CreatedResponseUtil;
import org.keycloak.admin.client.resource.GroupResource;
import org.keycloak.admin.client.resource.GroupsResource;
import org.keycloak.admin.client.resource.RealmResource;
import org.keycloak.representations.idm.GroupRepresentation;
import org.keycloak.representations.idm.RoleRepresentation;
import org.keycloak.representations.idm.UserRepresentation;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Keycloak 26 Admin Client adapter for coalesced group reconciliation (tombstone deletion without
 * resurrection, {@code awgment_sync_version} fencing, {@code 409} race recovery, {@code null}-preserving
 * role convergence), cycle-safe subgroup/member governance inspection, and full realm group sync.
 */
@Slf4j
@Component
public class KeycloakAdminGroupSyncClient implements KeycloakGroupSyncClient, AutoCloseable {

    private static final String ATTR_AWGMENT_GROUP_ID = "awgment_group_id";
    private static final String ATTR_AWGMENT_SYNC_VERSION = "awgment_sync_version";
    private static final String ATTR_AWGMENT_PROTECTED_GROUP = "awgment_protected_group";
    private static final int PAGE_SIZE = 100;
    private static final int MAX_PAGES = 100;
    private static final int MAX_SUBGROUP_DEPTH = 32;
    private static final int MAX_GROUPS_VISITED = 2000;

    private final KeycloakAdminUserSyncClient sharedUserSyncClient;
    private final KeycloakAdminProperties adminProperties;
    private final AwgmentSecurityProperties securityProperties;
    private final OutboxProperties outboxProperties;
    private final MeterRegistry meterRegistry;
    private final Object fallbackLock = new Object();
    private volatile KeycloakAdminUserSyncClient ownedFallbackClient;

    @Autowired
    public KeycloakAdminGroupSyncClient(
            ObjectProvider<KeycloakAdminUserSyncClient> userSyncClientProvider,
            KeycloakAdminProperties adminProperties,
            AwgmentSecurityProperties securityProperties,
            OutboxProperties outboxProperties,
            ObjectProvider<MeterRegistry> meterRegistryProvider) {
        this.sharedUserSyncClient = userSyncClientProvider != null ? userSyncClientProvider.getIfAvailable() : null;
        this.adminProperties = adminProperties;
        this.securityProperties = securityProperties;
        this.outboxProperties = outboxProperties;
        this.meterRegistry = meterRegistryProvider != null ? meterRegistryProvider.getIfAvailable() : null;
    }

    KeycloakAdminGroupSyncClient(KeycloakAdminUserSyncClient userSyncClient) {
        this.sharedUserSyncClient = Objects.requireNonNull(userSyncClient, "userSyncClient must not be null");
        this.adminProperties = null;
        this.securityProperties = null;
        this.outboxProperties = null;
        this.meterRegistry = null;
    }

    @Override
    @PreDestroy
    public void close() {
        KeycloakAdminUserSyncClient toClose;
        synchronized (fallbackLock) {
            toClose = ownedFallbackClient;
            ownedFallbackClient = null;
        }
        if (toClose != null) {
            toClose.close();
        }
    }

    private KeycloakAdminUserSyncClient userSyncClient() {
        if (sharedUserSyncClient != null) {
            return sharedUserSyncClient;
        }
        KeycloakAdminUserSyncClient current = ownedFallbackClient;
        if (current != null) {
            return current;
        }
        synchronized (fallbackLock) {
            if (ownedFallbackClient == null) {
                ownedFallbackClient = new KeycloakAdminUserSyncClient(
                        adminProperties, securityProperties, outboxProperties, meterRegistry);
            }
            return ownedFallbackClient;
        }
    }

    @Override
    public ReconcileResult reconcileGroup(String realm, GroupReconcilePayload payload) {
        KeycloakAdminUserSyncClient.requireRealmName(realm);
        Objects.requireNonNull(payload, "payload must not be null");
        String safeRealm = ProblemDetailFactory.sanitizeForLog(realm);
        try {
            KeycloakAdminUserSyncClient client = userSyncClient();
            return client.executeWithClient(keycloak -> {
                RealmResource realmResource = keycloak.realm(realm);
                GroupsResource groupsResource = requireGroupsResource(realmResource, safeRealm);
                GroupRepresentation existing = findExistingGroup(groupsResource, payload);

                if (payload.status() == GroupStatus.DELETED) {
                    return reconcileDeletedGroup(groupsResource, existing, payload, safeRealm);
                }

                if (existing != null) {
                    return updateExistingGroup(client, realm, realmResource, groupsResource, existing, payload, safeRealm);
                }

                GroupRepresentation newGroup = buildNewGroupRepresentation(payload);
                String createdId = createGroupInKeycloak(groupsResource, newGroup, payload);
                if (createdId == null) {
                    GroupRepresentation concurrent = findTopLevelGroupByExactName(groupsResource, payload.name());
                    if (concurrent == null) {
                        throw new ApiException(
                                ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR,
                                "Keycloak reported conflict creating group in realm '" + safeRealm
                                        + "' but lookup returned empty."
                        );
                    }
                    return updateExistingGroup(client, realm, realmResource, groupsResource, concurrent, payload, safeRealm);
                }

                if (payload.desiredRoles() != null) {
                    GroupResource createdRes = groupsResource.group(createdId);
                    if (createdRes != null) {
                        client.convergeRoleMappings(
                                realm, realmResource, createdRes.roles(), payload.desiredRoles());
                    }
                }
                return new ReconcileResult(createdId, false);
            });
        } catch (ApiException ex) {
            throw ex;
        } catch (RuntimeException ex) {
            log.error("Failed to reconcile groupId={} in Keycloak realm '{}': {}",
                    payload.groupId(), safeRealm, ProblemDetailFactory.sanitizeForLog(ex.getMessage()), ex);
            throw new ApiException(
                    ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR,
                    "Failed to reconcile group in Keycloak realm '" + safeRealm + "'."
            );
        }
    }

    @Override
    public KeycloakGroupGovernanceSnapshot inspectGroupGovernance(String realm, String keycloakGroupId) {
        KeycloakAdminUserSyncClient.requireRealmName(realm);
        if (keycloakGroupId == null || keycloakGroupId.isBlank()) {
            return null;
        }
        String targetId = keycloakGroupId.trim();
        String safeRealm = ProblemDetailFactory.sanitizeForLog(realm);
        try {
            KeycloakAdminUserSyncClient client = userSyncClient();
            return client.executeWithClient(keycloak -> {
                RealmResource realmResource = keycloak.realm(realm);
                GroupsResource groupsResource = requireGroupsResource(realmResource, safeRealm);
                GroupRepresentation targetRep = fetchGroupOrReturnNull(realmResource, groupsResource, targetId, safeRealm);
                if (targetRep == null) {
                    return null;
                }

                KeycloakAdminUserSyncClient.LazyGroupInspectionContext ctx =
                        client.newGroupInspectionContext(realmResource, groupsResource);
                ctx.groupRepCache.put(targetId, targetRep);

                Set<String> targetDirectRoles = new LinkedHashSet<>();
                Deque<RoleRepresentation> expansionQueue = new ArrayDeque<>();
                ctx.collectGroupDirectRoles(targetId, targetDirectRoles, expansionQueue);

                Set<String> directAndInheritedRoles = new LinkedHashSet<>(targetDirectRoles);
                Set<String> visitedAncestors = new LinkedHashSet<>();
                visitedAncestors.add(targetId);
                GroupRepresentation current = targetRep;
                while (current != null) {
                    GroupRepresentation parent = ctx.resolveParentGroup(current, visitedAncestors);
                    if (parent == null || parent.getId() == null || parent.getId().isBlank()) {
                        break;
                    }
                    ctx.collectGroupDirectRoles(parent.getId().trim(), directAndInheritedRoles, expansionQueue);
                    current = parent;
                }

                Set<String> effectiveRoles = new LinkedHashSet<>(directAndInheritedRoles);
                KeycloakAdminUserSyncClient.expandBfsFromQueue(
                        realmResource, expansionQueue, effectiveRoles, ctx.compositeChildrenCache);

                SubgroupTraversal traversal = traverseGroupAndDescendants(groupsResource, targetId);
                Map<String, Set<String>> memberEffectiveRoles = new LinkedHashMap<>(traversal.memberSubs().size());
                for (String memberSub : traversal.memberSubs()) {
                    Set<String> memberRoles = client.collectUserEffectiveRoles(
                            realmResource, memberSub, safeRealm, ctx.compositeChildrenCache);
                    memberEffectiveRoles.put(memberSub, memberRoles);
                }

                return new KeycloakGroupGovernanceSnapshot(
                        targetId,
                        targetRep.getName(),
                        targetRep.getPath(),
                        traversal.hasSubgroups(),
                        isProtectedAttribute(targetRep.getAttributes()),
                        targetDirectRoles,
                        effectiveRoles,
                        traversal.memberSubs(),
                        memberEffectiveRoles
                );
            });
        } catch (ApiException ex) {
            throw ex;
        } catch (RuntimeException ex) {
            log.error("Failed to inspect group governance for group '{}' in realm '{}': {}",
                    ProblemDetailFactory.sanitizeForLog(targetId),
                    safeRealm,
                    ProblemDetailFactory.sanitizeForLog(ex.getMessage()),
                    ex);
            throw new ApiException(
                    ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR,
                    "Failed to inspect group governance in Keycloak realm '" + safeRealm + "'."
            );
        }
    }

    @Override
    public Set<String> fetchGroupDirectRoles(String realm, String keycloakGroupId) {
        KeycloakAdminUserSyncClient.requireRealmName(realm);
        if (keycloakGroupId == null || keycloakGroupId.isBlank()) {
            return Set.of();
        }
        String targetId = keycloakGroupId.trim();
        String safeRealm = ProblemDetailFactory.sanitizeForLog(realm);
        try {
            KeycloakAdminUserSyncClient client = userSyncClient();
            return client.executeWithClient(keycloak -> {
                RealmResource realmResource = keycloak.realm(realm);
                GroupsResource groupsResource = requireGroupsResource(realmResource, safeRealm);
                GroupResource groupResource = groupsResource.group(targetId);
                if (groupResource == null) {
                    return Set.of();
                }
                List<RoleRepresentation> roleReps;
                try {
                    roleReps = client.fetchGroupRoleMappings(
                            groupResource, () -> client.resolveManageableClients(realmResource));
                } catch (NotFoundException ex) {
                    KeycloakAdminUserSyncClient.verifyRealmExists(realmResource, safeRealm);
                    return Set.of();
                }
                Set<String> roleNames = new LinkedHashSet<>();
                for (RoleRepresentation rep : roleReps) {
                    if (rep != null && rep.getName() != null && !rep.getName().isBlank()) {
                        roleNames.add(rep.getName().trim());
                    }
                }
                return Set.copyOf(roleNames);
            });
        } catch (ApiException ex) {
            throw ex;
        } catch (RuntimeException ex) {
            log.error("Failed to fetch direct roles for group '{}' in realm '{}': {}",
                    ProblemDetailFactory.sanitizeForLog(targetId),
                    safeRealm,
                    ProblemDetailFactory.sanitizeForLog(ex.getMessage()),
                    ex);
            throw new ApiException(
                    ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR,
                    "Failed to fetch group roles from Keycloak realm '" + safeRealm + "'."
            );
        }
    }

    @Override
    public List<KeycloakRealmGroupSummary> fetchAllRealmGroups(String realm) {
        KeycloakAdminUserSyncClient.requireRealmName(realm);
        String safeRealm = ProblemDetailFactory.sanitizeForLog(realm);
        try {
            KeycloakAdminUserSyncClient client = userSyncClient();
            return client.executeWithClient(keycloak -> {
                RealmResource realmResource = keycloak.realm(realm);
                GroupsResource groupsResource = requireGroupsResource(realmResource, safeRealm);
                KeycloakAdminUserSyncClient.LazyGroupInspectionContext ctx =
                        client.newGroupInspectionContext(realmResource, groupsResource);

                List<GroupRepresentation> topLevel = fetchTopLevelGroupsPaginated(groupsResource);
                if (topLevel.isEmpty()) {
                    return List.of();
                }

                List<KeycloakRealmGroupSummary> summaries = new ArrayList<>();
                Set<String> visitedIds = new LinkedHashSet<>();
                Deque<RealmGroupBfsNode> queue = new ArrayDeque<>();
                for (GroupRepresentation root : topLevel) {
                    if (root != null && root.getId() != null && !root.getId().isBlank()
                            && visitedIds.size() < MAX_GROUPS_VISITED
                            && visitedIds.add(root.getId().trim())) {
                        queue.add(new RealmGroupBfsNode(root, 0, Set.of()));
                    }
                }

                while (!queue.isEmpty()) {
                    RealmGroupBfsNode node = queue.poll();
                    GroupRepresentation rep = node.representation();
                    String id = rep.getId().trim();

                    Set<String> directRoles = new LinkedHashSet<>();
                    Deque<RoleRepresentation> expansionQueue = new ArrayDeque<>();
                    ctx.collectGroupDirectRoles(id, directRoles, expansionQueue);

                    Set<String> directAndInherited = new LinkedHashSet<>(node.inheritedEffectiveRoles());
                    directAndInherited.addAll(directRoles);
                    Set<String> effectiveRoles = new LinkedHashSet<>(directAndInherited);
                    KeycloakAdminUserSyncClient.expandBfsFromQueue(
                            realmResource, expansionQueue, effectiveRoles, ctx.compositeChildrenCache);

                    summaries.add(new KeycloakRealmGroupSummary(
                            id,
                            rep.getName(),
                            rep.getPath(),
                            isProtectedAttribute(rep.getAttributes()),
                            List.copyOf(directRoles),
                            Set.copyOf(effectiveRoles)
                    ));

                    if (node.depth() < MAX_SUBGROUP_DEPTH && visitedIds.size() < MAX_GROUPS_VISITED) {
                        GroupResource groupResource = groupsResource.group(id);
                        if (groupResource != null) {
                            for (GroupRepresentation child : fetchSubGroupsPaginated(groupResource)) {
                                if (child != null && child.getId() != null && !child.getId().isBlank()
                                        && visitedIds.size() < MAX_GROUPS_VISITED
                                        && visitedIds.add(child.getId().trim())) {
                                    queue.add(new RealmGroupBfsNode(
                                            child, node.depth() + 1, Set.copyOf(effectiveRoles)));
                                }
                            }
                        }
                    }
                }
                return List.copyOf(summaries);
            });
        } catch (ApiException ex) {
            throw ex;
        } catch (RuntimeException ex) {
            log.error("Failed to fetch realm groups in realm '{}': {}",
                    safeRealm, ProblemDetailFactory.sanitizeForLog(ex.getMessage()), ex);
            throw new ApiException(
                    ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR,
                    "Failed to list groups from Keycloak realm '" + safeRealm + "'."
            );
        }
    }

    private ReconcileResult reconcileDeletedGroup(
            GroupsResource groupsResource,
            GroupRepresentation existing,
            GroupReconcilePayload payload,
            String safeRealm) {
        if (existing == null) {
            return new ReconcileResult(null, false);
        }
        long kcVersion = KeycloakAdminUserSyncClient.parseSyncVersion(existing.getAttributes());
        if (kcVersion > payload.syncVersion()) {
            log.info("Fenced stale Keycloak group delete in realm '{}': kcVersion={} > payloadVersion={}",
                    safeRealm, kcVersion, payload.syncVersion());
            return new ReconcileResult(existing.getId(), true);
        }
        try {
            GroupResource groupRes = groupsResource.group(existing.getId());
            if (groupRes != null) {
                groupRes.remove();
            }
        } catch (NotFoundException ignored) {
            // Already removed in Keycloak — idempotent tombstone completion
        }
        return new ReconcileResult(existing.getId(), false);
    }

    private ReconcileResult updateExistingGroup(
            KeycloakAdminUserSyncClient client,
            String realm,
            RealmResource realmResource,
            GroupsResource groupsResource,
            GroupRepresentation existing,
            GroupReconcilePayload payload,
            String safeRealm) {
        long kcVersion = KeycloakAdminUserSyncClient.parseSyncVersion(existing.getAttributes());
        if (kcVersion > payload.syncVersion()) {
            log.info("Fenced stale Keycloak group reconciliation in realm '{}': kcVersion={} > payloadVersion={}",
                    safeRealm, kcVersion, payload.syncVersion());
            return new ReconcileResult(existing.getId(), true);
        }

        if (payload.name() != null && !payload.name().isBlank()) {
            existing.setName(payload.name().trim());
        }
        Map<String, List<String>> attrs = existing.getAttributes() != null
                ? new LinkedHashMap<>(existing.getAttributes())
                : new LinkedHashMap<>();
        applyManagedAttributes(attrs, payload);
        existing.setAttributes(attrs);

        GroupResource groupRes = groupsResource.group(existing.getId());
        groupRes.update(existing);

        if (payload.desiredRoles() != null) {
            client.convergeRoleMappings(realm, realmResource, groupRes.roles(), payload.desiredRoles());
        }
        return new ReconcileResult(existing.getId(), false);
    }

    private static GroupRepresentation buildNewGroupRepresentation(GroupReconcilePayload payload) {
        GroupRepresentation rep = new GroupRepresentation();
        rep.setName(payload.name() != null ? payload.name().trim() : null);
        Map<String, List<String>> attrs = new LinkedHashMap<>();
        applyManagedAttributes(attrs, payload);
        rep.setAttributes(attrs);
        return rep;
    }

    private static void applyManagedAttributes(Map<String, List<String>> attrs, GroupReconcilePayload payload) {
        KeycloakAdminUserSyncClient.setOrRemoveManagedAttribute(
                attrs, ATTR_AWGMENT_GROUP_ID, String.valueOf(payload.groupId()));
        KeycloakAdminUserSyncClient.setOrRemoveManagedAttribute(
                attrs, ATTR_AWGMENT_SYNC_VERSION, String.valueOf(payload.syncVersion()));
        KeycloakAdminUserSyncClient.setOrRemoveManagedAttribute(
                attrs, ATTR_AWGMENT_PROTECTED_GROUP, String.valueOf(payload.protectedGroup()));
    }

    private String createGroupInKeycloak(
            GroupsResource groupsResource,
            GroupRepresentation newGroup,
            GroupReconcilePayload payload) {
        try (Response response = groupsResource.add(newGroup)) {
            int statusCode = response.getStatus();
            if (statusCode == Response.Status.CONFLICT.getStatusCode()) {
                return null;
            }
            if (statusCode < 200 || statusCode >= 300) {
                throw new ApiException(
                        ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR,
                        "Keycloak group create failed for groupId=" + payload.groupId() + " with HTTP " + statusCode
                );
            }
            return CreatedResponseUtil.getCreatedId(response);
        }
    }

    private GroupRepresentation findExistingGroup(GroupsResource groupsResource, GroupReconcilePayload payload) {
        if (payload.keycloakGroupId() != null && !payload.keycloakGroupId().isBlank()) {
            try {
                GroupResource groupRes = groupsResource.group(payload.keycloakGroupId().trim());
                return groupRes != null ? groupRes.toRepresentation() : null;
            } catch (NotFoundException ignored) {
                return null;
            }
        }
        GroupRepresentation byName = findTopLevelGroupByExactName(groupsResource, payload.name());
        if (byName == null) {
            return null;
        }
        if (payload.status() == GroupStatus.DELETED) {
            // Only clean up an unbound orphan whose awgment_group_id proves ownership by this tombstone
            return matchesAwgmentGroupId(byName.getAttributes(), payload.groupId()) ? byName : null;
        }
        return byName;
    }

    private static GroupRepresentation findTopLevelGroupByExactName(GroupsResource groupsResource, String name) {
        if (name == null || name.isBlank()) {
            return null;
        }
        String trimmed = name.trim();
        List<GroupRepresentation> matches = KeycloakAdminUserSyncClient.safeList(
                groupsResource.groups(trimmed, Boolean.TRUE, 0, PAGE_SIZE, false));
        GroupRepresentation caseInsensitiveFallback = null;
        for (GroupRepresentation candidate : matches) {
            if (candidate == null || candidate.getName() == null) {
                continue;
            }
            String candidateName = candidate.getName().trim();
            if (candidateName.equals(trimmed)) {
                return candidate;
            }
            if (caseInsensitiveFallback == null && candidateName.equalsIgnoreCase(trimmed)) {
                caseInsensitiveFallback = candidate;
            }
        }
        return caseInsensitiveFallback;
    }

    private static GroupRepresentation fetchGroupOrReturnNull(
            RealmResource realmResource,
            GroupsResource groupsResource,
            String groupId,
            String safeRealm) {
        try {
            GroupResource groupResource = groupsResource.group(groupId);
            return groupResource != null ? groupResource.toRepresentation() : null;
        } catch (NotFoundException ex) {
            KeycloakAdminUserSyncClient.verifyRealmExists(realmResource, safeRealm);
            return null;
        }
    }

    private SubgroupTraversal traverseGroupAndDescendants(GroupsResource groupsResource, String rootGroupId) {
        Set<String> visitedGroupIds = new LinkedHashSet<>();
        visitedGroupIds.add(rootGroupId);
        Deque<GroupBfsNode> queue = new ArrayDeque<>();
        queue.add(new GroupBfsNode(rootGroupId, 0));

        boolean hasSubgroups = false;
        Set<String> memberSubs = new LinkedHashSet<>();

        while (!queue.isEmpty()) {
            GroupBfsNode current = queue.poll();
            GroupResource groupResource = groupsResource.group(current.groupId());
            if (groupResource == null) {
                continue;
            }
            collectMembersPaginated(groupResource, memberSubs);

            if (current.depth() < MAX_SUBGROUP_DEPTH) {
                List<GroupRepresentation> children = fetchSubGroupsPaginated(groupResource);
                if (current.depth() == 0 && !children.isEmpty()) {
                    hasSubgroups = true;
                }
                for (GroupRepresentation child : children) {
                    if (child == null || child.getId() == null || child.getId().isBlank()) {
                        continue;
                    }
                    String childId = child.getId().trim();
                    if (visitedGroupIds.size() < MAX_GROUPS_VISITED && visitedGroupIds.add(childId)) {
                        queue.add(new GroupBfsNode(childId, current.depth() + 1));
                    }
                }
            }
        }
        return new SubgroupTraversal(hasSubgroups, Set.copyOf(memberSubs));
    }

    private static void collectMembersPaginated(GroupResource groupResource, Set<String> memberSubs) {
        int first = 0;
        for (int pageNum = 0; pageNum < MAX_PAGES; pageNum++) {
            List<UserRepresentation> page = KeycloakAdminUserSyncClient.safeList(
                    groupResource.members(first, PAGE_SIZE));
            if (page.isEmpty()) {
                break;
            }
            for (UserRepresentation member : page) {
                if (member != null && member.getId() != null && !member.getId().isBlank()) {
                    memberSubs.add(member.getId().trim());
                }
            }
            if (page.size() < PAGE_SIZE) {
                break;
            }
            first += PAGE_SIZE;
        }
    }

    private static List<GroupRepresentation> fetchSubGroupsPaginated(GroupResource groupResource) {
        return fetchPaginatedGroups(first -> groupResource.getSubGroups(first, PAGE_SIZE, Boolean.FALSE));
    }

    private static List<GroupRepresentation> fetchTopLevelGroupsPaginated(GroupsResource groupsResource) {
        return fetchPaginatedGroups(first -> groupsResource.groups(null, null, first, PAGE_SIZE, false));
    }

    private static List<GroupRepresentation> fetchPaginatedGroups(
            java.util.function.IntFunction<List<GroupRepresentation>> pageFetcher) {
        List<GroupRepresentation> all = new ArrayList<>();
        int first = 0;
        for (int pageNum = 0; pageNum < MAX_PAGES; pageNum++) {
            List<GroupRepresentation> page = KeycloakAdminUserSyncClient.safeList(pageFetcher.apply(first));
            if (page.isEmpty()) {
                break;
            }
            all.addAll(page);
            if (page.size() < PAGE_SIZE || all.size() >= MAX_GROUPS_VISITED) {
                break;
            }
            first += PAGE_SIZE;
        }
        return all;
    }

    private static GroupsResource requireGroupsResource(RealmResource realmResource, String safeRealm) {
        GroupsResource groupsResource = realmResource.groups();
        if (groupsResource == null) {
            throw new ApiException(
                    ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR,
                    "Keycloak groups resource is unavailable in realm '" + safeRealm + "'."
            );
        }
        return groupsResource;
    }

    private static boolean isProtectedAttribute(Map<String, List<String>> attributes) {
        String raw = firstAttributeValue(attributes, ATTR_AWGMENT_PROTECTED_GROUP);
        return raw != null && "true".equalsIgnoreCase(raw);
    }

    private static boolean matchesAwgmentGroupId(Map<String, List<String>> attributes, long expectedGroupId) {
        String raw = firstAttributeValue(attributes, ATTR_AWGMENT_GROUP_ID);
        return raw != null && String.valueOf(expectedGroupId).equals(raw);
    }

    private static String firstAttributeValue(Map<String, List<String>> attributes, String key) {
        if (attributes == null || attributes.isEmpty()) {
            return null;
        }
        List<String> values = attributes.get(key);
        if (values == null || values.isEmpty()) {
            return null;
        }
        String raw = values.getFirst();
        return raw == null ? null : raw.trim();
    }

    private record GroupBfsNode(String groupId, int depth) {
    }

    private record SubgroupTraversal(boolean hasSubgroups, Set<String> memberSubs) {
    }

    private record RealmGroupBfsNode(
            GroupRepresentation representation,
            int depth,
            Set<String> inheritedEffectiveRoles
    ) {
    }
}
