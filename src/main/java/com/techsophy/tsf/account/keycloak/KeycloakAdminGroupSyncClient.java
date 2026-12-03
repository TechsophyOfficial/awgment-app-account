package com.techsophy.tsf.account.keycloak;

import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import com.techsophy.tsf.account.error.ProblemDetailFactory;
import com.techsophy.tsf.account.group.GroupEntity;
import com.techsophy.tsf.account.group.GroupRepository;
import com.techsophy.tsf.account.group.GroupStatus;
import com.techsophy.tsf.account.multitenancy.TenantContext;
import com.techsophy.tsf.account.outbox.OutboxProperties;
import com.techsophy.tsf.account.security.AwgmentSecurityProperties;
import com.techsophy.tsf.account.tenant.TenantIdValidator;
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
import java.util.function.BooleanSupplier;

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
    private final GroupRepository groupRepository;
    private final Object fallbackLock = new Object();
    private volatile KeycloakAdminUserSyncClient ownedFallbackClient;

    @Autowired
    public KeycloakAdminGroupSyncClient(
            ObjectProvider<KeycloakAdminUserSyncClient> userSyncClientProvider,
            KeycloakAdminProperties adminProperties,
            AwgmentSecurityProperties securityProperties,
            OutboxProperties outboxProperties,
            ObjectProvider<MeterRegistry> meterRegistryProvider,
            ObjectProvider<GroupRepository> groupRepositoryProvider) {
        this.sharedUserSyncClient = userSyncClientProvider != null ? userSyncClientProvider.getIfAvailable() : null;
        this.adminProperties = adminProperties;
        this.securityProperties = securityProperties;
        this.outboxProperties = outboxProperties;
        this.meterRegistry = meterRegistryProvider != null ? meterRegistryProvider.getIfAvailable() : null;
        this.groupRepository = groupRepositoryProvider != null ? groupRepositoryProvider.getIfAvailable() : null;
    }

    public KeycloakAdminGroupSyncClient(
            ObjectProvider<KeycloakAdminUserSyncClient> userSyncClientProvider,
            KeycloakAdminProperties adminProperties,
            AwgmentSecurityProperties securityProperties,
            OutboxProperties outboxProperties,
            ObjectProvider<MeterRegistry> meterRegistryProvider) {
        this(userSyncClientProvider, adminProperties, securityProperties, outboxProperties, meterRegistryProvider, null);
    }

    KeycloakAdminGroupSyncClient(KeycloakAdminUserSyncClient userSyncClient) {
        this.sharedUserSyncClient = Objects.requireNonNull(userSyncClient, "userSyncClient must not be null");
        this.adminProperties = null;
        this.securityProperties = null;
        this.outboxProperties = null;
        this.meterRegistry = null;
        this.groupRepository = null;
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
        return reconcileGroup(realm, payload, null);
    }

    ReconcileResult reconcileGroup(
            String realm,
            GroupReconcilePayload payload,
            BooleanSupplier activeCreateGuard) {
        KeycloakAdminUserSyncClient.requireRealmName(realm);
        Objects.requireNonNull(payload, "payload must not be null");
        String safeRealm = ProblemDetailFactory.sanitizeForLog(realm);
        try {
            KeycloakAdminUserSyncClient client = userSyncClient();
            return client.executeWithClient(keycloak -> {
                RealmResource realmResource = keycloak.realm(realm);
                GroupsResource groupsResource = requireGroupsResource(realmResource, safeRealm);
                GroupRepresentation existing = findExistingGroup(groupsResource, payload, safeRealm);

                if (payload.status() == GroupStatus.DELETED) {
                    return reconcileDeletedGroup(groupsResource, existing, payload, safeRealm);
                }

                if (existing != null) {
                    return updateExistingGroup(client, realm, realmResource, groupsResource, existing, payload, safeRealm);
                }

                if (!canCreateGroupInKeycloak(realm, payload, activeCreateGuard)) {
                    log.info("Fenced stale Keycloak group creation in realm '{}': groupId={} version={} was tombstoned or superseded.",
                            safeRealm, payload.groupId(), payload.syncVersion());
                    return new ReconcileResult(payload.keycloakGroupId(), true);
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
                    if (!matchesAwgmentGroupId(concurrent.getAttributes(), payload.groupId())) {
                        throw new ApiException(
                                ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR,
                                "Keycloak reported conflict creating group '"
                                        + ProblemDetailFactory.sanitizeForLog(payload.name())
                                        + "' in realm '" + safeRealm
                                        + "' due to an existing group without matching awgment_group_id ownership."
                        );
                    }
                    return updateExistingGroup(client, realm, realmResource, groupsResource, concurrent, payload, safeRealm);
                }

                if (payload.desiredRoles() != null && !payload.desiredRoles().isEmpty()) {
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
                Deque<RoleRepresentation> directExpansionQueue = new ArrayDeque<>();
                ctx.collectGroupDirectRoles(targetId, targetDirectRoles, directExpansionQueue);

                Set<String> directEffectiveRoles = new LinkedHashSet<>(targetDirectRoles);
                KeycloakAdminUserSyncClient.expandBfsFromQueue(
                        realmResource, directExpansionQueue, directEffectiveRoles, ctx.compositeChildrenCache);

                Set<String> ancestorDirectRoles = new LinkedHashSet<>();
                Deque<RoleRepresentation> ancestorExpansionQueue = new ArrayDeque<>();
                Set<String> visitedAncestors = new LinkedHashSet<>();
                visitedAncestors.add(targetId);
                GroupRepresentation current = targetRep;
                while (current != null) {
                    GroupRepresentation parent = ctx.resolveParentGroup(current, visitedAncestors);
                    if (parent == null || parent.getId() == null || parent.getId().isBlank()) {
                        break;
                    }
                    ctx.collectGroupDirectRoles(
                            parent.getId().trim(), ancestorDirectRoles, ancestorExpansionQueue);
                    current = parent;
                }

                Set<String> ancestorEffectiveRoles = new LinkedHashSet<>(ancestorDirectRoles);
                KeycloakAdminUserSyncClient.expandBfsFromQueue(
                        realmResource, ancestorExpansionQueue, ancestorEffectiveRoles, ctx.compositeChildrenCache);

                Set<String> effectiveRoles = new LinkedHashSet<>(directEffectiveRoles);
                effectiveRoles.addAll(ancestorEffectiveRoles);

                SubgroupTraversal traversal = traverseGroupAndDescendants(groupsResource, targetId);
                Map<String, Set<String>> memberEffectiveRoles = new LinkedHashMap<>(traversal.memberSubs().size());
                for (String memberSub : traversal.memberSubs()) {
                    Set<String> memberRoles = client.collectUserEffectiveRoles(
                            realmResource,
                            memberSub,
                            safeRealm,
                            ctx.compositeChildrenCache,
                            ctx::ensureManageableClients
                    );
                    memberEffectiveRoles.put(memberSub, memberRoles);
                }

                return new KeycloakGroupGovernanceSnapshot(
                        targetId,
                        targetRep.getName(),
                        targetRep.getPath(),
                        traversal.hasSubgroups(),
                        isProtectedAttribute(targetRep.getAttributes()),
                        targetDirectRoles,
                        directEffectiveRoles,
                        ancestorEffectiveRoles,
                        effectiveRoles,
                        traversal.traversedGroupIds(),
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
                    if (root != null && root.getId() != null && !root.getId().isBlank()) {
                        String rootId = root.getId().trim();
                        if (!visitedIds.contains(rootId)) {
                            if (visitedIds.size() >= MAX_GROUPS_VISITED) {
                                throw new ApiException(
                                        ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR,
                                        "Keycloak realm group count exceeds maximum traversal limit of "
                                                + MAX_GROUPS_VISITED + "."
                                );
                            }
                            visitedIds.add(rootId);
                            queue.add(new RealmGroupBfsNode(root, 0, Set.of()));
                        }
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

                    GroupResource groupResource = groupsResource.group(id);
                    if (groupResource == null) {
                        continue;
                    }
                    if (node.depth() >= MAX_SUBGROUP_DEPTH) {
                        List<GroupRepresentation> deeper = KeycloakAdminUserSyncClient.safeList(
                                groupResource.getSubGroups(0, 1, Boolean.FALSE));
                        if (!deeper.isEmpty()) {
                            throw new ApiException(
                                    ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR,
                                    "Keycloak subgroup hierarchy exceeds maximum depth of " + MAX_SUBGROUP_DEPTH + "."
                            );
                        }
                        continue;
                    }
                    for (GroupRepresentation child : fetchSubGroupsPaginated(groupResource)) {
                        if (child != null && child.getId() != null && !child.getId().isBlank()) {
                            String childId = child.getId().trim();
                            if (visitedIds.contains(childId)) {
                                continue;
                            }
                            if (visitedIds.size() >= MAX_GROUPS_VISITED) {
                                throw new ApiException(
                                        ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR,
                                        "Keycloak realm group count exceeds maximum traversal limit of "
                                                + MAX_GROUPS_VISITED + "."
                                );
                            }
                            visitedIds.add(childId);
                            queue.add(new RealmGroupBfsNode(
                                    child, node.depth() + 1, Set.copyOf(effectiveRoles)));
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

    private boolean canCreateGroupInKeycloak(
            String realm,
            GroupReconcilePayload payload,
            BooleanSupplier activeCreateGuard) {
        if (activeCreateGuard != null && !activeCreateGuard.getAsBoolean()) {
            return false;
        }
        if (groupRepository == null) {
            return true;
        }
        String previousTenant = TenantContext.getTenantId();
        boolean switched = false;
        if (TenantIdValidator.isValid(realm) && !realm.equals(previousTenant)) {
            TenantContext.setTenantId(realm);
            switched = true;
        }
        try {
            GroupEntity fresh = groupRepository.findById(payload.groupId()).orElse(null);
            if (fresh == null || fresh.getStatus() == GroupStatus.DELETED) {
                return false;
            }
            return fresh.getSyncVersion() == null || fresh.getSyncVersion() <= payload.syncVersion();
        } finally {
            if (switched) {
                if (TenantContext.DEFAULT_TENANT.equals(previousTenant)) {
                    TenantContext.clear();
                } else {
                    TenantContext.setTenantId(previousTenant);
                }
            }
        }
    }

    private GroupRepresentation findExistingGroup(
            GroupsResource groupsResource,
            GroupReconcilePayload payload,
            String safeRealm) {
        if (payload.keycloakGroupId() != null && !payload.keycloakGroupId().isBlank()) {
            try {
                GroupResource groupRes = groupsResource.group(payload.keycloakGroupId().trim());
                GroupRepresentation rep = groupRes != null ? groupRes.toRepresentation() : null;
                if (rep != null) {
                    return rep;
                }
            } catch (NotFoundException ignored) {
                // Fall through to orphan cleanup check when status == DELETED
            }
            if (payload.status() == GroupStatus.DELETED) {
                GroupRepresentation orphanByName = findTopLevelGroupByExactName(groupsResource, payload.name());
                return (orphanByName != null && matchesAwgmentGroupId(orphanByName.getAttributes(), payload.groupId()))
                        ? orphanByName
                        : null;
            }
            return null;
        }
        GroupRepresentation byName = findTopLevelGroupByExactName(groupsResource, payload.name());
        if (byName == null) {
            return null;
        }
        if (payload.status() == GroupStatus.DELETED) {
            // Only clean up an unbound orphan whose awgment_group_id proves ownership by this tombstone
            return matchesAwgmentGroupId(byName.getAttributes(), payload.groupId()) ? byName : null;
        }
        if (!matchesAwgmentGroupId(byName.getAttributes(), payload.groupId())) {
            throw new ApiException(
                    ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR,
                    "Keycloak group named '" + ProblemDetailFactory.sanitizeForLog(payload.name())
                            + "' already exists in realm '" + safeRealm
                            + "' without matching awgment_group_id ownership; run group sync first."
            );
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
            if (candidate == null || candidate.getName() == null || !isTopLevelCandidate(candidate)) {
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

    private static boolean isTopLevelCandidate(GroupRepresentation candidate) {
        if (candidate.getParentId() != null && !candidate.getParentId().isBlank()) {
            return false;
        }
        String path = candidate.getPath();
        if (path != null && !path.isBlank()) {
            String trimmedPath = path.trim();
            int slashIdx = trimmedPath.indexOf('/', 1);
            return slashIdx < 0;
        }
        return true;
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

            if (current.depth() >= MAX_SUBGROUP_DEPTH) {
                List<GroupRepresentation> deeper = KeycloakAdminUserSyncClient.safeList(
                        groupResource.getSubGroups(0, 1, Boolean.FALSE));
                if (!deeper.isEmpty()) {
                    throw new ApiException(
                            ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR,
                            "Keycloak subgroup hierarchy exceeds maximum depth of " + MAX_SUBGROUP_DEPTH + "."
                    );
                }
                continue;
            }

            List<GroupRepresentation> children = fetchSubGroupsPaginated(groupResource);
            if (current.depth() == 0 && !children.isEmpty()) {
                hasSubgroups = true;
            }
            for (GroupRepresentation child : children) {
                if (child == null || child.getId() == null || child.getId().isBlank()) {
                    continue;
                }
                String childId = child.getId().trim();
                if (visitedGroupIds.contains(childId)) {
                    continue;
                }
                if (visitedGroupIds.size() >= MAX_GROUPS_VISITED) {
                    throw new ApiException(
                            ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR,
                            "Keycloak subgroup traversal exceeds maximum visited groups limit of "
                                    + MAX_GROUPS_VISITED + "."
                    );
                }
                visitedGroupIds.add(childId);
                queue.add(new GroupBfsNode(childId, current.depth() + 1));
            }
        }
        return new SubgroupTraversal(hasSubgroups, Set.copyOf(visitedGroupIds), Set.copyOf(memberSubs));
    }

    private static void collectMembersPaginated(GroupResource groupResource, Set<String> memberSubs) {
        int first = 0;
        for (int pageNum = 0; pageNum < MAX_PAGES; pageNum++) {
            List<UserRepresentation> page = KeycloakAdminUserSyncClient.safeList(
                    groupResource.members(first, PAGE_SIZE));
            if (page.isEmpty()) {
                return;
            }
            for (UserRepresentation member : page) {
                if (member != null && member.getId() != null && !member.getId().isBlank()) {
                    memberSubs.add(member.getId().trim());
                }
            }
            if (page.size() < PAGE_SIZE) {
                return;
            }
            first += PAGE_SIZE;
        }
        List<UserRepresentation> overflow = KeycloakAdminUserSyncClient.safeList(groupResource.members(first, 1));
        if (!overflow.isEmpty()) {
            throw new ApiException(
                    ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR,
                    "Keycloak group member count exceeds maximum traversal limit of " + (MAX_PAGES * PAGE_SIZE) + "."
            );
        }
    }

    private static List<GroupRepresentation> fetchSubGroupsPaginated(GroupResource groupResource) {
        return fetchPaginatedGroups((first, limit) -> groupResource.getSubGroups(first, limit, Boolean.FALSE));
    }

    private static List<GroupRepresentation> fetchTopLevelGroupsPaginated(GroupsResource groupsResource) {
        return fetchPaginatedGroups((first, limit) -> groupsResource.groups(null, null, first, limit, false));
    }

    private static List<GroupRepresentation> fetchPaginatedGroups(
            java.util.function.BiFunction<Integer, Integer, List<GroupRepresentation>> pageFetcher) {
        List<GroupRepresentation> all = new ArrayList<>();
        int first = 0;
        for (int pageNum = 0; pageNum < MAX_PAGES; pageNum++) {
            List<GroupRepresentation> page = KeycloakAdminUserSyncClient.safeList(
                    pageFetcher.apply(first, PAGE_SIZE));
            if (page.isEmpty()) {
                return all;
            }
            all.addAll(page);
            if (all.size() > MAX_GROUPS_VISITED) {
                throw new ApiException(
                        ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR,
                        "Keycloak group count exceeds maximum traversal limit of " + MAX_GROUPS_VISITED + "."
                );
            }
            if (all.size() == MAX_GROUPS_VISITED) {
                if (page.size() == PAGE_SIZE) {
                    List<GroupRepresentation> overflow = KeycloakAdminUserSyncClient.safeList(
                            pageFetcher.apply(first + PAGE_SIZE, 1));
                    if (!overflow.isEmpty()) {
                        throw new ApiException(
                                ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR,
                                "Keycloak group count exceeds maximum traversal limit of " + MAX_GROUPS_VISITED + "."
                        );
                    }
                }
                return all;
            }
            if (page.size() < PAGE_SIZE) {
                return all;
            }
            first += PAGE_SIZE;
        }
        List<GroupRepresentation> overflow = KeycloakAdminUserSyncClient.safeList(pageFetcher.apply(first, 1));
        if (!overflow.isEmpty()) {
            throw new ApiException(
                    ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR,
                    "Keycloak group count exceeds maximum traversal limit of " + MAX_GROUPS_VISITED + "."
            );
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

    private record SubgroupTraversal(boolean hasSubgroups, Set<String> traversedGroupIds, Set<String> memberSubs) {
    }

    private record RealmGroupBfsNode(
            GroupRepresentation representation,
            int depth,
            Set<String> inheritedEffectiveRoles
    ) {
    }
}
