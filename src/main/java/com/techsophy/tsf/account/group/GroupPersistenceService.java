package com.techsophy.tsf.account.group;

import com.techsophy.idgenerator.IdGeneratorImpl;
import com.techsophy.tsf.account.audit.AuditOutcome;
import com.techsophy.tsf.account.audit.SecurityAuditService;
import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import com.techsophy.tsf.account.error.ProblemDetailFactory;
import com.techsophy.tsf.account.group.dto.CreateGroupRequest;
import com.techsophy.tsf.account.group.dto.GroupResponse;
import com.techsophy.tsf.account.group.dto.GroupSyncResponse;
import com.techsophy.tsf.account.group.dto.UpdateGroupRequest;
import com.techsophy.tsf.account.group.dto.UpdateGroupRolesRequest;
import com.techsophy.tsf.account.keycloak.KeycloakRealmGroupSummary;
import com.techsophy.tsf.account.outbox.OutboxService;
import com.techsophy.tsf.account.user.CallerPrincipal;
import com.techsophy.tsf.account.user.SyncStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Single-transaction PostgreSQL persistence boundary for unified enterprise group lifecycle,
 * enforcing strict canonical lock order ({@code tp_keycloak_outbox -> tp_group -> tp_user}),
 * {@code @Version} optimistic locking, atomic user membership scrubbing, and audit logging.
 */
@Service
public class GroupPersistenceService {

    private static final int MAX_GROUP_NAME_LENGTH = 100;

    private final GroupRepository groupRepository;
    private final GroupMembershipScrubStore groupMembershipScrubStore;
    private final OutboxService outboxService;
    private final SecurityAuditService securityAuditService;
    private final IdGeneratorImpl idGenerator;

    public GroupPersistenceService(
            GroupRepository groupRepository,
            GroupMembershipScrubStore groupMembershipScrubStore,
            OutboxService outboxService,
            SecurityAuditService securityAuditService,
            IdGeneratorImpl idGenerator) {
        this.groupRepository = groupRepository;
        this.groupMembershipScrubStore = groupMembershipScrubStore;
        this.outboxService = outboxService;
        this.securityAuditService = securityAuditService;
        this.idGenerator = idGenerator;
    }

    @Transactional
    public GroupResponse createGroupTx(CreateGroupRequest request, CallerPrincipal caller) {
        String normalizedName = request.name().trim();
        if (groupRepository.existsActiveByNameIgnoreCase(normalizedName)) {
            throw new ApiException(
                    ApiErrorCode.DUPLICATE_RESOURCE,
                    "An active group named '" + ProblemDetailFactory.sanitizeForLog(normalizedName) + "' already exists."
            );
        }

        long groupId = idGenerator.nextId().longValue();
        // Canonical lock order: tp_keycloak_outbox -> tp_group
        outboxService.enqueueGroupReconcile(groupId, 1L);

        GroupEntity entity = new GroupEntity();
        entity.setId(groupId);
        entity.setName(normalizedName);
        entity.setDescription(trimToNull(request.description()));
        entity.setOrigin(GroupOrigin.AWGMENT_MANAGED);
        entity.setProtectedGroup(false);
        entity.setStatus(GroupStatus.ACTIVE);
        entity.setDesiredRoles(new ArrayList<>());
        entity.setSyncVersion(1L);
        entity.setSyncedVersion(0L);
        entity.setSyncStatus(SyncStatus.PENDING_SYNC);
        entity.setCreatedBy(caller.subject());
        entity.setUpdatedBy(caller.subject());

        GroupEntity saved = groupRepository.saveAndFlush(entity);
        securityAuditService.record(
                "GROUP_CREATED",
                "GROUP",
                String.valueOf(saved.getId()),
                AuditOutcome.SUCCESS,
                caller.subject(),
                null,
                Map.of("origin", saved.getOrigin().name(), "syncVersion", saved.getSyncVersion())
        );
        return GroupResponse.from(saved);
    }

    @Transactional
    public GroupResponse updateGroupTx(Long id, UpdateGroupRequest request, CallerPrincipal caller) {
        return updateGroupTx(id, request, false, null, caller);
    }

    @Transactional
    public GroupResponse updateGroupTx(
            Long id, UpdateGroupRequest request, String expectedKeycloakGroupId, CallerPrincipal caller) {
        return updateGroupTx(id, request, true, expectedKeycloakGroupId, caller);
    }

    private GroupResponse updateGroupTx(
            Long id,
            UpdateGroupRequest request,
            boolean checkKeycloakGroupId,
            String expectedKeycloakGroupId,
            CallerPrincipal caller) {
        GroupEntity group = loadActiveGroupWithVersion(
                id, request.version(), checkKeycloakGroupId, expectedKeycloakGroupId);
        if (group.isProtectedGroup()) {
            throw new ApiException(
                    ApiErrorCode.HIGHER_TIER_MEMBER_AFFECTED,
                    "Protected groups cannot be modified or deleted."
            );
        }

        String nextName = request.name() != null ? request.name().trim() : group.getName();
        if (groupRepository.existsActiveByNameIgnoreCaseAndIdNot(nextName, id)) {
            throw new ApiException(
                    ApiErrorCode.DUPLICATE_RESOURCE,
                    "An active group named '" + ProblemDetailFactory.sanitizeForLog(nextName) + "' already exists."
            );
        }

        long nextSyncVersion = nextSyncVersion(group);
        // Canonical lock order: tp_keycloak_outbox -> tp_group (enqueue BEFORE mutating Hibernate-managed entity)
        outboxService.enqueueGroupReconcile(group.getId(), nextSyncVersion);

        group.setName(nextName);
        if (request.description() != null) {
            group.setDescription(trimToNull(request.description()));
        }
        group.setSyncVersion(nextSyncVersion);
        group.setSyncStatus(SyncStatus.PENDING_SYNC);
        group.setUpdatedBy(caller.subject());

        GroupEntity saved = groupRepository.saveAndFlush(group);
        securityAuditService.record(
                "GROUP_UPDATED",
                "GROUP",
                String.valueOf(saved.getId()),
                AuditOutcome.SUCCESS,
                caller.subject(),
                null,
                Map.of("syncVersion", saved.getSyncVersion())
        );
        return GroupResponse.from(saved);
    }

    @Transactional
    public void deleteGroupTx(Long id, Long expectedVersion, CallerPrincipal caller) {
        deleteGroupTx(id, expectedVersion, false, null, caller);
    }

    @Transactional
    public void deleteGroupTx(
            Long id, Long expectedVersion, String expectedKeycloakGroupId, CallerPrincipal caller) {
        deleteGroupTx(id, expectedVersion, true, expectedKeycloakGroupId, caller);
    }

    private void deleteGroupTx(
            Long id,
            Long expectedVersion,
            boolean checkKeycloakGroupId,
            String expectedKeycloakGroupId,
            CallerPrincipal caller) {
        GroupEntity group = loadActiveGroupWithVersion(
                id, expectedVersion, checkKeycloakGroupId, expectedKeycloakGroupId);
        if (group.isProtectedGroup()) {
            throw new ApiException(
                    ApiErrorCode.HIGHER_TIER_MEMBER_AFFECTED,
                    "Protected groups cannot be modified or deleted."
            );
        }

        long nextSyncVersion = nextSyncVersion(group);
        // Canonical lock order: tp_keycloak_outbox -> tp_group -> tp_user
        outboxService.enqueueGroupReconcile(group.getId(), nextSyncVersion);

        group.setStatus(GroupStatus.DELETED);
        group.setSyncVersion(nextSyncVersion);
        group.setSyncStatus(SyncStatus.PENDING_SYNC);
        group.setUpdatedBy(caller.subject());

        GroupEntity saved = groupRepository.saveAndFlush(group);
        int scrubbedUsers = groupMembershipScrubStore.scrubDeletedGroupFromUsers(saved.getId(), saved.getGroupId());

        securityAuditService.record(
                "GROUP_DELETED",
                "GROUP",
                String.valueOf(saved.getId()),
                AuditOutcome.SUCCESS,
                caller.subject(),
                null,
                Map.of("syncVersion", saved.getSyncVersion(), "scrubbedUsers", scrubbedUsers)
        );
    }

    @Transactional
    public GroupResponse updateGroupRolesTx(
            Long id,
            UpdateGroupRolesRequest request,
            List<String> normalizedRoles,
            CallerPrincipal caller) {
        return updateGroupRolesTx(id, request, normalizedRoles, false, null, caller);
    }

    @Transactional
    public GroupResponse updateGroupRolesTx(
            Long id,
            UpdateGroupRolesRequest request,
            List<String> normalizedRoles,
            String expectedKeycloakGroupId,
            CallerPrincipal caller) {
        return updateGroupRolesTx(id, request, normalizedRoles, true, expectedKeycloakGroupId, caller);
    }

    private GroupResponse updateGroupRolesTx(
            Long id,
            UpdateGroupRolesRequest request,
            List<String> normalizedRoles,
            boolean checkKeycloakGroupId,
            String expectedKeycloakGroupId,
            CallerPrincipal caller) {
        GroupEntity group = loadActiveGroupWithVersion(
                id, request.version(), checkKeycloakGroupId, expectedKeycloakGroupId);
        if (group.isProtectedGroup()) {
            throw new ApiException(
                    ApiErrorCode.HIGHER_TIER_MEMBER_AFFECTED,
                    "Protected groups cannot be modified or deleted."
            );
        }

        long nextSyncVersion = nextSyncVersion(group);
        // Canonical lock order: tp_keycloak_outbox -> tp_group
        outboxService.enqueueGroupReconcile(group.getId(), nextSyncVersion);

        group.setDesiredRoles(new ArrayList<>(normalizedRoles));
        group.setSyncVersion(nextSyncVersion);
        group.setSyncStatus(SyncStatus.PENDING_SYNC);
        group.setUpdatedBy(caller.subject());

        GroupEntity saved = groupRepository.saveAndFlush(group);
        securityAuditService.record(
                "GROUP_ROLES_UPDATED",
                "GROUP",
                String.valueOf(saved.getId()),
                AuditOutcome.SUCCESS,
                caller.subject(),
                null,
                Map.of("syncVersion", saved.getSyncVersion(), "roleCount", normalizedRoles.size())
        );
        return GroupResponse.from(saved);
    }

    @Transactional
    public GroupSyncResponse syncGroupsTx(
            List<SyncGroupCandidate> candidates, CallerPrincipal caller, Instant keycloakFetchedAt) {
        List<GroupEntity> allExisting = groupRepository.findAll();
        Map<String, GroupEntity> byKeycloakGroupId = new LinkedHashMap<>(allExisting.size());
        Set<String> activeLowerNames = new LinkedHashSet<>(allExisting.size());
        for (GroupEntity entity : allExisting) {
            if (entity.getGroupId() != null && !entity.getGroupId().isBlank()) {
                byKeycloakGroupId.put(entity.getGroupId().trim(), entity);
            }
            if (entity.getStatus() == GroupStatus.ACTIVE && entity.getName() != null && !entity.getName().isBlank()) {
                activeLowerNames.add(entity.getName().trim().toLowerCase(Locale.ROOT));
            }
        }

        int created = 0;
        int updated = 0;
        int skippedPendingSync = 0;
        Set<String> seenInKeycloak = new LinkedHashSet<>(candidates.size());

        for (SyncGroupCandidate candidate : candidates) {
            KeycloakRealmGroupSummary summary = candidate.summary();
            if (summary == null || summary.keycloakGroupId() == null || summary.keycloakGroupId().isBlank()) {
                continue;
            }
            String kcGroupId = summary.keycloakGroupId().trim();
            seenInKeycloak.add(kcGroupId);
            GroupEntity existing = byKeycloakGroupId.get(kcGroupId);
            if (existing != null) {
                if (existing.getStatus() == GroupStatus.DELETED || existing.getSyncStatus() != SyncStatus.SYNCED) {
                    skippedPendingSync++;
                    continue;
                }
                if (existing.getOrigin() == GroupOrigin.KEYCLOAK_IMPORTED) {
                    if (existing.getName() != null) {
                        activeLowerNames.remove(existing.getName().trim().toLowerCase(Locale.ROOT));
                    }
                    String uniqueName = resolveCollisionSafeName(summary.name(), kcGroupId, activeLowerNames);
                    List<String> incomingRoles = new ArrayList<>(summary.directRoles());
                    boolean nameChanged = !Objects.equals(existing.getName(), uniqueName);
                    boolean protectedChanged = existing.isProtectedGroup() != candidate.autoProtected();
                    boolean rolesChanged = !sameRoleSet(existing.getDesiredRoles(), incomingRoles);
                    if (nameChanged || protectedChanged || rolesChanged) {
                        existing.setName(uniqueName);
                        existing.setProtectedGroup(candidate.autoProtected());
                        existing.setDesiredRoles(incomingRoles);
                        existing.setUpdatedBy(caller.subject());
                        groupRepository.saveAndFlush(existing);
                        updated++;
                    }
                } else if (!existing.isProtectedGroup() && candidate.autoProtected()) {
                    existing.setProtectedGroup(true);
                    existing.setUpdatedBy(caller.subject());
                    groupRepository.saveAndFlush(existing);
                    updated++;
                }
                continue;
            }

            String uniqueName = resolveCollisionSafeName(summary.name(), kcGroupId, activeLowerNames);
            GroupEntity imported = new GroupEntity();
            imported.setId(idGenerator.nextId().longValue());
            imported.setName(uniqueName);
            imported.setGroupId(kcGroupId);
            imported.setOrigin(GroupOrigin.KEYCLOAK_IMPORTED);
            imported.setProtectedGroup(candidate.autoProtected());
            imported.setStatus(GroupStatus.ACTIVE);
            imported.setDesiredRoles(new ArrayList<>(summary.directRoles()));
            imported.setSyncVersion(1L);
            imported.setSyncedVersion(1L);
            imported.setSyncStatus(SyncStatus.SYNCED);
            imported.setCreatedBy(caller.subject());
            imported.setUpdatedBy(caller.subject());

            GroupEntity saved = groupRepository.saveAndFlush(imported);
            byKeycloakGroupId.put(kcGroupId, saved);
            created++;
        }

        int removed = markGroupsMissingFromKeycloakDeleted(allExisting, seenInKeycloak, keycloakFetchedAt, caller);

        securityAuditService.record(
                "GROUP_SYNC",
                "GROUP",
                "REALM",
                AuditOutcome.SUCCESS,
                caller.subject(),
                null,
                Map.of(
                        "created", created,
                        "updated", updated,
                        "skippedPendingSync", skippedPendingSync,
                        "removed", removed,
                        "total", candidates.size()
                )
        );
        return new GroupSyncResponse(created, updated, skippedPendingSync, removed, candidates.size());
    }

    /**
     * A group deleted directly in Keycloak would otherwise stay ACTIVE here and keep being offered to operators.
     * Nothing is queued for Keycloak because the group is already gone there. A row is only removed when:
     * <ul>
     *   <li>Keycloak returned at least one group; an empty answer is not trusted enough to wipe every group;</li>
     *   <li>it is fully synced, so pending local changes are never clobbered;</li>
     *   <li>it is not protected, because protected groups can only be deleted through the guarded delete path;</li>
     *   <li>it was not created or changed after the Keycloak list was read, since a group that just finished
     *       syncing is not in that older list.</li>
     * </ul>
     * Each removal is audited on its own.
     */
    private int markGroupsMissingFromKeycloakDeleted(
            List<GroupEntity> existing, Set<String> seenInKeycloak, Instant keycloakFetchedAt, CallerPrincipal caller) {
        if (seenInKeycloak.isEmpty()) {
            return 0;
        }
        int removed = 0;
        for (GroupEntity entity : existing) {
            String kcId = entity.getGroupId() == null ? "" : entity.getGroupId().trim();
            if (entity.getStatus() != GroupStatus.ACTIVE
                    || entity.getSyncStatus() != SyncStatus.SYNCED
                    || entity.isProtectedGroup()
                    || kcId.isEmpty()
                    || seenInKeycloak.contains(kcId)
                    || changedSince(entity, keycloakFetchedAt)) {
                continue;
            }
            long version = nextSyncVersion(entity);
            entity.setStatus(GroupStatus.DELETED);
            entity.setSyncVersion(version);
            entity.setSyncedVersion(version);
            entity.setUpdatedBy(caller.subject());
            GroupEntity saved = groupRepository.saveAndFlush(entity);
            groupMembershipScrubStore.scrubDeletedGroupFromUsers(saved.getId(), saved.getGroupId());
            securityAuditService.record(
                    "GROUP_SYNC_REMOVE",
                    "GROUP",
                    String.valueOf(saved.getId()),
                    AuditOutcome.SUCCESS,
                    caller.subject(),
                    null,
                    Map.of("keycloakGroupId", kcId, "name", String.valueOf(saved.getName()))
            );
            removed++;
        }
        return removed;
    }

    private static boolean changedSince(GroupEntity entity, Instant moment) {
        return (entity.getUpdatedAt() != null && !entity.getUpdatedAt().isBefore(moment))
                || (entity.getCreatedAt() != null && !entity.getCreatedAt().isBefore(moment));
    }

    private GroupEntity loadActiveGroupWithVersion(
            Long id,
            Long expectedVersion,
            boolean checkKeycloakGroupId,
            String expectedKeycloakGroupId) {
        GroupEntity group = groupRepository.findByIdAndStatus(id, GroupStatus.ACTIVE)
                .orElseThrow(() -> new ApiException(
                        ApiErrorCode.RESOURCE_NOT_FOUND,
                        "Group '" + id + "' was not found."
                ));
        if (expectedVersion != null && !Objects.equals(expectedVersion, group.getOptLockVersion())) {
            throw new ApiException(
                    ApiErrorCode.CONCURRENT_MODIFICATION,
                    "Resource was modified concurrently. Please reload and retry."
            );
        }
        if (checkKeycloakGroupId
                && !Objects.equals(trimToNull(expectedKeycloakGroupId), trimToNull(group.getGroupId()))) {
            throw new ApiException(
                    ApiErrorCode.CONCURRENT_MODIFICATION,
                    "Resource was modified concurrently. Please reload and retry."
            );
        }
        return group;
    }

    private static boolean sameRoleSet(List<String> existingRoles, List<String> incomingRoles) {
        if (existingRoles == null) {
            return incomingRoles.isEmpty();
        }
        if (existingRoles.size() != incomingRoles.size()) {
            return Set.copyOf(existingRoles).equals(Set.copyOf(incomingRoles));
        }
        return Set.copyOf(existingRoles).equals(Set.copyOf(incomingRoles));
    }

    private static String resolveCollisionSafeName(
            String rawName,
            String keycloakGroupId,
            Set<String> activeLowerNames) {
        String sanitized = rawName == null ? "" : rawName.replaceAll("\\p{Cntrl}+", "").trim();
        String base = sanitized.isBlank() ? "keycloak-group" : sanitized;
        base = truncateUtf16Safe(base, MAX_GROUP_NAME_LENGTH);
        if (activeLowerNames.add(base.toLowerCase(Locale.ROOT))) {
            return base;
        }
        String hashTag = shortDeterministicTag(keycloakGroupId);
        int maxBaseWithTag = MAX_GROUP_NAME_LENGTH - 1 - hashTag.length();
        String truncatedBase = truncateUtf16Safe(base, maxBaseWithTag);
        String tagged = truncatedBase + "-" + hashTag;
        if (activeLowerNames.add(tagged.toLowerCase(Locale.ROOT))) {
            return tagged;
        }
        int counter = 2;
        while (true) {
            String suffix = "-" + hashTag + "-" + counter;
            int maxPrefix = MAX_GROUP_NAME_LENGTH - suffix.length();
            String prefix = truncateUtf16Safe(base, maxPrefix);
            String candidate = prefix + suffix;
            if (activeLowerNames.add(candidate.toLowerCase(Locale.ROOT))) {
                return candidate;
            }
            counter++;
        }
    }

    private static String truncateUtf16Safe(String input, int maxChars) {
        if (input.length() <= maxChars) {
            return input;
        }
        int end = maxChars;
        if (end > 0 && Character.isHighSurrogate(input.charAt(end - 1))
                && Character.isLowSurrogate(input.charAt(end))) {
            end--;
        }
        return input.substring(0, end).trim();
    }

    private static String shortDeterministicTag(String input) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(input.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest, 0, 4);
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 algorithm unavailable", ex);
        }
    }

    private static long nextSyncVersion(GroupEntity group) {
        Long current = group.getSyncVersion();
        return (current == null ? 0L : current) + 1L;
    }

    private static String trimToNull(String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        return value.trim();
    }

    public record SyncGroupCandidate(KeycloakRealmGroupSummary summary, boolean autoProtected) {
    }
}
