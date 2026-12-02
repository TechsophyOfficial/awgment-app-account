package com.techsophy.tsf.account.keycloak.role;

import com.techsophy.tsf.account.audit.AuditOutcome;
import com.techsophy.tsf.account.audit.SecurityAuditService;
import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import com.techsophy.tsf.account.error.ProblemDetailFactory;
import com.techsophy.tsf.account.group.GroupEntity;
import com.techsophy.tsf.account.group.GroupRepository;
import com.techsophy.tsf.account.group.GroupStatus;
import com.techsophy.tsf.account.outbox.OutboxService;
import com.techsophy.tsf.account.user.CallerPrincipal;
import com.techsophy.tsf.account.user.SyncStatus;
import com.techsophy.tsf.account.user.UserEntity;
import com.techsophy.tsf.account.user.UserEntityGuards;
import com.techsophy.tsf.account.user.UserRepository;
import com.techsophy.tsf.account.user.dto.UserResponse;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Single-transaction PostgreSQL persistence boundary for governed user role &amp; group
 * assignments ({@code UC-KC-03/04}), enforcing strict canonical lock ordering
 * ({@code tp_keycloak_outbox -> tp_group -> tp_user}) with zero network I/O inside transactions.
 */
@Service
public class KeycloakUserSyncPersistenceService {

    private final UserRepository userRepository;
    private final OutboxService outboxService;
    private final SecurityAuditService securityAuditService;
    private final GroupRepository groupRepository;

    public KeycloakUserSyncPersistenceService(
            UserRepository userRepository,
            OutboxService outboxService,
            SecurityAuditService securityAuditService) {
        this(userRepository, outboxService, securityAuditService, (ObjectProvider<GroupRepository>) null);
    }

    @Autowired
    public KeycloakUserSyncPersistenceService(
            UserRepository userRepository,
            OutboxService outboxService,
            SecurityAuditService securityAuditService,
            ObjectProvider<GroupRepository> groupRepositoryProvider) {
        this.userRepository = userRepository;
        this.outboxService = outboxService;
        this.securityAuditService = securityAuditService;
        this.groupRepository = groupRepositoryProvider != null ? groupRepositoryProvider.getIfAvailable() : null;
    }

    @Transactional
    public UserResponse updateUserRolesTx(
            Long userId,
            Long expectedVersion,
            List<String> normalizedRoles,
            CallerPrincipal caller) {
        UserEntity user = loadMutableUserWithVersion(userId, expectedVersion);
        long nextSyncVersion = nextSyncVersion(user);
        // Canonical lock order: tp_keycloak_outbox -> tp_user
        outboxService.enqueueUserReconcile(user.getId(), nextSyncVersion);

        user.setDesiredRoles(normalizedRoles);
        user.setSyncVersion(nextSyncVersion);
        user.setSyncStatus(SyncStatus.PENDING_SYNC);
        user.setUpdatedBy(caller.subject());

        UserEntity saved = userRepository.saveAndFlush(user);
        securityAuditService.record(
                "USER_ROLES_UPDATED",
                "USER",
                String.valueOf(saved.getId()),
                AuditOutcome.SUCCESS,
                caller.subject(),
                null,
                Map.of("syncVersion", saved.getSyncVersion(), "roleCount", normalizedRoles.size())
        );
        return UserResponse.from(saved);
    }

    @Transactional
    public UserResponse updateUserGroupsTx(
            Long userId,
            Long expectedVersion,
            List<String> normalizedGroups,
            CallerPrincipal caller) {
        UserEntity user = loadMutableUserWithVersion(userId, expectedVersion);
        long nextSyncVersion = nextSyncVersion(user);
        // Canonical lock order: tp_keycloak_outbox -> tp_group (FOR SHARE) -> tp_user
        outboxService.enqueueUserReconcile(user.getId(), nextSyncVersion);
        lockAndVerifyActiveGroups(normalizedGroups);

        user.setDesiredGroups(normalizedGroups);
        user.setSyncVersion(nextSyncVersion);
        user.setSyncStatus(SyncStatus.PENDING_SYNC);
        user.setUpdatedBy(caller.subject());

        UserEntity saved = userRepository.saveAndFlush(user);
        securityAuditService.record(
                "USER_GROUPS_UPDATED",
                "USER",
                String.valueOf(saved.getId()),
                AuditOutcome.SUCCESS,
                caller.subject(),
                null,
                Map.of(
                        "syncVersion", saved.getSyncVersion(),
                        "groupCount", normalizedGroups != null ? normalizedGroups.size() : 0
                )
        );
        return UserResponse.from(saved);
    }

    private void lockAndVerifyActiveGroups(List<String> normalizedGroups) {
        if (groupRepository == null || normalizedGroups == null || normalizedGroups.isEmpty()) {
            return;
        }
        Set<String> kcIds = new LinkedHashSet<>();
        Set<Long> numericIds = new LinkedHashSet<>();
        for (String rawId : normalizedGroups) {
            if (rawId == null || rawId.isBlank()) {
                continue;
            }
            String trimmed = rawId.trim();
            kcIds.add(trimmed);
            Long numeric = KeycloakUserSyncService.tryParsePositiveLong(trimmed);
            if (numeric != null) {
                numericIds.add(numeric);
            }
        }
        if (!kcIds.isEmpty()) {
            assertAllGroupsActiveAndBound(groupRepository.findByGroupIdInForShare(kcIds));
        }
        if (!numericIds.isEmpty()) {
            assertAllGroupsActiveAndBound(groupRepository.findByIdInForShare(numericIds));
        }
    }

    private static void assertAllGroupsActiveAndBound(List<GroupEntity> groups) {
        if (groups == null) {
            return;
        }
        for (GroupEntity group : groups) {
            if (group == null) {
                continue;
            }
            if (group.getStatus() == GroupStatus.DELETED) {
                throw new ApiException(
                        ApiErrorCode.INVALID_STATE_TRANSITION,
                        "Group '" + ProblemDetailFactory.sanitizeForLog(
                                group.getGroupId() != null ? group.getGroupId() : String.valueOf(group.getId()))
                                + "' has been deleted and cannot be assigned."
                );
            }
            if (group.getGroupId() == null || group.getGroupId().isBlank()) {
                throw new ApiException(
                        ApiErrorCode.INVALID_STATE_TRANSITION,
                        "Group '" + group.getId() + "' has not been synced to Keycloak yet."
                );
            }
        }
    }

    private UserEntity loadMutableUserWithVersion(Long userId, Long expectedVersion) {
        UserEntity user = userRepository.findById(userId)
                .orElseThrow(() -> new ApiException(
                        ApiErrorCode.RESOURCE_NOT_FOUND,
                        "User '" + userId + "' was not found."
                ));
        UserEntityGuards.assertNotSystemUser(user, "The seeded system user cannot be modified.");
        if (!Objects.equals(expectedVersion, user.getOptLockVersion())) {
            throw new ApiException(
                    ApiErrorCode.CONCURRENT_MODIFICATION,
                    "Resource was modified concurrently. Please reload and retry."
            );
        }
        return user;
    }

    private static long nextSyncVersion(UserEntity user) {
        Long current = user.getSyncVersion();
        return (current == null ? 0L : current) + 1L;
    }
}
