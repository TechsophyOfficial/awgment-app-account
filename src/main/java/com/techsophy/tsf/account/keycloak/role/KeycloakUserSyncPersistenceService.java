package com.techsophy.tsf.account.keycloak.role;

import com.techsophy.tsf.account.audit.AuditOutcome;
import com.techsophy.tsf.account.audit.SecurityAuditService;
import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import com.techsophy.tsf.account.outbox.OutboxService;
import com.techsophy.tsf.account.user.CallerPrincipal;
import com.techsophy.tsf.account.user.SyncStatus;
import com.techsophy.tsf.account.user.UserEntity;
import com.techsophy.tsf.account.user.UserRepository;
import com.techsophy.tsf.account.user.dto.UserResponse;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Single-transaction PostgreSQL persistence boundary for governed user role &amp; group
 * assignments ({@code UC-KC-03/04}), enforcing strict canonical lock ordering
 * ({@code tp_keycloak_outbox -> tp_user}) with zero network I/O inside transactions.
 */
@Service
public class KeycloakUserSyncPersistenceService {

    private final UserRepository userRepository;
    private final OutboxService outboxService;
    private final SecurityAuditService securityAuditService;

    public KeycloakUserSyncPersistenceService(
            UserRepository userRepository,
            OutboxService outboxService,
            SecurityAuditService securityAuditService) {
        this.userRepository = userRepository;
        this.outboxService = outboxService;
        this.securityAuditService = securityAuditService;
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
        // Canonical lock order: tp_keycloak_outbox -> tp_user
        outboxService.enqueueUserReconcile(user.getId(), nextSyncVersion);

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
                Map.of("syncVersion", saved.getSyncVersion(), "groupCount", normalizedGroups.size())
        );
        return UserResponse.from(saved);
    }

    private UserEntity loadMutableUserWithVersion(Long userId, Long expectedVersion) {
        UserEntity user = userRepository.findById(userId)
                .orElseThrow(() -> new ApiException(
                        ApiErrorCode.RESOURCE_NOT_FOUND,
                        "User '" + userId + "' was not found."
                ));
        assertNotSystemUser(user);
        if (!Objects.equals(expectedVersion, user.getOptLockVersion())) {
            throw new ApiException(
                    ApiErrorCode.CONCURRENT_MODIFICATION,
                    "Resource was modified concurrently. Please reload and retry."
            );
        }
        return user;
    }

    static void assertNotSystemUser(UserEntity user) {
        if (user != null && "system".equalsIgnoreCase(user.getUserName())) {
            throw new ApiException(
                    ApiErrorCode.ACCESS_DENIED,
                    "The seeded system user cannot be modified."
            );
        }
    }

    private static long nextSyncVersion(UserEntity user) {
        Long current = user.getSyncVersion();
        return (current == null ? 0L : current) + 1L;
    }
}
