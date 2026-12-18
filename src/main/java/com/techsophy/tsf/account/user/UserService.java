package com.techsophy.tsf.account.user;

import com.techsophy.tsf.account.keycloak.role.NewUserGroupGuard;
import com.techsophy.tsf.account.approval.UserRevocationCoordinator;
import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import com.techsophy.tsf.account.error.ProblemDetailFactory;
import com.techsophy.tsf.account.governance.RoleCompositeExpander;
import com.techsophy.tsf.account.governance.RoleGovernancePolicy;
import com.techsophy.tsf.account.governance.TargetUserGovernanceResolver;
import com.techsophy.tsf.account.keycloak.KeycloakUserSyncClient;
import com.techsophy.tsf.account.outbox.OutboxService;
import com.techsophy.tsf.account.tenant.dto.PageResponse;
import com.techsophy.tsf.account.user.dto.CreateUserRequest;
import com.techsophy.tsf.account.user.dto.UpdateMyProfileRequest;
import com.techsophy.tsf.account.user.dto.UpdateUserRequest;
import com.techsophy.tsf.account.user.dto.UserDeactivationResponse;
import com.techsophy.tsf.account.user.dto.UserResponse;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Orchestrates tenant user profile lifecycle operations (UC-USER-01..07),
 * keeping all Keycloak network I/O outside PostgreSQL transactions and serializing
 * Phase B synchronous revocation through the coalesced aggregate outbox lease.
 */
@Service
public class UserService {

    private static final int MAX_PAGE_SIZE = 200;
    private static final Set<String> ALLOWED_SORT_PROPERTIES = Set.of(
            "id",
            "userName",
            "emailId",
            "firstName",
            "lastName",
            "department",
            "status",
            "createdAt",
            "updatedAt"
    );
    private static final Set<String> BUILTIN_NON_COMPOSITE_ROLES = Set.of(
            "awgment-platform-admin",
            "awgment-account-admin",
            "awgment-account-all",
            "awgment-account-create-or-update",
            "awgment-account-read",
            "awgment-account-delete",
            "awgment-acl-create-or-update",
            "awgment-acl-read",
            "awgment-acl-evaluate-context",
            "awgment-acl-evaluate-delegated",
            "awgment-system-service",
            "awgment-user"
    );

    private final UserRepository userRepository;
    private final NewUserGroupGuard groupGuard;
    private final UserPersistenceService persistenceService;
    private final RoleGovernancePolicy roleGovernancePolicy;
    private final OutboxService outboxService;
    private final UserRevocationCoordinator userRevocationCoordinator;
    private final TargetUserGovernanceResolver targetUserGovernanceResolver;

    public UserService(
            UserRepository userRepository,
            UserPersistenceService persistenceService,
            RoleGovernancePolicy roleGovernancePolicy,
            OutboxService outboxService,
            KeycloakUserSyncClient keycloakUserSyncClient,
            UserRevocationCoordinator userRevocationCoordinator,
            NewUserGroupGuard groupGuard) {
        this(
                userRepository,
                persistenceService,
                roleGovernancePolicy,
                outboxService,
                userRevocationCoordinator,
                new TargetUserGovernanceResolver(keycloakUserSyncClient),
                groupGuard
        );
    }

    @Autowired
    public UserService(
            UserRepository userRepository,
            UserPersistenceService persistenceService,
            RoleGovernancePolicy roleGovernancePolicy,
            OutboxService outboxService,
            UserRevocationCoordinator userRevocationCoordinator,
            TargetUserGovernanceResolver targetUserGovernanceResolver,
            NewUserGroupGuard groupGuard) {
        this.groupGuard = groupGuard;
        this.userRepository = userRepository;
        this.persistenceService = persistenceService;
        this.roleGovernancePolicy = roleGovernancePolicy;
        this.outboxService = outboxService;
        this.userRevocationCoordinator = userRevocationCoordinator;
        this.targetUserGovernanceResolver = targetUserGovernanceResolver;
    }

    public UserResponse createUser(CreateUserRequest request, CallerPrincipal caller) {
        List<String> normalizedRoles = UserPersistenceService.validateAndNormalizeCreateInputs(request);
        // Perform Keycloak composite-role expansion strictly outside any PostgreSQL transaction
        roleGovernancePolicy.assertCanAssignRoles(
                caller.tenantRealm(),
                caller.directRoles(),
                List.of(),
                normalizedRoles != null ? normalizedRoles : List.of()
        );
        groupGuard.requireRolesExist(caller.tenantRealm(), normalizedRoles);
        List<String> groupIds = groupGuard.authorize(
                UserPersistenceService.normalizeStringList(request.groups(), "groups"), caller, false);
        UserResponse created = persistenceService.createUserTx(request, caller, groupIds);
        OutboxService.dispatchPendingBatchAsyncSafely(outboxService, caller.tenantRealm(), 1);
        return created;
    }

    public UserResponse updateUser(Long id, UpdateUserRequest request, CallerPrincipal caller) {
        UserEntity snapshot = loadUserOrThrow(id);
        UserEntityGuards.assertNotSystemUser(
                snapshot, "The seeded system user cannot be modified, disabled, or reactivated.");
        // department/attributes are admin-managed ACL inputs: operators must not edit their own (use PUT /users/me)
        roleGovernancePolicy.assertNotSelfAction(caller.subject(), snapshot.getKeycloakSub(), "update");
        Set<String> targetRoles = targetUserGovernanceResolver.resolveTargetEffectiveRoles(
                caller.tenantRealm(), snapshot);
        roleGovernancePolicy.assertCanManageTargetLifecycle(caller.tenantRealm(), caller.directRoles(), targetRoles);

        UserResponse updated = persistenceService.updateUserTx(id, request, caller);
        OutboxService.dispatchPendingBatchAsyncSafely(outboxService, caller.tenantRealm(), 1);
        return updated;
    }

    @Transactional(readOnly = true)
    public UserResponse getUserById(Long id, boolean onlyMandatoryFields) {
        UserEntity user = loadUserOrThrow(id);
        return onlyMandatoryFields ? UserResponse.mandatoryOnly(user) : UserResponse.from(user);
    }

    @Transactional(readOnly = true)
    public PageResponse<UserResponse> searchUsers(
            String q,
            UserStatus status,
            IdentitySource identitySource,
            String idpAlias,
            String department,
            String loginId,
            boolean onlyMandatoryFields,
            int page,
            int size,
            String sort,
            CallerPrincipal caller) {
        return searchUsers(q, status, identitySource, idpAlias, department, loginId, null, null,
                onlyMandatoryFields, page, size, sort, caller);
    }

    /**
     * UC-USER-03 search with an optional registration date window. {@code createdFrom} / {@code createdTo} are
     * inclusive calendar days in UTC (carried forward from dev's v1 "users registered by date range" API).
     */
    @Transactional(readOnly = true)
    public PageResponse<UserResponse> searchUsers(
            String q,
            UserStatus status,
            IdentitySource identitySource,
            String idpAlias,
            String department,
            String loginId,
            java.time.LocalDate createdFrom,
            java.time.LocalDate createdTo,
            boolean onlyMandatoryFields,
            int page,
            int size,
            String sort,
            CallerPrincipal caller) {
        if (createdFrom != null && createdTo != null && createdFrom.isAfter(createdTo)) {
            throw new ApiException(ApiErrorCode.VALIDATION_FAILED, "createdFrom must not be after createdTo.");
        }
        java.time.Instant fromInclusive = createdFrom != null
                ? createdFrom.atStartOfDay(java.time.ZoneOffset.UTC).toInstant()
                : null;
        java.time.Instant toExclusive = createdTo != null
                ? createdTo.plusDays(1).atStartOfDay(java.time.ZoneOffset.UTC).toInstant()
                : null;
        if (page < 0) {
            throw new ApiException(ApiErrorCode.VALIDATION_FAILED, "Page index must be >= 0.");
        }
        if (size < 1 || size > MAX_PAGE_SIZE) {
            throw new ApiException(
                    ApiErrorCode.VALIDATION_FAILED,
                    "Page size must be between 1 and " + MAX_PAGE_SIZE + "."
            );
        }
        Pageable pageable = PageRequest.of(page, size, parseSort(sort));
        Page<UserEntity> entityPage = userRepository.findAll(
                UserSpecifications.buildSpecification(
                        q,
                        status,
                        identitySource,
                        idpAlias,
                        department,
                        loginId,
                        caller.verifiedServiceAccount(),
                        fromInclusive,
                        toExclusive
                ),
                pageable
        );
        return PageResponse.from(entityPage.map(entity ->
                onlyMandatoryFields ? UserResponse.mandatoryOnly(entity) : UserResponse.from(entity)));
    }

    public DeactivationOutcome deactivateUser(Long id, CallerPrincipal caller) {
        UserEntity snapshot = loadUserOrThrow(id);
        UserEntityGuards.assertNotSystemUser(
                snapshot, "The seeded system user cannot be modified, disabled, or reactivated.");
        roleGovernancePolicy.assertNotSelfAction(caller.subject(), snapshot.getKeycloakSub(), "disable");
        assertCanManageForDeactivation(caller, snapshot);

        // Phase A: Commit PostgreSQL DISABLED status + coalesced RECONCILE_USER + audit log
        UserPersistenceService.DeactivatePhaseAResult phaseA =
                persistenceService.deactivateUserPhaseATx(id, snapshot.getOptLockVersion(), caller);

        // Phase B: Serialize synchronous Keycloak disable + logout through the shared revocation coordinator
        boolean revokedSynchronously = userRevocationCoordinator.revokeSynchronouslyOrDefer(
                phaseA.userId(),
                caller.tenantRealm(),
                phaseA.keycloakSub(),
                phaseA.syncVersion(),
                UserStatus.DISABLED
        );
        return new DeactivationOutcome(
                revokedSynchronously,
                new UserDeactivationResponse(
                        UserStatus.DISABLED,
                        revokedSynchronously ? SyncStatus.SYNCED : SyncStatus.PENDING_SYNC
                )
        );
    }

    public UserResponse reactivateUser(Long id, CallerPrincipal caller) {
        UserEntity snapshot = loadUserOrThrow(id);
        UserEntityGuards.assertNotSystemUser(
                snapshot, "The seeded system user cannot be modified, disabled, or reactivated.");
        roleGovernancePolicy.assertNotSelfAction(caller.subject(), snapshot.getKeycloakSub(), "reactivate");
        Set<String> targetRoles = targetUserGovernanceResolver.resolveTargetEffectiveRoles(
                caller.tenantRealm(), snapshot);
        roleGovernancePolicy.assertCanManageTargetLifecycle(caller.tenantRealm(), caller.directRoles(), targetRoles);

        UserResponse reactivated = persistenceService.reactivateUserTx(id, snapshot.getOptLockVersion(), caller);
        OutboxService.dispatchPendingBatchAsyncSafely(outboxService, caller.tenantRealm(), 1);
        return reactivated;
    }

    @Transactional(readOnly = true)
    public UserResponse getMyProfile(CallerPrincipal caller) {
        String keycloakSub = requireAuthenticatedSubject(caller);
        UserEntity user = userRepository.findByKeycloakSub(keycloakSub)
                .orElseThrow(() -> new ApiException(
                        ApiErrorCode.RESOURCE_NOT_FOUND,
                        "Authenticated user profile was not found."
                ));
        UserPersistenceService.assertActiveStatus(user);
        return UserResponse.from(user);
    }

    public UserResponse updateMyProfile(UpdateMyProfileRequest request, CallerPrincipal caller) {
        String keycloakSub = requireAuthenticatedSubject(caller);
        UserPersistenceService.SelfUpdateResult result = persistenceService.updateMyProfileTx(request, keycloakSub);
        if (result.dispatchRequired()) {
            OutboxService.dispatchPendingBatchAsyncSafely(outboxService, caller.tenantRealm(), 1);
        }
        return result.response();
    }

    private void assertCanManageForDeactivation(CallerPrincipal caller, UserEntity target) {
        try {
            Set<String> targetRoles = targetUserGovernanceResolver.resolveTargetEffectiveRoles(
                    caller.tenantRealm(), target);
            roleGovernancePolicy.assertCanManageTargetLifecycle(caller.tenantRealm(), caller.directRoles(), targetRoles);
        } catch (ApiException ex) {
            if (ex.errorCode() != ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR) {
                throw ex;
            }
            // During Keycloak outages, preserve Scenario 2 degraded 202 revocation ONLY when
            // PostgreSQL has authoritative non-composite roles AND no desiredGroups (avoiding privilege bypass).
            List<String> pgRoles = target.getDesiredRoles();
            boolean hasDesiredGroups = target.getDesiredGroups() != null && !target.getDesiredGroups().isEmpty();
            if (pgRoles == null || hasDesiredGroups || !allBuiltinNonComposite(pgRoles)) {
                throw ex;
            }
            new RoleGovernancePolicy(RoleCompositeExpander.IDENTITY)
                    .assertCanManageTargetLifecycle(caller.tenantRealm(), caller.directRoles(), pgRoles);
        }
    }

    private static boolean allBuiltinNonComposite(List<String> roles) {
        for (String role : roles) {
            if (role == null || !BUILTIN_NON_COMPOSITE_ROLES.contains(role.trim().toLowerCase(Locale.ROOT))) {
                return false;
            }
        }
        return true;
    }

    private UserEntity loadUserOrThrow(Long id) {
        return userRepository.findById(id)
                .filter(user -> user.getStatus() != UserStatus.ERASED)
                .orElseThrow(() -> new ApiException(
                        ApiErrorCode.RESOURCE_NOT_FOUND,
                        "User '" + id + "' was not found."
                ));
    }

    private static String requireAuthenticatedSubject(CallerPrincipal caller) {
        if (caller == null || caller.subject() == null || caller.subject().isBlank()) {
            throw new ApiException(ApiErrorCode.INVALID_TOKEN, "Authenticated subject claim is missing.");
        }
        return caller.subject().trim();
    }

    private static Sort parseSort(String sortParam) {
        if (sortParam == null || sortParam.isBlank()) {
            return Sort.by(Sort.Direction.DESC, "createdAt");
        }
        String[] parts = sortParam.split(",", -1);
        if (parts.length > 2) {
            throw new ApiException(ApiErrorCode.VALIDATION_FAILED, "Invalid sort parameter format.");
        }
        String property = parts[0].trim();
        if (!ALLOWED_SORT_PROPERTIES.contains(property)) {
            throw new ApiException(
                    ApiErrorCode.VALIDATION_FAILED,
                    "Sort property '" + ProblemDetailFactory.sanitizeForLog(property) + "' is not allowed."
            );
        }
        Sort.Direction direction = Sort.Direction.DESC;
        if (parts.length == 2 && !parts[1].isBlank()) {
            try {
                direction = Sort.Direction.fromString(parts[1].trim());
            } catch (IllegalArgumentException ex) {
                throw new ApiException(ApiErrorCode.VALIDATION_FAILED, "Sort direction must be 'asc' or 'desc'.");
            }
        }
        return Sort.by(direction, property);
    }

    public record DeactivationOutcome(boolean revokedSynchronously, UserDeactivationResponse response) {
    }
}
