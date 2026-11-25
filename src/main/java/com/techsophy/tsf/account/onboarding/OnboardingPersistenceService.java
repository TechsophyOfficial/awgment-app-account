package com.techsophy.tsf.account.onboarding;

import com.techsophy.idgenerator.IdGeneratorImpl;
import com.techsophy.tsf.account.audit.AuditOutcome;
import com.techsophy.tsf.account.audit.SecurityAuditService;
import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import com.techsophy.tsf.account.outbox.OutboxService;
import com.techsophy.tsf.account.user.IdentitySource;
import com.techsophy.tsf.account.user.ProvisioningMode;
import com.techsophy.tsf.account.user.SyncStatus;
import com.techsophy.tsf.account.user.UserEntity;
import com.techsophy.tsf.account.user.UserRepository;
import com.techsophy.tsf.account.user.UserStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * Single-transaction PostgreSQL persistence boundary for UC-AUTH-02 JIT onboarding mutations.
 * Strictly enforces canonical lock ordering ({@code tp_keycloak_outbox -> tp_user}) and keeps
 * all Keycloak network I/O outside database transactions.
 */
@Service
public class OnboardingPersistenceService {

    private final UserRepository userRepository;
    private final OutboxService outboxService;
    private final SecurityAuditService securityAuditService;
    private final IdGeneratorImpl idGenerator;

    public OnboardingPersistenceService(
            UserRepository userRepository,
            OutboxService outboxService,
            SecurityAuditService securityAuditService,
            IdGeneratorImpl idGenerator) {
        this.userRepository = userRepository;
        this.outboxService = outboxService;
        this.securityAuditService = securityAuditService;
        this.idGenerator = idGenerator;
    }

    @Transactional
    public UserEntity refreshExternalClaimsTx(
            Long userId,
            String keycloakSub,
            String normalizedEmail,
            String firstName,
            String lastName,
            String department) {
        UserEntity user = userRepository.findById(userId)
                .orElseThrow(() -> new ApiException(
                        ApiErrorCode.RESOURCE_NOT_FOUND,
                        "User '" + userId + "' was not found."
                ));

        boolean firstChanged = firstName != null && !Objects.equals(firstName, user.getFirstName());
        boolean lastChanged = lastName != null && !Objects.equals(lastName, user.getLastName());
        boolean deptChanged = department != null && !Objects.equals(department, user.getDepartment());
        boolean emailChanged = !normalizedEmail.equals(user.getEmailId())
                && !userRepository.existsActiveOrDisabledByEmailAndIdNot(normalizedEmail, user.getId());

        if (!firstChanged && !lastChanged && !deptChanged && !emailChanged) {
            return user;
        }

        long nextSyncVersion = nextSyncVersion(user);
        // Canonical lock order: tp_keycloak_outbox -> tp_user (enqueue BEFORE mutating Hibernate-managed UserEntity)
        outboxService.enqueueUserReconcile(user.getId(), nextSyncVersion);

        if (firstChanged) {
            user.setFirstName(firstName);
        }
        if (lastChanged) {
            user.setLastName(lastName);
        }
        if (deptChanged) {
            user.setDepartment(department);
        }
        if (emailChanged) {
            user.setEmailId(normalizedEmail);
        }
        user.setSyncVersion(nextSyncVersion);
        user.setSyncStatus(SyncStatus.PENDING_SYNC);
        user.setUpdatedBy(keycloakSub);

        UserEntity saved = userRepository.saveAndFlush(user);
        Map<String, Object> meta = new LinkedHashMap<>();
        if (saved.getIdpAlias() != null) {
            meta.put("idpAlias", saved.getIdpAlias());
        }
        meta.put("syncVersion", nextSyncVersion);
        securityAuditService.record(
                "ONBOARDING_CLAIMS_REFRESHED",
                "USER",
                String.valueOf(saved.getId()),
                AuditOutcome.SUCCESS,
                keycloakSub,
                saved.getId(),
                meta
        );
        return saved;
    }

    @Transactional
    public Optional<UserEntity> bindPreStagedExternalUserTx(
            String keycloakSub,
            String normalizedEmail,
            String idpAlias,
            String firstName,
            String lastName,
            String department) {
        Optional<UserEntity> preStagedOpt = userRepository.findPreStagedExternalUser(normalizedEmail, idpAlias);
        if (preStagedOpt.isEmpty()) {
            return Optional.empty();
        }
        UserEntity user = preStagedOpt.get();
        long nextSyncVersion = nextSyncVersion(user);

        // Canonical lock order: tp_keycloak_outbox -> tp_user (enqueue BEFORE mutating Hibernate-managed UserEntity)
        outboxService.enqueueUserReconcile(user.getId(), nextSyncVersion);

        user.setKeycloakSub(keycloakSub);
        if (firstName != null) {
            user.setFirstName(firstName);
        }
        if (lastName != null) {
            user.setLastName(lastName);
        }
        if (department != null) {
            user.setDepartment(department);
        }
        user.setEmailVerifiedAtStaging(true);
        user.setIdpVerifiedAtStaging(true);
        user.setSyncVersion(nextSyncVersion);
        user.setSyncStatus(SyncStatus.PENDING_SYNC);
        user.setUpdatedBy(keycloakSub);

        UserEntity saved = userRepository.saveAndFlush(user);
        securityAuditService.record(
                "ONBOARDING_PRESTAGED_BOUND",
                "USER",
                String.valueOf(saved.getId()),
                AuditOutcome.SUCCESS,
                keycloakSub,
                saved.getId(),
                Map.of("idpAlias", idpAlias, "syncVersion", nextSyncVersion)
        );
        return Optional.of(saved);
    }

    @Transactional
    public UserEntity createAutoApprovedUserTx(
            String keycloakSub,
            String userName,
            String normalizedEmail,
            String firstName,
            String lastName,
            String department,
            String locale,
            String idpAlias,
            List<String> defaultRoles,
            String emailDomain) {
        List<String> rolesCopy = defaultRoles != null ? new ArrayList<>(defaultRoles) : List.of();
        UserEntity saved = insertOnboardedUser(
                keycloakSub,
                userName,
                normalizedEmail,
                firstName,
                lastName,
                department,
                locale,
                IdentitySource.EXTERNAL_IDP,
                idpAlias,
                true,
                true,
                ProvisioningMode.JIT_AUTO_APPROVED,
                UserStatus.ACTIVE,
                rolesCopy
        );
        securityAuditService.record(
                "ONBOARDING_AUTO_APPROVED",
                "USER",
                String.valueOf(saved.getId()),
                AuditOutcome.SUCCESS,
                keycloakSub,
                saved.getId(),
                Map.of("idpAlias", idpAlias, "domain", emailDomain, "syncVersion", 1L)
        );
        return saved;
    }

    @Transactional
    public UserEntity createPendingUserTx(
            String keycloakSub,
            String userName,
            String normalizedEmail,
            String firstName,
            String lastName,
            String department,
            String locale,
            IdentitySource identitySource,
            String idpAlias,
            boolean emailVerified,
            boolean idpVerified,
            String failureReason) {
        UserEntity saved = insertOnboardedUser(
                keycloakSub,
                userName,
                normalizedEmail,
                firstName,
                lastName,
                department,
                locale,
                identitySource,
                idpAlias,
                emailVerified,
                idpVerified,
                ProvisioningMode.JIT_PENDING,
                UserStatus.PENDING_APPROVAL,
                null
        );
        Map<String, Object> meta = new LinkedHashMap<>();
        meta.put("identitySource", identitySource.name());
        meta.put("emailVerifiedAtStaging", emailVerified);
        meta.put("idpVerifiedAtStaging", idpVerified);
        if (idpAlias != null) {
            meta.put("idpAlias", idpAlias);
        }
        if (failureReason != null) {
            meta.put("reason", failureReason);
        }
        securityAuditService.record(
                "ONBOARDING_STAGED_PENDING",
                "USER",
                String.valueOf(saved.getId()),
                AuditOutcome.SUCCESS,
                keycloakSub,
                saved.getId(),
                meta
        );
        return saved;
    }

    private UserEntity insertOnboardedUser(
            String keycloakSub,
            String userName,
            String normalizedEmail,
            String firstName,
            String lastName,
            String department,
            String locale,
            IdentitySource identitySource,
            String idpAlias,
            boolean emailVerified,
            boolean idpVerified,
            ProvisioningMode provisioningMode,
            UserStatus status,
            List<String> desiredRoles) {
        UserEntity entity = new UserEntity();
        entity.setId(idGenerator.nextId().longValue());
        entity.setKeycloakSub(keycloakSub);
        entity.setUserName(userName);
        entity.setEmailId(normalizedEmail);
        entity.setFirstName(firstName);
        entity.setLastName(lastName);
        entity.setDepartment(department);
        entity.setLocale(locale);
        entity.setSelfServicePreferences(new LinkedHashMap<>());
        entity.setAttributes(new LinkedHashMap<>());
        entity.setIdentitySource(identitySource);
        entity.setIdpAlias(idpAlias);
        entity.setEmailVerifiedAtStaging(emailVerified);
        entity.setIdpVerifiedAtStaging(idpVerified);
        entity.setProvisioningMode(provisioningMode);
        entity.setStatus(status);
        entity.setDesiredRoles(desiredRoles);
        entity.setDesiredGroups(null);
        entity.setSyncVersion(1L);
        entity.setSyncedVersion(0L);
        entity.setSyncStatus(SyncStatus.PENDING_SYNC);
        entity.setCreatedBy(keycloakSub);
        entity.setUpdatedBy(keycloakSub);

        UserEntity saved = userRepository.saveAndFlush(entity);
        outboxService.enqueueUserReconcile(saved.getId(), saved.getSyncVersion());
        return saved;
    }

    private static long nextSyncVersion(UserEntity user) {
        Long current = user.getSyncVersion();
        return (current == null ? 0L : current) + 1L;
    }
}
