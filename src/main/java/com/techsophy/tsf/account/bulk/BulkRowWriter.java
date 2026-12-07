package com.techsophy.tsf.account.bulk;

import com.techsophy.idgenerator.IdGeneratorImpl;
import com.techsophy.tsf.account.audit.AuditOutcome;
import com.techsophy.tsf.account.audit.SecurityAuditService;
import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import com.techsophy.tsf.account.group.GroupEntity;
import com.techsophy.tsf.account.group.GroupRepository;
import com.techsophy.tsf.account.group.GroupStatus;
import com.techsophy.tsf.account.outbox.ClaimedOutboxJob;
import com.techsophy.tsf.account.outbox.OutboxService;
import com.techsophy.tsf.account.user.IdentitySource;
import com.techsophy.tsf.account.user.ProvisioningMode;
import com.techsophy.tsf.account.user.SyncStatus;
import com.techsophy.tsf.account.user.UserEntity;
import com.techsophy.tsf.account.user.UserRepository;
import com.techsophy.tsf.account.user.UserStatus;
import com.techsophy.tsf.account.user.dto.CreateUserRequest;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/** The worker's short database transactions. None of them performs network I/O. */
@Component
public class BulkRowWriter {

    static final int CHUNK_SIZE = 100;
    private static final Duration LEASE = Duration.ofMinutes(5);
    private static final int EMAIL_LIFESPAN_SECONDS = 43_200;

    private final BulkBatchRepository batches;
    private final BulkUserRepository rows;
    private final UserRepository users;
    private final GroupRepository groups;
    private final OutboxService outbox;
    private final SecurityAuditService audit;
    private final IdGeneratorImpl idGenerator;

    public BulkRowWriter(BulkBatchRepository batches, BulkUserRepository rows, UserRepository users,
                         GroupRepository groups, OutboxService outbox, SecurityAuditService audit,
                         IdGeneratorImpl idGenerator) {
        this.batches = batches;
        this.rows = rows;
        this.users = users;
        this.groups = groups;
        this.outbox = outbox;
        this.audit = audit;
        this.idGenerator = idGenerator;
    }

    /** A created user; {@code job} is the outbox lease held for the batch import, null if not imported. */
    public record Provisioned(UserEntity user, ClaimedOutboxJob job) {
    }

    @Transactional
    public List<BulkUserEntity> claim(Long documentId) {
        Instant now = Instant.now();
        UUID token = UUID.randomUUID();
        List<BulkUserEntity> claimed =
                rows.lockClaimable(documentId, now.minus(LEASE), PageRequest.of(0, CHUNK_SIZE));
        for (BulkUserEntity row : claimed) {
            row.setStatus(BulkRowStatus.IN_PROGRESS);
            row.setLeaseToken(token);
            row.setLockedAt(now);
            row.setAttemptCount(row.getAttemptCount() + 1);
        }
        return claimed;
    }

    /** Creates the user, its sync jobs and completes the row, atomically. Null if nothing was created. */
    @Transactional
    public Provisioned provision(BulkUserEntity row, CreateUserRequest request, String actorSub) {
        UserEntity existing = users.findByProvisioningKey(row.getProvisioningKey()).orElse(null);
        long userId = existing != null ? existing.getId() : idGenerator.nextId().longValue();
        // Fence first: a worker that lost its lease must not create anything
        if (rows.finish(row.getId(), row.getLeaseToken(), BulkRowStatus.COMPLETED, userId, null, Instant.now()) == 0
                || existing != null) {
            return null;
        }
        if (!request.groups().isEmpty()) {
            List<GroupEntity> locked = groups.findByGroupIdInForShare(request.groups());
            if (locked.size() != request.groups().size()
                    || locked.stream().anyMatch(g -> g.getStatus() != GroupStatus.ACTIVE)) {
                throw new ApiException(ApiErrorCode.INVALID_STATE_TRANSITION, "A requested group was deleted.");
            }
        }
        boolean local = request.identitySource() == IdentitySource.KEYCLOAK_LOCAL;
        UserEntity user = new UserEntity();
        user.setId(userId);
        user.setUserName(request.userName());
        user.setEmailId(request.emailId());
        user.setFirstName(request.firstName());
        user.setLastName(request.lastName());
        user.setDepartment(request.department());
        user.setMobileNumber(request.mobileNumber());
        user.setSelfServicePreferences(new LinkedHashMap<>());
        user.setAttributes(new LinkedHashMap<>());
        user.setIdentitySource(request.identitySource());
        user.setIdpAlias(request.idpAlias());
        user.setProvisioningMode(ProvisioningMode.BULK_IMPORT);
        user.setProvisioningKey(row.getProvisioningKey());
        user.setStatus(UserStatus.ACTIVE);
        user.setDesiredRoles(new ArrayList<>(request.roles()));
        user.setDesiredGroups(new ArrayList<>(request.groups()));
        user.setSyncVersion(1L);
        user.setSyncedVersion(0L);
        user.setSyncStatus(SyncStatus.PENDING_SYNC);
        if (local) {
            user.setLastActionEmailAt(Instant.now());
        }
        user.setCreatedBy(actorSub);
        user.setUpdatedBy(actorSub);
        UserEntity saved = users.saveAndFlush(user);

        outbox.enqueueUserReconcile(userId, 1L);
        if (local) {
            outbox.enqueueActionEmail(userId, List.of("UPDATE_PASSWORD", "VERIFY_EMAIL"), EMAIL_LIFESPAN_SECONDS);
        }
        audit.record("USER_CREATE", "USER", String.valueOf(userId), AuditOutcome.SUCCESS, actorSub, null,
                Map.of("provisioningMode", ProvisioningMode.BULK_IMPORT.name()));
        // Lease the sync job in the same transaction so the outbox worker leaves it to the batch import
        return new Provisioned(saved, local ? outbox.claimUserReconcileLease(userId).orElse(null) : null);
    }

    @Transactional
    public void fail(BulkUserEntity row, String reason) {
        rows.finish(row.getId(), row.getLeaseToken(), BulkRowStatus.FAILED, null,
                BulkUploadService.truncate(reason, 1000), Instant.now());
    }

    /** Hands claimed rows back after a temporary problem. */
    @Transactional
    public void release(List<BulkUserEntity> claimed) {
        claimed.forEach(row -> rows.finish(
                row.getId(), row.getLeaseToken(), BulkRowStatus.CREATED, null, null, Instant.now()));
    }

    @Transactional
    public void cancelRevoked(Long documentId) {
        rows.moveAll(documentId, EnumSet.of(BulkRowStatus.CREATED, BulkRowStatus.IN_PROGRESS),
                BulkRowStatus.CANCELLED, "OPERATOR_AUTHORITY_REVOKED", Instant.now());
        batches.findById(documentId).ifPresent(b -> b.setStatus(BulkBatchStatus.CANCELLED_AUTH_REVOKED));
    }

    @Transactional
    public void refreshBatchStatus(Long documentId) {
        batches.findById(documentId).ifPresent(batch -> {
            if (rows.existsByDocumentIdAndStatusIn(
                    documentId, EnumSet.of(BulkRowStatus.CREATED, BulkRowStatus.IN_PROGRESS))) {
                batch.setStatus(BulkBatchStatus.IN_PROGRESS);
            } else {
                batch.setStatus(rows.existsByDocumentIdAndStatusIn(
                        documentId, EnumSet.of(BulkRowStatus.FAILED, BulkRowStatus.CANCELLED))
                        ? BulkBatchStatus.COMPLETED_WITH_ERRORS : BulkBatchStatus.COMPLETED);
            }
        });
    }

    /** {@code UC-BULK-04}: re-queues failed and cancelled rows under the retrying operator. */
    @Transactional
    public void requeue(Long documentId, Long operatorId, String actorSub) {
        BulkBatchEntity batch = batches.findById(documentId)
                .orElseThrow(() -> new ApiException(ApiErrorCode.RESOURCE_NOT_FOUND, "Bulk upload not found."));
        int moved = rows.moveAll(documentId, EnumSet.of(BulkRowStatus.FAILED, BulkRowStatus.CANCELLED),
                BulkRowStatus.CREATED, null, Instant.now());
        if (moved == 0) {
            throw new ApiException(ApiErrorCode.INVALID_STATE_TRANSITION, "There are no failed rows to retry.");
        }
        batch.setOperatorId(operatorId);
        batch.setStatus(BulkBatchStatus.QUEUED);
        batch.setUpdatedBy(actorSub);
        audit.record("BULK_RETRY", "BULK_BATCH", String.valueOf(documentId), AuditOutcome.SUCCESS, actorSub,
                operatorId, Map.of("rows", moved));
    }
}
