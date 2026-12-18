package com.techsophy.tsf.account.erasure;

import com.techsophy.idgenerator.IdGeneratorImpl;
import com.techsophy.tsf.account.acl.AclEntity;
import com.techsophy.tsf.account.acl.AclRepository;
import com.techsophy.tsf.account.acl.AclRule;
import com.techsophy.tsf.account.acl.AclRuleType;
import com.techsophy.tsf.account.audit.SecurityAuditLogEntity;
import com.techsophy.tsf.account.audit.SecurityAuditLogRepository;
import com.techsophy.tsf.account.audit.SecurityAuditService;
import com.techsophy.tsf.account.bulk.BulkBatchEntity;
import com.techsophy.tsf.account.bulk.BulkBatchRepository;
import com.techsophy.tsf.account.bulk.BulkUserEntity;
import com.techsophy.tsf.account.bulk.BulkUserRepository;
import com.techsophy.tsf.account.config.IdGeneratorConfig;
import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import com.techsophy.tsf.account.outbox.KeycloakOutboxEventEntity;
import com.techsophy.tsf.account.outbox.KeycloakOutboxRepository;
import com.techsophy.tsf.account.outbox.OutboxAggregateType;
import com.techsophy.tsf.account.outbox.OutboxJobType;
import com.techsophy.tsf.account.outbox.OutboxStatus;
import com.techsophy.tsf.account.user.IdentitySource;
import com.techsophy.tsf.account.user.UserEntity;
import com.techsophy.tsf.account.user.UserRepository;
import com.techsophy.tsf.account.user.UserStatus;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.orm.jpa.DataJpaTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@DataJpaTest
@Import({IdGeneratorConfig.class, UserErasurePersistenceService.class, SecurityAuditService.class,
        UserErasurePersistenceTest.ClockConfig.class})
@Transactional(propagation = Propagation.NOT_SUPPORTED)
@ActiveProfiles("test")
class UserErasurePersistenceTest {

    private static final String REAL_NAME = "alice.admin";
    private static final String REAL_EMAIL = "alice" + "@" + "acme.invalid";

    @Autowired private UserRepository users;
    @Autowired private UserErasureRequestRepository requests;
    @Autowired private BulkUserRepository bulkUsers;
    @Autowired private BulkBatchRepository bulkBatches;
    @Autowired private KeycloakOutboxRepository outbox;
    @Autowired private AclRepository acls;
    @Autowired private SecurityAuditLogRepository auditLog;
    @Autowired private IdGeneratorImpl idGenerator;

    @Autowired private UserErasurePersistenceService service;
    @Autowired private MutableClock clock;

    @TestConfiguration
    static class ClockConfig {
        @Bean
        MutableClock clock() {
            return new MutableClock(Instant.parse("2026-01-01T00:00:00Z"));
        }
    }

    @BeforeEach
    void setUp() {
        clock.set(Instant.parse("2026-01-01T00:00:00Z"));
    }

    @AfterEach
    void cleanUp() {
        requests.deleteAll();
        bulkUsers.deleteAll();
        bulkBatches.deleteAll();
        outbox.deleteAll();
        acls.deleteAll();
        auditLog.deleteAll();
        users.deleteAll();
    }

    @Test
    void anonymiseClearsEveryPersonalFieldAndKeepsTheRow() {
        UserEntity user = saveUser();
        UserErasureRequestEntity request = service.createRequestTx(user.getId(), "admin-sub", Duration.ZERO);

        assertThat(service.anonymiseTx(request.getId())).isTrue();

        UserEntity erased = users.findById(user.getId()).orElseThrow();
        assertThat(erased.getStatus()).isEqualTo(UserStatus.ERASED);
        assertThat(erased.getUserName()).isEqualTo("erased-" + user.getId());
        assertThat(erased.getEmailId()).isEqualTo("erased-" + user.getId() + "@erased.invalid");
        assertThat(erased.getFirstName()).isNull();
        assertThat(erased.getLastName()).isNull();
        assertThat(erased.getMobileNumber()).isNull();
        assertThat(erased.getDepartment()).isNull();
        assertThat(erased.getTimezone()).isNull();
        assertThat(erased.getAttributes()).isEmpty();
        assertThat(erased.getSelfServicePreferences()).isEmpty();
        assertThat(erased.getKeycloakSub()).isNull();
        assertThat(erased.getProvisioningKey()).isNull();
        assertThat(erased.getIdpAlias()).isNull();
        assertThat(erased.getDesiredRoles()).isNull();
        assertThat(erased.getDesiredGroups()).isNull();
        assertThat(erased.getCreatedBy()).isNull();
        assertThat(erased.getId()).isEqualTo(user.getId());
    }

    @Test
    void anonymiseKeepsKeycloakSubOnlyOnTheRequestUntilKeycloakIsDone() {
        UserEntity user = saveUser();
        UserErasureRequestEntity request = service.createRequestTx(user.getId(), "admin-sub", Duration.ZERO);
        service.anonymiseTx(request.getId());

        UserErasureRequestEntity afterAnonymise = requests.findById(request.getId()).orElseThrow();
        assertThat(afterAnonymise.getStatus()).isEqualTo(UserErasureStatus.ANONYMISED);
        assertThat(afterAnonymise.getKeycloakSub()).isEqualTo("sub-alice");

        service.completeTx(request.getId());

        UserErasureRequestEntity done = requests.findById(request.getId()).orElseThrow();
        assertThat(done.getStatus()).isEqualTo(UserErasureStatus.COMPLETED);
        assertThat(done.getKeycloakSub()).isNull();
        assertThat(done.getCompletedAt()).isNotNull();
    }

    @Test
    void anonymiseScrubsBulkRowsAndOutboxPayloadsAndStopsPendingSync() {
        UserEntity user = saveUser();
        BulkBatchEntity batch = new BulkBatchEntity();
        batch.setDocumentId(idGenerator.nextId().longValue());
        batch.setFileName("people.csv");
        batch.setTotalRows(1);
        batch.setOperatorId(1L);
        bulkBatches.saveAndFlush(batch);
        BulkUserEntity row = new BulkUserEntity();
        row.setId(idGenerator.nextId().longValue());
        row.setDocumentId(batch.getDocumentId());
        row.setRowNumber(1);
        row.setProvisioningKey("bulk:1");
        row.setIdentitySource(IdentitySource.KEYCLOAK_LOCAL);
        row.setUserData(new java.util.LinkedHashMap<>(Map.of("emailId", REAL_EMAIL, "userName", REAL_NAME)));
        row.setCreatedUserId(user.getId());
        row.setErrorMessage("duplicate " + REAL_EMAIL);
        bulkUsers.saveAndFlush(row);

        KeycloakOutboxEventEntity pending = outboxJob(user.getId(), OutboxStatus.PENDING, Map.of("to", REAL_EMAIL));
        KeycloakOutboxEventEntity done = outboxJob(user.getId() + 1, OutboxStatus.PENDING, Map.of("to", "other"));

        UserErasureRequestEntity request = service.createRequestTx(user.getId(), "admin-sub", Duration.ZERO);
        service.anonymiseTx(request.getId());

        BulkUserEntity scrubbed = bulkUsers.findById(row.getId()).orElseThrow();
        assertThat(scrubbed.getUserData()).isEmpty();
        assertThat(scrubbed.getErrorMessage()).isNull();

        KeycloakOutboxEventEntity cancelled = outbox.findById(pending.getId()).orElseThrow();
        assertThat(cancelled.getPayload()).isNull();
        assertThat(cancelled.getStatus()).isEqualTo(OutboxStatus.CANCELLED);

        KeycloakOutboxEventEntity untouched = outbox.findById(done.getId()).orElseThrow();
        assertThat(untouched.getPayload()).containsEntry("to", "other");
        assertThat(untouched.getStatus()).isEqualTo(OutboxStatus.PENDING);
    }

    @Test
    void anonymiseReplacesTheUserNameInAclRulesWithoutEmptyingThem() {
        UserEntity user = saveUser();
        AclEntity acl = new AclEntity();
        acl.setId(idGenerator.nextId().longValue());
        acl.setName("docs");
        acl.setReadPermissions(new java.util.ArrayList<>(List.of(
                new AclRule("allow", AclRuleType.USERS, List.of("Alice.Admin", "bob"), null),
                new AclRule("allow", AclRuleType.ROLES, List.of("alice.admin"), null))));
        acls.saveAndFlush(acl);

        UserErasureRequestEntity request = service.createRequestTx(user.getId(), "admin-sub", Duration.ZERO);
        service.anonymiseTx(request.getId());

        AclEntity saved = acls.findById(acl.getId()).orElseThrow();
        assertThat(saved.getReadPermissions().get(0).data()).containsExactly("erased-" + user.getId(), "bob");
        assertThat(saved.getReadPermissions().get(1).data()).containsExactly("alice.admin"); // not a USERS rule
    }

    @Test
    void auditEntriesHoldNoPersonalData() {
        UserEntity user = saveUser();
        UserErasureRequestEntity request = service.createRequestTx(user.getId(), "admin-sub", Duration.ZERO);
        service.anonymiseTx(request.getId());

        List<SecurityAuditLogEntity> entries = auditLog.findByTargetTypeAndTargetIdOrderByCreatedOnDesc(
                "USER", String.valueOf(user.getId()));
        assertThat(entries).extracting(SecurityAuditLogEntity::getAction)
                .contains("USER_ERASURE_REQUESTED", "USER_ERASED");
        assertThat(entries.toString()).doesNotContain(REAL_NAME).doesNotContain(REAL_EMAIL);
    }

    @Test
    void nothingHappensBeforeTheCoolingOffPeriodEnds() {
        UserEntity user = saveUser();
        UserErasureRequestEntity request = service.createRequestTx(user.getId(), "admin-sub", Duration.ofDays(30));

        assertThat(request.getScheduledFor()).isEqualTo(Instant.parse("2026-01-31T00:00:00Z"));
        clock.set(Instant.parse("2026-01-30T23:59:59Z"));
        assertThat(service.anonymiseTx(request.getId())).isFalse();
        assertThat(users.findById(user.getId()).orElseThrow().getUserName()).isEqualTo(REAL_NAME);

        clock.set(Instant.parse("2026-01-31T00:00:00Z"));
        assertThat(service.anonymiseTx(request.getId())).isTrue();
        assertThat(users.findById(user.getId()).orElseThrow().getStatus()).isEqualTo(UserStatus.ERASED);
    }

    @Test
    void cancelledRequestIsNeverExecutedAndTheUserKeepsTheirData() {
        UserEntity user = saveUser();
        UserErasureRequestEntity request = service.createRequestTx(user.getId(), "admin-sub", Duration.ZERO);

        UserErasureRequestEntity cancelled = service.cancelTx(user.getId(), "admin-sub-2");

        assertThat(cancelled.getStatus()).isEqualTo(UserErasureStatus.CANCELLED);
        assertThat(cancelled.getCancelledBy()).isEqualTo("admin-sub-2");
        assertThat(service.anonymiseTx(request.getId())).isFalse();
        assertThat(users.findById(user.getId()).orElseThrow().getUserName()).isEqualTo(REAL_NAME);
        assertThat(service.cancelTx(user.getId(), "admin-sub-2").getStatus()).isEqualTo(UserErasureStatus.CANCELLED);
    }

    @Test
    void cannotCancelOnceErasureHasStarted() {
        UserEntity user = saveUser();
        UserErasureRequestEntity request = service.createRequestTx(user.getId(), "admin-sub", Duration.ZERO);
        service.anonymiseTx(request.getId());

        assertThatThrownBy(() -> service.cancelTx(user.getId(), "admin-sub"))
                .isInstanceOfSatisfying(ApiException.class,
                        ex -> assertThat(ex.errorCode()).isEqualTo(ApiErrorCode.INVALID_STATE_TRANSITION));
    }

    @Test
    void anonymiseRunsOnlyOnce() {
        UserEntity user = saveUser();
        UserErasureRequestEntity request = service.createRequestTx(user.getId(), "admin-sub", Duration.ZERO);

        assertThat(service.anonymiseTx(request.getId())).isTrue();
        assertThat(service.anonymiseTx(request.getId())).isFalse();
    }

    @Test
    void openRequestIsReportedAndFreedByCancel() {
        UserEntity user = saveUser();
        assertThat(service.hasOpenRequest(user.getId())).isFalse();
        service.createRequestTx(user.getId(), "admin-sub", Duration.ofDays(1));
        assertThat(service.hasOpenRequest(user.getId())).isTrue();
        service.cancelTx(user.getId(), "admin-sub");
        assertThat(service.hasOpenRequest(user.getId())).isFalse();
    }

    @Test
    void failureIsRecordedAndTruncated() {
        UserEntity user = saveUser();
        UserErasureRequestEntity request = service.createRequestTx(user.getId(), "admin-sub", Duration.ZERO);

        service.recordFailureTx(request.getId(), "x".repeat(900));
        service.recordFailureTx(request.getId(), null);

        UserErasureRequestEntity saved = requests.findById(request.getId()).orElseThrow();
        assertThat(saved.getAttemptCount()).isEqualTo(2);
        assertThat(saved.getLastError()).isEqualTo("unknown error");
    }

    @Test
    void latestRequestOfAnUnknownUserIsNotFound() {
        assertThatThrownBy(() -> service.latestRequest(42L)).isInstanceOf(ApiException.class);
        assertThatThrownBy(() -> service.cancelTx(42L, "admin-sub")).isInstanceOf(ApiException.class);
    }

    private UserEntity saveUser() {
        UserEntity user = new UserEntity();
        user.setId(idGenerator.nextId().longValue());
        user.setKeycloakSub("sub-alice");
        user.setProvisioningKey("direct:alice");
        user.setUserName(REAL_NAME);
        user.setEmailId(REAL_EMAIL);
        user.setFirstName("Alice");
        user.setLastName("Admin");
        user.setMobileNumber("+1-555-0101");
        user.setDepartment("Engineering");
        user.setTimezone("UTC");
        user.setIdpAlias("corp-idp");
        user.setSelfServicePreferences(new java.util.LinkedHashMap<>(Map.of("compact", true)));
        user.setAttributes(new java.util.LinkedHashMap<>(Map.of("costCenter", "ENG-42")));
        user.setStatus(UserStatus.DISABLED);
        user.setDesiredRoles(List.of("editor"));
        user.setDesiredGroups(List.of("1001"));
        user.setCreatedBy("sub-alice");
        user.setUpdatedBy("operator");
        return users.saveAndFlush(user);
    }

    private KeycloakOutboxEventEntity outboxJob(Long aggregateId, OutboxStatus status, Map<String, Object> payload) {
        KeycloakOutboxEventEntity job = new KeycloakOutboxEventEntity();
        job.setId(idGenerator.nextId().longValue());
        job.setJobType(OutboxJobType.SEND_ACTION_EMAIL);
        job.setAggregateType(OutboxAggregateType.USER);
        job.setAggregateId(aggregateId);
        job.setStatus(status);
        job.setPayload(new java.util.LinkedHashMap<>(payload));
        job.setNextRetryAt(Instant.now());
        return outbox.saveAndFlush(job);
    }

    static final class MutableClock extends Clock {
        private Instant now;

        MutableClock(Instant now) {
            this.now = now;
        }

        void set(Instant value) {
            this.now = value;
        }

        @Override
        public java.time.ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(java.time.ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now;
        }
    }
}
