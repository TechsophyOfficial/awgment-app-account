package com.techsophy.tsf.account.actionemail;

import com.techsophy.idgenerator.IdGeneratorImpl;
import com.techsophy.tsf.account.actionemail.dto.ActionEmailResponse;
import com.techsophy.tsf.account.audit.AuditOutcome;
import com.techsophy.tsf.account.audit.SecurityAuditLogRepository;
import com.techsophy.tsf.account.audit.SecurityAuditService;
import com.techsophy.tsf.account.config.IdGeneratorConfig;
import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import com.techsophy.tsf.account.governance.RoleCompositeExpander;
import com.techsophy.tsf.account.governance.RoleGovernancePolicy;
import com.techsophy.tsf.account.keycloak.KeycloakUserSyncClient;
import com.techsophy.tsf.account.outbox.KeycloakOutboxRepository;
import com.techsophy.tsf.account.outbox.OutboxProperties;
import com.techsophy.tsf.account.outbox.OutboxService;
import com.techsophy.tsf.account.outbox.OutboxStatus;
import com.techsophy.tsf.account.outbox.OutboxStore;
import com.techsophy.tsf.account.user.CallerPrincipal;
import com.techsophy.tsf.account.user.IdentitySource;
import com.techsophy.tsf.account.user.ProvisioningMode;
import com.techsophy.tsf.account.user.SyncStatus;
import com.techsophy.tsf.account.user.UserEntity;
import com.techsophy.tsf.account.user.UserRepository;
import com.techsophy.tsf.account.user.UserStatus;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.orm.jpa.DataJpaTest;
import org.springframework.context.annotation.Import;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.dao.PessimisticLockingFailureException;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

class ActionEmailServiceTest {

    private UserRepository userRepository;
    private OutboxStore outboxStore;
    private OutboxService outboxService;
    private OutboxProperties outboxProperties;
    private KeycloakUserSyncClient keycloakUserSyncClient;
    private SecurityAuditService securityAuditService;
    private ActionEmailPersistenceService persistenceService;
    private ActionEmailService service;

    @BeforeEach
    void setUp() {
        userRepository = mock(UserRepository.class);
        outboxStore = mock(OutboxStore.class);
        outboxService = mock(OutboxService.class);
        outboxProperties = new OutboxProperties();
        outboxProperties.setActionEmailCooldownSeconds(60L);
        outboxProperties.setActionEmailLifespanSeconds(3600);
        keycloakUserSyncClient = mock(KeycloakUserSyncClient.class);
        securityAuditService = mock(SecurityAuditService.class);

        Map<String, List<String>> compositeGraph = Map.of(
                "hidden-t1-bundle", List.of("awgment-account-admin")
        );
        RoleCompositeExpander expander = (realm, directRoles) ->
                RoleGovernancePolicy.expandClosureBfs(directRoles, r -> compositeGraph.getOrDefault(r, List.of()));
        RoleGovernancePolicy roleGovernancePolicy = new RoleGovernancePolicy(expander);

        persistenceService = new ActionEmailPersistenceService(
                userRepository,
                outboxStore,
                outboxProperties,
                securityAuditService
        );
        service = new ActionEmailService(
                userRepository,
                persistenceService,
                roleGovernancePolicy,
                keycloakUserSyncClient,
                outboxService
        );
    }

    @Test
    void requestSelfPasswordChangeShouldQueueActionEmailAndDispatchAsync() {
        UserEntity callerUser = localUser(2001L, "sub-alice", "alice", UserStatus.ACTIVE, List.of("awgment-user"));
        callerUser.setLastActionEmailAt(Instant.now().minusSeconds(65));
        when(userRepository.findByKeycloakSub("sub-alice")).thenReturn(Optional.of(callerUser));
        when(userRepository.findByIdForUpdate(2001L)).thenReturn(Optional.of(callerUser));
        when(userRepository.saveAndFlush(any(UserEntity.class))).thenAnswer(inv -> inv.getArgument(0));
        when(outboxStore.enqueueActionEmail(2001L, List.of("UPDATE_PASSWORD"), 3600)).thenReturn(9001L);

        CallerPrincipal caller = new CallerPrincipal("sub-alice", "acme", Set.of("awgment-user"), false);
        ActionEmailResponse response = service.requestSelfPasswordChange(caller);

        assertThat(response.userId()).isEqualTo(2001L);
        assertThat(response.outboxEventId()).isEqualTo(9001L);
        assertThat(response.actions()).containsExactly("UPDATE_PASSWORD");
        assertThat(response.status()).isEqualTo(OutboxStatus.PENDING);
        assertThat(response.cooldownSeconds()).isEqualTo(60L);
        assertThat(response.lifespanSeconds()).isEqualTo(3600);
        assertThat(callerUser.getLastActionEmailAt()).isNotNull();
        assertThat(callerUser.getUpdatedBy()).isEqualTo("sub-alice");

        verify(outboxService).dispatchPendingBatchAsync("acme", 1);
        verify(securityAuditService).record(
                eq("ACTION_EMAIL_QUEUED"),
                eq("USER"),
                eq("2001"),
                eq(AuditOutcome.SUCCESS),
                eq("sub-alice"),
                eq(2001L),
                any()
        );
    }

    @Test
    void requestSelfPasswordChangeShouldRejectServiceAccountsMissingSubjectAndUnknownProfile() {
        CallerPrincipal svcCaller = new CallerPrincipal("svc-sub", "acme", Set.of("awgment-system-service"), true);
        assertThatThrownBy(() -> service.requestSelfPasswordChange(svcCaller))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.VALIDATION_FAILED);

        assertThatThrownBy(() -> service.requestSelfPasswordChange(null))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.INVALID_TOKEN);

        CallerPrincipal blankSub = new CallerPrincipal("  ", "acme", Set.of("awgment-user"), false);
        assertThatThrownBy(() -> service.requestSelfPasswordChange(blankSub))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.INVALID_TOKEN);

        CallerPrincipal nullSub = new CallerPrincipal(null, "acme", Set.of("awgment-user"), false);
        assertThatThrownBy(() -> service.requestSelfPasswordChange(nullSub))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.INVALID_TOKEN);

        assertThatThrownBy(() -> service.requestPasswordReset(2001L, null))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.INVALID_TOKEN);
        assertThatThrownBy(() -> service.requestPasswordReset(2001L, nullSub))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.INVALID_TOKEN);
        assertThatThrownBy(() -> service.resendInvite(2001L, blankSub))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.INVALID_TOKEN);

        when(userRepository.findByKeycloakSub("missing-sub")).thenReturn(Optional.empty());
        CallerPrincipal missingCaller = new CallerPrincipal("missing-sub", "acme", Set.of("awgment-user"), false);
        assertThatThrownBy(() -> service.requestSelfPasswordChange(missingCaller))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.RESOURCE_NOT_FOUND);

        verifyNoInteractions(outboxStore, outboxService);
    }

    @Test
    void adminPasswordResetAndResendInviteShouldEnforceTargetGuardsAndQueueDistinctActions() {
        UserEntity target = localUser(2002L, "sub-bob", "bob", UserStatus.ACTIVE, List.of("awgment-user"));
        when(userRepository.findById(2002L)).thenReturn(Optional.of(target));
        when(userRepository.findByIdForUpdate(2002L)).thenReturn(Optional.of(target));
        when(keycloakUserSyncClient.fetchUserEffectiveRoles("acme", "sub-bob")).thenReturn(Set.of("viewer"));
        when(userRepository.saveAndFlush(any(UserEntity.class))).thenAnswer(inv -> inv.getArgument(0));
        when(outboxStore.enqueueActionEmail(2002L, List.of("UPDATE_PASSWORD"), 3600)).thenReturn(9002L);

        CallerPrincipal operator = new CallerPrincipal("op-sub", "acme", Set.of("awgment-account-all"), false);
        // Admin triggers (password-reset / resend-invite) resolve actor_id from caller's tp_user.id (or null), NEVER target's ID
        UserEntity callerAdmin = localUser(2099L, "op-sub", "operator", UserStatus.ACTIVE, List.of("awgment-account-all"));
        when(userRepository.findByKeycloakSub("op-sub")).thenReturn(Optional.of(callerAdmin));
        ActionEmailResponse resetResp = service.requestPasswordReset(2002L, operator);
        assertThat(resetResp.outboxEventId()).isEqualTo(9002L);
        assertThat(resetResp.actions()).containsExactly("UPDATE_PASSWORD");
        verify(securityAuditService).record(
                eq("ACTION_EMAIL_QUEUED"),
                eq("USER"),
                eq("2002"),
                eq(AuditOutcome.SUCCESS),
                eq("op-sub"),
                eq(2099L),
                any()
        );

        // Clear cooldown for resend-invite verification with unmapped service-account / external caller -> actor_id == null
        target.setLastActionEmailAt(null);
        when(userRepository.findByKeycloakSub("op-sub")).thenReturn(Optional.empty());
        when(outboxStore.enqueueActionEmail(2002L, List.of("UPDATE_PASSWORD", "VERIFY_EMAIL"), 3600))
                .thenReturn(9003L);
        ActionEmailResponse inviteResp = service.resendInvite(2002L, operator);
        assertThat(inviteResp.outboxEventId()).isEqualTo(9003L);
        assertThat(inviteResp.actions()).containsExactly("UPDATE_PASSWORD", "VERIFY_EMAIL");
        verify(securityAuditService).record(
                eq("ACTION_EMAIL_QUEUED"),
                eq("USER"),
                eq("2002"),
                eq(AuditOutcome.SUCCESS),
                eq("op-sub"),
                org.mockito.ArgumentMatchers.isNull(),
                any()
        );

        // User with null keycloakSub skips live KC effective role call and succeeds (gated in outbox worker)
        UserEntity unboundTarget = localUser(2003L, null, "unbound", UserStatus.ACTIVE, null);
        when(userRepository.findById(2003L)).thenReturn(Optional.of(unboundTarget));
        when(userRepository.findByIdForUpdate(2003L)).thenReturn(Optional.of(unboundTarget));
        when(outboxStore.enqueueActionEmail(2003L, List.of("UPDATE_PASSWORD", "VERIFY_EMAIL"), 3600))
                .thenReturn(9004L);
        ActionEmailResponse unboundInvite = service.resendInvite(2003L, operator);
        assertThat(unboundInvite.outboxEventId()).isEqualTo(9004L);

        verify(keycloakUserSyncClient, never()).fetchUserEffectiveRoles(eq("acme"), eq(null));
    }

    @Test
    void shouldRejectSystemUserHigherTierTargetExternalIdpNonActiveAndCooldown() {
        CallerPrincipal operator = new CallerPrincipal("op-sub", "acme", Set.of("awgment-account-all"), false);

        // Missing target -> 404
        when(userRepository.findById(9999L)).thenReturn(Optional.empty());
        assertThatThrownBy(() -> service.requestPasswordReset(9999L, operator))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.RESOURCE_NOT_FOUND);

        // System target -> 403 ACCESS_DENIED
        UserEntity systemUser = localUser(1L, null, "system", UserStatus.ACTIVE, List.of());
        when(userRepository.findById(1L)).thenReturn(Optional.of(systemUser));
        assertThatThrownBy(() -> service.resendInvite(1L, operator))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.ACCESS_DENIED);

        // Higher-tier target (via live Keycloak composite role) -> 403 ROLE_ESCALATION_FORBIDDEN
        UserEntity adminTarget = localUser(2004L, "sub-admin", "approver", UserStatus.ACTIVE, List.of("awgment-user"));
        when(userRepository.findById(2004L)).thenReturn(Optional.of(adminTarget));
        when(keycloakUserSyncClient.fetchUserEffectiveRoles("acme", "sub-admin"))
                .thenReturn(Set.of("hidden-t1-bundle"));
        assertThatThrownBy(() -> service.requestPasswordReset(2004L, operator))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.ROLE_ESCALATION_FORBIDDEN);

        // EXTERNAL_IDP target -> 400 PASSWORD_MANAGED_BY_EXTERNAL_IDP
        UserEntity externalUser = localUser(2005L, "sub-ext", "ext.user", UserStatus.ACTIVE, List.of("awgment-user"));
        externalUser.setIdentitySource(IdentitySource.EXTERNAL_IDP);
        externalUser.setIdpAlias("entra-acme");
        when(userRepository.findById(2005L)).thenReturn(Optional.of(externalUser));
        when(userRepository.findByIdForUpdate(2005L)).thenReturn(Optional.of(externalUser));
        when(keycloakUserSyncClient.fetchUserEffectiveRoles("acme", "sub-ext")).thenReturn(Set.of("awgment-user"));
        assertThatThrownBy(() -> service.requestPasswordReset(2005L, operator))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.PASSWORD_MANAGED_BY_EXTERNAL_IDP);

        // Non-ACTIVE local target -> 409 INVALID_STATE_TRANSITION
        UserEntity disabledUser = localUser(2006L, "sub-dis", "dis.user", UserStatus.DISABLED, List.of("awgment-user"));
        when(userRepository.findById(2006L)).thenReturn(Optional.of(disabledUser));
        when(userRepository.findByIdForUpdate(2006L)).thenReturn(Optional.of(disabledUser));
        when(keycloakUserSyncClient.fetchUserEffectiveRoles("acme", "sub-dis")).thenReturn(Set.of("awgment-user"));
        assertThatThrownBy(() -> service.resendInvite(2006L, operator))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.INVALID_STATE_TRANSITION);

        // Cooldown violation -> 429 RATE_LIMIT_EXCEEDED with Retry-After in [1..60]
        UserEntity coolingUser = localUser(2007L, "sub-cool", "cool.user", UserStatus.ACTIVE, List.of("awgment-user"));
        coolingUser.setLastActionEmailAt(Instant.now().minusSeconds(12));
        when(userRepository.findById(2007L)).thenReturn(Optional.of(coolingUser));
        when(userRepository.findByIdForUpdate(2007L)).thenReturn(Optional.of(coolingUser));
        when(keycloakUserSyncClient.fetchUserEffectiveRoles("acme", "sub-cool")).thenReturn(Set.of("awgment-user"));
        assertThatThrownBy(() -> service.requestPasswordReset(2007L, operator))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> {
                    ApiException apiEx = (ApiException) ex;
                    assertThat(apiEx.errorCode()).isEqualTo(ApiErrorCode.RATE_LIMIT_EXCEEDED);
                    assertThat(apiEx.retryAfterSeconds()).isBetween(1L, 60L);
                });

        verifyNoInteractions(outboxStore, outboxService);
    }

    @Test
    void shouldHandlePersistenceLockFailuresAndNonBlockingDispatchErrorsCleanly() {
        UserEntity user = localUser(2008L, "sub-lock", "lock.user", UserStatus.ACTIVE, List.of("awgment-user"));
        when(userRepository.findById(2008L)).thenReturn(Optional.of(user));
        when(userRepository.findByIdForUpdate(2008L))
                .thenThrow(new PessimisticLockingFailureException("lock timeout"))
                .thenReturn(Optional.of(user))
                .thenReturn(Optional.empty());
        when(keycloakUserSyncClient.fetchUserEffectiveRoles("acme", "sub-lock")).thenReturn(Set.of("awgment-user"));
        when(userRepository.saveAndFlush(any(UserEntity.class))).thenAnswer(inv -> inv.getArgument(0));
        when(outboxStore.enqueueActionEmail(anyLong(), anyList(), anyInt()))
                .thenThrow(new DataIntegrityViolationException("constraint race"))
                .thenReturn(9008L);

        CallerPrincipal operator = new CallerPrincipal("op-sub", "acme", Set.of("awgment-account-all"), false);

        assertThatThrownBy(() -> service.requestPasswordReset(2008L, operator))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.CONCURRENT_MODIFICATION);

        assertThatThrownBy(() -> service.requestPasswordReset(2008L, operator))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.CONCURRENT_MODIFICATION);

        assertThatThrownBy(() -> service.requestPasswordReset(2008L, operator))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.RESOURCE_NOT_FOUND);

        // Post-commit dispatch failure must NOT fail the 202 response
        UserEntity okUser = localUser(2009L, "sub-ok", "ok.user", UserStatus.ACTIVE, List.of("awgment-user"));
        when(userRepository.findById(2009L)).thenReturn(Optional.of(okUser));
        when(userRepository.findByIdForUpdate(2009L)).thenReturn(Optional.of(okUser));
        when(keycloakUserSyncClient.fetchUserEffectiveRoles("acme", "sub-ok")).thenReturn(Set.of("awgment-user"));
        when(outboxStore.enqueueActionEmail(2009L, List.of("UPDATE_PASSWORD"), 3600)).thenReturn(9009L);
        doThrow(new RuntimeException("executor saturated"))
                .when(outboxService).dispatchPendingBatchAsync("acme", 1);

        ActionEmailResponse response = service.requestPasswordReset(2009L, operator);
        assertThat(response.outboxEventId()).isEqualTo(9009L);

        // Blank keycloakSub, null liveRoles, null/blank/public tenantRealm, and ActionEmailResponse null actions branch
        UserEntity blankSubTarget = localUser(2010L, "   ", "blank.sub", UserStatus.ACTIVE, List.of("awgment-user"));
        when(userRepository.findById(2010L)).thenReturn(Optional.of(blankSubTarget));
        when(userRepository.findByIdForUpdate(2010L)).thenReturn(Optional.of(blankSubTarget));
        when(outboxStore.enqueueActionEmail(2010L, List.of("UPDATE_PASSWORD"), 3600)).thenReturn(9010L);

        CallerPrincipal nullRealmOp = new CallerPrincipal("op-sub", null, Set.of("awgment-account-all"), false);
        CallerPrincipal blankRealmOp = new CallerPrincipal("op-sub", "  ", Set.of("awgment-account-all"), false);
        CallerPrincipal publicRealmOp = new CallerPrincipal("op-sub", "public", Set.of("awgment-account-all"), false);

        assertThat(service.requestPasswordReset(2010L, nullRealmOp).outboxEventId()).isEqualTo(9010L);
        blankSubTarget.setLastActionEmailAt(null);
        blankSubTarget.setKeycloakSub("sub-null-live");
        when(keycloakUserSyncClient.fetchUserEffectiveRoles("  ", "sub-null-live")).thenReturn(null);
        assertThat(service.requestPasswordReset(2010L, blankRealmOp).outboxEventId()).isEqualTo(9010L);
        blankSubTarget.setLastActionEmailAt(null);
        when(keycloakUserSyncClient.fetchUserEffectiveRoles("public", "sub-null-live")).thenReturn(null);
        assertThat(service.requestPasswordReset(2010L, publicRealmOp).outboxEventId()).isEqualTo(9010L);

        // PR-2: Unbound / pending-sync user holding a Tier 1 group via desiredGroups must be protected (403)
        UserEntity unboundTier1Group = localUser(2011L, null, "unbound.t1grp", UserStatus.ACTIVE, List.of("awgment-user"));
        unboundTier1Group.setDesiredGroups(List.of("grp-tier1"));
        when(userRepository.findById(2011L)).thenReturn(Optional.of(unboundTier1Group));
        when(keycloakUserSyncClient.inspectGroupWithAncestors("acme", "grp-tier1"))
                .thenReturn(new com.techsophy.tsf.account.keycloak.KeycloakGroupInspection(
                        "grp-tier1", "sec", "/sec", List.of(), Set.of("awgment-account-admin"), Set.of("awgment-account-admin")));
        when(keycloakUserSyncClient.inspectGroupsWithAncestors("acme", Set.of("grp-tier1")))
                .thenReturn(Map.of("grp-tier1", new com.techsophy.tsf.account.keycloak.KeycloakGroupInspection(
                        "grp-tier1", "sec", "/sec", List.of(), Set.of("awgment-account-admin"), Set.of("awgment-account-admin"))));
        assertThatThrownBy(() -> service.requestPasswordReset(2011L, operator))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.ROLE_ESCALATION_FORBIDDEN);
        assertThatThrownBy(() -> service.resendInvite(2011L, operator))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.ROLE_ESCALATION_FORBIDDEN);

        // PR-6: EXTERNAL_IDP and non-ACTIVE fail fast BEFORE calling Keycloak
        UserEntity extNoKc = localUser(2012L, "sub-ext-fast", "ext.fast", UserStatus.ACTIVE, List.of("awgment-user"));
        extNoKc.setIdentitySource(IdentitySource.EXTERNAL_IDP);
        when(userRepository.findById(2012L)).thenReturn(Optional.of(extNoKc));
        assertThatThrownBy(() -> service.requestPasswordReset(2012L, operator))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.PASSWORD_MANAGED_BY_EXTERNAL_IDP);
        verify(keycloakUserSyncClient, never()).fetchUserEffectiveRoles("acme", "sub-ext-fast");

        UserEntity disNoKc = localUser(2013L, "sub-dis-fast", "dis.fast", UserStatus.DISABLED, List.of("awgment-user"));
        when(userRepository.findById(2013L)).thenReturn(Optional.of(disNoKc));
        assertThatThrownBy(() -> service.resendInvite(2013L, operator))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.INVALID_STATE_TRANSITION);
        verify(keycloakUserSyncClient, never()).fetchUserEffectiveRoles("acme", "sub-dis-fast");

        // PR-6: Concurrent promotion/version drift under findByIdForUpdate -> 409 CONCURRENT_MODIFICATION
        UserEntity snapshotUser = localUser(2014L, "sub-drift", "drift.user", UserStatus.ACTIVE, List.of("awgment-user"));
        snapshotUser.setOptLockVersion(1L);
        UserEntity promotedUser = localUser(2014L, "sub-drift", "drift.user", UserStatus.ACTIVE, List.of("awgment-account-admin"));
        promotedUser.setOptLockVersion(2L);
        when(userRepository.findById(2014L)).thenReturn(Optional.of(snapshotUser));
        when(userRepository.findByIdForUpdate(2014L)).thenReturn(Optional.of(promotedUser));
        when(keycloakUserSyncClient.fetchUserEffectiveRoles("acme", "sub-drift")).thenReturn(Set.of("awgment-user"));
        assertThatThrownBy(() -> service.requestPasswordReset(2014L, operator))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.CONCURRENT_MODIFICATION);

        ActionEmailResponse nullActionsResp = new ActionEmailResponse(
                1L, 2L, null, OutboxStatus.PENDING, 60L, 3600);
        assertThat(nullActionsResp.actions()).isEmpty();
    }

    @DataJpaTest
    @Import({
            IdGeneratorConfig.class,
            OutboxProperties.class,
            OutboxStore.class,
            SecurityAuditService.class,
            ActionEmailPersistenceService.class
    })
    @Transactional(propagation = Propagation.NOT_SUPPORTED)
    @ActiveProfiles("test")
    static class ConcurrentCooldownSerializationTest {

        @Autowired
        private UserRepository h2UserRepository;

        @Autowired
        private KeycloakOutboxRepository outboxRepository;

        @Autowired
        private SecurityAuditLogRepository auditLogRepository;

        @Autowired
        private IdGeneratorImpl idGenerator;

        @Autowired
        private ActionEmailPersistenceService h2PersistenceService;

        @Test
        void concurrentRequestsShouldSerializeViaForUpdateAllowingExactlyOneActionEmailWithinCooldown()
                throws Exception {
            outboxRepository.deleteAll();
            auditLogRepository.deleteAll();
            h2UserRepository.deleteAll();

            long userId = idGenerator.nextId().longValue();
            UserEntity user = new UserEntity();
            user.setId(userId);
            user.setKeycloakSub("sub-concurrent");
            user.setUserName("concurrent.user");
            user.setEmailId("concurrent" + "@" + "acme.invalid");
            user.setFirstName("Concurrent");
            user.setLastName("User");
            user.setLocale("en");
            user.setIdentitySource(IdentitySource.KEYCLOAK_LOCAL);
            user.setProvisioningMode(ProvisioningMode.DIRECT_OPERATOR);
            user.setStatus(UserStatus.ACTIVE);
            user.setSyncVersion(1L);
            user.setSyncedVersion(1L);
            user.setSyncStatus(SyncStatus.SYNCED);
            h2UserRepository.saveAndFlush(user);

            int threads = 4;
            ExecutorService pool = Executors.newFixedThreadPool(threads);
            CountDownLatch ready = new CountDownLatch(threads);
            CountDownLatch start = new CountDownLatch(1);
            try {
                List<Future<Object>> futures = new ArrayList<>();
                for (int i = 0; i < threads; i++) {
                    final String actor = "caller-" + i;
                    futures.add(pool.submit((Callable<Object>) () -> {
                        ready.countDown();
                        assertThat(start.await(5, TimeUnit.SECONDS)).isTrue();
                        try {
                            return h2PersistenceService.queueActionEmailTx(
                                    userId, List.of("UPDATE_PASSWORD"), actor, "CHANGE_PASSWORD");
                        } catch (ApiException ex) {
                            return ex;
                        }
                    }));
                }
                assertThat(ready.await(5, TimeUnit.SECONDS)).isTrue();
                start.countDown();

                int successCount = 0;
                int rateLimitedCount = 0;
                for (Future<Object> f : futures) {
                    Object outcome = f.get(10, TimeUnit.SECONDS);
                    if (outcome instanceof ActionEmailResponse resp) {
                        successCount++;
                        assertThat(resp.userId()).isEqualTo(userId);
                    } else if (outcome instanceof ApiException ex) {
                        assertThat(ex.errorCode()).isEqualTo(ApiErrorCode.RATE_LIMIT_EXCEEDED);
                        assertThat(ex.retryAfterSeconds()).isBetween(1L, 60L);
                        rateLimitedCount++;
                    } else {
                        throw new AssertionError("Unexpected concurrent outcome: " + outcome);
                    }
                }
                assertThat(successCount).isEqualTo(1);
                assertThat(rateLimitedCount).isEqualTo(threads - 1);
                assertThat(outboxRepository.findAll()).hasSize(1);
            } finally {
                pool.shutdownNow();
                outboxRepository.deleteAll();
                auditLogRepository.deleteAll();
                h2UserRepository.deleteAll();
            }
        }
    }

    private static UserEntity localUser(
            Long id, String sub, String userName, UserStatus status, List<String> roles) {
        UserEntity user = new UserEntity();
        user.setId(id);
        user.setKeycloakSub(sub);
        user.setUserName(userName);
        user.setEmailId(userName + "@" + "acme.invalid");
        user.setFirstName("First");
        user.setLastName("Last");
        user.setLocale("en");
        user.setIdentitySource(IdentitySource.KEYCLOAK_LOCAL);
        user.setProvisioningMode(ProvisioningMode.DIRECT_OPERATOR);
        user.setStatus(status);
        user.setDesiredRoles(roles);
        user.setSyncVersion(1L);
        user.setSyncedVersion(1L);
        user.setSyncStatus(SyncStatus.SYNCED);
        return user;
    }
}
