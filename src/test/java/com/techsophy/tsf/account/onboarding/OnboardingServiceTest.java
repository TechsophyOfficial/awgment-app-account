package com.techsophy.tsf.account.onboarding;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.techsophy.idgenerator.IdGeneratorImpl;
import com.techsophy.tsf.account.audit.AuditOutcome;
import com.techsophy.tsf.account.audit.SecurityAuditService;
import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import com.techsophy.tsf.account.error.GlobalExceptionHandler;
import com.techsophy.tsf.account.idp.DomainAllowlistEntity;
import com.techsophy.tsf.account.idp.DomainAllowlistRepository;
import com.techsophy.tsf.account.idp.IdpVerificationResult;
import com.techsophy.tsf.account.idp.TrustedIdpEntity;
import com.techsophy.tsf.account.idp.TrustedIdpEvaluator;
import com.techsophy.tsf.account.idp.TrustedIdpRepository;
import com.techsophy.tsf.account.keycloak.KeycloakUserSyncClient;
import com.techsophy.tsf.account.keycloak.ReconcileResult;
import com.techsophy.tsf.account.keycloak.UserReconcilePayload;
import com.techsophy.tsf.account.multitenancy.TenantContext;
import com.techsophy.tsf.account.onboarding.dto.OnboardingSessionResponse;
import com.techsophy.tsf.account.outbox.CasCompletionResult;
import com.techsophy.tsf.account.outbox.ClaimedOutboxJob;
import com.techsophy.tsf.account.outbox.CoalescedOutboxWorker;
import com.techsophy.tsf.account.outbox.KeycloakOutboxEventEntity;
import com.techsophy.tsf.account.outbox.OutboxAggregateType;
import com.techsophy.tsf.account.outbox.OutboxJobType;
import com.techsophy.tsf.account.outbox.OutboxProperties;
import com.techsophy.tsf.account.outbox.OutboxService;
import com.techsophy.tsf.account.outbox.OutboxStatus;
import com.techsophy.tsf.account.outbox.OutboxStore;
import com.techsophy.tsf.account.security.AwgmentSecurityProperties;
import com.techsophy.tsf.account.security.ServiceAccountPrincipalDetector;
import com.techsophy.tsf.account.user.IdentitySource;
import com.techsophy.tsf.account.user.ProvisioningMode;
import com.techsophy.tsf.account.user.SyncStatus;
import com.techsophy.tsf.account.user.UserEntity;
import com.techsophy.tsf.account.user.UserRepository;
import com.techsophy.tsf.account.user.UserStatus;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.mockito.InOrder;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.dao.OptimisticLockingFailureException;
import org.springframework.http.MediaType;
import org.springframework.http.ProblemDetail;
import org.springframework.http.converter.json.MappingJackson2HttpMessageConverter;
import org.springframework.http.converter.json.ProblemDetailJacksonMixin;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.security.web.method.annotation.AuthenticationPrincipalArgumentResolver;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.math.BigInteger;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyMap;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class OnboardingServiceTest {

    private UserRepository userRepository;
    private TrustedIdpRepository trustedIdpRepository;
    private DomainAllowlistRepository domainAllowlistRepository;
    private OutboxService outboxService;
    private SecurityAuditService securityAuditService;
    private KeycloakUserSyncClient keycloakUserSyncClient;
    private IdGeneratorImpl idGenerator;
    private TrustedIdpEvaluator trustedIdpEvaluator;
    private ServiceAccountPrincipalDetector serviceAccountDetector;
    private OnboardingPersistenceService persistenceService;
    private OnboardingService onboardingService;

    @BeforeEach
    void setUp() {
        SecurityContextHolder.clearContext();
        TenantContext.clear();
        userRepository = mock(UserRepository.class);
        trustedIdpRepository = mock(TrustedIdpRepository.class);
        domainAllowlistRepository = mock(DomainAllowlistRepository.class);
        outboxService = mock(OutboxService.class);
        securityAuditService = mock(SecurityAuditService.class);
        keycloakUserSyncClient = mock(KeycloakUserSyncClient.class);
        idGenerator = mock(IdGeneratorImpl.class);
        when(idGenerator.nextId()).thenReturn(BigInteger.valueOf(3001L), BigInteger.valueOf(3002L), BigInteger.valueOf(3003L));

        AwgmentSecurityProperties secProps = new AwgmentSecurityProperties();
        secProps.setKeycloakBaseUrl("http://localhost:8080");
        secProps.setPlatformRealm("platform");
        secProps.setServiceAccountClients(List.of("awgment-service-client"));

        trustedIdpEvaluator = new TrustedIdpEvaluator(trustedIdpRepository);
        serviceAccountDetector = new ServiceAccountPrincipalDetector(secProps);
        persistenceService = new OnboardingPersistenceService(
                userRepository,
                outboxService,
                securityAuditService,
                idGenerator
        );
        onboardingService = new OnboardingService(
                userRepository,
                domainAllowlistRepository,
                trustedIdpEvaluator,
                serviceAccountDetector,
                persistenceService,
                outboxService,
                new com.techsophy.tsf.account.outbox.SingleUserReconcileCoordinator(
                        outboxService, keycloakUserSyncClient, userRepository)
        );
    }

    @AfterEach
    void tearDown() {
        SecurityContextHolder.clearContext();
        TenantContext.clear();
    }

    @Test
    void outboxServiceShouldDelegateCompleteAndRetryUserReconcileWithCasToOutboxStore() {
        OutboxStore store = mock(OutboxStore.class);
        CoalescedOutboxWorker worker = mock(CoalescedOutboxWorker.class);
        OutboxProperties props = new OutboxProperties();
        OutboxService realOutboxService = new OutboxService(store, worker, props, null);

        UUID lease = UUID.randomUUID();
        CasCompletionResult expectedCas = new CasCompletionResult(true, false);
        when(store.completeReconcileWithCas(
                55L, lease, 701L, OutboxAggregateType.USER, 3L, "kc-sub-701", false, false))
                .thenReturn(expectedCas);
        when(store.markRetryOrFailedWithCas(
                55L, lease, 701L, OutboxAggregateType.USER, OutboxJobType.RECONCILE_USER, "KC timeout", true))
                .thenReturn(true);

        CasCompletionResult actualCas = realOutboxService.completeUserReconcileWithCas(
                55L, lease, 701L, 3L, "kc-sub-701", false, false);
        boolean retried = realOutboxService.markUserReconcileRetryWithCas(
                55L, lease, 701L, "KC timeout", true);

        assertThat(actualCas).isEqualTo(expectedCas);
        assertThat(retried).isTrue();
        verify(store).completeReconcileWithCas(
                55L, lease, 701L, OutboxAggregateType.USER, 3L, "kc-sub-701", false, false);
        verify(store).markRetryOrFailedWithCas(
                55L, lease, 701L, OutboxAggregateType.USER, OutboxJobType.RECONCILE_USER, "KC timeout", true);
    }

    @Test
    void shouldRejectVerifiedServiceAccountNullJwtMissingSubAndInvalidEmails() {
        Jwt svcJwt = jwtBuilder("svc-sub", null, "svc")
                .claim("client_id", "awgment-service-client")
                .claim("azp", "awgment-service-client")
                .build();
        assertThatThrownBy(() -> onboardingService.bootstrapSession(svcJwt, "acme"))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> assertThat(((ApiException) ex).errorCode()).isEqualTo(ApiErrorCode.VALIDATION_FAILED));

        assertThatThrownBy(() -> onboardingService.bootstrapSession(null, "acme"))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> assertThat(((ApiException) ex).errorCode()).isEqualTo(ApiErrorCode.INVALID_TOKEN));

        Jwt blankSub = jwtBuilder("   ", "alice" + "@" + "acme.invalid", "alice").build();
        assertThatThrownBy(() -> onboardingService.bootstrapSession(blankSub, "acme"))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> assertThat(((ApiException) ex).errorCode()).isEqualTo(ApiErrorCode.INVALID_TOKEN));

        Jwt oversizedSub = jwtBuilder("s".repeat(65), "alice" + "@" + "acme.invalid", "alice").build();
        assertThatThrownBy(() -> onboardingService.bootstrapSession(oversizedSub, "acme"))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> assertThat(((ApiException) ex).errorCode()).isEqualTo(ApiErrorCode.VALIDATION_FAILED));

        for (String badEmail : new String[]{null, "   ", "not-an-email", "alice" + "@" + "localhost",
                "a" + "@" + "b..invalid", "x".repeat(250) + "@" + "acme.invalid", "bad space" + "@" + "acme.invalid"}) {
            Jwt badEmailJwt = jwtBuilder("sub-1", badEmail, "alice").build();
            assertThatThrownBy(() -> onboardingService.bootstrapSession(badEmailJwt, "acme"))
                    .isInstanceOf(ApiException.class)
                    .satisfies(ex -> assertThat(((ApiException) ex).errorCode()).isEqualTo(ApiErrorCode.VALIDATION_FAILED));
        }
        verifyNoInteractions(userRepository, outboxService, keycloakUserSyncClient);
    }

    @Test
    void pathA_returningUserShouldRefreshExternalClaimsInCanonicalOrderWithoutOverwritingLocaleOrConflictingEmail() {
        String oldEmail = "old.alice" + "@" + "acme.invalid";
        String newEmail = "new.alice" + "@" + "acme.invalid";
        String conflictingEmail = "taken" + "@" + "acme.invalid";

        TrustedIdpEntity entra = trustedIdp("entra-acme", "tid-1", true);
        when(trustedIdpRepository.findByIdpAlias("entra-acme")).thenReturn(Optional.of(entra));

        UserEntity returning = activeUser(501L, "sub-ext-1", "alice", oldEmail,
                IdentitySource.EXTERNAL_IDP, "entra-acme", SyncStatus.SYNCED);
        returning.setFirstName("OldFirst");
        returning.setLastName("OldLast");
        returning.setDepartment("OldDept");
        returning.setLocale("fr");
        returning.setSyncVersion(2L);
        returning.setSyncedVersion(2L);

        when(userRepository.findByKeycloakSub("sub-ext-1")).thenReturn(Optional.of(returning));
        when(userRepository.findById(501L)).thenReturn(Optional.of(returning));
        when(userRepository.existsActiveOrDisabledByEmailAndIdNot(newEmail, 501L)).thenReturn(false);
        when(userRepository.saveAndFlush(any(UserEntity.class))).thenAnswer(inv -> {
            UserEntity u = inv.getArgument(0);
            u.setSyncStatus(SyncStatus.SYNCED);
            return u;
        });

        UUID lease = UUID.randomUUID();
        KeycloakOutboxEventEntity job = outboxEvent(901L, 501L, 3L, lease);
        when(outboxService.claimUserReconcileLease(501L)).thenReturn(Optional.of(new ClaimedOutboxJob(job, false)));
        when(keycloakUserSyncClient.reconcileUser(eq("acme"), any(UserReconcilePayload.class)))
                .thenReturn(new ReconcileResult("sub-ext-1", false));
        when(outboxService.completeUserReconcileWithCas(901L, lease, 501L, 3L, "sub-ext-1", false, false))
                .thenReturn(new CasCompletionResult(true, false));

        Jwt jwt = jwtBuilder("sub-ext-1", newEmail, "alice")
                .claim("email_verified", true)
                .claim("identity_provider", "entra-acme")
                .claim("idp_tenant_id", "tid-1")
                .claim("given_name", "NewFirst")
                .claim("family_name", "NewLast")
                .claim("department", "Engineering")
                .claim("locale", "en")
                .claim("awgment_status", "PENDING_APPROVAL")
                .build();

        OnboardingService.OnboardingOutcome outcome = onboardingService.bootstrapSession(jwt, "acme");

        assertThat(outcome.synced()).isTrue();
        assertThat(outcome.response().userId()).isEqualTo(501L);
        assertThat(outcome.response().status()).isEqualTo(UserStatus.ACTIVE);
        assertThat(outcome.response().syncStatus()).isEqualTo(SyncStatus.SYNCED);
        assertThat(outcome.response().tokenRefreshRequired()).isTrue();
        assertThat(outcome.response().retryAfterSeconds()).isNull();

        assertThat(returning.getEmailId()).isEqualTo(newEmail);
        assertThat(returning.getFirstName()).isEqualTo("NewFirst");
        assertThat(returning.getLastName()).isEqualTo("NewLast");
        assertThat(returning.getDepartment()).isEqualTo("Engineering");
        assertThat(returning.getLocale()).isEqualTo("fr");
        assertThat(returning.getSyncVersion()).isEqualTo(3L);

        InOrder order = inOrder(outboxService, userRepository, securityAuditService);
        order.verify(outboxService).enqueueUserReconcile(501L, 3L);
        order.verify(userRepository).saveAndFlush(returning);
        order.verify(securityAuditService).record(
                eq("ONBOARDING_CLAIMS_REFRESHED"), eq("USER"), eq("501"),
                eq(AuditOutcome.SUCCESS), eq("sub-ext-1"), eq(501L), anyMap());

        // Email collision on claim refresh must NOT throw and must keep existing emailId
        when(userRepository.existsActiveOrDisabledByEmailAndIdNot(conflictingEmail, 501L)).thenReturn(true);
        Jwt conflictEmailJwt = jwtBuilder("sub-ext-1", conflictingEmail, "alice")
                .claim("email_verified", true)
                .claim("identity_provider", "entra-acme")
                .claim("idp_tenant_id", "tid-1")
                .claim("given_name", "NewFirst")
                .claim("family_name", "NewLast")
                .claim("department", "Engineering")
                .claim("awgment_status", "ACTIVE")
                .build();
        OnboardingService.OnboardingOutcome noChangeOutcome = onboardingService.bootstrapSession(conflictEmailJwt, "acme");
        assertThat(noChangeOutcome.synced()).isTrue();
        assertThat(noChangeOutcome.response().tokenRefreshRequired()).isFalse();
        assertThat(returning.getEmailId()).isEqualTo(newEmail);
    }

    @Test
    void pathA_returningUserShouldEnforceIdpAdmissionAndTerminalStatuses() {
        TrustedIdpEntity disabledIdp = trustedIdp("entra-acme", "tid-1", false);
        when(trustedIdpRepository.findByIdpAlias("entra-acme")).thenReturn(Optional.of(disabledIdp));

        UserEntity extActive = activeUser(502L, "sub-ext-2", "bob", "bob" + "@" + "acme.invalid",
                IdentitySource.EXTERNAL_IDP, "entra-acme", SyncStatus.SYNCED);
        when(userRepository.findByKeycloakSub("sub-ext-2")).thenReturn(Optional.of(extActive));

        Jwt extJwt = jwtBuilder("sub-ext-2", "bob" + "@" + "acme.invalid", "bob")
                .claim("email_verified", true)
                .claim("identity_provider", "entra-acme")
                .claim("idp_tenant_id", "tid-1")
                .build();
        assertThatThrownBy(() -> onboardingService.bootstrapSession(extJwt, "acme"))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> assertThat(((ApiException) ex).errorCode()).isEqualTo(ApiErrorCode.IDP_TRUST_REVOKED));

        UserEntity localActive = activeUser(503L, "sub-loc-1", "carol", "carol" + "@" + "acme.invalid",
                IdentitySource.KEYCLOAK_LOCAL, null, SyncStatus.SYNCED);
        when(userRepository.findByKeycloakSub("sub-loc-1")).thenReturn(Optional.of(localActive));
        Jwt switchToExtJwt = jwtBuilder("sub-loc-1", "carol" + "@" + "acme.invalid", "carol")
                .claim("identity_provider", "entra-acme")
                .build();
        assertThatThrownBy(() -> onboardingService.bootstrapSession(switchToExtJwt, "acme"))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> assertThat(((ApiException) ex).errorCode()).isEqualTo(ApiErrorCode.IDENTITY_SOURCE_MISMATCH));

        UserEntity pending = activeUser(504L, "sub-pend", "pend", "pend" + "@" + "acme.invalid",
                IdentitySource.KEYCLOAK_LOCAL, null, SyncStatus.PENDING_SYNC);
        pending.setStatus(UserStatus.PENDING_APPROVAL);
        when(userRepository.findByKeycloakSub("sub-pend")).thenReturn(Optional.of(pending));
        Jwt pendJwt = jwtBuilder("sub-pend", "pend" + "@" + "acme.invalid", "pend").build();
        assertThatThrownBy(() -> onboardingService.bootstrapSession(pendJwt, "acme"))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> assertThat(((ApiException) ex).errorCode()).isEqualTo(ApiErrorCode.ACCESS_PENDING_APPROVAL));
        verify(outboxService).dispatchPendingBatchAsync("acme", 3);

        UserEntity rejected = activeUser(505L, "sub-rej", "rej", "rej" + "@" + "acme.invalid",
                IdentitySource.KEYCLOAK_LOCAL, null, SyncStatus.SYNCED);
        rejected.setStatus(UserStatus.REJECTED);
        when(userRepository.findByKeycloakSub("sub-rej")).thenReturn(Optional.of(rejected));
        assertThatThrownBy(() -> onboardingService.bootstrapSession(
                jwtBuilder("sub-rej", "rej" + "@" + "acme.invalid", "rej").build(), "acme"))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> assertThat(((ApiException) ex).errorCode()).isEqualTo(ApiErrorCode.ACCESS_REJECTED));

        UserEntity disabled = activeUser(506L, "sub-dis", "dis", "dis" + "@" + "acme.invalid",
                IdentitySource.KEYCLOAK_LOCAL, null, SyncStatus.SYNCED);
        disabled.setStatus(UserStatus.DISABLED);
        when(userRepository.findByKeycloakSub("sub-dis")).thenReturn(Optional.of(disabled));
        assertThatThrownBy(() -> onboardingService.bootstrapSession(
                jwtBuilder("sub-dis", "dis" + "@" + "acme.invalid", "dis").build(), "acme"))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> assertThat(((ApiException) ex).errorCode()).isEqualTo(ApiErrorCode.ACCESS_DISABLED));
    }

    @Test
    void pathB_shouldBindPreStagedExternalUserAndConvergeSynchronouslyOrRecoverOnRace() {
        String empEmail = "employee" + "@" + "acme.invalid";
        when(trustedIdpRepository.findByIdpAlias("entra-acme"))
                .thenReturn(Optional.of(trustedIdp("entra-acme", "tid-1", true)));

        UserEntity preStaged = activeUser(601L, null, "employee", empEmail,
                IdentitySource.EXTERNAL_IDP, "entra-acme", SyncStatus.PENDING_SYNC);
        preStaged.setDesiredRoles(List.of("editor"));

        when(userRepository.findByKeycloakSub("sub-emp-1"))
                .thenReturn(Optional.empty())
                .thenReturn(Optional.of(preStaged));
        when(userRepository.findPreStagedExternalUser(empEmail, "entra-acme"))
                .thenReturn(Optional.of(preStaged));
        when(userRepository.saveAndFlush(any(UserEntity.class))).thenAnswer(inv -> inv.getArgument(0));
        when(userRepository.findById(601L)).thenAnswer(inv -> {
            preStaged.setSyncStatus(SyncStatus.SYNCED);
            return Optional.of(preStaged);
        });

        UUID lease = UUID.randomUUID();
        when(outboxService.claimUserReconcileLease(601L))
                .thenReturn(Optional.of(new ClaimedOutboxJob(outboxEvent(902L, 601L, 2L, lease), false)));
        when(keycloakUserSyncClient.reconcileUser(eq("acme"), any(UserReconcilePayload.class)))
                .thenReturn(new ReconcileResult("sub-emp-1", false));
        when(outboxService.completeUserReconcileWithCas(902L, lease, 601L, 2L, "sub-emp-1", false, false))
                .thenReturn(new CasCompletionResult(true, false));

        Jwt jwt = jwtBuilder("sub-emp-1", "Employee" + "@" + "Acme.Invalid", "employee")
                .claim("email_verified", true)
                .claim("identity_provider", "entra-acme")
                .claim("idp_tenant_id", "tid-1")
                .claim("given_name", "Emp")
                .claim("family_name", "One")
                .claim("department", "Finance")
                .build();

        OnboardingService.OnboardingOutcome outcome = onboardingService.bootstrapSession(jwt, "acme");
        assertThat(outcome.synced()).isTrue();
        assertThat(outcome.response().userId()).isEqualTo(601L);
        assertThat(outcome.response().tokenRefreshRequired()).isTrue();
        assertThat(preStaged.getKeycloakSub()).isEqualTo("sub-emp-1");
        assertThat(preStaged.isEmailVerifiedAtStaging()).isTrue();
        assertThat(preStaged.isIdpVerifiedAtStaging()).isTrue();
        assertThat(preStaged.getDesiredRoles()).containsExactly("editor");

        InOrder order = inOrder(outboxService, userRepository, securityAuditService);
        order.verify(outboxService).enqueueUserReconcile(601L, 2L);
        order.verify(userRepository).saveAndFlush(preStaged);
        order.verify(securityAuditService).record(
                eq("ONBOARDING_PRESTAGED_BOUND"), eq("USER"), eq("601"),
                eq(AuditOutcome.SUCCESS), eq("sub-emp-1"), eq(601L), anyMap());

        // Optimistic lock race during pre-staged bind recovers cleanly via findByKeycloakSub
        UserEntity boundByWinner = activeUser(601L, "sub-race-bind", "emp2", empEmail,
                IdentitySource.EXTERNAL_IDP, "entra-acme", SyncStatus.SYNCED);
        when(userRepository.findByKeycloakSub("sub-race-bind"))
                .thenReturn(Optional.empty())
                .thenReturn(Optional.of(boundByWinner));
        UserEntity stalePreStaged = activeUser(601L, null, "emp2", empEmail,
                IdentitySource.EXTERNAL_IDP, "entra-acme", SyncStatus.PENDING_SYNC);
        when(userRepository.findPreStagedExternalUser(empEmail, "entra-acme"))
                .thenReturn(Optional.of(stalePreStaged));
        when(userRepository.saveAndFlush(stalePreStaged)).thenThrow(new OptimisticLockingFailureException("race"));

        Jwt raceJwt = jwtBuilder("sub-race-bind", empEmail, "emp2")
                .claim("email_verified", true)
                .claim("identity_provider", "entra-acme")
                .claim("idp_tenant_id", "tid-1")
                .claim("awgment_status", "ACTIVE")
                .build();
        OnboardingService.OnboardingOutcome raceOutcome = onboardingService.bootstrapSession(raceJwt, "acme");
        assertThat(raceOutcome.synced()).isTrue();
        assertThat(raceOutcome.response().tokenRefreshRequired()).isFalse();
    }

    @Test
    void pathC_autoApprovedDomainShouldProvisionActiveUserReturn202WhenKcDelayedAndRejectEmailCollision() {
        String email = "auto.user" + "@" + "acme.invalid";
        when(trustedIdpRepository.findByIdpAlias("entra-acme"))
                .thenReturn(Optional.of(trustedIdp("entra-acme", "tid-1", true)));
        when(userRepository.findPreStagedExternalUser(email, "entra-acme")).thenReturn(Optional.empty());

        DomainAllowlistEntity allowlist = new DomainAllowlistEntity();
        allowlist.setId(801L);
        allowlist.setDomainName("acme.invalid");
        allowlist.setIdpAlias("entra-acme");
        allowlist.setAutoApprove(true);
        allowlist.setDefaultRoles(List.of("awgment-user", "viewer"));
        when(domainAllowlistRepository.findByDomainNameAndIdpAlias("acme.invalid", "entra-acme"))
                .thenReturn(Optional.of(allowlist));

        // 1. Collision check rejects existing active/disabled owner -> 409 EMAIL_ALREADY_CLAIMED
        when(userRepository.findByKeycloakSub("sub-auto-1")).thenReturn(Optional.empty());
        when(userRepository.existsActiveOrDisabledByEmail(email)).thenReturn(true);
        Jwt jwt = jwtBuilder("sub-auto-1", email, "service-account-spoofed")
                .claim("email_verified", true)
                .claim("identity_provider", "entra-acme")
                .claim("idp_tenant_id", "tid-1")
                .build();
        assertThatThrownBy(() -> onboardingService.bootstrapSession(jwt, "acme"))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> assertThat(((ApiException) ex).errorCode()).isEqualTo(ApiErrorCode.EMAIL_ALREADY_CLAIMED));

        // 2. Collision-free + safe username derivation (never service-account*) + KC transient delay -> 202 PENDING_SYNC
        when(userRepository.existsActiveOrDisabledByEmail(email)).thenReturn(false);
        when(userRepository.existsByUserNameIgnoreCase("auto.user")).thenReturn(true);
        when(userRepository.existsByUserNameIgnoreCase("auto.user-2")).thenReturn(false);
        when(userRepository.saveAndFlush(any(UserEntity.class))).thenAnswer(inv -> inv.getArgument(0));
        when(userRepository.findById(3001L)).thenAnswer(inv -> Optional.of(
                activeUser(3001L, "sub-auto-1", "auto.user-2", email,
                        IdentitySource.EXTERNAL_IDP, "entra-acme", SyncStatus.PENDING_SYNC)));

        UUID lease = UUID.randomUUID();
        when(outboxService.claimUserReconcileLease(3001L))
                .thenReturn(Optional.of(new ClaimedOutboxJob(outboxEvent(903L, 3001L, 1L, lease), false)));
        when(keycloakUserSyncClient.reconcileUser(eq("acme"), any(UserReconcilePayload.class)))
                .thenThrow(new ApiException(ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR, "KC timeout"));

        OnboardingService.OnboardingOutcome delayedOutcome = onboardingService.bootstrapSession(jwt, "acme");
        assertThat(delayedOutcome.synced()).isFalse();
        assertThat(delayedOutcome.response().userId()).isEqualTo(3001L);
        assertThat(delayedOutcome.response().status()).isEqualTo(UserStatus.ACTIVE);
        assertThat(delayedOutcome.response().syncStatus()).isEqualTo(SyncStatus.PENDING_SYNC);
        assertThat(delayedOutcome.response().tokenRefreshRequired()).isFalse();
        assertThat(delayedOutcome.response().retryAfterSeconds()).isEqualTo(5);

        ArgumentCaptor<UserEntity> savedCaptor = ArgumentCaptor.forClass(UserEntity.class);
        verify(userRepository).saveAndFlush(savedCaptor.capture());
        UserEntity created = savedCaptor.getValue();
        assertThat(created.getUserName()).isEqualTo("auto.user-2");
        assertThat(created.getProvisioningMode()).isEqualTo(ProvisioningMode.JIT_AUTO_APPROVED);
        assertThat(created.getDesiredRoles()).containsExactly("awgment-user", "viewer");
        assertThat(created.getDesiredGroups()).isNull();

        verify(outboxService).enqueueUserReconcile(3001L, 1L);
        verify(outboxService).markUserReconcileRetryWithCas(903L, lease, 3001L, "KC timeout", false);
        verify(securityAuditService).record(
                eq("ONBOARDING_AUTO_APPROVED"), eq("USER"), eq("3001"),
                eq(AuditOutcome.SUCCESS), eq("sub-auto-1"), eq(3001L), anyMap());
    }

    @Test
    void pathC_unverifiedOrLocalOrNonAutoApproveUsersMustBeStagedPendingApprovalAndControllerReturnsExactHttpCodes() throws Exception {
        String localEmail = "system" + "@" + "acme.invalid";
        when(userRepository.findByKeycloakSub("sub-local-new")).thenReturn(Optional.empty());
        when(userRepository.existsByUserNameIgnoreCase("usr.system")).thenReturn(false);
        when(userRepository.saveAndFlush(any(UserEntity.class))).thenAnswer(inv -> inv.getArgument(0));

        Jwt localJwt = jwtBuilder("sub-local-new", localEmail, "system")
                .claim("email_verified", false)
                .claim("given_name", "Local")
                .claim("family_name", "Signup")
                .build();

        assertThatThrownBy(() -> onboardingService.bootstrapSession(localJwt, "acme"))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> assertThat(((ApiException) ex).errorCode()).isEqualTo(ApiErrorCode.ACCESS_PENDING_APPROVAL));

        ArgumentCaptor<UserEntity> pendingCaptor = ArgumentCaptor.forClass(UserEntity.class);
        verify(userRepository).saveAndFlush(pendingCaptor.capture());
        UserEntity staged = pendingCaptor.getValue();
        assertThat(staged.getUserName()).isEqualTo("usr.system");
        assertThat(staged.getStatus()).isEqualTo(UserStatus.PENDING_APPROVAL);
        assertThat(staged.getProvisioningMode()).isEqualTo(ProvisioningMode.JIT_PENDING);
        assertThat(staged.getIdentitySource()).isEqualTo(IdentitySource.KEYCLOAK_LOCAL);
        assertThat(staged.isEmailVerifiedAtStaging()).isFalse();
        assertThat(staged.isIdpVerifiedAtStaging()).isFalse();
        assertThat(staged.getDesiredRoles()).isNull();
        verify(outboxService).enqueueUserReconcile(3001L, 1L);
        verify(outboxService).dispatchPendingBatchAsync("acme", 3);

        // Concurrent double-submit on first-time staging recovers existing PENDING_APPROVAL cleanly
        when(userRepository.findByKeycloakSub("sub-dup"))
                .thenReturn(Optional.empty())
                .thenReturn(Optional.of(staged));
        when(userRepository.saveAndFlush(any(UserEntity.class)))
                .thenThrow(new DataIntegrityViolationException("uq_tp_user_keycloak_sub"));
        Jwt dupJwt = jwtBuilder("sub-dup", "dup" + "@" + "acme.invalid", "dup").build();
        assertThatThrownBy(() -> onboardingService.bootstrapSession(dupJwt, "acme"))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> assertThat(((ApiException) ex).errorCode()).isEqualTo(ApiErrorCode.ACCESS_PENDING_APPROVAL));

        // Standalone controller HTTP contract checks (200 vs 202 vs 401)
        OnboardingService mockSvc = mock(OnboardingService.class);
        AwgmentSecurityProperties secProps = new AwgmentSecurityProperties();
        secProps.setKeycloakBaseUrl("http://localhost:8080");
        OnboardingController controller = new OnboardingController(
                mockSvc, new com.techsophy.tsf.account.security.CallerPrincipalResolver(serviceAccountDetector, new com.techsophy.tsf.account.security.DelegatedActorDetector(secProps), secProps));
        ObjectMapper problemMapper = new ObjectMapper()
                .addMixIn(ProblemDetail.class, ProblemDetailJacksonMixin.class);
        MockMvc mockMvc = MockMvcBuilders.standaloneSetup(controller)
                .setControllerAdvice(new GlobalExceptionHandler())
                .setMessageConverters(new MappingJackson2HttpMessageConverter(problemMapper))
                .setCustomArgumentResolvers(new AuthenticationPrincipalArgumentResolver())
                .build();

        Jwt ctrlJwt = jwtBuilder("sub-ctrl", "ctrl" + "@" + "acme.invalid", "ctrl")
                .issuer("http://localhost:8080/realms/acme")
                .build();
        SecurityContextHolder.getContext().setAuthentication(new JwtAuthenticationToken(ctrlJwt));
        when(mockSvc.bootstrapSession(ctrlJwt, "acme")).thenReturn(new OnboardingService.OnboardingOutcome(
                true, new OnboardingSessionResponse(77L, UserStatus.ACTIVE, SyncStatus.SYNCED, true, null)));
        mockMvc.perform(post("/accounts/v2/onboarding/session"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.userId").value(77L))
                .andExpect(jsonPath("$.status").value("ACTIVE"))
                .andExpect(jsonPath("$.syncStatus").value("SYNCED"))
                .andExpect(jsonPath("$.tokenRefreshRequired").value(true))
                .andExpect(jsonPath("$.retryAfterSeconds").doesNotExist());

        when(mockSvc.bootstrapSession(ctrlJwt, "acme")).thenReturn(new OnboardingService.OnboardingOutcome(
                false, new OnboardingSessionResponse(77L, UserStatus.ACTIVE, SyncStatus.PENDING_SYNC, false, 5)));
        mockMvc.perform(post("/accounts/v2/onboarding/session"))
                .andExpect(status().isAccepted())
                .andExpect(jsonPath("$.syncStatus").value("PENDING_SYNC"))
                .andExpect(jsonPath("$.retryAfterSeconds").value(5));

        SecurityContextHolder.clearContext();
        mockMvc.perform(post("/accounts/v2/onboarding/session").contentType(MediaType.APPLICATION_JSON))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.errorCode").value("INVALID_TOKEN"));
    }

    @Test
    void shouldCoverAdditionalBranchEdgesControllerFallbacksAndErrorRecovery() throws Exception {
        // 1. Additional email, locale, truncation, and username derivation branches
        for (String badEmail : new String[]{
                "user" + "@" + ".acme.invalid",
                "user" + "@" + "acme.invalid.",
                "user" + "@" + "acme..invalid",
                "user\u0001" + "@" + "acme.invalid"
        }) {
            Jwt badJwt = jwtBuilder("sub-bad-email", badEmail, "user").build();
            assertThatThrownBy(() -> onboardingService.bootstrapSession(badJwt, "acme"))
                    .isInstanceOf(ApiException.class)
                    .satisfies(ex -> assertThat(((ApiException) ex).errorCode()).isEqualTo(ApiErrorCode.VALIDATION_FAILED));
        }

        // Long base username > 80 chars, short/blank email local part fallback, invalid locale fallback, long names truncated
        when(userRepository.findByKeycloakSub("sub-long")).thenReturn(Optional.empty());
        when(userRepository.existsByUserNameIgnoreCase(anyString())).thenReturn(false);
        when(userRepository.saveAndFlush(any(UserEntity.class))).thenAnswer(inv -> inv.getArgument(0));
        String longLocal = "u".repeat(90);
        Jwt longJwt = jwtBuilder("sub-long", longLocal + "@" + "acme.invalid", "  ")
                .claim("given_name", "G".repeat(120))
                .claim("family_name", " ")
                .claim("department", "D".repeat(170))
                .claim("locale", "invalid locale!!")
                .claim("identity_provider", "entra-missing")
                .build();
        when(trustedIdpRepository.findByIdpAlias("entra-missing")).thenReturn(Optional.empty());
        assertThatThrownBy(() -> onboardingService.bootstrapSession(longJwt, "acme"))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> assertThat(((ApiException) ex).errorCode()).isEqualTo(ApiErrorCode.ACCESS_PENDING_APPROVAL));

        // Non-auto-approve allowlist with null defaultRoles fallback + pending user already SYNCED + dispatch failure safety
        when(trustedIdpRepository.findByIdpAlias("entra-acme"))
                .thenReturn(Optional.of(trustedIdp("entra-acme", "tid-1", true)));
        when(userRepository.findPreStagedExternalUser("nonauto" + "@" + "acme.invalid", "entra-acme"))
                .thenReturn(Optional.empty());
        DomainAllowlistEntity nonAuto = new DomainAllowlistEntity();
        nonAuto.setId(802L);
        nonAuto.setDomainName("acme.invalid");
        nonAuto.setIdpAlias("entra-acme");
        nonAuto.setAutoApprove(false);
        when(domainAllowlistRepository.findByDomainNameAndIdpAlias("acme.invalid", "entra-acme"))
                .thenReturn(Optional.of(nonAuto));
        when(userRepository.findByKeycloakSub("sub-nonauto")).thenReturn(Optional.empty());
        Jwt nonAutoJwt = jwtBuilder("sub-nonauto", "nonauto" + "@" + "acme.invalid", "x")
                .claim("email_verified", true)
                .claim("identity_provider", "entra-acme")
                .claim("idp_tenant_id", "tid-1")
                .claim("locale", "fr-CA")
                .build();
        org.mockito.Mockito.doThrow(new RuntimeException("dispatch err"))
                .when(outboxService).dispatchPendingBatchAsync("acme", 3);
        assertThatThrownBy(() -> onboardingService.bootstrapSession(nonAutoJwt, "acme"))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> assertThat(((ApiException) ex).errorCode()).isEqualTo(ApiErrorCode.ACCESS_PENDING_APPROVAL));

        // Pending returning user already SYNCED skips dispatchPendingBatchAsync; null/public tenant skips dispatch
        UserEntity syncedPending = activeUser(507L, "sub-pend-synced", "pendsync", "pendsync" + "@" + "acme.invalid",
                IdentitySource.KEYCLOAK_LOCAL, null, SyncStatus.SYNCED);
        syncedPending.setStatus(UserStatus.PENDING_APPROVAL);
        when(userRepository.findByKeycloakSub("sub-pend-synced")).thenReturn(Optional.of(syncedPending));
        org.mockito.Mockito.clearInvocations(outboxService);
        assertThatThrownBy(() -> onboardingService.bootstrapSession(
                jwtBuilder("sub-pend-synced", "pendsync" + "@" + "acme.invalid", "pendsync").build(), "public"))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> assertThat(((ApiException) ex).errorCode()).isEqualTo(ApiErrorCode.ACCESS_PENDING_APPROVAL));
        verify(outboxService, never()).dispatchPendingBatchAsync(anyString(), eq(3));

        // 2. OnboardingPersistenceService branch coverage (404, null syncVersion, no-op refresh, null fields on bind/create)
        assertThatThrownBy(() -> persistenceService.refreshExternalClaimsTx(
                9999L, "sub", "a" + "@" + "acme.invalid", null, null, null))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> assertThat(((ApiException) ex).errorCode()).isEqualTo(ApiErrorCode.RESOURCE_NOT_FOUND));

        UserEntity extNoAlias = activeUser(508L, "sub-ext-noalias", "extnoalias", "ext" + "@" + "acme.invalid",
                IdentitySource.EXTERNAL_IDP, null, SyncStatus.SYNCED);
        extNoAlias.setSyncVersion(null);
        when(userRepository.findById(508L)).thenReturn(Optional.of(extNoAlias));
        UserEntity refreshed = persistenceService.refreshExternalClaimsTx(
                508L, "sub-ext-noalias", "ext" + "@" + "acme.invalid", "NewF", "NewL", "NewD");
        assertThat(refreshed.getSyncVersion()).isEqualTo(1L);

        UserEntity preStagedNullClaims = activeUser(602L, null, "pre2", "pre2" + "@" + "acme.invalid",
                IdentitySource.EXTERNAL_IDP, "entra-acme", SyncStatus.PENDING_SYNC);
        when(userRepository.findPreStagedExternalUser("pre2" + "@" + "acme.invalid", "entra-acme"))
                .thenReturn(Optional.of(preStagedNullClaims));
        assertThat(persistenceService.bindPreStagedExternalUserTx(
                "sub-pre2", "pre2" + "@" + "acme.invalid", "entra-acme", null, null, null)).isPresent();
        assertThat(persistenceService.createAutoApprovedUserTx(
                "sub-nullroles", "nullroles", "nr" + "@" + "acme.invalid",
                null, null, null, "en", "entra-acme", null, "acme.invalid")).isNotNull();

        // 3. Concurrency error branches in bindPreStagedExternalUser, refreshExternalClaims, provisionAutoApprovedUser, stagePendingApprovalUser
        UserEntity bindErrUser = activeUser(6020L, null, "binderr", "binderr" + "@" + "acme.invalid",
                IdentitySource.EXTERNAL_IDP, "entra-acme", SyncStatus.PENDING_SYNC);
        when(userRepository.findByKeycloakSub("sub-bind-err")).thenReturn(Optional.empty());
        when(userRepository.findPreStagedExternalUser("binderr" + "@" + "acme.invalid", "entra-acme"))
                .thenReturn(Optional.of(bindErrUser));
        // Even if existsActiveOrDisabledByEmail is true (for the unbound pre-staged row itself!), OptimisticLockingFailureException
        // must retry up to 3 attempts and throw OptimisticLockingFailureException (409 CONCURRENT_MODIFICATION), NEVER EMAIL_ALREADY_CLAIMED!
        when(userRepository.saveAndFlush(bindErrUser))
                .thenThrow(new OptimisticLockingFailureException("race"));
        when(userRepository.existsActiveOrDisabledByEmail("binderr" + "@" + "acme.invalid")).thenReturn(true);
        Jwt bindErrJwt = jwtBuilder("sub-bind-err", "binderr" + "@" + "acme.invalid", "binderr")
                .claim("email_verified", true)
                .claim("identity_provider", "entra-acme")
                .claim("idp_tenant_id", "tid-1")
                .build();
        assertThatThrownBy(() -> onboardingService.bootstrapSession(bindErrJwt, "acme"))
                .isInstanceOf(OptimisticLockingFailureException.class);
        verify(userRepository, org.mockito.Mockito.times(3)).saveAndFlush(bindErrUser);

        // Retry recovery on transient OptimisticLockingFailureException succeeds cleanly
        UserEntity bindRetryUser = activeUser(603L, null, "bindretry", "bindretry" + "@" + "acme.invalid",
                IdentitySource.EXTERNAL_IDP, "entra-acme", SyncStatus.SYNCED);
        when(userRepository.findByKeycloakSub("sub-bind-retry")).thenReturn(Optional.empty());
        when(userRepository.findPreStagedExternalUser("bindretry" + "@" + "acme.invalid", "entra-acme"))
                .thenReturn(Optional.of(bindRetryUser));
        when(userRepository.findById(603L)).thenReturn(Optional.of(bindRetryUser));
        when(userRepository.saveAndFlush(bindRetryUser))
                .thenThrow(new OptimisticLockingFailureException("transient"))
                .thenAnswer(inv -> {
                    bindRetryUser.setSyncStatus(SyncStatus.SYNCED);
                    return bindRetryUser;
                });
        Jwt bindRetryJwt = jwtBuilder("sub-bind-retry", "bindretry" + "@" + "acme.invalid", "bindretry")
                .claim("email_verified", true)
                .claim("identity_provider", "entra-acme")
                .claim("idp_tenant_id", "tid-1")
                .claim("awgment_status", "ACTIVE")
                .build();
        assertThat(onboardingService.bootstrapSession(bindRetryJwt, "acme").synced()).isTrue();

        // DataIntegrityViolationException on pre-staged bind when another ACTIVE user owns email still throws EMAIL_ALREADY_CLAIMED
        UserEntity bindDataErr = activeUser(604L, null, "binddata", "binddata" + "@" + "acme.invalid",
                IdentitySource.EXTERNAL_IDP, "entra-acme", SyncStatus.PENDING_SYNC);
        when(userRepository.findByKeycloakSub("sub-bind-data")).thenReturn(Optional.empty());
        when(userRepository.findPreStagedExternalUser("binddata" + "@" + "acme.invalid", "entra-acme"))
                .thenReturn(Optional.of(bindDataErr));
        when(userRepository.existsActiveOrDisabledByEmail("binddata" + "@" + "acme.invalid")).thenReturn(true);
        when(userRepository.saveAndFlush(bindDataErr)).thenThrow(new DataIntegrityViolationException("uq_tp_user_active_email"));
        Jwt bindDataJwt = jwtBuilder("sub-bind-data", "binddata" + "@" + "acme.invalid", "binddata")
                .claim("email_verified", true)
                .claim("identity_provider", "entra-acme")
                .claim("idp_tenant_id", "tid-1")
                .build();
        assertThatThrownBy(() -> onboardingService.bootstrapSession(bindDataJwt, "acme"))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> assertThat(((ApiException) ex).errorCode()).isEqualTo(ApiErrorCode.EMAIL_ALREADY_CLAIMED));

        // Path A returning user claim refresh retries transient OptimisticLockingFailureException cleanly
        UserEntity pathARetryAttempt1 = activeUser(605L, "sub-patha-retry", "patharetry",
                "patha" + "@" + "acme.invalid", IdentitySource.EXTERNAL_IDP, "entra-acme", SyncStatus.SYNCED);
        pathARetryAttempt1.setFirstName("Old");
        UserEntity pathARetryReloaded = activeUser(605L, "sub-patha-retry", "patharetry",
                "patha" + "@" + "acme.invalid", IdentitySource.EXTERNAL_IDP, "entra-acme", SyncStatus.SYNCED);
        pathARetryReloaded.setFirstName("Old");
        when(userRepository.findByKeycloakSub("sub-patha-retry")).thenReturn(Optional.of(pathARetryAttempt1));
        when(userRepository.findById(605L))
                .thenReturn(Optional.of(pathARetryAttempt1))
                .thenReturn(Optional.of(pathARetryReloaded))
                .thenReturn(Optional.of(pathARetryReloaded));
        when(userRepository.saveAndFlush(pathARetryAttempt1))
                .thenThrow(new OptimisticLockingFailureException("pod-race"));
        when(userRepository.saveAndFlush(pathARetryReloaded))
                .thenAnswer(inv -> {
                    pathARetryReloaded.setSyncStatus(SyncStatus.SYNCED);
                    return pathARetryReloaded;
                });
        Jwt pathARetryJwt = jwtBuilder("sub-patha-retry", "patha" + "@" + "acme.invalid", "patharetry")
                .claim("email_verified", true)
                .claim("identity_provider", "entra-acme")
                .claim("idp_tenant_id", "tid-1")
                .claim("given_name", "Updated")
                .claim("awgment_status", "ACTIVE")
                .build();
        assertThat(onboardingService.bootstrapSession(pathARetryJwt, "acme").synced()).isTrue();

        // R-4: ACTIVE user with SYNC_FAILED must return SYNC_FAILED with null retryAfterSeconds (stop 5s infinite polling)
        UserEntity syncFailedUser = activeUser(606L, "sub-sync-failed", "syncfail",
                "syncfail" + "@" + "acme.invalid", IdentitySource.KEYCLOAK_LOCAL, null, SyncStatus.SYNC_FAILED);
        when(userRepository.findByKeycloakSub("sub-sync-failed")).thenReturn(Optional.of(syncFailedUser));
        when(userRepository.findById(606L)).thenReturn(Optional.of(syncFailedUser));
        org.mockito.Mockito.clearInvocations(outboxService);
        OnboardingService.OnboardingOutcome failedOutcome = onboardingService.bootstrapSession(
                jwtBuilder("sub-sync-failed", "syncfail" + "@" + "acme.invalid", "syncfail").build(), "acme");
        assertThat(failedOutcome.synced()).isFalse();
        assertThat(failedOutcome.response().syncStatus()).isEqualTo(SyncStatus.SYNC_FAILED);
        assertThat(failedOutcome.response().retryAfterSeconds()).isNull();
        verify(outboxService, never()).claimUserReconcileLease(606L);

        when(domainAllowlistRepository.findByDomainNameAndIdpAlias("acme.invalid", "entra-acme"))
                .thenReturn(Optional.of(allowlistWithAutoApprove()));
        when(userRepository.findPreStagedExternalUser("autoerr" + "@" + "acme.invalid", "entra-acme"))
                .thenReturn(Optional.empty());
        UserEntity autoWinner = activeUser(609L, "sub-auto-win", "autowin", "autoerr" + "@" + "acme.invalid",
                IdentitySource.EXTERNAL_IDP, "entra-acme", SyncStatus.SYNCED);
        when(userRepository.findByKeycloakSub("sub-auto-win"))
                .thenReturn(Optional.empty())
                .thenReturn(Optional.of(autoWinner));
        when(userRepository.existsActiveOrDisabledByEmail("autoerr" + "@" + "acme.invalid")).thenReturn(false);
        when(userRepository.saveAndFlush(any(UserEntity.class)))
                .thenThrow(new DataIntegrityViolationException("dup"));
        Jwt autoWinJwt = jwtBuilder("sub-auto-win", "autoerr" + "@" + "acme.invalid", "autowin")
                .claim("email_verified", true)
                .claim("identity_provider", "entra-acme")
                .claim("idp_tenant_id", "tid-1")
                .build();
        assertThat(onboardingService.bootstrapSession(autoWinJwt, "acme").synced()).isTrue();

        when(userRepository.findByKeycloakSub("sub-auto-fail")).thenReturn(Optional.empty());
        when(userRepository.existsActiveOrDisabledByEmail("autofail" + "@" + "acme.invalid")).thenReturn(false, true, false);
        Jwt autoFailJwt = jwtBuilder("sub-auto-fail", "autofail" + "@" + "acme.invalid", "autofail")
                .claim("email_verified", true)
                .claim("identity_provider", "entra-acme")
                .claim("idp_tenant_id", "tid-1")
                .build();
        assertThatThrownBy(() -> onboardingService.bootstrapSession(autoFailJwt, "acme"))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> assertThat(((ApiException) ex).errorCode()).isEqualTo(ApiErrorCode.EMAIL_ALREADY_CLAIMED));
        assertThatThrownBy(() -> onboardingService.bootstrapSession(autoFailJwt, "acme"))
                .isInstanceOf(DataIntegrityViolationException.class);

        when(userRepository.findByKeycloakSub("sub-pend-fail")).thenReturn(Optional.empty());
        assertThatThrownBy(() -> onboardingService.bootstrapSession(
                jwtBuilder("sub-pend-fail", "pendfail" + "@" + "acme.invalid", "pendfail").build(), "acme"))
                .isInstanceOf(DataIntegrityViolationException.class);

        // R-3: Bounded sequential username probe cap (5) switches to unique suffix & retries uq_tp_user_active_user_name collisions
        when(userRepository.findByKeycloakSub("sub-probe-cap")).thenReturn(Optional.empty());
        when(userRepository.existsByUserNameIgnoreCase("probecap")).thenReturn(true);
        when(userRepository.existsByUserNameIgnoreCase("probecap-2")).thenReturn(true);
        when(userRepository.existsByUserNameIgnoreCase("probecap-3")).thenReturn(true);
        when(userRepository.existsByUserNameIgnoreCase("probecap-4")).thenReturn(true);
        when(userRepository.existsByUserNameIgnoreCase("probecap-5")).thenReturn(true);
        UserEntity savedProbeCap = activeUser(611L, "sub-probe-cap", "probecap-suffix",
                "probecap" + "@" + "acme.invalid", IdentitySource.KEYCLOAK_LOCAL, null, SyncStatus.PENDING_SYNC);
        savedProbeCap.setStatus(UserStatus.PENDING_APPROVAL);
        org.hibernate.exception.ConstraintViolationException uqNameEx =
                new org.hibernate.exception.ConstraintViolationException(
                        "duplicate key", new java.sql.SQLException("dup"), "uq_tp_user_active_user_name");
        java.util.List<String> triedUserNames = new java.util.ArrayList<>();
        when(userRepository.saveAndFlush(org.mockito.ArgumentMatchers.argThat(
                u -> u != null && "sub-probe-cap".equals(u.getKeycloakSub()))))
                .thenAnswer(inv -> {
                    UserEntity u = inv.getArgument(0);
                    triedUserNames.add(u.getUserName());
                    if (triedUserNames.size() == 1) {
                        throw new DataIntegrityViolationException("uq_tp_user_active_user_name", uqNameEx);
                    }
                    return u;
                });
        assertThatThrownBy(() -> onboardingService.bootstrapSession(
                jwtBuilder("sub-probe-cap", "probecap" + "@" + "acme.invalid", "probecap").build(), "acme"))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> assertThat(((ApiException) ex).errorCode()).isEqualTo(ApiErrorCode.ACCESS_PENDING_APPROVAL));
        assertThat(triedUserNames).hasSize(2);
        assertThat(triedUserNames.get(0)).startsWith("probecap-").hasSize("probecap-".length() + 8);
        assertThat(triedUserNames.get(1)).startsWith("probecap-").hasSize("probecap-".length() + 8);
        assertThat(triedUserNames.get(0)).isNotEqualTo(triedUserNames.get(1));
        verify(userRepository, never()).existsByUserNameIgnoreCase("probecap-6");

        // R-3 additional edge branches: Path A max 3 retries rethrows, Path B concurrency where row bound/disappeared,
        // DataIntegrityViolation concurrent winner on pre-staged bind, Path C auto-approve username collision retry & exhaustion,
        // and random-suffix collision once during deriveUniqueActiveUserName
        UserEntity pathAFailUser = activeUser(612L, "sub-patha-fail3", "pathafail",
                "pathafail" + "@" + "acme.invalid", IdentitySource.EXTERNAL_IDP, "entra-acme", SyncStatus.SYNCED);
        pathAFailUser.setFirstName("Old");
        when(userRepository.findByKeycloakSub("sub-patha-fail3")).thenReturn(Optional.of(pathAFailUser));
        when(userRepository.findById(612L)).thenAnswer(inv -> {
            UserEntity fresh = activeUser(612L, "sub-patha-fail3", "pathafail",
                    "pathafail" + "@" + "acme.invalid", IdentitySource.EXTERNAL_IDP, "entra-acme", SyncStatus.SYNCED);
            fresh.setFirstName("Old");
            return Optional.of(fresh);
        });
        org.mockito.Mockito.doThrow(new OptimisticLockingFailureException("persistent"))
                .when(userRepository).saveAndFlush(org.mockito.ArgumentMatchers.argThat(
                        u -> u != null && Long.valueOf(612L).equals(u.getId())));
        assertThatThrownBy(() -> onboardingService.bootstrapSession(
                jwtBuilder("sub-patha-fail3", "pathafail" + "@" + "acme.invalid", "pathafail")
                        .claim("email_verified", true)
                        .claim("identity_provider", "entra-acme")
                        .claim("idp_tenant_id", "tid-1")
                        .claim("given_name", "New")
                        .build(),
                "acme"))
                .isInstanceOf(OptimisticLockingFailureException.class);

        // Path B: concurrent optimistic lock where row bound to our sub vs disappeared+email taken vs disappeared+fallthrough to Path C
        UserEntity lostRacePre = activeUser(613L, null, "lostrace", "lostrace" + "@" + "acme.invalid",
                IdentitySource.EXTERNAL_IDP, "entra-acme", SyncStatus.SYNCED);
        UserEntity concurrentSubOwner = activeUser(613L, "sub-bind-concurrent", "lostrace", "lostrace" + "@" + "acme.invalid",
                IdentitySource.EXTERNAL_IDP, "entra-acme", SyncStatus.SYNCED);
        when(userRepository.findByKeycloakSub("sub-bind-concurrent"))
                .thenReturn(Optional.empty())
                .thenReturn(Optional.of(concurrentSubOwner));
        when(userRepository.findPreStagedExternalUser("lostrace" + "@" + "acme.invalid", "entra-acme"))
                .thenReturn(Optional.of(lostRacePre));
        org.mockito.Mockito.doThrow(new OptimisticLockingFailureException("race"))
                .when(userRepository).saveAndFlush(lostRacePre);
        assertThat(onboardingService.bootstrapSession(
                jwtBuilder("sub-bind-concurrent", "lostrace" + "@" + "acme.invalid", "lostrace")
                        .claim("email_verified", true)
                        .claim("identity_provider", "entra-acme")
                        .claim("idp_tenant_id", "tid-1")
                        .claim("awgment_status", "ACTIVE")
                        .build(),
                "acme").synced()).isTrue();

        UserEntity goneEmailPre = activeUser(614L, null, "goneemail", "goneemail" + "@" + "acme.invalid",
                IdentitySource.EXTERNAL_IDP, "entra-acme", SyncStatus.PENDING_SYNC);
        when(userRepository.findByKeycloakSub("sub-gone-email")).thenReturn(Optional.empty());
        when(userRepository.findPreStagedExternalUser("goneemail" + "@" + "acme.invalid", "entra-acme"))
                .thenReturn(Optional.of(goneEmailPre))
                .thenReturn(Optional.empty());
        org.mockito.Mockito.doThrow(new OptimisticLockingFailureException("gone"))
                .when(userRepository).saveAndFlush(goneEmailPre);
        when(userRepository.existsActiveOrDisabledByEmail("goneemail" + "@" + "acme.invalid")).thenReturn(true);
        assertThatThrownBy(() -> onboardingService.bootstrapSession(
                jwtBuilder("sub-gone-email", "goneemail" + "@" + "acme.invalid", "goneemail")
                        .claim("email_verified", true)
                        .claim("identity_provider", "entra-acme")
                        .claim("idp_tenant_id", "tid-1")
                        .build(),
                "acme"))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> assertThat(((ApiException) ex).errorCode()).isEqualTo(ApiErrorCode.EMAIL_ALREADY_CLAIMED));

        // Pre-staged disappeared with email free falls through to auto-approve Path C cleanly (with random username collision once)
        UserEntity goneFallthrough = activeUser(615L, null, "fallthrough", "fallthrough" + "@" + "acme.invalid",
                IdentitySource.EXTERNAL_IDP, "entra-acme", SyncStatus.SYNCED);
        when(userRepository.findByKeycloakSub("sub-fallthrough")).thenReturn(Optional.empty());
        when(userRepository.findPreStagedExternalUser("fallthrough" + "@" + "acme.invalid", "entra-acme"))
                .thenReturn(Optional.of(goneFallthrough))
                .thenReturn(Optional.empty());
        org.mockito.Mockito.doThrow(new OptimisticLockingFailureException("deleted"))
                .when(userRepository).saveAndFlush(goneFallthrough);
        when(userRepository.existsActiveOrDisabledByEmail("fallthrough" + "@" + "acme.invalid")).thenReturn(false);
        when(userRepository.existsByUserNameIgnoreCase("fallthrough")).thenReturn(false);
        org.mockito.Mockito.doThrow(new DataIntegrityViolationException("uq_tp_user_active_user_name"))
                .doAnswer(inv -> {
                    UserEntity createdAuto = inv.getArgument(0);
                    createdAuto.setSyncStatus(SyncStatus.SYNCED);
                    return createdAuto;
                })
                .when(userRepository).saveAndFlush(org.mockito.ArgumentMatchers.argThat(
                        u -> u != null && !Long.valueOf(615L).equals(u.getId())
                                && "sub-fallthrough".equals(u.getKeycloakSub())));
        when(userRepository.existsByUserNameIgnoreCase(org.mockito.ArgumentMatchers.argThat(
                name -> name != null && name.startsWith("fallthrough-"))))
                .thenReturn(true, false);
        assertThat(onboardingService.bootstrapSession(
                jwtBuilder("sub-fallthrough", "fallthrough" + "@" + "acme.invalid", "fallthrough")
                        .claim("email_verified", true)
                        .claim("identity_provider", "entra-acme")
                        .claim("idp_tenant_id", "tid-1")
                        .claim("awgment_status", "ACTIVE")
                        .build(),
                "acme").synced()).isTrue();

        // Pre-staged DataIntegrityViolation when email is NOT taken rethrows DataIntegrityViolationException, and concurrent sub winner returns user
        UserEntity dataOtherPre = activeUser(616L, null, "dataother", "dataother" + "@" + "acme.invalid",
                IdentitySource.EXTERNAL_IDP, "entra-acme", SyncStatus.SYNCED);
        when(userRepository.findByKeycloakSub("sub-data-other")).thenReturn(Optional.empty());
        when(userRepository.findPreStagedExternalUser("dataother" + "@" + "acme.invalid", "entra-acme"))
                .thenReturn(Optional.of(dataOtherPre));
        when(userRepository.existsActiveOrDisabledByEmail("dataother" + "@" + "acme.invalid")).thenReturn(false);
        org.mockito.Mockito.doThrow(new DataIntegrityViolationException("other_constraint"))
                .when(userRepository).saveAndFlush(dataOtherPre);
        assertThatThrownBy(() -> onboardingService.bootstrapSession(
                jwtBuilder("sub-data-other", "dataother" + "@" + "acme.invalid", "dataother")
                        .claim("email_verified", true)
                        .claim("identity_provider", "entra-acme")
                        .claim("idp_tenant_id", "tid-1")
                        .build(),
                "acme"))
                .isInstanceOf(DataIntegrityViolationException.class);

        when(userRepository.findByKeycloakSub("sub-data-winner"))
                .thenReturn(Optional.empty())
                .thenReturn(Optional.of(concurrentSubOwner));
        when(userRepository.findPreStagedExternalUser("datawin" + "@" + "acme.invalid", "entra-acme"))
                .thenReturn(Optional.of(dataOtherPre));
        assertThat(onboardingService.bootstrapSession(
                jwtBuilder("sub-data-winner", "datawin" + "@" + "acme.invalid", "datawin")
                        .claim("email_verified", true)
                        .claim("identity_provider", "entra-acme")
                        .claim("idp_tenant_id", "tid-1")
                        .claim("awgment_status", "ACTIVE")
                        .build(),
                "acme").synced()).isTrue();

        // ConstraintViolationException with null constraintName does NOT loop endlessly; 3 consecutive uq_tp_user_active_user_name collisions rethrow
        when(userRepository.findByKeycloakSub("sub-auto-exhaust")).thenReturn(Optional.empty());
        when(userRepository.existsActiveOrDisabledByEmail("autoex" + "@" + "acme.invalid")).thenReturn(false);
        when(userRepository.existsByUserNameIgnoreCase("autoex")).thenReturn(false);
        when(userRepository.existsByUserNameIgnoreCase(org.mockito.ArgumentMatchers.argThat(
                n -> n != null && n.startsWith("autoex-")))).thenReturn(false);
        org.mockito.Mockito.doThrow(new DataIntegrityViolationException("uq_tp_user_active_user_name"))
                .when(userRepository).saveAndFlush(org.mockito.ArgumentMatchers.argThat(
                        u -> u != null && "sub-auto-exhaust".equals(u.getKeycloakSub())));
        assertThatThrownBy(() -> onboardingService.bootstrapSession(
                jwtBuilder("sub-auto-exhaust", "autoex" + "@" + "acme.invalid", "autoex")
                        .claim("email_verified", true)
                        .claim("identity_provider", "entra-acme")
                        .claim("idp_tenant_id", "tid-1")
                        .build(),
                "acme"))
                .isInstanceOf(DataIntegrityViolationException.class);

        when(userRepository.findByKeycloakSub("sub-null-c")).thenReturn(Optional.empty());
        when(userRepository.existsByUserNameIgnoreCase("nullc")).thenReturn(false);
        org.mockito.Mockito.doThrow(new DataIntegrityViolationException(null,
                new org.hibernate.exception.ConstraintViolationException("x", new java.sql.SQLException("x"), null)))
                .when(userRepository).saveAndFlush(org.mockito.ArgumentMatchers.argThat(
                        u -> u != null && "sub-null-c".equals(u.getKeycloakSub())));
        assertThatThrownBy(() -> onboardingService.bootstrapSession(
                jwtBuilder("sub-null-c", "nullc" + "@" + "acme.invalid", "nullc").build(), "acme"))
                .isInstanceOf(DataIntegrityViolationException.class);

        // 4. Step 5 lease empty, dirty re-queue, claim failure, and markRetry failure
        UserEntity pendingSyncUser = activeUser(610L, "sub-sync-edges", "syncedge", "syncedge" + "@" + "acme.invalid",
                IdentitySource.KEYCLOAK_LOCAL, null, SyncStatus.PENDING_SYNC);
        when(userRepository.findByKeycloakSub("sub-sync-edges")).thenReturn(Optional.of(pendingSyncUser));
        when(userRepository.findById(610L)).thenReturn(Optional.of(pendingSyncUser));
        when(outboxService.claimUserReconcileLease(610L))
                .thenReturn(Optional.empty())
                .thenThrow(new RuntimeException("db busy"));
        Jwt syncEdgesJwt = jwtBuilder("sub-sync-edges", "syncedge" + "@" + "acme.invalid", "syncedge").build();
        assertThat(onboardingService.bootstrapSession(syncEdgesJwt, "acme").synced()).isFalse();
        assertThat(onboardingService.bootstrapSession(syncEdgesJwt, "acme").synced()).isFalse();

        UUID lease = UUID.randomUUID();
        org.mockito.Mockito.doReturn(Optional.of(new ClaimedOutboxJob(outboxEvent(904L, 610L, 1L, lease), false)))
                .when(outboxService).claimUserReconcileLease(610L);
        when(keycloakUserSyncClient.reconcileUser(eq("acme"), any(UserReconcilePayload.class)))
                .thenReturn(new ReconcileResult("sub-sync-edges", false))
                .thenThrow(new RuntimeException("kc down"));
        when(outboxService.completeUserReconcileWithCas(904L, lease, 610L, 1L, "sub-sync-edges", false, false))
                .thenReturn(new CasCompletionResult(true, true));
        assertThat(onboardingService.bootstrapSession(syncEdgesJwt, "acme").synced()).isFalse();
        verify(outboxService).dispatchPendingBatchAsync("acme", 1);

        org.mockito.Mockito.doThrow(new RuntimeException("cas err"))
                .when(outboxService).markUserReconcileRetryWithCas(904L, lease, 610L, "kc down", false);
        assertThat(onboardingService.bootstrapSession(syncEdgesJwt, "acme").synced()).isFalse();

        // 5. OnboardingController tenantRealm fallback branches
        OnboardingService mockSvc = mock(OnboardingService.class);
        AwgmentSecurityProperties secProps = new AwgmentSecurityProperties();
        secProps.setKeycloakBaseUrl("http://localhost:8080");
        OnboardingController controller = new OnboardingController(
                mockSvc, new com.techsophy.tsf.account.security.CallerPrincipalResolver(serviceAccountDetector, new com.techsophy.tsf.account.security.DelegatedActorDetector(secProps), secProps));
        MockMvc mockMvc = MockMvcBuilders.standaloneSetup(controller)
                .setControllerAdvice(new GlobalExceptionHandler())
                .setCustomArgumentResolvers(new AuthenticationPrincipalArgumentResolver())
                .build();
        OnboardingService.OnboardingOutcome okOutcome = new OnboardingService.OnboardingOutcome(
                true, new OnboardingSessionResponse(1L, UserStatus.ACTIVE, SyncStatus.SYNCED, false, null));
        when(mockSvc.bootstrapSession(any(), anyString())).thenReturn(okOutcome);

        TenantContext.setTenantId("beta");
        SecurityContextHolder.getContext().setAuthentication(
                new JwtAuthenticationToken(jwtBuilder("s1", "s1" + "@" + "acme.invalid", "s1").build()));
        mockMvc.perform(post("/accounts/v2/onboarding/session")).andExpect(status().isOk());
        verify(mockSvc).bootstrapSession(any(), eq("beta"));

        TenantContext.clear();
        for (String iss : new String[]{
                "http://localhost:8080/realms/public",
                "https://evil.invalid/realms/acme",
                null
        }) {
            Jwt.Builder b = jwtBuilder("s2", "s2" + "@" + "acme.invalid", "s2");
            if (iss != null) {
                b.claim("iss", iss);
            }
            SecurityContextHolder.getContext().setAuthentication(new JwtAuthenticationToken(b.build()));
            mockMvc.perform(post("/accounts/v2/onboarding/session")).andExpect(status().isOk());
        }
        verify(mockSvc, org.mockito.Mockito.times(3)).bootstrapSession(any(), eq(TenantContext.DEFAULT_TENANT));
    }

    private static DomainAllowlistEntity allowlistWithAutoApprove() {
        DomainAllowlistEntity allowlist = new DomainAllowlistEntity();
        allowlist.setId(803L);
        allowlist.setDomainName("acme.invalid");
        allowlist.setIdpAlias("entra-acme");
        allowlist.setAutoApprove(true);
        allowlist.setDefaultRoles(List.of("awgment-user"));
        return allowlist;
    }

    private static Jwt.Builder jwtBuilder(String sub, String email, String preferredUsername) {
        Jwt.Builder builder = Jwt.withTokenValue("tok")
                .header("alg", "RS256")
                .subject(sub)
                .issuedAt(Instant.now())
                .expiresAt(Instant.now().plusSeconds(300));
        if (email != null) {
            builder.claim("email", email);
        }
        if (preferredUsername != null) {
            builder.claim("preferred_username", preferredUsername);
        }
        return builder;
    }

    private static TrustedIdpEntity trustedIdp(String alias, String extTenantId, boolean enabled) {
        TrustedIdpEntity idp = new TrustedIdpEntity();
        idp.setId(700L);
        idp.setIdpAlias(alias);
        idp.setExternalTenantId(extTenantId);
        idp.setTenantClaimName("idp_tenant_id");
        idp.setEnabled(enabled);
        return idp;
    }

    private static UserEntity activeUser(
            Long id, String sub, String userName, String email,
            IdentitySource source, String idpAlias, SyncStatus syncStatus) {
        UserEntity user = new UserEntity();
        user.setId(id);
        user.setKeycloakSub(sub);
        user.setUserName(userName);
        user.setEmailId(email);
        user.setFirstName("First");
        user.setLastName("Last");
        user.setLocale("en");
        user.setIdentitySource(source);
        user.setIdpAlias(idpAlias);
        user.setProvisioningMode(ProvisioningMode.DIRECT_OPERATOR);
        user.setStatus(UserStatus.ACTIVE);
        user.setSyncVersion(1L);
        user.setSyncedVersion(syncStatus == SyncStatus.SYNCED ? 1L : 0L);
        user.setSyncStatus(syncStatus);
        user.setOptLockVersion(0L);
        return user;
    }

    private static KeycloakOutboxEventEntity outboxEvent(long id, long userId, long targetVersion, UUID leaseToken) {
        KeycloakOutboxEventEntity event = new KeycloakOutboxEventEntity();
        event.setId(id);
        event.setJobType(OutboxJobType.RECONCILE_USER);
        event.setAggregateType(OutboxAggregateType.USER);
        event.setAggregateId(userId);
        event.setTargetVersion(targetVersion);
        event.setStatus(OutboxStatus.IN_PROGRESS);
        event.setLeaseToken(leaseToken);
        return event;
    }
}
