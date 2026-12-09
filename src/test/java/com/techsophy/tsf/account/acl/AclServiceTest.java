package com.techsophy.tsf.account.acl;

import com.techsophy.idgenerator.IdGeneratorImpl;
import com.techsophy.tsf.account.acl.dto.AclEvaluationResponse;
import com.techsophy.tsf.account.acl.dto.AclResponse;
import com.techsophy.tsf.account.acl.dto.CreateAclRequest;
import com.techsophy.tsf.account.acl.dto.UpdateAclRequest;
import com.techsophy.tsf.account.audit.SecurityAuditService;
import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import com.techsophy.tsf.account.tenant.dto.PageResponse;
import com.techsophy.tsf.account.user.CallerPrincipal;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageImpl;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.orm.ObjectOptimisticLockingFailureException;

import java.math.BigInteger;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class AclServiceTest {

    private AclRepository repo;
    private AclPrincipalViewFactory views;
    private SecurityAuditService audit;
    private IdGeneratorImpl ids;
    private AclService service;

    private static final CallerPrincipal ADMIN = new CallerPrincipal("admin-sub", "acme",
            Set.of("awgment-acl-create-or-update"), false);

    @BeforeEach
    void setUp() {
        repo = mock(AclRepository.class);
        views = mock(AclPrincipalViewFactory.class);
        audit = mock(SecurityAuditService.class);
        ids = mock(IdGeneratorImpl.class);
        LeafSafeTemplateRenderer renderer = new LeafSafeTemplateRenderer();
        service = new AclService(repo, new AclDefinitionValidator(renderer), new AclContextSchemaValidator(),
                views, new AclEvaluator(renderer), audit, ids);
        when(ids.nextId()).thenReturn(BigInteger.valueOf(555L));
        when(repo.saveAndFlush(any(AclEntity.class))).thenAnswer(i -> {
            AclEntity e = i.getArgument(0);
            if (e.getOptLockVersion() == null) {
                e.setOptLockVersion(0L);
            }
            return e;
        });
    }

    private static CreateAclRequest create(String name) {
        return new CreateAclRequest(name, "  d  ", Map.of("region", AclContextType.STRING),
                List.of(new AclRule("ALLOW", AclRuleType.ALL, List.of(), Map.of("m", "hi <request.username>"))),
                List.of(), List.of());
    }

    private static AclEntity stored(long id, long version) {
        AclEntity e = new AclEntity();
        e.setId(id);
        e.setName("Stored");
        e.setOptLockVersion(version);
        e.setAllowedContextKeys(Map.of("region", AclContextType.STRING));
        e.setReadPermissions(List.of(new AclRule("allow", AclRuleType.ROLES, List.of("viewer"), null)));
        e.setUpdatePermissions(List.of(new AclRule("deny", AclRuleType.ALL, List.of(), null)));
        e.setDeletePermissions(List.of());
        return e;
    }

    private static ApiErrorCode code(Throwable t) {
        return ((ApiException) t).errorCode();
    }

    // ---------------------------------------------------------------- create

    @Test
    void createNormalizesPersistsAndAudits() {
        AclResponse r = service.createAcl(create("  Payroll  "), ADMIN);
        assertThat(r.id()).isEqualTo(555L);
        assertThat(r.name()).isEqualTo("Payroll");
        assertThat(r.description()).isEqualTo("d");
        assertThat(r.read().get(0).decision()).isEqualTo("allow");
        verify(audit).record(eq("ACL_CREATED"), eq("ACL"), eq("555"), any(), eq("admin-sub"), any(), any());
    }

    @Test
    void createRejectsDuplicateNameAndRaceOnUniqueIndex() {
        when(repo.existsByNameIgnoreCase("Payroll")).thenReturn(true);
        assertThatThrownBy(() -> service.createAcl(create("Payroll"), ADMIN))
                .satisfies(t -> assertThat(code(t)).isEqualTo(ApiErrorCode.DUPLICATE_RESOURCE));
        when(repo.existsByNameIgnoreCase("Payroll")).thenReturn(false);
        when(repo.saveAndFlush(any(AclEntity.class))).thenThrow(new DataIntegrityViolationException("uq"));
        assertThatThrownBy(() -> service.createAcl(create("Payroll"), ADMIN))
                .satisfies(t -> assertThat(code(t)).isEqualTo(ApiErrorCode.DUPLICATE_RESOURCE));
    }

    @Test
    void createRequiresAnAuthenticatedSubjectAndValidDefinition() {
        assertThatThrownBy(() -> service.createAcl(create("x"), new CallerPrincipal(null, "acme", Set.of(), false)))
                .satisfies(t -> assertThat(code(t)).isEqualTo(ApiErrorCode.INVALID_TOKEN));
        assertThatThrownBy(() -> service.createAcl(create("x"), null)).isInstanceOf(ApiException.class);
        CreateAclRequest bad = new CreateAclRequest("x", null, null,
                List.of(new AclRule("allow", AclRuleType.USERS, List.of(), null)), List.of(), List.of());
        assertThatThrownBy(() -> service.createAcl(bad, ADMIN))
                .satisfies(t -> assertThat(code(t)).isEqualTo(ApiErrorCode.VALIDATION_FAILED));
        verify(repo, never()).saveAndFlush(any());
    }

    // ---------------------------------------------------------------- update / get / list / delete

    private static UpdateAclRequest update(long version) {
        return new UpdateAclRequest("Renamed", null, Map.of(), List.of(), List.of(), List.of(), version);
    }

    @Test
    void updateAppliesChangesAndEnforcesVersionAndUniqueness() {
        when(repo.findById(1L)).thenReturn(Optional.of(stored(1, 3)));
        AclResponse r = service.updateAcl(1L, update(3), ADMIN);
        assertThat(r.name()).isEqualTo("Renamed");
        verify(audit).record(eq("ACL_UPDATED"), eq("ACL"), eq("1"), any(), eq("admin-sub"), any(), any());

        assertThatThrownBy(() -> service.updateAcl(1L, update(2), ADMIN))
                .satisfies(t -> assertThat(code(t)).isEqualTo(ApiErrorCode.CONCURRENT_MODIFICATION));

        when(repo.existsByNameIgnoreCaseAndIdNot("Renamed", 1L)).thenReturn(true);
        assertThatThrownBy(() -> service.updateAcl(1L, update(3), ADMIN))
                .satisfies(t -> assertThat(code(t)).isEqualTo(ApiErrorCode.DUPLICATE_RESOURCE));
    }

    @Test
    void updateMapsOptimisticLockAndIntegrityFailuresAndMissingAcl() {
        when(repo.findById(1L)).thenReturn(Optional.of(stored(1, 0)));
        when(repo.saveAndFlush(any(AclEntity.class)))
                .thenThrow(new ObjectOptimisticLockingFailureException(AclEntity.class, 1L));
        assertThatThrownBy(() -> service.updateAcl(1L, update(0), ADMIN))
                .satisfies(t -> assertThat(code(t)).isEqualTo(ApiErrorCode.CONCURRENT_MODIFICATION));
        when(repo.saveAndFlush(any(AclEntity.class))).thenThrow(new DataIntegrityViolationException("uq"));
        assertThatThrownBy(() -> service.updateAcl(1L, update(0), ADMIN))
                .satisfies(t -> assertThat(code(t)).isEqualTo(ApiErrorCode.DUPLICATE_RESOURCE));
        when(repo.findById(2L)).thenReturn(Optional.empty());
        assertThatThrownBy(() -> service.updateAcl(2L, update(0), ADMIN))
                .satisfies(t -> assertThat(code(t)).isEqualTo(ApiErrorCode.RESOURCE_NOT_FOUND));
    }

    @Test
    void getReturnsOrThrowsNotFound() {
        when(repo.findById(1L)).thenReturn(Optional.of(stored(1, 0)));
        assertThat(service.getAcl(1L).name()).isEqualTo("Stored");
        assertThatThrownBy(() -> service.getAcl(9L))
                .satisfies(t -> assertThat(code(t)).isEqualTo(ApiErrorCode.RESOURCE_NOT_FOUND));
    }

    @Test
    @SuppressWarnings("unchecked")
    void listValidatesPagingAndSortAndDelegates() {
        when(repo.findAll(any(Specification.class), any(Pageable.class)))
                .thenReturn((Page) new PageImpl<>(List.of(stored(1, 0))));
        PageResponse<AclResponse> page = service.listAcls("sto", 0, 20, "name,asc");
        assertThat(page.content()).hasSize(1);
        ArgumentCaptor<Pageable> pageable = ArgumentCaptor.forClass(Pageable.class);
        verify(repo).findAll(any(Specification.class), pageable.capture());
        assertThat(pageable.getValue().getSort().getOrderFor("name").isAscending()).isTrue();
        assertThat(service.listAcls(null, 0, 20, null).content()).hasSize(1);

        for (Runnable bad : List.<Runnable>of(
                () -> service.listAcls(null, -1, 20, null),
                () -> service.listAcls(null, 0, 0, null),
                () -> service.listAcls(null, 0, 201, null),
                () -> service.listAcls(null, 0, 20, "password,asc"),
                () -> service.listAcls(null, 0, 20, "name,sideways"),
                () -> service.listAcls(null, 0, 20, "name,asc,extra"))) {
            assertThatThrownBy(bad::run).satisfies(t -> assertThat(code(t)).isEqualTo(ApiErrorCode.VALIDATION_FAILED));
        }
        assertThat(service.listAcls(null, 0, 20, "name").content()).hasSize(1);
    }

    @Test
    void deleteRemovesAndAuditsOrThrowsNotFound() {
        AclEntity e = stored(1, 0);
        when(repo.findById(1L)).thenReturn(Optional.of(e));
        when(repo.deleteByIdReturningCount(1L)).thenReturn(1);
        service.deleteAcl(1L, ADMIN);
        verify(audit).record(eq("ACL_DELETED"), eq("ACL"), eq("1"), any(), eq("admin-sub"), any(), any());
        assertThatThrownBy(() -> service.deleteAcl(2L, ADMIN))
                .satisfies(t -> assertThat(code(t)).isEqualTo(ApiErrorCode.RESOURCE_NOT_FOUND));
    }

    @Test
    void aDeleteThatLosesTheRaceIsNotFoundAndWritesNoAuditRecord() {
        when(repo.findById(1L)).thenReturn(Optional.of(stored(1, 0)));
        when(repo.deleteByIdReturningCount(1L)).thenReturn(0);
        assertThatThrownBy(() -> service.deleteAcl(1L, ADMIN))
                .satisfies(t -> assertThat(code(t)).isEqualTo(ApiErrorCode.RESOURCE_NOT_FOUND));
        verify(audit, never()).record(eq("ACL_DELETED"), any(), any(), any(), any(), any(), any());
    }

    // ---------------------------------------------------------------- evaluate (UC-ACL-05)

    private static AclEvaluationView view() {
        return new AclEvaluationView("7", "alice", "hr", Map.of(), List.of("viewer"), List.of(), Map.of(),
                false, false);
    }

    @Test
    void evaluateReturnsPerPermissionDecisions() {
        when(repo.findById(1L)).thenReturn(Optional.of(stored(1, 0)));
        CallerPrincipal human = new CallerPrincipal("s", "acme", Set.of(), false);
        when(views.forCaller(eq(human), any())).thenReturn(view());
        AclEvaluationResponse r = service.evaluate(1L, null, human);
        assertThat(r.read().effectiveAllowed()).isTrue();
        assertThat(r.update().decision()).isEqualTo("deny");
        assertThat(r.delete().decision()).isEqualTo("undefined");
        assertThat(r.delete().effectiveAllowed()).isFalse();
    }

    @Test
    void endUserOrUnprivilegedServiceSendingContextIsUntrusted() {
        when(repo.findById(1L)).thenReturn(Optional.of(stored(1, 0)));
        CallerPrincipal human = new CallerPrincipal("s", "acme", Set.of("awgment-acl-evaluate-context"), false);
        CallerPrincipal plainService = new CallerPrincipal("s", "acme", Set.of("awgment-account-read"), true);
        CallerPrincipal delegatedOnly = new CallerPrincipal("s", "acme", Set.of("awgment-acl-evaluate-delegated"), true);
        for (CallerPrincipal c : List.of(human, plainService, delegatedOnly)) {
            assertThatThrownBy(() -> service.evaluate(1L, Map.of("region", "eu"), c))
                    .satisfies(t -> assertThat(code(t)).isEqualTo(ApiErrorCode.UNTRUSTED_ACL_CONTEXT));
        }
        verify(views, never()).forCaller(any(), any());
    }

    @Test
    void trustedServiceWithContextAuthorityMaySendSchemaValidContext() {
        when(repo.findById(1L)).thenReturn(Optional.of(stored(1, 0)));
        CallerPrincipal svc = new CallerPrincipal("s", "acme", Set.of("awgment-acl-evaluate-context"), true);
        when(views.forCaller(eq(svc), eq(Map.of("region", "eu")))).thenReturn(view());
        assertThat(service.evaluate(1L, Map.of("region", "eu"), svc).read().effectiveAllowed()).isTrue();
        assertThatThrownBy(() -> service.evaluate(1L, Map.of("unknown", "x"), svc))
                .satisfies(t -> assertThat(code(t)).isEqualTo(ApiErrorCode.UNTRUSTED_ACL_CONTEXT));
    }

    @Test
    void evaluateRequiresSubjectAndExistingAcl() {
        assertThatThrownBy(() -> service.evaluate(1L, null, new CallerPrincipal(" ", "acme", Set.of(), false)))
                .satisfies(t -> assertThat(code(t)).isEqualTo(ApiErrorCode.INVALID_TOKEN));
        when(repo.findById(2L)).thenReturn(Optional.empty());
        assertThatThrownBy(() -> service.evaluate(2L, null, new CallerPrincipal("s", "acme", Set.of(), false)))
                .satisfies(t -> assertThat(code(t)).isEqualTo(ApiErrorCode.RESOURCE_NOT_FOUND));
    }

    // ---------------------------------------------------------------- delegated (UC-ACL-06)

    @Test
    void delegatedEvaluationRequiresVerifiedServiceAccountWithDelegatedAuthority() {
        when(repo.findById(1L)).thenReturn(Optional.of(stored(1, 0)));
        for (CallerPrincipal c : List.of(
                new CallerPrincipal("s", "acme", Set.of("awgment-acl-evaluate-delegated"), false),
                new CallerPrincipal("s", "acme", Set.of("awgment-acl-evaluate-context"), true),
                new CallerPrincipal("s", "acme", Set.of(), true))) {
            assertThatThrownBy(() -> service.evaluateForSubject(1L, 7L, null, c))
                    .satisfies(t -> assertThat(code(t)).isEqualTo(ApiErrorCode.ACCESS_DENIED));
        }
        verify(views, never()).forSubject(anyString(), anyLong(), any());
    }

    @Test
    void delegatedEvaluationEvaluatesAsTheSubjectWithValidatedContext() {
        when(repo.findById(1L)).thenReturn(Optional.of(stored(1, 0)));
        CallerPrincipal svc = new CallerPrincipal("s", "acme", Set.of("awgment-acl-evaluate-delegated"), true);
        when(views.forSubject("acme", 7L, Map.of("region", "us"))).thenReturn(view());
        AclEvaluationResponse r = service.evaluateForSubject(1L, 7L, Map.of("region", "us"), svc);
        assertThat(r.read().effectiveAllowed()).isTrue();
        assertThatThrownBy(() -> service.evaluateForSubject(1L, 7L, Map.of("region", 5), svc))
                .satisfies(t -> assertThat(code(t)).isEqualTo(ApiErrorCode.UNTRUSTED_ACL_CONTEXT));
        assertThatThrownBy(() -> service.evaluateForSubject(1L, 7L, null, new CallerPrincipal(null, "acme",
                Set.of("awgment-acl-evaluate-delegated"), true)))
                .satisfies(t -> assertThat(code(t)).isEqualTo(ApiErrorCode.INVALID_TOKEN));
    }

    // ---------------------------------------------------------------- delegated with an RFC 8693 act token

    private static CallerPrincipal actToken(String sub) {
        return new CallerPrincipal(sub, "acme", Set.of("awgment-user"), false, "awgment-service-client");
    }

    @Test
    void actTokenEvaluatesAsTheTokensOwnUserWithTrustedContext() {
        when(repo.findById(1L)).thenReturn(Optional.of(stored(1, 0)));
        CallerPrincipal caller = actToken("user-sub");
        when(views.forCaller(caller, Map.of("region", "us"))).thenReturn(view());
        AclEvaluationResponse r = service.evaluateForSubject(1L, null, Map.of("region", "us"), caller);
        assertThat(r.read().effectiveAllowed()).isTrue();
        verify(views, never()).forSubject(anyString(), anyLong(), any());
    }

    @Test
    void actTokenMayRepeatTheUsersOwnIdButNeverNameSomeoneElse() {
        when(repo.findById(1L)).thenReturn(Optional.of(stored(1, 0)));
        CallerPrincipal caller = actToken("user-sub");
        when(views.forCaller(any(), any())).thenReturn(view());
        assertThat(service.evaluateForSubject(1L, 7L, null, caller)).isNotNull();
        assertThatThrownBy(() -> service.evaluateForSubject(1L, 8L, null, caller))
                .satisfies(t -> assertThat(code(t)).isEqualTo(ApiErrorCode.ACCESS_DENIED));
    }

    @Test
    void actTokenStillValidatesContextAndSubjectMustBeActive() {
        when(repo.findById(1L)).thenReturn(Optional.of(stored(1, 0)));
        CallerPrincipal caller = actToken("user-sub");
        assertThatThrownBy(() -> service.evaluateForSubject(1L, null, Map.of("region", 5), caller))
                .satisfies(t -> assertThat(code(t)).isEqualTo(ApiErrorCode.UNTRUSTED_ACL_CONTEXT));
        when(views.forCaller(any(), any())).thenThrow(new ApiException(ApiErrorCode.ACCESS_DISABLED, "off"));
        assertThatThrownBy(() -> service.evaluateForSubject(1L, null, null, caller))
                .satisfies(t -> assertThat(code(t)).isEqualTo(ApiErrorCode.ACCESS_DISABLED));
    }

    @Test
    void personWithoutVerifiedActorStillCannotDelegate() {
        CallerPrincipal human = new CallerPrincipal("user-sub", "acme", Set.of("awgment-user"), false, null);
        assertThatThrownBy(() -> service.evaluateForSubject(1L, 7L, null, human))
                .satisfies(t -> assertThat(code(t)).isEqualTo(ApiErrorCode.ACCESS_DENIED));
        verify(views, never()).forCaller(any(), any());
    }

    @Test
    void serviceAccountMustNameTheSubject() {
        CallerPrincipal svc = new CallerPrincipal("s", "acme", Set.of("awgment-acl-evaluate-delegated"), true);
        assertThatThrownBy(() -> service.evaluateForSubject(1L, null, null, svc))
                .satisfies(t -> assertThat(code(t)).isEqualTo(ApiErrorCode.VALIDATION_FAILED));
    }
}
