package com.techsophy.tsf.account.idp;

import com.techsophy.idgenerator.IdGeneratorImpl;
import com.techsophy.tsf.account.audit.AuditOutcome;
import com.techsophy.tsf.account.audit.SecurityAuditService;
import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import com.techsophy.tsf.account.governance.RoleGovernancePolicy;
import com.techsophy.tsf.account.idp.dto.CreateDomainAllowlistRequest;
import com.techsophy.tsf.account.idp.dto.DomainAllowlistResponse;
import com.techsophy.tsf.account.idp.dto.UpdateDomainAllowlistRequest;
import com.techsophy.tsf.account.tenant.dto.PageResponse;
import com.techsophy.tsf.account.user.CallerPrincipal;
import com.techsophy.tsf.account.user.UserEntity;
import com.techsophy.tsf.account.user.UserRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.data.domain.PageImpl;
import org.springframework.data.domain.Pageable;

import java.math.BigInteger;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

class DomainAllowlistServiceTest {

    private static final String REALM = "acme";
    private static final CallerPrincipal APPROVER = new CallerPrincipal(
            "approver-sub-1", REALM, Set.of("awgment-account-admin"), false);

    private DomainAllowlistRepository domainAllowlistRepository;
    private TrustedIdpRepository trustedIdpRepository;
    private UserRepository userRepository;
    private RoleGovernancePolicy roleGovernancePolicy;
    private SecurityAuditService securityAuditService;
    private IdGeneratorImpl idGenerator;
    private DomainAllowlistService domainAllowlistService;
    private com.techsophy.tsf.account.keycloak.role.NewUserGroupGuard roleGuard;

    @BeforeEach
    void setUp() {
        domainAllowlistRepository = mock(DomainAllowlistRepository.class);
        trustedIdpRepository = mock(TrustedIdpRepository.class);
        userRepository = mock(UserRepository.class);
        roleGovernancePolicy = mock(RoleGovernancePolicy.class);
        securityAuditService = mock(SecurityAuditService.class);
        idGenerator = mock(IdGeneratorImpl.class);

        UserEntity approverEntity = new UserEntity();
        approverEntity.setId(9001L);
        when(userRepository.findByKeycloakSub("approver-sub-1")).thenReturn(Optional.of(approverEntity));

        when(idGenerator.nextId()).thenReturn(BigInteger.valueOf(4001L));
        when(domainAllowlistRepository.saveAndFlush(any(DomainAllowlistEntity.class))).thenAnswer(inv -> {
            DomainAllowlistEntity entity = inv.getArgument(0);
            if (entity.getOptLockVersion() == null) {
                entity.setOptLockVersion(0L);
            }
            if (entity.getCreatedAt() == null) {
                entity.setCreatedAt(Instant.now());
            }
            entity.setUpdatedAt(Instant.now());
            return entity;
        });

        DomainAllowlistPersistenceService persistenceService = new DomainAllowlistPersistenceService(
                domainAllowlistRepository,
                trustedIdpRepository,
                userRepository,
                securityAuditService,
                idGenerator
        );
        roleGuard = org.mockito.Mockito.mock(com.techsophy.tsf.account.keycloak.role.NewUserGroupGuard.class);
        domainAllowlistService = new DomainAllowlistService(
                domainAllowlistRepository,
                persistenceService,
                roleGovernancePolicy,
                roleGuard
        );
    }

    @Test
    void createAndUpdateShouldRefuseDefaultRolesThatDoNotExistInKeycloakBeforeAnythingIsSaved() {
        org.mockito.Mockito.doThrow(new ApiException(ApiErrorCode.VALIDATION_FAILED, "Unknown Keycloak roles: no-such-role"))
                .when(roleGuard).requireRolesExist(any(), any());

        assertThatThrownBy(() -> domainAllowlistService.createDomainAllowlist(
                new CreateDomainAllowlistRequest("acme.invalid", "entra-acme", true, List.of("no-such-role")), APPROVER))
                .isInstanceOfSatisfying(ApiException.class,
                        ex -> assertThat(ex.errorCode()).isEqualTo(ApiErrorCode.VALIDATION_FAILED));

        DomainAllowlistEntity existing = entity(4002L, "acme.invalid", "entra-acme", false, List.of(), 0L);
        when(domainAllowlistRepository.findById(4002L)).thenReturn(Optional.of(existing));
        assertThatThrownBy(() -> domainAllowlistService.updateDomainAllowlist(
                4002L, new UpdateDomainAllowlistRequest(true, List.of("no-such-role"), 0L), APPROVER))
                .isInstanceOfSatisfying(ApiException.class,
                        ex -> assertThat(ex.errorCode()).isEqualTo(ApiErrorCode.VALIDATION_FAILED));

        verify(domainAllowlistRepository, org.mockito.Mockito.never()).saveAndFlush(any());
    }

    @Test
    void enablingAutoApproveWithoutNewRolesShouldRecheckTheRolesAlreadyStoredOnTheRule() {
        DomainAllowlistEntity existing = entity(4003L, "acme.invalid", "entra-acme", false, List.of("deleted-role"), 0L);
        when(domainAllowlistRepository.findById(4003L)).thenReturn(Optional.of(existing));
        org.mockito.Mockito.doThrow(new ApiException(ApiErrorCode.VALIDATION_FAILED, "Unknown Keycloak roles: deleted-role"))
                .when(roleGuard).requireRolesExist(any(), eq(List.of("deleted-role")));

        assertThatThrownBy(() -> domainAllowlistService.updateDomainAllowlist(
                4003L, new UpdateDomainAllowlistRequest(true, null, 0L), APPROVER))
                .isInstanceOfSatisfying(ApiException.class,
                        ex -> assertThat(ex.errorCode()).isEqualTo(ApiErrorCode.VALIDATION_FAILED));

        verify(roleGuard).requireRolesExist(any(), eq(List.of("deleted-role")));
        verify(domainAllowlistRepository, org.mockito.Mockito.never()).saveAndFlush(any());
    }

    @Test
    void switchingAutoApproveOffWithoutNewRolesShouldNotBlockOnStaleStoredRoles() {
        DomainAllowlistEntity existing = entity(4004L, "acme.invalid", "entra-acme", true, List.of("deleted-role"), 0L);
        when(domainAllowlistRepository.findById(4004L)).thenReturn(Optional.of(existing));

        try {
            domainAllowlistService.updateDomainAllowlist(
                    4004L, new UpdateDomainAllowlistRequest(false, null, 0L), APPROVER);
        } catch (RuntimeException ignored) {
            // the persistence layer is a mock; only the role check matters here
        }

        verify(roleGuard).requireRolesExist(any(), eq(List.of()));
    }

    @Test
    void listAndGetDomainAllowlistShouldSupportIdpFilterPaginationBoundsAnd404() {
        DomainAllowlistEntity e1 = entity(4001L, "acme.invalid", "entra-acme", true, List.of("editor"), 0L);
        when(domainAllowlistRepository.findAll(any(Pageable.class)))
                .thenReturn(new PageImpl<>(List.of(e1)));
        when(domainAllowlistRepository.findByIdpAlias(eq("entra-acme"), any(Pageable.class)))
                .thenReturn(new PageImpl<>(List.of(e1)));

        PageResponse<DomainAllowlistResponse> all = domainAllowlistService.listDomainAllowlist(null, 0, 20);
        assertThat(all.content()).hasSize(1);
        PageResponse<DomainAllowlistResponse> blankFilter = domainAllowlistService.listDomainAllowlist("  ", 0, 20);
        assertThat(blankFilter.content()).hasSize(1);
        PageResponse<DomainAllowlistResponse> filtered = domainAllowlistService.listDomainAllowlist(" entra-acme ", 0, 20);
        assertThat(filtered.content().getFirst().idpAlias()).isEqualTo("entra-acme");

        for (int badPage : List.of(-1, -5)) {
            assertThatThrownBy(() -> domainAllowlistService.listDomainAllowlist(null, badPage, 20))
                    .isInstanceOf(ApiException.class)
                    .satisfies(ex -> assertThat(((ApiException) ex).errorCode())
                            .isEqualTo(ApiErrorCode.VALIDATION_FAILED));
        }
        for (int badSize : List.of(0, -1, 101)) {
            assertThatThrownBy(() -> domainAllowlistService.listDomainAllowlist(null, 0, badSize))
                    .isInstanceOf(ApiException.class)
                    .satisfies(ex -> assertThat(((ApiException) ex).errorCode())
                            .isEqualTo(ApiErrorCode.VALIDATION_FAILED));
        }

        when(domainAllowlistRepository.findById(4001L)).thenReturn(Optional.of(e1));
        assertThat(domainAllowlistService.getDomainAllowlist(4001L).domainName()).isEqualTo("acme.invalid");

        when(domainAllowlistRepository.findById(9999L)).thenReturn(Optional.empty());
        assertThatThrownBy(() -> domainAllowlistService.getDomainAllowlist(9999L))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> assertThat(((ApiException) ex).errorCode())
                        .isEqualTo(ApiErrorCode.RESOURCE_NOT_FOUND));
    }

    @Test
    void createDomainAllowlistShouldNormalizeValidateTier3AndEnforceIdpAndDuplicateChecks() {
        TrustedIdpEntity enabledIdp = trustedIdp("entra-acme", true);
        when(trustedIdpRepository.findByIdpAlias("entra-acme")).thenReturn(Optional.of(enabledIdp));
        when(domainAllowlistRepository.existsByDomainNameAndIdpAlias("corp.acme.invalid", "entra-acme"))
                .thenReturn(false);

        CreateDomainAllowlistRequest req = new CreateDomainAllowlistRequest(
                "Corp.Acme.Invalid",
                "entra-acme",
                true,
                List.of("awgment-user", "editor", "editor")
        );
        DomainAllowlistResponse created = domainAllowlistService.createDomainAllowlist(req, APPROVER);
        assertThat(created.id()).isEqualTo(4001L);
        assertThat(created.domainName()).isEqualTo("corp.acme.invalid");
        assertThat(created.autoApprove()).isTrue();
        assertThat(created.defaultRoles()).containsExactly("awgment-user", "editor");

        verify(roleGovernancePolicy).assertStrictlyTier3Roles(REALM, List.of("awgment-user", "editor"));
        verify(securityAuditService).record(
                eq("DOMAIN_ALLOWLIST_CREATED"),
                eq("DOMAIN_ALLOWLIST"),
                eq("4001"),
                eq(AuditOutcome.SUCCESS),
                eq(APPROVER.subject()),
                eq(9001L),
                any()
        );

        // Missing IdP -> 400 VALIDATION_FAILED
        when(trustedIdpRepository.findByIdpAlias("missing-idp")).thenReturn(Optional.empty());
        assertThatThrownBy(() -> domainAllowlistService.createDomainAllowlist(
                new CreateDomainAllowlistRequest("acme.invalid", "missing-idp", false, null), APPROVER))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> assertThat(((ApiException) ex).errorCode())
                        .isEqualTo(ApiErrorCode.VALIDATION_FAILED));

        // Disabled IdP -> 403 IDP_TRUST_REVOKED
        TrustedIdpEntity disabledIdp = trustedIdp("disabled-idp", false);
        when(trustedIdpRepository.findByIdpAlias("disabled-idp")).thenReturn(Optional.of(disabledIdp));
        assertThatThrownBy(() -> domainAllowlistService.createDomainAllowlist(
                new CreateDomainAllowlistRequest("acme.invalid", "disabled-idp", true, List.of("editor")), APPROVER))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> assertThat(((ApiException) ex).errorCode())
                        .isEqualTo(ApiErrorCode.IDP_TRUST_REVOKED));

        // Duplicate (domainName, idpAlias) -> 409 DUPLICATE_RESOURCE
        when(domainAllowlistRepository.existsByDomainNameAndIdpAlias("corp.acme.invalid", "entra-acme"))
                .thenReturn(true);
        assertThatThrownBy(() -> domainAllowlistService.createDomainAllowlist(
                new CreateDomainAllowlistRequest("corp.acme.invalid", "entra-acme", false, List.of()), APPROVER))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> assertThat(((ApiException) ex).errorCode())
                        .isEqualTo(ApiErrorCode.DUPLICATE_RESOURCE));

        // Tier 0/1/2 escalation in defaultRoles -> 403 ROLE_ESCALATION_FORBIDDEN
        doThrow(new ApiException(ApiErrorCode.ROLE_ESCALATION_FORBIDDEN, "tier 2 forbidden"))
                .when(roleGovernancePolicy).assertStrictlyTier3Roles(REALM, List.of("awgment-account-read"));
        assertThatThrownBy(() -> domainAllowlistService.createDomainAllowlist(
                new CreateDomainAllowlistRequest("acme.invalid", "entra-acme", true,
                        List.of("awgment-account-read")), APPROVER))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> assertThat(((ApiException) ex).errorCode())
                        .isEqualTo(ApiErrorCode.ROLE_ESCALATION_FORBIDDEN));
    }

    @Test
    void createDomainAllowlistShouldRejectMalformedDomainsInvalidAliasesAndBadDefaultRoles() {
        String ipv4Like = String.join(".", "192", "0", "2", "1");
        String emailLike = "alice" + "@" + "acme.invalid";
        String overlongLabel = "a".repeat(64) + ".invalid";
        String overlongDomain = ("a".repeat(50) + ".").repeat(5) + "com"; // > 253 chars

        for (String badDomain : Arrays.asList(
                null, "", "   ", "localhost", "acme", "*.acme.invalid", emailLike,
                "acme .invalid", " acme.invalid", "acme.invalid ", "acme.invalid\n",
                ".acme.invalid", "acme.invalid.", "acme..invalid", "-acme.invalid",
                "acme-.invalid", "acme.123", ipv4Like, overlongLabel, overlongDomain)) {
            assertThatThrownBy(() -> domainAllowlistService.createDomainAllowlist(
                    new CreateDomainAllowlistRequest(badDomain, "entra-acme", false, List.of()), APPROVER))
                    .as("Expected 400 VALIDATION_FAILED for domainName='%s'", badDomain)
                    .isInstanceOf(ApiException.class)
                    .satisfies(ex -> assertThat(((ApiException) ex).errorCode())
                            .isEqualTo(ApiErrorCode.VALIDATION_FAILED));
        }

        // Invalid idpAlias & role list edge cases
        assertThatThrownBy(() -> domainAllowlistService.createDomainAllowlist(
                new CreateDomainAllowlistRequest("acme.invalid", "Invalid_Alias", false, List.of()), APPROVER))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> assertThat(((ApiException) ex).errorCode()).isEqualTo(ApiErrorCode.VALIDATION_FAILED));

        assertThatThrownBy(() -> domainAllowlistService.createDomainAllowlist(
                new CreateDomainAllowlistRequest("acme.invalid", "entra-acme", false,
                        Arrays.asList("editor", null)), APPROVER))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> assertThat(((ApiException) ex).errorCode()).isEqualTo(ApiErrorCode.VALIDATION_FAILED));

        assertThatThrownBy(() -> domainAllowlistService.createDomainAllowlist(
                new CreateDomainAllowlistRequest("acme.invalid", "entra-acme", false, List.of("  ")), APPROVER))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> assertThat(((ApiException) ex).errorCode()).isEqualTo(ApiErrorCode.VALIDATION_FAILED));

        assertThatThrownBy(() -> domainAllowlistService.createDomainAllowlist(
                new CreateDomainAllowlistRequest("acme.invalid", "entra-acme", false,
                        List.of("r".repeat(256))), APPROVER))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> assertThat(((ApiException) ex).errorCode()).isEqualTo(ApiErrorCode.VALIDATION_FAILED));

        List<String> tooManyRoles = new ArrayList<>();
        for (int i = 0; i < 101; i++) {
            tooManyRoles.add("role-" + i);
        }
        assertThatThrownBy(() -> domainAllowlistService.createDomainAllowlist(
                new CreateDomainAllowlistRequest("acme.invalid", "entra-acme", false, tooManyRoles), APPROVER))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> assertThat(((ApiException) ex).errorCode()).isEqualTo(ApiErrorCode.VALIDATION_FAILED));

        verifyNoInteractions(roleGovernancePolicy, trustedIdpRepository);
    }

    @Test
    void updateAndDeleteDomainAllowlistShouldEnforceVersionTier3EnabledIdpAndAudit() {
        DomainAllowlistEntity existing = entity(
                4001L, "acme.invalid", "entra-acme", false, List.of("editor"), 3L);
        when(domainAllowlistRepository.findById(4001L)).thenReturn(Optional.of(existing));
        when(trustedIdpRepository.findByIdpAlias("entra-acme"))
                .thenReturn(Optional.of(trustedIdp("entra-acme", true)));

        // Enable autoApprove preserving existing defaultRoles
        DomainAllowlistResponse updated = domainAllowlistService.updateDomainAllowlist(
                4001L, new UpdateDomainAllowlistRequest(true, null, 3L), APPROVER);
        assertThat(updated.autoApprove()).isTrue();
        assertThat(updated.defaultRoles()).containsExactly("editor");
        verify(roleGovernancePolicy).assertStrictlyTier3Roles(REALM, List.of("editor"));
        verify(securityAuditService).record(
                eq("DOMAIN_ALLOWLIST_UPDATED"), eq("DOMAIN_ALLOWLIST"), eq("4001"),
                eq(AuditOutcome.SUCCESS), eq(APPROVER.subject()), eq(9001L), any());

        // Stale version -> 409 CONCURRENT_MODIFICATION
        assertThatThrownBy(() -> domainAllowlistService.updateDomainAllowlist(
                4001L, new UpdateDomainAllowlistRequest(true, List.of("viewer"), 1L), APPROVER))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> assertThat(((ApiException) ex).errorCode())
                        .isEqualTo(ApiErrorCode.CONCURRENT_MODIFICATION));

        // Disabled IdP blocks enabling autoApprove -> 403 IDP_TRUST_REVOKED
        when(trustedIdpRepository.findByIdpAlias("entra-acme"))
                .thenReturn(Optional.of(trustedIdp("entra-acme", false)));
        assertThatThrownBy(() -> domainAllowlistService.updateDomainAllowlist(
                4001L, new UpdateDomainAllowlistRequest(true, List.of("viewer"), 3L), APPROVER))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> assertThat(((ApiException) ex).errorCode())
                        .isEqualTo(ApiErrorCode.IDP_TRUST_REVOKED));

        // Turning autoApprove=false succeeds even when IdP is disabled
        DomainAllowlistResponse disabledAuto = domainAllowlistService.updateDomainAllowlist(
                4001L, new UpdateDomainAllowlistRequest(false, List.of("viewer"), 3L), APPROVER);
        assertThat(disabledAuto.autoApprove()).isFalse();
        assertThat(disabledAuto.defaultRoles()).containsExactly("viewer");

        // Tier 1/2 role rejected on update
        doThrow(new ApiException(ApiErrorCode.ROLE_ESCALATION_FORBIDDEN, "forbidden"))
                .when(roleGovernancePolicy).assertStrictlyTier3Roles(REALM, List.of("awgment-account-admin"));
        assertThatThrownBy(() -> domainAllowlistService.updateDomainAllowlist(
                4001L, new UpdateDomainAllowlistRequest(false, List.of("awgment-account-admin"), 3L), APPROVER))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> assertThat(((ApiException) ex).errorCode())
                        .isEqualTo(ApiErrorCode.ROLE_ESCALATION_FORBIDDEN));

        // Delete 404 & success
        when(domainAllowlistRepository.findById(9999L)).thenReturn(Optional.empty());
        assertThatThrownBy(() -> domainAllowlistService.deleteDomainAllowlist(9999L, APPROVER))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> assertThat(((ApiException) ex).errorCode())
                        .isEqualTo(ApiErrorCode.RESOURCE_NOT_FOUND));

        // Update 404, missing IdP when autoApprove=true, autoApprove=false with null defaultRoles, and null roles DTO
        assertThatThrownBy(() -> domainAllowlistService.updateDomainAllowlist(
                9999L, new UpdateDomainAllowlistRequest(false, null, 0L), APPROVER))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> assertThat(((ApiException) ex).errorCode())
                        .isEqualTo(ApiErrorCode.RESOURCE_NOT_FOUND));

        when(trustedIdpRepository.findByIdpAlias("entra-acme")).thenReturn(Optional.empty());
        assertThatThrownBy(() -> domainAllowlistService.updateDomainAllowlist(
                4001L, new UpdateDomainAllowlistRequest(true, List.of("viewer"), 3L), APPROVER))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> assertThat(((ApiException) ex).errorCode())
                        .isEqualTo(ApiErrorCode.IDP_TRUST_REVOKED));

        DomainAllowlistResponse keepRolesDisabled = domainAllowlistService.updateDomainAllowlist(
                4001L, new UpdateDomainAllowlistRequest(false, null, 3L), APPROVER);
        assertThat(keepRolesDisabled.autoApprove()).isFalse();

        DomainAllowlistResponse nullRolesDto = new DomainAllowlistResponse(
                4001L, "acme.invalid", "entra-acme", false, null, 3L, Instant.now(), Instant.now());
        assertThat(nullRolesDto.defaultRoles()).isEmpty();

        DomainAllowlistEntity lifecycleEdge = new DomainAllowlistEntity();
        lifecycleEdge.onCreate();
        assertThat(lifecycleEdge.getDomainName()).isNull();
        assertThat(lifecycleEdge.getDefaultRoles()).isEmpty();
        lifecycleEdge.setDomainName("EDGE.ACME.INVALID");
        lifecycleEdge.onUpdate();
        assertThat(lifecycleEdge.getDomainName()).isEqualTo("edge.acme.invalid");

        domainAllowlistService.deleteDomainAllowlist(4001L, APPROVER);
        verify(domainAllowlistRepository).delete(existing);
        verify(domainAllowlistRepository).flush();
        verify(securityAuditService).record(
                eq("DOMAIN_ALLOWLIST_DELETED"), eq("DOMAIN_ALLOWLIST"), eq("4001"),
                eq(AuditOutcome.SUCCESS), eq(APPROVER.subject()), eq(9001L), any());
    }

    private static TrustedIdpEntity trustedIdp(String alias, boolean enabled) {
        TrustedIdpEntity idp = new TrustedIdpEntity();
        idp.setId(3001L);
        idp.setIdpAlias(alias);
        idp.setEnabled(enabled);
        return idp;
    }

    private static DomainAllowlistEntity entity(
            Long id, String domain, String alias, boolean autoApprove, List<String> roles, long version) {
        DomainAllowlistEntity entity = new DomainAllowlistEntity();
        entity.setId(id);
        entity.setDomainName(domain);
        entity.setIdpAlias(alias);
        entity.setAutoApprove(autoApprove);
        entity.setDefaultRoles(new ArrayList<>(roles));
        entity.setOptLockVersion(version);
        entity.setCreatedAt(Instant.now());
        entity.setUpdatedAt(Instant.now());
        return entity;
    }
}
