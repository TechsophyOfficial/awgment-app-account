package com.techsophy.tsf.account.idp;

import com.techsophy.idgenerator.IdGeneratorImpl;
import com.techsophy.tsf.account.audit.AuditOutcome;
import com.techsophy.tsf.account.audit.SecurityAuditService;
import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import com.techsophy.tsf.account.idp.dto.CreateTrustedIdpRequest;
import com.techsophy.tsf.account.idp.dto.TrustedIdpResponse;
import com.techsophy.tsf.account.idp.dto.UpdateTrustedIdpRequest;
import com.techsophy.tsf.account.keycloak.KeycloakRealmClient;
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
import java.util.List;
import java.util.Optional;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

class TrustedIdpServiceTest {

    private static final String REALM = "acme";
    private static final CallerPrincipal APPROVER = new CallerPrincipal(
            "approver-sub-1", REALM, Set.of("awgment-account-admin"), false);

    private TrustedIdpRepository trustedIdpRepository;
    private DomainAllowlistRepository domainAllowlistRepository;
    private UserRepository userRepository;
    private KeycloakRealmClient keycloakRealmClient;
    private SecurityAuditService securityAuditService;
    private IdGeneratorImpl idGenerator;
    private TrustedIdpService trustedIdpService;

    @BeforeEach
    void setUp() {
        trustedIdpRepository = mock(TrustedIdpRepository.class);
        domainAllowlistRepository = mock(DomainAllowlistRepository.class);
        userRepository = mock(UserRepository.class);
        keycloakRealmClient = mock(KeycloakRealmClient.class);
        securityAuditService = mock(SecurityAuditService.class);
        idGenerator = mock(IdGeneratorImpl.class);

        UserEntity approverEntity = new UserEntity();
        approverEntity.setId(9001L);
        when(userRepository.findByKeycloakSub("approver-sub-1")).thenReturn(Optional.of(approverEntity));

        when(idGenerator.nextId()).thenReturn(BigInteger.valueOf(3001L));
        when(trustedIdpRepository.saveAndFlush(any(TrustedIdpEntity.class))).thenAnswer(inv -> {
            TrustedIdpEntity entity = inv.getArgument(0);
            if (entity.getOptLockVersion() == null) {
                entity.setOptLockVersion(0L);
            }
            if (entity.getCreatedAt() == null) {
                entity.setCreatedAt(Instant.now());
            }
            entity.setUpdatedAt(Instant.now());
            return entity;
        });

        TrustedIdpPersistenceService persistenceService = new TrustedIdpPersistenceService(
                trustedIdpRepository,
                domainAllowlistRepository,
                userRepository,
                securityAuditService,
                idGenerator
        );
        trustedIdpService = new TrustedIdpService(
                trustedIdpRepository,
                persistenceService,
                keycloakRealmClient
        );
    }

    @Test
    void listAndGetTrustedIdpsShouldPaginateValidateBoundsAndThrow404WhenMissing() {
        TrustedIdpEntity entra = entity(3001L, "entra-acme", "tid-1", "idp_tenant_id", true, 0L);
        when(trustedIdpRepository.findAll(any(Pageable.class)))
                .thenReturn(new PageImpl<>(List.of(entra)));

        PageResponse<TrustedIdpResponse> page = trustedIdpService.listTrustedIdps(0, 20);
        assertThat(page.content()).hasSize(1);
        assertThat(page.content().getFirst().idpAlias()).isEqualTo("entra-acme");

        for (int badPage : List.of(-1, -10)) {
            assertThatThrownBy(() -> trustedIdpService.listTrustedIdps(badPage, 20))
                    .isInstanceOf(ApiException.class)
                    .satisfies(ex -> assertThat(((ApiException) ex).errorCode())
                            .isEqualTo(ApiErrorCode.VALIDATION_FAILED));
        }
        for (int badSize : List.of(0, -1, 101)) {
            assertThatThrownBy(() -> trustedIdpService.listTrustedIdps(0, badSize))
                    .isInstanceOf(ApiException.class)
                    .satisfies(ex -> assertThat(((ApiException) ex).errorCode())
                            .isEqualTo(ApiErrorCode.VALIDATION_FAILED));
        }

        when(trustedIdpRepository.findById(3001L)).thenReturn(Optional.of(entra));
        assertThat(trustedIdpService.getTrustedIdp(3001L).externalTenantId()).isEqualTo("tid-1");

        when(trustedIdpRepository.findById(9999L)).thenReturn(Optional.empty());
        assertThatThrownBy(() -> trustedIdpService.getTrustedIdp(9999L))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> assertThat(((ApiException) ex).errorCode())
                        .isEqualTo(ApiErrorCode.RESOURCE_NOT_FOUND));
    }

    @Test
    void createTrustedIdpShouldValidateInputsCheckKeycloakOutsideTxRejectDuplicatesAndAudit() {
        when(keycloakRealmClient.existsIdentityProvider(REALM, "entra-acme")).thenReturn(true);
        when(trustedIdpRepository.findByIdpAlias("entra-acme")).thenReturn(Optional.empty());

        // Missing tenant pin is rejected before any Keycloak call (nOAuth / multi-tenant IdP hardening)
        assertThatThrownBy(() -> trustedIdpService.createTrustedIdp(
                new CreateTrustedIdpRequest("entra-acme", null, null, true), APPROVER))
                .isInstanceOf(ApiException.class)
                .hasMessageContaining("externalTenantId is required")
                .satisfies(ex -> assertThat(((ApiException) ex).errorCode())
                        .isEqualTo(ApiErrorCode.VALIDATION_FAILED));
        org.mockito.Mockito.verifyNoInteractions(keycloakRealmClient);

        CreateTrustedIdpRequest defaultReq = new CreateTrustedIdpRequest(
                "entra-acme", "tid-default", "   ", null);
        TrustedIdpResponse created = trustedIdpService.createTrustedIdp(defaultReq, APPROVER);

        assertThat(created.id()).isEqualTo(3001L);
        assertThat(created.idpAlias()).isEqualTo("entra-acme");
        assertThat(created.externalTenantId()).isEqualTo("tid-default");
        assertThat(created.tenantClaimName()).isEqualTo("idp_tenant_id");
        assertThat(created.enabled()).isTrue();
        verify(keycloakRealmClient).existsIdentityProvider(REALM, "entra-acme");
        verify(securityAuditService).record(
                eq("TRUSTED_IDP_CREATED"),
                eq("TRUSTED_IDP"),
                eq("3001"),
                eq(AuditOutcome.SUCCESS),
                eq(APPROVER.subject()),
                eq(9001L),
                argThat(meta -> "entra-acme".equals(meta.get("idpAlias"))
                        && Boolean.TRUE.equals(meta.get("enabled")))
        );

        // Custom claim name & explicit false enabled
        when(keycloakRealmClient.existsIdentityProvider(REALM, "google.corp")).thenReturn(true);
        CreateTrustedIdpRequest customReq = new CreateTrustedIdpRequest(
                "google.corp", "acme.invalid", "hd", false);
        TrustedIdpResponse customCreated = trustedIdpService.createTrustedIdp(customReq, APPROVER);
        assertThat(customCreated.tenantClaimName()).isEqualTo("hd");
        assertThat(customCreated.externalTenantId()).isEqualTo("acme.invalid");
        assertThat(customCreated.enabled()).isFalse();

        // Absent in Keycloak -> 400 VALIDATION_FAILED
        when(keycloakRealmClient.existsIdentityProvider(REALM, "missing-kc-idp")).thenReturn(false);
        assertThatThrownBy(() -> trustedIdpService.createTrustedIdp(
                new CreateTrustedIdpRequest("missing-kc-idp", "tid-x", null, true), APPROVER))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> assertThat(((ApiException) ex).errorCode())
                        .isEqualTo(ApiErrorCode.VALIDATION_FAILED));

        // Duplicate idpAlias -> 409 DUPLICATE_RESOURCE
        when(trustedIdpRepository.findByIdpAlias("entra-acme"))
                .thenReturn(Optional.of(entity(3001L, "entra-acme", "tid-1", "idp_tenant_id", true, 0L)));
        assertThatThrownBy(() -> trustedIdpService.createTrustedIdp(
                new CreateTrustedIdpRequest("entra-acme", "tid-1", "idp_tenant_id", true), APPROVER))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> assertThat(((ApiException) ex).errorCode())
                        .isEqualTo(ApiErrorCode.DUPLICATE_RESOURCE));

        // Invalid idpAlias / tenantClaimName / externalTenantId rejected before Keycloak call
        org.mockito.Mockito.clearInvocations(keycloakRealmClient);
        for (String badAlias : List.of("", " ", "a", "Entra-Acme", "-bad", "bad space",
                "a".repeat(101), "bad/alias", "bad" + "@" + "alias", "bad\nalias")) {
            assertThatThrownBy(() -> trustedIdpService.createTrustedIdp(
                    new CreateTrustedIdpRequest(badAlias, null, null, true), APPROVER))
                    .isInstanceOf(ApiException.class)
                    .satisfies(ex -> assertThat(((ApiException) ex).errorCode())
                            .isEqualTo(ApiErrorCode.VALIDATION_FAILED));
        }
        for (String badClaim : List.of("bad claim", "claim!", "x".repeat(65), "claim\n")) {
            assertThatThrownBy(() -> trustedIdpService.createTrustedIdp(
                    new CreateTrustedIdpRequest("entra-acme", null, badClaim, true), APPROVER))
                    .isInstanceOf(ApiException.class)
                    .satisfies(ex -> assertThat(((ApiException) ex).errorCode())
                            .isEqualTo(ApiErrorCode.VALIDATION_FAILED));
        }
        for (String badExtTid : List.of("", "   ", "x".repeat(129), "tid\nwith\rcrlf")) {
            assertThatThrownBy(() -> trustedIdpService.createTrustedIdp(
                    new CreateTrustedIdpRequest("entra-acme", badExtTid, null, true), APPROVER))
                    .isInstanceOf(ApiException.class)
                    .satisfies(ex -> assertThat(((ApiException) ex).errorCode())
                            .isEqualTo(ApiErrorCode.VALIDATION_FAILED));
        }
        verifyNoInteractions(keycloakRealmClient);
    }

    @Test
    void updateTrustedIdpShouldEnforceVersionCheckAuditRevocationVsUpdateAndValidateClaims() {
        TrustedIdpEntity existing = entity(3001L, "entra-acme", "tid-1", "idp_tenant_id", true, 2L);
        when(trustedIdpRepository.findById(3001L)).thenReturn(Optional.of(existing));

        // Disabling (true -> false) audits TRUSTED_IDP_REVOKED and preserves externalTenantId/claim when null
        TrustedIdpResponse revoked = trustedIdpService.updateTrustedIdp(
                3001L, new UpdateTrustedIdpRequest(null, null, false, 2L), APPROVER);
        assertThat(revoked.enabled()).isFalse();
        assertThat(revoked.externalTenantId()).isEqualTo("tid-1");
        assertThat(revoked.tenantClaimName()).isEqualTo("idp_tenant_id");
        verify(securityAuditService).record(
                eq("TRUSTED_IDP_REVOKED"), eq("TRUSTED_IDP"), eq("3001"),
                eq(AuditOutcome.SUCCESS), eq(APPROVER.subject()), eq(9001L), any());

        // Re-enabling (false -> true) + updating externalTenantId and claim audits TRUSTED_IDP_UPDATED
        existing.setEnabled(false);
        existing.setOptLockVersion(3L);
        TrustedIdpResponse updated = trustedIdpService.updateTrustedIdp(
                3001L, new UpdateTrustedIdpRequest("tid-2", "tid", true, 3L), APPROVER);
        assertThat(updated.enabled()).isTrue();
        assertThat(updated.externalTenantId()).isEqualTo("tid-2");
        assertThat(updated.tenantClaimName()).isEqualTo("tid");
        verify(securityAuditService).record(
                eq("TRUSTED_IDP_UPDATED"), eq("TRUSTED_IDP"), eq("3001"),
                eq(AuditOutcome.SUCCESS), eq(APPROVER.subject()), eq(9001L), any());

        // Blank non-null externalTenantId must be rejected with 400 VALIDATION_FAILED without wiping existing pin
        for (String blankTid : List.of("", "   ")) {
            assertThatThrownBy(() -> trustedIdpService.updateTrustedIdp(
                    3001L, new UpdateTrustedIdpRequest(blankTid, "tid", true, 3L), APPROVER))
                    .isInstanceOf(ApiException.class)
                    .satisfies(ex -> assertThat(((ApiException) ex).errorCode())
                            .isEqualTo(ApiErrorCode.VALIDATION_FAILED));
        }
        assertThat(existing.getExternalTenantId()).isEqualTo("tid-2");

        // Stale version -> 409 CONCURRENT_MODIFICATION
        assertThatThrownBy(() -> trustedIdpService.updateTrustedIdp(
                3001L, new UpdateTrustedIdpRequest("tid-2", "tid", true, 1L), APPROVER))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> assertThat(((ApiException) ex).errorCode())
                        .isEqualTo(ApiErrorCode.CONCURRENT_MODIFICATION));

        // Blank or invalid tenantClaimName -> 400 VALIDATION_FAILED
        for (String badClaim : List.of("", "   ", "bad claim", "x".repeat(65))) {
            assertThatThrownBy(() -> trustedIdpService.updateTrustedIdp(
                    3001L, new UpdateTrustedIdpRequest("tid-2", badClaim, true, 3L), APPROVER))
                    .isInstanceOf(ApiException.class)
                    .satisfies(ex -> assertThat(((ApiException) ex).errorCode())
                            .isEqualTo(ApiErrorCode.VALIDATION_FAILED));
        }

        // Missing ID -> 404 RESOURCE_NOT_FOUND
        when(trustedIdpRepository.findById(9999L)).thenReturn(Optional.empty());
        assertThatThrownBy(() -> trustedIdpService.updateTrustedIdp(
                9999L, new UpdateTrustedIdpRequest("tid", "tid", true, 0L), APPROVER))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> assertThat(((ApiException) ex).errorCode())
                        .isEqualTo(ApiErrorCode.RESOURCE_NOT_FOUND));
    }

    @Test
    void deleteTrustedIdpShouldBlockWhenReferencedByAllowlistAndAuditDeleteWhenUnused() {
        TrustedIdpEntity existing = entity(3001L, "entra-acme", "tid-1", "idp_tenant_id", true, 0L);
        when(trustedIdpRepository.findById(3001L)).thenReturn(Optional.of(existing));
        when(trustedIdpRepository.findById(9999L)).thenReturn(Optional.empty());

        assertThatThrownBy(() -> trustedIdpService.deleteTrustedIdp(9999L, APPROVER))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> assertThat(((ApiException) ex).errorCode())
                        .isEqualTo(ApiErrorCode.RESOURCE_NOT_FOUND));

        when(domainAllowlistRepository.existsByIdpAlias("entra-acme")).thenReturn(true);
        assertThatThrownBy(() -> trustedIdpService.deleteTrustedIdp(3001L, APPROVER))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> assertThat(((ApiException) ex).errorCode())
                        .isEqualTo(ApiErrorCode.INVALID_STATE_TRANSITION));
        verify(trustedIdpRepository, never()).delete(any());

        when(domainAllowlistRepository.existsByIdpAlias("entra-acme")).thenReturn(false);
        trustedIdpService.deleteTrustedIdp(3001L, APPROVER);
        verify(trustedIdpRepository).delete(existing);
        verify(trustedIdpRepository).flush();
        verify(securityAuditService).record(
                eq("TRUSTED_IDP_DELETED"), eq("TRUSTED_IDP"), eq("3001"),
                eq(AuditOutcome.SUCCESS), eq(APPROVER.subject()), eq(9001L), any());

        // Null/blank caller subject skips userRepository lookup -> actorUserId null; null tenantClaimName preserves existing claim
        TrustedIdpResponse keepClaim = trustedIdpService.updateTrustedIdp(
                3001L, new UpdateTrustedIdpRequest("tid-3", null, false, 0L),
                new CallerPrincipal(null, REALM, Set.of("awgment-account-admin"), false));
        assertThat(keepClaim.tenantClaimName()).isEqualTo("idp_tenant_id");
        trustedIdpService.deleteTrustedIdp(
                3001L, new CallerPrincipal("  ", REALM, Set.of("awgment-account-admin"), false));
    }

    private static TrustedIdpEntity entity(
            Long id, String alias, String extTid, String claim, boolean enabled, long version) {
        TrustedIdpEntity entity = new TrustedIdpEntity();
        entity.setId(id);
        entity.setIdpAlias(alias);
        entity.setExternalTenantId(extTid);
        entity.setTenantClaimName(claim);
        entity.setEnabled(enabled);
        entity.setOptLockVersion(version);
        entity.setCreatedAt(Instant.now());
        entity.setUpdatedAt(Instant.now());
        return entity;
    }
}
