package com.techsophy.tsf.account.keycloak;

import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import com.techsophy.tsf.account.outbox.OutboxProperties;
import com.techsophy.tsf.account.security.AwgmentSecurityProperties;
import com.techsophy.tsf.account.user.IdentitySource;
import com.techsophy.tsf.account.user.UserStatus;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import jakarta.ws.rs.NotFoundException;
import jakarta.ws.rs.core.Response;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.keycloak.admin.client.Keycloak;
import org.keycloak.admin.client.resource.ClientResource;
import org.keycloak.admin.client.resource.ClientsResource;
import org.keycloak.admin.client.resource.RealmResource;
import org.keycloak.admin.client.resource.RoleByIdResource;
import org.keycloak.admin.client.resource.RoleMappingResource;
import org.keycloak.admin.client.resource.RoleScopeResource;
import org.keycloak.admin.client.resource.RolesResource;
import org.keycloak.admin.client.resource.UserResource;
import org.keycloak.admin.client.resource.UsersResource;
import org.keycloak.representations.idm.ClientMappingsRepresentation;
import org.keycloak.representations.idm.ClientRepresentation;
import org.keycloak.representations.idm.MappingsRepresentation;
import org.keycloak.representations.idm.RoleRepresentation;
import org.keycloak.representations.idm.UserRepresentation;
import org.mockito.ArgumentCaptor;

import java.net.URI;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class KeycloakAdminUserSyncClientTest {

    private KeycloakAdminProperties adminProperties;
    private AwgmentSecurityProperties securityProperties;
    private OutboxProperties outboxProperties;
    private SimpleMeterRegistry meterRegistry;

    private Keycloak keycloak;
    private RealmResource realmResource;
    private UsersResource usersResource;
    private ClientsResource clientsResource;
    private ClientResource trustedClientResource;
    private RolesResource realmRolesResource;
    private RolesResource trustedClientRolesResource;
    private RoleByIdResource roleByIdResource;

    @BeforeEach
    void setUp() {
        adminProperties = new KeycloakAdminProperties();
        adminProperties.setServerUrl("http://localhost:8080");
        adminProperties.setClientSecret("sync-secret");
        adminProperties.setConnectTimeoutMs(9000);
        adminProperties.setReadTimeoutMs(9500);

        securityProperties = new AwgmentSecurityProperties();
        securityProperties.setTrustedClientId("awgment-account");

        outboxProperties = new OutboxProperties();
        outboxProperties.setSyncRevokeTimeoutMs(1000L);
        meterRegistry = new SimpleMeterRegistry();

        keycloak = mock(Keycloak.class);
        realmResource = mock(RealmResource.class);
        usersResource = mock(UsersResource.class);
        clientsResource = mock(ClientsResource.class);
        trustedClientResource = mock(ClientResource.class);
        realmRolesResource = mock(RolesResource.class);
        trustedClientRolesResource = mock(RolesResource.class);
        roleByIdResource = mock(RoleByIdResource.class);

        when(keycloak.realm("acme")).thenReturn(realmResource);
        when(realmResource.users()).thenReturn(usersResource);
        when(realmResource.clients()).thenReturn(clientsResource);
        when(realmResource.roles()).thenReturn(realmRolesResource);
        when(realmResource.rolesById()).thenReturn(roleByIdResource);

        ClientRepresentation trustedClientRep = new ClientRepresentation();
        trustedClientRep.setId("client-uuid-awgment");
        trustedClientRep.setClientId("awgment-account");
        when(clientsResource.findByClientId("awgment-account")).thenReturn(List.of(trustedClientRep));
        when(clientsResource.get("client-uuid-awgment")).thenReturn(trustedClientResource);
        when(trustedClientResource.roles()).thenReturn(trustedClientRolesResource);
    }

    @Test
    void shouldClampTimeoutsBelowLeaseTtlAndCloseSharedClient() {
        KeycloakAdminProperties oversized = new KeycloakAdminProperties();
        oversized.setServerUrl("");
        oversized.setConnectTimeoutMs(50 * 1000);
        oversized.setReadTimeoutMs(60 * 1000);

        AtomicReference<KeycloakAdminProperties> capturedProps = new AtomicReference<>();
        KeycloakAdminUserSyncClient client = new KeycloakAdminUserSyncClient(
                oversized,
                securityProperties,
                outboxProperties,
                meterRegistry,
                props -> {
                    capturedProps.set(props);
                    return keycloak;
                },
                true
        );

        when(keycloak.isClosed()).thenReturn(false);
        when(usersResource.searchByUsername("alice", true)).thenReturn(List.of());
        Response createdResp = Response.created(URI.create("http://localhost:8080/admin/realms/acme/users/sub-new")).build();
        when(usersResource.create(any(UserRepresentation.class))).thenReturn(createdResp);
        UserResource createdUserRes = mock(UserResource.class);
        RoleMappingResource roleMappingRes = mockRoleMappings(List.of(), List.of());
        when(usersResource.get("sub-new")).thenReturn(createdUserRes);
        when(createdUserRes.roles()).thenReturn(roleMappingRes);

        UserReconcilePayload payload = new UserReconcilePayload(
                101L, null, "alice", "alice" + "@" + "acme.invalid",
                "Alice", "Smith", "fr", UserStatus.ACTIVE, IdentitySource.KEYCLOAK_LOCAL,
                null, 1L
        );
        ReconcileResult result = client.reconcileUser("acme", payload);
        assertThat(result.keycloakSub()).isEqualTo("sub-new");
        assertThat(result.fenced()).isFalse();

        assertThat(capturedProps.get().getConnectTimeoutMs()).isLessThanOrEqualTo(9500);
        assertThat(capturedProps.get().getReadTimeoutMs()).isLessThanOrEqualTo(9500);
        assertThat(capturedProps.get().getServerUrl()).isEqualTo("http://localhost:8080");

        client.close();
        verify(keycloak).close();
    }

    @Test
    void reconcileUserShouldCreateWithoutPasswordsAndConvergeRolesWithoutStrippingDefaults() {
        KeycloakAdminUserSyncClient client = newClient(false);
        when(usersResource.searchByUsername("alice", true)).thenReturn(List.of());
        Response createdResp = Response.created(URI.create("http://localhost:8080/admin/realms/acme/users/kc-uuid-1")).build();
        when(usersResource.create(any(UserRepresentation.class))).thenReturn(createdResp);

        RoleRepresentation defaultRole = role("r-def", "default-roles-acme", false);
        RoleRepresentation awgUser = role("r-usr", "awgment-user", false);
        RoleRepresentation awgRead = role("r-read", "awgment-account-read", false);
        RoleRepresentation staleRole = role("r-old", "awgment-account-delete", false);
        when(realmRolesResource.list()).thenReturn(List.of(defaultRole));
        when(trustedClientRolesResource.list()).thenReturn(List.of(awgUser, awgRead, staleRole));

        UserResource userRes = mock(UserResource.class);
        RoleMappingResource mappingRes = mockRoleMappings(List.of(defaultRole), List.of(staleRole));
        when(usersResource.get("kc-uuid-1")).thenReturn(userRes);
        when(userRes.roles()).thenReturn(mappingRes);

        UserReconcilePayload payload = new UserReconcilePayload(
                501L, null, "alice", "alice" + "@" + "acme.invalid",
                "Alice", "Liddell", "ja", UserStatus.ACTIVE, IdentitySource.KEYCLOAK_LOCAL,
                List.of("awgment-user", "awgment-account-read"), 2L
        );

        ReconcileResult result = client.reconcileUser("acme", payload);
        assertThat(result).isEqualTo(new ReconcileResult("kc-uuid-1", false));

        ArgumentCaptor<UserRepresentation> userCaptor = ArgumentCaptor.forClass(UserRepresentation.class);
        verify(usersResource).create(userCaptor.capture());
        UserRepresentation created = userCaptor.getValue();
        assertThat(created.getCredentials()).isNull();
        assertThat(created.isEnabled()).isTrue();
        assertThat(created.getUsername()).isEqualTo("alice");
        assertThat(created.getEmail()).isEqualTo("alice" + "@" + "acme.invalid");
        assertThat(created.getAttributes()).containsEntry("awgment_status", List.of("ACTIVE"));
        assertThat(created.getAttributes()).containsEntry("userId", List.of("501"));
        assertThat(created.getAttributes()).containsEntry("awgment_sync_version", List.of("2"));
        assertThat(created.getAttributes()).containsEntry("locale", List.of("ja"));

        verify(mappingRes.clientLevel("client-uuid-awgment")).add(List.of(awgUser, awgRead));
        verify(mappingRes.clientLevel("client-uuid-awgment")).remove(List.of(staleRole));
        verify(mappingRes.realmLevel(), never()).remove(anyList());
    }

    @Test
    void reconcileUserShouldFenceStaleSyncVersionPreserveUnmanagedAttributesAndLogoutDisabledUsers() {
        KeycloakAdminUserSyncClient client = newClient(false);

        UserRepresentation existing = new UserRepresentation();
        existing.setId("kc-existing-1");
        existing.setUsername("bob");
        existing.setEnabled(true);
        Map<String, List<String>> attrs = new HashMap<>();
        attrs.put("awgment_sync_version", List.of("5"));
        attrs.put("unmanaged_legacy", List.of("keep-me"));
        existing.setAttributes(attrs);

        UserResource userRes = mock(UserResource.class);
        when(usersResource.get("kc-existing-1")).thenReturn(userRes);
        when(userRes.toRepresentation()).thenReturn(existing);

        // Stale v4 payload must be fenced without calling update or logout
        UserReconcilePayload stalePayload = new UserReconcilePayload(
                502L, "kc-existing-1", "bob", "bob" + "@" + "acme.invalid",
                "Bob", "Builder", "en", UserStatus.ACTIVE, IdentitySource.KEYCLOAK_LOCAL,
                null, 4L
        );
        ReconcileResult fenced = client.reconcileUser("acme", stalePayload);
        assertThat(fenced).isEqualTo(new ReconcileResult("kc-existing-1", true));
        verify(userRes, never()).update(any());
        verify(userRes, never()).logout();

        // Newer v6 DISABLED payload for EXTERNAL_IDP updates attributes without altering IdP profile fields and calls logout
        existing.setFirstName("IdP First");
        existing.setEmail("idp" + "@" + "acme.invalid");
        UserReconcilePayload disablePayload = new UserReconcilePayload(
                502L, "kc-existing-1", "bob", "override" + "@" + "acme.invalid",
                "Override", "Name", null, UserStatus.DISABLED, IdentitySource.EXTERNAL_IDP,
                null, 6L
        );
        ReconcileResult updated = client.reconcileUser("acme", disablePayload);
        assertThat(updated).isEqualTo(new ReconcileResult("kc-existing-1", false));
        assertThat(existing.isEnabled()).isFalse();
        assertThat(existing.getFirstName()).isEqualTo("IdP First");
        assertThat(existing.getEmail()).isEqualTo("idp" + "@" + "acme.invalid");
        assertThat(existing.getAttributes()).containsEntry("unmanaged_legacy", List.of("keep-me"));
        assertThat(existing.getAttributes()).containsEntry("awgment_sync_version", List.of("6"));
        assertThat(existing.getAttributes()).containsEntry("awgment_status", List.of("DISABLED"));
        assertThat(existing.getAttributes()).doesNotContainKey("locale");
        verify(userRes).update(existing);
        verify(userRes).logout();
    }

    @Test
    void deleteUserShouldSucceedWhenDeletedOrAlreadyGoneAndFailClosedOtherwise() {
        KeycloakAdminUserSyncClient client = newClient(false);

        client.deleteUser("acme", "  "); // nothing to delete
        verify(usersResource, never()).delete(org.mockito.ArgumentMatchers.anyString());

        jakarta.ws.rs.core.Response deleted = mock(jakarta.ws.rs.core.Response.class);
        when(deleted.getStatus()).thenReturn(204);
        when(usersResource.delete("kc-1")).thenReturn(deleted);
        client.deleteUser("acme", " kc-1 ");
        verify(usersResource).delete("kc-1");

        jakarta.ws.rs.core.Response gone = mock(jakarta.ws.rs.core.Response.class);
        when(gone.getStatus()).thenReturn(404);
        when(usersResource.delete("kc-gone")).thenReturn(gone);
        client.deleteUser("acme", "kc-gone"); // already deleted counts as success

        jakarta.ws.rs.core.Response failed = mock(jakarta.ws.rs.core.Response.class);
        when(failed.getStatus()).thenReturn(500);
        when(usersResource.delete("kc-500")).thenReturn(failed);
        assertThatThrownBy(() -> client.deleteUser("acme", "kc-500"))
                .isInstanceOfSatisfying(ApiException.class, ex ->
                        assertThat(ex.errorCode()).isEqualTo(ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR));

        when(usersResource.delete("kc-boom")).thenThrow(new RuntimeException("connection refused"));
        assertThatThrownBy(() -> client.deleteUser("acme", "kc-boom"))
                .isInstanceOfSatisfying(ApiException.class, ex ->
                        assertThat(ex.errorCode()).isEqualTo(ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR));
    }

    @Test
    void revokeUserSynchronouslyShouldHandleSuccessFenceBlankSubAndFailuresWithMetric() {
        KeycloakAdminUserSyncClient client = newClient(false);

        assertThat(client.revokeUserSynchronously("acme", "  ", 2L, "DISABLED")).isFalse();
        assertThat(meterRegistry.counter("awgment_revocation_sync_failed_total", "tenant", "acme").count()).isZero();

        UserRepresentation rep = new UserRepresentation();
        rep.setId("kc-1");
        rep.setEnabled(true);
        rep.setAttributes(new HashMap<>(Map.of("awgment_sync_version", List.of("1"))));
        UserResource userRes = mock(UserResource.class);
        when(usersResource.get("kc-1")).thenReturn(userRes);
        when(userRes.toRepresentation()).thenReturn(rep);

        assertThat(client.revokeUserSynchronously("acme", "kc-1", 2L, "DISABLED")).isTrue();
        assertThat(rep.isEnabled()).isFalse();
        assertThat(rep.getAttributes()).containsEntry("awgment_status", List.of("DISABLED"));
        assertThat(rep.getAttributes()).containsEntry("awgment_sync_version", List.of("2"));
        verify(userRes).update(rep);
        verify(userRes).logout();

        // Timeout / exception increments Micrometer counter and returns false
        doAnswer(inv -> {
            Thread.sleep(1500);
            return rep;
        }).when(userRes).toRepresentation();
        assertThat(client.revokeUserSynchronously("acme", "kc-1", 3L, "DISABLED")).isFalse();
        assertThat(meterRegistry.counter("awgment_revocation_sync_failed_total", "tenant", "acme").count())
                .isEqualTo(1.0);

        when(usersResource.get("kc-err")).thenThrow(new RuntimeException("KC connection refused"));
        assertThat(client.revokeUserSynchronously("acme", "kc-err", 3L, "REJECTED")).isFalse();
        assertThat(meterRegistry.counter("awgment_revocation_sync_failed_total", "tenant", "acme").count())
                .isEqualTo(2.0);

        // Rep == null returns false; kcVersion > syncVersion returns true without updating
        UserResource nullRepRes = mock(UserResource.class);
        when(usersResource.get("kc-null")).thenReturn(nullRepRes);
        when(nullRepRes.toRepresentation()).thenReturn(null);
        assertThat(client.revokeUserSynchronously("acme", "kc-null", 2L, "DISABLED")).isFalse();

        UserRepresentation newerRep = new UserRepresentation();
        newerRep.setId("kc-newer");
        newerRep.setAttributes(Map.of("awgment_sync_version", List.of("9")));
        UserResource newerRes = mock(UserResource.class);
        when(usersResource.get("kc-newer")).thenReturn(newerRes);
        when(newerRes.toRepresentation()).thenReturn(newerRep);
        assertThat(client.revokeUserSynchronously("acme", "kc-newer", 5L, "DISABLED")).isFalse();
        verify(newerRes, never()).update(any());
    }

    @Test
    void shouldHandle409RaceFallbackRealmRoleDiffActionEmailsAndBoundedClientBuild() {
        KeycloakAdminUserSyncClient client = newClient(false);

        // 1. 409 conflict on create falls back to searchByUsername and converges realm roles
        when(usersResource.searchByUsername("raceuser", true))
                .thenReturn(List.of())
                .thenReturn(List.of(userRep("kc-race", "raceuser", "abc")));
        when(usersResource.create(any(UserRepresentation.class))).thenReturn(Response.status(409).build());

        RoleRepresentation defaultRole = role("r-def", "default-roles-acme", false);
        RoleRepresentation offlineRole = role("r-off", "offline_access", false);
        RoleRepresentation customRealmKeep = role("r-keep", "custom-realm-role", false);
        RoleRepresentation customRealmRemove = role("r-rem", "old-realm-role", false);
        when(realmRolesResource.list()).thenReturn(List.of(defaultRole, offlineRole, customRealmKeep, customRealmRemove));
        when(trustedClientRolesResource.list()).thenReturn(List.of());

        UserResource raceRes = mock(UserResource.class);
        RoleMappingResource raceMappings = mockRoleMappings(
                List.of(defaultRole, offlineRole, customRealmRemove),
                List.of()
        );
        when(usersResource.get("kc-race")).thenReturn(raceRes);
        when(raceRes.roles()).thenReturn(raceMappings);

        UserReconcilePayload racePayload = new UserReconcilePayload(
                901L, null, "raceuser", "raceuser" + "@" + "acme.invalid",
                "Race", "User", "en", UserStatus.REJECTED, IdentitySource.KEYCLOAK_LOCAL,
                List.of("custom-realm-role"), 1L
        );
        ReconcileResult raceResult = client.reconcileUser("acme", racePayload);
        assertThat(raceResult).isEqualTo(new ReconcileResult("kc-race", false));
        verify(raceMappings.realmLevel()).add(List.of(customRealmKeep));
        verify(raceMappings.realmLevel()).remove(List.of(customRealmRemove));
        verify(raceRes).logout();

        // 2. Non-2xx/non-409 status on create throws UPSTREAM_IDENTITY_PROVIDER_ERROR
        when(usersResource.searchByUsername("erruser", true)).thenReturn(List.of());
        when(usersResource.create(any(UserRepresentation.class))).thenReturn(Response.serverError().build());
        UserReconcilePayload errPayload = new UserReconcilePayload(
                902L, null, "erruser", "erruser" + "@" + "acme.invalid",
                "Err", "User", "en", UserStatus.ACTIVE, IdentitySource.KEYCLOAK_LOCAL,
                null, 1L
        );
        assertThatThrownBy(() -> client.reconcileUser("acme", errPayload))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> assertThat(((ApiException) ex).errorCode())
                        .isEqualTo(ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR));

        // 3. sendActionEmail validation + happy path + error wrapping
        assertThatThrownBy(() -> client.sendActionEmail("acme", " ", List.of("VERIFY_EMAIL"), 3600))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> assertThat(((ApiException) ex).errorCode()).isEqualTo(ApiErrorCode.VALIDATION_FAILED));
        assertThatThrownBy(() -> client.sendActionEmail("acme", "kc-1", List.of(), 3600))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> assertThat(((ApiException) ex).errorCode()).isEqualTo(ApiErrorCode.VALIDATION_FAILED));

        UserResource emailRes = mock(UserResource.class);
        when(usersResource.get("kc-email")).thenReturn(emailRes);
        client.sendActionEmail("acme", "kc-email", List.of("UPDATE_PASSWORD"), 1800);
        verify(emailRes).executeActionsEmail(List.of("UPDATE_PASSWORD"), 1800);

        doAnswer(inv -> {
            throw new RuntimeException("SMTP failure");
        }).when(emailRes).executeActionsEmail(anyList(), any(Integer.class));
        assertThatThrownBy(() -> client.sendActionEmail("acme", "kc-email", List.of("UPDATE_PASSWORD"), 1800))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> assertThat(((ApiException) ex).errorCode())
                        .isEqualTo(ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR));

        // 4. buildBoundedClient (secret & password grants) + close without init + internal base URL fallback
        KeycloakAdminProperties secretProps = new KeycloakAdminProperties();
        secretProps.setServerUrl("http://localhost:8080");
        secretProps.setRealm("master");
        secretProps.setClientId("awgment-admin-sync");
        secretProps.setClientSecret("secret");
        secretProps.setConnectTimeoutMs(50 * 1000);
        secretProps.setReadTimeoutMs(10);
        try (Keycloak builtSecret = KeycloakAdminUserSyncClient.buildBoundedClient(secretProps)) {
            assertThat(builtSecret).isNotNull();
        }

        KeycloakAdminProperties passwordProps = new KeycloakAdminProperties();
        passwordProps.setServerUrl("http://localhost:8080");
        passwordProps.setRealm("master");
        passwordProps.setClientId("admin-cli");
        passwordProps.setClientSecret(null);
        passwordProps.setUsername("admin");
        passwordProps.setPassword("pw");
        try (Keycloak builtPassword = KeycloakAdminUserSyncClient.buildBoundedClient(passwordProps)) {
            assertThat(builtPassword).isNotNull();
        }

        // Null securityProperties + public URL fallback + shared client reuse
        AwgmentSecurityProperties publicOnlyProps = new AwgmentSecurityProperties();
        publicOnlyProps.setKeycloakBaseUrl("http://localhost:8080/");
        KeycloakAdminProperties blankUrl = new KeycloakAdminProperties();
        blankUrl.setServerUrl(null);
        KeycloakAdminUserSyncClient publicFallbackClient = new KeycloakAdminUserSyncClient(
                blankUrl, publicOnlyProps, outboxProperties, meterRegistry, p -> keycloak, true);
        when(keycloak.isClosed()).thenReturn(true, false);
        assertThat(publicFallbackClient.fetchUserEffectiveRoles("acme", null)).isEmpty();
        publicFallbackClient.close();

        AwgmentSecurityProperties blankClientIdProps = new AwgmentSecurityProperties();
        blankClientIdProps.setTrustedClientId("   ");
        KeycloakAdminUserSyncClient nullSecClient = new KeycloakAdminUserSyncClient(
                blankUrl, null, outboxProperties, meterRegistry, p -> keycloak, false);
        KeycloakAdminUserSyncClient blankClientIdSync = new KeycloakAdminUserSyncClient(
                blankUrl, blankClientIdProps, outboxProperties, meterRegistry, p -> keycloak, true);
        when(keycloak.isClosed()).thenReturn(false);
        assertThat(blankClientIdSync.revokeUserSynchronously("acme", null, 1L, "DISABLED")).isFalse();
        assertThat(nullSecClient.expandCompositeClosure("acme", java.util.Arrays.asList(null, " ", "custom-a")))
                .contains("custom-a");
        assertThatThrownBy(() -> nullSecClient.expandCompositeClosure(" ", List.of("a")))
                .isInstanceOf(ApiException.class);
        assertThatThrownBy(() -> nullSecClient.sendActionEmail("acme", null, List.of("a"), 3600))
                .isInstanceOf(ApiException.class);
        assertThatThrownBy(() -> nullSecClient.sendActionEmail("acme", "kc-1", null, 3600))
                .isInstanceOf(ApiException.class);

        // Revoke with null attributes + InterruptedException path
        UserRepresentation noAttrRevokeRep = new UserRepresentation();
        noAttrRevokeRep.setId("kc-rev-noattr");
        noAttrRevokeRep.setAttributes(null);
        UserResource revNoAttrRes = mock(UserResource.class);
        when(usersResource.get("kc-rev-noattr")).thenReturn(revNoAttrRes);
        when(revNoAttrRes.toRepresentation()).thenReturn(noAttrRevokeRep);
        assertThat(client.revokeUserSynchronously("acme", "kc-rev-noattr", 2L, "DISABLED")).isTrue();

        // ClientMappings present without trustedClientId & null ClientMappings + null RoleRepresentation
        UserResource otherClientRes = mock(UserResource.class);
        RoleMappingResource otherClientMap = mock(RoleMappingResource.class);
        MappingsRepresentation otherMappings = new MappingsRepresentation();
        otherMappings.setRealmMappings(java.util.Arrays.asList((RoleRepresentation) null));
        ClientMappingsRepresentation otherCm = new ClientMappingsRepresentation();
        otherCm.setClient("other");
        otherCm.setMappings(List.of());
        otherMappings.setClientMappings(Map.of("other", otherCm));
        when(usersResource.get("kc-other-client")).thenReturn(otherClientRes);
        when(otherClientRes.roles()).thenReturn(otherClientMap);
        when(otherClientMap.getAll()).thenReturn(otherMappings);
        assertThat(client.fetchUserEffectiveRoles("acme", "kc-other-client")).isEmpty();

        MappingsRepresentation nullCmMappings = new MappingsRepresentation();
        when(otherClientMap.getAll()).thenReturn(nullCmMappings);
        assertThat(client.fetchUserEffectiveRoles("acme", "kc-other-client")).isEmpty();

        // Empty/mismatched searchByUsername + blank username + null rolesResource/clientsResource + null role names
        when(usersResource.searchByUsername("mismatch", true))
                .thenReturn(java.util.Arrays.asList(null, userRep("id-1", null, "1"), userRep("id-2", "other", "1")));
        when(usersResource.create(any(UserRepresentation.class))).thenReturn(Response.status(400).build());
        UserReconcilePayload mismatchPayload = new UserReconcilePayload(
                907L, null, "mismatch", "m" + "@" + "acme.invalid",
                "M", "M", "en", null, IdentitySource.KEYCLOAK_LOCAL, List.of(), 1L);
        assertThatThrownBy(() -> client.reconcileUser("acme", mismatchPayload))
                .isInstanceOf(ApiException.class);

        UserReconcilePayload blankUsernamePayload = new UserReconcilePayload(
                908L, null, " ", "b" + "@" + "acme.invalid",
                "B", "B", "en", UserStatus.ACTIVE, IdentitySource.KEYCLOAK_LOCAL, null, 1L);
        when(usersResource.create(any(UserRepresentation.class))).thenReturn(
                Response.created(URI.create("http://localhost:8080/admin/realms/acme/users/kc-blank-u")).build());
        UserResource blankURes = mock(UserResource.class);
        when(usersResource.get("kc-blank-u")).thenReturn(blankURes);
        assertThat(client.reconcileUser("acme", blankUsernamePayload)).isEqualTo(new ReconcileResult("kc-blank-u", false));

        // convergeRoles with null-name current role, protected uma_authorization, blank desiredRole, null clientsResource
        RoleRepresentation nullNameRole = new RoleRepresentation();
        RoleRepresentation umaRole = role("r-uma", "uma_authorization", false);
        RoleRepresentation clientNullName = new RoleRepresentation();
        UserResource roleEdgeRes = mock(UserResource.class);
        RoleMappingResource edgeRoleMap = mockRoleMappings(
                List.of(umaRole, nullNameRole),
                List.of(clientNullName)
        );
        ClientRepresentation trustedRep = new ClientRepresentation();
        trustedRep.setId("client-uuid-awgment");
        when(clientsResource.findByClientId("awgment-account")).thenReturn(List.of(trustedRep));
        when(trustedClientResource.roles()).thenReturn(null);
        when(realmRolesResource.list()).thenReturn(java.util.Arrays.asList(null, role("r-b", " ", false)));
        when(usersResource.get("kc-role-edge")).thenReturn(roleEdgeRes);
        when(roleEdgeRes.toRepresentation()).thenReturn(userRep("kc-role-edge", "edge", "0"));
        when(roleEdgeRes.roles()).thenReturn(edgeRoleMap);
        UserReconcilePayload edgeRolesPayload = new UserReconcilePayload(
                909L, "kc-role-edge", "edge", "e" + "@" + "acme.invalid",
                "E", "D", "en", UserStatus.ACTIVE, IdentitySource.KEYCLOAK_LOCAL,
                List.of(" ", "unknown-role", "default-roles-acme"), 1L);
        assertThat(client.reconcileUser("acme", edgeRolesPayload)).isEqualTo(new ReconcileResult("kc-role-edge", false));

        when(realmResource.clients()).thenReturn(null);
        when(realmResource.roles()).thenReturn(null);
        assertThat(client.expandCompositeClosure("acme", List.of("a"))).containsExactly("a");
        // Restore clients/roles mocks for remaining assertions
        when(realmResource.clients()).thenReturn(clientsResource);
        when(realmResource.roles()).thenReturn(realmRolesResource);
        when(trustedClientResource.roles()).thenReturn(trustedClientRolesResource);

        // 409 conflict where follow-up lookup returns empty -> UPSTREAM_IDENTITY_PROVIDER_ERROR
        when(usersResource.searchByUsername("ghost409", true)).thenReturn(List.of());
        when(usersResource.create(any(UserRepresentation.class))).thenReturn(Response.status(409).build());
        UserReconcilePayload ghostPayload = new UserReconcilePayload(
                904L, null, "ghost409", "ghost" + "@" + "acme.invalid",
                "G", "H", "en", UserStatus.ACTIVE, IdentitySource.KEYCLOAK_LOCAL, null, 1L);
        assertThatThrownBy(() -> client.reconcileUser("acme", ghostPayload))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> assertThat(((ApiException) ex).errorCode())
                        .isEqualTo(ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR));

        // Create DISABLED user triggers logout; missing trusted client & null roleMappings handled safely
        when(usersResource.searchByUsername("disnew", true)).thenReturn(List.of());
        when(usersResource.create(any(UserRepresentation.class))).thenReturn(
                Response.created(URI.create("http://localhost:8080/admin/realms/acme/users/kc-dis-new")).build());
        UserResource disNewRes = mock(UserResource.class);
        when(usersResource.get("kc-dis-new")).thenReturn(disNewRes);
        when(disNewRes.roles()).thenReturn(null);
        UserReconcilePayload disNewPayload = new UserReconcilePayload(
                905L, null, "disnew", "disnew" + "@" + "acme.invalid",
                "Dis", "New", "en", UserStatus.DISABLED, IdentitySource.KEYCLOAK_LOCAL, List.of("awgment-user"), 1L);
        assertThat(client.reconcileUser("acme", disNewPayload)).isEqualTo(new ReconcileResult("kc-dis-new", false));
        verify(disNewRes).logout();

        // fetchUserEffectiveRoles null mappings + runtime exception + expandCompositeClosure null directRoles
        assertThat(client.expandCompositeClosure("acme", null)).isEmpty();
        UserResource emptyMapRes = mock(UserResource.class);
        RoleMappingResource emptyRoleMap = mock(RoleMappingResource.class);
        when(usersResource.get("kc-empty-map")).thenReturn(emptyMapRes);
        when(emptyMapRes.roles()).thenReturn(emptyRoleMap);
        when(emptyRoleMap.getAll()).thenReturn(null);
        assertThat(client.fetchUserEffectiveRoles("acme", "kc-empty-map")).isEmpty();

        when(emptyRoleMap.getAll()).thenThrow(new RuntimeException("KC 500"));
        assertThatThrownBy(() -> client.fetchUserEffectiveRoles("acme", "kc-empty-map"))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> assertThat(((ApiException) ex).errorCode())
                        .isEqualTo(ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR));

        // Missing sub attribute & null attributes coverage on existing user
        UserRepresentation noAttrUser = new UserRepresentation();
        noAttrUser.setId("kc-no-attr");
        noAttrUser.setUsername("noattr");
        noAttrUser.setAttributes(null);
        UserResource noAttrRes = mock(UserResource.class);
        when(usersResource.get("kc-no-attr")).thenReturn(noAttrRes);
        when(noAttrRes.toRepresentation()).thenReturn(noAttrUser);
        when(clientsResource.findByClientId("awgment-account")).thenReturn(List.of());
        UserReconcilePayload noClientPayload = new UserReconcilePayload(
                906L, "kc-no-attr", "noattr", "noattr" + "@" + "acme.invalid",
                "No", "Attr", " ", UserStatus.ACTIVE, IdentitySource.KEYCLOAK_LOCAL, List.of("awgment-user"), 1L);
        assertThat(client.reconcileUser("acme", noClientPayload)).isEqualTo(new ReconcileResult("kc-no-attr", false));

        AwgmentSecurityProperties internalProps = new AwgmentSecurityProperties();
        internalProps.setKeycloakInternalBaseUrl("http://keycloak:8080/");
        KeycloakAdminProperties blankUrlProps = new KeycloakAdminProperties();
        blankUrlProps.setServerUrl("");
        KeycloakAdminUserSyncClient unusedShared = new KeycloakAdminUserSyncClient(
                blankUrlProps, internalProps, outboxProperties, null, p -> keycloak, true);
        // Calls effectiveBoundedProperties() with internal base URL and null meterRegistry before close()
        assertThat(unusedShared.revokeUserSynchronously("acme", "kc-null", 1L, "DISABLED")).isFalse();
        unusedShared.close();

        // Bound keycloakSub NotFoundException must NOT fall back to searchByUsername (cross-account sub hijack prevention)
        UserResource missingSubRes = mock(UserResource.class);
        when(usersResource.get("stale-sub")).thenReturn(missingSubRes);
        when(missingSubRes.toRepresentation()).thenThrow(new NotFoundException("deleted"));
        when(usersResource.create(any(UserRepresentation.class))).thenReturn(
                Response.created(URI.create("http://localhost:8080/admin/realms/acme/users/kc-recreated")).build());
        UserResource recreatedRes = mock(UserResource.class);
        when(usersResource.get("kc-recreated")).thenReturn(recreatedRes);
        when(clientsResource.findByClientId("awgment-account")).thenReturn(List.of());

        com.techsophy.tsf.account.user.UserEntity boundEntity = new com.techsophy.tsf.account.user.UserEntity();
        boundEntity.setId(903L);
        boundEntity.setKeycloakSub("stale-sub");
        boundEntity.setUserName("bounduser");
        boundEntity.setEmailId("bounduser" + "@" + "acme.invalid");
        boundEntity.setStatus(UserStatus.ACTIVE);
        boundEntity.setIdentitySource(IdentitySource.KEYCLOAK_LOCAL);
        boundEntity.setSyncVersion(null);
        UserReconcilePayload fromBoundEntity = UserReconcilePayload.from(boundEntity);
        assertThat(fromBoundEntity.syncVersion()).isEqualTo(1L);
        assertThat(client.reconcileUser("acme", fromBoundEntity)).isEqualTo(new ReconcileResult("kc-recreated", false));
        verify(usersResource, never()).searchByUsername("bounduser", true);

        // Unbound (null keycloakSub) KEYCLOAK_LOCAL user DOES fall back to searchByUsername and recovers sub
        UserRepresentation foundByUsername = userRep("kc-recovered", "recoverme", "0");
        when(usersResource.searchByUsername("recoverme", true)).thenReturn(List.of(foundByUsername));
        UserResource recoveredRes = mock(UserResource.class);
        when(usersResource.get("kc-recovered")).thenReturn(recoveredRes);
        UserReconcilePayload unboundLocal = new UserReconcilePayload(
                904L, null, "recoverme", "recoverme" + "@" + "acme.invalid",
                "Rec", "User", "en", UserStatus.ACTIVE, IdentitySource.KEYCLOAK_LOCAL, List.of(), 1L);
        assertThat(client.reconcileUser("acme", unboundLocal)).isEqualTo(new ReconcileResult("kc-recovered", false));

        // Unbound EXTERNAL_IDP user NEVER falls back to searchByUsername
        UserReconcilePayload unboundExternal = new UserReconcilePayload(
                905L, null, "extuser", "extuser" + "@" + "acme.invalid",
                "Ext", "User", "en", UserStatus.ACTIVE, IdentitySource.EXTERNAL_IDP, List.of(), 1L);
        when(usersResource.create(any(UserRepresentation.class))).thenReturn(
                Response.created(URI.create("http://localhost:8080/admin/realms/acme/users/kc-ext-new")).build());
        when(usersResource.get("kc-ext-new")).thenReturn(recreatedRes);
        assertThat(client.reconcileUser("acme", unboundExternal)).isEqualTo(new ReconcileResult("kc-ext-new", false));
        verify(usersResource, never()).searchByUsername("extuser", true);
    }

    @Test
    void shouldHandleNullSubLookupNullListsEmptySyncVersionAndNullRolesById() {
        KeycloakAdminUserSyncClient client = newClient(false);

        // Expand composite containing a client role (clientRole != null) when rolesById is null
        RoleRepresentation clientComposite = role("id-cc", "awgment-account-admin", true);
        when(trustedClientRolesResource.list()).thenReturn(List.of(clientComposite));
        when(realmRolesResource.list()).thenReturn(null);
        when(realmResource.rolesById()).thenReturn(null);
        assertThat(client.expandCompositeClosure("acme", List.of("awgment-account-admin")))
                .containsExactly("awgment-account-admin");
        when(realmResource.rolesById()).thenReturn(roleByIdResource);

        // toRepresentation returns null -> falls back to searchByUsername returning null -> creates user
        UserResource nullSubRepRes = mock(UserResource.class);
        when(usersResource.get("sub-null-rep")).thenReturn(nullSubRepRes);
        when(nullSubRepRes.toRepresentation()).thenReturn(null);
        when(usersResource.searchByUsername("fallbackuser", true)).thenReturn(null);
        when(usersResource.create(any(UserRepresentation.class))).thenReturn(
                Response.created(URI.create("http://localhost:8080/admin/realms/acme/users/kc-created-fb")).build());
        UserResource createdFbRes = mock(UserResource.class);
        when(usersResource.get("kc-created-fb")).thenReturn(createdFbRes);
        when(clientsResource.findByClientId("awgment-account")).thenReturn(null);

        UserReconcilePayload fbPayload = new UserReconcilePayload(
                910L, "sub-null-rep", "fallbackuser", "fb" + "@" + "acme.invalid",
                "F", "B", "en", UserStatus.ACTIVE, IdentitySource.KEYCLOAK_LOCAL, List.of(), 1L);
        assertThat(client.reconcileUser("acme", fbPayload)).isEqualTo(new ReconcileResult("kc-created-fb", false));

        // Null userName fallback + null ClientRepresentation list + null listAll + empty/blank sync version attrs
        UserRepresentation blankVerUser = new UserRepresentation();
        blankVerUser.setId("kc-blank-ver");
        blankVerUser.setAttributes(Map.of());
        UserResource blankVerRes = mock(UserResource.class);
        RoleMappingResource nullListsMapping = mock(RoleMappingResource.class);
        RoleScopeResource nullRealmScope = mock(RoleScopeResource.class);
        RoleScopeResource nullClientScope = mock(RoleScopeResource.class);
        when(nullListsMapping.realmLevel()).thenReturn(nullRealmScope);
        when(nullRealmScope.listAll()).thenReturn(null);
        when(nullListsMapping.clientLevel("cid-null-res")).thenReturn(nullClientScope);
        when(nullClientScope.listAll()).thenReturn(null);
        when(usersResource.get("kc-blank-ver")).thenReturn(blankVerRes);
        when(blankVerRes.toRepresentation()).thenReturn(blankVerUser);
        when(blankVerRes.roles()).thenReturn(nullListsMapping);
        when(clientsResource.findByClientId("awgment-account"))
                .thenReturn(java.util.Arrays.asList((ClientRepresentation) null));

        UserReconcilePayload nullUserPayload = new UserReconcilePayload(
                911L, "kc-blank-ver", null, "nullu" + "@" + "acme.invalid",
                "N", "U", "en", UserStatus.ACTIVE, IdentitySource.KEYCLOAK_LOCAL, List.of(), 1L);
        assertThat(client.reconcileUser("acme", nullUserPayload)).isEqualTo(new ReconcileResult("kc-blank-ver", false));

        // Empty list & blank string in awgment_sync_version attributes + null clientResource
        blankVerUser.setAttributes(Map.of("awgment_sync_version", List.of()));
        ClientRepresentation validRep = new ClientRepresentation();
        validRep.setId("cid-null-res");
        when(clientsResource.findByClientId("awgment-account")).thenReturn(List.of(validRep));
        when(clientsResource.get("cid-null-res")).thenReturn(null);
        assertThat(client.reconcileUser("acme", nullUserPayload)).isEqualTo(new ReconcileResult("kc-blank-ver", false));

        blankVerUser.setAttributes(Map.of("awgment_sync_version", List.of("   ")));
        assertThat(client.reconcileUser("acme", nullUserPayload)).isEqualTo(new ReconcileResult("kc-blank-ver", false));
    }

    @Test
    void unboundLocalUserMustNotAdoptSquattedOrForeignKeycloakAccounts() {
        KeycloakAdminUserSyncClient client = newClient(false);
        java.util.function.Function<String, UserReconcilePayload> payloadFor = name -> new UserReconcilePayload(
                950L, null, name, name + "@" + "acme.invalid", "New", "User", "en",
                UserStatus.ACTIVE, IdentitySource.KEYCLOAK_LOCAL, List.of(), 1L);

        // 1. Pre-registered account with a password (attacker squatting the username) is refused
        UserRepresentation squatted = userRep("kc-squat", "squatted", "0");
        when(usersResource.searchByUsername("squatted", true)).thenReturn(List.of(squatted));
        UserResource squattedRes = mock(UserResource.class);
        when(squattedRes.credentials()).thenReturn(List.of(new org.keycloak.representations.idm.CredentialRepresentation()));
        when(usersResource.get("kc-squat")).thenReturn(squattedRes);
        assertThatThrownBy(() -> client.reconcileUser("acme", payloadFor.apply("squatted")))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> assertThat(((ApiException) ex).errorCode()).isEqualTo(ApiErrorCode.DUPLICATE_RESOURCE))
                .hasMessageContaining("credentials");
        verify(squattedRes, never()).update(any());

        // 2. Account linked to an external IdP is refused
        UserRepresentation brokered = userRep("kc-brokered", "brokered", "0");
        when(usersResource.searchByUsername("brokered", true)).thenReturn(List.of(brokered));
        UserResource brokeredRes = mock(UserResource.class);
        when(brokeredRes.getFederatedIdentity())
                .thenReturn(List.of(new org.keycloak.representations.idm.FederatedIdentityRepresentation()));
        when(usersResource.get("kc-brokered")).thenReturn(brokeredRes);
        assertThatThrownBy(() -> client.reconcileUser("acme", payloadFor.apply("brokered")))
                .isInstanceOf(ApiException.class).hasMessageContaining("external identity provider");

        // 3. Account bound to a DIFFERENT Awgment user is refused
        UserRepresentation foreign = userRep("kc-foreign", "foreign", "0");
        foreign.getAttributes().put("userId", List.of("777"));
        when(usersResource.searchByUsername("foreign", true)).thenReturn(List.of(foreign));
        assertThatThrownBy(() -> client.reconcileUser("acme", payloadFor.apply("foreign")))
                .isInstanceOf(ApiException.class).hasMessageContaining("different Awgment user");

        // 4. Account carrying THIS user's userId is ours (lost create response): adopted, email change resets verification
        UserRepresentation ours = userRep("kc-ours", "ours", "0");
        ours.getAttributes().put("userId", List.of("950"));
        ours.setEmail("old" + "@" + "acme.invalid");
        ours.setEmailVerified(true);
        when(usersResource.searchByUsername("ours", true)).thenReturn(List.of(ours));
        UserResource oursRes = mock(UserResource.class);
        when(usersResource.get("kc-ours")).thenReturn(oursRes);
        assertThat(client.reconcileUser("acme", payloadFor.apply("ours"))).isEqualTo(new ReconcileResult("kc-ours", false));
        ArgumentCaptor<UserRepresentation> updated = ArgumentCaptor.forClass(UserRepresentation.class);
        verify(oursRes).update(updated.capture());
        assertThat(updated.getValue().isEmailVerified()).isFalse();
        assertThat(updated.getValue().getEmail()).isEqualTo("ours" + "@" + "acme.invalid");

        // 5. Blank pre-created account (no userId, no credentials, no IdP link) stays adoptable; same email keeps verification
        UserRepresentation blank = userRep("kc-blank", "blankone", "0");
        blank.setEmail("BLANKONE" + "@" + "acme.invalid");
        blank.setEmailVerified(true);
        blank.getAttributes().put("userId", List.of(" "));
        when(usersResource.searchByUsername("blankone", true)).thenReturn(List.of(blank));
        UserResource blankRes = mock(UserResource.class);
        when(usersResource.get("kc-blank")).thenReturn(blankRes);
        assertThat(client.reconcileUser("acme", payloadFor.apply("blankone"))).isEqualTo(new ReconcileResult("kc-blank", false));
        ArgumentCaptor<UserRepresentation> blankUpdated = ArgumentCaptor.forClass(UserRepresentation.class);
        verify(blankRes).update(blankUpdated.capture());
        assertThat(blankUpdated.getValue().isEmailVerified()).isTrue();

        // 6. 409 race on create: a concurrently created account owned by someone else is refused
        UserRepresentation raced = userRep("kc-raced", "racefor", "0");
        raced.getAttributes().put("userId", List.of("778"));
        when(usersResource.searchByUsername("racefor", true))
                .thenReturn(List.of())
                .thenReturn(List.of(raced));
        when(usersResource.create(any(UserRepresentation.class))).thenReturn(Response.status(409).build());
        assertThatThrownBy(() -> client.reconcileUser("acme", payloadFor.apply("racefor")))
                .isInstanceOf(ApiException.class).hasMessageContaining("different Awgment user");
    }

    private static UserRepresentation userRep(String id, String username, String syncVer) {
        UserRepresentation u = new UserRepresentation();
        u.setId(id);
        u.setUsername(username);
        u.setAttributes(new HashMap<>(Map.of("awgment_sync_version", List.of(syncVer))));
        return u;
    }

    @Test
    void expandCompositeClosureAndFetchUserEffectiveRolesShouldBeCycleSafeAndFailClosedOnOutage() {
        KeycloakAdminUserSyncClient client = newClient(false);

        RoleRepresentation roleA = role("id-a", "custom-a", true);
        RoleRepresentation roleB = role("id-b", "custom-b", true);
        RoleRepresentation tier1 = role("id-admin", "awgment-account-admin", false);
        RoleRepresentation viewer = role("id-view", "viewer", false);

        when(realmRolesResource.list()).thenReturn(List.of(roleA, roleB));
        when(trustedClientRolesResource.list()).thenReturn(List.of(tier1));
        when(roleByIdResource.getRoleComposites("id-a")).thenReturn(Set.of(roleB));
        when(roleByIdResource.getRoleComposites("id-b")).thenReturn(Set.of(roleA, tier1));

        Set<String> expanded = client.expandCompositeClosure("acme", List.of("custom-a", "unknown-app-role"));
        assertThat(expanded).containsExactlyInAnyOrder("custom-a", "custom-b", "awgment-account-admin", "unknown-app-role");

        // User effective roles combines realm + trustedClient + composite closure
        UserResource userRes = mock(UserResource.class);
        RoleMappingResource mappingRes = mock(RoleMappingResource.class);
        MappingsRepresentation allMappings = new MappingsRepresentation();
        allMappings.setRealmMappings(List.of(roleA));
        ClientMappingsRepresentation clientMappings = new ClientMappingsRepresentation();
        clientMappings.setClient("awgment-account");
        clientMappings.setMappings(List.of(viewer));
        allMappings.setClientMappings(Map.of("awgment-account", clientMappings));
        when(usersResource.get("kc-1")).thenReturn(userRes);
        when(userRes.roles()).thenReturn(mappingRes);
        when(mappingRes.getAll()).thenReturn(allMappings);

        Set<String> effective = client.fetchUserEffectiveRoles("acme", "kc-1");
        assertThat(effective).containsExactlyInAnyOrder("custom-a", "custom-b", "awgment-account-admin", "viewer");
        assertThat(client.fetchUserEffectiveRoles("acme", " ")).isEmpty();
        assertThat(client.expandCompositeClosure("acme", List.of())).isEmpty();

        // Missing user in Keycloak returns empty set cleanly
        when(usersResource.get("kc-missing")).thenThrow(new NotFoundException("missing"));
        assertThat(client.fetchUserEffectiveRoles("acme", "kc-missing")).isEmpty();

        // Keycloak outage throws UPSTREAM_IDENTITY_PROVIDER_ERROR
        when(realmRolesResource.list()).thenThrow(new RuntimeException("KC 503"));
        assertThatThrownBy(() -> client.expandCompositeClosure("acme", List.of("custom-a")))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> assertThat(((ApiException) ex).errorCode())
                        .isEqualTo(ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR));
    }

    @Test
    void shouldIncludeGroupInheritedEffectiveRolesExpandNonTrustedClientCompositesConvergeMultiClientAndFailClosedOnMissingRealm() {
        KeycloakAdminUserSyncClient client = newClient(false);

        // 1. Missing realm itself -> 502 UPSTREAM_IDENTITY_PROVIDER_ERROR (never fail open as Set.of())
        when(usersResource.get("kc-any")).thenThrow(new NotFoundException("Realm not found"));
        when(realmResource.toRepresentation()).thenThrow(new NotFoundException("Realm not found"));
        assertThatThrownBy(() -> client.fetchUserEffectiveRoles("acme", "kc-any"))
                .isInstanceOf(ApiException.class)
                .satisfies(ex -> assertThat(((ApiException) ex).errorCode())
                        .isEqualTo(ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR));

        // 2. Group-inherited effective roles via listEffective() + non-trusted client composites
        RoleRepresentation groupInheritedAdmin = role("id-adm", "awgment-account-admin", false);
        RoleRepresentation groupRealmCustom = role("id-rc", "group-realm-role", false);
        RoleRepresentation appComposite = role("id-app-comp", "app-bundle", true);
        RoleRepresentation appViewer = role("id-app-view", "viewer", false);

        ClientRepresentation trustedClientRep = new ClientRepresentation();
        trustedClientRep.setId("client-uuid-awgment");
        trustedClientRep.setClientId("awgment-account");
        ClientRepresentation appClientRep = new ClientRepresentation();
        appClientRep.setId("client-uuid-app");
        appClientRep.setClientId("awgment-app-client");
        ClientResource appClientRes = mock(ClientResource.class);
        RolesResource appClientRolesRes = mock(RolesResource.class);
        when(clientsResource.findAll()).thenReturn(List.of(trustedClientRep, appClientRep));
        when(clientsResource.get("client-uuid-app")).thenReturn(appClientRes);
        when(appClientRes.roles()).thenReturn(appClientRolesRes);
        when(trustedClientRolesResource.list()).thenReturn(List.of(groupInheritedAdmin));
        when(appClientRolesRes.list()).thenReturn(List.of(appComposite, appViewer));
        when(realmRolesResource.list()).thenReturn(List.of(groupRealmCustom));
        when(roleByIdResource.getRoleComposites("id-app-comp")).thenReturn(Set.of(groupInheritedAdmin, appViewer));

        // expandCompositeClosure must resolve composites defined on awgment-app-client
        assertThat(client.expandCompositeClosure("acme", List.of("app-bundle")))
                .containsExactlyInAnyOrder("app-bundle", "awgment-account-admin", "viewer");

        // fetchUserEffectiveRoles must include listEffective() from realm + trusted client + other clients
        UserResource groupUserRes = mock(UserResource.class);
        RoleMappingResource groupMappings = mockRoleMappings(List.of(), List.of());
        RoleScopeResource appClientScope = mock(RoleScopeResource.class);
        when(groupMappings.clientLevel("client-uuid-app")).thenReturn(appClientScope);
        when(groupMappings.realmLevel().listEffective()).thenReturn(List.of(groupRealmCustom));
        when(groupMappings.clientLevel("client-uuid-awgment").listEffective())
                .thenReturn(List.of(groupInheritedAdmin));
        when(appClientScope.listEffective()).thenReturn(List.of(appViewer));
        when(groupMappings.getAll()).thenReturn(new MappingsRepresentation());
        when(usersResource.get("kc-group-user")).thenReturn(groupUserRes);
        when(groupUserRes.roles()).thenReturn(groupMappings);

        Set<String> effective = client.fetchUserEffectiveRoles("acme", "kc-group-user");
        assertThat(effective).containsExactlyInAnyOrder("group-realm-role", "awgment-account-admin", "viewer");

        // 3. convergeRoles must converge non-trusted application client roles (viewer/editor) without dropping them
        RoleRepresentation appEditor = role("id-app-edit", "editor", false);
        when(appClientRolesRes.list()).thenReturn(List.of(appEditor, appViewer));
        UserResource convergeRes = mock(UserResource.class);
        RoleMappingResource convergeMappings = mockRoleMappings(List.of(), List.of());
        RoleScopeResource convergeAppScope = mock(RoleScopeResource.class);
        when(convergeMappings.clientLevel("client-uuid-app")).thenReturn(convergeAppScope);
        when(convergeAppScope.listAll()).thenReturn(List.of(appViewer));
        MappingsRepresentation currentAll = new MappingsRepresentation();
        ClientMappingsRepresentation appCurrent = new ClientMappingsRepresentation();
        appCurrent.setClient("awgment-app-client");
        appCurrent.setMappings(List.of(appViewer));
        currentAll.setClientMappings(Map.of("awgment-app-client", appCurrent));
        when(convergeMappings.getAll()).thenReturn(currentAll);

        when(usersResource.searchByUsername("multi.client", true)).thenReturn(List.of());
        when(usersResource.create(any(UserRepresentation.class))).thenReturn(
                Response.created(URI.create("http://localhost:8080/admin/realms/acme/users/kc-mc-1")).build());
        when(usersResource.get("kc-mc-1")).thenReturn(convergeRes);
        when(convergeRes.roles()).thenReturn(convergeMappings);

        UserReconcilePayload multiPayload = new UserReconcilePayload(
                990L, null, "multi.client", "mc" + "@" + "acme.invalid",
                "Multi", "Client", "en", UserStatus.ACTIVE, IdentitySource.KEYCLOAK_LOCAL,
                List.of("editor"), 1L
        );
        client.reconcileUser("acme", multiPayload);
        verify(convergeAppScope).add(List.of(appEditor));
        verify(convergeAppScope).remove(List.of(appViewer));
    }

    @Test
    void revocationOutcomesExecutorSaturationBoundedPropertiesAndMissingRealmShouldFailClosed() throws Exception {
        // 1. Blank sub / null rep -> DEFERRED_BEFORE_WRITE
        KeycloakAdminUserSyncClient client = newClient(true);
        assertThat(client.revokeUserSynchronouslyWithOutcome("acme", "   ", 1L, "DISABLED"))
                .isEqualTo(RevocationAttemptOutcome.DEFERRED_BEFORE_WRITE);

        UserResource nullRepRes = mock(UserResource.class);
        when(usersResource.get("kc-null")).thenReturn(nullRepRes);
        when(nullRepRes.toRepresentation()).thenReturn(null);
        assertThat(client.revokeUserSynchronouslyWithOutcome("acme", "kc-null", 1L, "DISABLED"))
                .isEqualTo(RevocationAttemptOutcome.DEFERRED_BEFORE_WRITE);

        // 2. Bounded revocation client timeouts satisfy connect + read <= syncRevokeTimeoutMs (even at 500ms floor)
        outboxProperties.setSyncRevokeTimeoutMs(500L);
        AtomicReference<KeycloakAdminProperties> capturedProps = new AtomicReference<>();
        UserResource okRes = mock(UserResource.class);
        UserRepresentation okRep = new UserRepresentation();
        okRep.setAttributes(Map.of("awgment_sync_version", List.of("1")));
        when(usersResource.get("kc-ok-500")).thenReturn(okRes);
        when(okRes.toRepresentation()).thenReturn(okRep);
        KeycloakAdminUserSyncClient boundedTimeoutClient = new KeycloakAdminUserSyncClient(
                adminProperties,
                securityProperties,
                outboxProperties,
                meterRegistry,
                props -> {
                    capturedProps.set(props);
                    return keycloak;
                },
                true
        );
        assertThat(boundedTimeoutClient.revokeUserSynchronouslyWithOutcome("acme", "kc-ok-500", 1L, "DISABLED"))
                .isEqualTo(RevocationAttemptOutcome.REVOKED);
        assertThat(capturedProps.get().getConnectTimeoutMs() + capturedProps.get().getReadTimeoutMs())
                .isLessThanOrEqualTo(500);
        boundedTimeoutClient.close();

        // 3. Executor saturation (AbortPolicy / RejectedExecutionException) -> DEFERRED_BEFORE_WRITE + metric
        ExecutorService fullExecutor = new ThreadPoolExecutor(
                1, 1, 0L, TimeUnit.SECONDS, new LinkedBlockingQueue<>(1), new ThreadPoolExecutor.AbortPolicy());
        CountDownLatch releaseFull = new CountDownLatch(1);
        CountDownLatch firstEntered = new CountDownLatch(1);
        fullExecutor.submit(() -> {
            firstEntered.countDown();
            try {
                releaseFull.await(5, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        });
        assertThat(firstEntered.await(5, TimeUnit.SECONDS)).isTrue();
        fullExecutor.submit(() -> {});
        KeycloakAdminUserSyncClient saturatedClient = new KeycloakAdminUserSyncClient(
                adminProperties, securityProperties, outboxProperties, meterRegistry,
                p -> keycloak, true, fullExecutor);
        assertThat(saturatedClient.revokeUserSynchronouslyWithOutcome("acme", "kc-sat", 1L, "DISABLED"))
                .isEqualTo(RevocationAttemptOutcome.DEFERRED_BEFORE_WRITE);
        releaseFull.countDown();
        saturatedClient.close();

        // 4. Write-attempted exception -> DEFERRED_UNCERTAIN
        UserResource writeFailRes = mock(UserResource.class);
        UserRepresentation writeFailRep = new UserRepresentation();
        writeFailRep.setAttributes(new HashMap<>());
        when(usersResource.get("kc-write-fail")).thenReturn(writeFailRes);
        when(writeFailRes.toRepresentation()).thenReturn(writeFailRep);
        doAnswer(inv -> {
            throw new IllegalStateException("socket reset after headers");
        }).when(writeFailRes).update(any(UserRepresentation.class));
        assertThat(client.revokeUserSynchronouslyWithOutcome("acme", "kc-write-fail", 2L, "DISABLED"))
                .isEqualTo(RevocationAttemptOutcome.DEFERRED_UNCERTAIN);

        // 5. Missing realm throws NotFoundException on realmResource.toRepresentation() -> 502 UPSTREAM_IDENTITY_PROVIDER_ERROR
        when(usersResource.get("kc-missing-realm")).thenThrow(new NotFoundException("user not found"));
        when(realmResource.toRepresentation()).thenThrow(new NotFoundException("realm not found"));
        assertThatThrownBy(() -> client.fetchUserEffectiveRoles("acme", "kc-missing-realm"))
                .isInstanceOf(ApiException.class)
                .extracting(e -> ((ApiException) e).errorCode())
                .isEqualTo(ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR);

        // 6. Interface default method + blank realm + parseSyncVersion malformed + findByClientId fallback + buildBoundedClient
        KeycloakUserSyncClient defaultTrue = new KeycloakUserSyncClient() {
            @Override public ReconcileResult reconcileUser(String r, UserReconcilePayload p) { return null; }
            @Override public boolean revokeUserSynchronously(String r, String s, long v, String st) { return true; }
            @Override public Set<String> expandCompositeClosure(String r, java.util.Collection<String> d) { return Set.of(); }
            @Override public Set<String> fetchUserEffectiveRoles(String r, String s) { return Set.of(); }
            @Override public void sendActionEmail(String r, String s, List<String> a, int l) {}
            @Override public List<KeycloakRoleSummary> listManageableRoles(String r) { return List.of(); }
            @Override public KeycloakRoleSummary createClientRole(String r, String c, String n, String d) { return null; }
            @Override public Set<String> findMissingRoleNames(String r, java.util.Collection<String> n) { return Set.of(); }
            @Override public KeycloakGroupInspection inspectGroupWithAncestors(String r, String g) { return null; }
            @Override public Set<String> fetchUserGroupIds(String r, String s) { return Set.of(); }
        };
        KeycloakUserSyncClient defaultFalse = new KeycloakUserSyncClient() {
            @Override public ReconcileResult reconcileUser(String r, UserReconcilePayload p) { return null; }
            @Override public boolean revokeUserSynchronously(String r, String s, long v, String st) { return false; }
            @Override public Set<String> expandCompositeClosure(String r, java.util.Collection<String> d) { return Set.of(); }
            @Override public Set<String> fetchUserEffectiveRoles(String r, String s) { return Set.of(); }
            @Override public void sendActionEmail(String r, String s, List<String> a, int l) {}
            @Override public List<KeycloakRoleSummary> listManageableRoles(String r) { return List.of(); }
            @Override public KeycloakRoleSummary createClientRole(String r, String c, String n, String d) { return null; }
            @Override public Set<String> findMissingRoleNames(String r, java.util.Collection<String> n) { return Set.of(); }
            @Override public KeycloakGroupInspection inspectGroupWithAncestors(String r, String g) { return null; }
            @Override public Set<String> fetchUserGroupIds(String r, String s) { return Set.of(); }
        };
        assertThat(defaultTrue.revokeUserSynchronouslyWithOutcome("acme", "s", 1L, "DISABLED"))
                .isEqualTo(RevocationAttemptOutcome.REVOKED);
        assertThat(defaultFalse.revokeUserSynchronouslyWithOutcome("acme", "s", 1L, "DISABLED"))
                .isEqualTo(RevocationAttemptOutcome.DEFERRED_UNCERTAIN);
        assertThat(defaultTrue.fetchUserDirectRoles("acme", "s")).isEmpty();
        assertThat(defaultTrue.inspectGroupsWithAncestors("acme", null)).isEmpty();
        assertThat(defaultTrue.inspectGroupsWithAncestors("acme", List.of())).isEmpty();
        assertThat(defaultTrue.inspectGroupsWithAncestors("acme", java.util.Arrays.asList(null, " ", "g1")))
                .containsKey("g1");
        RoleValidationAndClosures defaultVac = defaultTrue.validateAndExpandRoles("acme", List.of(), List.of());
        assertThat(defaultVac.missingRoleNames()).isEmpty();
        assertThat(defaultVac.compositeClosures()).isEmpty();
        RoleValidationAndClosures nullVac = new RoleValidationAndClosures(null, null);
        assertThat(nullVac.missingRoleNames()).isEmpty();
        assertThat(nullVac.compositeClosures()).isEmpty();

        assertThatThrownBy(() -> client.revokeUserSynchronouslyWithOutcome("  ", "s", 1L, "DISABLED"))
                .isInstanceOf(ApiException.class);

        UserResource nonNumericVerRes = mock(UserResource.class);
        UserRepresentation nonNumericVerRep = new UserRepresentation();
        nonNumericVerRep.setAttributes(new HashMap<>(Map.of("awgment_sync_version", List.of("not-a-number"))));
        when(usersResource.get("kc-badver")).thenReturn(nonNumericVerRes);
        when(nonNumericVerRes.toRepresentation()).thenReturn(nonNumericVerRep);
        assertThat(client.revokeUserSynchronouslyWithOutcome("acme", "kc-badver", 1L, "DISABLED"))
                .isEqualTo(RevocationAttemptOutcome.REVOKED);

        when(clientsResource.findAll()).thenReturn(List.of());
        ClientRepresentation trustedOnly = new ClientRepresentation();
        trustedOnly.setId("client-uuid-awgment");
        trustedOnly.setClientId("awgment-account");
        when(clientsResource.findByClientId("awgment-account")).thenReturn(List.of(trustedOnly));
        assertThat(client.expandCompositeClosure("acme", List.of("awgment-user"))).contains("awgment-user");

        ClientRepresentation builtInBroker = new ClientRepresentation();
        builtInBroker.setId("broker-uuid");
        builtInBroker.setClientId("broker");
        ClientRepresentation noIdClient = new ClientRepresentation();
        noIdClient.setId("  ");
        when(clientsResource.findAll()).thenReturn(java.util.Arrays.asList(null, noIdClient, builtInBroker, trustedOnly));
        assertThat(client.expandCompositeClosure("acme", java.util.Arrays.asList(null, "  ", "awgment-user")))
                .contains("awgment-user");

        assertThatThrownBy(() -> client.revokeUserSynchronouslyWithOutcome(null, "s", 1L, "DISABLED"))
                .isInstanceOf(ApiException.class);
        assertThat(client.fetchUserEffectiveRoles("acme", "   ")).isEmpty();

        UserResource emptyAttrRes = mock(UserResource.class);
        UserRepresentation emptyAttrRep = new UserRepresentation();
        emptyAttrRep.setAttributes(new HashMap<>(Map.of("awgment_sync_version", List.of())));
        when(usersResource.get("kc-emptyver")).thenReturn(emptyAttrRes);
        when(emptyAttrRes.toRepresentation()).thenReturn(emptyAttrRep);
        assertThat(client.revokeUserSynchronouslyWithOutcome("acme", "kc-emptyver", 1L, "DISABLED"))
                .isEqualTo(RevocationAttemptOutcome.REVOKED);

        UserResource blankAttrRes = mock(UserResource.class);
        UserRepresentation blankAttrRep = new UserRepresentation();
        blankAttrRep.setAttributes(new HashMap<>(Map.of("awgment_sync_version", List.of("  "))));
        when(usersResource.get("kc-blankver")).thenReturn(blankAttrRes);
        when(blankAttrRes.toRepresentation()).thenReturn(blankAttrRep);
        assertThat(client.revokeUserSynchronouslyWithOutcome("acme", "kc-blankver", 1L, "DISABLED"))
                .isEqualTo(RevocationAttemptOutcome.REVOKED);

        KeycloakAdminProperties secretProps = new KeycloakAdminProperties();
        secretProps.setServerUrl("http://localhost:8080");
        secretProps.setRealm("master");
        secretProps.setClientId("svc");
        secretProps.setClientSecret("sec");
        KeycloakAdminUserSyncClient.buildBoundedClient(secretProps).close();
        KeycloakAdminProperties pwProps = new KeycloakAdminProperties();
        pwProps.setServerUrl("http://localhost:8080");
        pwProps.setRealm("master");
        pwProps.setClientId("admin-cli");
        pwProps.setUsername("admin");
        pwProps.setPassword("pw");
        KeycloakAdminUserSyncClient.buildBoundedClient(pwProps).close();
        client.close();
    }

    @Test
    void shouldListManageableRolesCreateClientRoleFindMissingRolesAndInspectAncestorGroupsAndConvergeGroups() {
        KeycloakAdminUserSyncClient client = newClient(false);

        // 1. listManageableRoles excludes default-roles-acme, offline_access, uma_authorization & builtin clients
        RoleRepresentation defaultRole = role("r-def", "default-roles-acme", false);
        RoleRepresentation offlineRole = role("r-off", "offline_access", false);
        RoleRepresentation umaRole = role("r-uma", "uma_authorization", false);
        RoleRepresentation realmCustom = role("r-rc", "custom-realm", true);
        realmCustom.setDescription("Custom realm role");
        when(realmRolesResource.list()).thenReturn(List.of(defaultRole, offlineRole, umaRole, realmCustom));

        ClientRepresentation trustedClientRep = new ClientRepresentation();
        trustedClientRep.setId("client-uuid-awgment");
        trustedClientRep.setClientId("awgment-account");
        ClientRepresentation appClientRep = new ClientRepresentation();
        appClientRep.setId("client-uuid-app");
        appClientRep.setClientId("awgment-app-client");
        ClientRepresentation builtinClientRep = new ClientRepresentation();
        builtinClientRep.setId("client-uuid-builtin");
        builtinClientRep.setClientId("realm-management");
        when(clientsResource.findAll()).thenReturn(List.of(trustedClientRep, appClientRep, builtinClientRep));

        ClientResource appClientRes = mock(ClientResource.class);
        RolesResource appRolesRes = mock(RolesResource.class);
        when(clientsResource.get("client-uuid-app")).thenReturn(appClientRes);
        when(appClientRes.roles()).thenReturn(appRolesRes);

        RoleRepresentation awgUser = role("r-usr", "awgment-user", false);
        RoleRepresentation appViewer = role("r-view", "viewer", false);
        when(trustedClientRolesResource.list()).thenReturn(List.of(awgUser));
        when(appRolesRes.list()).thenReturn(List.of(appViewer));

        List<KeycloakRoleSummary> listed = client.listManageableRoles("acme");
        assertThat(listed).extracting(KeycloakRoleSummary::name)
                .containsExactlyInAnyOrder("custom-realm", "awgment-user", "viewer")
                .doesNotContain("default-roles-acme", "offline_access", "uma_authorization");
        assertThat(listed).filteredOn(r -> "custom-realm".equals(r.name())).singleElement()
                .satisfies(r -> {
                    assertThat(r.scope()).isEqualTo(KeycloakRoleScope.REALM);
                    assertThat(r.clientName()).isNull();
                    assertThat(r.composite()).isTrue();
                });

        // 2. findMissingRoleNames identifies missing roles
        assertThat(client.findMissingRoleNames("acme", List.of())).isEmpty();
        assertThat(client.findMissingRoleNames("acme", List.of("viewer", "awgment-user", "ghost-role", "offline_access")))
                .containsExactlyInAnyOrder("ghost-role", "offline_access");

        // 3. createClientRole: happy path, duplicate 409, missing client 404, transport 502
        org.mockito.Mockito.doReturn(List.of(appClientRep)).when(clientsResource).findByClientId("awgment-app-client");
        org.keycloak.admin.client.resource.RoleResource roleByNameRes = mock(org.keycloak.admin.client.resource.RoleResource.class);
        when(appRolesRes.get("reviewer")).thenReturn(roleByNameRes);
        RoleRepresentation createdRep = role("r-rev", "reviewer", false);
        createdRep.setDescription("App reviewer");
        when(roleByNameRes.toRepresentation())
                .thenThrow(new NotFoundException("not yet created"))
                .thenReturn(createdRep);

        KeycloakRoleSummary createdSummary = client.createClientRole("acme", "awgment-app-client", "reviewer", "App reviewer");
        assertThat(createdSummary.name()).isEqualTo("reviewer");
        assertThat(createdSummary.clientName()).isEqualTo("awgment-app-client");
        assertThat(createdSummary.scope()).isEqualTo(KeycloakRoleScope.CLIENT);
        assertThat(createdSummary.composite()).isFalse();
        verify(appRolesRes).create(any(RoleRepresentation.class));

        // Duplicate role -> 409 DUPLICATE_RESOURCE
        org.keycloak.admin.client.resource.RoleResource existingRoleRes = mock(org.keycloak.admin.client.resource.RoleResource.class);
        when(appRolesRes.get("viewer")).thenReturn(existingRoleRes);
        when(existingRoleRes.toRepresentation()).thenReturn(appViewer);
        assertThatThrownBy(() -> client.createClientRole("acme", "awgment-app-client", "viewer", null))
                .isInstanceOf(ApiException.class)
                .extracting(e -> ((ApiException) e).errorCode())
                .isEqualTo(ApiErrorCode.DUPLICATE_RESOURCE);

        // Missing client -> 404 RESOURCE_NOT_FOUND
        when(clientsResource.findByClientId("missing-client")).thenReturn(List.of());
        assertThatThrownBy(() -> client.createClientRole("acme", "missing-client", "r1", null))
                .isInstanceOf(ApiException.class)
                .extracting(e -> ((ApiException) e).errorCode())
                .isEqualTo(ApiErrorCode.RESOURCE_NOT_FOUND);

        // Transport failure -> 502 UPSTREAM_IDENTITY_PROVIDER_ERROR
        when(clientsResource.findByClientId("awgment-app-client")).thenThrow(new RuntimeException("KC timeout"));
        assertThatThrownBy(() -> client.createClientRole("acme", "awgment-app-client", "r2", null))
                .isInstanceOf(ApiException.class)
                .extracting(e -> ((ApiException) e).errorCode())
                .isEqualTo(ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR);

        // 4. inspectGroupWithAncestors: missing group 404, ancestor chain + cycle safety + composite closure
        var groupsResource = mock(org.keycloak.admin.client.resource.GroupsResource.class);
        when(realmResource.groups()).thenReturn(groupsResource);
        var missingGroupRes = mock(org.keycloak.admin.client.resource.GroupResource.class);
        when(groupsResource.group("g-missing")).thenReturn(missingGroupRes);
        when(missingGroupRes.toRepresentation()).thenThrow(new NotFoundException("missing"));
        assertThatThrownBy(() -> client.inspectGroupWithAncestors("acme", "g-missing"))
                .isInstanceOf(ApiException.class)
                .extracting(e -> ((ApiException) e).errorCode())
                .isEqualTo(ApiErrorCode.RESOURCE_NOT_FOUND);

        var parentGroupRep = new org.keycloak.representations.idm.GroupRepresentation();
        parentGroupRep.setId("g-parent");
        parentGroupRep.setName("security-parent");
        parentGroupRep.setPath("/security-parent");

        var childGroupRep = new org.keycloak.representations.idm.GroupRepresentation();
        childGroupRep.setId("g-child");
        childGroupRep.setName("eng-child");
        childGroupRep.setPath("/security-parent/eng-child");
        childGroupRep.setParentId("g-parent");

        var parentGroupRes = mock(org.keycloak.admin.client.resource.GroupResource.class);
        var childGroupRes = mock(org.keycloak.admin.client.resource.GroupResource.class);
        when(groupsResource.group("g-parent")).thenReturn(parentGroupRes);
        when(groupsResource.group("g-child")).thenReturn(childGroupRes);
        when(parentGroupRes.toRepresentation()).thenReturn(parentGroupRep);
        when(childGroupRes.toRepresentation()).thenReturn(childGroupRep);

        RoleRepresentation bridgeComposite = role("r-bridge", "bridge-to-admin", true);
        RoleRepresentation tier1Admin = role("r-t1", "awgment-account-admin", false);
        when(roleByIdResource.getRoleComposites("r-bridge")).thenReturn(Set.of(tier1Admin));

        RoleMappingResource childMappings = mock(RoleMappingResource.class);
        MappingsRepresentation childAll = new MappingsRepresentation();
        ClientMappingsRepresentation childCm = new ClientMappingsRepresentation();
        childCm.setClient("awgment-app-client");
        childCm.setMappings(List.of(appViewer));
        childAll.setClientMappings(Map.of("awgment-app-client", childCm));
        when(childGroupRes.roles()).thenReturn(childMappings);
        when(childMappings.getAll()).thenReturn(childAll);

        RoleMappingResource parentMappings = mock(RoleMappingResource.class);
        MappingsRepresentation parentAll = new MappingsRepresentation();
        parentAll.setRealmMappings(List.of(bridgeComposite));
        when(parentGroupRes.roles()).thenReturn(parentMappings);
        when(parentMappings.getAll()).thenReturn(parentAll);

        KeycloakGroupInspection inspection = client.inspectGroupWithAncestors("acme", "g-child");
        assertThat(inspection.groupId()).isEqualTo("g-child");
        assertThat(inspection.ancestorIds()).containsExactly("g-parent");
        assertThat(inspection.directAndInheritedRoles()).containsExactlyInAnyOrder("viewer", "bridge-to-admin");
        assertThat(inspection.effectiveExpandedRoles())
                .containsExactlyInAnyOrder("viewer", "bridge-to-admin", "awgment-account-admin");

        // 5. fetchUserGroupIds & convergeGroups (null skips, non-null diffs O(G))
        UserResource groupUserRes = mock(UserResource.class);
        when(usersResource.get("kc-grp-u")).thenReturn(groupUserRes);
        when(groupUserRes.groups()).thenReturn(List.of(parentGroupRep));
        assertThat(client.fetchUserGroupIds("acme", "kc-grp-u")).containsExactly("g-parent");
        assertThat(client.fetchUserGroupIds("acme", " ")).isEmpty();

        UserRepresentation existingRep = userRep("kc-grp-u", "grpu", "1");
        RoleMappingResource emptyGroupUserRoles = mockRoleMappings(List.of(), List.of());
        when(groupUserRes.toRepresentation()).thenReturn(existingRep);
        when(groupUserRes.roles()).thenReturn(emptyGroupUserRoles);

        // desiredGroups == null -> groups() / joinGroup / leaveGroup NOT called during reconcile
        org.mockito.Mockito.clearInvocations(groupUserRes);
        when(groupUserRes.toRepresentation()).thenReturn(existingRep);
        when(groupUserRes.roles()).thenReturn(emptyGroupUserRoles);
        UserReconcilePayload nullGroupsPayload = new UserReconcilePayload(
                920L, "kc-grp-u", "grpu", "grpu" + "@" + "acme.invalid",
                "G", "U", "en", UserStatus.ACTIVE, IdentitySource.EXTERNAL_IDP, null, null, 2L);
        client.reconcileUser("acme", nullGroupsPayload);
        verify(groupUserRes, never()).joinGroup(any());
        verify(groupUserRes, never()).leaveGroup(any());

        // desiredGroups == ["g-child"] -> joins g-child, leaves g-parent (ignoring NotFoundException on leaveGroup)
        when(groupUserRes.groups()).thenReturn(List.of(parentGroupRep));
        org.mockito.Mockito.doThrow(new NotFoundException("deleted")).when(groupUserRes).leaveGroup("g-parent");
        UserReconcilePayload diffGroupsPayload = new UserReconcilePayload(
                920L, "kc-grp-u", "grpu", "grpu" + "@" + "acme.invalid",
                "G", "U", "en", UserStatus.ACTIVE, IdentitySource.KEYCLOAK_LOCAL, null, List.of("g-child"), 3L);
        client.reconcileUser("acme", diffGroupsPayload);
        verify(groupUserRes).joinGroup("g-child");
        verify(groupUserRes).leaveGroup("g-parent");

        // 6. Edge branches: path-based parent lookup, cycle detection, fallback listAll when getAll() == null,
        //    WebApplicationException 409/404/500, fetchUserGroupIds NotFoundException, blank inputs
        var pathParent = new org.keycloak.representations.idm.GroupRepresentation();
        pathParent.setId("g-path-parent");
        pathParent.setName("root");
        pathParent.setPath("/root");
        var pathChild = new org.keycloak.representations.idm.GroupRepresentation();
        pathChild.setId("g-path-child");
        pathChild.setName("sub");
        pathChild.setPath("/root/sub");
        pathChild.setParentId(null);

        var pathChildRes = mock(org.keycloak.admin.client.resource.GroupResource.class);
        var pathParentRes = mock(org.keycloak.admin.client.resource.GroupResource.class);
        when(groupsResource.group("g-path-child")).thenReturn(pathChildRes);
        when(groupsResource.group("g-path-parent")).thenReturn(pathParentRes);
        when(pathChildRes.toRepresentation()).thenReturn(pathChild);
        when(realmResource.getGroupByPath("/root")).thenReturn(pathParent);

        RoleMappingResource fallbackChildMap = mockRoleMappings(List.of(realmCustom), List.of(awgUser));
        when(fallbackChildMap.getAll()).thenReturn(null);
        when(pathChildRes.roles()).thenReturn(fallbackChildMap);
        when(pathParentRes.roles()).thenReturn(null);

        KeycloakGroupInspection pathInsp = client.inspectGroupWithAncestors("acme", "g-path-child");
        assertThat(pathInsp.ancestorIds()).containsExactly("g-path-parent");
        assertThat(pathInsp.directAndInheritedRoles()).containsExactlyInAnyOrder("custom-realm", "awgment-user");

        // Cycle in parentId stops cleanly
        var cycA = new org.keycloak.representations.idm.GroupRepresentation();
        cycA.setId("g-cyc-a");
        cycA.setParentId("g-cyc-a");
        var cycRes = mock(org.keycloak.admin.client.resource.GroupResource.class);
        when(groupsResource.group("g-cyc-a")).thenReturn(cycRes);
        when(cycRes.toRepresentation()).thenReturn(cycA);
        when(cycRes.roles()).thenReturn(null);
        assertThat(client.inspectGroupWithAncestors("acme", "g-cyc-a").ancestorIds()).isEmpty();

        assertThatThrownBy(() -> client.inspectGroupWithAncestors("acme", " "))
                .isInstanceOf(ApiException.class)
                .extracting(e -> ((ApiException) e).errorCode())
                .isEqualTo(ApiErrorCode.RESOURCE_NOT_FOUND);

        // fetchUserGroupIds NotFoundException in valid realm returns empty set
        when(usersResource.get("kc-missing-user")).thenThrow(new NotFoundException("no user"));
        when(realmResource.toRepresentation()).thenReturn(new org.keycloak.representations.idm.RealmRepresentation());
        assertThat(client.fetchUserGroupIds("acme", "kc-missing-user")).isEmpty();

        // createClientRole validation & WebApplicationException 409 / 404 / 500
        assertThatThrownBy(() -> client.createClientRole("acme", " ", "role", null))
                .isInstanceOf(ApiException.class)
                .extracting(e -> ((ApiException) e).errorCode())
                .isEqualTo(ApiErrorCode.VALIDATION_FAILED);
        org.mockito.Mockito.doReturn(List.of(appClientRep)).when(clientsResource).findByClientId("awgment-app-client");
        org.keycloak.admin.client.resource.RoleResource raceRoleRes = mock(org.keycloak.admin.client.resource.RoleResource.class);
        when(appRolesRes.get("race-role")).thenReturn(raceRoleRes);
        when(raceRoleRes.toRepresentation()).thenThrow(new NotFoundException("missing"));
        org.mockito.Mockito.doThrow(new jakarta.ws.rs.WebApplicationException(Response.status(409).build()))
                .when(appRolesRes).create(any(RoleRepresentation.class));
        assertThatThrownBy(() -> client.createClientRole("acme", "awgment-app-client", "race-role", null))
                .isInstanceOf(ApiException.class)
                .extracting(e -> ((ApiException) e).errorCode())
                .isEqualTo(ApiErrorCode.DUPLICATE_RESOURCE);

        org.mockito.Mockito.doThrow(new jakarta.ws.rs.WebApplicationException(Response.status(404).build()))
                .when(appRolesRes).create(any(RoleRepresentation.class));
        assertThatThrownBy(() -> client.createClientRole("acme", "awgment-app-client", "race-role", null))
                .isInstanceOf(ApiException.class)
                .extracting(e -> ((ApiException) e).errorCode())
                .isEqualTo(ApiErrorCode.RESOURCE_NOT_FOUND);

        org.mockito.Mockito.doThrow(new jakarta.ws.rs.WebApplicationException(Response.serverError().build()))
                .when(appRolesRes).create(any(RoleRepresentation.class));
        assertThatThrownBy(() -> client.createClientRole("acme", "awgment-app-client", "race-role", null))
                .isInstanceOf(ApiException.class)
                .extracting(e -> ((ApiException) e).errorCode())
                .isEqualTo(ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR);

        // Post-create read NotFoundException falls back gracefully + null rolesResource -> 502
        org.mockito.Mockito.doNothing().when(appRolesRes).create(any(RoleRepresentation.class));
        assertThat(client.createClientRole("acme", "awgment-app-client", "race-role", "desc").name())
                .isEqualTo("race-role");

        when(appClientRes.roles()).thenReturn(null);
        assertThatThrownBy(() -> client.createClientRole("acme", "awgment-app-client", "race-role", null))
                .isInstanceOf(ApiException.class)
                .extracting(e -> ((ApiException) e).errorCode())
                .isEqualTo(ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR);
        when(appClientRes.roles()).thenReturn(appRolesRes);

        // Null-id RoleRepresentation on group resolves composite via realmRoles / allClientRoles + getGroupByPath NotFound
        RoleRepresentation noIdBridge = new RoleRepresentation("bridge-to-admin", null, false);
        var noIdGroup = new org.keycloak.representations.idm.GroupRepresentation();
        noIdGroup.setId("g-noid");
        noIdGroup.setName("noid");
        noIdGroup.setPath("/missing-parent/noid");
        var noIdGroupRes = mock(org.keycloak.admin.client.resource.GroupResource.class);
        when(groupsResource.group("g-noid")).thenReturn(noIdGroupRes);
        when(noIdGroupRes.toRepresentation()).thenReturn(noIdGroup);
        when(realmResource.getGroupByPath("/missing-parent")).thenThrow(new NotFoundException("no parent"));

        RoleMappingResource noIdMap = mock(RoleMappingResource.class);
        MappingsRepresentation noIdAll = new MappingsRepresentation();
        noIdAll.setRealmMappings(List.of(noIdBridge));
        noIdMap.getAll();
        when(noIdGroupRes.roles()).thenReturn(noIdMap);
        when(noIdMap.getAll()).thenReturn(noIdAll);
        RoleRepresentation indexedBridge = role("r-bridge", "bridge-to-admin", true);
        when(realmRolesResource.list()).thenReturn(List.of(indexedBridge));
        assertThat(client.inspectGroupWithAncestors("acme", "g-noid").effectiveExpandedRoles())
                .containsExactlyInAnyOrder("bridge-to-admin", "awgment-account-admin");

        // Null target group rep -> 404; null groupsResource -> 502; RuntimeException wrappers -> 502
        var nullRepGroupRes = mock(org.keycloak.admin.client.resource.GroupResource.class);
        when(groupsResource.group("g-null")).thenReturn(nullRepGroupRes);
        when(nullRepGroupRes.toRepresentation()).thenReturn(null);
        assertThatThrownBy(() -> client.inspectGroupWithAncestors("acme", "g-null"))
                .isInstanceOf(ApiException.class)
                .extracting(e -> ((ApiException) e).errorCode())
                .isEqualTo(ApiErrorCode.RESOURCE_NOT_FOUND);

        when(realmResource.groups()).thenReturn(null);
        assertThatThrownBy(() -> client.inspectGroupWithAncestors("acme", "g-null"))
                .isInstanceOf(ApiException.class)
                .extracting(e -> ((ApiException) e).errorCode())
                .isEqualTo(ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR);
        when(realmResource.groups()).thenReturn(groupsResource);

        when(usersResource.get("kc-grp-err")).thenThrow(new RuntimeException("KC down"));
        assertThatThrownBy(() -> client.fetchUserGroupIds("acme", "kc-grp-err"))
                .isInstanceOf(ApiException.class)
                .extracting(e -> ((ApiException) e).errorCode())
                .isEqualTo(ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR);

        when(realmRolesResource.list()).thenThrow(new RuntimeException("KC down"));
        assertThatThrownBy(() -> client.listManageableRoles("acme"))
                .isInstanceOf(ApiException.class)
                .extracting(e -> ((ApiException) e).errorCode())
                .isEqualTo(ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR);
        assertThatThrownBy(() -> client.findMissingRoleNames("acme", List.of("viewer")))
                .isInstanceOf(ApiException.class)
                .extracting(e -> ((ApiException) e).errorCode())
                .isEqualTo(ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR);
    }

    @Test
    void shouldCoverAdditionalDefensiveBranchesInRolesGroupsAndClientLookup() {
        KeycloakAdminUserSyncClient client = newClient(false);

        // 1. listManageableRoles with client missing clientId + realm role only
        RoleRepresentation r1 = role("id-1", "custom-a", false);
        when(realmRolesResource.list()).thenReturn(List.of(r1));
        ClientRepresentation noClientId = new ClientRepresentation();
        noClientId.setId("uuid-no-cid");
        noClientId.setClientId(null);
        ClientRepresentation validApp = new ClientRepresentation();
        validApp.setId("uuid-app");
        validApp.setClientId("awgment-app-client");
        ClientResource appRes = mock(ClientResource.class);
        RolesResource appRoles = mock(RolesResource.class);
        when(clientsResource.findAll()).thenReturn(List.of(noClientId, validApp));
        when(clientsResource.get("uuid-app")).thenReturn(appRes);
        when(appRes.roles()).thenReturn(appRoles);
        RoleRepresentation appRole = role("id-2", "app-z", false);
        when(appRoles.list()).thenReturn(List.of(appRole));
        assertThat(client.listManageableRoles("acme"))
                .extracting(KeycloakRoleSummary::name)
                .containsExactly("custom-a", "app-z");

        // 2. createClientRole null/blank branches & findExactClientByClientId mismatches
        assertThatThrownBy(() -> client.createClientRole("acme", null, "r", null))
                .isInstanceOf(ApiException.class)
                .extracting(e -> ((ApiException) e).errorCode())
                .isEqualTo(ApiErrorCode.VALIDATION_FAILED);
        assertThatThrownBy(() -> client.createClientRole("acme", "awgment-app-client", null, null))
                .isInstanceOf(ApiException.class)
                .extracting(e -> ((ApiException) e).errorCode())
                .isEqualTo(ApiErrorCode.VALIDATION_FAILED);
        assertThatThrownBy(() -> client.createClientRole("acme", "awgment-app-client", "  ", null))
                .isInstanceOf(ApiException.class)
                .extracting(e -> ((ApiException) e).errorCode())
                .isEqualTo(ApiErrorCode.VALIDATION_FAILED);

        when(clientsResource.findByClientId("null-list")).thenReturn(null);
        assertThatThrownBy(() -> client.createClientRole("acme", "null-list", "r", null))
                .isInstanceOf(ApiException.class)
                .extracting(e -> ((ApiException) e).errorCode())
                .isEqualTo(ApiErrorCode.RESOURCE_NOT_FOUND);

        ClientRepresentation blankUuidClient = new ClientRepresentation();
        blankUuidClient.setId("  ");
        blankUuidClient.setClientId("blank-uuid");
        ClientRepresentation wrongNameClient = new ClientRepresentation();
        wrongNameClient.setId("uuid-wrong");
        wrongNameClient.setClientId("other-name");
        when(clientsResource.findByClientId("blank-uuid"))
                .thenReturn(java.util.Arrays.asList(null, wrongNameClient, blankUuidClient));
        assertThatThrownBy(() -> client.createClientRole("acme", "blank-uuid", "r", null))
                .isInstanceOf(ApiException.class)
                .extracting(e -> ((ApiException) e).errorCode())
                .isEqualTo(ApiErrorCode.RESOURCE_NOT_FOUND);

        when(realmResource.clients()).thenReturn(null);
        assertThatThrownBy(() -> client.createClientRole("acme", "awgment-app-client", "r", null))
                .isInstanceOf(ApiException.class)
                .extracting(e -> ((ApiException) e).errorCode())
                .isEqualTo(ApiErrorCode.RESOURCE_NOT_FOUND);
        when(realmResource.clients()).thenReturn(clientsResource);

        // 3. inspectGroupWithAncestors null GroupResource, null/blank group roles, client-role no-id expansion,
        //    null/blank path, and path-lookup cycle / null id
        var groupsResource = mock(org.keycloak.admin.client.resource.GroupsResource.class);
        when(realmResource.groups()).thenReturn(groupsResource);

        var grpRep = new org.keycloak.representations.idm.GroupRepresentation();
        grpRep.setId("g-edge");
        grpRep.setName("edge");
        grpRep.setPath("   ");
        grpRep.setParentId("g-missing-res");
        var grpRes = mock(org.keycloak.admin.client.resource.GroupResource.class);
        when(groupsResource.group("g-edge")).thenReturn(grpRes);
        when(groupsResource.group("g-missing-res")).thenReturn(null);
        when(grpRes.toRepresentation()).thenReturn(grpRep);

        RoleMappingResource edgeMap = mock(RoleMappingResource.class);
        MappingsRepresentation edgeAll = new MappingsRepresentation();
        edgeAll.setRealmMappings(java.util.Arrays.asList(null, new RoleRepresentation(" ", null, false)));
        ClientMappingsRepresentation nullMapCm = new ClientMappingsRepresentation();
        nullMapCm.setMappings(null);
        ClientMappingsRepresentation validCm = new ClientMappingsRepresentation();
        RoleRepresentation noIdClientRole = new RoleRepresentation("app-z", null, false);
        validCm.setMappings(List.of(noIdClientRole));
        Map<String, ClientMappingsRepresentation> cmMap = new HashMap<>();
        cmMap.put("null-cm", null);
        cmMap.put("empty-cm", nullMapCm);
        cmMap.put("app-cm", validCm);
        edgeAll.setClientMappings(cmMap);
        when(grpRes.roles()).thenReturn(edgeMap);
        when(edgeMap.getAll()).thenReturn(edgeAll);

        KeycloakGroupInspection edgeInsp = client.inspectGroupWithAncestors("acme", "g-edge");
        assertThat(edgeInsp.directAndInheritedRoles()).containsExactly("app-z");
        assertThat(edgeInsp.ancestorIds()).isEmpty();

        // Fallback when getAll() == null and realmLevel/clientLevel scopes are null
        when(edgeMap.getAll()).thenReturn(null);
        when(edgeMap.realmLevel()).thenReturn(null);
        when(edgeMap.clientLevel("uuid-app")).thenReturn(null);
        assertThat(client.inspectGroupWithAncestors("acme", "g-edge").directAndInheritedRoles()).isEmpty();

        // Path cycle & null/blank parent path resolution
        grpRep.setParentId(null);
        grpRep.setPath("/cyc/child");
        var selfParent = new org.keycloak.representations.idm.GroupRepresentation();
        selfParent.setId("g-edge");
        when(realmResource.getGroupByPath("/cyc")).thenReturn(selfParent);
        assertThat(client.inspectGroupWithAncestors("acme", "g-edge").ancestorIds()).isEmpty();

        selfParent.setId("   ");
        assertThat(client.inspectGroupWithAncestors("acme", "g-edge").ancestorIds()).isEmpty();

        // 4. fetchUserGroupIds & convergeGroups with null/blank group entries and kept groups
        var nullIdGrp = new org.keycloak.representations.idm.GroupRepresentation();
        nullIdGrp.setId(null);
        var blankIdGrp = new org.keycloak.representations.idm.GroupRepresentation();
        blankIdGrp.setId("  ");
        var keptGrp = new org.keycloak.representations.idm.GroupRepresentation();
        keptGrp.setId("g-keep");

        UserResource grpEdgeUserRes = mock(UserResource.class);
        when(usersResource.get("kc-edge-grp")).thenReturn(grpEdgeUserRes);
        when(grpEdgeUserRes.groups()).thenReturn(java.util.Arrays.asList(null, nullIdGrp, blankIdGrp, keptGrp));
        assertThat(client.fetchUserGroupIds("acme", "kc-edge-grp")).containsExactly("g-keep");

        UserRepresentation rep = userRep("kc-edge-grp", "edgegrp", "1");
        RoleMappingResource emptyMappings = mockRoleMappings(List.of(), List.of());
        when(grpEdgeUserRes.toRepresentation()).thenReturn(rep);
        when(grpEdgeUserRes.roles()).thenReturn(emptyMappings);
        UserReconcilePayload keepGroupPayload = new UserReconcilePayload(
                950L, "kc-edge-grp", "edgegrp", "eg" + "@" + "acme.invalid",
                "E", "G", "en", UserStatus.ACTIVE, IdentitySource.KEYCLOAK_LOCAL,
                null, List.of("g-keep"), 2L);
        client.reconcileUser("acme", keepGroupPayload);
        verify(grpEdgeUserRes, never()).joinGroup(any());
        verify(grpEdgeUserRes, never()).leaveGroup(any());
    }

    @Test
    void pr1Pr3Pr4ShouldSeparateDirectRolesBatchGraphCallsScopeClientsAndDetectRoleCollisions() {
        KeycloakAdminUserSyncClient client = newClient(false);

        // PR-1: fetchUserDirectRoles reads ONLY roleMappings.getAll() direct realm + manageable-client mappings
        // (ignores listEffective() and ignores non-manageable clients like awgment-web)
        UserResource directRes = mock(UserResource.class);
        RoleMappingResource directMappings = mock(RoleMappingResource.class);
        RoleScopeResource realmScope = mock(RoleScopeResource.class);
        when(directMappings.realmLevel()).thenReturn(realmScope);
        when(realmScope.listEffective()).thenReturn(List.of(role("r-eff", "awgment-account-admin", false)));
        MappingsRepresentation getAllRep = new MappingsRepresentation();
        getAllRep.setRealmMappings(List.of(role("r-realm", "custom-realm", false)));
        ClientMappingsRepresentation trustedCm = new ClientMappingsRepresentation();
        trustedCm.setClient("awgment-account");
        trustedCm.setMappings(List.of(role("r-usr", "awgment-user", false)));
        ClientMappingsRepresentation appCm = new ClientMappingsRepresentation();
        appCm.setClient("awgment-app-client");
        appCm.setMappings(List.of(role("r-view", "viewer", false)));
        ClientMappingsRepresentation unmanagedWebCm = new ClientMappingsRepresentation();
        unmanagedWebCm.setClient("awgment-web");
        unmanagedWebCm.setMappings(List.of(role("r-web", "awgment-acl-read", false)));
        getAllRep.setClientMappings(Map.of(
                "awgment-account", trustedCm,
                "awgment-app-client", appCm,
                "awgment-web", unmanagedWebCm
        ));
        when(usersResource.get("kc-direct-1")).thenReturn(directRes);
        when(directRes.roles()).thenReturn(directMappings);
        when(directMappings.getAll()).thenReturn(getAllRep);

        Set<String> directRoles = client.fetchUserDirectRoles("acme", "kc-direct-1");
        assertThat(directRoles).containsExactlyInAnyOrder("custom-realm", "awgment-user", "viewer")
                .doesNotContain("awgment-account-admin", "awgment-acl-read");
        verify(realmScope, never()).listEffective();

        // PR-4: resolveManageableClients strictly scopes to trustedClientId + securityProperties.getManageableClients()
        // (excludes awgment-web, awgment-service-client, and case-insensitive built-ins like REALM-MANAGEMENT)
        ClientRepresentation trustedRep = new ClientRepresentation();
        trustedRep.setId("client-uuid-awgment");
        trustedRep.setClientId("awgment-account");
        ClientRepresentation appRep = new ClientRepresentation();
        appRep.setId("client-uuid-app");
        appRep.setClientId("awgment-app-client");
        ClientRepresentation webRep = new ClientRepresentation();
        webRep.setId("client-uuid-web");
        webRep.setClientId("awgment-web");
        ClientRepresentation upperBuiltin = new ClientRepresentation();
        upperBuiltin.setId("client-uuid-builtin-up");
        upperBuiltin.setClientId("REALM-MANAGEMENT");

        ClientResource appRes = mock(ClientResource.class);
        RolesResource appRoles = mock(RolesResource.class);
        ClientResource webRes = mock(ClientResource.class);
        RolesResource webRoles = mock(RolesResource.class);
        when(clientsResource.findAll()).thenReturn(List.of(trustedRep, appRep, webRep, upperBuiltin));
        when(clientsResource.get("client-uuid-app")).thenReturn(appRes);
        when(appRes.roles()).thenReturn(appRoles);
        when(clientsResource.get("client-uuid-web")).thenReturn(webRes);
        when(webRes.roles()).thenReturn(webRoles);

        RoleRepresentation sharedComposite = role("id-shared", "shared-child", true);
        RoleRepresentation compA = role("id-ca", "comp-a", true);
        RoleRepresentation compB = role("id-cb", "comp-b", true);
        RoleRepresentation leafAdmin = role("id-t1", "awgment-account-admin", false);
        RoleRepresentation appViewer = role("id-v", "viewer", false);
        RoleRepresentation webSecretRole = role("id-ws", "web-only-role", false);

        when(realmRolesResource.list()).thenReturn(List.of(compA, compB, sharedComposite));
        when(trustedClientRolesResource.list()).thenReturn(List.of(leafAdmin));
        when(appRoles.list()).thenReturn(List.of(appViewer));
        when(webRoles.list()).thenReturn(List.of(webSecretRole));
        when(roleByIdResource.getRoleComposites("id-ca")).thenReturn(Set.of(sharedComposite));
        when(roleByIdResource.getRoleComposites("id-cb")).thenReturn(Set.of(sharedComposite));
        when(roleByIdResource.getRoleComposites("id-shared")).thenReturn(Set.of(leafAdmin));

        assertThat(client.listManageableRoles("acme"))
                .extracting(KeycloakRoleSummary::name)
                .doesNotContain("web-only-role");
        verify(webRoles, never()).list();

        // PR-3: expandCompositeClosures fetches realmRolesResource.list() & appRoles.list() AT MOST ONCE across batch,
        // and calls getRoleComposites("id-shared") AT MOST ONCE even when shared across comp-a & comp-b!
        org.mockito.Mockito.clearInvocations(realmRolesResource, appRoles, roleByIdResource);
        Map<String, Set<String>> batchClosures = client.expandCompositeClosures(
                "acme", List.of("comp-a", "comp-b"));
        assertThat(batchClosures.get("comp-a"))
                .containsExactlyInAnyOrder("comp-a", "shared-child", "awgment-account-admin");
        assertThat(batchClosures.get("comp-b"))
                .containsExactlyInAnyOrder("comp-b", "shared-child", "awgment-account-admin");
        verify(realmRolesResource, org.mockito.Mockito.times(1)).list();
        verify(appRoles, org.mockito.Mockito.times(1)).list();
        verify(roleByIdResource, org.mockito.Mockito.times(1)).getRoleComposites("id-shared");

        // PR-3: inspectGroupsWithAncestors does NOT fetch realm/client role lists when all RoleRepresentations have id != null
        org.mockito.Mockito.clearInvocations(realmRolesResource, appRoles, clientsResource);
        var groupsResource = mock(org.keycloak.admin.client.resource.GroupsResource.class);
        when(realmResource.groups()).thenReturn(groupsResource);
        var grp1 = new org.keycloak.representations.idm.GroupRepresentation();
        grp1.setId("g-1");
        grp1.setName("g1");
        grp1.setPath("/g1");
        var grp2 = new org.keycloak.representations.idm.GroupRepresentation();
        grp2.setId("g-2");
        grp2.setName("g2");
        grp2.setPath("/g1/g2");
        grp2.setParentId("g-1");
        var grp1Res = mock(org.keycloak.admin.client.resource.GroupResource.class);
        var grp2Res = mock(org.keycloak.admin.client.resource.GroupResource.class);
        when(groupsResource.group("g-1")).thenReturn(grp1Res);
        when(groupsResource.group("g-2")).thenReturn(grp2Res);
        when(grp1Res.toRepresentation()).thenReturn(grp1);
        when(grp2Res.toRepresentation()).thenReturn(grp2);
        RoleMappingResource g1Map = mock(RoleMappingResource.class);
        MappingsRepresentation g1All = new MappingsRepresentation();
        g1All.setRealmMappings(List.of(sharedComposite));
        when(grp1Res.roles()).thenReturn(g1Map);
        when(g1Map.getAll()).thenReturn(g1All);
        when(grp2Res.roles()).thenReturn(null);

        Map<String, KeycloakGroupInspection> batchGroups = client.inspectGroupsWithAncestors("acme", List.of("g-1", "g-2"));
        assertThat(batchGroups.get("g-2").effectiveExpandedRoles())
                .containsExactlyInAnyOrder("shared-child", "awgment-account-admin");
        verify(realmRolesResource, never()).list();
        verify(clientsResource, never()).findAll();

        // PR-3: convergeRoles skips indexClientRoles for non-trusted client when remaining desired is satisfied & no current mappings
        org.mockito.Mockito.clearInvocations(appRoles);
        UserResource skipAppRes = mock(UserResource.class);
        RoleMappingResource skipAppMap = mockRoleMappings(List.of(), List.of());
        when(skipAppMap.getAll()).thenReturn(new MappingsRepresentation());
        when(usersResource.get("kc-skip-app")).thenReturn(skipAppRes);
        when(skipAppRes.toRepresentation()).thenReturn(userRep("kc-skip-app", "skipapp", "1"));
        when(skipAppRes.roles()).thenReturn(skipAppMap);
        client.reconcileUser("acme", new UserReconcilePayload(
                991L, "kc-skip-app", "skipapp", "s" + "@" + "acme.invalid",
                "S", "A", "en", UserStatus.ACTIVE, IdentitySource.KEYCLOAK_LOCAL,
                List.of("awgment-account-admin"), 2L));
        verify(appRoles, never()).list();

        // PR-4: Colliding role name across realm & client or two clients is rejected deterministically during validation
        RoleRepresentation collidingRealmRole = role("id-col-r", "viewer", false);
        when(realmRolesResource.list()).thenReturn(List.of(collidingRealmRole));
        assertThatThrownBy(() -> client.findMissingRoleNames("acme", List.of("viewer")))
                .isInstanceOf(ApiException.class)
                .extracting(e -> ((ApiException) e).errorCode())
                .isEqualTo(ApiErrorCode.VALIDATION_FAILED);

        // PR-1 / PR-3 additional edge branches: fetchUserDirectRoles blank/null/missing/404,
        // expandCompositeClosures empty/error, validateAndExpandRoles happy/empty/error, inspectGroupsWithAncestors empty/error
        assertThat(client.fetchUserDirectRoles("acme", "  ")).isEmpty();
        when(usersResource.get("kc-no-direct")).thenReturn(directRes);
        when(directMappings.getAll()).thenReturn(null);
        assertThat(client.fetchUserDirectRoles("acme", "kc-no-direct")).isEmpty();
        when(directRes.roles()).thenReturn(null);
        assertThat(client.fetchUserDirectRoles("acme", "kc-no-direct")).isEmpty();

        // Edge MappingsRepresentation: default-roles, offline_access, null/blank realm+client reps, null cm, key fallback
        UserResource edgeDirectRes = mock(UserResource.class);
        RoleMappingResource edgeDirectMap = mock(RoleMappingResource.class);
        MappingsRepresentation edgeAllRep = new MappingsRepresentation();
        edgeAllRep.setRealmMappings(java.util.Arrays.asList(
                null,
                role("r-b", " ", false),
                role("r-d", "default-roles-acme", false),
                role("r-o", "offline_access", false),
                role("r-ok", "realm-keep", false)));
        ClientMappingsRepresentation nullClientNameCm = new ClientMappingsRepresentation();
        nullClientNameCm.setClient(null);
        nullClientNameCm.setMappings(java.util.Arrays.asList(null, role("r-blank", " ", false), role("r-app", "editor", false)));
        ClientMappingsRepresentation nullMappingsCm = new ClientMappingsRepresentation();
        nullMappingsCm.setClient("awgment-account");
        nullMappingsCm.setMappings(null);
        Map<String, ClientMappingsRepresentation> edgeClientMap = new HashMap<>();
        edgeClientMap.put("null-entry", null);
        edgeClientMap.put("awgment-app-client", nullClientNameCm);
        edgeClientMap.put("awgment-account", nullMappingsCm);
        edgeAllRep.setClientMappings(edgeClientMap);
        when(usersResource.get("kc-edge-direct")).thenReturn(edgeDirectRes);
        when(edgeDirectRes.roles()).thenReturn(edgeDirectMap);
        when(edgeDirectMap.getAll()).thenReturn(edgeAllRep);
        assertThat(client.fetchUserDirectRoles("acme", "kc-edge-direct"))
                .containsExactlyInAnyOrder("realm-keep", "editor");

        // Shared ancestor group caching across sibling groups in inspectGroupsWithAncestors
        var grp3 = new org.keycloak.representations.idm.GroupRepresentation();
        grp3.setId("g-3");
        grp3.setName("g3");
        grp3.setPath("/g1/g3");
        grp3.setParentId("g-1");
        var grp3Res = mock(org.keycloak.admin.client.resource.GroupResource.class);
        when(groupsResource.group("g-3")).thenReturn(grp3Res);
        when(grp3Res.toRepresentation()).thenReturn(grp3);
        when(grp3Res.roles()).thenReturn(null);
        Map<String, KeycloakGroupInspection> siblingInspections =
                client.inspectGroupsWithAncestors("acme", List.of("g-2", "g-3", "g-1"));
        assertThat(siblingInspections.get("g-2").ancestorIds()).containsExactly("g-1");
        assertThat(siblingInspections.get("g-3").ancestorIds()).containsExactly("g-1");
        assertThat(siblingInspections.get("g-1").ancestorIds()).isEmpty();

        // Multi-manageable-client ordering + fallback findByClientId with multiple clients
        AwgmentSecurityProperties multiClientSec = new AwgmentSecurityProperties();
        multiClientSec.setTrustedClientId("awgment-account");
        multiClientSec.setManageableClients(java.util.Arrays.asList("awgment-app-client", "partner-app-client"));
        KeycloakAdminUserSyncClient multiClient = new KeycloakAdminUserSyncClient(
                adminProperties, multiClientSec, outboxProperties, meterRegistry, p -> keycloak, false);

        ClientRepresentation partnerRep = new ClientRepresentation();
        partnerRep.setId("client-uuid-partner");
        partnerRep.setClientId("partner-app-client");
        ClientResource partnerRes = mock(ClientResource.class);
        RolesResource partnerRoles = mock(RolesResource.class);
        when(clientsResource.get("client-uuid-partner")).thenReturn(partnerRes);
        when(partnerRes.roles()).thenReturn(partnerRoles);
        when(partnerRoles.list()).thenReturn(List.of(role("id-p", "partner-role", false)));
        when(clientsResource.findAll()).thenReturn(List.of(partnerRep, appRep, trustedRep));
        assertThat(multiClient.listManageableRoles("acme"))
                .extracting(KeycloakRoleSummary::name)
                .contains("partner-role", "viewer", "awgment-account-admin");

        when(clientsResource.findAll()).thenReturn(List.of());
        when(clientsResource.findByClientId("awgment-app-client")).thenReturn(List.of(appRep));
        when(clientsResource.findByClientId("partner-app-client")).thenReturn(List.of(partnerRep));
        assertThat(multiClient.listManageableRoles("acme"))
                .extracting(KeycloakRoleSummary::name)
                .contains("partner-role", "viewer");
        // Restore findAll for subsequent test steps
        when(clientsResource.findAll()).thenReturn(List.of(trustedRep, appRep, webRep, upperBuiltin));

        // Additional branch checks: isGovernedClientId blank/null clientId in findAll & convergeRoles skipping client with no matching desired/current roles
        ClientRepresentation blankCidClient = new ClientRepresentation();
        blankCidClient.setId("uuid-blank-cid");
        blankCidClient.setClientId("   ");
        when(clientsResource.findAll()).thenReturn(List.of(trustedRep, appRep, blankCidClient));
        when(trustedClientRolesResource.list()).thenReturn(List.of(leafAdmin));
        when(appRoles.list()).thenReturn(List.of(appViewer));
        when(realmRolesResource.list()).thenReturn(List.of(role("id-cr", "custom-realm-only", false)));
        UserResource skipUnusedAppRes = mock(UserResource.class);
        RoleMappingResource skipUnusedAppMap = mockRoleMappings(List.of(), List.of());
        when(skipUnusedAppMap.getAll()).thenReturn(new MappingsRepresentation());
        when(usersResource.get("kc-skip-unused")).thenReturn(skipUnusedAppRes);
        when(skipUnusedAppRes.toRepresentation()).thenReturn(userRep("kc-skip-unused", "skipunused", "1"));
        when(skipUnusedAppRes.roles()).thenReturn(skipUnusedAppMap);
        client.reconcileUser("acme", new UserReconcilePayload(
                993L, "kc-skip-unused", "skipunused", "su" + "@" + "acme.invalid",
                "S", "U", "en", UserStatus.ACTIVE, IdentitySource.KEYCLOAK_LOCAL,
                List.of("custom-realm-only"), 2L));
        verify(skipUnusedAppMap.realmLevel()).add(List.of(role("id-cr", "custom-realm-only", false)));

        // convergeRoles collision precedence: trustedClient claims colliding role so app client does not double-add
        RoleRepresentation collidingOnTrusted = role("id-t-col", "shared-col", false);
        RoleRepresentation collidingOnApp = role("id-a-col", "shared-col", false);
        when(trustedClientRolesResource.list()).thenReturn(List.of(leafAdmin, collidingOnTrusted));
        when(appRoles.list()).thenReturn(List.of(appViewer, collidingOnApp));
        UserResource colUserRes = mock(UserResource.class);
        RoleMappingResource colMappings = mockRoleMappings(List.of(), List.of());
        RoleScopeResource colAppScope = mock(RoleScopeResource.class);
        when(colMappings.clientLevel("client-uuid-app")).thenReturn(colAppScope);
        when(colAppScope.listAll()).thenReturn(List.of());
        MappingsRepresentation colAll = new MappingsRepresentation();
        ClientMappingsRepresentation colAppCurrent = new ClientMappingsRepresentation();
        colAppCurrent.setClient("awgment-app-client");
        colAppCurrent.setMappings(List.of(appViewer));
        colAll.setClientMappings(Map.of("awgment-app-client", colAppCurrent));
        when(colMappings.getAll()).thenReturn(colAll);
        when(usersResource.get("kc-col-u")).thenReturn(colUserRes);
        when(colUserRes.toRepresentation()).thenReturn(userRep("kc-col-u", "colu", "1"));
        when(colUserRes.roles()).thenReturn(colMappings);
        client.reconcileUser("acme", new UserReconcilePayload(
                992L, "kc-col-u", "colu", "c" + "@" + "acme.invalid",
                "C", "U", "en", UserStatus.ACTIVE, IdentitySource.KEYCLOAK_LOCAL,
                List.of("shared-col"), 2L));
        verify(colMappings.clientLevel("client-uuid-awgment")).add(List.of(collidingOnTrusted));
        verify(colAppScope, never()).add(anyList());
        when(usersResource.get("kc-missing-direct")).thenThrow(new NotFoundException("missing"));
        when(realmResource.toRepresentation()).thenReturn(new org.keycloak.representations.idm.RealmRepresentation());
        assertThat(client.fetchUserDirectRoles("acme", "kc-missing-direct")).isEmpty();
        when(usersResource.get("kc-err-direct")).thenThrow(new RuntimeException("KC 500"));
        assertThatThrownBy(() -> client.fetchUserDirectRoles("acme", "kc-err-direct"))
                .isInstanceOf(ApiException.class)
                .extracting(e -> ((ApiException) e).errorCode())
                .isEqualTo(ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR);

        when(realmRolesResource.list()).thenReturn(List.of(compA, compB, sharedComposite));
        RoleValidationAndClosures emptyVac = client.validateAndExpandRoles("acme", List.of(), List.of());
        assertThat(emptyVac.missingRoleNames()).isEmpty();
        assertThat(emptyVac.compositeClosures()).isEmpty();
        RoleValidationAndClosures populatedVac = client.validateAndExpandRoles(
                "acme", List.of("viewer", "missing-x"), List.of("comp-a"));
        assertThat(populatedVac.missingRoleNames()).containsExactly("missing-x");
        assertThat(populatedVac.compositeClosures().get("comp-a"))
                .containsExactlyInAnyOrder("comp-a", "shared-child", "awgment-account-admin");

        assertThat(client.expandCompositeClosures("acme", List.of())).isEmpty();
        assertThat(client.inspectGroupsWithAncestors("acme", List.of())).isEmpty();
        when(realmRolesResource.list()).thenThrow(new RuntimeException("KC down"));
        assertThatThrownBy(() -> client.expandCompositeClosures("acme", List.of("comp-a")))
                .isInstanceOf(ApiException.class)
                .extracting(e -> ((ApiException) e).errorCode())
                .isEqualTo(ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR);
        assertThatThrownBy(() -> client.validateAndExpandRoles("acme", List.of("viewer"), List.of("comp-a")))
                .isInstanceOf(ApiException.class)
                .extracting(e -> ((ApiException) e).errorCode())
                .isEqualTo(ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR);
        when(realmResource.groups()).thenReturn(null);
        assertThatThrownBy(() -> client.inspectGroupsWithAncestors("acme", List.of("g-1")))
                .isInstanceOf(ApiException.class)
                .extracting(e -> ((ApiException) e).errorCode())
                .isEqualTo(ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR);

        // Cover remaining LazyGroupInspectionContext branches: blank parentId, null/null-id getGroupByPath,
        // null role name, and cache hits on ensureManageableClients() & ensureRoleFallbackMapsLoaded()
        when(realmResource.groups()).thenReturn(groupsResource);
        org.mockito.Mockito.doReturn(List.of(role("id-cr", "custom-realm-only", false))).when(realmRolesResource).list();
        org.mockito.Mockito.doReturn(List.of(appViewer)).when(appRoles).list();

        var ctxGrp1 = new org.keycloak.representations.idm.GroupRepresentation();
        ctxGrp1.setId("g-ctx-1");
        ctxGrp1.setName("ctx1");
        ctxGrp1.setParentId("   ");
        ctxGrp1.setPath("/null-parent/g-ctx-1");

        var ctxGrp2 = new org.keycloak.representations.idm.GroupRepresentation();
        ctxGrp2.setId("g-ctx-2");
        ctxGrp2.setName("ctx2");
        ctxGrp2.setPath("/null-id-parent/g-ctx-2");

        var nullIdParent = new org.keycloak.representations.idm.GroupRepresentation();
        nullIdParent.setId(null);

        var ctxGrp1Res = mock(org.keycloak.admin.client.resource.GroupResource.class);
        var ctxGrp2Res = mock(org.keycloak.admin.client.resource.GroupResource.class);
        RoleMappingResource ctxMap1 = mock(RoleMappingResource.class);
        RoleMappingResource ctxMap2 = mock(RoleMappingResource.class);
        RoleScopeResource ctxRealmScope = mock(RoleScopeResource.class);
        RoleScopeResource ctxClientScope = mock(RoleScopeResource.class);

        when(groupsResource.group("g-ctx-1")).thenReturn(ctxGrp1Res);
        when(groupsResource.group("g-ctx-2")).thenReturn(ctxGrp2Res);
        when(ctxGrp1Res.toRepresentation()).thenReturn(ctxGrp1);
        when(ctxGrp2Res.toRepresentation()).thenReturn(ctxGrp2);
        when(realmResource.getGroupByPath("/null-parent")).thenReturn(null);
        when(realmResource.getGroupByPath("/null-id-parent")).thenReturn(nullIdParent);

        when(ctxGrp1Res.roles()).thenReturn(ctxMap1);
        when(ctxGrp2Res.roles()).thenReturn(ctxMap2);
        when(ctxMap1.getAll()).thenReturn(null);
        when(ctxMap2.getAll()).thenReturn(null);
        when(ctxMap1.realmLevel()).thenReturn(ctxRealmScope);
        when(ctxMap2.realmLevel()).thenReturn(ctxRealmScope);
        when(ctxMap1.clientLevel("client-uuid-app")).thenReturn(ctxClientScope);
        when(ctxMap2.clientLevel("client-uuid-app")).thenReturn(ctxClientScope);
        when(ctxRealmScope.listAll()).thenReturn(java.util.Arrays.asList(
                new RoleRepresentation(null, null, false),
                new RoleRepresentation("custom-realm-only", null, false),
                new RoleRepresentation("viewer", null, false)
        ));
        when(ctxClientScope.listAll()).thenReturn(List.of());

        Map<String, KeycloakGroupInspection> ctxInspections =
                client.inspectGroupsWithAncestors("acme", List.of("g-ctx-1", "g-ctx-2"));
        assertThat(ctxInspections.get("g-ctx-1").ancestorIds()).isEmpty();
        assertThat(ctxInspections.get("g-ctx-1").directAndInheritedRoles())
                .containsExactlyInAnyOrder("custom-realm-only", "viewer");
        assertThat(ctxInspections.get("g-ctx-2").ancestorIds()).isEmpty();
    }

    @Test
    void p1_1_convergeGroupsShouldTolerateDeletedGroup404WithoutSuppressingUserOrRealm404() {
        KeycloakAdminUserSyncClient client = newClient(false);

        // 1. Concurrent group deletion (joinGroup throws 404, realm & user exist) -> completes cleanly
        UserRepresentation existingRep = userRep("kc-u-join", "joinuser", "1");
        UserResource userRes = mock(UserResource.class);
        RoleMappingResource roleMappings = mockRoleMappings(List.of(), List.of());
        when(usersResource.get("kc-u-join")).thenReturn(userRes);
        when(userRes.toRepresentation()).thenReturn(existingRep);
        when(userRes.roles()).thenReturn(roleMappings);
        when(userRes.groups()).thenReturn(List.of());
        doThrow(new NotFoundException("group deleted concurrently"))
                .when(userRes).joinGroup("kc-deleted-grp");

        ReconcileResult tolerated = client.reconcileUser("acme", new UserReconcilePayload(
                950L, "kc-u-join", "joinuser", "joinuser" + "@" + "acme.invalid",
                "Join", "User", "en", UserStatus.ACTIVE, IdentitySource.KEYCLOAK_LOCAL,
                List.of(), List.of("kc-deleted-grp"), 2L
        ));
        assertThat(tolerated).isEqualTo(new ReconcileResult("kc-u-join", false));

        // 2. Genuine user 404 during joinGroup (user vanished right after update) -> NOT suppressed, throws 502
        UserResource vanishedUserRes = mock(UserResource.class);
        when(usersResource.get("kc-u-vanished")).thenReturn(vanishedUserRes);
        when(vanishedUserRes.toRepresentation())
                .thenReturn(userRep("kc-u-vanished", "vanished", "1"))
                .thenThrow(new NotFoundException("user vanished"));
        when(vanishedUserRes.groups()).thenReturn(List.of());
        doThrow(new NotFoundException("user vanished")).when(vanishedUserRes).joinGroup("kc-some-grp");

        assertThatThrownBy(() -> client.reconcileUser("acme", new UserReconcilePayload(
                951L, "kc-u-vanished", "vanished", "vanished" + "@" + "acme.invalid",
                "Van", "User", "en", UserStatus.ACTIVE, IdentitySource.KEYCLOAK_LOCAL,
                null, List.of("kc-some-grp"), 2L
        )))
                .isInstanceOf(ApiException.class)
                .extracting(ex -> ((ApiException) ex).errorCode())
                .isEqualTo(ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR);
    }

    private KeycloakAdminUserSyncClient newClient(boolean reuseShared) {
        return new KeycloakAdminUserSyncClient(
                adminProperties,
                securityProperties,
                outboxProperties,
                meterRegistry,
                p -> keycloak,
                reuseShared
        );
    }

    private static RoleRepresentation role(String id, String name, boolean composite) {
        RoleRepresentation r = new RoleRepresentation(name, name, composite);
        r.setId(id);
        r.setComposite(composite);
        return r;
    }

    private static RoleMappingResource mockRoleMappings(
            List<RoleRepresentation> realmRoles,
            List<RoleRepresentation> clientRoles) {
        RoleMappingResource mappingRes = mock(RoleMappingResource.class);
        RoleScopeResource realmScope = mock(RoleScopeResource.class);
        RoleScopeResource clientScope = mock(RoleScopeResource.class);
        when(mappingRes.realmLevel()).thenReturn(realmScope);
        when(mappingRes.clientLevel("client-uuid-awgment")).thenReturn(clientScope);
        when(realmScope.listAll()).thenReturn(realmRoles);
        when(clientScope.listAll()).thenReturn(clientRoles);
        return mappingRes;
    }
}
