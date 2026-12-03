package com.techsophy.tsf.account.keycloak;

import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import com.techsophy.tsf.account.group.GroupEntity;
import com.techsophy.tsf.account.group.GroupRepository;
import com.techsophy.tsf.account.group.GroupStatus;
import com.techsophy.tsf.account.outbox.OutboxProperties;
import com.techsophy.tsf.account.security.AwgmentSecurityProperties;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import jakarta.ws.rs.NotFoundException;
import jakarta.ws.rs.core.Response;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.keycloak.admin.client.Keycloak;
import org.keycloak.admin.client.resource.ClientResource;
import org.keycloak.admin.client.resource.ClientsResource;
import org.keycloak.admin.client.resource.GroupResource;
import org.keycloak.admin.client.resource.GroupsResource;
import org.keycloak.admin.client.resource.RealmResource;
import org.keycloak.admin.client.resource.RoleByIdResource;
import org.keycloak.admin.client.resource.RoleMappingResource;
import org.keycloak.admin.client.resource.RoleScopeResource;
import org.keycloak.admin.client.resource.RolesResource;
import org.keycloak.admin.client.resource.UserResource;
import org.keycloak.admin.client.resource.UsersResource;
import org.keycloak.representations.idm.ClientMappingsRepresentation;
import org.keycloak.representations.idm.ClientRepresentation;
import org.keycloak.representations.idm.GroupRepresentation;
import org.keycloak.representations.idm.MappingsRepresentation;
import org.keycloak.representations.idm.RealmRepresentation;
import org.keycloak.representations.idm.RoleRepresentation;
import org.keycloak.representations.idm.UserRepresentation;
import org.mockito.ArgumentCaptor;

import java.net.URI;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class KeycloakAdminGroupSyncClientTest {

    private Keycloak keycloak;
    private RealmResource realmResource;
    private GroupsResource groupsResource;
    private UsersResource usersResource;
    private ClientsResource clientsResource;
    private RolesResource realmRolesResource;
    private RolesResource trustedClientRolesResource;
    private RoleByIdResource roleByIdResource;
    private KeycloakAdminGroupSyncClient groupSyncClient;

    @BeforeEach
    void setUp() {
        KeycloakAdminProperties adminProps = new KeycloakAdminProperties();
        adminProps.setServerUrl("http://localhost:8080");
        adminProps.setClientSecret("secret");

        AwgmentSecurityProperties secProps = new AwgmentSecurityProperties();
        secProps.setTrustedClientId("awgment-account");
        secProps.setManageableClients(List.of("awgment-app-client"));

        OutboxProperties outboxProps = new OutboxProperties();
        SimpleMeterRegistry meterRegistry = new SimpleMeterRegistry();

        keycloak = mock(Keycloak.class);
        realmResource = mock(RealmResource.class);
        groupsResource = mock(GroupsResource.class);
        usersResource = mock(UsersResource.class);
        clientsResource = mock(ClientsResource.class);
        realmRolesResource = mock(RolesResource.class);
        trustedClientRolesResource = mock(RolesResource.class);
        roleByIdResource = mock(RoleByIdResource.class);

        when(keycloak.realm("acme")).thenReturn(realmResource);
        when(realmResource.groups()).thenReturn(groupsResource);
        when(realmResource.users()).thenReturn(usersResource);
        when(realmResource.clients()).thenReturn(clientsResource);
        when(realmResource.roles()).thenReturn(realmRolesResource);
        when(realmResource.rolesById()).thenReturn(roleByIdResource);
        when(realmResource.toRepresentation()).thenReturn(new RealmRepresentation());

        ClientRepresentation trustedRep = new ClientRepresentation();
        trustedRep.setId("client-uuid-awgment");
        trustedRep.setClientId("awgment-account");
        ClientResource trustedRes = mock(ClientResource.class);
        when(clientsResource.findAll()).thenReturn(List.of(trustedRep));
        when(clientsResource.findByClientId("awgment-account")).thenReturn(List.of(trustedRep));
        when(clientsResource.get("client-uuid-awgment")).thenReturn(trustedRes);
        when(trustedRes.roles()).thenReturn(trustedClientRolesResource);

        KeycloakAdminUserSyncClient userSyncClient = new KeycloakAdminUserSyncClient(
                adminProps, secProps, outboxProps, meterRegistry, props -> keycloak, false);
        groupSyncClient = new KeycloakAdminGroupSyncClient(userSyncClient);
    }

    @Test
    void reconcileGroupShouldCreateStampAttributesConvergeRolesAndPreserveNullDesiredRoles() {
        when(groupsResource.groups("Engineering", Boolean.TRUE, 0, 100, false)).thenReturn(List.of());
        Response createdResp = Response.created(
                URI.create("http://localhost:8080/admin/realms/acme/groups/kc-grp-1")).build();
        when(groupsResource.add(any(GroupRepresentation.class))).thenReturn(createdResp);

        RoleRepresentation editorRole = role("r-ed", "editor", false);
        RoleRepresentation oldRole = role("r-old", "viewer", false);
        when(realmRolesResource.list()).thenReturn(List.of(editorRole, oldRole));
        when(trustedClientRolesResource.list()).thenReturn(List.of());

        GroupResource createdRes = mock(GroupResource.class);
        RoleMappingResource roleMappings = mockRoleMappings(List.of(oldRole), List.of());
        when(groupsResource.group("kc-grp-1")).thenReturn(createdRes);
        when(createdRes.roles()).thenReturn(roleMappings);

        GroupReconcilePayload payload = new GroupReconcilePayload(
                501L, null, "  Engineering  ", "Eng group", true,
                GroupStatus.ACTIVE, List.of("editor"), 2L
        );
        ReconcileResult result = groupSyncClient.reconcileGroup("acme", payload);
        assertThat(result).isEqualTo(new ReconcileResult("kc-grp-1", false));

        ArgumentCaptor<GroupRepresentation> captor = ArgumentCaptor.forClass(GroupRepresentation.class);
        verify(groupsResource).add(captor.capture());
        GroupRepresentation sent = captor.getValue();
        assertThat(sent.getName()).isEqualTo("Engineering");
        assertThat(sent.getAttributes()).containsEntry("awgment_group_id", List.of("501"));
        assertThat(sent.getAttributes()).containsEntry("awgment_sync_version", List.of("2"));
        assertThat(sent.getAttributes()).containsEntry("awgment_protected_group", List.of("true"));

        verify(roleMappings.realmLevel()).add(List.of(editorRole));
        verify(roleMappings.realmLevel()).remove(List.of(oldRole));
    }

    @Test
    void reconcileGroupShouldHandleNullDesiredRolesUpdateExistingFencingAnd409Race() {
        // 1. Create with desiredRoles == null does not touch role mappings
        when(groupsResource.groups("ExternalImported", Boolean.TRUE, 0, 100, false)).thenReturn(List.of());
        Response createdExt = Response.created(
                URI.create("http://localhost:8080/admin/realms/acme/groups/kc-grp-ext")).build();
        when(groupsResource.add(any(GroupRepresentation.class))).thenReturn(createdExt);
        GroupResource extRes = mock(GroupResource.class);
        when(groupsResource.group("kc-grp-ext")).thenReturn(extRes);

        GroupEntity entity = new GroupEntity();
        entity.setId(502L);
        entity.setName("ExternalImported");
        entity.setStatus(GroupStatus.ACTIVE);
        entity.setDesiredRoles(null);
        entity.setSyncVersion(null);
        GroupReconcilePayload nullRolesPayload = GroupReconcilePayload.from(entity);
        assertThat(nullRolesPayload.syncVersion()).isEqualTo(1L);
        assertThat(groupSyncClient.reconcileGroup("acme", nullRolesPayload))
                .isEqualTo(new ReconcileResult("kc-grp-ext", false));
        verify(extRes, never()).roles();

        // 2. Existing group: fenced when kcVersion > payload.syncVersion()
        GroupRepresentation existing = new GroupRepresentation();
        existing.setId("kc-grp-exist");
        existing.setName("OldName");
        Map<String, List<String>> attrs = new HashMap<>();
        attrs.put("awgment_sync_version", List.of("5"));
        attrs.put("external_custom", List.of("keep"));
        existing.setAttributes(attrs);
        GroupResource existRes = mock(GroupResource.class);
        when(groupsResource.group("kc-grp-exist")).thenReturn(existRes);
        when(existRes.toRepresentation()).thenReturn(existing);

        GroupReconcilePayload stalePayload = new GroupReconcilePayload(
                503L, "kc-grp-exist", "NewName", null, false, GroupStatus.ACTIVE, List.of("editor"), 4L);
        assertThat(groupSyncClient.reconcileGroup("acme", stalePayload))
                .isEqualTo(new ReconcileResult("kc-grp-exist", true));
        verify(existRes, never()).update(any());

        // 3. Update when syncVersion >= kcVersion preserves unmanaged attributes
        RoleRepresentation editorRole = role("r-ed", "editor", false);
        when(realmRolesResource.list()).thenReturn(List.of(editorRole));
        when(trustedClientRolesResource.list()).thenReturn(List.of());
        RoleMappingResource existMap = mockRoleMappings(List.of(), List.of());
        when(existRes.roles()).thenReturn(existMap);

        GroupReconcilePayload updatePayload = new GroupReconcilePayload(
                503L, "kc-grp-exist", "NewName", null, false, GroupStatus.ACTIVE, List.of("editor"), 6L);
        assertThat(groupSyncClient.reconcileGroup("acme", updatePayload))
                .isEqualTo(new ReconcileResult("kc-grp-exist", false));
        assertThat(existing.getName()).isEqualTo("NewName");
        assertThat(existing.getAttributes()).containsEntry("external_custom", List.of("keep"));
        assertThat(existing.getAttributes()).containsEntry("awgment_sync_version", List.of("6"));
        verify(existRes).update(existing);

        // 4. 409 Conflict race recovers via name lookup ONLY when awgment_group_id matches
        existing.getAttributes().put("awgment_group_id", List.of("503"));
        when(groupsResource.groups("RaceGroup", Boolean.TRUE, 0, 100, false))
                .thenReturn(List.of())
                .thenReturn(List.of(existing));
        when(groupsResource.add(any(GroupRepresentation.class)))
                .thenReturn(Response.status(Response.Status.CONFLICT).build())
                .thenReturn(Response.status(Response.Status.CONFLICT).build())
                .thenReturn(Response.serverError().build());
        existing.setName("RaceGroup");
        assertThat(groupSyncClient.reconcileGroup("acme", new GroupReconcilePayload(
                503L, null, "RaceGroup", null, false, GroupStatus.ACTIVE, null, 7L)))
                .isEqualTo(new ReconcileResult("kc-grp-exist", false));

        when(groupsResource.groups("MissingRace", Boolean.TRUE, 0, 100, false)).thenReturn(List.of());
        assertThatThrownBy(() -> groupSyncClient.reconcileGroup("acme", new GroupReconcilePayload(
                505L, null, "MissingRace", null, false, GroupStatus.ACTIVE, null, 1L)))
                .isInstanceOf(ApiException.class)
                .extracting(e -> ((ApiException) e).errorCode())
                .isEqualTo(ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR);

        when(groupsResource.groups("ErrGroup", Boolean.TRUE, 0, 100, false)).thenReturn(List.of());
        assertThatThrownBy(() -> groupSyncClient.reconcileGroup("acme", new GroupReconcilePayload(
                506L, null, "ErrGroup", null, false, GroupStatus.ACTIVE, null, 1L)))
                .isInstanceOf(ApiException.class)
                .extracting(e -> ((ApiException) e).errorCode())
                .isEqualTo(ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR);
    }

    @Test
    void reconcileGroupDeletedTombstoneShouldDeleteIdempotentlyAndNeverResurrect() {
        // 1. Deleted with null keycloakGroupId and unrelated group sharing name -> never deletes unrelated or creates
        GroupRepresentation unrelated = new GroupRepresentation();
        unrelated.setId("kc-unrelated");
        unrelated.setName("Team");
        unrelated.setAttributes(Map.of("awgment_group_id", List.of("999")));
        when(groupsResource.groups("Team", Boolean.TRUE, 0, 100, false)).thenReturn(List.of(unrelated));

        ReconcileResult noMatch = groupSyncClient.reconcileGroup("acme", new GroupReconcilePayload(
                601L, null, "Team", null, false, GroupStatus.DELETED, List.of(), 2L));
        assertThat(noMatch).isEqualTo(new ReconcileResult(null, false));
        verify(groupsResource, never()).add(any());
        verify(groupsResource, never()).group("kc-unrelated");

        // 2. Deleted when keycloakGroupId already missing (404) -> idempotent success, never resurrects
        GroupResource missingRes = mock(GroupResource.class);
        when(groupsResource.group("kc-gone")).thenReturn(missingRes);
        when(missingRes.toRepresentation()).thenThrow(new NotFoundException("gone"));
        assertThat(groupSyncClient.reconcileGroup("acme", new GroupReconcilePayload(
                602L, "kc-gone", "Gone", null, false, GroupStatus.DELETED, null, 2L)))
                .isEqualTo(new ReconcileResult(null, false));
        verify(groupsResource, never()).add(any());

        // 3. Deleted fenced if KC version is higher
        GroupRepresentation newerInKc = new GroupRepresentation();
        newerInKc.setId("kc-del-1");
        newerInKc.setAttributes(Map.of("awgment_sync_version", List.of("10")));
        GroupResource delRes = mock(GroupResource.class);
        when(groupsResource.group("kc-del-1")).thenReturn(delRes);
        when(delRes.toRepresentation()).thenReturn(newerInKc);
        assertThat(groupSyncClient.reconcileGroup("acme", new GroupReconcilePayload(
                603L, "kc-del-1", "Del", null, false, GroupStatus.DELETED, null, 2L)))
                .isEqualTo(new ReconcileResult("kc-del-1", true));
        verify(delRes, never()).remove();

        // 4. Deleted removes KC group (and swallows concurrent 404 on remove())
        newerInKc.setAttributes(Map.of("awgment_sync_version", List.of("2")));
        assertThat(groupSyncClient.reconcileGroup("acme", new GroupReconcilePayload(
                603L, "kc-del-1", "Del", null, false, GroupStatus.DELETED, null, 3L)))
                .isEqualTo(new ReconcileResult("kc-del-1", false));
        verify(delRes).remove();

        doThrow(new NotFoundException("race")).when(delRes).remove();
        assertThat(groupSyncClient.reconcileGroup("acme", new GroupReconcilePayload(
                603L, "kc-del-1", "Del", null, false, GroupStatus.DELETED, null, 3L)))
                .isEqualTo(new ReconcileResult("kc-del-1", false));
    }

    @Test
    void inspectGroupGovernanceShouldTraverseDescendantsMembersAncestorsAndCompositesSafely() {
        assertThat(groupSyncClient.inspectGroupGovernance("acme", "  ")).isNull();

        GroupResource notFoundRes = mock(GroupResource.class);
        when(groupsResource.group("kc-missing")).thenReturn(notFoundRes);
        when(notFoundRes.toRepresentation()).thenThrow(new NotFoundException("missing"));
        assertThat(groupSyncClient.inspectGroupGovernance("acme", "kc-missing")).isNull();

        // Ancestor -> Parent (protected=true) -> Child -> Grandchild (with cycle back to Parent!)
        GroupRepresentation ancestor = group("kc-anc", "Ancestor", "/Ancestor", null, false);
        GroupRepresentation parent = group("kc-parent", "Parent", "/Ancestor/Parent", "kc-anc", true);
        GroupRepresentation child = group("kc-child", "Child", "/Ancestor/Parent/Child", "kc-parent", false);
        GroupRepresentation grandchild = group(
                "kc-grand", "Grand", "/Ancestor/Parent/Child/Grand", "kc-child", false);

        GroupResource ancRes = mock(GroupResource.class);
        GroupResource parentRes = mock(GroupResource.class);
        GroupResource childRes = mock(GroupResource.class);
        GroupResource grandRes = mock(GroupResource.class);
        when(groupsResource.group("kc-anc")).thenReturn(ancRes);
        when(groupsResource.group("kc-parent")).thenReturn(parentRes);
        when(groupsResource.group("kc-child")).thenReturn(childRes);
        when(groupsResource.group("kc-grand")).thenReturn(grandRes);
        when(ancRes.toRepresentation()).thenReturn(ancestor);
        when(parentRes.toRepresentation()).thenReturn(parent);
        when(childRes.toRepresentation()).thenReturn(child);
        when(grandRes.toRepresentation()).thenReturn(grandchild);

        RoleRepresentation compRole = role("r-comp", "ops-bundle", true);
        RoleRepresentation tier2Role = role("r-t2", "awgment-account-read", false);
        RoleRepresentation ancRole = role("r-anc", "editor", false);
        when(roleByIdResource.getRoleComposites("r-comp")).thenReturn(Set.of(tier2Role));

        RoleMappingResource ancMappings = mockGroupRoleMappings(List.of(ancRole), List.of());
        RoleMappingResource parentMappings = mockGroupRoleMappings(List.of(compRole), List.of());
        when(ancRes.roles()).thenReturn(ancMappings);
        when(parentRes.roles()).thenReturn(parentMappings);

        // Members across Parent (100 paged + 1) and Grandchild (including duplicate + cycle back to Parent)
        List<UserRepresentation> page0Members = new ArrayList<>();
        for (int i = 0; i < 100; i++) {
            page0Members.add(user("sub-p-" + i));
        }
        UserRepresentation adminMember = user("sub-admin");
        when(parentRes.members(0, 100)).thenReturn(page0Members);
        when(parentRes.members(100, 100)).thenReturn(List.of());
        when(childRes.members(0, 100)).thenReturn(List.of());
        when(grandRes.members(0, 100)).thenReturn(List.of(adminMember, user("sub-p-0")));

        when(parentRes.getSubGroups(0, 100, Boolean.FALSE)).thenReturn(List.of(child));
        when(childRes.getSubGroups(0, 100, Boolean.FALSE)).thenReturn(List.of(grandchild));
        // Cycle back to parent must terminate safely!
        when(grandRes.getSubGroups(0, 100, Boolean.FALSE)).thenReturn(List.of(parent));

        for (int i = 0; i < 100; i++) {
            UserResource ur = mock(UserResource.class);
            RoleMappingResource rm = mockRoleMappings(List.of(), List.of());
            when(usersResource.get("sub-p-" + i)).thenReturn(ur);
            when(ur.roles()).thenReturn(rm);
        }
        UserResource adminUr = mock(UserResource.class);
        RoleRepresentation tier1Role = role("r-t1", "awgment-account-admin", false);
        RoleMappingResource adminRm = mockRoleMappings(List.of(), List.of(tier1Role));
        when(usersResource.get("sub-admin")).thenReturn(adminUr);
        when(adminUr.roles()).thenReturn(adminRm);

        KeycloakGroupGovernanceSnapshot snapshot = groupSyncClient.inspectGroupGovernance("acme", "kc-parent");
        assertThat(snapshot).isNotNull();
        assertThat(snapshot.hasSubgroups()).isTrue();
        assertThat(snapshot.protectedAttribute()).isTrue();
        assertThat(snapshot.directRoles()).containsExactly("ops-bundle");
        assertThat(snapshot.effectiveRoles())
                .containsExactlyInAnyOrder("ops-bundle", "awgment-account-read", "editor");
        assertThat(snapshot.memberKeycloakSubs()).hasSize(101).contains("sub-admin", "sub-p-0");
        assertThat(snapshot.memberEffectiveRoles().get("sub-admin")).contains("awgment-account-admin");
    }

    @Test
    void fetchGroupDirectRolesAndFetchAllRealmGroupsAndErrorBranchesShouldWorkCleanly() {
        assertThat(groupSyncClient.fetchGroupDirectRoles("acme", " ")).isEmpty();
        GroupResource missing = mock(GroupResource.class);
        when(groupsResource.group("missing")).thenReturn(missing);
        when(missing.roles()).thenThrow(new NotFoundException("gone"));
        assertThat(groupSyncClient.fetchGroupDirectRoles("acme", "missing")).isEmpty();

        RoleRepresentation viewer = role("r-v", "viewer", false);
        GroupResource grpRes = mock(GroupResource.class);
        when(groupsResource.group("kc-g1")).thenReturn(grpRes);
        RoleMappingResource grpMappings = mockGroupRoleMappings(List.of(viewer), List.of());
        when(grpRes.roles()).thenReturn(grpMappings);
        assertThat(groupSyncClient.fetchGroupDirectRoles("acme", "kc-g1")).containsExactly("viewer");

        // fetchAllRealmGroups empty + hierarchical BFS
        when(groupsResource.groups(null, null, 0, 100, false)).thenReturn(List.of());
        assertThat(groupSyncClient.fetchAllRealmGroups("acme")).isEmpty();

        GroupRepresentation root = group("kc-g1", "Root", "/Root", null, false);
        GroupRepresentation child = group("kc-g2", "Child", "/Root/Child", "kc-g1", true);
        GroupResource childRes = mock(GroupResource.class);
        when(groupsResource.group("kc-g2")).thenReturn(childRes);
        RoleMappingResource childMappings = mockGroupRoleMappings(List.of(), List.of());
        when(childRes.roles()).thenReturn(childMappings);
        when(grpRes.getSubGroups(0, 100, Boolean.FALSE)).thenReturn(List.of(child));
        when(childRes.getSubGroups(0, 100, Boolean.FALSE)).thenReturn(List.of());
        when(groupsResource.groups(null, null, 0, 100, false)).thenReturn(List.of(root));

        List<KeycloakRealmGroupSummary> summaries = groupSyncClient.fetchAllRealmGroups("acme");
        assertThat(summaries).hasSize(2);
        assertThat(summaries.get(0).name()).isEqualTo("Root");
        assertThat(summaries.get(0).protectedAttribute()).isFalse();
        assertThat(summaries.get(0).directRoles()).containsExactly("viewer");
        assertThat(summaries.get(1).name()).isEqualTo("Child");
        assertThat(summaries.get(1).protectedAttribute()).isTrue();
        assertThat(summaries.get(1).directRoles()).isEmpty();
        assertThat(summaries.get(1).effectiveRoles()).containsExactly("viewer");

        // Error wrappers (null groupsResource & RuntimeException)
        when(realmResource.groups()).thenReturn(null);
        assertThatThrownBy(() -> groupSyncClient.fetchAllRealmGroups("acme"))
                .isInstanceOf(ApiException.class)
                .extracting(e -> ((ApiException) e).errorCode())
                .isEqualTo(ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR);
        assertThatThrownBy(() -> groupSyncClient.inspectGroupGovernance("acme", "kc-g1"))
                .isInstanceOf(ApiException.class)
                .extracting(e -> ((ApiException) e).errorCode())
                .isEqualTo(ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR);
        assertThatThrownBy(() -> groupSyncClient.fetchGroupDirectRoles("acme", "kc-g1"))
                .isInstanceOf(ApiException.class)
                .extracting(e -> ((ApiException) e).errorCode())
                .isEqualTo(ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR);
        assertThatThrownBy(() -> groupSyncClient.reconcileGroup("acme", new GroupReconcilePayload(
                1L, "kc-g1", "Root", null, false, GroupStatus.ACTIVE, null, 1L)))
                .isInstanceOf(ApiException.class)
                .extracting(e -> ((ApiException) e).errorCode())
                .isEqualTo(ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR);

        when(realmResource.groups()).thenReturn(groupsResource);
        when(groupsResource.groups(null, null, 0, 100, false)).thenThrow(new RuntimeException("KC timeout"));
        assertThatThrownBy(() -> groupSyncClient.fetchAllRealmGroups("acme"))
                .isInstanceOf(ApiException.class)
                .extracting(e -> ((ApiException) e).errorCode())
                .isEqualTo(ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR);

        // ObjectProvider Spring constructor: shared bean + lazy fallback client lifecycle
        @SuppressWarnings("unchecked")
        org.springframework.beans.factory.ObjectProvider<KeycloakAdminUserSyncClient> sharedProvider =
                mock(org.springframework.beans.factory.ObjectProvider.class);
        KeycloakAdminUserSyncClient sharedBean = new KeycloakAdminUserSyncClient(
                new KeycloakAdminProperties(), new AwgmentSecurityProperties(), new OutboxProperties(),
                new SimpleMeterRegistry(), props -> keycloak, false);
        when(sharedProvider.getIfAvailable()).thenReturn(sharedBean);
        try (KeycloakAdminGroupSyncClient withShared = new KeycloakAdminGroupSyncClient(
                sharedProvider, new KeycloakAdminProperties(), new AwgmentSecurityProperties(),
                new OutboxProperties(), null)) {
            assertThat(withShared.inspectGroupGovernance("acme", null)).isNull();
        }

        @SuppressWarnings("unchecked")
        org.springframework.beans.factory.ObjectProvider<KeycloakAdminUserSyncClient> emptyProvider =
                mock(org.springframework.beans.factory.ObjectProvider.class);
        when(emptyProvider.getIfAvailable()).thenReturn(null);
        KeycloakAdminProperties fbProps = new KeycloakAdminProperties();
        fbProps.setServerUrl("http://localhost:1");
        fbProps.setClientSecret("s");
        try (KeycloakAdminGroupSyncClient withFallback = new KeycloakAdminGroupSyncClient(
                emptyProvider, fbProps, new AwgmentSecurityProperties(), new OutboxProperties(), null)) {
            assertThat(withFallback.fetchGroupDirectRoles("acme", null)).isEmpty();
            assertThatThrownBy(() -> withFallback.fetchGroupDirectRoles("acme", "kc-1"))
                    .isInstanceOf(ApiException.class)
                    .extracting(e -> ((ApiException) e).errorCode())
                    .isEqualTo(ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR);
        }
    }

    @Test
    void recordNullNormalizationAndDefensiveBranchesShouldCoverAllEdgePaths() {
        // Record compact constructor null/empty handling
        KeycloakRealmGroupSummary nullSummary = new KeycloakRealmGroupSummary("id", "n", "/n", false, null, null);
        assertThat(nullSummary.directRoles()).isEmpty();
        assertThat(nullSummary.effectiveRoles()).isEmpty();

        Map<String, Set<String>> mapWithNullValue = new HashMap<>();
        mapWithNullValue.put("sub-1", null);
        KeycloakGroupGovernanceSnapshot nullSnap = new KeycloakGroupGovernanceSnapshot(
                "id", "n", "/n", false, false, null, null, null, null);
        assertThat(nullSnap.directRoles()).isEmpty();
        assertThat(nullSnap.effectiveRoles()).isEmpty();
        assertThat(nullSnap.memberKeycloakSubs()).isEmpty();
        assertThat(nullSnap.memberEffectiveRoles()).isEmpty();

        KeycloakGroupGovernanceSnapshot mapNullValSnap = new KeycloakGroupGovernanceSnapshot(
                "id", "n", "/n", false, false, Set.of("r"), Set.of("r"), Set.of("sub-1"), mapWithNullValue);
        assertThat(mapNullValSnap.memberEffectiveRoles().get("sub-1")).isEmpty();

        // Deleted orphan cleanup when awgment_group_id matches, plus blank/mismatch attribute cases
        GroupRepresentation orphanMatch = new GroupRepresentation();
        orphanMatch.setId("kc-orphan-701");
        orphanMatch.setName("OrphanGroup");
        orphanMatch.setAttributes(Map.of("awgment_group_id", List.of("701")));
        GroupResource orphanRes = mock(GroupResource.class);
        when(groupsResource.group("kc-orphan-701")).thenReturn(orphanRes);
        when(groupsResource.groups("OrphanGroup", Boolean.TRUE, 0, 100, false))
                .thenReturn(java.util.Arrays.asList(null, new GroupRepresentation(), orphanMatch));
        assertThat(groupSyncClient.reconcileGroup("acme", new GroupReconcilePayload(
                701L, null, "OrphanGroup", null, false, GroupStatus.DELETED, null, 2L)))
                .isEqualTo(new ReconcileResult("kc-orphan-701", false));
        verify(orphanRes).remove();

        GroupRepresentation noAttrs = new GroupRepresentation();
        noAttrs.setId("kc-noattr");
        noAttrs.setName("NoAttr");
        GroupRepresentation emptyAttrList = new GroupRepresentation();
        emptyAttrList.setId("kc-emptyattr");
        emptyAttrList.setName("emptyattr");
        emptyAttrList.setAttributes(Map.of("awgment_group_id", List.of(), "awgment_protected_group", List.of()));
        when(groupsResource.groups("EmptyAttr", Boolean.TRUE, 0, 100, false))
                .thenReturn(List.of(noAttrs, emptyAttrList));
        assertThat(groupSyncClient.reconcileGroup("acme", new GroupReconcilePayload(
                702L, null, "EmptyAttr", null, false, GroupStatus.DELETED, null, 1L)))
                .isEqualTo(new ReconcileResult(null, false));

        // Case-insensitive name match on ACTIVE create/update ONLY when awgment_group_id matches + null createdRes
        GroupRepresentation caseMatch = new GroupRepresentation();
        caseMatch.setId("kc-case");
        caseMatch.setName("teamalpha");
        caseMatch.setAttributes(Map.of(
                "awgment_group_id", List.of("703"),
                "awgment_protected_group", List.of("false")));
        GroupResource caseRes = mock(GroupResource.class);
        when(groupsResource.groups("TeamAlpha", Boolean.TRUE, 0, 100, false)).thenReturn(List.of(caseMatch));
        when(groupsResource.group("kc-case")).thenReturn(caseRes);
        assertThat(groupSyncClient.reconcileGroup("acme", new GroupReconcilePayload(
                703L, null, "TeamAlpha", null, false, GroupStatus.ACTIVE, null, 2L)))
                .isEqualTo(new ReconcileResult("kc-case", false));

        when(groupsResource.groups("NullResNew", Boolean.TRUE, 0, 100, false)).thenReturn(List.of());
        when(groupsResource.add(any(GroupRepresentation.class))).thenReturn(
                Response.created(URI.create("http://localhost:8080/admin/realms/acme/groups/kc-null-res")).build());
        when(groupsResource.group("kc-null-res")).thenReturn(null);
        assertThat(groupSyncClient.reconcileGroup("acme", new GroupReconcilePayload(
                704L, null, "NullResNew", null, false, GroupStatus.ACTIVE, List.of("editor"), 1L)))
                .isEqualTo(new ReconcileResult("kc-null-res", false));

        // inspectGroupGovernance: null rep, missing realm on NotFoundException, null/blank member & child IDs, null GroupResource
        GroupResource nullRepRes = mock(GroupResource.class);
        when(groupsResource.group("kc-null-rep")).thenReturn(nullRepRes);
        when(nullRepRes.toRepresentation()).thenReturn(null);
        assertThat(groupSyncClient.inspectGroupGovernance("acme", "kc-null-rep")).isNull();

        GroupResource edgeTreeRes = mock(GroupResource.class);
        GroupRepresentation edgeTreeRep = group("kc-edge-tree", "EdgeTree", "/EdgeTree", null, false);
        edgeTreeRep.setAttributes(Map.of("awgment_protected_group", List.of("false")));
        when(groupsResource.group("kc-edge-tree")).thenReturn(edgeTreeRes);
        when(edgeTreeRes.toRepresentation()).thenReturn(edgeTreeRep);
        RoleMappingResource emptyEdgeMap = mockRoleMappings(List.of(), List.of());
        when(edgeTreeRes.roles()).thenReturn(emptyEdgeMap);
        UserRepresentation blankUser = new UserRepresentation();
        blankUser.setId("  ");
        when(edgeTreeRes.members(0, 100)).thenReturn(java.util.Arrays.asList(null, new UserRepresentation(), blankUser));
        GroupRepresentation blankChild = new GroupRepresentation();
        blankChild.setId("  ");
        GroupRepresentation nullResChild = new GroupRepresentation();
        nullResChild.setId("kc-child-null-res");
        when(edgeTreeRes.getSubGroups(0, 100, Boolean.FALSE))
                .thenReturn(java.util.Arrays.asList(null, new GroupRepresentation(), blankChild, nullResChild));
        when(groupsResource.group("kc-child-null-res")).thenReturn(null);

        KeycloakGroupGovernanceSnapshot edgeSnap = groupSyncClient.inspectGroupGovernance("acme", "kc-edge-tree");
        assertThat(edgeSnap).isNotNull();
        assertThat(edgeSnap.hasSubgroups()).isTrue();
        assertThat(edgeSnap.protectedAttribute()).isFalse();
        assertThat(edgeSnap.memberKeycloakSubs()).isEmpty();

        // fetchGroupDirectRoles: null GroupResource + null/blank RoleRepresentation
        when(groupsResource.group("kc-null-grp")).thenReturn(null);
        assertThat(groupSyncClient.fetchGroupDirectRoles("acme", "kc-null-grp")).isEmpty();
        GroupResource blankRoleRes = mock(GroupResource.class);
        when(groupsResource.group("kc-blank-role")).thenReturn(blankRoleRes);
        RoleMappingResource blankRoleMap = mockRoleMappings(
                java.util.Arrays.asList(null, new RoleRepresentation(" ", null, false), role("r-ok", "viewer", false)),
                List.of());
        when(blankRoleRes.roles()).thenReturn(blankRoleMap);
        assertThat(groupSyncClient.fetchGroupDirectRoles("acme", "kc-blank-role")).containsExactly("viewer");

        // fetchAllRealmGroups: blank top-level ID, blank child ID, null child GroupResource
        GroupRepresentation blankRoot = new GroupRepresentation();
        blankRoot.setId("  ");
        when(groupsResource.groups(null, null, 0, 100, false))
                .thenReturn(java.util.Arrays.asList(null, new GroupRepresentation(), blankRoot, edgeTreeRep));
        List<KeycloakRealmGroupSummary> edgeSummaries = groupSyncClient.fetchAllRealmGroups("acme");
        assertThat(edgeSummaries).hasSize(2);

        // Additional edge branches: updateExistingGroup with null attributes & blank name, deleted with null GroupResource, multi-page fetchAllRealmGroups
        GroupRepresentation nullAttrsExisting = new GroupRepresentation();
        nullAttrsExisting.setId("kc-null-attrs");
        nullAttrsExisting.setName("KeepMe");
        nullAttrsExisting.setAttributes(null);
        GroupResource nullAttrsRes = mock(GroupResource.class);
        when(groupsResource.group("kc-null-attrs")).thenReturn(nullAttrsRes);
        when(nullAttrsRes.toRepresentation()).thenReturn(nullAttrsExisting);
        assertThat(groupSyncClient.reconcileGroup("acme", new GroupReconcilePayload(
                705L, "kc-null-attrs", "  ", null, false, GroupStatus.ACTIVE, null, 1L)))
                .isEqualTo(new ReconcileResult("kc-null-attrs", false));
        assertThat(nullAttrsExisting.getName()).isEqualTo("KeepMe");

        GroupRepresentation delNullResRep = new GroupRepresentation();
        delNullResRep.setId("kc-del-null-res");
        GroupResource delHolder = mock(GroupResource.class);
        when(groupsResource.group("kc-del-null-res")).thenReturn(delHolder).thenReturn(null);
        when(delHolder.toRepresentation()).thenReturn(delNullResRep);
        assertThat(groupSyncClient.reconcileGroup("acme", new GroupReconcilePayload(
                706L, "kc-del-null-res", "DelNullRes", null, false, GroupStatus.DELETED, null, 1L)))
                .isEqualTo(new ReconcileResult("kc-del-null-res", false));

        List<GroupRepresentation> page0Groups = new ArrayList<>();
        for (int i = 0; i < 100; i++) {
            String gid = "kc-pg-" + i;
            GroupRepresentation pgGrp = group(gid, "Pg" + i, "/Pg" + i, null, false);
            GroupResource pgRes = mock(GroupResource.class);
            RoleMappingResource pgMap = mockRoleMappings(List.of(), List.of());
            when(groupsResource.group(gid)).thenReturn(pgRes);
            when(pgRes.roles()).thenReturn(pgMap);
            when(pgRes.getSubGroups(0, 100, Boolean.FALSE)).thenReturn(List.of());
            page0Groups.add(pgGrp);
        }
        when(groupsResource.groups(null, null, 0, 100, false)).thenReturn(page0Groups);
        when(groupsResource.groups(null, null, 100, 100, false)).thenReturn(List.of());
        assertThat(groupSyncClient.fetchAllRealmGroups("acme")).hasSize(100);

        // inspectGroupGovernance when realm itself throws NotFoundException -> 502
        when(realmResource.toRepresentation()).thenThrow(new NotFoundException("no realm"));
        GroupResource missingRealmRes = mock(GroupResource.class);
        when(missingRealmRes.toRepresentation()).thenThrow(new NotFoundException("missing"));
        when(groupsResource.group("kc-missing")).thenReturn(missingRealmRes);
        assertThatThrownBy(() -> groupSyncClient.inspectGroupGovernance("acme", "kc-missing"))
                .isInstanceOf(ApiException.class)
                .extracting(e -> ((ApiException) e).errorCode())
                .isEqualTo(ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR);

        // Blank/null name on ACTIVE reconcile + ancestor with null ID + subgroup pagination boundary
        org.mockito.Mockito.doReturn(new RealmRepresentation()).when(realmResource).toRepresentation();
        when(groupsResource.add(any(GroupRepresentation.class))).thenReturn(
                Response.created(URI.create("http://localhost:8080/admin/realms/acme/groups/kc-blank-name")).build());
        assertThat(groupSyncClient.reconcileGroup("acme", new GroupReconcilePayload(
                707L, null, null, null, false, GroupStatus.ACTIVE, null, 1L)))
                .isEqualTo(new ReconcileResult("kc-blank-name", false));

        GroupRepresentation childOfNullParentId = group("kc-c-np", "ChildNP", "/ParentNP/ChildNP", "kc-np", false);
        GroupRepresentation nullParentIdRep = new GroupRepresentation();
        nullParentIdRep.setId(null);
        GroupResource cNpRes = mock(GroupResource.class);
        GroupResource npRes = mock(GroupResource.class);
        RoleMappingResource cNpMap = mockRoleMappings(List.of(), List.of());
        when(groupsResource.group("kc-c-np")).thenReturn(cNpRes);
        when(groupsResource.group("kc-np")).thenReturn(npRes);
        when(cNpRes.toRepresentation()).thenReturn(childOfNullParentId);
        when(npRes.toRepresentation()).thenReturn(nullParentIdRep);
        when(cNpRes.roles()).thenReturn(cNpMap);
        when(cNpRes.members(0, 100)).thenReturn(List.of());
        when(cNpRes.getSubGroups(0, 100, Boolean.FALSE)).thenReturn(List.of());
        assertThat(groupSyncClient.inspectGroupGovernance("acme", "kc-c-np")).isNotNull();
    }

    @Test
    void p1AndP2AndP3GroupSyncClientRegressionsShouldFailClosedAndPreventHijackAndCacheClients() {
        // P1-2: DELETED with non-blank keycloakGroupId returning 404 falls back to name + awgment_group_id orphan cleanup
        GroupResource missingById = mock(GroupResource.class);
        when(groupsResource.group("kc-deleted-old")).thenReturn(missingById);
        when(missingById.toRepresentation()).thenThrow(new NotFoundException("deleted"));
        GroupRepresentation pausedOrphan = new GroupRepresentation();
        pausedOrphan.setId("kc-orphan-new");
        pausedOrphan.setName("PausedOrphan");
        pausedOrphan.setAttributes(Map.of("awgment_group_id", List.of("801")));
        GroupResource orphanRes = mock(GroupResource.class);
        when(groupsResource.groups("PausedOrphan", Boolean.TRUE, 0, 100, false)).thenReturn(List.of(pausedOrphan));
        when(groupsResource.group("kc-orphan-new")).thenReturn(orphanRes);

        assertThat(groupSyncClient.reconcileGroup("acme", new GroupReconcilePayload(
                801L, "kc-deleted-old", "PausedOrphan", null, false, GroupStatus.DELETED, null, 2L)))
                .isEqualTo(new ReconcileResult("kc-orphan-new", false));
        verify(orphanRes).remove();

        // P1-2: ACTIVE reconcile when keycloakGroupId returns 404 and activeCreateGuard returns false fences without creating
        GroupResource staleTargetRes = mock(GroupResource.class);
        when(groupsResource.group("kc-tombstoned-id")).thenReturn(staleTargetRes);
        when(staleTargetRes.toRepresentation()).thenThrow(new NotFoundException("already deleted"));
        ReconcileResult fencedPause = groupSyncClient.reconcileGroup("acme", new GroupReconcilePayload(
                802L, "kc-tombstoned-id", "Tombstoned", null, false, GroupStatus.ACTIVE, List.of(), 1L),
                () -> false);
        assertThat(fencedPause).isEqualTo(new ReconcileResult("kc-tombstoned-id", true));
        verify(groupsResource, never()).add(any());

        // P1-5: Unowned pre-existing top-level KC group must NOT be hijacked or wiped (neither pre-check nor 409 fallback)
        GroupRepresentation unownedKcGroup = new GroupRepresentation();
        unownedKcGroup.setId("kc-unowned");
        unownedKcGroup.setName("OpsAdmins");
        unownedKcGroup.setAttributes(Map.of("awgment_protected_group", List.of("true")));
        GroupResource unownedRes = mock(GroupResource.class);
        when(groupsResource.groups("OpsAdmins", Boolean.TRUE, 0, 100, false)).thenReturn(List.of(unownedKcGroup));
        when(groupsResource.group("kc-unowned")).thenReturn(unownedRes);
        assertThatThrownBy(() -> groupSyncClient.reconcileGroup("acme", new GroupReconcilePayload(
                803L, null, "OpsAdmins", null, false, GroupStatus.ACTIVE, List.of(), 1L)))
                .isInstanceOf(ApiException.class)
                .extracting(e -> ((ApiException) e).errorCode())
                .isEqualTo(ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR);
        verify(unownedRes, never()).update(any());

        when(groupsResource.groups("RaceHijack", Boolean.TRUE, 0, 100, false))
                .thenReturn(List.of())
                .thenReturn(List.of(unownedKcGroup));
        when(groupsResource.add(any(GroupRepresentation.class)))
                .thenReturn(Response.status(Response.Status.CONFLICT).build());
        assertThatThrownBy(() -> groupSyncClient.reconcileGroup("acme", new GroupReconcilePayload(
                804L, null, "RaceHijack", null, false, GroupStatus.ACTIVE, List.of(), 1L)))
                .isInstanceOf(ApiException.class)
                .extracting(e -> ((ApiException) e).errorCode())
                .isEqualTo(ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR);

        // P3-2: Subgroup matching exact name must be ignored by findTopLevelGroupByExactName
        GroupRepresentation subgroupCandidate = group("kc-sub-only", "SubOnly", "/Parent/SubOnly", "kc-parent", false);
        when(groupsResource.groups("SubOnly", Boolean.TRUE, 0, 100, false)).thenReturn(List.of(subgroupCandidate));
        when(groupsResource.add(any(GroupRepresentation.class))).thenReturn(
                Response.created(URI.create("http://localhost:8080/admin/realms/acme/groups/kc-top-created")).build());
        GroupResource topCreatedRes = mock(GroupResource.class);
        when(groupsResource.group("kc-top-created")).thenReturn(topCreatedRes);
        // P3-3: Empty desiredRoles on new group creation skips role convergence REST calls
        assertThat(groupSyncClient.reconcileGroup("acme", new GroupReconcilePayload(
                805L, null, "SubOnly", null, false, GroupStatus.ACTIVE, List.of(), 1L)))
                .isEqualTo(new ReconcileResult("kc-top-created", false));
        verify(topCreatedRes, never()).roles();

        // P1-4: Fail-closed overflow on member pagination (100 pages x 100 + probe returns 1)
        RoleMappingResource emptyRoleMaps = mockRoleMappings(List.of(), List.of());
        GroupResource bigMembersRes = mock(GroupResource.class);
        GroupRepresentation bigMembersRep = group("kc-big-m", "BigM", "/BigM", null, false);
        when(groupsResource.group("kc-big-m")).thenReturn(bigMembersRes);
        when(bigMembersRes.toRepresentation()).thenReturn(bigMembersRep);
        when(bigMembersRes.roles()).thenReturn(emptyRoleMaps);
        List<UserRepresentation> fullMemberPage = new ArrayList<>(100);
        for (int i = 0; i < 100; i++) {
            fullMemberPage.add(user("u-" + i));
        }
        when(bigMembersRes.members(org.mockito.ArgumentMatchers.anyInt(), org.mockito.ArgumentMatchers.eq(100)))
                .thenReturn(fullMemberPage);
        when(bigMembersRes.members(100 * 100, 1)).thenReturn(List.of(user("u-overflow")));
        assertThatThrownBy(() -> groupSyncClient.inspectGroupGovernance("acme", "kc-big-m"))
                .isInstanceOf(ApiException.class)
                .extracting(e -> ((ApiException) e).errorCode())
                .isEqualTo(ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR);

        // P1-4: Fail-closed overflow on subgroup depth > 32
        for (int d = 0; d <= 32; d++) {
            String curId = "kc-depth-" + d;
            GroupRepresentation curRep = group(curId, "D" + d, "/D" + d, d == 0 ? null : "kc-depth-" + (d - 1), false);
            GroupResource curRes = mock(GroupResource.class);
            when(groupsResource.group(curId)).thenReturn(curRes);
            when(curRes.toRepresentation()).thenReturn(curRep);
            when(curRes.roles()).thenReturn(emptyRoleMaps);
            when(curRes.members(0, 100)).thenReturn(List.of());
            if (d < 32) {
                GroupRepresentation nextRep = group("kc-depth-" + (d + 1), "D" + (d + 1), "/D" + (d + 1), curId, false);
                when(curRes.getSubGroups(0, 100, Boolean.FALSE)).thenReturn(List.of(nextRep));
            } else {
                GroupRepresentation tooDeep = group("kc-depth-33", "D33", "/D33", curId, false);
                when(curRes.getSubGroups(0, 1, Boolean.FALSE)).thenReturn(List.of(tooDeep));
            }
        }
        assertThatThrownBy(() -> groupSyncClient.inspectGroupGovernance("acme", "kc-depth-0"))
                .isInstanceOf(ApiException.class)
                .extracting(e -> ((ApiException) e).errorCode())
                .isEqualTo(ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR);

        // P1-4: Fail-closed overflow on MAX_GROUPS_VISITED (2000) in fetchAllRealmGroups
        GroupResource sharedLeafGr = mock(GroupResource.class);
        when(sharedLeafGr.roles()).thenReturn(emptyRoleMaps);
        when(sharedLeafGr.getSubGroups(0, 100, Boolean.FALSE)).thenReturn(List.of());
        when(groupsResource.group(org.mockito.ArgumentMatchers.argThat(
                id -> id != null && id.startsWith("kc-lim-")))).thenReturn(sharedLeafGr);
        when(groupsResource.groups(org.mockito.ArgumentMatchers.isNull(), org.mockito.ArgumentMatchers.isNull(),
                org.mockito.ArgumentMatchers.anyInt(), org.mockito.ArgumentMatchers.eq(100),
                org.mockito.ArgumentMatchers.eq(false)))
                .thenAnswer(inv -> {
                    int first = inv.getArgument(2);
                    List<GroupRepresentation> batch = new ArrayList<>(100);
                    for (int i = 0; i < 100; i++) {
                        String gid = "kc-lim-" + first + "-" + i;
                        batch.add(group(gid, gid, "/" + gid, null, false));
                    }
                    return batch;
                });
        when(groupsResource.groups(org.mockito.ArgumentMatchers.isNull(), org.mockito.ArgumentMatchers.isNull(),
                org.mockito.ArgumentMatchers.eq(2000), org.mockito.ArgumentMatchers.eq(1),
                org.mockito.ArgumentMatchers.eq(false)))
                .thenReturn(List.of(group("kc-lim-overflow", "LO", "/LO", null, false)));
        assertThatThrownBy(() -> groupSyncClient.fetchAllRealmGroups("acme"))
                .isInstanceOf(ApiException.class)
                .extracting(e -> ((ApiException) e).errorCode())
                .isEqualTo(ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR);

        // P1-4: Fail-closed overflow on MAX_GROUPS_VISITED (2000) in traverseGroupAndDescendants
        GroupRepresentation root2000 = group("kc-root-2000", "Root2000", "/Root2000", null, false);
        GroupResource root2000Res = mock(GroupResource.class);
        when(groupsResource.group("kc-root-2000")).thenReturn(root2000Res);
        when(root2000Res.toRepresentation()).thenReturn(root2000);
        when(root2000Res.roles()).thenReturn(emptyRoleMaps);
        when(root2000Res.members(0, 100)).thenReturn(List.of());
        when(root2000Res.getSubGroups(org.mockito.ArgumentMatchers.anyInt(), org.mockito.ArgumentMatchers.eq(100),
                org.mockito.ArgumentMatchers.eq(Boolean.FALSE)))
                .thenAnswer(inv -> {
                    int first = inv.getArgument(0);
                    List<GroupRepresentation> batch = new ArrayList<>(100);
                    for (int i = 0; i < 100; i++) {
                        String gid = "kc-sub2k-" + first + "-" + i;
                        batch.add(group(gid, gid, "/Root2000/" + gid, "kc-root-2000", false));
                    }
                    return batch;
                });
        when(root2000Res.getSubGroups(2000, 1, Boolean.FALSE)).thenReturn(List.of());
        assertThatThrownBy(() -> groupSyncClient.inspectGroupGovernance("acme", "kc-root-2000"))
                .isInstanceOf(ApiException.class)
                .extracting(e -> ((ApiException) e).errorCode())
                .isEqualTo(ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR);

        // P2-1 & P2-2 & P1-3: ancestorEffectiveRoles separate from directEffectiveRoles, traversedGroupIds exposed,
        // and clientsResource.findByClientId invoked at most ONCE across multiple members!
        org.mockito.Mockito.clearInvocations(clientsResource);
        RoleMappingResource ancRoleMaps = mockGroupRoleMappings(
                List.of(), List.of(role("r-acl", "awgment-acl-read", false)));
        RoleMappingResource childRoleMaps = mockGroupRoleMappings(
                List.of(role("r-v", "viewer", false)), List.of());
        GroupRepresentation ancGrp = group("kc-p2-anc", "Anc", "/Anc", null, false);
        GroupRepresentation childGrp = group("kc-p2-child", "Child", "/Anc/Child", "kc-p2-anc", false);
        GroupResource ancGrpRes = mock(GroupResource.class);
        GroupResource childGrpRes = mock(GroupResource.class);
        when(groupsResource.group("kc-p2-anc")).thenReturn(ancGrpRes);
        when(groupsResource.group("kc-p2-child")).thenReturn(childGrpRes);
        when(ancGrpRes.toRepresentation()).thenReturn(ancGrp);
        when(childGrpRes.toRepresentation()).thenReturn(childGrp);
        when(ancGrpRes.roles()).thenReturn(ancRoleMaps);
        when(childGrpRes.roles()).thenReturn(childRoleMaps);
        when(childGrpRes.getSubGroups(0, 100, Boolean.FALSE)).thenReturn(List.of());
        when(childGrpRes.members(0, 100)).thenReturn(List.of(user("m1"), user("m2"), user("m3")));
        for (String m : List.of("m1", "m2", "m3")) {
            UserResource mur = mock(UserResource.class);
            when(usersResource.get(m)).thenReturn(mur);
            when(mur.roles()).thenReturn(emptyRoleMaps);
        }

        KeycloakGroupGovernanceSnapshot childSnap = groupSyncClient.inspectGroupGovernance("acme", "kc-p2-child");
        assertThat(childSnap.directRoles()).containsExactly("viewer");
        assertThat(childSnap.directEffectiveRoles()).containsExactly("viewer");
        assertThat(childSnap.ancestorEffectiveRoles()).containsExactly("awgment-acl-read");
        assertThat(childSnap.effectiveRoles()).containsExactlyInAnyOrder("viewer", "awgment-acl-read");
        assertThat(childSnap.traversedGroupIds()).containsExactly("kc-p2-child");
        verify(clientsResource, org.mockito.Mockito.atMostOnce()).findAll();

        // Additional branch coverage for P1/P2/P3 helpers:
        // 1. KeycloakGroupGovernanceSnapshot empty map + blank 9-arg keycloakGroupId
        KeycloakGroupGovernanceSnapshot blank9 = new KeycloakGroupGovernanceSnapshot(
                " ", "n", "/n", false, false, Set.of(), Set.of(), Set.of(), Map.of());
        assertThat(blank9.traversedGroupIds()).isEmpty();
        assertThat(blank9.memberEffectiveRoles()).isEmpty();

        // 2. canCreateGroupInKeycloak with Spring-style GroupRepository (deleted, higher syncVersion, null fresh, valid active, TenantContext switch)
        GroupRepository repoMock = mock(GroupRepository.class);
        @SuppressWarnings("unchecked")
        org.springframework.beans.factory.ObjectProvider<KeycloakAdminUserSyncClient> userProvider =
                mock(org.springframework.beans.factory.ObjectProvider.class);
        @SuppressWarnings("unchecked")
        org.springframework.beans.factory.ObjectProvider<GroupRepository> repoProvider =
                mock(org.springframework.beans.factory.ObjectProvider.class);
        when(repoProvider.getIfAvailable()).thenReturn(repoMock);
        KeycloakAdminUserSyncClient localUserClient = new KeycloakAdminUserSyncClient(
                new KeycloakAdminProperties(), new AwgmentSecurityProperties(), new OutboxProperties(),
                new SimpleMeterRegistry(), p -> keycloak, false);
        when(userProvider.getIfAvailable()).thenReturn(localUserClient);

        try (KeycloakAdminGroupSyncClient repoAwareClient = new KeycloakAdminGroupSyncClient(
                userProvider, new KeycloakAdminProperties(), new AwgmentSecurityProperties(),
                new OutboxProperties(), null, repoProvider)) {
            GroupResource missingRepoGrp = mock(GroupResource.class);
            when(groupsResource.group("kc-repo-missing")).thenReturn(missingRepoGrp);
            when(missingRepoGrp.toRepresentation()).thenReturn(null);

            GroupEntity deletedEntity = new GroupEntity();
            deletedEntity.setId(901L);
            deletedEntity.setStatus(GroupStatus.DELETED);
            when(repoMock.findById(901L)).thenReturn(Optional.of(deletedEntity));
            assertThat(repoAwareClient.reconcileGroup("acme", new GroupReconcilePayload(
                    901L, "kc-repo-missing", "G901", null, false, GroupStatus.ACTIVE, List.of(), 1L)).fenced())
                    .isTrue();

            GroupEntity aheadEntity = new GroupEntity();
            aheadEntity.setId(902L);
            aheadEntity.setStatus(GroupStatus.ACTIVE);
            aheadEntity.setSyncVersion(5L);
            when(repoMock.findById(902L)).thenReturn(Optional.of(aheadEntity));
            com.techsophy.tsf.account.multitenancy.TenantContext.setTenantId("other_tenant");
            try {
                assertThat(repoAwareClient.reconcileGroup("acme", new GroupReconcilePayload(
                        902L, "kc-repo-missing", "G902", null, false, GroupStatus.ACTIVE, List.of(), 2L)).fenced())
                        .isTrue();
            } finally {
                com.techsophy.tsf.account.multitenancy.TenantContext.clear();
            }

            when(repoMock.findById(903L)).thenReturn(Optional.empty());
            assertThat(repoAwareClient.reconcileGroup("acme", new GroupReconcilePayload(
                    903L, "kc-repo-missing", "G903", null, false, GroupStatus.ACTIVE, List.of(), 1L)).fenced())
                    .isTrue();

            GroupEntity validEntity = new GroupEntity();
            validEntity.setId(904L);
            validEntity.setStatus(GroupStatus.ACTIVE);
            validEntity.setSyncVersion(null);
            when(repoMock.findById(904L)).thenReturn(Optional.of(validEntity));
            when(groupsResource.groups("G904", Boolean.TRUE, 0, 100, false)).thenReturn(List.of());
            when(groupsResource.add(any(GroupRepresentation.class))).thenReturn(
                    Response.created(URI.create("http://localhost:8080/admin/realms/acme/groups/kc-904")).build());
            assertThat(repoAwareClient.reconcileGroup("acme", new GroupReconcilePayload(
                    904L, null, "G904", null, false, GroupStatus.ACTIVE, List.of(), 1L)))
                    .isEqualTo(new ReconcileResult("kc-904", false));
        }

        // 3. isTopLevelCandidate with blank parentId & single-slash path & blank path, plus 409 match with matching awgment_group_id
        GroupRepresentation topWithBlankParent = group("kc-top-bp", "TopBP", "/TopBP", "   ", false);
        topWithBlankParent.setAttributes(Map.of("awgment_group_id", List.of("905")));
        GroupRepresentation topWithBlankPath = group("kc-top-bpath", "TopBPath", "  ", null, false);
        GroupResource bpRes = mock(GroupResource.class);
        when(groupsResource.group("kc-top-bp")).thenReturn(bpRes);
        when(groupsResource.groups("TopBP", Boolean.TRUE, 0, 100, false))
                .thenReturn(List.of(topWithBlankPath, topWithBlankParent));
        assertThat(groupSyncClient.reconcileGroup("acme", new GroupReconcilePayload(
                905L, null, "TopBP", null, false, GroupStatus.ACTIVE, null, 1L)))
                .isEqualTo(new ReconcileResult("kc-top-bp", false));

        // 4. fetchAllRealmGroups depth > 32 failure
        for (int d = 0; d <= 32; d++) {
            String curId = "kc-fdepth-" + d;
            GroupRepresentation curRep = group(curId, "FD" + d, "/FD" + d, d == 0 ? null : "kc-fdepth-" + (d - 1), false);
            GroupResource curRes = mock(GroupResource.class);
            when(groupsResource.group(curId)).thenReturn(curRes);
            when(curRes.roles()).thenReturn(emptyRoleMaps);
            if (d < 32) {
                GroupRepresentation nextRep = group("kc-fdepth-" + (d + 1), "FD" + (d + 1), "/FD" + (d + 1), curId, false);
                when(curRes.getSubGroups(0, 100, Boolean.FALSE)).thenReturn(List.of(nextRep));
            } else {
                when(curRes.getSubGroups(0, 1, Boolean.FALSE))
                        .thenReturn(List.of(group("kc-fdepth-33", "FD33", "/FD33", curId, false)));
            }
        }
        when(groupsResource.groups(org.mockito.ArgumentMatchers.isNull(), org.mockito.ArgumentMatchers.isNull(),
                org.mockito.ArgumentMatchers.eq(0), org.mockito.ArgumentMatchers.eq(100),
                org.mockito.ArgumentMatchers.eq(false)))
                .thenReturn(List.of(group("kc-fdepth-0", "FD0", "/FD0", null, false)));
        when(groupsResource.groups(org.mockito.ArgumentMatchers.isNull(), org.mockito.ArgumentMatchers.isNull(),
                org.mockito.ArgumentMatchers.eq(100), org.mockito.ArgumentMatchers.eq(100),
                org.mockito.ArgumentMatchers.eq(false)))
                .thenReturn(List.of());
        assertThatThrownBy(() -> groupSyncClient.fetchAllRealmGroups("acme"))
                .isInstanceOf(ApiException.class)
                .extracting(e -> ((ApiException) e).errorCode())
                .isEqualTo(ApiErrorCode.UPSTREAM_IDENTITY_PROVIDER_ERROR);
    }

    private static GroupRepresentation group(
            String id, String name, String path, String parentId, boolean protectedAttr) {
        GroupRepresentation rep = new GroupRepresentation();
        rep.setId(id);
        rep.setName(name);
        rep.setPath(path);
        rep.setParentId(parentId);
        if (protectedAttr) {
            rep.setAttributes(Map.of("awgment_protected_group", List.of("true")));
        }
        return rep;
    }

    private static UserRepresentation user(String id) {
        UserRepresentation rep = new UserRepresentation();
        rep.setId(id);
        return rep;
    }

    private static RoleRepresentation role(String id, String name, boolean composite) {
        RoleRepresentation rep = new RoleRepresentation(name, null, false);
        rep.setId(id);
        rep.setComposite(composite);
        return rep;
    }

    private static RoleMappingResource mockRoleMappings(
            List<RoleRepresentation> realmRoles, List<RoleRepresentation> clientRoles) {
        RoleMappingResource mappingRes = mock(RoleMappingResource.class);
        RoleScopeResource realmScope = mock(RoleScopeResource.class);
        RoleScopeResource clientScope = mock(RoleScopeResource.class);
        when(mappingRes.realmLevel()).thenReturn(realmScope);
        when(mappingRes.clientLevel("client-uuid-awgment")).thenReturn(clientScope);
        when(realmScope.listAll()).thenReturn(realmRoles);
        when(realmScope.listEffective()).thenReturn(realmRoles);
        when(clientScope.listAll()).thenReturn(clientRoles);
        when(clientScope.listEffective()).thenReturn(clientRoles);
        MappingsRepresentation all = new MappingsRepresentation();
        all.setRealmMappings(realmRoles);
        if (!clientRoles.isEmpty()) {
            ClientMappingsRepresentation cm = new ClientMappingsRepresentation();
            cm.setClient("awgment-account");
            cm.setMappings(clientRoles);
            all.setClientMappings(Map.of("awgment-account", cm));
        }
        when(mappingRes.getAll()).thenReturn(all);
        return mappingRes;
    }

    private static RoleMappingResource mockGroupRoleMappings(
            List<RoleRepresentation> realmRoles, List<RoleRepresentation> clientRoles) {
        return mockRoleMappings(realmRoles, clientRoles);
    }
}
