package com.techsophy.tsf.account.keycloak;

import java.util.List;
import java.util.Set;

/**
 * Outbox and governance adapter boundary for Keycloak 26 group reconciliation,
 * bidirectional subgroup/member governance inspection, and realm group sync.
 */
public interface KeycloakGroupSyncClient {

    ReconcileResult reconcileGroup(String realm, GroupReconcilePayload payload);

    KeycloakGroupGovernanceSnapshot inspectGroupGovernance(String realm, String keycloakGroupId);

    Set<String> fetchGroupDirectRoles(String realm, String keycloakGroupId);

    List<KeycloakRealmGroupSummary> fetchAllRealmGroups(String realm);
}
