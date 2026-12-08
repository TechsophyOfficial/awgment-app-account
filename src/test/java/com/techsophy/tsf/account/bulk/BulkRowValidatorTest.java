package com.techsophy.tsf.account.bulk;

import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import com.techsophy.tsf.account.governance.RoleGovernancePolicy;
import com.techsophy.tsf.account.group.GroupEntity;
import com.techsophy.tsf.account.group.GroupRepository;
import com.techsophy.tsf.account.group.GroupStatus;
import com.techsophy.tsf.account.idp.TrustedIdpRepository;
import com.techsophy.tsf.account.keycloak.KeycloakGroupInspection;
import com.techsophy.tsf.account.keycloak.KeycloakUserSyncClient;
import com.techsophy.tsf.account.keycloak.RoleValidationAndClosures;
import com.techsophy.tsf.account.user.CallerPrincipal;
import com.techsophy.tsf.account.user.UserRepository;
import jakarta.validation.Validation;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class BulkRowValidatorTest {

    private final GroupRepository groups = mock(GroupRepository.class);
    private final KeycloakUserSyncClient keycloak = mock(KeycloakUserSyncClient.class);
    private final BulkRowValidator validator = new BulkRowValidator(mock(UserRepository.class), groups,
            mock(TrustedIdpRepository.class), keycloak, new RoleGovernancePolicy(),
            Validation.buildDefaultValidatorFactory().getValidator());
    private final CallerPrincipal operator =
            new CallerPrincipal("op", "acme", Set.of("awgment-account-all"), false);

    @BeforeEach
    void rolesExist() {
        when(keycloak.validateAndExpandRoles(anyString(), any(), any()))
                .thenReturn(new RoleValidationAndClosures(Set.of(), Map.of()));
    }

    private static Map<String, String> row(String name, String... extra) {
        Map<String, String> values = new LinkedHashMap<>(Map.of("userName", name, "emailId", name + "@x.io"));
        for (int i = 0; i < extra.length; i += 2) {
            values.put(extra[i], extra[i + 1]);
        }
        return values;
    }

    private List<BulkRowValidator.Result> validate(Map<String, String> first, Map<String, String> second) {
        Map<Integer, Map<String, String>> rows = new LinkedHashMap<>();
        rows.put(1, first);
        rows.put(2, second);
        return validator.validate(rows, operator);
    }

    private GroupEntity group(String name, String keycloakId) {
        GroupEntity group = new GroupEntity();
        group.setName(name);
        group.setGroupId(keycloakId);
        return group;
    }

    private static KeycloakGroupInspection inspection(String id) {
        return new KeycloakGroupInspection(id, id, "/" + id, List.of(), Set.of(), Set.of());
    }

    @Test
    void aRejectedRowDoesNotReserveItsValues() {
        List<BulkRowValidator.Result> results = validate(
                row("one", "mobileNumber", "+911234567", "idpAlias", "not-allowed"),
                row("two", "mobileNumber", "+911234567"));

        assertThat(results.get(0).error()).isNotNull();
        assertThat(results.get(1).error()).isNull();
    }

    @Test
    void theSameGroupWrittenTwiceCountsOnce() {
        when(groups.findByStatusAndLowerNameIn(GroupStatus.ACTIVE, Set.of("sales")))
                .thenReturn(List.of(group("Sales", "kc-1")));
        when(keycloak.inspectGroupsWithAncestors("acme", Set.of("kc-1")))
                .thenReturn(Map.of("kc-1", inspection("kc-1")));

        List<BulkRowValidator.Result> results = validate(row("one", "groups", "Sales;sales"), row("two"));

        assertThat(results.get(0).request().groups()).containsExactly("kc-1");
    }

    @Test
    void aGroupDeletedInKeycloakFailsOnlyItsOwnRows() {
        when(groups.findByStatusAndLowerNameIn(any(), any()))
                .thenReturn(List.of(group("good", "kc-1"), group("gone", "kc-2")));
        ApiException notFound = new ApiException(ApiErrorCode.RESOURCE_NOT_FOUND, "gone");
        when(keycloak.inspectGroupsWithAncestors(anyString(), any())).thenAnswer(call -> {
            java.util.Collection<String> ids = call.getArgument(1);
            if (ids.contains("kc-2")) {
                throw notFound;
            }
            return Map.of("kc-1", inspection("kc-1"));
        });

        List<BulkRowValidator.Result> results = validate(row("one", "groups", "gone"), row("two", "groups", "good"));

        assertThat(results.get(0).error()).contains("Unknown group");
        assertThat(results.get(1).error()).isNull();
    }

    @Test
    void anAmbiguousRoleFailsOnlyItsOwnRows() {
        when(keycloak.validateAndExpandRoles(anyString(), any(), any())).thenAnswer(call -> {
            java.util.Collection<String> toValidate = call.getArgument(1);
            if (toValidate.contains("twice")) {
                throw new ApiException(ApiErrorCode.VALIDATION_FAILED, "ambiguous");
            }
            return new RoleValidationAndClosures(Set.of(), Map.of());
        });

        List<BulkRowValidator.Result> results = validate(row("one", "roles", "twice"), row("two"));

        assertThat(results.get(0).error()).contains("Ambiguous role");
        assertThat(results.get(1).error()).isNull();
    }
}
