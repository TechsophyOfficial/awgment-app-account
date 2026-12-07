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
import com.techsophy.tsf.account.user.IdentitySource;
import com.techsophy.tsf.account.user.UserPersistenceService;
import com.techsophy.tsf.account.user.UserRepository;
import com.techsophy.tsf.account.user.dto.CreateUserRequest;
import jakarta.validation.ConstraintViolation;
import jakarta.validation.Validator;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

/** Business validation of rows, run at upload time and again by the worker before each chunk. */
@Component
public class BulkRowValidator {

    static final String PARSE_ERROR = "_parseError";

    private final UserRepository userRepository;
    private final GroupRepository groupRepository;
    private final TrustedIdpRepository trustedIdpRepository;
    private final KeycloakUserSyncClient keycloak;
    private final RoleGovernancePolicy policy;
    private final Validator validator;

    public BulkRowValidator(UserRepository userRepository, GroupRepository groupRepository,
                            TrustedIdpRepository trustedIdpRepository, KeycloakUserSyncClient keycloak,
                            RoleGovernancePolicy policy, Validator validator) {
        this.userRepository = userRepository;
        this.groupRepository = groupRepository;
        this.trustedIdpRepository = trustedIdpRepository;
        this.keycloak = keycloak;
        this.policy = policy;
        this.validator = validator;
    }

    /** A row either carries the user to create or the reason it is rejected. */
    public record Result(int rowNumber, CreateUserRequest request, String error) {
    }

    /** Validates rows given as {@code rowNumber -> raw cell values}; results keep the iteration order. */
    public List<Result> validate(Map<Integer, Map<String, String>> rows, CallerPrincipal caller) {
        Lookups lookups = lookups(rows.values(), caller);
        Map<String, Integer> seenNames = new HashMap<>();
        Map<String, Integer> seenEmails = new HashMap<>();
        Map<String, Integer> seenMobiles = new HashMap<>();
        List<Result> results = new ArrayList<>(rows.size());
        rows.forEach((rowNumber, values) -> results.add(
                values.containsKey(PARSE_ERROR)
                        ? rejected(rowNumber, values.get(PARSE_ERROR))
                        : check(rowNumber, values, lookups, seenNames, seenEmails, seenMobiles, caller)));
        return results;
    }

    private static Result rejected(int rowNumber, String reason) {
        return new Result(rowNumber, null, reason);
    }

    private record Lookups(Set<String> takenNames, Set<String> takenEmails, Set<String> takenMobiles, Set<String> missingRoles,
                           RoleGovernancePolicy policy, Map<String, GroupEntity> groups,
                           Map<String, KeycloakGroupInspection> inspections) {
    }

    /** Resolves everything the rows refer to once, instead of once per row. */
    private Lookups lookups(Collection<Map<String, String>> rows, CallerPrincipal caller) {
        Set<String> names = new LinkedHashSet<>();
        Set<String> emails = new LinkedHashSet<>();
        Set<String> roles = new LinkedHashSet<>();
        Set<String> groupNames = new LinkedHashSet<>();
        Set<String> mobiles = new LinkedHashSet<>();
        for (Map<String, String> row : rows) {
            names.add(lower(row.get("userName")));
            emails.add(lower(row.get("emailId")));
            if (row.get("mobileNumber") != null) {
                mobiles.add(mobileKey(row.get("mobileNumber")));
            }
            roles.addAll(list(row.get("roles")));
            list(row.get("groups")).forEach(g -> groupNames.add(lower(g)));
        }

        Set<String> rolesToExpand = new LinkedHashSet<>(roles);
        rolesToExpand.addAll(caller.directRoles());
        RoleValidationAndClosures closures =
                keycloak.validateAndExpandRoles(caller.tenantRealm(), roles, rolesToExpand);

        Map<String, GroupEntity> groups = new HashMap<>();
        if (!groupNames.isEmpty()) {
            groupRepository.findByStatusAndLowerNameIn(GroupStatus.ACTIVE, groupNames)
                    .forEach(g -> groups.put(lower(g.getName()), g));
        }
        Set<String> keycloakGroupIds = groups.values().stream()
                .map(GroupEntity::getGroupId)
                .filter(id -> id != null && !id.isBlank())
                .collect(Collectors.toCollection(LinkedHashSet::new));
        Map<String, KeycloakGroupInspection> inspections = keycloakGroupIds.isEmpty()
                ? Map.of() : keycloak.inspectGroupsWithAncestors(caller.tenantRealm(), keycloakGroupIds);

        return new Lookups(
                new LinkedHashSet<>(userRepository.findExistingUserNames(names)),
                new LinkedHashSet<>(userRepository.findExistingEmails(emails)),
                mobiles.isEmpty() ? Set.of() : new LinkedHashSet<>(userRepository.findExistingMobileKeys(mobiles)),
                closures.missingRoleNames(),
                policy.withPrecomputedClosures(closures.compositeClosures()),
                groups, inspections);
    }

    private Result check(int rowNumber, Map<String, String> v, Lookups lookups,
                         Map<String, Integer> seenNames, Map<String, Integer> seenEmails,
                         Map<String, Integer> seenMobiles, CallerPrincipal caller) {
        IdentitySource source;
        try {
            source = IdentitySource.valueOf(v.getOrDefault("identitySource", IdentitySource.KEYCLOAK_LOCAL.name()));
        } catch (IllegalArgumentException ex) {
            return rejected(rowNumber, "identitySource must be KEYCLOAK_LOCAL or EXTERNAL_IDP.");
        }
        List<String> roles = list(v.get("roles"));
        List<String> groups = list(v.get("groups"));
        String idpAlias = v.get("idpAlias");
        CreateUserRequest request = new CreateUserRequest(v.get("userName"), v.get("emailId"), v.get("firstName"),
                v.get("lastName"),
                v.get("mobileNumber"), v.get("department"), null, null, null, source, idpAlias, roles, groups);
        String violations = validator.validate(request).stream()
                .map(ConstraintViolation::getMessage).sorted().collect(Collectors.joining("; "));
        if (!violations.isEmpty()) {
            return rejected(rowNumber, violations);
        }

        String userName = lower(v.get("userName"));
        String email = lower(v.get("emailId"));
        if (userName.startsWith("service-account")) {
            return rejected(rowNumber, "userName must not start with 'service-account'.");
        }
        Integer firstName = seenNames.putIfAbsent(userName, rowNumber);
        Integer firstEmail = seenEmails.putIfAbsent(email, rowNumber);
        if (firstName != null) {
            return rejected(rowNumber, "Duplicate userName: already used on row " + firstName + ".");
        }
        if (firstEmail != null) {
            return rejected(rowNumber, "Duplicate emailId: already used on row " + firstEmail + ".");
        }
        if (lookups.takenNames().contains(userName)) {
            return rejected(rowNumber, "A user with this userName already exists.");
        }
        if (lookups.takenEmails().contains(email)) {
            return rejected(rowNumber, "A user with this emailId already exists.");
        }

        String mobile = v.get("mobileNumber");
        if (mobile != null) {
            if (!UserPersistenceService.isValidMobileNumber(mobile)) {
                return rejected(rowNumber, "mobileNumber must be a valid phone number.");
            }
            String key = mobileKey(mobile);
            Integer firstMobile = seenMobiles.putIfAbsent(key, rowNumber);
            if (firstMobile != null) {
                return rejected(rowNumber, "Duplicate mobileNumber: already used on row " + firstMobile + ".");
            }
            if (lookups.takenMobiles().contains(key)) {
                return rejected(rowNumber, "A user with this mobileNumber already exists.");
            }
        }

        if (source == IdentitySource.EXTERNAL_IDP) {
            if (idpAlias == null || !trustedIdpRepository.existsByIdpAliasAndEnabledTrue(idpAlias)) {
                return rejected(rowNumber, "idpAlias must name an enabled trusted identity provider.");
            }
        } else if (idpAlias != null) {
            return rejected(rowNumber, "idpAlias is only allowed for EXTERNAL_IDP users.");
        }

        for (String role : roles) {
            if (lookups.missingRoles().contains(role)) {
                return rejected(rowNumber, "Unknown role: " + role);
            }
        }
        List<String> groupIds = new ArrayList<>();
        Set<String> groupRoles = new LinkedHashSet<>();
        for (String name : groups) {
            GroupEntity group = lookups.groups().get(lower(name));
            KeycloakGroupInspection inspection =
                    group == null || group.getGroupId() == null ? null : lookups.inspections().get(group.getGroupId());
            if (inspection == null) {
                return rejected(rowNumber, "Unknown group, or group not yet synced: " + name);
            }
            groupIds.add(group.getGroupId());
            groupRoles.addAll(inspection.effectiveExpandedRoles());
        }
        try {
            lookups.policy().assertCanAssignRoles(caller.tenantRealm(), caller.directRoles(), List.of(), roles);
            lookups.policy().assertCanAssignGroups(
                    caller.tenantRealm(), caller.directRoles(), List.of(), groupRoles, List.of());
        } catch (ApiException ex) {
            return rejected(rowNumber, "You are not allowed to grant the requested roles or groups.");
        }

        return new Result(rowNumber, new CreateUserRequest(userName, email, v.get("firstName"), v.get("lastName"),
                v.get("mobileNumber"), v.get("department"), null, null, null, source, idpAlias, roles, groupIds), null);
    }

    /** Compares numbers ignoring spacing and punctuation; mirrors {@code findExistingMobileKeys}. */
    private static String mobileKey(String mobile) {
        return mobile.replaceAll("[ ().-]", "");
    }

    private static List<String> list(String cell) {
        return cell == null ? List.of()
                : Arrays.stream(cell.split(";")).map(String::trim).filter(s -> !s.isEmpty()).distinct().toList();
    }

    private static String lower(String value) {
        return value == null ? "" : value.toLowerCase(Locale.ROOT);
    }

}
