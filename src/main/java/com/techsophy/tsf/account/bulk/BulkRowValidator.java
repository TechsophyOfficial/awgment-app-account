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
        // Shape checks first, so only well-formed values ever reach the database or Keycloak
        Map<Integer, String> malformed = new HashMap<>();
        List<Map<String, String>> wellFormed = new ArrayList<>(rows.size());
        rows.forEach((rowNumber, values) -> {
            String error = shapeError(values);
            if (error == null) {
                wellFormed.add(values);
            } else {
                malformed.put(rowNumber, error);
            }
        });
        Lookups lookups = lookups(wellFormed, caller);
        Seen seen = new Seen(new HashMap<>(), new HashMap<>(), new HashMap<>());
        List<Result> results = new ArrayList<>(rows.size());
        rows.forEach((rowNumber, values) -> results.add(malformed.containsKey(rowNumber)
                ? rejected(rowNumber, malformed.get(rowNumber))
                : check(rowNumber, values, lookups, seen, caller)));
        return results;
    }

    private static Result rejected(int rowNumber, String reason) {
        return new Result(rowNumber, null, reason);
    }

    /** Values claimed by rows that passed, with the row that claimed them. */
    private record Seen(Map<String, Integer> names, Map<String, Integer> emails, Map<String, Integer> mobiles) {
    }

    private record Lookups(Set<String> takenNames, Set<String> takenEmails, Set<String> takenMobiles,
                           Set<String> missingRoles, Set<String> ambiguousRoles, RoleGovernancePolicy policy,
                           Map<String, GroupEntity> groups, Map<String, KeycloakGroupInspection> inspections,
                           Set<String> idpAliases) {
    }

    private String shapeError(Map<String, String> v) {
        if (v.containsKey(PARSE_ERROR)) {
            return v.get(PARSE_ERROR);
        }
        IdentitySource source;
        try {
            source = source(v);
        } catch (IllegalArgumentException ex) {
            return "identitySource must be KEYCLOAK_LOCAL or EXTERNAL_IDP.";
        }
        String violations = validator.validate(request(v, source, v.get("userName"), v.get("emailId"),
                        list(v.get("groups")))).stream()
                .map(ConstraintViolation::getMessage).sorted().collect(Collectors.joining("; "));
        if (!violations.isEmpty()) {
            return violations;
        }
        if (lower(v.get("userName")).startsWith("service-account")) {
            return "userName must not start with 'service-account'.";
        }
        String mobile = v.get("mobileNumber");
        if (mobile != null && !UserPersistenceService.isValidMobileNumber(mobile)) {
            return "mobileNumber must be a valid phone number.";
        }
        return null;
    }

    private static IdentitySource source(Map<String, String> v) {
        return IdentitySource.valueOf(v.getOrDefault("identitySource", IdentitySource.KEYCLOAK_LOCAL.name()));
    }

    private static CreateUserRequest request(Map<String, String> v, IdentitySource source, String userName,
                                             String email, List<String> groups) {
        return new CreateUserRequest(userName, email, v.get("firstName"), v.get("lastName"), v.get("mobileNumber"),
                v.get("department"), null, null, null, source, v.get("idpAlias"), list(v.get("roles")), groups);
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
                mobiles.add(UserPersistenceService.mobileKey(row.get("mobileNumber")));
            }
            roles.addAll(list(row.get("roles")));
            list(row.get("groups")).forEach(g -> groupNames.add(lower(g)));
        }

        Set<String> ambiguous = new LinkedHashSet<>();
        RoleValidationAndClosures closures = expand(roles, ambiguous, caller);

        Map<String, GroupEntity> groups = new HashMap<>();
        if (!groupNames.isEmpty()) {
            groupRepository.findByStatusAndLowerNameIn(GroupStatus.ACTIVE, groupNames)
                    .forEach(g -> groups.put(lower(g.getName()), g));
        }

        return new Lookups(
                names.isEmpty() ? Set.of() : new LinkedHashSet<>(userRepository.findExistingUserNames(names)),
                emails.isEmpty() ? Set.of() : new LinkedHashSet<>(userRepository.findExistingEmails(emails)),
                mobiles.isEmpty() ? Set.of() : new LinkedHashSet<>(userRepository.findExistingMobileKeys(mobiles)),
                closures.missingRoleNames(),
                ambiguous,
                policy.withPrecomputedClosures(closures.compositeClosures()),
                groups, inspect(groups.values(), caller),
                trustedIdpRepository.findEnabledAliases());
    }

    /** One ambiguous role name must fail only the rows that use it, not the whole file. */
    private RoleValidationAndClosures expand(Set<String> roles, Set<String> ambiguous, CallerPrincipal caller) {
        Set<String> toExpand = new LinkedHashSet<>(roles);
        toExpand.addAll(caller.directRoles());
        try {
            return keycloak.validateAndExpandRoles(caller.tenantRealm(), roles, toExpand);
        } catch (ApiException ex) {
            if (ex.errorCode() != ApiErrorCode.VALIDATION_FAILED) {
                throw ex;
            }
        }
        for (String role : roles) {
            try {
                keycloak.validateAndExpandRoles(caller.tenantRealm(), List.of(role), List.of());
            } catch (ApiException ex) {
                if (ex.errorCode() != ApiErrorCode.VALIDATION_FAILED) {
                    throw ex;
                }
                ambiguous.add(role);
            }
        }
        Set<String> usable = new LinkedHashSet<>(roles);
        usable.removeAll(ambiguous);
        toExpand.removeAll(ambiguous);
        return keycloak.validateAndExpandRoles(caller.tenantRealm(), usable, toExpand);
    }

    /** A group deleted directly in Keycloak must fail only the rows that use it. */
    private Map<String, KeycloakGroupInspection> inspect(Collection<GroupEntity> groups, CallerPrincipal caller) {
        Set<String> ids = groups.stream()
                .map(GroupEntity::getGroupId)
                .filter(id -> id != null && !id.isBlank())
                .collect(Collectors.toCollection(LinkedHashSet::new));
        if (ids.isEmpty()) {
            return Map.of();
        }
        try {
            return keycloak.inspectGroupsWithAncestors(caller.tenantRealm(), ids);
        } catch (ApiException ex) {
            if (ex.errorCode() != ApiErrorCode.RESOURCE_NOT_FOUND) {
                throw ex;
            }
        }
        Map<String, KeycloakGroupInspection> found = new HashMap<>();
        for (String id : ids) {
            try {
                found.putAll(keycloak.inspectGroupsWithAncestors(caller.tenantRealm(), List.of(id)));
            } catch (ApiException ex) {
                if (ex.errorCode() != ApiErrorCode.RESOURCE_NOT_FOUND) {
                    throw ex;
                }
            }
        }
        return found;
    }

    private Result check(int rowNumber, Map<String, String> v, Lookups lookups, Seen seen, CallerPrincipal caller) {
        IdentitySource source = source(v);
        List<String> roles = list(v.get("roles"));
        String idpAlias = v.get("idpAlias");
        String userName = lower(v.get("userName"));
        String email = lower(v.get("emailId"));
        String mobile = v.get("mobileNumber") == null
                ? null : UserPersistenceService.mobileKey(v.get("mobileNumber"));

        if (seen.names().containsKey(userName)) {
            return rejected(rowNumber, "Duplicate userName: already used on row " + seen.names().get(userName) + ".");
        }
        if (seen.emails().containsKey(email)) {
            return rejected(rowNumber, "Duplicate emailId: already used on row " + seen.emails().get(email) + ".");
        }
        if (mobile != null && seen.mobiles().containsKey(mobile)) {
            return rejected(rowNumber,
                    "Duplicate mobileNumber: already used on row " + seen.mobiles().get(mobile) + ".");
        }
        if (lookups.takenNames().contains(userName)) {
            return rejected(rowNumber, "A user with this userName already exists.");
        }
        if (lookups.takenEmails().contains(email)) {
            return rejected(rowNumber, "A user with this emailId already exists.");
        }
        if (mobile != null && lookups.takenMobiles().contains(mobile)) {
            return rejected(rowNumber, "A user with this mobileNumber already exists.");
        }

        if (source == IdentitySource.EXTERNAL_IDP) {
            if (idpAlias == null || !lookups.idpAliases().contains(idpAlias)) {
                return rejected(rowNumber, "idpAlias must name an enabled trusted identity provider.");
            }
        } else if (idpAlias != null) {
            return rejected(rowNumber, "idpAlias is only allowed for EXTERNAL_IDP users.");
        }

        for (String role : roles) {
            if (lookups.missingRoles().contains(role)) {
                return rejected(rowNumber, "Unknown role: " + role);
            }
            if (lookups.ambiguousRoles().contains(role)) {
                return rejected(rowNumber, "Ambiguous role, defined in more than one place: " + role);
            }
        }
        Set<String> groupIds = new LinkedHashSet<>();
        Set<String> groupRoles = new LinkedHashSet<>();
        for (String name : list(v.get("groups"))) {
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

        seen.names().put(userName, rowNumber);
        seen.emails().put(email, rowNumber);
        if (mobile != null) {
            seen.mobiles().put(mobile, rowNumber);
        }
        return new Result(rowNumber, request(v, source, userName, email, List.copyOf(groupIds)), null);
    }

    private static List<String> list(String cell) {
        return cell == null ? List.of()
                : Arrays.stream(cell.split(";")).map(String::trim).filter(s -> !s.isEmpty()).distinct().toList();
    }

    private static String lower(String value) {
        return value == null ? "" : value.toLowerCase(Locale.ROOT);
    }

}
