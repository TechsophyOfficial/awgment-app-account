package com.techsophy.tsf.account.user;

import jakarta.persistence.criteria.Predicate;
import org.springframework.data.jpa.domain.Specification;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Indexed JPA specifications for searching and filtering {@link UserEntity} records
 * with LIKE wildcard escaping and UC-USER-03 {@code system} user visibility enforcement.
 */
public final class UserSpecifications {

    private UserSpecifications() {
    }

    public static Specification<UserEntity> buildSpecification(
            String q,
            UserStatus status,
            IdentitySource identitySource,
            String idpAlias,
            String department,
            String loginId,
            boolean includeSystemUser) {
        return buildSpecification(q, status, identitySource, idpAlias, department, loginId, includeSystemUser,
                null, null);
    }

    /**
     * Same as above plus an optional registration window on {@code createdAt}: {@code createdFrom} inclusive,
     * {@code createdToExclusive} exclusive (carried forward from dev's v1 "users registered by date range" API).
     */
    public static Specification<UserEntity> buildSpecification(
            String q,
            UserStatus status,
            IdentitySource identitySource,
            String idpAlias,
            String department,
            String loginId,
            boolean includeSystemUser,
            java.time.Instant createdFrom,
            java.time.Instant createdToExclusive) {
        return (root, query, cb) -> {
            List<Predicate> predicates = new ArrayList<>();

            String trimmedLoginId = trimToNull(loginId);
            boolean allowSystem = includeSystemUser || "system".equalsIgnoreCase(trimmedLoginId);
            if (!allowSystem) {
                predicates.add(cb.notEqual(cb.lower(root.get("userName")), "system"));
            }

            String trimmedQ = trimToNull(q);
            if (trimmedQ != null) {
                String prefixPattern = escapeLike(trimmedQ.toLowerCase(Locale.ROOT)) + "%";
                predicates.add(cb.or(
                        cb.like(cb.lower(root.get("userName")), prefixPattern, '\\'),
                        cb.like(cb.lower(root.get("emailId")), prefixPattern, '\\'),
                        cb.like(cb.lower(root.get("firstName")), prefixPattern, '\\'),
                        cb.like(cb.lower(root.get("lastName")), prefixPattern, '\\')
                ));
            }

            if (status != null) {
                predicates.add(cb.equal(root.get("status"), status));
            } else {
                // erased (anonymised) users are only listed when asked for explicitly
                predicates.add(cb.notEqual(root.get("status"), UserStatus.ERASED));
            }

            if (identitySource != null) {
                predicates.add(cb.equal(root.get("identitySource"), identitySource));
            }

            String trimmedIdpAlias = trimToNull(idpAlias);
            if (trimmedIdpAlias != null) {
                predicates.add(cb.equal(root.get("idpAlias"), trimmedIdpAlias));
            }

            String trimmedDepartment = trimToNull(department);
            if (trimmedDepartment != null) {
                predicates.add(cb.equal(root.get("department"), trimmedDepartment));
            }

            if (trimmedLoginId != null) {
                String normalizedLogin = trimmedLoginId.toLowerCase(Locale.ROOT);
                predicates.add(cb.or(
                        cb.equal(cb.lower(root.get("userName")), normalizedLogin),
                        cb.equal(cb.lower(root.get("emailId")), normalizedLogin)
                ));
            }

            if (createdFrom != null) {
                predicates.add(cb.greaterThanOrEqualTo(root.get("createdAt"), createdFrom));
            }
            if (createdToExclusive != null) {
                predicates.add(cb.lessThan(root.get("createdAt"), createdToExclusive));
            }

            return cb.and(predicates.toArray(Predicate[]::new));
        };
    }

    private static String escapeLike(String raw) {
        return raw
                .replace("\\", "\\\\")
                .replace("%", "\\%")
                .replace("_", "\\_");
    }

    private static String trimToNull(String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        return value.trim();
    }
}
