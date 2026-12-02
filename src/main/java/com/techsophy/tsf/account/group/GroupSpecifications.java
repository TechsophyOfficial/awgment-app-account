package com.techsophy.tsf.account.group;

import jakarta.persistence.criteria.Predicate;
import org.springframework.data.jpa.domain.Specification;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Locale;

/**
 * Indexed JPA specifications for searching and filtering active {@link GroupEntity} records
 * with LIKE wildcard escaping ({@code UC-GRP-02}).
 */
public final class GroupSpecifications {

    private GroupSpecifications() {
    }

    public static Specification<GroupEntity> buildSpecification(
            String q,
            Collection<Long> ids,
            GroupOrigin origin) {
        return (root, query, cb) -> {
            List<Predicate> predicates = new ArrayList<>();
            predicates.add(cb.equal(root.get("status"), GroupStatus.ACTIVE));

            String trimmedQ = trimToNull(q);
            if (trimmedQ != null) {
                String prefixPattern = escapeLike(trimmedQ.toLowerCase(Locale.ROOT)) + "%";
                predicates.add(cb.like(cb.lower(root.get("name")), prefixPattern, '\\'));
            }

            if (ids != null && !ids.isEmpty()) {
                predicates.add(root.get("id").in(ids));
            }

            if (origin != null) {
                predicates.add(cb.equal(root.get("origin"), origin));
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
