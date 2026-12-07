package com.techsophy.tsf.account.acl;

import org.springframework.data.jpa.domain.Specification;

import java.util.Locale;

/** Search specifications for {@link AclEntity} ({@code UC-ACL-03}) with LIKE wildcard escaping. */
public final class AclSpecifications {

    private AclSpecifications() {
    }

    public static Specification<AclEntity> namePrefix(String q) {
        return (root, query, cb) -> {
            if (q == null || q.isBlank()) {
                return cb.conjunction();
            }
            String escaped = q.trim().toLowerCase(Locale.ROOT)
                    .replace("\\", "\\\\")
                    .replace("%", "\\%")
                    .replace("_", "\\_");
            return cb.like(cb.lower(root.get("name")), escaped + "%", '\\');
        };
    }
}
