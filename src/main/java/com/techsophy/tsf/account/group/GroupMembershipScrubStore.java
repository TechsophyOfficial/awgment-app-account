package com.techsophy.tsf.account.group;

import com.techsophy.tsf.account.user.UserEntity;
import jakarta.persistence.EntityManager;
import org.hibernate.Session;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Atomic persistence helper that scrubs deleted group identifiers from all {@code tp_user.desired_groups}
 * JSONB arrays inside the tombstone transaction, using PostgreSQL GIN-indexed containment on
 * production schemas and a portable JPA fallback on H2.
 */
@Component
public class GroupMembershipScrubStore {

    private static final String PG_SCRUB_SINGLE_ID_SQL = """
            UPDATE tp_user
            SET desired_groups = COALESCE(
                    (SELECT jsonb_agg(elem)
                     FROM jsonb_array_elements_text(tp_user.desired_groups) AS elem
                     WHERE elem <> :idStr),
                    '[]'::jsonb
                ),
                updated_at = NOW()
            WHERE desired_groups IS NOT NULL
              AND desired_groups @> jsonb_build_array(CAST(:idStr AS text))
            """;

    private static final String PG_SCRUB_BOTH_IDS_SQL = """
            UPDATE tp_user
            SET desired_groups = COALESCE(
                    (SELECT jsonb_agg(elem)
                     FROM jsonb_array_elements_text(tp_user.desired_groups) AS elem
                     WHERE elem <> :idStr
                       AND elem <> :kcGroupId),
                    '[]'::jsonb
                ),
                updated_at = NOW()
            WHERE desired_groups IS NOT NULL
              AND (desired_groups @> jsonb_build_array(CAST(:idStr AS text))
                   OR desired_groups @> jsonb_build_array(CAST(:kcGroupId AS text)))
            """;

    private final EntityManager entityManager;
    private volatile Boolean postgresDatabase;

    public GroupMembershipScrubStore(EntityManager entityManager) {
        this.entityManager = entityManager;
    }

    @Transactional
    public int scrubDeletedGroupFromUsers(Long groupId, String keycloakGroupId) {
        String idStr = groupId != null ? String.valueOf(groupId) : null;
        String kcId = (keycloakGroupId == null || keycloakGroupId.isBlank()) ? null : keycloakGroupId.trim();
        if (idStr == null && kcId == null) {
            return 0;
        }
        entityManager.flush();

        if (isPostgreSql()) {
            if (idStr != null && kcId != null && !idStr.equals(kcId)) {
                return entityManager.createNativeQuery(PG_SCRUB_BOTH_IDS_SQL)
                        .setParameter("idStr", idStr)
                        .setParameter("kcGroupId", kcId)
                        .executeUpdate();
            }
            String singleId = idStr != null ? idStr : kcId;
            return entityManager.createNativeQuery(PG_SCRUB_SINGLE_ID_SQL)
                    .setParameter("idStr", singleId)
                    .executeUpdate();
        }

        Set<String> targets = new LinkedHashSet<>(2);
        if (idStr != null) {
            targets.add(idStr);
        }
        if (kcId != null) {
            targets.add(kcId);
        }
        List<UserEntity> users = entityManager.createQuery(
                "SELECT u FROM UserEntity u WHERE u.desiredGroups IS NOT NULL",
                UserEntity.class
        ).getResultList();
        int updated = 0;
        Instant now = Instant.now();
        for (UserEntity user : users) {
            List<String> current = user.getDesiredGroups();
            if (current == null || current.isEmpty()) {
                continue;
            }
            List<String> retained = new ArrayList<>(current.size());
            boolean changed = false;
            for (String entry : current) {
                if (entry != null && targets.contains(entry.trim())) {
                    changed = true;
                } else {
                    retained.add(entry);
                }
            }
            if (changed) {
                user.setDesiredGroups(retained);
                user.setUpdatedAt(now);
                updated++;
            }
        }
        if (updated > 0) {
            entityManager.flush();
        }
        return updated;
    }

    private boolean isPostgreSql() {
        Boolean cached = this.postgresDatabase;
        if (cached != null) {
            return cached;
        }
        Session session = entityManager.unwrap(Session.class);
        String product = session.doReturningWork(conn -> conn.getMetaData().getDatabaseProductName());
        boolean isPg = product != null && product.toLowerCase(Locale.ROOT).contains("postgresql");
        this.postgresDatabase = isPg;
        return isPg;
    }
}
