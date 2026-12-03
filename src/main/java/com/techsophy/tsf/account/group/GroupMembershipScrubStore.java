package com.techsophy.tsf.account.group;

import com.techsophy.tsf.account.user.UserEntity;
import com.techsophy.tsf.account.user.UserStatus;
import jakarta.persistence.EntityManager;
import jakarta.persistence.TypedQuery;
import org.hibernate.Session;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Atomic persistence helper that scrubs deleted group identifiers from all {@code tp_user.desired_groups}
 * JSONB arrays inside the tombstone transaction and queries non-rejected users holding target group IDs
 * in {@code tp_user.desired_groups}, using PostgreSQL GIN-indexed containment on production schemas and
 * a portable JPA fallback on H2.
 */
@Component
public class GroupMembershipScrubStore {

    private static final int PG_CONTAINS_BATCH_SIZE = 100;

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

    @Transactional(readOnly = true)
    public List<UserEntity> findNonRejectedUsersByDesiredGroups(Collection<String> groupIds) {
        if (groupIds == null || groupIds.isEmpty()) {
            return List.of();
        }
        List<String> normalizedIds = new ArrayList<>(groupIds.size());
        Set<String> seen = new LinkedHashSet<>(groupIds.size());
        for (String raw : groupIds) {
            if (raw != null && !raw.isBlank()) {
                String trimmed = raw.trim();
                if (seen.add(trimmed)) {
                    normalizedIds.add(trimmed);
                }
            }
        }
        if (normalizedIds.isEmpty()) {
            return List.of();
        }

        if (isPostgreSql()) {
            Map<Long, UserEntity> matchedById = new LinkedHashMap<>();
            for (int start = 0; start < normalizedIds.size(); start += PG_CONTAINS_BATCH_SIZE) {
                int end = Math.min(start + PG_CONTAINS_BATCH_SIZE, normalizedIds.size());
                List<String> chunk = normalizedIds.subList(start, end);
                StringBuilder sql = new StringBuilder("""
                        SELECT * FROM tp_user
                        WHERE status <> 'REJECTED'
                          AND desired_groups IS NOT NULL
                          AND (""");
                for (int i = 0; i < chunk.size(); i++) {
                    if (i > 0) {
                        sql.append(" OR ");
                    }
                    sql.append("desired_groups @> jsonb_build_array(CAST(:gid").append(i).append(" AS text))");
                }
                sql.append(')');

                @SuppressWarnings("unchecked")
                jakarta.persistence.Query query = entityManager.createNativeQuery(sql.toString(), UserEntity.class);
                for (int i = 0; i < chunk.size(); i++) {
                    query.setParameter("gid" + i, chunk.get(i));
                }
                @SuppressWarnings("unchecked")
                List<UserEntity> chunkResults = query.getResultList();
                if (chunkResults != null) {
                    for (UserEntity user : chunkResults) {
                        if (user != null && user.getId() != null) {
                            matchedById.putIfAbsent(user.getId(), user);
                        }
                    }
                }
            }
            return List.copyOf(matchedById.values());
        }

        TypedQuery<UserEntity> h2Query = entityManager.createQuery(
                "SELECT u FROM UserEntity u WHERE u.desiredGroups IS NOT NULL AND u.status <> :rejectedStatus",
                UserEntity.class
        ).setParameter("rejectedStatus", UserStatus.REJECTED);
        List<UserEntity> candidates = h2Query.getResultList();
        List<UserEntity> matched = new ArrayList<>();
        for (UserEntity user : candidates) {
            List<String> desired = user.getDesiredGroups();
            if (desired == null || desired.isEmpty()) {
                continue;
            }
            for (String entry : desired) {
                if (entry != null && seen.contains(entry.trim())) {
                    matched.add(user);
                    break;
                }
            }
        }
        return matched;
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
