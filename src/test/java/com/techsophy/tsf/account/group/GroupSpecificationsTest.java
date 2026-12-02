package com.techsophy.tsf.account.group;

import com.techsophy.tsf.account.multitenancy.TenantContext;
import com.techsophy.tsf.account.user.SyncStatus;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.orm.jpa.DataJpaTest;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.test.context.ActiveProfiles;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * JPA specification tests on H2 verifying ACTIVE-only filtering, LIKE wildcard escaping,
 * batch ID lookup, and origin filtering for {@link GroupSpecifications}.
 */
@DataJpaTest
@ActiveProfiles("test")
class GroupSpecificationsTest {

    @Autowired
    private GroupRepository groupRepository;

    @BeforeEach
    void setUp() {
        TenantContext.clear();
        groupRepository.deleteAll();

        groupRepository.save(buildGroup(6001L, "eng_core%1", GroupOrigin.AWGMENT_MANAGED, GroupStatus.ACTIVE));
        groupRepository.save(buildGroup(6002L, "eng_platform", GroupOrigin.KEYCLOAK_IMPORTED, GroupStatus.ACTIVE));
        groupRepository.save(buildGroup(6003L, "eng_deleted", GroupOrigin.AWGMENT_MANAGED, GroupStatus.DELETED));
    }

    @AfterEach
    void tearDown() {
        TenantContext.clear();
    }

    @Test
    void shouldFilterActiveOnlyEscapeLikeWildcardsAndSupportIdsAndOrigin() {
        // Default excludes DELETED
        Page<GroupEntity> allActive = groupRepository.findAll(
                GroupSpecifications.buildSpecification("   ", List.of(), null),
                PageRequest.of(0, 20, Sort.by("id"))
        );
        assertThat(allActive.getContent()).extracting(GroupEntity::getId).containsExactly(6001L, 6002L);

        // LIKE wildcard escaping: literal `_` and `%` match only eng_core%1, and `\\` escaping works
        List<GroupEntity> literalMatch = groupRepository.findAll(
                GroupSpecifications.buildSpecification("eng_core%", null, null)
        );
        assertThat(literalMatch).extracting(GroupEntity::getId).containsExactly(6001L);

        assertThat(groupRepository.findAll(
                GroupSpecifications.buildSpecification("%", null, null)
        )).isEmpty();
        assertThat(groupRepository.findAll(
                GroupSpecifications.buildSpecification("\\", null, null)
        )).isEmpty();

        // Batch IDs filter still enforces ACTIVE only
        List<GroupEntity> byIds = groupRepository.findAll(
                GroupSpecifications.buildSpecification(null, List.of(6001L, 6003L), null)
        );
        assertThat(byIds).extracting(GroupEntity::getId).containsExactly(6001L);

        // Origin filter
        List<GroupEntity> imported = groupRepository.findAll(
                GroupSpecifications.buildSpecification(null, null, GroupOrigin.KEYCLOAK_IMPORTED)
        );
        assertThat(imported).extracting(GroupEntity::getId).containsExactly(6002L);
    }

    private static GroupEntity buildGroup(Long id, String name, GroupOrigin origin, GroupStatus status) {
        GroupEntity entity = new GroupEntity();
        entity.setId(id);
        entity.setName(name);
        entity.setGroupId("kc-" + id);
        entity.setOrigin(origin);
        entity.setStatus(status);
        entity.setSyncVersion(1L);
        entity.setSyncedVersion(1L);
        entity.setSyncStatus(SyncStatus.SYNCED);
        return entity;
    }
}
