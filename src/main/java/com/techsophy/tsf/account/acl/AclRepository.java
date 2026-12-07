package com.techsophy.tsf.account.acl;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

/** Tenant-scoped repository for {@link AclEntity} records in {@code tp_acl}. */
public interface AclRepository extends JpaRepository<AclEntity, Long>, JpaSpecificationExecutor<AclEntity> {

    @Query("SELECT (COUNT(a) > 0) FROM AclEntity a WHERE LOWER(a.name) = LOWER(:name)")
    boolean existsByNameIgnoreCase(@Param("name") String name);

    @Query("SELECT (COUNT(a) > 0) FROM AclEntity a WHERE LOWER(a.name) = LOWER(:name) AND a.id <> :excludeId")
    boolean existsByNameIgnoreCaseAndIdNot(@Param("name") String name, @Param("excludeId") Long excludeId);
}
