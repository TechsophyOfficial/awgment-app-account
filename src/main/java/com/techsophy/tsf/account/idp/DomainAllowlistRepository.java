package com.techsophy.tsf.account.idp;

import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;

/**
 * Tenant-scoped repository for {@link DomainAllowlistEntity} records in {@code tp_domain_allowlist}.
 */
public interface DomainAllowlistRepository extends JpaRepository<DomainAllowlistEntity, Long> {

    Optional<DomainAllowlistEntity> findByDomainNameAndIdpAlias(String domainName, String idpAlias);

    boolean existsByDomainNameAndIdpAlias(String domainName, String idpAlias);

    boolean existsByIdpAlias(String idpAlias);

    Page<DomainAllowlistEntity> findByIdpAlias(String idpAlias, Pageable pageable);
}
