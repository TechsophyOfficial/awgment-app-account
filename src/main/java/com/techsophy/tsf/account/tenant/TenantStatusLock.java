package com.techsophy.tsf.account.tenant;

import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import org.springframework.stereotype.Component;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.function.Supplier;

/**
 * One status change per tenant at a time, across all app instances.
 *
 * <p>Suspend and reactivate change Keycloak before the database row, so two requests running together
 * could leave the realm disabled while the database says ACTIVE. This takes a transaction-scoped Postgres
 * advisory lock on a dedicated connection. It is a try-lock, so a losing request gets a quick 409 and never
 * touches Keycloak. The transaction is always rolled back at the end, which releases the lock even if the
 * work failed, so a pooled connection can never carry a lock back into the pool.
 *
 * <p>The work runs on other connections; only one connection per tenant being changed is held meanwhile.
 */
@Component
public class TenantStatusLock {

    private static final String TRY_LOCK = "SELECT pg_try_advisory_xact_lock(hashtextextended(?, 0))";

    private final DataSource dataSource;

    public TenantStatusLock(DataSource dataSource) {
        this.dataSource = dataSource;
    }

    public <T> T withLock(String tenantId, Supplier<T> work) {
        try (Connection connection = dataSource.getConnection()) {
            connection.setAutoCommit(false);
            try {
                if (!tryLock(connection, "tenant-status:" + tenantId)) {
                    throw new ApiException(
                            ApiErrorCode.CONCURRENT_MODIFICATION,
                            "Another status change for this tenant is in progress. Please reload and retry.");
                }
                return work.get();
            } finally {
                connection.rollback();
            }
        } catch (SQLException ex) {
            throw new IllegalStateException("Could not use the tenant status lock", ex);
        }
    }

    private static boolean tryLock(Connection connection, String key) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(TRY_LOCK)) {
            ps.setString(1, key);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() && rs.getBoolean(1);
            }
        }
    }
}
