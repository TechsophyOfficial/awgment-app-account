package com.techsophy.tsf.account.tenant;

import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class TenantStatusLockTest {

    private Connection connection;
    private ResultSet resultSet;
    private TenantStatusLock lock;

    @BeforeEach
    void setUp() throws Exception {
        DataSource dataSource = mock(DataSource.class);
        connection = mock(Connection.class);
        PreparedStatement statement = mock(PreparedStatement.class);
        resultSet = mock(ResultSet.class);
        when(dataSource.getConnection()).thenReturn(connection);
        when(connection.prepareStatement(org.mockito.ArgumentMatchers.anyString())).thenReturn(statement);
        when(statement.executeQuery()).thenReturn(resultSet);
        when(resultSet.next()).thenReturn(true);
        lock = new TenantStatusLock(dataSource);
    }

    @Test
    void runsTheWorkWhenTheLockIsFreeAndAlwaysRollsBack() throws Exception {
        when(resultSet.getBoolean(1)).thenReturn(true);

        String result = lock.withLock("acme", () -> "done");

        assertThat(result).isEqualTo("done");
        var order = inOrder(connection);
        order.verify(connection).setAutoCommit(false);
        order.verify(connection).rollback();
        order.verify(connection).close();
    }

    @Test
    void refusesWithConflictAndSkipsTheWorkWhenAnotherChangeHoldsTheLock() throws Exception {
        when(resultSet.getBoolean(1)).thenReturn(false);
        AtomicBoolean ran = new AtomicBoolean();

        assertThatThrownBy(() -> lock.withLock("acme", () -> ran.getAndSet(true)))
                .isInstanceOfSatisfying(ApiException.class,
                        ex -> assertThat(ex.errorCode()).isEqualTo(ApiErrorCode.CONCURRENT_MODIFICATION));

        assertThat(ran).isFalse();
        verify(connection).rollback();
    }

    @Test
    void releasesTheLockWhenTheWorkFails() throws Exception {
        when(resultSet.getBoolean(1)).thenReturn(true);

        assertThatThrownBy(() -> lock.withLock("acme", () -> {
            throw new IllegalArgumentException("boom");
        })).isInstanceOf(IllegalArgumentException.class);

        verify(connection).rollback();
    }

    @Test
    void aFailedRollbackDoesNotHideTheWorksOwnError() throws Exception {
        when(resultSet.getBoolean(1)).thenReturn(true);
        org.mockito.Mockito.doThrow(new java.sql.SQLException("rollback failed")).when(connection).rollback();

        assertThatThrownBy(() -> lock.withLock("acme", () -> {
            throw new IllegalArgumentException("real error");
        })).isInstanceOf(IllegalArgumentException.class).hasMessage("real error");
    }
}
