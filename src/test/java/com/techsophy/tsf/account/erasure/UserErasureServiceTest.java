package com.techsophy.tsf.account.erasure;

import com.techsophy.tsf.account.error.ApiErrorCode;
import com.techsophy.tsf.account.error.ApiException;
import com.techsophy.tsf.account.user.CallerPrincipal;
import com.techsophy.tsf.account.user.UserEntity;
import com.techsophy.tsf.account.user.UserRepository;
import com.techsophy.tsf.account.user.UserService;
import com.techsophy.tsf.account.user.UserStatus;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.InOrder;

import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class UserErasureServiceTest {

    private static final CallerPrincipal ADMIN =
            new CallerPrincipal("admin-sub", "acme", Set.of("awgment-account-admin"), false);

    private UserService userService;
    private UserRepository userRepository;
    private UserErasurePersistenceService persistence;
    private UserErasureService service;

    @BeforeEach
    void setUp() {
        userService = mock(UserService.class);
        userRepository = mock(UserRepository.class);
        persistence = mock(UserErasurePersistenceService.class);
        service = new UserErasureService(userService, userRepository, persistence, Duration.ofDays(30));
    }

    @Test
    void requestDisablesTheUserFirstThenSchedulesTheErasureWithTheCoolingOff() {
        when(userRepository.findById(7L)).thenReturn(Optional.of(user(7L, "alice", UserStatus.ACTIVE)));
        when(persistence.hasOpenRequest(7L)).thenReturn(false);
        UserErasureRequestEntity saved = request(7L);
        when(persistence.createRequestTx(7L, "admin-sub", Duration.ofDays(30))).thenReturn(saved);

        ErasureRequestResponse response = service.requestErasure(7L, ADMIN);

        InOrder order = inOrder(userService, persistence);
        order.verify(userService).deactivateUser(7L, ADMIN);
        order.verify(persistence).createRequestTx(7L, "admin-sub", Duration.ofDays(30));
        assertThat(response.userId()).isEqualTo(7L);
        assertThat(response.status()).isEqualTo(UserErasureStatus.SCHEDULED);
        assertThat(response.scheduledFor()).isEqualTo(saved.getScheduledFor());
    }

    @Test
    void requestIsRejectedWhenAnotherRequestIsOpenAndNothingIsDisabled() {
        when(userRepository.findById(7L)).thenReturn(Optional.of(user(7L, "alice", UserStatus.ACTIVE)));
        when(persistence.hasOpenRequest(7L)).thenReturn(true);

        assertThatThrownBy(() -> service.requestErasure(7L, ADMIN)).isInstanceOfSatisfying(ApiException.class,
                ex -> assertThat(ex.errorCode()).isEqualTo(ApiErrorCode.DUPLICATE_RESOURCE));
        verify(userService, never()).deactivateUser(any(), any());
    }

    @Test
    void requestFailsWhenTheDeactivationGuardsRefuseAndNoRequestIsCreated() {
        when(userRepository.findById(7L)).thenReturn(Optional.of(user(7L, "alice", UserStatus.ACTIVE)));
        when(userService.deactivateUser(7L, ADMIN))
                .thenThrow(new ApiException(ApiErrorCode.HIGHER_TIER_MEMBER_AFFECTED, "no"));

        assertThatThrownBy(() -> service.requestErasure(7L, ADMIN)).isInstanceOfSatisfying(ApiException.class,
                ex -> assertThat(ex.errorCode()).isEqualTo(ApiErrorCode.HIGHER_TIER_MEMBER_AFFECTED));
        verify(persistence, never()).createRequestTx(any(), any(), any());
    }

    @Test
    void requestRejectsUnknownErasedAndSystemUsers() {
        when(userRepository.findById(1L)).thenReturn(Optional.empty());
        when(userRepository.findById(2L)).thenReturn(Optional.of(user(2L, "erased-2", UserStatus.ERASED)));
        when(userRepository.findById(3L)).thenReturn(Optional.of(user(3L, "system", UserStatus.ACTIVE)));

        assertThatThrownBy(() -> service.requestErasure(1L, ADMIN)).isInstanceOfSatisfying(ApiException.class,
                ex -> assertThat(ex.errorCode()).isEqualTo(ApiErrorCode.RESOURCE_NOT_FOUND));
        assertThatThrownBy(() -> service.requestErasure(2L, ADMIN)).isInstanceOfSatisfying(ApiException.class,
                ex -> assertThat(ex.errorCode()).isEqualTo(ApiErrorCode.RESOURCE_NOT_FOUND));
        assertThatThrownBy(() -> service.requestErasure(3L, ADMIN)).isInstanceOfSatisfying(ApiException.class,
                ex -> assertThat(ex.errorCode()).isEqualTo(ApiErrorCode.ACCESS_DENIED));
        verify(userService, never()).deactivateUser(any(), any());
    }

    @Test
    void cancelAndStatusDelegateToThePersistenceLayer() {
        when(persistence.cancelTx(7L, "admin-sub")).thenReturn(request(7L));
        when(persistence.latestRequest(7L)).thenReturn(request(7L));

        assertThat(service.cancelErasure(7L, ADMIN).userId()).isEqualTo(7L);
        assertThat(service.getErasure(7L).userId()).isEqualTo(7L);
        verify(persistence).cancelTx(eq(7L), eq("admin-sub"));
    }

    @Test
    void coolingOffMustBeBetweenZeroAndOneYear() {
        assertThat(new UserErasureService(userService, userRepository, persistence, Duration.ZERO)).isNotNull();
        assertThat(new UserErasureService(userService, userRepository, persistence, Duration.ofDays(365))).isNotNull();
        assertThatThrownBy(() -> new UserErasureService(userService, userRepository, persistence, Duration.ofSeconds(-1)))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new UserErasureService(userService, userRepository, persistence, Duration.ofDays(366)))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new UserErasureService(userService, userRepository, persistence, null))
                .isInstanceOf(IllegalArgumentException.class);
    }

    private static UserEntity user(Long id, String name, UserStatus status) {
        UserEntity user = new UserEntity();
        user.setId(id);
        user.setUserName(name);
        user.setStatus(status);
        return user;
    }

    private static UserErasureRequestEntity request(Long userId) {
        UserErasureRequestEntity request = new UserErasureRequestEntity();
        request.setId(99L);
        request.setUserId(userId);
        request.setStatus(UserErasureStatus.SCHEDULED);
        request.setRequestedAt(Instant.parse("2026-01-01T00:00:00Z"));
        request.setScheduledFor(Instant.parse("2026-01-31T00:00:00Z"));
        return request;
    }
}
