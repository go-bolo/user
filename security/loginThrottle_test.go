package security_test

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/go-bolo/user/security"
	"github.com/labstack/echo/v4"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

func newThrottle(t *testing.T) (*security.LoginThrottle, *miniredis.Miniredis) {
	t.Helper()
	mr := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	return &security.LoginThrottle{DBWriter: client, DBReader: client}, mr
}

func requestContext(remoteIP, forwardedFor string) echo.Context {
	e := echo.New()
	req := httptest.NewRequest(http.MethodPost, "/login", nil)
	req.RemoteAddr = net.JoinHostPort(remoteIP, "1234")
	if forwardedFor != "" {
		req.Header.Set(echo.HeaderXForwardedFor, forwardedFor)
	}
	return e.NewContext(req, httptest.NewRecorder())
}

func saveLimits(t *testing.T, max int, reset, wait time.Duration) {
	t.Helper()
	oldMax, oldReset, oldWait := security.MaxErrors, security.ResetTime, security.WaitTime
	security.MaxErrors, security.ResetTime, security.WaitTime = max, reset, wait
	t.Cleanup(func() { security.MaxErrors, security.ResetTime, security.WaitTime = oldMax, oldReset, oldWait })
}

func TestLoginThrottleThresholdAndSuccessReset(t *testing.T) {
	saveLimits(t, 3, time.Minute, time.Minute)
	throttle, mr := newThrottle(t)
	c := requestContext("192.0.2.10", "")

	allowed, err := throttle.CanLogin("  User@Example.com ", c)
	require.NoError(t, err)
	require.True(t, allowed)
	for i := 0; i < 2; i++ {
		require.NoError(t, throttle.OnLoginFail("user@example.com", c))
		allowed, err = throttle.CanLogin("user@example.com", c)
		require.NoError(t, err)
		require.True(t, allowed)
	}
	require.NoError(t, throttle.OnLoginFail("user@example.com", c))
	allowed, err = throttle.CanLogin("user@example.com", c)
	require.NoError(t, err)
	require.False(t, allowed)

	keys := mr.Keys()
	require.Len(t, keys, 2)
	for _, key := range keys {
		count := mr.HGet(key, "count")
		require.Equal(t, "3", count)
	}

	require.NoError(t, throttle.OnLoginSuccess("user@example.com", c))
	accountExists := false
	for _, key := range mr.Keys() {
		if len(key) > len("login-throttle:account:") && key[:len("login-throttle:account:")] == "login-throttle:account:" {
			accountExists = true
		}
	}
	require.False(t, accountExists, "successful authentication clears account failures")
	require.Len(t, mr.Keys(), 1, "successful authentication retains IP spraying history")
	allowed, err = throttle.CanLogin("another@example.com", c)
	require.NoError(t, err)
	require.False(t, allowed)
}

func TestLoginThrottleSeparatesAccountAndIPAndIgnoresUntrustedXFF(t *testing.T) {
	saveLimits(t, 2, time.Minute, time.Minute)
	throttle, _ := newThrottle(t)
	for i := 0; i < 2; i++ {
		require.NoError(t, throttle.OnLoginFail("victim@example.com", requestContext("192.0.2.10", fmt.Sprintf("198.51.100.%d", i+1))))
	}
	allowed, err := throttle.CanLogin("other@example.com", requestContext("192.0.2.10", "203.0.113.99"))
	require.NoError(t, err)
	require.False(t, allowed, "account spraying from the same direct IP is limited")
	allowed, err = throttle.CanLogin("victim@example.com", requestContext("192.0.2.11", "192.0.2.10"))
	require.NoError(t, err)
	require.False(t, allowed, "targeted account failures are limited across IPs")
	allowed, err = throttle.CanLogin("other@example.com", requestContext("192.0.2.12", "192.0.2.10"))
	require.NoError(t, err)
	require.True(t, allowed, "arbitrary X-Forwarded-For does not replace the direct IP")

	trustedEcho := echo.New()
	trustedEcho.IPExtractor = func(*http.Request) string { return "192.0.2.10" }
	trustedReq := httptest.NewRequest(http.MethodPost, "/login", nil)
	trustedReq.RemoteAddr = net.JoinHostPort("192.0.2.12", "1234")
	trustedReq.Header.Set(echo.HeaderXForwardedFor, "203.0.113.10")
	trustedContext := trustedEcho.NewContext(trustedReq, httptest.NewRecorder())
	allowed, err = throttle.CanLogin("other@example.com", trustedContext)
	require.NoError(t, err)
	require.False(t, allowed, "the host-configured IP extractor is honored")
}

func TestLoginThrottleRecoversAfterRedisTTL(t *testing.T) {
	saveLimits(t, 2, 3*time.Second, time.Second)
	throttle, mr := newThrottle(t)
	c := requestContext("192.0.2.10", "")
	require.NoError(t, throttle.OnLoginFail("user@example.com", c))
	require.NoError(t, throttle.OnLoginFail("user@example.com", c))
	allowed, err := throttle.CanLogin("user@example.com", c)
	require.NoError(t, err)
	require.False(t, allowed)
	mr.FastForward(3 * time.Second)
	allowed, err = throttle.CanLogin("user@example.com", c)
	require.NoError(t, err)
	require.True(t, allowed)
}

func TestLoginThrottleReportsRemainingTimeAndPasswordResetClearsAccountLockOnly(t *testing.T) {
	saveLimits(t, 3, time.Minute, 90*time.Second)
	throttle, _ := newThrottle(t)
	c := requestContext("192.0.2.10", "")
	for i := 0; i < 3; i++ {
		require.NoError(t, throttle.OnLoginFail("user:42", c))
	}

	remaining, err := throttle.WaitTimeRemaining("user:42", c)
	require.NoError(t, err)
	require.Greater(t, remaining, time.Duration(0))
	require.LessOrEqual(t, remaining, 90*time.Second)

	require.NoError(t, throttle.OnPasswordReset("user:42", c))
	remaining, err = throttle.WaitTimeRemaining("user:42", c)
	require.NoError(t, err)
	require.Zero(t, remaining)
	remaining, err = throttle.WaitTimeRemaining("user:another", c)
	require.NoError(t, err)
	require.Greater(t, remaining, time.Duration(0), "password reset must not clear the shared IP history for other accounts")
}

func TestBeginLoginReservesOnlyRemainingFailureSlots(t *testing.T) {
	saveLimits(t, 3, time.Minute, 90*time.Second)
	throttle, _ := newThrottle(t)
	c := requestContext("192.0.2.10", "")
	reservations := make([]security.LoginAttempt, 0, 3)
	for i := 0; i < 3; i++ {
		attempt, err := throttle.BeginLogin("user:42", c)
		require.NoError(t, err)
		require.True(t, attempt.Allowed)
		require.NotEmpty(t, attempt.ReservationID)
		reservations = append(reservations, attempt)
	}

	busy, err := throttle.BeginLogin("user:42", c)
	require.NoError(t, err)
	require.False(t, busy.Allowed)
	require.False(t, busy.Locked)
	require.Equal(t, time.Second, busy.RetryAfter)
	remaining, err := throttle.WaitTimeRemaining("user:42", c)
	require.NoError(t, err)
	require.Zero(t, remaining, "in-flight checks must not start the 10-minute failure lock")

	for _, attempt := range reservations {
		require.NoError(t, throttle.RecordLoginFailure("user:42", c, attempt.ReservationID))
	}
	locked, err := throttle.BeginLogin("user:42", c)
	require.NoError(t, err)
	require.False(t, locked.Allowed)
	require.True(t, locked.Locked)
	require.Greater(t, locked.RetryAfter, time.Duration(0))
}

func TestLoginReservationCancellationAndExpiryReleaseSlots(t *testing.T) {
	saveLimits(t, 3, time.Minute, time.Minute)
	throttle, mr := newThrottle(t)
	c := requestContext("192.0.2.10", "")
	first, err := throttle.BeginLogin("user:42", c)
	require.NoError(t, err)
	require.True(t, first.Allowed)
	require.NoError(t, throttle.CancelLoginAttempt("user:42", c, first.ReservationID))

	second, err := throttle.BeginLogin("user:42", c)
	require.NoError(t, err)
	require.True(t, second.Allowed)
	nowMs := float64(time.Now().Add(-time.Second).UnixNano() / int64(time.Millisecond))
	var pendingKeys []string
	for _, key := range mr.Keys() {
		if strings.HasPrefix(key, "login-throttle:pending:") {
			pendingKeys = append(pendingKeys, key)
		}
	}
	require.Len(t, pendingKeys, 2)
	for _, key := range pendingKeys {
		for i := 0; i < 3; i++ {
			_, err := mr.ZAdd(key, nowMs, fmt.Sprintf("expired-%d", i))
			require.NoError(t, err)
		}
	}

	third, err := throttle.BeginLogin("user:42", c)
	require.NoError(t, err)
	require.True(t, third.Allowed, "expired reservation leases must not consume capacity")
	require.NoError(t, throttle.CancelLoginAttempt("user:42", c, second.ReservationID))
	require.NoError(t, throttle.CancelLoginAttempt("user:42", c, third.ReservationID))
}

func TestConcurrentLoginReservationsCannotExceedFailureLimit(t *testing.T) {
	saveLimits(t, 3, time.Minute, time.Minute)
	throttle, _ := newThrottle(t)
	const attempts = 40
	type result struct {
		attempt security.LoginAttempt
		err     error
	}
	results := make(chan result, attempts)
	var wg sync.WaitGroup
	for i := 0; i < attempts; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			attempt, err := throttle.BeginLogin("user:42", requestContext("192.0.2.10", ""))
			results <- result{attempt: attempt, err: err}
		}()
	}
	wg.Wait()
	close(results)
	var reservations []security.LoginAttempt
	for result := range results {
		require.NoError(t, result.err)
		if result.attempt.Allowed {
			reservations = append(reservations, result.attempt)
			continue
		}
		require.False(t, result.attempt.Locked)
	}
	require.Len(t, reservations, 3)
	for _, attempt := range reservations {
		require.NoError(t, throttle.RecordLoginFailure("user:42", requestContext("192.0.2.10", ""), attempt.ReservationID))
	}
	remaining, err := throttle.WaitTimeRemaining("user:42", requestContext("192.0.2.10", ""))
	require.NoError(t, err)
	require.Greater(t, remaining, time.Duration(0))
}

func TestLoginThrottleRedisErrorsFailClosed(t *testing.T) {
	throttle, mr := newThrottle(t)
	throttle.DBWriter = redis.NewClient(&redis.Options{Addr: mr.Addr(), MaxRetries: -1})
	t.Cleanup(func() { _ = throttle.DBWriter.Close() })
	mr.Close()
	c := requestContext("192.0.2.10", "")
	allowed, err := throttle.CanLogin("user@example.com", c)
	require.Error(t, err)
	require.False(t, allowed)
	require.Error(t, throttle.OnLoginFail("user@example.com", c))
}

func TestLoginThrottleFailureUpdatesAreAtomicUnderConcurrency(t *testing.T) {
	saveLimits(t, 1000, time.Minute, time.Minute)
	throttle, mr := newThrottle(t)
	const attempts = 40
	var wg sync.WaitGroup
	errs := make(chan error, attempts)
	for i := 0; i < attempts; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- throttle.OnLoginFail("user@example.com", requestContext("192.0.2.10", ""))
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	for _, key := range mr.Keys() {
		count := mr.HGet(key, "count")
		require.Equal(t, "40", count)
		require.Positive(t, mr.TTL(key))
	}
}
