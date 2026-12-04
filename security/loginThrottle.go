package security

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/go-bolo/bolo"
	"github.com/labstack/echo/v4"
	"github.com/redis/go-redis/v9"
)

var (
	MaxErrors = 3
	ResetTime = 10 * time.Minute
	WaitTime  = 10 * time.Minute
)

var ErrThrottleUnavailable = errors.New("login throttle storage unavailable")

type LoginThrottleInterface interface {
	CanLogin(userID string, c echo.Context) (bool, error)
	OnLoginFail(userID string, c echo.Context) error
	OnLoginSuccess(userID string, c echo.Context) error
	BuildKey(ip, userID string) string
}

type DBRedisInterface interface {
	Get(ctx context.Context, key string) *redis.StringCmd
}

type LoginThrottle struct {
	DBWriter *redis.Client
	DBReader *redis.Client // Retained for source compatibility; operations use the writer for consistency.
}

type LoginAttempt struct {
	ReservationID string
	Allowed       bool
	Locked        bool
	RetryAfter    time.Duration
}

const loginReservationLease = 2 * time.Minute
const pendingRetryAfter = time.Second

// LoginThrottleStatus is retained for callers that used the former JSON state API.
type LoginThrottleStatus struct {
	Key      string `json:"key"`
	Count    int    `json:"count"`
	WaitTime int64  `json:"wait_time"`
}

func (l *LoginThrottle) GetAccessRegistry(key string) *LoginThrottleStatus {
	if l == nil || l.DBWriter == nil {
		return nil
	}
	value, err := l.DBWriter.Get(context.Background(), key).Result()
	if err != nil {
		return nil
	}
	var status LoginThrottleStatus
	if err := json.Unmarshal([]byte(value), &status); err != nil {
		return nil
	}
	return &status
}

func (l *LoginThrottle) SetAccessRegistry(status *LoginThrottleStatus) error {
	if l == nil || l.DBWriter == nil {
		return ErrThrottleUnavailable
	}
	return l.DBWriter.Set(context.Background(), status.Key, status.ToJSON(), ResetTime).Err()
}

func (s *LoginThrottleStatus) Can() bool {
	return time.Now().Unix() >= s.WaitTime
}

func (s *LoginThrottleStatus) OnError() {
	s.Count++
	if s.Count >= MaxErrors {
		s.WaitTime = time.Now().Add(WaitTime).Unix()
	}
}

func (s *LoginThrottleStatus) ToJSON() string {
	value, _ := json.Marshal(s)
	return string(value)
}

func NewLoginThrottle(app bolo.App) *LoginThrottle {
	cfg := app.GetConfiguration()
	db := cfg.GetIntF("SITE_OAUTH2_DB", 1)
	writerAddr := cfg.GetF("AUTH_THROTTLE_REDIS_ADDR_WRITER", cfg.GetF("SITE_OAUTH2_ADDR_WRITER", "127.0.0.1:6379"))
	client := redis.NewClient(&redis.Options{Addr: writerAddr, Password: cfg.GetF("SITE_OAUTH2_PASSWORD", ""), DB: db})
	return &LoginThrottle{DBWriter: client, DBReader: client}
}

func (l *LoginThrottle) Close() error {
	if l == nil || l.DBWriter == nil {
		return nil
	}
	return l.DBWriter.Close()
}

func (l *LoginThrottle) BuildKey(ip, userID string) string {
	return "login-throttle:" + digest(strings.ToLower(strings.TrimSpace(ip))+"\x00"+NormalizeLoginIdentifier(userID))
}

func NormalizeLoginIdentifier(identifier string) string {
	return strings.ToLower(strings.TrimSpace(identifier))
}

func digest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

func requestIP(c echo.Context) string {
	if c.Echo() != nil && c.Echo().IPExtractor != nil {
		return normalizedIP(c.RealIP())
	}
	return normalizedIP(echo.ExtractIPDirect()(c.Request()))
}

func normalizedIP(value string) string {
	if ip := net.ParseIP(strings.TrimSpace(value)); ip != nil {
		return ip.String()
	}
	return "unknown"
}

func accountKey(userID string) string {
	return "login-throttle:account:" + digest(NormalizeLoginIdentifier(userID))
}

func ipKey(ip string) string {
	return "login-throttle:ip:" + digest(normalizedIP(ip))
}

func accountPendingKey(userID string) string {
	return "login-throttle:pending:account:" + digest(NormalizeLoginIdentifier(userID))
}

func ipPendingKey(ip string) string {
	return "login-throttle:pending:ip:" + digest(normalizedIP(ip))
}

func resetLoginKey(userID string) string {
	return "login-throttle:password-reset:" + digest(userID)
}

var canLoginScript = redis.NewScript(`
local blockedUntil = tonumber(redis.call('HGET', KEYS[1], 'blocked_until') or '0')
local remaining = blockedUntil - tonumber(ARGV[1])
if remaining > 0 then return remaining end
return 0
`)

var resetPasswordScript = redis.NewScript(`
redis.call('DEL', KEYS[1])
redis.call('SET', KEYS[2], '1', 'EX', ARGV[1])
return 1
`)

var beginLoginScript = redis.NewScript(`
local now = tonumber(ARGV[1])
local nowMs = tonumber(ARGV[2])
local maxErrors = tonumber(ARGV[3])
local expiresAt = tonumber(ARGV[4])
local reservation = ARGV[5]
local pendingTTL = tonumber(ARGV[6])

redis.call('ZREMRANGEBYSCORE', KEYS[3], '-inf', nowMs)
redis.call('ZREMRANGEBYSCORE', KEYS[4], '-inf', nowMs)

local function state(hashKey)
  local blockedUntil = tonumber(redis.call('HGET', hashKey, 'blocked_until') or '0')
  if blockedUntil > 0 and blockedUntil <= now then
    redis.call('HDEL', hashKey, 'blocked_until', 'count')
    blockedUntil = 0
  end
  local count = tonumber(redis.call('HGET', hashKey, 'count') or '0')
  return blockedUntil, count
end

local accountBlocked, accountCount = state(KEYS[1])
local ipBlocked, ipCount = state(KEYS[2])
local resetAllowed = redis.call('EXISTS', KEYS[5]) > 0
local remaining = math.max(accountBlocked - now, 0)
if not resetAllowed then remaining = math.max(remaining, ipBlocked - now) end
if remaining > 0 then return remaining end

local accountPending = redis.call('ZCARD', KEYS[3])
if accountCount + accountPending >= maxErrors then return -1 end
if not resetAllowed and ipCount + redis.call('ZCARD', KEYS[4]) >= maxErrors then return -1 end

redis.call('ZADD', KEYS[3], expiresAt, reservation)
redis.call('ZADD', KEYS[4], expiresAt, reservation)
redis.call('PEXPIRE', KEYS[3], pendingTTL)
redis.call('PEXPIRE', KEYS[4], pendingTTL)
return 0
`)

var settleLoginFailureScript = redis.NewScript(`
local function record(hashKey, pendingKey)
  redis.call('ZREM', pendingKey, ARGV[5])
  local count = redis.call('HINCRBY', hashKey, 'count', 1)
  if count >= tonumber(ARGV[1]) then
    local blockedUntil = tonumber(redis.call('HGET', hashKey, 'blocked_until') or '0')
    if blockedUntil <= tonumber(ARGV[2]) then
      redis.call('HSET', hashKey, 'blocked_until', tonumber(ARGV[2]) + tonumber(ARGV[3]))
    end
  end
  redis.call('EXPIRE', hashKey, tonumber(ARGV[4]))
  if redis.call('ZCARD', pendingKey) == 0 then redis.call('DEL', pendingKey) end
end
record(KEYS[1], KEYS[3])
record(KEYS[2], KEYS[4])
return 1
`)

var releaseLoginReservationScript = redis.NewScript(`
redis.call('ZREM', KEYS[1], ARGV[1])
redis.call('ZREM', KEYS[2], ARGV[1])
if redis.call('ZCARD', KEYS[1]) == 0 then redis.call('DEL', KEYS[1]) end
if redis.call('ZCARD', KEYS[2]) == 0 then redis.call('DEL', KEYS[2]) end
return 1
`)

var settleLoginSuccessScript = redis.NewScript(`
redis.call('DEL', KEYS[1], KEYS[5])
redis.call('ZREM', KEYS[3], ARGV[1])
redis.call('ZREM', KEYS[4], ARGV[1])
if redis.call('ZCARD', KEYS[3]) == 0 then redis.call('DEL', KEYS[3]) end
if redis.call('ZCARD', KEYS[4]) == 0 then redis.call('DEL', KEYS[4]) end
return 1
`)

var recordFailureScript = redis.NewScript(`
local count = redis.call('HINCRBY', KEYS[1], 'count', 1)
if count >= tonumber(ARGV[1]) then
  local blockedUntil = tonumber(redis.call('HGET', KEYS[1], 'blocked_until') or '0')
  if blockedUntil <= tonumber(ARGV[2]) then
    redis.call('HSET', KEYS[1], 'blocked_until', tonumber(ARGV[2]) + tonumber(ARGV[3]))
  end
end
redis.call('EXPIRE', KEYS[1], tonumber(ARGV[4]))
return count
`)

func (l *LoginThrottle) CanLogin(userID string, c echo.Context) (bool, error) {
	remaining, err := l.WaitTimeRemaining(userID, c)
	if err != nil {
		return false, err
	}
	return remaining <= 0, err
}

func (l *LoginThrottle) BeginLogin(userID string, c echo.Context) (LoginAttempt, error) {
	if l == nil || l.DBWriter == nil {
		return LoginAttempt{}, ErrThrottleUnavailable
	}
	reservation := make([]byte, 16)
	if _, err := rand.Read(reservation); err != nil {
		return LoginAttempt{}, fmt.Errorf("create login reservation: %w", err)
	}
	reservationID := hex.EncodeToString(reservation)
	maxErrors := MaxErrors
	if maxErrors < 1 {
		maxErrors = 1
	}
	now := time.Now()
	leaseMilliseconds := loginReservationLease.Milliseconds()
	result, err := beginLoginScript.Run(context.Background(), l.DBWriter,
		[]string{accountKey(userID), ipKey(requestIP(c)), accountPendingKey(userID), ipPendingKey(requestIP(c)), resetLoginKey(userID)},
		now.Unix(), now.UnixNano()/int64(time.Millisecond), maxErrors,
		now.Add(loginReservationLease).UnixNano()/int64(time.Millisecond), reservationID, leaseMilliseconds*2,
	).Int64()
	if err != nil {
		return LoginAttempt{}, fmt.Errorf("%w: reserve login attempt: %v", ErrThrottleUnavailable, err)
	}
	if result > 0 {
		return LoginAttempt{Locked: true, RetryAfter: time.Duration(result) * time.Second}, nil
	}
	if result < 0 {
		return LoginAttempt{RetryAfter: pendingRetryAfter}, nil
	}
	return LoginAttempt{ReservationID: reservationID, Allowed: true}, nil
}

func (l *LoginThrottle) CancelLoginAttempt(userID string, c echo.Context, reservationID string) error {
	if l == nil || l.DBWriter == nil {
		return ErrThrottleUnavailable
	}
	return releaseLoginReservationScript.Run(context.Background(), l.DBWriter,
		[]string{accountPendingKey(userID), ipPendingKey(requestIP(c))}, reservationID).Err()
}

func (l *LoginThrottle) RecordLoginFailure(userID string, c echo.Context, reservationID string) error {
	if l == nil || l.DBWriter == nil {
		return ErrThrottleUnavailable
	}
	maxErrors := MaxErrors
	if maxErrors < 1 {
		maxErrors = 1
	}
	resetSeconds := durationSeconds(ResetTime)
	waitSeconds := durationSeconds(WaitTime)
	now := time.Now().Unix()
	return settleLoginFailureScript.Run(context.Background(), l.DBWriter,
		[]string{accountKey(userID), ipKey(requestIP(c)), accountPendingKey(userID), ipPendingKey(requestIP(c))},
		maxErrors, now, waitSeconds, max64(resetSeconds, waitSeconds), reservationID).Err()
}

func (l *LoginThrottle) CompleteLoginSuccess(userID string, c echo.Context, reservationID string) error {
	if l == nil || l.DBWriter == nil {
		return ErrThrottleUnavailable
	}
	return settleLoginSuccessScript.Run(context.Background(), l.DBWriter,
		[]string{accountKey(userID), ipKey(requestIP(c)), accountPendingKey(userID), ipPendingKey(requestIP(c)), resetLoginKey(userID)}, reservationID).Err()
}

func (l *LoginThrottle) WaitTimeRemaining(userID string, c echo.Context) (time.Duration, error) {
	if l == nil || l.DBWriter == nil {
		return 0, ErrThrottleUnavailable
	}
	now := time.Now().Unix()
	var maxRemaining int64
	keys := []string{accountKey(userID), ipKey(requestIP(c))}
	resetAllowed, err := l.DBWriter.Exists(context.Background(), resetLoginKey(userID)).Result()
	if err != nil {
		return 0, fmt.Errorf("%w: check reset allowance: %v", ErrThrottleUnavailable, err)
	}
	if resetAllowed > 0 {
		keys = keys[:1]
	}
	for _, key := range keys {
		remaining, err := canLoginScript.Run(context.Background(), l.DBWriter, []string{key}, now).Int64()
		if err != nil {
			return 0, fmt.Errorf("%w: check: %v", ErrThrottleUnavailable, err)
		}
		if remaining > maxRemaining {
			maxRemaining = remaining
		}
	}
	return time.Duration(maxRemaining) * time.Second, nil
}

func (l *LoginThrottle) OnLoginFail(userID string, c echo.Context) error {
	if l == nil || l.DBWriter == nil {
		return ErrThrottleUnavailable
	}
	maxErrors := MaxErrors
	if maxErrors < 1 {
		maxErrors = 1
	}
	resetSeconds := durationSeconds(ResetTime)
	waitSeconds := durationSeconds(WaitTime)
	now := time.Now().Unix()
	for _, key := range []string{accountKey(userID), ipKey(requestIP(c))} {
		if err := recordFailureScript.Run(context.Background(), l.DBWriter, []string{key}, maxErrors, now, waitSeconds, max64(resetSeconds, waitSeconds)).Err(); err != nil {
			return fmt.Errorf("%w: record failure: %v", ErrThrottleUnavailable, err)
		}
	}
	return nil
}

func (l *LoginThrottle) OnLoginSuccess(userID string, _ echo.Context) error {
	if l == nil || l.DBWriter == nil {
		return ErrThrottleUnavailable
	}
	if err := l.DBWriter.Del(context.Background(), accountKey(userID), resetLoginKey(userID)).Err(); err != nil {
		return fmt.Errorf("%w: reset account failures: %v", ErrThrottleUnavailable, err)
	}
	return nil
}

func (l *LoginThrottle) OnPasswordReset(userID string, _ echo.Context) error {
	if l == nil || l.DBWriter == nil {
		return ErrThrottleUnavailable
	}
	return resetPasswordScript.Run(context.Background(), l.DBWriter,
		[]string{accountKey(userID), resetLoginKey(userID)}, int64(time.Hour/time.Second)).Err()
}

func max64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

func durationSeconds(duration time.Duration) int64 {
	seconds := int64(duration / time.Second)
	if duration%time.Second > 0 {
		seconds++
	}
	if seconds < 1 {
		return 1
	}
	return seconds
}
