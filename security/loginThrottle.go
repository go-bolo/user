package security

import (
	"context"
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

var canLoginScript = redis.NewScript(`
local blockedUntil = tonumber(redis.call('HGET', KEYS[1], 'blocked_until') or '0')
if blockedUntil > tonumber(ARGV[1]) then return 0 end
return 1
`)

var recordFailureScript = redis.NewScript(`
local count = redis.call('HINCRBY', KEYS[1], 'count', 1)
if count >= tonumber(ARGV[1]) then
  redis.call('HSET', KEYS[1], 'blocked_until', tonumber(ARGV[2]) + tonumber(ARGV[3]))
end
redis.call('EXPIRE', KEYS[1], tonumber(ARGV[4]))
return count
`)

func (l *LoginThrottle) CanLogin(userID string, c echo.Context) (bool, error) {
	if l == nil || l.DBWriter == nil {
		return false, ErrThrottleUnavailable
	}
	now := time.Now().Unix()
	for _, key := range []string{accountKey(userID), ipKey(requestIP(c))} {
		allowed, err := canLoginScript.Run(context.Background(), l.DBWriter, []string{key}, now).Int()
		if err != nil {
			return false, fmt.Errorf("%w: check: %v", ErrThrottleUnavailable, err)
		}
		if allowed == 0 {
			return false, nil
		}
	}
	return true, nil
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
	if err := l.DBWriter.Del(context.Background(), accountKey(userID)).Err(); err != nil {
		return fmt.Errorf("%w: reset account failures: %v", ErrThrottleUnavailable, err)
	}
	return nil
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
