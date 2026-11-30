package auth

import (
	"sync"
	"time"
)

type attemptWindow struct {
	started time.Time
	count   int
	// refused marks a window that has already turned an attempt away.
	refused bool
}

type loginLimiter struct {
	mu       sync.Mutex
	attempts map[string]attemptWindow
	limit    int
	window   time.Duration
}

const maximumTrackedLoginKeys = 10_000

func newLoginLimiter(limit int, window time.Duration) *loginLimiter {
	return &loginLimiter{attempts: make(map[string]attemptWindow), limit: limit, window: window}
}

// allow reports whether key may try to sign in. Only failures are tracked, so
// a key with none, including one the limiter had no room for, may always try.
// Refusing untracked keys once the table filled let anyone lock every account
// out by trying ten thousand made-up usernames.
func (limiter *loginLimiter) allow(key string, now time.Time) bool {
	limiter.mu.Lock()
	defer limiter.mu.Unlock()
	attempt, tracked := limiter.attempts[key]
	return !tracked || now.Sub(attempt.started) >= limiter.window || attempt.count < limiter.limit
}

func (limiter *loginLimiter) prune(now time.Time) {
	for key, attempt := range limiter.attempts {
		if now.Sub(attempt.started) >= limiter.window {
			delete(limiter.attempts, key)
		}
	}
}

// failure counts a failed attempt under key. When the table is full of live
// windows the oldest makes room: losing it costs the attacker who filled the
// table ten thousand failures, where refusing the new key would lock its owner
// out.
func (limiter *loginLimiter) failure(key string, now time.Time) {
	limiter.mu.Lock()
	defer limiter.mu.Unlock()
	attempt, tracked := limiter.attempts[key]
	if !tracked && len(limiter.attempts) >= maximumTrackedLoginKeys {
		limiter.prune(now)
		if len(limiter.attempts) >= maximumTrackedLoginKeys {
			limiter.evictOldest()
		}
	}
	if attempt.started.IsZero() || now.Sub(attempt.started) >= limiter.window {
		attempt = attemptWindow{started: now}
	}
	attempt.count++
	limiter.attempts[key] = attempt
}

// refuse notes that an attempt under key was turned away, and reports whether
// it is the first its window has turned away. That makes a lockout one event,
// however many requests arrive while it lasts.
func (limiter *loginLimiter) refuse(key string, now time.Time) bool {
	limiter.mu.Lock()
	defer limiter.mu.Unlock()
	attempt, tracked := limiter.attempts[key]
	if !tracked || attempt.refused || now.Sub(attempt.started) >= limiter.window {
		return false
	}
	attempt.refused = true
	limiter.attempts[key] = attempt
	return true
}

// evictOldest drops the oldest window that hasn't reached the limit. A
// locked-out window goes only when every window is locked out: dropping one
// first would let whoever is locked out fill the table with made-up keys and
// free themselves.
func (limiter *loginLimiter) evictOldest() {
	var oldestKey, oldestOpenKey string
	var oldest, oldestOpen time.Time
	for key, attempt := range limiter.attempts {
		if oldestKey == "" || attempt.started.Before(oldest) {
			oldestKey, oldest = key, attempt.started
		}
		if attempt.count < limiter.limit && (oldestOpenKey == "" || attempt.started.Before(oldestOpen)) {
			oldestOpenKey, oldestOpen = key, attempt.started
		}
	}
	if oldestOpenKey != "" {
		oldestKey = oldestOpenKey
	}
	delete(limiter.attempts, oldestKey)
}

func (limiter *loginLimiter) success(key string) {
	limiter.mu.Lock()
	delete(limiter.attempts, key)
	limiter.mu.Unlock()
}
