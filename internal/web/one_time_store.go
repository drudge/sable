package web

import (
	"crypto/rand"
	"encoding/base64"
	"sync"
	"time"
)

const oneTimeKeyBytes = 32

// oneTimeStore holds short-lived values that are redeemed once by a random
// key, such as the sign-in form's CSRF token and a started single sign-on.
//
// Each client address may hold only perClient entries at a time, and a full
// client loses its own oldest entry. Without that, anyone who can reach the
// sign-in page could request it a few thousand times and push every other
// browser's token out, so nobody could sign in.
type oneTimeStore[V any] struct {
	mu        sync.Mutex
	entries   map[string]oneTimeEntry[V]
	clients   map[string]int
	ttl       time.Duration
	capacity  int
	perClient int
	now       func() time.Time
}

type oneTimeEntry[V any] struct {
	value   V
	client  string
	expires time.Time
}

func newOneTimeStore[V any](ttl time.Duration, capacity, perClient int) *oneTimeStore[V] {
	return &oneTimeStore[V]{
		entries: make(map[string]oneTimeEntry[V]), clients: make(map[string]int),
		ttl: ttl, capacity: capacity, perClient: perClient, now: time.Now,
	}
}

// issue stores value for client and returns the key that redeems it.
func (store *oneTimeStore[V]) issue(client string, value V) (string, error) {
	random := make([]byte, oneTimeKeyBytes)
	if _, err := rand.Read(random); err != nil {
		return "", err
	}
	key := base64.RawURLEncoding.EncodeToString(random)

	store.mu.Lock()
	defer store.mu.Unlock()
	now := store.now()
	if store.clients[client] >= store.perClient || len(store.entries) >= store.capacity {
		store.pruneExpired(now)
	}
	if store.clients[client] >= store.perClient {
		store.evictOldest(func(entry oneTimeEntry[V]) bool { return entry.client == client })
	}
	if len(store.entries) >= store.capacity {
		store.evictOldest(func(oneTimeEntry[V]) bool { return true })
	}
	store.entries[key] = oneTimeEntry[V]{value: value, client: client, expires: now.Add(store.ttl)}
	store.clients[client]++
	return key, nil
}

// consume redeems key once. A second attempt with the same key finds nothing.
func (store *oneTimeStore[V]) consume(key string) (V, bool) {
	var zero V
	if key == "" {
		return zero, false
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	entry, found := store.entries[key]
	if !found {
		return zero, false
	}
	store.remove(key, entry)
	if !store.now().Before(entry.expires) {
		return zero, false
	}
	return entry.value, true
}

func (store *oneTimeStore[V]) remove(key string, entry oneTimeEntry[V]) {
	delete(store.entries, key)
	if store.clients[entry.client]--; store.clients[entry.client] <= 0 {
		delete(store.clients, entry.client)
	}
}

func (store *oneTimeStore[V]) pruneExpired(now time.Time) {
	for key, entry := range store.entries {
		if !now.Before(entry.expires) {
			store.remove(key, entry)
		}
	}
}

func (store *oneTimeStore[V]) evictOldest(matches func(oneTimeEntry[V]) bool) {
	var oldestKey string
	var oldest oneTimeEntry[V]
	for key, entry := range store.entries {
		if matches(entry) && (oldestKey == "" || entry.expires.Before(oldest.expires)) {
			oldestKey, oldest = key, entry
		}
	}
	if oldestKey != "" {
		store.remove(oldestKey, oldest)
	}
}
