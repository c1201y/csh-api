package api

import "sync"

type kvKeyLock struct {
	mu   sync.Mutex
	refs int
}

var (
	kvKeyLocksMu sync.Mutex
	kvKeyLocks   = map[string]*kvKeyLock{}
)

// lockKVKey serializes read-modify-write sequences on the same KV key inside
// this process (SQLite Put is atomic, but Get+modify+Put is not). Entries are
// reference-counted and removed after the last waiter unlocks, so per-IP keys
// cannot grow the lock table without bound.
func lockKVKey(key string) func() {
	kvKeyLocksMu.Lock()
	l := kvKeyLocks[key]
	if l == nil {
		l = &kvKeyLock{}
		kvKeyLocks[key] = l
	}
	l.refs++
	kvKeyLocksMu.Unlock()
	l.mu.Lock()
	return func() {
		l.mu.Unlock()
		kvKeyLocksMu.Lock()
		l.refs--
		if l.refs == 0 {
			delete(kvKeyLocks, key)
		}
		kvKeyLocksMu.Unlock()
	}
}
