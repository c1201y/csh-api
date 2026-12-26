package api

import "sync"

var kvKeyLocks sync.Map // key -> *sync.Mutex

// lockKVKey serializes read-modify-write sequences on the same KV key inside
// this process (SQLite Put is atomic, but Get+modify+Put is not).
func lockKVKey(key string) func() {
	v, _ := kvKeyLocks.LoadOrStore(key, &sync.Mutex{})
	mu := v.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}
