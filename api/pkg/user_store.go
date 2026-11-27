package pkg

import "sync"

// UserStore is a concurrency-safe, process-local set of known user IDs.
type UserStore struct {
	mu    sync.RWMutex
	store stringSet
}

// NewUserStore returns an empty user set.
// The zero value is also usable; this constructor only preallocates storage.
func NewUserStore() *UserStore {
	return &UserStore{store: make(stringSet)}
}

// Insert records userID verbatim, including an empty string; callers are
// responsible for validation and normalization. Repeated insertion is harmless.
func (s *UserStore) Insert(userID string) {
	s.mu.Lock()
	if s.store == nil {
		s.store = make(stringSet)
	}
	s.store[userID] = struct{}{}
	s.mu.Unlock()
}

// Contains reports whether userID is present using an exact, unnormalized match.
func (s *UserStore) Contains(userID string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, exists := s.store[userID]
	return exists
}

// Delete removes userID using an exact, unnormalized match.
func (s *UserStore) Delete(userID string) {
	s.mu.Lock()
	delete(s.store, userID)
	s.mu.Unlock()
}
