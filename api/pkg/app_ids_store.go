package pkg

import "sync"

// AppIDsStore is a concurrency-safe, process-local application membership index.
type AppIDsStore struct {
	mu    sync.RWMutex
	store map[string]stringSet
}

// NewAppIDsStore returns an empty application membership index.
// The zero value is also usable; this constructor only preallocates storage.
func NewAppIDsStore() *AppIDsStore {
	return &AppIDsStore{store: make(map[string]stringSet)}
}

// Add records application IDs for a user. userID and every app ID are used
// verbatim, including empty strings; callers are responsible for validation and
// normalization. Duplicate IDs are coalesced, and a nil slice is a no-op.
func (s *AppIDsStore) Add(userID string, appIDs []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.store == nil {
		s.store = make(map[string]stringSet)
	}
	userAppIDs := s.store[userID]
	if userAppIDs == nil {
		userAppIDs = make(stringSet, len(appIDs))
		s.store[userID] = userAppIDs
	}
	for _, appID := range appIDs {
		userAppIDs[appID] = struct{}{}
	}
}

// Contains reports whether appID is associated with userID. Both identifiers
// are matched verbatim; they are not validated or normalized.
func (s *AppIDsStore) Contains(userID, appID string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, exists := s.store[userID][appID]
	return exists
}

// ContainsAppID reports the same membership result as Contains. Both identifiers
// are matched verbatim; they are not validated or normalized.
func (s *AppIDsStore) ContainsAppID(userID, appID string) bool {
	return s.Contains(userID, appID)
}

// Get returns a snapshot of the application IDs associated with userID, matched
// verbatim. The order is unspecified because the IDs are stored as a set.
func (s *AppIDsStore) Get(userID string) []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	appIDs := make([]string, 0, len(s.store[userID]))
	for appID := range s.store[userID] {
		appIDs = append(appIDs, appID)
	}
	return appIDs
}

// Delete removes every application association for userID, matched verbatim.
func (s *AppIDsStore) Delete(userID string) {
	s.mu.Lock()
	delete(s.store, userID)
	s.mu.Unlock()
}

// ApplicationStore is an alias for AppIDsStore.
type ApplicationStore = AppIDsStore

// NewApplicationStore returns an empty ApplicationStore.
func NewApplicationStore() *ApplicationStore {
	return NewAppIDsStore()
}
