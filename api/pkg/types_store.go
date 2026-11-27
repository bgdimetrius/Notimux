package pkg

import "sync"

// TypesStore is a concurrency-safe, process-local message-type membership index.
type TypesStore struct {
	mu    sync.RWMutex
	store map[string]stringSet
}

// TypeStore is an alias for TypesStore.
type TypeStore = TypesStore

// NewTypesStore returns an empty message-type membership index.
// The zero value is also usable; this constructor only preallocates storage.
func NewTypesStore() *TypesStore {
	return &TypesStore{store: make(map[string]stringSet)}
}

// NewTypeStore returns an empty TypeStore.
func NewTypeStore() *TypeStore {
	return NewTypesStore()
}

// Add records message types for ownerID. The owner and types are stored verbatim,
// including empty strings; callers are responsible for validation and
// normalization. Duplicate values are coalesced, and a nil slice is a no-op.
func (s *TypesStore) Add(ownerID string, messageTypes []string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.store == nil {
		s.store = make(map[string]stringSet)
	}
	ownerTypes := s.store[ownerID]
	if ownerTypes == nil {
		ownerTypes = make(stringSet, len(messageTypes))
		s.store[ownerID] = ownerTypes
	}
	for _, messageType := range messageTypes {
		ownerTypes[messageType] = struct{}{}
	}
}

// Contains reports whether ownerID accepts messageType using exact,
// unnormalized matches.
func (s *TypesStore) Contains(ownerID, messageType string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, exists := s.store[ownerID][messageType]
	return exists
}

// ContainsType reports the same membership result as Contains using exact,
// unnormalized matches.
func (s *TypesStore) ContainsType(ownerID, messageType string) bool {
	return s.Contains(ownerID, messageType)
}

// Delete removes every message type associated with ownerID, matched verbatim.
func (s *TypesStore) Delete(ownerID string) {
	s.mu.Lock()
	delete(s.store, ownerID)
	s.mu.Unlock()
}
