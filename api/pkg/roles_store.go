package pkg

import "sync"

// RolesStore is a concurrency-safe, process-local role membership index.
type RolesStore struct {
	mu    sync.RWMutex
	store map[string]stringSet
}

// RoleStore is an alias for RolesStore.
type RoleStore = RolesStore

// NewRolesStore returns an empty role membership index.
// The zero value is also usable; this constructor only preallocates storage.
func NewRolesStore() *RolesStore {
	return &RolesStore{store: make(map[string]stringSet)}
}

// NewRoleStore returns an empty RoleStore.
func NewRoleStore() *RoleStore {
	return NewRolesStore()
}

// Add records roles for ownerID. The owner and roles are stored verbatim,
// including empty strings; callers are responsible for validation and
// normalization. Duplicate roles are coalesced, and a nil slice is a no-op.
func (s *RolesStore) Add(ownerID string, roles []string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.store == nil {
		s.store = make(map[string]stringSet)
	}
	ownerRoles := s.store[ownerID]
	if ownerRoles == nil {
		ownerRoles = make(stringSet, len(roles))
		s.store[ownerID] = ownerRoles
	}
	for _, role := range roles {
		ownerRoles[role] = struct{}{}
	}
}

// Contains reports whether ownerID has role using exact, unnormalized matches.
func (s *RolesStore) Contains(ownerID, role string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, exists := s.store[ownerID][role]
	return exists
}

// ContainsRole reports the same membership result as Contains using exact,
// unnormalized matches.
func (s *RolesStore) ContainsRole(ownerID, role string) bool {
	return s.Contains(ownerID, role)
}

// Delete removes every role associated with ownerID, matched verbatim.
func (s *RolesStore) Delete(ownerID string) {
	s.mu.Lock()
	delete(s.store, ownerID)
	s.mu.Unlock()
}
