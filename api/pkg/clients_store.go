package pkg

import "sync"

// ClientsStore tracks active WebSocket clients by their owning user or app ID.
// It is safe for concurrent access.
type ClientsStore struct {
	mu    sync.RWMutex
	store map[string][]*Client
}

// NewClientsStore returns an empty active-client registry.
// The zero value is also usable; this constructor only preallocates storage.
func NewClientsStore() *ClientsStore {
	return &ClientsStore{store: make(map[string][]*Client)}
}

// Add associates client with ownerID. ownerID is stored verbatim and is not
// validated. client must be non-nil because later close operations dereference
// it; Add does not enforce that precondition. A client may appear under multiple owners.
func (s *ClientsStore) Add(ownerID string, client *Client) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.store == nil {
		s.store = make(map[string][]*Client)
	}
	s.store[ownerID] = append(s.store[ownerID], client)
}

// Get returns a snapshot of the clients associated with the exact ownerID value.
// Modifying the returned slice does not mutate the store.
func (s *ClientsStore) Get(ownerID string) []*Client {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]*Client(nil), s.store[ownerID]...)
}

// Remove disassociates the first pointer-identical client from ownerID without
// closing it. ownerID and remove are not validated; a nil remove simply matches
// a stored nil entry, if any.
func (s *ClientsStore) Remove(ownerID string, remove *Client) {
	s.mu.Lock()
	defer s.mu.Unlock()

	clients := s.store[ownerID]
	for i, client := range clients {
		if client == remove {
			clients = append(clients[:i], clients[i+1:]...)
			break
		}
	}
	if len(clients) == 0 {
		delete(s.store, ownerID)
		return
	}
	s.store[ownerID] = clients
}

// Delete removes the exact ownerID value and closes every associated client.
// Stored clients must be non-nil. Clients are closed after releasing the store
// lock because Close invokes callbacks.
func (s *ClientsStore) Delete(ownerID string) {
	s.mu.Lock()
	clients := s.store[ownerID]
	delete(s.store, ownerID)
	s.mu.Unlock()

	for _, client := range clients {
		client.Close()
	}
}

// Close clears the registry before closing clients so their callbacks may safely
// access the store. A client registered under several owners may be encountered
// more than once, but Client.Close invokes its shutdown and callback only once.
func (s *ClientsStore) Close() {
	s.mu.Lock()
	clients := make([]*Client, 0)
	for ownerID, ownerClients := range s.store {
		clients = append(clients, ownerClients...)
		delete(s.store, ownerID)
	}
	s.mu.Unlock()

	for _, client := range clients {
		client.Close()
	}
}
