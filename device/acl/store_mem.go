package acl

import (
	"sync"

	"github.com/kabili207/meshcore-go/core"
)

// DefaultMaxClients is the default client-store capacity (firmware MAX_CLIENTS = 32).
const DefaultMaxClients = 32

var _ Store = (*MemoryStore)(nil)

// MemoryStore is a MemoryStoreOf plain clients.
type MemoryStore = MemoryStoreOf[Client, *Client]

// MemoryStoreOf is an in-memory StoreOf for clients of type E, firmware's
// ClientACL. When full, it evicts the least recently active unsaved client,
// then the least recently active non-admin.
type MemoryStoreOf[E any, P Entry[E]] struct {
	mu          sync.RWMutex
	clients     []P
	maxClients  int
	persistence Persistence
	keep        func(*Client) bool
}

type storeOptions struct {
	persistence Persistence
	keep        func(*Client) bool
}

// Option configures a MemoryStoreOf.
type Option func(*storeOptions)

// WithPersistence makes the store durable: it is seeded from p.Load at
// construction and mirrors clients to p.Save/Delete on mutation.
func WithPersistence(p Persistence) Option {
	return func(o *storeOptions) { o.persistence = p }
}

// WithPersistFilter sets which clients are saved; the rest are deleted from
// the backend. The default, SavedByDefault, is firmware's ClientACL::save.
func WithPersistFilter(keep func(*Client) bool) Option {
	return func(o *storeOptions) { o.keep = keep }
}

// SavedByDefault reports whether firmware's ClientACL::save keeps c: any entry
// with a role above guest that isn't a shared login.
func SavedByDefault(c *Client) bool {
	return c.Permissions != 0 && !c.Shared
}

// NewMemoryStore creates an in-memory store of plain clients with the given
// capacity. If maxClients is 0, DefaultMaxClients is used.
func NewMemoryStore(maxClients int, opts ...Option) *MemoryStore {
	return NewMemoryStoreOf[Client](maxClients, opts...)
}

// NewMemoryStoreOf creates an in-memory store of E with the given capacity. If
// maxClients is 0, DefaultMaxClients is used.
func NewMemoryStoreOf[E any, P Entry[E]](maxClients int, opts ...Option) *MemoryStoreOf[E, P] {
	if maxClients <= 0 {
		maxClients = DefaultMaxClients
	}
	o := storeOptions{keep: SavedByDefault}
	for _, opt := range opts {
		opt(&o)
	}
	s := &MemoryStoreOf[E, P]{
		clients:    make([]P, 0, maxClients),
		maxClients: maxClients,
		keep:       o.keep,
	}

	// Seed with no backend set, so seeded clients are not saved straight back.
	if o.persistence != nil {
		if loaded, err := o.persistence.Load(); err == nil {
			for _, c := range loaded {
				e := P(new(E))
				*e.ACLClient() = *c
				// Firmware zeroes activity on load: a restored client counts as
				// idle until it is heard from again.
				e.ACLClient().LastActivity = 0
				if _, err := s.AddClient(e); err != nil {
					break // store full
				}
			}
		}
		s.persistence = o.persistence
	}
	return s
}

// AddClient adds a client or updates an existing one. If the store is full, the
// least-recently-active unsaved client (guest or Shared) is evicted. If there is
// none, a non-Shared client evicts the least-recently-active non-admin instead,
// as firmware's ClientACL::putClient does. Returns ErrClientsFull when nothing
// can be evicted.
func (s *MemoryStoreOf[E, P]) AddClient(c P) (P, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if existing := s.find(c.ACLClient().ID); existing != nil {
		copyEntry(existing, c)
		s.persist(existing)
		return existing, nil
	}

	slot := s.allocateSlot(c.ACLClient().Shared)
	if slot == nil {
		return nil, ErrClientsFull
	}
	copyEntry(slot, c)
	s.persist(slot)
	return slot, nil
}

// RemoveClient removes the client with the given public key.
func (s *MemoryStoreOf[E, P]) RemoveClient(id core.MeshCoreID) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	for i, c := range s.clients {
		if c.ACLClient().ID == id {
			copy(s.clients[i:], s.clients[i+1:])
			s.clients[len(s.clients)-1] = nil
			s.clients = s.clients[:len(s.clients)-1]
			if s.persistence != nil {
				_ = s.persistence.Delete(id)
			}
			return nil
		}
	}
	return ErrClientNotFound
}

// persist mirrors a client to the persistence backend, if configured: saved if
// the filter keeps it, otherwise deleted in case it was kept before. Called
// with s.mu held, so the backend must not block.
func (s *MemoryStoreOf[E, P]) persist(e P) {
	if s.persistence == nil {
		return
	}
	c := e.ACLClient()
	if s.keep(c) {
		_ = s.persistence.Save(c)
	} else {
		_ = s.persistence.Delete(c.ID)
	}
}

// GetClient returns the client with the given public key, or nil.
func (s *MemoryStoreOf[E, P]) GetClient(id core.MeshCoreID) P {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.find(id)
}

func (s *MemoryStoreOf[E, P]) find(id core.MeshCoreID) P {
	for _, c := range s.clients {
		if c.ACLClient().ID == id {
			return c
		}
	}
	return nil
}

// UpdateClient updates mutable fields of an existing client.
func (s *MemoryStoreOf[E, P]) UpdateClient(c P) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	existing := s.find(c.ACLClient().ID)
	if existing == nil {
		return ErrClientNotFound
	}
	copyEntry(existing, c)
	s.persist(existing)
	return nil
}

// Count returns the number of stored clients.
func (s *MemoryStoreOf[E, P]) Count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.clients)
}

// ForEach calls fn for each client. Return false to stop.
func (s *MemoryStoreOf[E, P]) ForEach(fn func(c P) bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	for _, c := range s.clients {
		if !fn(c) {
			return
		}
	}
}

// allocateSlot returns a pointer to a new or evicted client slot, or nil if
// nothing can be evicted. A shared login may only evict unsaved entries. Must be
// called with s.mu held for writing.
func (s *MemoryStoreOf[E, P]) allocateSlot(shared bool) P {
	if len(s.clients) < s.maxClients {
		e := P(new(E))
		s.clients = append(s.clients, e)
		return e
	}

	oldest, oldestUnsaved := -1, -1
	for i, e := range s.clients {
		c := e.ACLClient()
		if c.IsAdmin() {
			continue
		}
		if (c.Permissions == 0 || c.Shared) &&
			(oldestUnsaved < 0 || c.LastActivity < s.clients[oldestUnsaved].ACLClient().LastActivity) {
			oldestUnsaved = i
		}
		if oldest < 0 || c.LastActivity < s.clients[oldest].ACLClient().LastActivity {
			oldest = i
		}
	}

	idx := oldestUnsaved
	if idx < 0 && !shared {
		idx = oldest
	}
	if idx < 0 {
		return nil
	}
	s.clients[idx] = P(new(E))
	return s.clients[idx]
}

// copyEntry copies every field of src into dst, with its own copy of the path.
// src may be dst itself (GetClient returns stored pointers).
func copyEntry[E any, P Entry[E]](dst, src P) {
	path := append([]byte(nil), src.ACLClient().OutPath...)
	*dst = *src
	dst.ACLClient().OutPath = path
}
