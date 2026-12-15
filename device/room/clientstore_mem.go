package room

import "github.com/kabili207/meshcore-go/device/acl"

// DefaultMaxClients is the default maximum number of clients (firmware
// MAX_CLIENTS = 32).
const DefaultMaxClients = acl.DefaultMaxClients

var _ ClientStore = (*MemoryClientStore)(nil)

// MemoryClientStore is the in-memory ClientStore, firmware's ClientACL.
type MemoryClientStore = acl.MemoryStoreOf[ClientInfo, *ClientInfo]

// Option configures a MemoryClientStore.
type Option = acl.Option

// WithPersistence makes the store durable: it is seeded from p.Load at
// construction and mirrors admin clients to p. Only the acl.Client fields are
// saved; the sync state resets on restart and the client re-establishes it on
// its next login or keep-alive.
func WithPersistence(p acl.Persistence) Option {
	return acl.WithPersistence(p)
}

// NewMemoryClientStore creates an in-memory client store with the given
// capacity. If maxClients is 0, DefaultMaxClients is used. As in firmware's
// room server, only admins are saved.
func NewMemoryClientStore(maxClients int, opts ...Option) *MemoryClientStore {
	opts = append([]Option{acl.WithPersistFilter((*acl.Client).IsAdmin)}, opts...)
	return acl.NewMemoryStoreOf[ClientInfo](maxClients, opts...)
}
