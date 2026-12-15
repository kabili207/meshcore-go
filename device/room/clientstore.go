package room

import "github.com/kabili207/meshcore-go/device/acl"

var (
	// ErrClientNotFound is returned when a client lookup fails.
	ErrClientNotFound = acl.ErrClientNotFound

	// ErrClientsFull is returned when the client list is full and no slot
	// could be allocated.
	ErrClientsFull = acl.ErrClientsFull
)

// ClientStore is the interface for client storage backends. The default
// in-memory implementation is MemoryClientStore.
type ClientStore = acl.StoreOf[*ClientInfo]
