package acl

import (
	"errors"
	"fmt"

	"github.com/kabili207/meshcore-go/core"
	"github.com/kabili207/meshcore-go/device/contact"
)

// SyncPeers makes peers hold exactly the clients in s. Firmware's repeater and
// room server look peers up in their ACL (searchPeersByHash), so only clients
// can send them addressed packets, and adverts never crowd them out. A client
// new to peers starts with its saved path.
func SyncPeers[E any, P Entry[E]](s StoreOf[P], peers contact.ContactStore, now uint32) error {
	var stale []core.MeshCoreID
	peers.ForEach(func(ct *contact.ContactInfo) bool {
		if s.GetClient(ct.ID) == nil {
			stale = append(stale, ct.ID)
		}
		return true
	})
	for _, id := range stale {
		_ = peers.RemoveContact(id)
	}

	var errs []error
	s.ForEach(func(e P) bool {
		c := e.ACLClient()
		if peers.GetByPubKey(c.ID) == nil {
			if _, err := peers.AddContact(&contact.ContactInfo{
				ID:         c.ID,
				OutPathLen: c.OutPathLen,
				OutPath:    append([]byte(nil), c.OutPath...),
				LastMod:    now,
			}); err != nil {
				errs = append(errs, fmt.Errorf("add peer %s: %w", c.ID, err))
			}
		}
		return true
	})
	return errors.Join(errs...)
}

// RecordPath stores a route learned from a PATH packet in client id's entry and
// marks the client active, as firmware's onPeerPathRecv does. It does nothing
// if id isn't a client.
func RecordPath[E any, P Entry[E]](s StoreOf[P], id core.MeshCoreID, pathLen uint8, path []byte, now uint32) {
	e := s.GetClient(id)
	if e == nil {
		return
	}
	c := e.ACLClient()
	c.OutPathLen = pathLen
	c.OutPath = append([]byte(nil), path...)
	c.LastActivity = now
	_ = s.UpdateClient(e)
}
