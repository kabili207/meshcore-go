package event

import (
	"github.com/kabili207/meshcore-go/core/codec"
	"github.com/kabili207/meshcore-go/device/contact"
)

// AdvertReceived fires when a valid, non-replay ADVERT packet is processed.
// The contact store is already updated before this event is emitted. When
// Stored is true, Contact points to the stored (or newly created) contact
// entry.
type AdvertReceived struct {
	Event

	// Advert is the parsed advertisement payload, including the sender's
	// public key, timestamp, signature, and optional app data (name, node
	// type, location).
	Advert *codec.AdvertPayload

	// Contact is the contact entry that was created or updated from this
	// advert. When Stored is true this is the actual stored pointer from the
	// contact store; otherwise it is a temporary entry built from the advert.
	Contact *contact.ContactInfo

	// IsNew is true if this is the first time this peer has been seen
	// (a new contact was created), false if an existing contact was updated.
	IsNew bool

	// Stored is true when Contact is in the contact store. A new node that the
	// auto-add policy declined, or that didn't fit in a full store, is still
	// reported with IsNew set and Stored false, as firmware reports it to the
	// companion app so the user can add it by hand.
	Stored bool
}

// ContactsFull fires when a new node's advert could not be stored because the
// contact store is full and may not overwrite. Firmware's onContactsFull.
type ContactsFull struct {
	Event
}
