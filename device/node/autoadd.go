package node

import (
	"slices"

	"github.com/kabili207/meshcore-go/device/contact"
)

// AutoAddPolicy decides which new nodes heard in adverts become contacts, as
// firmware's companion auto-add settings do (BaseChatMesh::onAdvertRecv).
// Nodes that are not added are still reported as an event.AdvertReceived with
// Stored false.
type AutoAddPolicy struct {
	// Manual limits auto-add to the node types in Types. When false every new
	// node is added, firmware's default.
	Manual bool

	// Types are the node types (codec.NodeTypeChat, NodeTypeRepeater, ...)
	// added in manual mode.
	Types []uint8

	// MaxHops skips nodes whose advert crossed MaxHops or more relays: 1 adds
	// only direct neighbors. Zero means no limit. Applies in both modes.
	MaxHops int

	// OverwriteWhenFull evicts the oldest non-favorite contact to make room
	// when the store is full. Applied to the contact store when the policy is
	// set, if the store supports it.
	OverwriteWhenFull bool
}

func (p *AutoAddPolicy) addsType(nodeType uint8) bool {
	return !p.Manual || slices.Contains(p.Types, nodeType)
}

// overwriteSetter is implemented by contact stores whose overwrite-when-full
// behavior can change at runtime, such as *contact.ContactManager.
type overwriteSetter interface {
	SetOverwriteWhenFull(bool)
}

var _ overwriteSetter = (*contact.ContactManager)(nil)

// SetAutoAddPolicy sets which new nodes heard in adverts become contacts. Nil
// restores the default: every new node is added. It has no effect when the
// node does not update contacts from adverts.
func (n *CompanionNode) SetAutoAddPolicy(p *AutoAddPolicy) {
	if p != nil {
		cp := *p
		cp.Types = slices.Clone(p.Types)
		p = &cp
		if s, ok := n.base.contacts.(overwriteSetter); ok {
			s.SetOverwriteWhenFull(p.OverwriteWhenFull)
		}
	}
	n.base.autoAdd.Store(p)
}

// AutoAddPolicy returns the policy set with SetAutoAddPolicy, or nil.
func (n *CompanionNode) AutoAddPolicy() *AutoAddPolicy {
	p := n.base.autoAdd.Load()
	if p == nil {
		return nil
	}
	cp := *p
	cp.Types = slices.Clone(p.Types)
	return &cp
}
