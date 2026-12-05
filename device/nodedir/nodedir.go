// Package nodedir keeps a directory of every node heard advertising, beyond the
// bounded contact store. A repeater keeps no list of the nodes around it, and a
// companion only stores the contacts its policy adds, so apps that need to know
// who is on the mesh, such as bridges, build it from adverts.
//
// Channel messages carry only the sender's name ("Name: text"), and that name
// is not signed. GetByName is a best guess at who sent a message, never proof.
package nodedir

import (
	"log/slog"
	"time"

	"github.com/kabili207/meshcore-go/core"
	"github.com/kabili207/meshcore-go/core/codec"
	"github.com/kabili207/meshcore-go/device/event"
)

// Node is a mesh node learned from its advert.
type Node struct {
	ID   core.MeshCoreID
	Name string
	Type uint8 // codec.NodeType*

	// Lat and Lon are nil when the advert carries no location.
	Lat, Lon *float64

	// AdvertTimestamp is the sender's clock in its latest advert. Only a newer
	// advert updates the node, so a replayed old one can't roll it back.
	AdvertTimestamp uint32

	// LastHeard is when that advert was received, by the local clock.
	LastHeard time.Time

	// HopCount is how many relays the advert came through. Zero means it was
	// heard directly.
	HopCount uint8

	// Advert is the signed advert packet as received, saved the way firmware
	// saves it for sharing: flood route, no transport codes, path as heard.
	// Nil when the event carried no packet.
	Advert []byte
}

// Store persists the directory. GetNode and GetNodeByName return nil and no
// error for an unknown node.
type Store interface {
	SaveNode(n *Node) error
	GetNode(id core.MeshCoreID) (*Node, error)

	// GetNodeByName returns the node advertising name. Names aren't unique, so
	// a companion (codec.NodeTypeChat) wins over other types, then the one
	// heard most recently.
	GetNodeByName(name string) (*Node, error)
}

// Directory records nodes from their adverts into a Store.
type Directory struct {
	store Store
	now   func() time.Time
	log   *slog.Logger
}

// New returns a Directory backed by store. A nil logger uses slog.Default().
func New(store Store, logger *slog.Logger) *Directory {
	if logger == nil {
		logger = slog.Default()
	}
	return &Directory{store: store, now: time.Now, log: logger.WithGroup("nodedir")}
}

// Record saves the node behind an advert event. It returns the node as stored
// and whether this advert changed it: false for an advert no newer than the one
// already recorded, or for one without a name.
func (d *Directory) Record(e *event.AdvertReceived) (*Node, bool, error) {
	adv := e.Advert
	if adv == nil || adv.AppData == nil || adv.AppData.Name == "" {
		return nil, false, nil
	}
	var id core.MeshCoreID
	copy(id[:], adv.PubKey[:])

	old, err := d.store.GetNode(id)
	if err != nil {
		return nil, false, err
	}
	if old != nil && adv.Timestamp <= old.AdvertTimestamp {
		return old, false, nil
	}

	n := &Node{
		ID:              id,
		Name:            adv.AppData.Name,
		Type:            adv.AppData.NodeType,
		AdvertTimestamp: adv.Timestamp,
		LastHeard:       d.now(),
	}
	if adv.AppData.HasLocation() {
		lat, lon := *adv.AppData.Lat, *adv.AppData.Lon
		n.Lat, n.Lon = &lat, &lon
	}
	if e.RawPacket != nil {
		n.HopCount = e.RawPacket.PathInfo().HopCount
		pkt := *e.RawPacket
		pkt.Header = pkt.Header&^codec.PHRouteMask | codec.RouteTypeFlood
		pkt.TransportCodes = [2]uint16{}
		n.Advert = pkt.WriteTo()
	}
	if err := d.store.SaveNode(n); err != nil {
		return nil, false, err
	}
	return n, true, nil
}

// HandleEvent records adverts, logging failures. Register it with the node's
// OnEvent, or call Record directly to act on changes.
func (d *Directory) HandleEvent(evt any) {
	e, ok := evt.(*event.AdvertReceived)
	if !ok {
		return
	}
	if _, _, err := d.Record(e); err != nil {
		d.log.Warn("failed to record node", "id", e.From.String(), "error", err)
	}
}

// Get returns the node with this key, or nil.
func (d *Directory) Get(id core.MeshCoreID) (*Node, error) { return d.store.GetNode(id) }

// Advert returns the saved advert packet of the node with this key, or nil.
func (d *Directory) Advert(id core.MeshCoreID) []byte {
	n, err := d.store.GetNode(id)
	if err != nil || n == nil {
		return nil
	}
	return n.Advert
}

// GetByName returns the node advertising name, or nil. See Store.GetNodeByName.
func (d *Directory) GetByName(name string) (*Node, error) { return d.store.GetNodeByName(name) }

// better reports whether a should win over b in a name lookup.
func better(a, b *Node) bool {
	if aChat, bChat := a.Type == codec.NodeTypeChat, b.Type == codec.NodeTypeChat; aChat != bChat {
		return aChat
	}
	return a.LastHeard.After(b.LastHeard)
}
