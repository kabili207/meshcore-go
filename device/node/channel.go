package node

import (
	"bytes"
	"fmt"

	"github.com/kabili207/meshcore-go/core/codec"
	"github.com/kabili207/meshcore-go/core/crypto"
	"github.com/kabili207/meshcore-go/device/router"
)

// AddChannel registers a group channel by its pre-shared key and returns the
// channel hash (first byte of SHA256(key)). GRP_TXT/GRP_DATA messages on this
// channel are decrypted and delivered as GroupTextReceived / GroupDataReceived
// events. Multiple channels may share a hash; all their keys are kept and tried
// on decode. Registering the same key twice is a no-op.
func (b *BaseNode) AddChannel(key []byte) uint8 {
	hash := crypto.ComputeChannelHash(key)
	b.channelMu.Lock()
	defer b.channelMu.Unlock()
	if b.channels == nil {
		b.channels = make(map[uint8][][]byte)
	}
	for _, k := range b.channels[hash] {
		if bytes.Equal(k, key) {
			return hash // already registered
		}
	}
	b.channels[hash] = append(b.channels[hash], append([]byte(nil), key...))
	return hash
}

// RemoveChannel forgets the channel with the given key. Other channels sharing
// the same hash are left intact.
func (b *BaseNode) RemoveChannel(key []byte) {
	hash := crypto.ComputeChannelHash(key)
	b.channelMu.Lock()
	defer b.channelMu.Unlock()
	keys := b.channels[hash]
	for i, k := range keys {
		if bytes.Equal(k, key) {
			b.channels[hash] = append(keys[:i], keys[i+1:]...)
			if len(b.channels[hash]) == 0 {
				delete(b.channels, hash)
			}
			return
		}
	}
}

// channelKeys returns a snapshot of the keys registered under a channel hash.
// The returned slice is a copy; the keys themselves are never mutated in place.
func (b *BaseNode) channelKeys(hash uint8) [][]byte {
	b.channelMu.RLock()
	defer b.channelMu.RUnlock()
	keys := b.channels[hash]
	if len(keys) == 0 {
		return nil
	}
	out := make([][]byte, len(keys))
	copy(out, keys)
	return out
}

// GroupSendOptions controls how SendGroupText and SendGroupData send a packet.
type GroupSendOptions struct {
	// Scope is the region scope for this packet. A zero key sends un-scoped.
	// Nil uses the router's send scope (Router.SetSendScope).
	Scope *router.TransportKey

	// AsRelay floods the packet as though this node had already relayed it
	// once (see Router.SendFloodAsRelay), for bridges injecting traffic from
	// another network.
	AsRelay bool

	// Timestamp stamps a group text. Zero uses the node clock. Group data
	// carries no timestamp.
	Timestamp uint32

	// Direct sends the packet along Path instead of flooding it, as firmware
	// does for a channel datagram with an app-supplied path. PathLen is the
	// wire path_len byte; zero reaches neighbors only. Scope and AsRelay are
	// ignored for a direct send.
	Direct  bool
	PathLen uint8
	Path    []byte
}

// SendChannelText sends a plain group text message on the channel identified by
// key. The text is sent as-is; callers that want firmware-style attribution
// should format it as "name: message". The channel need not be registered.
func (b *BaseNode) SendChannelText(key []byte, text string) error {
	return b.SendGroupText(key, text, GroupSendOptions{})
}

// SendChannelTextAsRelay sends a plain group text like SendChannelText, but
// floods it as though this node had already relayed it once (see
// Router.SendFloodAsRelay). Downstream nodes see the message as having passed
// through this repeater. Intended for bridges injecting traffic from another
// network onto a channel.
func (b *BaseNode) SendChannelTextAsRelay(key []byte, text string) error {
	return b.SendGroupText(key, text, GroupSendOptions{AsRelay: true})
}

// SendChannelData sends a binary group datagram on the channel identified by key.
// The channel need not be registered.
func (b *BaseNode) SendChannelData(key []byte, dataType uint16, data []byte) error {
	return b.SendGroupData(key, dataType, data, GroupSendOptions{})
}

// SendGroupText sends a plain group text on the channel identified by key, as
// SendChannelText does, with per-send options. The text is sent as-is.
func (b *BaseNode) SendGroupText(key []byte, text string, opts GroupSendOptions) error {
	ts := opts.Timestamp
	if ts == 0 {
		ts = b.clock.GetCurrentTime()
	}
	plaintext := crypto.BuildGrpTxtPlaintext(ts, text)
	return b.sendGroup(codec.PayloadTypeGrpTxt, key, plaintext, opts)
}

// SendGroupData sends a binary group datagram on the channel identified by key,
// as SendChannelData does, with per-send options.
func (b *BaseNode) SendGroupData(key []byte, dataType uint16, data []byte, opts GroupSendOptions) error {
	plaintext := crypto.BuildGrpDataPlaintext(dataType, data)
	return b.sendGroup(codec.PayloadTypeGrpData, key, plaintext, opts)
}

// sendGroup encrypts a group plaintext with the channel key and sends it.
func (b *BaseNode) sendGroup(payloadType uint8, key, plaintext []byte, opts GroupSendOptions) error {
	encrypted, err := crypto.EncryptGroupMessage(plaintext, key)
	if err != nil {
		return fmt.Errorf("encrypt group message: %w", err)
	}
	mac, ciphertext := codec.SplitMAC(encrypted)
	payload := codec.BuildGroupPayload(crypto.ComputeChannelHash(key), mac, ciphertext)
	pkt := codec.NewPacket(payloadType, codec.RouteTypeFlood, payload)

	switch {
	case opts.Direct:
		b.Router.SendDirectPath(pkt, opts.PathLen, opts.Path, 0)
	case opts.AsRelay && opts.Scope != nil:
		b.Router.SendFloodAsRelayWithKey(pkt, *opts.Scope)
	case opts.AsRelay:
		b.Router.SendFloodAsRelay(pkt)
	case opts.Scope != nil:
		b.Router.SendFloodWithKey(pkt, *opts.Scope)
	default:
		b.Router.SendFloodScoped(pkt)
	}
	return nil
}
