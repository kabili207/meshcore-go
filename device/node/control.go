package node

import (
	"bytes"
	"crypto/ed25519"
	"errors"

	"github.com/kabili207/meshcore-go/core/codec"
)

// ErrBadControlData is returned by SendControlData for an empty payload, one
// whose first byte lacks the 0x80 flag that marks app control data, or one
// too large for a packet.
var ErrBadControlData = errors.New("control data must be 1-184 bytes with the 0x80 flag in its first byte")

// SendControlData sends a zero-hop CONTROL packet carrying data, as firmware's
// companion does for CMD_SEND_CONTROL_DATA. Neighbors that get it pass it to
// their app; it is never relayed.
func (b *BaseNode) SendControlData(data []byte) error {
	if len(data) == 0 || data[0]&0x80 == 0 || len(data) > codec.MaxPacketPayload {
		return ErrBadControlData
	}
	pkt := codec.NewPacket(codec.PayloadTypeControl, codec.RouteTypeDirect, bytes.Clone(data))
	b.Router.SendZeroHop(pkt)
	return nil
}

// ErrBadRawData is returned by SendRawData for a payload shorter than the
// 4 bytes firmware requires, or too large for a packet.
var ErrBadRawData = errors.New("raw data must be 4-184 bytes")

// SendRawData sends data as a RAW_CUSTOM packet along a direct path, as
// firmware's companion does for CMD_SEND_RAW_DATA. pathLen is the wire
// path_len byte; zero sends to neighbors only.
func (b *BaseNode) SendRawData(pathLen uint8, path []byte, data []byte) error {
	if len(data) < 4 || len(data) > codec.MaxPacketPayload {
		return ErrBadRawData
	}
	pkt := codec.NewPacket(codec.PayloadTypeRawCustom, codec.RouteTypeDirect, bytes.Clone(data))
	b.Router.SendDirectPath(pkt, pathLen, path, 0)
	return nil
}

// Sign signs data with the node's identity key, as firmware's companion does
// for CMD_SIGN_FINISH.
func (b *BaseNode) Sign(data []byte) []byte {
	return ed25519.Sign(b.privateKey, data)
}

// ErrNotAdvert is returned by ShareAdvert for bytes that aren't an advert
// packet.
var ErrNotAdvert = errors.New("not an advert packet")

// ShareAdvert resends a saved advert packet (as nodedir.Node.Advert holds it)
// to neighbors only, as firmware's companion does for CMD_SHARE_CONTACT.
func (b *BaseNode) ShareAdvert(raw []byte) error {
	pkt := &codec.Packet{}
	if err := pkt.ReadFrom(raw); err != nil || pkt.PayloadType() != codec.PayloadTypeAdvert {
		return ErrNotAdvert
	}
	b.Router.SendZeroHopWithCodes(pkt, [2]uint16{}) // {0, 0}: firmware's "send this nowhere"
	return nil
}

// ImportAdvert feeds a saved advert packet back in as if it had been received
// flooded, as firmware's importContact does for CMD_IMPORT_CONTACT. The usual
// advert handling then applies: auto-add rules, events and saved paths.
func (b *BaseNode) ImportAdvert(raw []byte) error {
	pkt := &codec.Packet{}
	if err := pkt.ReadFrom(raw); err != nil || pkt.PayloadType() != codec.PayloadTypeAdvert {
		return ErrNotAdvert
	}
	pkt.Header |= codec.RouteTypeFlood // firmware ORs the flag in, as here
	b.Router.Loopback(pkt)
	return nil
}
