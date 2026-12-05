package node

import (
	"bytes"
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
