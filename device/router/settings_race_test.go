package router

import (
	"encoding/binary"
	"sync"
	"testing"

	"github.com/kabili207/meshcore-go/core/codec"
	"github.com/kabili207/meshcore-go/transport"
)

// The repeater CLI changes router settings while packets are being sent and
// relayed, so every setter must be safe to call concurrently (run with -race).
func TestSettingsConcurrentChange(t *testing.T) {
	r := New(Config{SelfID: selfID(0xAA), ForwardPackets: true})
	r.AddTransport(newMockTransport(), transport.PacketSourceMQTT)

	const n = 200
	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		for i := range n {
			r.SetPathHashMode(uint8(i % 3))
			r.SetLoopDetect(i % 4)
			r.SetTxDelayFactor(0)
			r.SetDirectTxDelayFactor(0)
			r.SetRadio(RadioParams{BandwidthKHz: 62.5, SpreadingFactor: uint8(7 + i%5), CodingRate: 5})
			r.SetExtraAckTransmits(i % 2)
			r.SetMaxFloodHops(64 - i%8)
			r.SetMaxUnscopedFloodHops(64 - i%8)
			r.SetMaxAdvertFloodHops(8)
			r.SetForwardPackets(i%5 != 0)
			if i%2 == 0 {
				r.SetRegionMap(NewRegionMap(nil))
			} else {
				r.SetRegionMap(nil)
			}
		}
	}()
	go func() {
		defer wg.Done()
		for i := range n {
			payload := make([]byte, 8)
			binary.LittleEndian.PutUint32(payload, uint32(i))
			r.HandlePacket(makeFloodPacket(codec.PayloadTypeTxtMsg, payload), transport.PacketSourceMQTT)

			ack := make([]byte, codec.AckSize)
			binary.LittleEndian.PutUint32(ack, uint32(i))
			r.HandlePacket(makeDirectPacket(codec.PayloadTypeAck, []byte{0xAA, 0x11}, ack), transport.PacketSourceMQTT)
		}
	}()
	go func() {
		defer wg.Done()
		for i := range n {
			payload := make([]byte, 8)
			binary.LittleEndian.PutUint32(payload, uint32(n+i))
			r.SendFlood(makeFloodPacket(codec.PayloadTypeTxtMsg, payload))
			r.SendFloodScoped(makeFloodPacket(codec.PayloadTypeTxtMsg, append(payload, 1)))
			r.SendFloodAsRelay(makeFloodPacket(codec.PayloadTypeTxtMsg, append(payload, 2)))
			_ = r.RetransmitDelay(makeFloodPacket(codec.PayloadTypeTxtMsg, payload))
			_ = r.GetPathHashMode()
			_ = r.RegionMap()
		}
	}()
	wg.Wait()
}
