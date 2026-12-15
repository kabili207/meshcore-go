package dedupe

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"sync"
	"testing"

	"github.com/kabili207/meshcore-go/core/codec"
)

func makePacket(payloadType uint8, payload []byte) *codec.Packet {
	return &codec.Packet{
		Header:  (payloadType << codec.PHTypeShift) | codec.RouteTypeFlood,
		Payload: payload,
	}
}

func makeAckPacket(checksum uint32) *codec.Packet {
	payload := make([]byte, 4)
	binary.LittleEndian.PutUint32(payload, checksum)
	return makePacket(codec.PayloadTypeAck, payload)
}

func makeAckPacketExt(checksum uint32, attempt, rnd byte) *codec.Packet {
	return makePacket(codec.PayloadTypeAck, codec.BuildAckPayloadExt(checksum, attempt, rnd))
}

func TestHasSeen_NewPacket(t *testing.T) {
	d := New()
	pkt := makePacket(codec.PayloadTypeTxtMsg, []byte{0x01, 0x02, 0x03})

	if d.HasSeen(pkt) {
		t.Error("new packet should not be marked as seen")
	}
}

func TestHasSeen_DuplicatePacket(t *testing.T) {
	d := New()
	pkt := makePacket(codec.PayloadTypeTxtMsg, []byte{0x01, 0x02, 0x03})

	d.HasSeen(pkt) // first time
	if !d.HasSeen(pkt) {
		t.Error("duplicate packet should be marked as seen")
	}
}

func TestHasSeen_DifferentPayload(t *testing.T) {
	d := New()
	pkt1 := makePacket(codec.PayloadTypeTxtMsg, []byte{0x01, 0x02, 0x03})
	pkt2 := makePacket(codec.PayloadTypeTxtMsg, []byte{0x04, 0x05, 0x06})

	d.HasSeen(pkt1)
	if d.HasSeen(pkt2) {
		t.Error("different packet should not be marked as seen")
	}
}

func TestHasSeen_DifferentType(t *testing.T) {
	d := New()
	payload := []byte{0x01, 0x02, 0x03}
	pkt1 := makePacket(codec.PayloadTypeTxtMsg, payload)
	pkt2 := makePacket(codec.PayloadTypeGrpTxt, payload)

	d.HasSeen(pkt1)
	if d.HasSeen(pkt2) {
		t.Error("same payload but different type should not be seen")
	}
}

func TestHasSeen_AckPacket(t *testing.T) {
	d := New()
	ack := makeAckPacket(0x12345678)

	if d.HasSeen(ack) {
		t.Error("new ACK should not be marked as seen")
	}
	if !d.HasSeen(ack) {
		t.Error("duplicate ACK should be marked as seen")
	}
}

func TestHasSeen_DifferentAcks(t *testing.T) {
	d := New()
	ack1 := makeAckPacket(0x11111111)
	ack2 := makeAckPacket(0x22222222)

	d.HasSeen(ack1)
	if d.HasSeen(ack2) {
		t.Error("different ACK should not be marked as seen")
	}
}

// Since v1.16, plain text-message ACKs carry a trailing random byte so two
// ACKs for the same message (e.g. different send attempts) hash differently and
// are not falsely collapsed by the dedup table.
func TestHasSeen_ExtAcksDifferByRandomByte(t *testing.T) {
	d := New()
	ack1 := makeAckPacketExt(0x12345678, 0, 0xAA)
	ack2 := makeAckPacketExt(0x12345678, 0, 0xBB)

	if d.HasSeen(ack1) {
		t.Error("first extended ACK should not be marked as seen")
	}
	if d.HasSeen(ack2) {
		t.Error("extended ACK differing only in the random byte should not be seen")
	}
	// An identical (e.g. forwarded) copy of ack1 must still dedup.
	if !d.HasSeen(makeAckPacketExt(0x12345678, 0, 0xAA)) {
		t.Error("identical extended ACK should be deduped")
	}
}

func TestHasSeen_CircularOverwrite(t *testing.T) {
	d := NewWithCapacity(4)

	// Fill up the hash table
	for i := range 4 {
		pkt := makePacket(codec.PayloadTypeTxtMsg, []byte{byte(i)})
		d.HasSeen(pkt)
	}

	// The first entry should still be seen
	first := makePacket(codec.PayloadTypeTxtMsg, []byte{0x00})
	if !d.HasSeen(first) {
		t.Error("first entry should still be in table")
	}

	// Add more entries to overwrite the oldest
	for i := range 5 {
		pkt := makePacket(codec.PayloadTypeGrpTxt, []byte{byte(i + 10)})
		d.HasSeen(pkt)
	}

	// The original first entry should now be evicted
	freshFirst := makePacket(codec.PayloadTypeTxtMsg, []byte{0x00})
	if d.HasSeen(freshFirst) {
		t.Error("evicted entry should not be marked as seen")
	}
}

func TestClear(t *testing.T) {
	d := New()
	pkt := makePacket(codec.PayloadTypeTxtMsg, []byte{0x01})
	ack := makeAckPacket(0x12345678)

	d.HasSeen(pkt)
	d.HasSeen(ack)

	d.Clear()

	if d.HasSeen(pkt) {
		t.Error("packet should not be seen after clear")
	}
	if d.HasSeen(ack) {
		t.Error("ACK should not be seen after clear")
	}
}

func TestCalculatePacketHash_TraceIncludesPathLen(t *testing.T) {
	pkt1 := &codec.Packet{
		Header:  (codec.PayloadTypeTrace << codec.PHTypeShift) | codec.RouteTypeFlood,
		PathLen: 3,
		Payload: []byte{0x01, 0x02, 0x03},
	}
	pkt2 := &codec.Packet{
		Header:  (codec.PayloadTypeTrace << codec.PHTypeShift) | codec.RouteTypeFlood,
		PathLen: 5,
		Payload: []byte{0x01, 0x02, 0x03},
	}

	hash1 := CalculatePacketHash(pkt1)
	hash2 := CalculatePacketHash(pkt2)

	if hash1 == hash2 {
		t.Error("TRACE packets with different path_len should have different hashes")
	}
}

// Firmware hashes TRACE's path_len as its little-endian uint16_t.
func TestCalculatePacketHash_TracePathLenWidth(t *testing.T) {
	pkt := &codec.Packet{
		Header:  (codec.PayloadTypeTrace << codec.PHTypeShift) | codec.RouteTypeDirect,
		PathLen: 3,
		Payload: []byte{0x01, 0x02, 0x03},
	}
	sum := sha256.Sum256([]byte{codec.PayloadTypeTrace, 3, 0, 0x01, 0x02, 0x03})
	if got := CalculatePacketHash(pkt); !bytes.Equal(got[:], sum[:PacketHashSize]) {
		t.Errorf("hash = %x, want %x", got, sum[:PacketHashSize])
	}
}

func TestCalculatePacketHash_NonTraceIgnoresPathLen(t *testing.T) {
	pkt1 := &codec.Packet{
		Header:  (codec.PayloadTypeTxtMsg << codec.PHTypeShift) | codec.RouteTypeFlood,
		PathLen: 3,
		Payload: []byte{0x01, 0x02, 0x03},
	}
	pkt2 := &codec.Packet{
		Header:  (codec.PayloadTypeTxtMsg << codec.PHTypeShift) | codec.RouteTypeFlood,
		PathLen: 5,
		Payload: []byte{0x01, 0x02, 0x03},
	}

	hash1 := CalculatePacketHash(pkt1)
	hash2 := CalculatePacketHash(pkt2)

	if hash1 != hash2 {
		t.Error("non-TRACE packets with same payload should have same hash regardless of path_len")
	}
}

// HasSeen must be safe under concurrent access. Self-originated sends
// (SendFlood, SendTrace) mark packets seen from independent goroutines while
// the receive path also calls HasSeen. Distinct packets must never be reported
// as duplicates, and there must be no data race (run with -race). Regression
// test for observer packet loss caused by a racing dedup buffer.
func TestHasSeen_ConcurrentDistinct(t *testing.T) {
	d := New()
	const n = 500
	var wg sync.WaitGroup
	var mu sync.Mutex
	falseDup := 0
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			// Distinct payload per i produces a distinct hash.
			pkt := makePacket(codec.PayloadTypeTxtMsg, []byte{byte(i), byte(i >> 8), 0xAB, 0xCD})
			if d.HasSeen(pkt) {
				mu.Lock()
				falseDup++
				mu.Unlock()
			}
		}(i)
	}
	wg.Wait()
	if falseDup > 0 {
		t.Fatalf("%d distinct packets were falsely reported as duplicates", falseDup)
	}
}

func TestWasSeenDoesNotRecord(t *testing.T) {
	d := New()
	pkt := makePacket(codec.PayloadTypeTxtMsg, []byte{0x01, 0x02, 0x03})

	// WasSeen is a pure query: repeated calls must keep reporting false.
	for i := range 3 {
		if d.WasSeen(pkt) {
			t.Fatalf("call %d: WasSeen = true, want false (nothing recorded yet)", i)
		}
	}

	d.MarkSeen(pkt)
	if !d.WasSeen(pkt) {
		t.Error("after MarkSeen: WasSeen = false, want true")
	}
}

func TestMarkSeenGatesHasSeen(t *testing.T) {
	d := New()
	pkt := makePacket(codec.PayloadTypeTxtMsg, []byte{0xAA, 0xBB})

	// The send path marks without checking; a packet looping back must then be
	// recognized as a duplicate by the receive gate.
	d.MarkSeen(pkt)
	if !d.HasSeen(pkt) {
		t.Error("HasSeen = false after MarkSeen, want true")
	}
}

func TestWasSeenMarkSeenMatchesHasSeen(t *testing.T) {
	// A WasSeen/MarkSeen pair should behave like the combined HasSeen for a
	// caller that is externally serialized (the router holds recvMu).
	split := New()
	combined := New()

	for i := range 5 {
		pkt := makePacket(codec.PayloadTypeTxtMsg, []byte{byte(i)})
		for range 2 {
			seen := split.WasSeen(pkt)
			if !seen {
				split.MarkSeen(pkt)
			}
			if got := combined.HasSeen(pkt); got != seen {
				t.Errorf("packet %d: split = %v, combined = %v", i, seen, got)
			}
		}
	}
}
