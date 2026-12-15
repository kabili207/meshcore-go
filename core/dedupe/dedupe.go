// Package dedupe provides packet deduplication for MeshCore networks.
//
// It tracks recently seen packets using a circular buffer, matching the
// firmware's SimpleMeshTables implementation. Every packet, including ACKs, is
// identified by an 8-byte SHA256 hash of its payload type and payload content.
//
// Since firmware v1.16 ACKs are deduplicated through this same hash table rather
// than a separate checksum table. Plain text-message ACKs carry a trailing
// random byte (see codec.BuildAckPayloadExt) so distinct ACKs hash differently
// and are not falsely collapsed.
package dedupe

import (
	"bytes"
	"crypto/sha256"
	"sync"

	"github.com/kabili207/meshcore-go/core/codec"
)

const (
	// DefaultMaxPacketHashes is the default capacity for the packet hash table.
	DefaultMaxPacketHashes = 160
	// PacketHashSize is the truncated SHA256 hash size for packet deduplication.
	PacketHashSize = 8
)

// PacketDeduplicator tracks recently seen packets to prevent processing duplicates.
//
// HasSeen and Clear are safe for concurrent use: the router's receive path is
// normally serialized, but self-originated sends (SendFlood, SendTrace, ...)
// mark packets seen from independent goroutines (advert scheduler, sync loop,
// ACK retries), so the buffer must be guarded.
type PacketDeduplicator struct {
	mu        sync.Mutex
	hashes    []byte // circular buffer of PacketHashSize-byte hashes
	maxHashes int
	nextHash  int
}

// New creates a new PacketDeduplicator with the default buffer size.
func New() *PacketDeduplicator {
	return NewWithCapacity(DefaultMaxPacketHashes)
}

// NewWithCapacity creates a new PacketDeduplicator with the specified hash table size.
func NewWithCapacity(maxHashes int) *PacketDeduplicator {
	return &PacketDeduplicator{
		hashes:    make([]byte, maxHashes*PacketHashSize),
		maxHashes: maxHashes,
	}
}

// WasSeen reports whether a packet has been seen before, without recording it.
// Pair it with MarkSeen to gate forwarding; use HasSeen when the check and the
// record must be a single atomic step.
//
// All packets, including ACKs, are tracked by a truncated SHA256 hash of their
// content.
func (d *PacketDeduplicator) WasSeen(packet *codec.Packet) bool {
	hash := CalculatePacketHash(packet)

	d.mu.Lock()
	defer d.mu.Unlock()

	return d.wasSeenLocked(hash)
}

// MarkSeen records a packet as seen. Marking a packet that is already recorded
// stores a second copy of the hash, matching firmware's markSeen.
func (d *PacketDeduplicator) MarkSeen(packet *codec.Packet) {
	hash := CalculatePacketHash(packet)

	d.mu.Lock()
	defer d.mu.Unlock()

	d.markSeenLocked(hash)
}

// Forget clears the first record of packet, so it is handled again when next
// received, as firmware's MeshTables::clear does.
func (d *PacketDeduplicator) Forget(packet *codec.Packet) {
	hash := CalculatePacketHash(packet)

	d.mu.Lock()
	defer d.mu.Unlock()

	for i := range d.maxHashes {
		entry := d.hashes[i*PacketHashSize : (i+1)*PacketHashSize]
		if bytes.Equal(entry, hash[:]) {
			clear(entry)
			return
		}
	}
}

// HasSeen checks if a packet has been seen before. If not, it records the
// packet and returns false. If it has been seen, it returns true.
//
// The check and the record happen under a single lock acquisition, so callers
// that are not otherwise serialized should prefer this over a WasSeen/MarkSeen
// pair.
func (d *PacketDeduplicator) HasSeen(packet *codec.Packet) bool {
	hash := CalculatePacketHash(packet)

	d.mu.Lock()
	defer d.mu.Unlock()

	if d.wasSeenLocked(hash) {
		return true
	}
	d.markSeenLocked(hash)
	return false
}

func (d *PacketDeduplicator) wasSeenLocked(hash [PacketHashSize]byte) bool {
	for i := range d.maxHashes {
		offset := i * PacketHashSize
		if sliceEqual(hash[:], d.hashes[offset:offset+PacketHashSize]) {
			return true
		}
	}
	return false
}

func (d *PacketDeduplicator) markSeenLocked(hash [PacketHashSize]byte) {
	offset := d.nextHash * PacketHashSize
	copy(d.hashes[offset:offset+PacketHashSize], hash[:])
	d.nextHash = (d.nextHash + 1) % d.maxHashes
}

// Clear resets the deduplicator, forgetting all previously seen packets.
func (d *PacketDeduplicator) Clear() {
	d.mu.Lock()
	defer d.mu.Unlock()
	clear(d.hashes)
	d.nextHash = 0
}

// CalculatePacketHash computes the 8-byte deduplication hash for a packet.
// The hash is SHA256(payloadType, [pathLen for TRACE], payload) truncated to 8 bytes.
func CalculatePacketHash(packet *codec.Packet) [PacketHashSize]byte {
	h := sha256.New()
	t := packet.PayloadType()
	h.Write([]byte{t})
	if t == codec.PayloadTypeTrace {
		h.Write([]byte{packet.PathLen, 0}) // firmware hashes its uint16_t path_len
	}
	h.Write(packet.Payload)
	sum := h.Sum(nil)
	var result [PacketHashSize]byte
	copy(result[:], sum[:PacketHashSize])
	return result
}

func sliceEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
