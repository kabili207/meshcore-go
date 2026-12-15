package node

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"time"

	"github.com/kabili207/meshcore-go/core/codec"
	"github.com/kabili207/meshcore-go/device/acl"
	"github.com/kabili207/meshcore-go/device/event"
	"github.com/kabili207/meshcore-go/device/router"
	"github.com/kabili207/meshcore-go/device/telemetry"
)

const (
	// telemReadInterval is how often subscribers are checked for a push
	// (firmware SENSOR_READ_INTERVAL_SECS).
	telemReadInterval = 60 * time.Second

	// telemSubscribeMaxSecs caps a subscription's lifetime (firmware
	// TELEM_SUBSCRIBE_MAX_SECS for the repeater).
	telemSubscribeMaxSecs = 3600

	// subscribeHeaderSize is push_tag(4) + timeout_secs(2) + reserved(1) +
	// min_deltas_len(1), ahead of the min-deltas list.
	subscribeHeaderSize = 8
)

// telemSub is a client's telemetry push subscription, firmware's
// ClientInfo.extra.sensor.
type telemSub struct {
	// client is the ACL entry that subscribed. Firmware keeps the subscription
	// in the ACL slot, so a new entry for the same key (after eviction or
	// removal) starts unsubscribed.
	client    *acl.Client
	pushTag   uint32
	expiry    uint32 // our clock
	regionID  uint16
	minDeltas []byte
	prevTelem []byte
}

// handleSubscribe answers REQ_TYPE_SUBSCRIBE. The push scope is the region the
// request arrived in, else the default region; with neither, or a bad min-deltas
// length, the reply carries a zero timeout.
func (n *RepeaterNode) handleSubscribe(evt *event.RequestReceived, client *acl.Client) bool {
	data := evt.RequestData
	if n.cfg.Telemetry == nil || !client.CanRead() || len(data) < subscribeHeaderSize {
		return false
	}

	resp := make([]byte, 8, 8+32)
	binary.LittleEndian.PutUint32(resp[0:4], evt.Tag)

	timeout := binary.LittleEndian.Uint16(data[4:6])
	deltasLen := int(data[7])
	region := n.subscribeRegion(evt.RegionID)
	if region != nil && deltasLen >= 3 && deltasLen <= telemetry.MaxMinDeltasLen &&
		len(data) >= subscribeHeaderSize+deltasLen {
		timeout = min(timeout, telemSubscribeMaxSecs)
		n.subs[evt.From] = &telemSub{
			client:    client,
			pushTag:   binary.LittleEndian.Uint32(data[0:4]),
			expiry:    n.base.Clock().GetCurrentTime() + uint32(timeout),
			regionID:  region.ID,
			minDeltas: append([]byte(nil), data[subscribeHeaderSize:subscribeHeaderSize+deltasLen]...),
			prevTelem: make([]byte, deltasLen),
		}
		binary.LittleEndian.PutUint16(resp[4:6], timeout)
		resp = append(resp, region.Name...)
	}

	if err := n.base.SendReply(evt.Reply, evt.From, codec.PayloadTypeResponse, resp); err != nil {
		n.log.Warn("failed to send subscribe response", "error", err)
	}
	return true
}

// subscribeRegion returns the request's region, or the default region when it
// arrived in none.
func (n *RepeaterNode) subscribeRegion(requestRegionID uint16) *router.RegionEntry {
	rm := n.base.Router.RegionMap()
	if rm == nil {
		return nil
	}
	if requestRegionID != 0 {
		return rm.FindByID(requestRegionID)
	}
	return rm.DefaultRegion()
}

// handleUnsubscribe answers REQ_TYPE_UNSUBSCRIBE: [tag][8 zero bytes][2 random
// bytes], the random bytes keeping the packet hash unique.
func (n *RepeaterNode) handleUnsubscribe(evt *event.RequestReceived, client *acl.Client) bool {
	if n.cfg.Telemetry == nil || !client.CanRead() {
		return false
	}
	delete(n.subs, evt.From)

	resp := make([]byte, 14)
	binary.LittleEndian.PutUint32(resp[0:4], evt.Tag)
	_, _ = rand.Read(resp[12:14])
	if err := n.base.SendReply(evt.Reply, evt.From, codec.PayloadTypeResponse, resp); err != nil {
		n.log.Warn("failed to send unsubscribe response", "error", err)
	}
	return true
}

// telemetryLoop checks subscribers every telemReadInterval until ctx ends.
func (n *RepeaterNode) telemetryLoop(ctx context.Context) {
	t := time.NewTicker(telemReadInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			n.base.Router.WithReceiveLock(n.pushTelemetry)
		}
	}
}

// pushTelemetry reads telemetry and sends it to each live subscriber whose
// watched readings moved past their min deltas: an unsolicited RESPONSE of
// [push_tag][timestamp][LPP telemetry], direct when a path is known, otherwise
// flooded in the subscription's region. It must run where packet handlers
// can't, as telemetryLoop arranges.
func (n *RepeaterNode) pushTelemetry() {
	if len(n.subs) == 0 {
		return
	}
	telem := telemetry.Encode(n.cfg.Telemetry, nil, codec.PermACLAdmin)
	rm := n.base.Router.RegionMap()
	now := n.base.Clock().GetCurrentTime()

	for id, s := range n.subs {
		c := n.acl.GetClient(id)
		if c != s.client || now > s.expiry {
			delete(n.subs, id)
			continue
		}
		if c.Permissions == 0 || rm == nil {
			continue
		}
		region := rm.FindByID(s.regionID)
		if region == nil || !telemetry.Changed(telem, s.minDeltas, s.prevTelem) {
			continue
		}
		keys := rm.TransportKeysFor(region)
		if len(keys) == 0 {
			continue
		}

		payload := make([]byte, 8, 8+len(telem))
		binary.LittleEndian.PutUint32(payload[0:4], s.pushTag)
		binary.LittleEndian.PutUint32(payload[4:8], n.base.Clock().GetCurrentTimeUnique())
		payload = append(payload, telem...)
		if err := n.base.sendToContact(id, codec.PayloadTypeResponse, payload, &keys[0]); err != nil {
			n.log.Warn("failed to push telemetry", "peer", id.String(), "error", err)
		}
	}
}
