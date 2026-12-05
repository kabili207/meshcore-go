package node

import (
	"encoding/binary"

	cayennelpp "github.com/TheThingsNetwork/go-cayenne-lib"

	"github.com/kabili207/meshcore-go/core/codec"
	"github.com/kabili207/meshcore-go/device/event"
	"github.com/kabili207/meshcore-go/device/telemetry"
)

// Telemetry modes for each category of a TelemetryPolicy (firmware
// TELEM_MODE_*).
const (
	TelemetryDeny       uint8 = 0 // never share
	TelemetryAllowFlags uint8 = 1 // share with contacts whose flags allow it
	TelemetryAllowAll   uint8 = 2 // share with every contact
)

// TelemetryPolicy decides what a companion shares when a contact requests its
// telemetry, as firmware's companion onContactRequest does. Nothing is sent
// unless the requester may read base telemetry.
type TelemetryPolicy struct {
	// Base, Location and Environment are the modes for each category. With
	// TelemetryAllowFlags, a contact's permission bits (Flags >> 1, firmware
	// TELEM_PERM_*) decide.
	Base, Location, Environment uint8

	// BatteryMilliVolts is reported on telemetry.ChannelSelf.
	BatteryMilliVolts uint16

	// Sensors, if set, adds readings allowed by the permission mask it gets.
	Sensors telemetry.Provider
}

func (p *TelemetryPolicy) permissions(contactFlags uint8) uint8 {
	cp := contactFlags >> 1
	var perms uint8
	for _, c := range []struct{ mode, bit uint8 }{
		{p.Base, telemetry.PermBase},
		{p.Location, telemetry.PermLocation},
		{p.Environment, telemetry.PermEnvironment},
	} {
		switch c.mode {
		case TelemetryAllowAll:
			perms |= c.bit
		case TelemetryAllowFlags:
			perms |= cp & c.bit
		}
	}
	return perms
}

// SetTelemetryPolicy sets how the node answers telemetry requests from its
// contacts. Nil, the default, leaves them unanswered.
func (n *CompanionNode) SetTelemetryPolicy(p *TelemetryPolicy) {
	if p != nil {
		cp := *p
		p = &cp
	}
	n.telemetry.Store(p)
}

// answerTelemetryRequest replies to a contact's REQ_TYPE_GET_TELEMETRY. The
// first request byte is an inverse mask the requester applies to what it may
// read.
func (n *CompanionNode) answerTelemetryRequest(e *event.RequestReceived) {
	if e.RequestType != codec.ReqTypeGetTelemetry {
		return
	}
	p := n.telemetry.Load()
	ct := n.base.Contacts().GetByPubKey(e.From)
	if p == nil || ct == nil {
		return
	}
	perms := p.permissions(ct.Flags)
	if len(e.RequestData) > 0 {
		perms &= ^e.RequestData[0]
	}
	if perms&telemetry.PermBase == 0 {
		return
	}

	resp := binary.LittleEndian.AppendUint32(nil, e.Tag)
	resp = telemetry.AppendVoltage(resp, telemetry.ChannelSelf, p.BatteryMilliVolts)
	if p.Sensors != nil {
		enc := cayennelpp.NewEncoder()
		p.Sensors.QuerySensors(perms, enc)
		resp = append(resp, enc.Bytes()...)
	}
	if err := n.base.SendReply(e.Reply, e.From, codec.PayloadTypeResponse, resp); err != nil {
		n.log.Warn("failed to send telemetry", "error", err)
	}
}
