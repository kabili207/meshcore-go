package node

import (
	"bytes"
	"testing"

	"github.com/kabili207/meshcore-go/device/event"
)

// telemetryExchange has alice request bob's telemetry and returns what alice
// receives, or nil.
func telemetryExchange(t *testing.T, policy *TelemetryPolicy, bobSeesAliceFlags uint8) []byte {
	t.Helper()
	alice, aliceCap := newTestCompanion(t)
	bob, bobCap := newTestCompanion(t)
	befriend(t, alice, bob)
	ct := bob.base.Contacts().GetByPubKey(alice.ID())
	ct.Flags = bobSeesAliceFlags
	bob.SetTelemetryPolicy(policy)

	var got []byte
	alice.OnEvent(func(evt any) {
		if e, ok := evt.(*event.TelemetryResponse); ok {
			got = e.Data
		}
	})
	if _, err := alice.SendTelemetryReq(bob.ID()); err != nil {
		t.Fatal(err)
	}
	deliver(aliceCap, bob, 0)
	deliver(bobCap, alice, 0)
	return got
}

// Firmware companion onContactRequest: base telemetry is the battery voltage
// on the self channel, and each category's mode decides who may read it.
func TestTelemetryPolicy(t *testing.T) {
	// 4.10 V. The reply is padded to the cipher block size, as firmware's is.
	voltage := []byte{1, 116, 0x01, 0x9A}

	if got := telemetryExchange(t, nil, 0); got != nil {
		t.Errorf("no policy: got %x, want no reply", got)
	}
	allowAll := &TelemetryPolicy{Base: TelemetryAllowAll, BatteryMilliVolts: 4100}
	if got := telemetryExchange(t, allowAll, 0); !bytes.HasPrefix(got, voltage) {
		t.Errorf("allow all: got %x, want %x", got, voltage)
	}
	byFlags := &TelemetryPolicy{Base: TelemetryAllowFlags, BatteryMilliVolts: 4100}
	if got := telemetryExchange(t, byFlags, 0); got != nil {
		t.Errorf("flags without permission: got %x, want no reply", got)
	}
	// Bit 1 of the contact flags is TELEM_PERM_BASE shifted past the favorite bit.
	if got := telemetryExchange(t, byFlags, 0x02); !bytes.HasPrefix(got, voltage) {
		t.Errorf("flags with permission: got %x, want %x", got, voltage)
	}
	if got := telemetryExchange(t, &TelemetryPolicy{BatteryMilliVolts: 4100}, 0x02); got != nil {
		t.Errorf("deny: got %x, want no reply", got)
	}
}
