package node

import (
	"testing"
	"time"

	"github.com/kabili207/meshcore-go/core/codec"
)

func ms(n uint32) time.Duration { return time.Duration(n) * time.Millisecond }

func TestRequestResult_Flood(t *testing.T) {
	comp, compCap := newTestCompanion(t)
	_, peerID := addPeer(t, comp)

	res, err := comp.SendStatusReqResult(peerID)
	if err != nil {
		t.Fatal(err)
	}
	pkt := lastSent(compCap, codec.PayloadTypeReq)
	at := uint32(comp.base.Router.Radio().Airtime(2 + len(pkt.Payload)).Milliseconds())
	if !res.Flood {
		t.Error("expected a flood send")
	}
	if want := ms(500 + 16*at); res.EstTimeout != want {
		t.Errorf("EstTimeout = %v, want %v", res.EstTimeout, want)
	}
}

func TestRequestResult_Direct(t *testing.T) {
	comp, compCap := newTestCompanion(t)
	_, peerID := addPeer(t, comp)
	ct := comp.base.Contacts().GetByPubKey(peerID)
	// Two hops of 2-byte hashes: the hash-size bits must not count as hops.
	ct.OutPathLen = 0x42
	ct.OutPath = []byte{1, 2, 3, 4}
	if err := comp.base.Contacts().UpdateContact(ct); err != nil {
		t.Fatal(err)
	}

	res, err := comp.SendBinaryReqResult(peerID, []byte{codec.ReqTypeGetNeighbors})
	if err != nil {
		t.Fatal(err)
	}
	pkt := lastSent(compCap, codec.PayloadTypeReq)
	at := uint32(comp.base.Router.Radio().Airtime(2 + len(pkt.Payload)).Milliseconds())
	if res.Flood {
		t.Error("expected a direct send")
	}
	if want := ms(500 + (at*6+250)*3); res.EstTimeout != want {
		t.Errorf("EstTimeout = %v, want %v", res.EstTimeout, want)
	}
}

func TestRequestResult_Login(t *testing.T) {
	comp, compCap := newTestCompanion(t)
	_, peerID := addPeer(t, comp)

	res, err := comp.SendLoginResult(peerID, "pw")
	if err != nil {
		t.Fatal(err)
	}
	pkt := lastSent(compCap, codec.PayloadTypeAnonReq)
	at := uint32(comp.base.Router.Radio().Airtime(2 + len(pkt.Payload)).Milliseconds())
	if !res.Flood || res.EstTimeout != ms(500+16*at) {
		t.Errorf("got flood=%v est=%v, want flood est %v", res.Flood, res.EstTimeout, ms(500+16*at))
	}
}

func TestRequestResult_Trace(t *testing.T) {
	comp, compCap := newTestCompanion(t)

	// Four bytes of 2-byte hashes (flags&3 == 1) is two hops.
	res, err := comp.SendTraceResult(0xCAFEBABE, 0, 0x01, []byte{1, 2, 3, 4})
	if err != nil {
		t.Fatal(err)
	}
	pkt := lastSent(compCap, codec.PayloadTypeTrace)
	at := uint32(comp.base.Router.Radio().Airtime(2 + len(pkt.Payload)).Milliseconds())
	if res.Flood || res.Tag != 0xCAFEBABE {
		t.Errorf("got flood=%v tag=%08x", res.Flood, res.Tag)
	}
	if want := ms(500 + (at*6+250)*3); res.EstTimeout != want {
		t.Errorf("EstTimeout = %v, want %v", res.EstTimeout, want)
	}
}
