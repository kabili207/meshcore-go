package companion

import (
	"bytes"
	"context"
	"encoding/binary"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kabili207/meshcore-go/core"
	"github.com/kabili207/meshcore-go/core/clock"
	"github.com/kabili207/meshcore-go/core/codec"
	"github.com/kabili207/meshcore-go/core/codec/serial"
	"github.com/kabili207/meshcore-go/device/contact"
	"github.com/kabili207/meshcore-go/device/event"
)

func sendTxtPayload(txtType, attempt uint8, ts uint32, prefix []byte, text string) []byte {
	p := []byte{serial.CmdSendTxtMsg, txtType, attempt}
	p = binary.LittleEndian.AppendUint32(p, ts)
	p = append(p, prefix[:6]...)
	return append(p, text...)
}

// SENT carries the real ACK hash and timeout, and SEND_CONFIRMED echoes the
// hash (firmware MyMesh CMD_SEND_TXT_MSG and onAckRecv).
func TestSendMessageReportsRealAck(t *testing.T) {
	var id core.MeshCoreID
	id[0] = 0x21
	c := &contact.ContactInfo{ID: id, Name: "Bob", OutPathLen: 0xFF}

	var got MessageRequest
	node := &fakeNode{clk: clock.New(), contacts: &stubStore{list: []*contact.ContactInfo{c}}}
	s := NewServer(Config{
		Node: node,
		SendDM: func(context.Context, core.MeshCoreID, string, uint8, uint8, func()) (bool, error) {
			t.Error("SendDM called although SendMessage is set")
			return false, nil
		},
		SendMessage: func(_ context.Context, to core.MeshCoreID, req MessageRequest) (MessageResult, error) {
			got = req
			return MessageResult{ExpectedACK: 0xDEADBEEF, Flood: true, EstTimeout: 5432 * time.Millisecond}, nil
		},
	})

	var out bytes.Buffer
	sess := &session{srv: s, w: &out, ctx: context.Background()}
	s.addSession(sess)
	if err := s.sendTextMsg(sess, sendTxtPayload(0, 2, 1700000000, id[:], "hello")); err != nil {
		t.Fatal(err)
	}
	if got.Text != "hello" || got.Attempt != 2 || got.Timestamp != 1700000000 || got.TxtType != 0 {
		t.Errorf("SendMessage got %+v", got)
	}
	got.OnACK()

	frames := decodeFrames(&out)
	if len(frames) != 2 {
		t.Fatalf("got %d frames, want SENT + SEND_CONFIRMED", len(frames))
	}
	sent := frames[0]
	if sent[0] != serial.RespCodeSent || sent[1] != serial.SentTypeFlood ||
		binary.LittleEndian.Uint32(sent[2:6]) != 0xDEADBEEF || binary.LittleEndian.Uint32(sent[6:10]) != 5432 {
		t.Errorf("SENT = %x", sent)
	}
	if frames[1][0] != serial.PushCodeSendConfirmed || binary.LittleEndian.Uint32(frames[1][1:5]) != 0xDEADBEEF {
		t.Errorf("SEND_CONFIRMED = %x", frames[1])
	}
}

// An ACK that resolves while SendMessage is still returning must still be
// confirmed with the right hash.
func TestSendMessageAckBeforeReturn(t *testing.T) {
	var id core.MeshCoreID
	id[0] = 0x22
	c := &contact.ContactInfo{ID: id, OutPathLen: 0xFF}
	node := &fakeNode{clk: clock.New(), contacts: &stubStore{list: []*contact.ContactInfo{c}}}
	acked := make(chan struct{})
	s := NewServer(Config{
		Node: node,
		SendMessage: func(_ context.Context, _ core.MeshCoreID, req MessageRequest) (MessageResult, error) {
			go func() { req.OnACK(); close(acked) }()
			return MessageResult{ExpectedACK: 7}, nil
		},
	})
	var out bytes.Buffer
	sess := &session{srv: s, w: &out, ctx: context.Background()}
	s.addSession(sess)
	if err := s.sendTextMsg(sess, sendTxtPayload(0, 0, 1, id[:], "x")); err != nil {
		t.Fatal(err)
	}
	<-acked
	frames := decodeFrames(&out)
	if len(frames) != 2 || binary.LittleEndian.Uint32(frames[1][1:5]) != 7 {
		t.Errorf("frames = %x", frames)
	}
}

func TestSendChannelMessagePassesNameAndTimestamp(t *testing.T) {
	var gotName, gotText string
	var gotTS uint32
	node := &fakeNode{clk: clock.New(), contacts: &stubStore{}}
	s := NewServer(Config{
		Node:     node,
		Identity: Identity{Name: "meshy"},
		SendChannelMessage: func(_ context.Context, _ []byte, name, text string, ts uint32) error {
			gotName, gotText, gotTS = name, text, ts
			return nil
		},
	})
	resp := collectResponses(t, s, cmd(serial.CmdSendChannelTxtMsg, 0, 0, 0x10, 0x20, 0, 0, 'h', 'i'))
	if resp[0][0] != serial.RespCodeOK {
		t.Fatalf("resp = %x", resp[0])
	}
	if gotName != "meshy" || gotText != "hi" || gotTS != 0x2010 {
		t.Errorf("got name=%q text=%q ts=%#x", gotName, gotText, gotTS)
	}
}

// Through SendChannel the prefixed text is cut to MaxTextLen.
func TestSendChannelFallbackTruncates(t *testing.T) {
	var gotText string
	node := &fakeNode{clk: clock.New(), contacts: &stubStore{}}
	s := NewServer(Config{
		Node:     node,
		Identity: Identity{Name: "meshy"},
		SendChannel: func(_ context.Context, _ []byte, text string) error {
			gotText = text
			return nil
		},
	})
	long := strings.Repeat("a", codec.MaxTextLen)
	collectResponses(t, s, cmd(append([]byte{serial.CmdSendChannelTxtMsg, 0, 0, 0, 0, 0, 0}, long...)...))
	if len(gotText) != codec.MaxTextLen || !strings.HasPrefix(gotText, "meshy: aaa") {
		t.Errorf("sent %d bytes: %q", len(gotText), gotText)
	}
}

func newSettingsServer() (*Server, *[]Settings) {
	var applied []Settings
	node := &fakeNode{clk: clock.New(), contacts: &stubStore{}}
	s := NewServer(Config{
		Node:          node,
		ApplySettings: func(st Settings) { applied = append(applied, st) },
	})
	return s, &applied
}

// Firmware MyMesh CMD_SET_PATH_HASH_MODE: [cmd][0][mode], mode < 3, reported
// as the last DEVICE_INFO byte.
func TestSetPathHashMode(t *testing.T) {
	s, applied := newSettingsServer()
	if len(*applied) != 1 {
		t.Fatalf("ApplySettings called %d times in NewServer, want 1", len(*applied))
	}

	resp := collectResponses(t, s, bytes.Join([][]byte{
		cmd(serial.CmdSetPathHashMode, 0, 3),
		cmd(serial.CmdSetPathHashMode, 0, 2),
		cmd(serial.CmdDeviceQuery, 3),
	}, nil))
	if resp[0][0] != serial.RespCodeErr || resp[0][1] != serial.ErrCodeIllegalArg {
		t.Errorf("mode 3: %x, want ILLEGAL_ARG", resp[0])
	}
	if resp[1][0] != serial.RespCodeOK {
		t.Errorf("mode 2: %x, want OK", resp[1])
	}
	if di := resp[2]; di[len(di)-1] != 2 {
		t.Errorf("DEVICE_INFO path hash mode = %d, want 2", di[len(di)-1])
	}
	if last := (*applied)[len(*applied)-1]; last.PathHashMode != 2 {
		t.Errorf("applied PathHashMode = %d, want 2", last.PathHashMode)
	}
}

// Firmware MyMesh CMD_SET_OTHER_PARAMS stores bytes 1-4, each after the first
// optional, and reports them in SELF_INFO bytes 44-47.
func TestSetOtherParams(t *testing.T) {
	s, applied := newSettingsServer()
	resp := collectResponses(t, s, bytes.Join([][]byte{
		cmd(serial.CmdSetOtherParams, 1, 0xFF, 1, 2),
		cmd(append([]byte{serial.CmdAppStart, 0, 0, 0, 0, 0, 0, 0}, "app"...)...),
		cmd(serial.CmdSetOtherParams, 0),
		cmd(append([]byte{serial.CmdAppStart, 0, 0, 0, 0, 0, 0, 0}, "app"...)...),
	}, nil))
	if resp[0][0] != serial.RespCodeOK || resp[2][0] != serial.RespCodeOK {
		t.Fatalf("SET_OTHER_PARAMS replies %x, %x", resp[0], resp[2])
	}
	if got := resp[1][44:48]; !bytes.Equal(got, []byte{2, 1, 0x3F, 1}) {
		t.Errorf("SELF_INFO prefs = %x, want 02 01 3f 01", got)
	}
	// A 2-byte frame changes only manual-add.
	if got := resp[3][44:48]; !bytes.Equal(got, []byte{2, 1, 0x3F, 0}) {
		t.Errorf("SELF_INFO prefs = %x, want 02 01 3f 00", got)
	}
	if last := (*applied)[len(*applied)-1]; last.MultiAcks != 2 || last.ManualAddContacts != 0 {
		t.Errorf("applied %+v", last)
	}
}

func TestSettingsAutoAddPolicy(t *testing.T) {
	st := Settings{ManualAddContacts: 1, AutoaddConfig: 0x01 | 0x04 | 0x10, AutoaddMaxHops: 3}
	p := st.AutoAddPolicy()
	if !p.Manual || !p.OverwriteWhenFull || p.MaxHops != 3 ||
		!slices.Equal(p.Types, []uint8{codec.NodeTypeRepeater, codec.NodeTypeSensor}) {
		t.Errorf("policy = %+v", p)
	}
	if p := (Settings{}).AutoAddPolicy(); p.Manual || p.OverwriteWhenFull || p.MaxHops != 0 || len(p.Types) != 0 {
		t.Errorf("zero settings policy = %+v", p)
	}
}

func TestAutoaddConfigApplied(t *testing.T) {
	s, applied := newSettingsServer()
	collectResponses(t, s, cmd(serial.CmdSetAutoaddConfig, 0x03, 4))
	if last := (*applied)[len(*applied)-1]; last.AutoaddConfig != 3 || last.AutoaddMaxHops != 4 {
		t.Errorf("applied %+v", last)
	}
}

func TestPathUpdatedAndContactsFullPushed(t *testing.T) {
	s, _ := newTestServer()
	var out bytes.Buffer
	sess := &session{srv: s, w: &out, ctx: context.Background()}
	s.addSession(sess)
	defer s.removeSession(sess)

	var id core.MeshCoreID
	id[0] = 0x99
	s.handleEvent(&event.ContactPathUpdated{Contact: &contact.ContactInfo{ID: id}})
	s.handleEvent(&event.ContactsFull{})

	frames := decodeFrames(&out)
	if len(frames) != 2 {
		t.Fatalf("got %d frames, want 2", len(frames))
	}
	if frames[0][0] != serial.PushCodePathUpdated || !bytes.Equal(frames[0][1:33], id[:]) {
		t.Errorf("PATH_UPDATED = %x", frames[0])
	}
	if frames[1][0] != serial.PushCodeContactsFull {
		t.Errorf("CONTACTS_FULL = %x", frames[1])
	}
}

// An app that reconnects before the ACK arrives still gets SEND_CONFIRMED.
func TestSendConfirmedReachesReconnectedApp(t *testing.T) {
	var id core.MeshCoreID
	id[0] = 0x23
	c := &contact.ContactInfo{ID: id, OutPathLen: 0xFF}
	node := &fakeNode{clk: clock.New(), contacts: &stubStore{list: []*contact.ContactInfo{c}}}
	var onACK func()
	s := NewServer(Config{
		Node: node,
		SendMessage: func(_ context.Context, _ core.MeshCoreID, req MessageRequest) (MessageResult, error) {
			onACK = req.OnACK
			return MessageResult{ExpectedACK: 0x55}, nil
		},
	})

	var first, second bytes.Buffer
	old := &session{srv: s, w: &first, ctx: context.Background()}
	s.addSession(old)
	if err := s.sendTextMsg(old, sendTxtPayload(0, 0, 1, id[:], "x")); err != nil {
		t.Fatal(err)
	}
	s.removeSession(old)
	s.addSession(&session{srv: s, w: &second, ctx: context.Background()})

	onACK()
	frames := decodeFrames(&second)
	if len(frames) != 1 || frames[0][0] != serial.PushCodeSendConfirmed {
		t.Errorf("new session got %x, want SEND_CONFIRMED", frames)
	}
}

func TestHasConnectionAndLogout(t *testing.T) {
	var server core.MeshCoreID
	server[0] = 0x44
	connected := map[core.MeshCoreID]bool{server: true}
	node := &fakeNode{clk: clock.New(), contacts: &stubStore{}}
	s := NewServer(Config{
		Node:          node,
		HasConnection: func(id core.MeshCoreID) bool { return connected[id] },
		Logout:        func(id core.MeshCoreID) { delete(connected, id) },
	})
	has := append([]byte{serial.CmdHasConnection}, server[:]...)
	logout := append([]byte{serial.CmdLogout}, server[:]...)
	resp := collectResponses(t, s, bytes.Join([][]byte{cmd(has...), cmd(logout...), cmd(has...)}, nil))
	if !bytes.Equal(resp[0], serial.EncodeOK()) || !bytes.Equal(resp[1], serial.EncodeOK()) ||
		!bytes.Equal(resp[2], serial.EncodeErr(serial.ErrCodeNotFound)) {
		t.Errorf("replies = %x, want OK, OK, NOT_FOUND", resp)
	}
}

func TestSendControlDataCmd(t *testing.T) {
	var sent []byte
	node := &fakeNode{clk: clock.New(), contacts: &stubStore{}}
	s := NewServer(Config{
		Node:            node,
		SendControlData: func(_ context.Context, data []byte) error { sent = bytes.Clone(data); return nil },
	})
	resp := collectResponses(t, s, bytes.Join([][]byte{
		cmd(serial.CmdSendControlData, 0x81, 5, 6),
		cmd(serial.CmdSendControlData, 0x01, 5),
	}, nil))
	if !bytes.Equal(resp[0], serial.EncodeOK()) || !bytes.Equal(sent, []byte{0x81, 5, 6}) {
		t.Errorf("flagged: reply %x, sent %x", resp[0], sent)
	}
	if !bytes.Equal(resp[1], serial.EncodeErr(serial.ErrCodeUnsupportedCmd)) {
		t.Errorf("unflagged: reply %x, want UNSUPPORTED", resp[1])
	}
}

// Firmware pushes zero-hop CONTROL packets with the 0x80 flag as
// PUSH_CODE_CONTROL_DATA, and ignores the rest.
func TestControlDataPush(t *testing.T) {
	s, _ := newTestServer()
	var out bytes.Buffer
	s.addSession(&session{srv: s, w: &out, ctx: context.Background()})

	zeroHop := codec.NewPacket(codec.PayloadTypeControl, codec.RouteTypeDirect, []byte{0x90, 1, 2})
	zeroHop.SNR = 12
	relayed := codec.NewPacket(codec.PayloadTypeControl, codec.RouteTypeDirect, []byte{0x90, 3})
	relayed.PathLen, relayed.Path = 1, []byte{0xAA}
	unflagged := codec.NewPacket(codec.PayloadTypeControl, codec.RouteTypeDirect, []byte{0x10})
	for _, p := range []*codec.Packet{zeroHop, relayed, unflagged} {
		s.handleEvent(&event.PacketReceived{Event: event.Event{RawPacket: p}})
	}

	frames := decodeFrames(&out)
	want := []byte{serial.PushCodeControlData, 12, 0, 0, 0x90, 1, 2}
	if len(frames) != 1 || !bytes.Equal(frames[0], want) {
		t.Errorf("pushed %x, want only %x", frames, want)
	}
}

func TestPathDiscoveryCmdAndPush(t *testing.T) {
	var id core.MeshCoreID
	id[0] = 0x66
	c := &contact.ContactInfo{ID: id, OutPathLen: 0xFF}
	node := &fakeNode{clk: clock.New(), contacts: &stubStore{list: []*contact.ContactInfo{c}}}
	s := NewServer(Config{
		Node: node,
		SendPathDiscovery: func(_ context.Context, to core.MeshCoreID) (uint32, time.Duration, error) {
			return 0x1234, 2500 * time.Millisecond, nil
		},
	})
	var unknown core.MeshCoreID
	resp := collectResponses(t, s, bytes.Join([][]byte{
		cmd(append([]byte{serial.CmdSendPathDiscoveryReq, 0}, id[:]...)...),
		cmd(append([]byte{serial.CmdSendPathDiscoveryReq, 0}, unknown[:]...)...),
	}, nil))
	if !bytes.Equal(resp[0], serial.EncodeSent(serial.SentTypeFlood, 0x1234, 2500)) {
		t.Errorf("SENT = %x", resp[0])
	}
	if !bytes.Equal(resp[1], serial.EncodeErr(serial.ErrCodeNotFound)) {
		t.Errorf("unknown contact = %x, want NOT_FOUND", resp[1])
	}

	var out bytes.Buffer
	s.addSession(&session{srv: s, w: &out, ctx: context.Background()})
	s.handleEvent(&event.PathDiscoveryResponse{
		Event:      event.Event{From: id},
		Tag:        0x1234,
		OutPathLen: 2, OutPath: []byte{0xA1, 0xA2},
		InPathLen: 1, InPath: []byte{0xB1},
	})
	want := append([]byte{serial.PushCodePathDiscoveryResponse, 0}, id[:6]...)
	want = append(want, 2, 0xA1, 0xA2, 1, 0xB1)
	if frames := decodeFrames(&out); len(frames) != 1 || !bytes.Equal(frames[0], want) {
		t.Errorf("pushed %x, want %x", frames, want)
	}
}

type rawDataCall struct {
	pathLen    uint8
	path, data []byte
}

// Firmware CMD_SEND_RAW_DATA: [cmd][path_len][path][data >= 4 bytes], direct
// only.
func TestSendRawDataCmd(t *testing.T) {
	var calls []rawDataCall
	node := &fakeNode{clk: clock.New(), contacts: &stubStore{}}
	s := NewServer(Config{
		Node: node,
		SendRawData: func(_ context.Context, pathLen uint8, path, data []byte) error {
			calls = append(calls, rawDataCall{pathLen, bytes.Clone(path), bytes.Clone(data)})
			return nil
		},
	})
	resp := collectResponses(t, s, bytes.Join([][]byte{
		cmd(serial.CmdSendRawData, 0x41, 0xA1, 0xA2, 1, 2, 3, 4), // one 2-byte hop
		cmd(serial.CmdSendRawData, 0xFF, 1, 2, 3, 4),             // flood
		cmd(serial.CmdSendRawData, 0x01, 0xA1, 1, 2, 3),          // 3 bytes of data
	}, nil))
	want := [][]byte{serial.EncodeOK(), serial.EncodeErr(serial.ErrCodeUnsupportedCmd), serial.EncodeErr(serial.ErrCodeIllegalArg)}
	for i := range want {
		if !bytes.Equal(resp[i], want[i]) {
			t.Errorf("reply %d = %x, want %x", i, resp[i], want[i])
		}
	}
	if len(calls) != 1 || calls[0].pathLen != 0x41 || !bytes.Equal(calls[0].path, []byte{0xA1, 0xA2}) ||
		!bytes.Equal(calls[0].data, []byte{1, 2, 3, 4}) {
		t.Errorf("calls = %+v", calls)
	}
}

func TestSendRawPacketCmd(t *testing.T) {
	var got *codec.Packet
	var gotPrio uint8
	node := &fakeNode{clk: clock.New(), contacts: &stubStore{}}
	s := NewServer(Config{
		Node: node,
		SendRawPacket: func(_ context.Context, pkt *codec.Packet, prio uint8) error {
			got, gotPrio = pkt, prio
			return nil
		},
	})
	raw := codec.NewPacket(codec.PayloadTypeRawCustom, codec.RouteTypeFlood, []byte{9, 9, 9}).WriteTo()
	badVer := bytes.Clone(raw)
	badVer[0] |= 1 << codec.PHVerShift
	resp := collectResponses(t, s, bytes.Join([][]byte{
		cmd(append([]byte{serial.CmdSendRawPacket, 2}, raw...)...),
		cmd(append([]byte{serial.CmdSendRawPacket, 2}, badVer...)...),
	}, nil))
	if !bytes.Equal(resp[0], serial.EncodeOK()) || got == nil || gotPrio != 2 ||
		got.PayloadType() != codec.PayloadTypeRawCustom || !bytes.Equal(got.Payload, []byte{9, 9, 9}) {
		t.Errorf("valid packet: reply %x, got %+v prio %d", resp[0], got, gotPrio)
	}
	if !bytes.Equal(resp[1], serial.EncodeErr(serial.ErrCodeIllegalArg)) {
		t.Errorf("version 2 packet: reply %x, want ILLEGAL_ARG", resp[1])
	}
}

func TestRawDataPush(t *testing.T) {
	s, _ := newTestServer()
	var out bytes.Buffer
	s.addSession(&session{srv: s, w: &out, ctx: context.Background()})
	direct := codec.NewPacket(codec.PayloadTypeRawCustom, codec.RouteTypeDirect, []byte{5, 6, 7, 8})
	direct.SNR = -4
	flood := codec.NewPacket(codec.PayloadTypeRawCustom, codec.RouteTypeFlood, []byte{1, 1, 1, 1})
	for _, p := range []*codec.Packet{direct, flood} {
		s.handleEvent(&event.PacketReceived{Event: event.Event{RawPacket: p}})
	}
	want := []byte{serial.PushCodeRawData, 0xFC, 0, 0xFF, 5, 6, 7, 8}
	if frames := decodeFrames(&out); len(frames) != 1 || !bytes.Equal(frames[0], want) {
		t.Errorf("pushed %x, want only %x", frames, want)
	}
}
