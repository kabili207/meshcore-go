package companion

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"encoding/binary"

	"crypto/ed25519"
	"github.com/kabili207/meshcore-go/core"

	"github.com/kabili207/meshcore-go/core/clock"
	"github.com/kabili207/meshcore-go/core/codec"
	"github.com/kabili207/meshcore-go/core/codec/serial"
	"github.com/kabili207/meshcore-go/core/crypto"
	"github.com/kabili207/meshcore-go/device/advert"
	"github.com/kabili207/meshcore-go/device/contact"
	"github.com/kabili207/meshcore-go/device/event"
	"github.com/kabili207/meshcore-go/transport"
)

// --- test doubles -----------------------------------------------------------

type fakeNode struct {
	pk       [32]byte
	clk      *clock.Clock
	contacts contact.ContactStore
	channels [][]byte // registered channel keys
}

func (f *fakeNode) PublicKey() [32]byte            { return f.pk }
func (f *fakeNode) Contacts() contact.ContactStore { return f.contacts }
func (f *fakeNode) Clock() *clock.Clock            { return f.clk }

func (f *fakeNode) AddChannel(key []byte) uint8 {
	if !f.hasChannel(key) {
		f.channels = append(f.channels, append([]byte(nil), key...))
	}
	return crypto.ComputeChannelHash(key)
}

func (f *fakeNode) RemoveChannel(key []byte) {
	for i, k := range f.channels {
		if bytes.Equal(k, key) {
			f.channels = append(f.channels[:i], f.channels[i+1:]...)
			return
		}
	}
}

func (f *fakeNode) hasChannel(key []byte) bool {
	for _, k := range f.channels {
		if bytes.Equal(k, key) {
			return true
		}
	}
	return false
}

// stubStore is a small in-memory ContactStore for tests, backed by a slice.
type stubStore struct{ list []*contact.ContactInfo }

func (s *stubStore) ForEach(fn func(*contact.ContactInfo) bool) {
	for _, c := range s.list {
		if !fn(c) {
			return
		}
	}
}
func (s *stubStore) Count() int { return len(s.list) }
func (s *stubStore) AddContact(c *contact.ContactInfo) (*contact.ContactInfo, error) {
	s.list = append(s.list, c)
	return c, nil
}
func (s *stubStore) UpdateContact(*contact.ContactInfo) error { return nil }
func (s *stubStore) RemoveContact(id core.MeshCoreID) error {
	for i, c := range s.list {
		if c.ID == id {
			s.list = append(s.list[:i], s.list[i+1:]...)
			return nil
		}
	}
	return errors.New("not found")
}
func (s *stubStore) GetByPubKey(id core.MeshCoreID) *contact.ContactInfo {
	for _, c := range s.list {
		if c.ID == id {
			return c
		}
	}
	return nil
}
func (s *stubStore) SearchByHash(uint8) []*contact.ContactInfo       { return nil }
func (s *stubStore) GetSharedSecret(core.MeshCoreID) ([]byte, error) { return nil, nil }

// rw adapts a reader and writer into an io.ReadWriter for Serve.
type rw struct {
	io.Reader
	io.Writer
}

// cmd wraps a command payload as an app->device frame.
func cmd(payload ...byte) []byte {
	f, _ := serial.EncodeFrame(serial.FrameAppToNode, payload)
	return f
}

// collectResponses runs Serve over the given command frames and returns the
// decoded response payloads (response code first).
func collectResponses(t *testing.T, s *Server, input []byte) [][]byte {
	t.Helper()
	var out bytes.Buffer
	if err := s.Serve(context.Background(), rw{bytes.NewReader(input), &out}); err != nil {
		t.Fatalf("Serve: %v", err)
	}
	var frames [][]byte
	fr := serial.NewFrameReader(&out)
	for {
		m, p, err := fr.ReadFrame()
		if err != nil {
			break
		}
		if m != serial.FrameNodeToApp {
			t.Fatalf("response used app->node marker %#x", m)
		}
		frames = append(frames, p)
	}
	return frames
}

func newTestServer(contacts ...*contact.ContactInfo) (*Server, [32]byte) {
	var pk [32]byte
	for i := range pk {
		pk[i] = byte(0x40 + i)
	}
	node := &fakeNode{pk: pk, clk: clock.New(), contacts: &stubStore{list: contacts}}
	s := NewServer(Config{
		Node: node,
		Identity: Identity{
			Name:         "meshy",
			RadioFreqMHz: 915.0,
			RadioBWkHz:   250,
			RadioSF:      11,
			RadioCR:      5,
		},
	})
	return s, pk
}

// --- tests ------------------------------------------------------------------

func TestHandshake(t *testing.T) {
	s, pk := newTestServer()

	input := bytes.Join([][]byte{
		cmd(append([]byte{serial.CmdAppStart, 0, 0, 0, 0, 0, 0, 0}, []byte("MeshMon")...)...),
		cmd(serial.CmdDeviceQuery, 3),
	}, nil)

	resp := collectResponses(t, s, input)
	if len(resp) != 2 {
		t.Fatalf("got %d responses, want 2", len(resp))
	}
	if resp[0][0] != serial.RespCodeSelfInfo {
		t.Errorf("first response code = %d, want SelfInfo", resp[0][0])
	}
	// SelfInfo public key sits at bytes 4..36 and must be the node's key.
	if !bytes.Equal(resp[0][4:36], pk[:]) {
		t.Error("SelfInfo public key does not match node")
	}
	if resp[1][0] != serial.RespCodeDeviceInfo {
		t.Errorf("second response code = %d, want DeviceInfo", resp[1][0])
	}
	if resp[1][1] != serial.CompanionFirmwareVerCode {
		t.Errorf("DeviceInfo ver code = %d, want %d", resp[1][1], serial.CompanionFirmwareVerCode)
	}
}

func TestGetContactsStreams(t *testing.T) {
	var id core.MeshCoreID
	id[0] = 0xAB
	c := &contact.ContactInfo{ID: id, Name: "Bob", Type: serial.AdvTypeChat, OutPathLen: 0xFF, LastMod: 42}
	s, _ := newTestServer(c)

	resp := collectResponses(t, s, cmd(serial.CmdGetContacts))
	if len(resp) != 3 {
		t.Fatalf("got %d responses, want ContactsStart+Contact+End", len(resp))
	}
	if resp[0][0] != serial.RespCodeContactsStart {
		t.Errorf("resp[0] code = %d", resp[0][0])
	}
	if resp[1][0] != serial.RespCodeContact || len(resp[1]) != 148 {
		t.Errorf("resp[1] code=%d len=%d", resp[1][0], len(resp[1]))
	}
	if !bytes.Equal(resp[1][1:33], id[:]) {
		t.Error("contact pubkey mismatch")
	}
	if resp[2][0] != serial.RespCodeEndOfContacts {
		t.Errorf("resp[2] code = %d", resp[2][0])
	}
	// EndOfContacts carries the most-recent lastmod (42).
	if resp[2][1] != 42 {
		t.Errorf("EndOfContacts lastmod = %d, want 42", resp[2][1])
	}
}

func TestGetContactsSinceFilters(t *testing.T) {
	older := &contact.ContactInfo{Name: "old", Type: serial.AdvTypeChat, OutPathLen: 0xFF, LastMod: 10}
	newer := &contact.ContactInfo{Name: "new", Type: serial.AdvTypeChat, OutPathLen: 0xFF, LastMod: 20}
	s, _ := newTestServer(older, newer)

	// since=15: only "new" (lastmod 20) should stream.
	resp := collectResponses(t, s, cmd(serial.CmdGetContacts, 15, 0, 0, 0))
	contacts := 0
	for _, r := range resp {
		if r[0] == serial.RespCodeContact {
			contacts++
		}
	}
	if contacts != 1 {
		t.Errorf("streamed %d contacts, want 1 (since filter)", contacts)
	}
}

func TestUnsupportedCommandReturnsErr(t *testing.T) {
	s, _ := newTestServer()
	// CmdReboot (19) is not implemented in phase 1.
	resp := collectResponses(t, s, cmd(serial.CmdReboot))
	if len(resp) != 1 || resp[0][0] != serial.RespCodeErr {
		t.Fatalf("expected single Err response, got %v", resp)
	}
	if resp[0][1] != serial.ErrCodeUnsupportedCmd {
		t.Errorf("err code = %d, want UnsupportedCmd", resp[0][1])
	}
}

func TestGetBattAndStorage(t *testing.T) {
	s, _ := newTestServer()
	resp := collectResponses(t, s, cmd(serial.CmdGetBattAndStorage))
	if len(resp) != 1 || resp[0][0] != serial.RespCodeBattAndStorage || len(resp[0]) != 11 {
		t.Fatalf("expected 11-byte BattAndStorage, got %v", resp)
	}
	// Default battery is 4200 mV (little-endian at offset 1).
	if mv := uint16(resp[0][1]) | uint16(resp[0][2])<<8; mv != 4200 {
		t.Errorf("battery = %d mV, want 4200", mv)
	}
}

func TestGetChannelPublic(t *testing.T) {
	s, _ := newTestServer()
	resp := collectResponses(t, s, cmd(serial.CmdGetChannel, 0))
	if len(resp) != 1 || resp[0][0] != serial.RespCodeChannelInfo || len(resp[0]) != 50 {
		t.Fatalf("expected 50-byte ChannelInfo, got %v", resp)
	}
	if resp[0][1] != 0 || string(resp[0][2:8]) != "Public" {
		t.Errorf("channel 0 = idx %d name %q", resp[0][1], resp[0][2:34])
	}
	if !bytes.Equal(resp[0][34:50], crypto.DefaultChannelKey) {
		t.Error("channel 0 secret is not the Public PSK")
	}
}

func TestGetChannelOutOfRangeNotFound(t *testing.T) {
	s, _ := newTestServer() // default MaxGroupChannels = 8
	resp := collectResponses(t, s, cmd(serial.CmdGetChannel, 99))
	if len(resp) != 1 || resp[0][0] != serial.RespCodeErr || resp[0][1] != serial.ErrCodeNotFound {
		t.Fatalf("expected NotFound err, got %v", resp)
	}
}

func TestSyncNextMessageEmpty(t *testing.T) {
	s, _ := newTestServer()
	resp := collectResponses(t, s, cmd(serial.CmdSyncNextMessage))
	if len(resp) != 1 || resp[0][0] != serial.RespCodeNoMoreMessages {
		t.Fatalf("expected NoMoreMessages, got %v", resp)
	}
}

func TestSetAdvertNameUpdatesSelfInfo(t *testing.T) {
	s, _ := newTestServer()
	// Set a new name, then read SELF_INFO and confirm it reflects the change.
	input := bytes.Join([][]byte{
		cmd(append([]byte{serial.CmdSetAdvertName}, []byte("Renamed")...)...),
		cmd(append([]byte{serial.CmdAppStart, 0, 0, 0, 0, 0, 0, 0}, []byte("app")...)...),
	}, nil)
	resp := collectResponses(t, s, input)
	if len(resp) != 2 || resp[0][0] != serial.RespCodeOK {
		t.Fatalf("SET_ADVERT_NAME did not OK: %v", resp[0])
	}
	if resp[1][0] != serial.RespCodeSelfInfo || string(resp[1][58:]) != "Renamed" {
		t.Errorf("SELF_INFO name = %q, want Renamed", resp[1][58:])
	}
}

func TestGetDeviceTime(t *testing.T) {
	s, _ := newTestServer()
	resp := collectResponses(t, s, cmd(serial.CmdGetDeviceTime))
	if len(resp) != 1 || resp[0][0] != serial.RespCodeCurrTime || len(resp[0]) != 5 {
		t.Fatalf("expected CurrTime response, got %v", resp)
	}
}

// decodeFrames drains all device->app frames from buf, returning their payloads.
func decodeFrames(buf *bytes.Buffer) [][]byte {
	var frames [][]byte
	fr := serial.NewFrameReader(buf)
	for {
		_, p, err := fr.ReadFrame()
		if err != nil {
			break
		}
		frames = append(frames, p)
	}
	return frames
}

func TestSendTextMsgAndConfirm(t *testing.T) {
	var id core.MeshCoreID
	for i := range id {
		id[i] = byte(i + 1)
	}
	c := &contact.ContactInfo{ID: id, Name: "Bob", OutPathLen: 0xFF}

	var gotTo core.MeshCoreID
	var gotText string
	var ack func()
	node := &fakeNode{clk: clock.New(), contacts: &stubStore{list: []*contact.ContactInfo{c}}}
	s := NewServer(Config{
		Node: node,
		SendDM: func(_ context.Context, to core.MeshCoreID, text string, _, _ uint8, onAck func()) (bool, error) {
			gotTo, gotText, ack = to, text, onAck // ack fires later, like a real ACK
			return false, nil
		},
	})

	// [2][txt_type][attempt][ts u32][dest prefix 6][text]
	payload := append([]byte{serial.CmdSendTxtMsg, 0, 0, 0, 0, 0, 0}, id[:6]...)
	payload = append(payload, []byte("hello")...)

	var out bytes.Buffer
	sess := &session{srv: s, w: &out, ctx: context.Background()}
	s.addSession(sess)
	if err := s.sendTextMsg(sess, payload); err != nil {
		t.Fatalf("sendTextMsg: %v", err)
	}

	if gotTo != id || gotText != "hello" {
		t.Errorf("sendDM got to=%x text=%q", gotTo, gotText)
	}

	// The recipient acknowledges after SENT has already been written.
	ack()

	frames := decodeFrames(&out)
	if len(frames) != 2 {
		t.Fatalf("expected SENT + SEND_CONFIRMED, got %d frames", len(frames))
	}
	if frames[0][0] != serial.RespCodeSent || frames[0][1] != serial.SentTypeDirect {
		t.Errorf("SENT frame = %x", frames[0])
	}
	token := binary.LittleEndian.Uint32(frames[0][2:6])
	if frames[1][0] != serial.PushCodeSendConfirmed {
		t.Fatalf("second frame is not SEND_CONFIRMED: %x", frames[1])
	}
	if ack := binary.LittleEndian.Uint32(frames[1][1:5]); ack != token {
		t.Errorf("SEND_CONFIRMED ack=%d does not match SENT token=%d", ack, token)
	}
}

func TestSendTextMsgUnknownContact(t *testing.T) {
	node := &fakeNode{clk: clock.New(), contacts: &stubStore{}}
	s := NewServer(Config{
		Node:   node,
		SendDM: func(context.Context, core.MeshCoreID, string, uint8, uint8, func()) (bool, error) { return false, nil },
	})
	payload := append([]byte{serial.CmdSendTxtMsg, 0, 0, 0, 0, 0, 0}, []byte{1, 2, 3, 4, 5, 6}...)
	payload = append(payload, 'x')
	resp := collectResponses(t, s, cmd(payload...))
	if resp[0][0] != serial.RespCodeErr || resp[0][1] != serial.ErrCodeNotFound {
		t.Fatalf("expected NotFound, got %v", resp[0])
	}
}

func TestSendTextMsgWithoutSendDM(t *testing.T) {
	s, _ := newTestServer() // no SendDM configured
	payload := append([]byte{serial.CmdSendTxtMsg, 0, 0, 0, 0, 0, 0}, []byte{1, 2, 3, 4, 5, 6}...)
	payload = append(payload, 'x')
	resp := collectResponses(t, s, cmd(payload...))
	if resp[0][0] != serial.RespCodeErr || resp[0][1] != serial.ErrCodeUnsupportedCmd {
		t.Fatalf("expected UnsupportedCmd, got %v", resp[0])
	}
}

func TestIncomingMessageDrain(t *testing.T) {
	var handler func(any)
	node := &fakeNode{clk: clock.New(), contacts: &stubStore{}}
	s := NewServer(Config{Node: node, Events: func(h func(any)) { handler = h }})

	var from core.MeshCoreID
	from[0], from[5] = 0xAB, 0xCD
	handler(&event.TextMessageReceived{Event: event.Event{From: from}, Message: "hi", TxtType: 0, Timestamp: 999})

	// pre-V3 (appTargetVer 0): RESP_CODE_CONTACT_MSG_RECV.
	resp := collectResponses(t, s, cmd(serial.CmdSyncNextMessage))
	if resp[0][0] != serial.RespCodeContactMsgRecv {
		t.Fatalf("expected ContactMsgRecv, got %v", resp[0])
	}
	if !bytes.Equal(resp[0][1:7], from[:6]) {
		t.Errorf("sender prefix = %x, want %x", resp[0][1:7], from[:6])
	}
	if string(resp[0][13:]) != "hi" {
		t.Errorf("text = %q", resp[0][13:])
	}

	// Queue now empty.
	resp = collectResponses(t, s, cmd(serial.CmdSyncNextMessage))
	if resp[0][0] != serial.RespCodeNoMoreMessages {
		t.Errorf("expected NoMoreMessages after drain, got %v", resp[0])
	}
}

func TestIncomingMessagePushesMsgWaiting(t *testing.T) {
	var handler func(any)
	node := &fakeNode{clk: clock.New(), contacts: &stubStore{}}
	s := NewServer(Config{Node: node, Events: func(h func(any)) { handler = h }})

	var out bytes.Buffer
	sess := &session{srv: s, w: &out, ctx: context.Background()}
	s.addSession(sess)

	handler(&event.TextMessageReceived{Event: event.Event{}, Message: "ping"})

	frames := decodeFrames(&out)
	if len(frames) != 1 || frames[0][0] != serial.PushCodeMsgWaiting {
		t.Fatalf("expected a MsgWaiting push, got %v", frames)
	}
}

func TestSendChannelMsg(t *testing.T) {
	var gotKey []byte
	var gotText string
	node := &fakeNode{clk: clock.New(), contacts: &stubStore{}}
	s := NewServer(Config{
		Node:     node,
		Identity: Identity{Name: "meshy"},
		SendChannel: func(_ context.Context, key []byte, text string) error {
			gotKey, gotText = key, text
			return nil
		},
	})

	// [3][txt_type][channel_idx=0][sender_ts u32][text]
	resp := collectResponses(t, s, cmd(serial.CmdSendChannelTxtMsg, 0, 0, 0, 0, 0, 0, 'h', 'i'))
	// Firmware replies RESP_CODE_OK to a channel send, not RESP_CODE_SENT.
	if len(resp) != 1 || resp[0][0] != serial.RespCodeOK {
		t.Fatalf("expected OK, got %x", resp[0])
	}
	// Index 0 resolves to the Public channel key.
	// Through SendChannel the server adds the sender name, as firmware's
	// sendGroupMessage does.
	if !bytes.Equal(gotKey, crypto.DefaultChannelKey) || gotText != "meshy: hi" {
		t.Errorf("SendChannel got key=%x text=%q", gotKey, gotText)
	}
}

func TestSendChannelWithoutCallback(t *testing.T) {
	s, _ := newTestServer() // no SendChannel
	resp := collectResponses(t, s, cmd(serial.CmdSendChannelTxtMsg, 0, 0, 0, 0, 0, 0, 'x'))
	if resp[0][0] != serial.RespCodeErr || resp[0][1] != serial.ErrCodeUnsupportedCmd {
		t.Fatalf("expected UnsupportedCmd, got %v", resp[0])
	}
}

func TestIncomingChannelDrain(t *testing.T) {
	var handler func(any)
	node := &fakeNode{clk: clock.New(), contacts: &stubStore{}}
	s := NewServer(Config{Node: node, Events: func(h func(any)) { handler = h }})

	publicHash := crypto.ComputeChannelHash(crypto.DefaultChannelKey)
	handler(&event.GroupTextReceived{ChannelHash: publicHash, ChannelKey: crypto.DefaultChannelKey, Message: "hey"})

	resp := collectResponses(t, s, cmd(serial.CmdSyncNextMessage))
	if resp[0][0] != serial.RespCodeChannelMsgRecv {
		t.Fatalf("expected ChannelMsgRecv, got %v", resp[0])
	}
	if resp[0][1] != 0 { // channel index (Public)
		t.Errorf("channel index = %d, want 0", resp[0][1])
	}
	if string(resp[0][8:]) != "hey" {
		t.Errorf("channel text = %q", resp[0][8:])
	}
}

func TestIncomingChannelUnknownDropped(t *testing.T) {
	var handler func(any)
	node := &fakeNode{clk: clock.New(), contacts: &stubStore{}}
	s := NewServer(Config{Node: node, Events: func(h func(any)) { handler = h }})

	unknown := bytes.Repeat([]byte{0x5A}, 16)
	handler(&event.GroupTextReceived{ChannelHash: crypto.ComputeChannelHash(unknown), ChannelKey: unknown, Message: "x"})

	resp := collectResponses(t, s, cmd(serial.CmdSyncNextMessage))
	if resp[0][0] != serial.RespCodeNoMoreMessages {
		t.Errorf("unknown-channel message should be dropped, got %v", resp[0])
	}
}

func TestNewAdvertPush(t *testing.T) {
	var handler func(any)
	node := &fakeNode{clk: clock.New(), contacts: &stubStore{}}
	s := NewServer(Config{Node: node, Events: func(h func(any)) { handler = h }})

	var out bytes.Buffer
	sess := &session{srv: s, w: &out, ctx: context.Background()}
	s.addSession(sess)

	var id core.MeshCoreID
	id[0], id[31] = 0x11, 0x22
	handler(&event.AdvertReceived{Contact: &contact.ContactInfo{ID: id, Name: "New", OutPathLen: 0xFF}, IsNew: true, Stored: false})

	frames := decodeFrames(&out)
	if len(frames) != 1 || frames[0][0] != serial.PushCodeNewAdvert || len(frames[0]) != 148 {
		t.Fatalf("expected 148-byte NewAdvert push, got %v", frames)
	}
	if !bytes.Equal(frames[0][1:33], id[:]) {
		t.Error("NewAdvert pubkey mismatch")
	}
}

func TestReheardAdvertPush(t *testing.T) {
	var handler func(any)
	node := &fakeNode{clk: clock.New(), contacts: &stubStore{}}
	s := NewServer(Config{Node: node, Events: func(h func(any)) { handler = h }})

	var out bytes.Buffer
	sess := &session{srv: s, w: &out, ctx: context.Background()}
	s.addSession(sess)

	var id core.MeshCoreID
	id[0] = 0xAB
	handler(&event.AdvertReceived{Contact: &contact.ContactInfo{ID: id, OutPathLen: 0xFF}, IsNew: false, Stored: true})
	// An auto-added contact is stored, so firmware pushes the short form too.
	handler(&event.AdvertReceived{Contact: &contact.ContactInfo{ID: id, OutPathLen: 0xFF}, IsNew: true, Stored: true})

	frames := decodeFrames(&out)
	if len(frames) != 2 || frames[0][0] != serial.PushCodeAdvert || len(frames[0]) != 33 || frames[1][0] != serial.PushCodeAdvert {
		t.Fatalf("expected two 33-byte Advert pushes, got %v", frames)
	}
	if !bytes.Equal(frames[0][1:33], id[:]) {
		t.Error("Advert pubkey mismatch")
	}
}

func TestNotifyContactDeleted(t *testing.T) {
	node := &fakeNode{clk: clock.New(), contacts: &stubStore{}}
	s := NewServer(Config{Node: node})

	var out bytes.Buffer
	sess := &session{srv: s, w: &out, ctx: context.Background()}
	s.addSession(sess)

	var id core.MeshCoreID
	id[0] = 0x99
	s.NotifyContactDeleted(id)

	frames := decodeFrames(&out)
	if len(frames) != 1 || frames[0][0] != serial.PushCodeContactDeleted {
		t.Fatalf("expected ContactDeleted push, got %v", frames)
	}
	if !bytes.Equal(frames[0][1:33], id[:]) {
		t.Error("ContactDeleted pubkey mismatch")
	}
}

func addUpdateFrame(id core.MeshCoreID, name string, outPathLen uint8) []byte {
	c := &serial.Contact{Name: name, Type: 1, OutPathLen: outPathLen, LastAdvert: 100, LastMod: 5}
	copy(c.PublicKey[:], id[:])
	return c.EncodeWithCode(serial.CmdAddUpdateContact)
}

func TestAddAndGetContact(t *testing.T) {
	node := &fakeNode{clk: clock.New(), contacts: &stubStore{}}
	s := NewServer(Config{Node: node})

	var id core.MeshCoreID
	id[0], id[31] = 0xDE, 0xAD

	resp := collectResponses(t, s, cmd(addUpdateFrame(id, "Alice", 0xFF)...))
	if len(resp) != 1 || resp[0][0] != serial.RespCodeOK {
		t.Fatalf("add contact: expected OK, got %v", resp)
	}

	// GET_CONTACT_BY_KEY returns the stored contact.
	resp = collectResponses(t, s, cmd(append([]byte{serial.CmdGetContactByKey}, id[:]...)...))
	if resp[0][0] != serial.RespCodeContact || len(resp[0]) != 148 {
		t.Fatalf("get by key: expected 148-byte Contact, got %v", resp[0][:1])
	}
	if !bytes.Equal(resp[0][1:33], id[:]) || string(resp[0][100:105]) != "Alice" {
		t.Errorf("contact roundtrip mismatch: key=%x name=%q", resp[0][1:33], resp[0][100:132])
	}
}

func TestAddContactZeroKey(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(nil)
	store := contact.NewManager(priv, contact.ManagerConfig{})
	s := NewServer(Config{Node: &fakeNode{clk: clock.New(), contacts: store}})

	resp := collectResponses(t, s, cmd(addUpdateFrame(core.MeshCoreID{}, "Null", 0xFF)...))
	if resp[0][0] != serial.RespCodeErr || resp[0][1] != serial.ErrCodeIllegalArg {
		t.Fatalf("expected IllegalArg, got %v", resp[0])
	}
	if store.Count() != 0 {
		t.Errorf("Count() = %d, want 0", store.Count())
	}
}

func TestGetContactByKeyNotFound(t *testing.T) {
	s, _ := newTestServer()
	var id core.MeshCoreID
	id[0] = 0x01
	resp := collectResponses(t, s, cmd(append([]byte{serial.CmdGetContactByKey}, id[:]...)...))
	if resp[0][0] != serial.RespCodeErr || resp[0][1] != serial.ErrCodeNotFound {
		t.Fatalf("expected NotFound, got %v", resp[0])
	}
}

func TestRemoveContact(t *testing.T) {
	var id core.MeshCoreID
	id[0] = 0xBE
	store := &stubStore{list: []*contact.ContactInfo{{ID: id, Name: "Bob", OutPathLen: 0xFF}}}
	s := NewServer(Config{Node: &fakeNode{clk: clock.New(), contacts: store}})

	resp := collectResponses(t, s, cmd(append([]byte{serial.CmdRemoveContact}, id[:]...)...))
	if resp[0][0] != serial.RespCodeOK {
		t.Fatalf("remove: expected OK, got %v", resp[0])
	}
	if store.Count() != 0 {
		t.Errorf("contact not removed; count = %d", store.Count())
	}
	// Removing again is NotFound.
	resp = collectResponses(t, s, cmd(append([]byte{serial.CmdRemoveContact}, id[:]...)...))
	if resp[0][0] != serial.RespCodeErr || resp[0][1] != serial.ErrCodeNotFound {
		t.Errorf("second remove: expected NotFound, got %v", resp[0])
	}
}

func TestResetPath(t *testing.T) {
	var id core.MeshCoreID
	id[0] = 0xCA
	ct := &contact.ContactInfo{ID: id, Name: "C", OutPathLen: 3, OutPath: []byte{1, 2, 3}}
	store := &stubStore{list: []*contact.ContactInfo{ct}}
	s := NewServer(Config{Node: &fakeNode{clk: clock.New(), contacts: store}})

	resp := collectResponses(t, s, cmd(append([]byte{serial.CmdResetPath}, id[:]...)...))
	if resp[0][0] != serial.RespCodeOK {
		t.Fatalf("reset path: expected OK, got %v", resp[0])
	}
	if ct.OutPathLen != serial.PathLenUnknown || ct.OutPath != nil {
		t.Errorf("path not reset: len=%d path=%v", ct.OutPathLen, ct.OutPath)
	}
}

func TestGetStatsCore(t *testing.T) {
	s, _ := newTestServer() // battery defaults to 4200, no Stats callback
	resp := collectResponses(t, s, cmd(serial.CmdGetStats, serial.StatsTypeCore))
	if len(resp[0]) != 11 || resp[0][0] != serial.RespCodeStats || resp[0][1] != serial.StatsTypeCore {
		t.Fatalf("expected 11-byte core stats, got %x", resp[0])
	}
	if mv := binary.LittleEndian.Uint16(resp[0][2:4]); mv != 4200 {
		t.Errorf("battery = %d mV, want 4200", mv)
	}
}

func TestGetStatsPackets(t *testing.T) {
	node := &fakeNode{clk: clock.New(), contacts: &stubStore{}}
	s := NewServer(Config{
		Node:  node,
		Stats: func() Stats { return Stats{PacketsRecv: 7, PacketsSent: 3, RecvFlood: 5} },
	})
	resp := collectResponses(t, s, cmd(serial.CmdGetStats, serial.StatsTypePackets))
	if len(resp[0]) != 30 || resp[0][0] != serial.RespCodeStats || resp[0][1] != serial.StatsTypePackets {
		t.Fatalf("expected 30-byte packet stats, got len %d", len(resp[0]))
	}
	if binary.LittleEndian.Uint32(resp[0][2:6]) != 7 {
		t.Errorf("recv = %d, want 7", binary.LittleEndian.Uint32(resp[0][2:6]))
	}
	if binary.LittleEndian.Uint32(resp[0][18:22]) != 5 {
		t.Errorf("recv_flood = %d, want 5", binary.LittleEndian.Uint32(resp[0][18:22]))
	}
}

func TestGetStatsRadio(t *testing.T) {
	s, _ := newTestServer()
	resp := collectResponses(t, s, cmd(serial.CmdGetStats, serial.StatsTypeRadio))
	if len(resp[0]) != 14 || resp[0][0] != serial.RespCodeStats || resp[0][1] != serial.StatsTypeRadio {
		t.Fatalf("expected 14-byte radio stats, got %x", resp[0])
	}
}

func TestGetStatsInvalidSubtype(t *testing.T) {
	s, _ := newTestServer()
	resp := collectResponses(t, s, cmd(serial.CmdGetStats, 99))
	if resp[0][0] != serial.RespCodeErr || resp[0][1] != serial.ErrCodeIllegalArg {
		t.Fatalf("expected IllegalArg, got %v", resp[0])
	}
}

func TestSetChannelRoundtrip(t *testing.T) {
	node := &fakeNode{clk: clock.New(), contacts: &stubStore{}}
	s := NewServer(Config{Node: node})

	secret := bytes.Repeat([]byte{0xAB}, 16)
	name := make([]byte, 32)
	copy(name, "Team")
	payload := append([]byte{serial.CmdSetChannel, 1}, name...)
	payload = append(payload, secret...)

	resp := collectResponses(t, s, cmd(payload...))
	if resp[0][0] != serial.RespCodeOK {
		t.Fatalf("set channel: expected OK, got %v", resp[0])
	}

	// GET_CHANNEL 1 returns the configured channel.
	resp = collectResponses(t, s, cmd(serial.CmdGetChannel, 1))
	if resp[0][0] != serial.RespCodeChannelInfo || string(resp[0][2:6]) != "Team" {
		t.Errorf("get channel 1 name = %q", resp[0][2:34])
	}
	if !bytes.Equal(resp[0][34:50], secret) {
		t.Error("channel 1 secret mismatch")
	}
}

// setChannelCmd builds a CMD_SET_CHANNEL frame. Apps delete a channel by sending
// an empty name and an all-zero secret.
func setChannelCmd(idx uint8, name string, secret []byte) []byte {
	payload := make([]byte, 2+32, 2+32+16)
	payload[0], payload[1] = serial.CmdSetChannel, idx
	copy(payload[2:], name)
	return cmd(append(payload, secret...)...)
}

var zeroSecret = make([]byte, 16)

func TestSetChannelDeleteUnregistersKey(t *testing.T) {
	node := &fakeNode{clk: clock.New(), contacts: &stubStore{}}
	s := NewServer(Config{Node: node})
	team := bytes.Repeat([]byte{0xAB}, 16)

	collectResponses(t, s, setChannelCmd(1, "Team", team))
	if !node.hasChannel(team) {
		t.Fatal("configured channel key was not registered")
	}

	resp := collectResponses(t, s, setChannelCmd(1, "", zeroSecret))
	if resp[0][0] != serial.RespCodeOK {
		t.Fatalf("delete channel: expected OK, got %v", resp[0])
	}
	if node.hasChannel(team) {
		t.Error("deleted channel's key is still registered")
	}
	if node.hasChannel(zeroSecret) {
		t.Error("deleting a channel registered the all-zero key")
	}
}

func TestSetChannelOverwriteUnregistersOldKey(t *testing.T) {
	node := &fakeNode{clk: clock.New(), contacts: &stubStore{}}
	s := NewServer(Config{Node: node})
	oldKey := bytes.Repeat([]byte{0xAB}, 16)
	newKey := bytes.Repeat([]byte{0xCD}, 16)

	collectResponses(t, s, setChannelCmd(1, "Old", oldKey))
	collectResponses(t, s, setChannelCmd(1, "New", newKey))

	if node.hasChannel(oldKey) {
		t.Error("overwritten channel's key is still registered")
	}
	if !node.hasChannel(newKey) {
		t.Error("new channel key was not registered")
	}
}

func TestSetChannelDeleteKeepsKeySharedWithOtherSlot(t *testing.T) {
	node := &fakeNode{clk: clock.New(), contacts: &stubStore{}}
	s := NewServer(Config{Node: node})
	key := bytes.Repeat([]byte{0xAB}, 16)

	collectResponses(t, s, setChannelCmd(1, "A", key))
	collectResponses(t, s, setChannelCmd(2, "B", key))
	collectResponses(t, s, setChannelCmd(1, "", zeroSecret))

	if !node.hasChannel(key) {
		t.Error("key still used by slot 2 was unregistered")
	}
}

func TestSetChannelEmptyNameNotRegistered(t *testing.T) {
	node := &fakeNode{clk: clock.New(), contacts: &stubStore{}}
	s := NewServer(Config{Node: node})
	key := bytes.Repeat([]byte{0xAB}, 16)

	collectResponses(t, s, setChannelCmd(1, "", key))
	if node.hasChannel(key) {
		t.Error("slot with an empty name registered its key")
	}
}

// A deleted slot holds an all-zero secret. It must not claim messages from
// nodes transmitting with an unset (zero) key.
func TestIncomingNullKeyChannelDropped(t *testing.T) {
	var handler func(any)
	node := &fakeNode{clk: clock.New(), contacts: &stubStore{}}
	s := NewServer(Config{Node: node, Events: func(h func(any)) { handler = h }})

	collectResponses(t, s, setChannelCmd(1, "Team", bytes.Repeat([]byte{0xAB}, 16)))
	collectResponses(t, s, setChannelCmd(1, "", zeroSecret))

	handler(&event.GroupTextReceived{ChannelHash: crypto.ComputeChannelHash(zeroSecret), ChannelKey: zeroSecret, Message: "x"})
	resp := collectResponses(t, s, cmd(serial.CmdSyncNextMessage))
	if resp[0][0] != serial.RespCodeNoMoreMessages {
		t.Errorf("null-key message was delivered to a deleted slot: %v", resp[0])
	}
}

func TestSendChannelMsgDeletedSlotNotFound(t *testing.T) {
	node := &fakeNode{clk: clock.New(), contacts: &stubStore{}}
	sent := false
	s := NewServer(Config{
		Node:        node,
		SendChannel: func(context.Context, []byte, string) error { sent = true; return nil },
	})

	collectResponses(t, s, setChannelCmd(1, "", zeroSecret))
	resp := collectResponses(t, s, cmd(serial.CmdSendChannelTxtMsg, 0, 1, 0, 0, 0, 0, 'h', 'i'))
	if resp[0][0] != serial.RespCodeErr || resp[0][1] != serial.ErrCodeNotFound {
		t.Errorf("expected NotFound, got %v", resp[0])
	}
	if sent {
		t.Error("sent a channel message with the all-zero key")
	}
}

// collidingKey returns a 16-byte key with the same channel hash as key.
func collidingKey(t *testing.T, key []byte) []byte {
	t.Helper()
	target := crypto.ComputeChannelHash(key)
	k := make([]byte, 16)
	for i := uint32(1); i != 0; i++ {
		binary.LittleEndian.PutUint32(k, i)
		if crypto.ComputeChannelHash(k) == target && !bytes.Equal(k, key) {
			return k
		}
	}
	t.Fatal("no colliding key found")
	return nil
}

// Two channels can share a 1-byte hash. A message must land on the slot whose
// key decrypted it, not the first slot with a matching hash.
func TestIncomingChannelHashCollision(t *testing.T) {
	var handler func(any)
	node := &fakeNode{clk: clock.New(), contacts: &stubStore{}}
	s := NewServer(Config{Node: node, Events: func(h func(any)) { handler = h }})

	keyA := bytes.Repeat([]byte{0xAB}, 16)
	keyB := collidingKey(t, keyA)
	collectResponses(t, s, setChannelCmd(1, "A", keyA))
	collectResponses(t, s, setChannelCmd(2, "B", keyB))

	handler(&event.GroupTextReceived{ChannelHash: crypto.ComputeChannelHash(keyB), ChannelKey: keyB, Message: "on B"})
	resp := collectResponses(t, s, cmd(serial.CmdSyncNextMessage))
	if resp[0][0] != serial.RespCodeChannelMsgRecv {
		t.Fatalf("expected ChannelMsgRecv, got %v", resp[0])
	}
	if resp[0][1] != 2 {
		t.Errorf("channel index = %d, want 2 (the slot holding the decrypting key)", resp[0][1])
	}
}

func TestSetChannelOutOfRange(t *testing.T) {
	s, _ := newTestServer() // MaxGroupChannels = 8
	payload := make([]byte, 50)
	payload[0], payload[1] = serial.CmdSetChannel, 99
	resp := collectResponses(t, s, cmd(payload...))
	if resp[0][0] != serial.RespCodeErr || resp[0][1] != serial.ErrCodeNotFound {
		t.Fatalf("expected NotFound, got %v", resp[0])
	}
}

func TestSetChannel256BitUnsupported(t *testing.T) {
	s, _ := newTestServer()
	payload := make([]byte, serial.SetChannel256Len)
	payload[0] = serial.CmdSetChannel
	resp := collectResponses(t, s, cmd(payload...))
	if resp[0][0] != serial.RespCodeErr || resp[0][1] != serial.ErrCodeUnsupportedCmd {
		t.Fatalf("expected UnsupportedCmd, got %v", resp[0])
	}
}

func selfInfoAfter(t *testing.T, s *Server, setup []byte) []byte {
	t.Helper()
	appStart := cmd(append([]byte{serial.CmdAppStart, 0, 0, 0, 0, 0, 0, 0}, 'x')...)
	resp := collectResponses(t, s, append(setup, appStart...))
	return resp[len(resp)-1] // the SELF_INFO reply
}

func TestSetRadioParams(t *testing.T) {
	s, _ := newTestServer()
	pl := []byte{serial.CmdSetRadioParams}
	pl = binary.LittleEndian.AppendUint32(pl, 868000) // 868 MHz
	pl = binary.LittleEndian.AppendUint32(pl, 125000) // 125 kHz
	pl = append(pl, 9, 6)                             // sf=9 cr=6

	resp := collectResponses(t, s, cmd(pl...))
	if resp[0][0] != serial.RespCodeOK {
		t.Fatalf("expected OK, got %v", resp[0])
	}

	si := selfInfoAfter(t, s, cmd(pl...)) // apply again, then read SELF_INFO
	if binary.LittleEndian.Uint32(si[48:52]) != 868000 || binary.LittleEndian.Uint32(si[52:56]) != 125000 {
		t.Errorf("radio freq/bw not reflected in SELF_INFO")
	}
	if si[56] != 9 || si[57] != 6 {
		t.Errorf("sf/cr = %d/%d, want 9/6", si[56], si[57])
	}
}

func TestSetRadioParamsInvalid(t *testing.T) {
	s, _ := newTestServer()
	pl := []byte{serial.CmdSetRadioParams}
	pl = binary.LittleEndian.AppendUint32(pl, 100) // freq far too low
	pl = binary.LittleEndian.AppendUint32(pl, 125000)
	pl = append(pl, 9, 6)
	resp := collectResponses(t, s, cmd(pl...))
	if resp[0][0] != serial.RespCodeErr || resp[0][1] != serial.ErrCodeIllegalArg {
		t.Fatalf("expected IllegalArg, got %v", resp[0])
	}
}

func TestSetTxPower(t *testing.T) {
	s, _ := newTestServer()
	if resp := collectResponses(t, s, cmd(serial.CmdSetRadioTxPower, 15)); resp[0][0] != serial.RespCodeOK {
		t.Fatalf("set tx power: expected OK, got %v", resp[0])
	}
	si := selfInfoAfter(t, s, nil)
	if si[2] != 15 {
		t.Errorf("SELF_INFO tx power = %d, want 15", si[2])
	}
	// Out of range.
	resp := collectResponses(t, s, cmd(serial.CmdSetRadioTxPower, 100))
	if resp[0][0] != serial.RespCodeErr || resp[0][1] != serial.ErrCodeIllegalArg {
		t.Errorf("tx=100: expected IllegalArg, got %v", resp[0])
	}
}

func TestTuningParamsRoundtrip(t *testing.T) {
	s, _ := newTestServer()
	pl := []byte{serial.CmdSetTuningParams}
	pl = binary.LittleEndian.AppendUint32(pl, 1500)
	pl = binary.LittleEndian.AppendUint32(pl, 2500)
	if resp := collectResponses(t, s, cmd(pl...)); resp[0][0] != serial.RespCodeOK {
		t.Fatalf("set tuning: expected OK, got %v", resp[0])
	}
	resp := collectResponses(t, s, cmd(serial.CmdGetTuningParams))
	if resp[0][0] != serial.RespCodeTuningParams || len(resp[0]) != 9 {
		t.Fatalf("get tuning: got %v", resp[0])
	}
	if binary.LittleEndian.Uint32(resp[0][1:5]) != 1500 || binary.LittleEndian.Uint32(resp[0][5:9]) != 2500 {
		t.Errorf("tuning params mismatch: %x", resp[0][1:9])
	}
}

// Firmware's companion starts at af 1.0, and a new af reaches the node.
func TestTuningParamsAirtimeFactor(t *testing.T) {
	var applied uint32
	node := &fakeNode{clk: clock.New(), contacts: &stubStore{}}
	s := NewServer(Config{Node: node, ApplySettings: func(st Settings) { applied = st.AirtimeFactor }})
	if applied != 1000 {
		t.Errorf("default af %d, want 1000", applied)
	}
	pl := binary.LittleEndian.AppendUint32([]byte{serial.CmdSetTuningParams}, 0)
	pl = binary.LittleEndian.AppendUint32(pl, 3000)
	collectResponses(t, s, cmd(pl...))
	if applied != 3000 {
		t.Errorf("applied af %d after SET_TUNING_PARAMS, want 3000", applied)
	}
}

func TestGetCustomVarsEmpty(t *testing.T) {
	s, _ := newTestServer()
	resp := collectResponses(t, s, cmd(serial.CmdGetCustomVars))
	if len(resp) != 1 || resp[0][0] != serial.RespCodeCustomVars || len(resp[0]) != 1 {
		t.Fatalf("expected bare CustomVars code, got %v", resp[0])
	}
}

func TestAutoaddConfigRoundtrip(t *testing.T) {
	s, _ := newTestServer()
	// SET config=3, max_hops=5.
	if resp := collectResponses(t, s, cmd(serial.CmdSetAutoaddConfig, 3, 5)); resp[0][0] != serial.RespCodeOK {
		t.Fatalf("set autoadd: expected OK, got %v", resp[0])
	}
	resp := collectResponses(t, s, cmd(serial.CmdGetAutoaddConfig))
	if len(resp[0]) != 3 || resp[0][0] != serial.RespCodeAutoaddConfig || resp[0][1] != 3 || resp[0][2] != 5 {
		t.Fatalf("get autoadd = %v, want [25 3 5]", resp[0])
	}
}

func TestAutoaddMaxHopsClamped(t *testing.T) {
	s, _ := newTestServer()
	collectResponses(t, s, cmd(serial.CmdSetAutoaddConfig, 1, 200)) // 200 clamps to 64
	resp := collectResponses(t, s, cmd(serial.CmdGetAutoaddConfig))
	if resp[0][2] != 64 {
		t.Errorf("max_hops = %d, want 64 (clamped)", resp[0][2])
	}
}

func TestGetAdvertPathNotFound(t *testing.T) {
	s, _ := newTestServer()
	var id core.MeshCoreID
	req := append([]byte{serial.CmdGetAdvertPath, 0}, id[:]...) // reserved byte + pubkey
	resp := collectResponses(t, s, cmd(req...))
	if resp[0][0] != serial.RespCodeErr || resp[0][1] != serial.ErrCodeNotFound {
		t.Fatalf("expected NotFound, got %v", resp[0])
	}
}

// buildSelfAdvert produces a signed self-advert packet for import/export tests.
func buildSelfAdvert(t *testing.T, name string) ([]byte, ed25519.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	var pk [32]byte
	copy(pk[:], pub)
	builder := advert.NewSelfAdvertBuilder(&advert.SelfAdvertConfig{
		PrivateKey: priv,
		PublicKey:  pk,
		Clock:      clock.New(),
		AppData:    &codec.AdvertAppData{Name: name, NodeType: codec.NodeTypeChat},
	})
	pkt := builder()
	if pkt == nil {
		t.Fatal("builder returned nil packet")
	}
	return pkt.WriteTo(), pub
}

func TestImportContact(t *testing.T) {
	store := &stubStore{}
	s := NewServer(Config{Node: &fakeNode{clk: clock.New(), contacts: store}})

	advertBytes, pub := buildSelfAdvert(t, "Imported")
	resp := collectResponses(t, s, cmd(append([]byte{serial.CmdImportContact}, advertBytes...)...))
	if resp[0][0] != serial.RespCodeOK {
		t.Fatalf("import: expected OK, got %v", resp[0])
	}
	var id core.MeshCoreID
	copy(id[:], pub)
	if store.GetByPubKey(id) == nil {
		t.Error("imported contact not in store")
	}
}

// With ImportAdvert the server answers as firmware's CMD_IMPORT_CONTACT does:
// UNSUPPORTED for 98 bytes or fewer, else the loop-back's verdict.
func TestImportContactViaNode(t *testing.T) {
	var got []byte
	fail := false
	s := NewServer(Config{
		Node: &fakeNode{clk: clock.New(), contacts: &stubStore{}},
		ImportAdvert: func(raw []byte) error {
			got = raw
			if fail {
				return errors.New("not an advert")
			}
			return nil
		},
	})
	advertBytes, _ := buildSelfAdvert(t, "Imported")

	resp := collectResponses(t, s, cmd(append([]byte{serial.CmdImportContact}, advertBytes[:97]...)...))
	if resp[0][0] != serial.RespCodeErr || resp[0][1] != serial.ErrCodeUnsupportedCmd || got != nil {
		t.Errorf("98-byte frame: %x, want UNSUPPORTED without an import", resp[0])
	}
	resp = collectResponses(t, s, cmd(append([]byte{serial.CmdImportContact}, advertBytes...)...))
	if resp[0][0] != serial.RespCodeOK || !bytes.Equal(got, advertBytes) {
		t.Errorf("import: %x, want OK with the advert passed on", resp[0])
	}
	fail = true
	resp = collectResponses(t, s, cmd(append([]byte{serial.CmdImportContact}, advertBytes...)...))
	if resp[0][0] != serial.RespCodeErr || resp[0][1] != serial.ErrCodeIllegalArg {
		t.Errorf("rejected import: %x, want ILLEGAL_ARG", resp[0])
	}
}

func TestImportContactBadData(t *testing.T) {
	s, _ := newTestServer()
	resp := collectResponses(t, s, cmd(serial.CmdImportContact, 0x01, 0x02, 0x03))
	if resp[0][0] != serial.RespCodeErr || resp[0][1] != serial.ErrCodeIllegalArg {
		t.Fatalf("expected IllegalArg, got %v", resp[0])
	}
}

func TestExportSelf(t *testing.T) {
	node := &fakeNode{clk: clock.New(), contacts: &stubStore{}}
	s := NewServer(Config{
		Node:       node,
		ExportSelf: func() []byte { return []byte{0xDE, 0xAD, 0xBE, 0xEF} },
	})
	// EXPORT_CONTACT with no pubkey -> export self.
	resp := collectResponses(t, s, cmd(serial.CmdExportContact))
	if resp[0][0] != serial.RespCodeExportContact || !bytes.Equal(resp[0][1:], []byte{0xDE, 0xAD, 0xBE, 0xEF}) {
		t.Fatalf("export self = %x", resp[0])
	}
}

func TestExportContactByKeyNotFound(t *testing.T) {
	node := &fakeNode{clk: clock.New(), contacts: &stubStore{}}
	s := NewServer(Config{Node: node, ExportSelf: func() []byte { return []byte{1} }})
	var id core.MeshCoreID
	resp := collectResponses(t, s, cmd(append([]byte{serial.CmdExportContact}, id[:]...)...))
	if resp[0][0] != serial.RespCodeErr || resp[0][1] != serial.ErrCodeNotFound {
		t.Fatalf("export saved contact should be NotFound, got %v", resp[0])
	}
}

func TestShareContactNotFound(t *testing.T) {
	s, _ := newTestServer()
	var id core.MeshCoreID
	resp := collectResponses(t, s, cmd(append([]byte{serial.CmdShareContact}, id[:]...)...))
	if resp[0][0] != serial.RespCodeErr || resp[0][1] != serial.ErrCodeNotFound {
		t.Fatalf("expected NotFound, got %v", resp[0])
	}
}

// Firmware exports and shares only contacts, from the advert it saved for each.
func TestShareAndExportSavedContacts(t *testing.T) {
	var withAdvert, without, stranger core.MeshCoreID
	withAdvert[0], without[0], stranger[0] = 1, 2, 3
	saved := map[core.MeshCoreID][]byte{withAdvert: {0x11, 0x00, 0xAA}, stranger: {0x11, 0x00, 0xBB}}
	store := &stubStore{list: []*contact.ContactInfo{{ID: withAdvert}, {ID: without}}}
	var shared []byte
	s := NewServer(Config{
		Node:          &fakeNode{clk: clock.New(), contacts: store},
		ContactAdvert: func(id core.MeshCoreID) []byte { return saved[id] },
		ShareContact: func(_ context.Context, advert []byte) error {
			shared = advert
			return nil
		},
	})
	tests := []struct {
		name string
		cmd  byte
		id   core.MeshCoreID
		want []byte
	}{
		{"export saved", serial.CmdExportContact, withAdvert, serial.EncodeExportContact(saved[withAdvert])},
		{"export unsaved", serial.CmdExportContact, without, serial.EncodeErr(serial.ErrCodeNotFound)},
		{"export non-contact", serial.CmdExportContact, stranger, serial.EncodeErr(serial.ErrCodeNotFound)},
		{"share saved", serial.CmdShareContact, withAdvert, serial.EncodeOK()},
		{"share unsaved", serial.CmdShareContact, without, serial.EncodeErr(serial.ErrCodeTableFull)},
		{"share non-contact", serial.CmdShareContact, stranger, serial.EncodeErr(serial.ErrCodeNotFound)},
	}
	for _, tt := range tests {
		resp := collectResponses(t, s, cmd(append([]byte{tt.cmd}, tt.id[:]...)...))
		if !bytes.Equal(resp[0], tt.want) {
			t.Errorf("%s: got %x, want %x", tt.name, resp[0], tt.want)
		}
	}
	if !bytes.Equal(shared, saved[withAdvert]) {
		t.Errorf("shared %x, want %x", shared, saved[withAdvert])
	}
}

func TestImportContactReportsAdvert(t *testing.T) {
	var gotPkt *codec.Packet
	var gotAdvert *codec.AdvertPayload
	s := NewServer(Config{
		Node:           &fakeNode{clk: clock.New(), contacts: &stubStore{}},
		AdvertImported: func(pkt *codec.Packet, advert *codec.AdvertPayload) { gotPkt, gotAdvert = pkt, advert },
	})
	advertBytes, pub := buildSelfAdvert(t, "Imported")
	collectResponses(t, s, cmd(append([]byte{serial.CmdImportContact}, advertBytes...)...))
	if gotPkt == nil || gotAdvert == nil || !bytes.Equal(gotAdvert.PubKey[:], pub) || !bytes.Equal(gotPkt.WriteTo(), advertBytes) {
		t.Errorf("AdvertImported got packet %v advert %v", gotPkt, gotAdvert)
	}
}

func TestSendLogin(t *testing.T) {
	var id core.MeshCoreID
	for i := range id {
		id[i] = byte(i + 1)
	}
	store := &stubStore{list: []*contact.ContactInfo{{ID: id, OutPathLen: 0xFF}}}
	var gotTo core.MeshCoreID
	var gotPass string
	s := NewServer(Config{
		Node: &fakeNode{clk: clock.New(), contacts: store},
		SendLogin: func(_ context.Context, to core.MeshCoreID, password string) error {
			gotTo, gotPass = to, password
			return nil
		},
	})
	payload := append([]byte{serial.CmdSendLogin}, id[:]...)
	payload = append(payload, []byte("secret")...)
	resp := collectResponses(t, s, cmd(payload...))
	if resp[0][0] != serial.RespCodeSent {
		t.Fatalf("expected SENT, got %v", resp[0])
	}
	if binary.LittleEndian.Uint32(resp[0][2:6]) != binary.LittleEndian.Uint32(id[:4]) {
		t.Error("SENT expected_ack should be the target pubkey prefix")
	}
	if gotTo != id || gotPass != "secret" {
		t.Errorf("SendLogin got to=%x pass=%q", gotTo, gotPass)
	}
}

func TestSendLoginUnknownContact(t *testing.T) {
	s := NewServer(Config{
		Node:      &fakeNode{clk: clock.New(), contacts: &stubStore{}},
		SendLogin: func(context.Context, core.MeshCoreID, string) error { return nil },
	})
	var id core.MeshCoreID
	resp := collectResponses(t, s, cmd(append([]byte{serial.CmdSendLogin}, id[:]...)...))
	if resp[0][0] != serial.RespCodeErr || resp[0][1] != serial.ErrCodeNotFound {
		t.Fatalf("expected NotFound, got %v", resp[0])
	}
}

func TestLoginSuccessPush(t *testing.T) {
	var handler func(any)
	s := NewServer(Config{
		Node:   &fakeNode{clk: clock.New(), contacts: &stubStore{}},
		Events: func(h func(any)) { handler = h },
	})
	var out bytes.Buffer
	sess := &session{srv: s, w: &out, ctx: context.Background()}
	s.addSession(sess)

	var from core.MeshCoreID
	from[0], from[5] = 0xAA, 0xBB
	handler(&event.LoginResponse{
		Event:            event.Event{From: from},
		Permissions:      3,
		AdminByte:        2, // a room server's guest
		ServerTimestamp:  12345,
		FirmwareVerLevel: 1,
	})
	handler(&event.LoginResponse{Event: event.Event{From: from}, Legacy: true})

	frames := decodeFrames(&out)
	if len(frames) != 2 || frames[0][0] != serial.PushCodeLoginSuccess || len(frames[0]) != 14 {
		t.Fatalf("expected 14-byte LoginSuccess, got %v", frames)
	}
	if frames[0][1] != 2 || !bytes.Equal(frames[0][2:8], from[:6]) {
		t.Errorf("is_admin/prefix wrong: %x", frames[0])
	}
	if binary.LittleEndian.Uint32(frames[0][8:12]) != 12345 || frames[0][12] != 3 || frames[0][13] != 1 {
		t.Errorf("server_ts/acl/fw fields wrong: %x", frames[0])
	}
	if want := append([]byte{serial.PushCodeLoginSuccess, 0}, from[:6]...); !bytes.Equal(frames[1], want) {
		t.Errorf("legacy LoginSuccess = %x, want %x", frames[1], want)
	}
}

func TestCliSendZeroAck(t *testing.T) {
	var id core.MeshCoreID
	id[0] = 0x11
	store := &stubStore{list: []*contact.ContactInfo{{ID: id, OutPathLen: 0xFF}}}
	var gotType uint8
	s := NewServer(Config{
		Node: &fakeNode{clk: clock.New(), contacts: store},
		SendDM: func(_ context.Context, _ core.MeshCoreID, _ string, txtType, _ uint8, onAck func()) (bool, error) {
			gotType = txtType
			if onAck != nil {
				t.Error("CLI send should not register an ACK callback")
			}
			return false, nil
		},
	})
	payload := append([]byte{serial.CmdSendTxtMsg, serial.TxtTypeCLI, 0, 0, 0, 0, 0}, id[:6]...)
	payload = append(payload, []byte("neighbors")...)
	resp := collectResponses(t, s, cmd(payload...))
	if resp[0][0] != serial.RespCodeSent {
		t.Fatalf("expected SENT, got %v", resp[0])
	}
	if binary.LittleEndian.Uint32(resp[0][2:6]) != 0 {
		t.Errorf("CLI SENT expected_ack should be 0, got %d", binary.LittleEndian.Uint32(resp[0][2:6]))
	}
	if gotType != serial.TxtTypeCLI {
		t.Errorf("txtType = %d, want CLI", gotType)
	}
}

// Firmware v1.18 accepts TXT_TYPE_CLI_COMMAND (3) from the app and sends it like
// type 1: no ACK tracking, expected_ack 0.
func TestCliCommandSendZeroAck(t *testing.T) {
	var id core.MeshCoreID
	id[0] = 0x11
	store := &stubStore{list: []*contact.ContactInfo{{ID: id, OutPathLen: 0xFF}}}
	var gotType uint8
	s := NewServer(Config{
		Node: &fakeNode{clk: clock.New(), contacts: store},
		SendDM: func(_ context.Context, _ core.MeshCoreID, _ string, txtType, _ uint8, onAck func()) (bool, error) {
			gotType = txtType
			if onAck != nil {
				t.Error("CLI command send should not register an ACK callback")
			}
			return false, nil
		},
	})
	payload := append([]byte{serial.CmdSendTxtMsg, serial.TxtTypeCLICommand, 0, 0, 0, 0, 0}, id[:6]...)
	payload = append(payload, []byte("get role")...)
	resp := collectResponses(t, s, cmd(payload...))
	if resp[0][0] != serial.RespCodeSent {
		t.Fatalf("expected SENT, got %v", resp[0])
	}
	if binary.LittleEndian.Uint32(resp[0][2:6]) != 0 {
		t.Errorf("expected_ack should be 0, got %d", binary.LittleEndian.Uint32(resp[0][2:6]))
	}
	if gotType != serial.TxtTypeCLICommand {
		t.Errorf("txtType = %d, want CLI command (3)", gotType)
	}
}

// Firmware only lets the app send plain, CLI data and CLI command text.
func TestSendTxtMsgUnsupportedType(t *testing.T) {
	var id core.MeshCoreID
	id[0] = 0x11
	store := &stubStore{list: []*contact.ContactInfo{{ID: id, OutPathLen: 0xFF}}}
	s := NewServer(Config{
		Node: &fakeNode{clk: clock.New(), contacts: store},
		SendDM: func(context.Context, core.MeshCoreID, string, uint8, uint8, func()) (bool, error) {
			t.Error("unsupported text type was sent")
			return false, nil
		},
	})
	for _, txtType := range []uint8{serial.TxtTypeSigned, 4} {
		payload := append([]byte{serial.CmdSendTxtMsg, txtType, 0, 0, 0, 0, 0}, id[:6]...)
		payload = append(payload, 'x')
		resp := collectResponses(t, s, cmd(payload...))
		if resp[0][0] != serial.RespCodeErr || resp[0][1] != serial.ErrCodeUnsupportedCmd {
			t.Errorf("txt type %d: expected UnsupportedCmd, got %v", txtType, resp[0])
		}
	}
}

func TestSendStatusReq(t *testing.T) {
	var id core.MeshCoreID
	id[0] = 0x22
	store := &stubStore{list: []*contact.ContactInfo{{ID: id, OutPathLen: 0xFF}}}
	var gotTo core.MeshCoreID
	s := NewServer(Config{
		Node:       &fakeNode{clk: clock.New(), contacts: store},
		SendStatus: func(_ context.Context, to core.MeshCoreID) error { gotTo = to; return nil },
	})
	resp := collectResponses(t, s, cmd(append([]byte{serial.CmdSendStatusReq}, id[:]...)...))
	if resp[0][0] != serial.RespCodeSent {
		t.Fatalf("expected SENT, got %v", resp[0])
	}
	if gotTo != id {
		t.Errorf("SendStatus got to=%x", gotTo)
	}
}

func TestSendStatusReqUnknownContact(t *testing.T) {
	s := NewServer(Config{
		Node:       &fakeNode{clk: clock.New(), contacts: &stubStore{}},
		SendStatus: func(context.Context, core.MeshCoreID) error { return nil },
	})
	var id core.MeshCoreID
	resp := collectResponses(t, s, cmd(append([]byte{serial.CmdSendStatusReq}, id[:]...)...))
	if resp[0][0] != serial.RespCodeErr || resp[0][1] != serial.ErrCodeNotFound {
		t.Fatalf("expected NotFound, got %v", resp[0])
	}
}

func TestStatusResponsePush(t *testing.T) {
	var handler func(any)
	s := NewServer(Config{
		Node:   &fakeNode{clk: clock.New(), contacts: &stubStore{}},
		Events: func(h func(any)) { handler = h },
	})
	var out bytes.Buffer
	sess := &session{srv: s, w: &out, ctx: context.Background()}
	s.addSession(sess)

	var from core.MeshCoreID
	from[0], from[3] = 0x77, 0x88
	blob := bytes.Repeat([]byte{0xEE}, 56) // RepeaterStats is 56 bytes
	handler(&event.StatusResponse{Event: event.Event{From: from}, Data: blob})

	frames := decodeFrames(&out)
	if len(frames) != 1 || frames[0][0] != serial.PushCodeStatusResponse || len(frames[0]) != 8+56 {
		t.Fatalf("expected 64-byte StatusResponse, got %v", frames)
	}
	if !bytes.Equal(frames[0][2:8], from[:6]) || !bytes.Equal(frames[0][8:], blob) {
		t.Errorf("prefix/blob mismatch: %x", frames[0][:8])
	}
}

func TestSendTelemetryReqRemote(t *testing.T) {
	var id core.MeshCoreID
	id[0] = 0x33
	store := &stubStore{list: []*contact.ContactInfo{{ID: id, OutPathLen: 0xFF}}}
	var gotTo core.MeshCoreID
	s := NewServer(Config{
		Node: &fakeNode{clk: clock.New(), contacts: store},
		SendTelemetry: func(_ context.Context, to core.MeshCoreID) (uint32, error) {
			gotTo = to
			return 4242, nil
		},
	})
	// [code][3 reserved][pubkey 32]
	payload := append([]byte{serial.CmdSendTelemetryReq, 0, 0, 0}, id[:]...)
	resp := collectResponses(t, s, cmd(payload...))
	if resp[0][0] != serial.RespCodeSent {
		t.Fatalf("expected SENT, got %v", resp[0])
	}
	if binary.LittleEndian.Uint32(resp[0][2:6]) != 4242 {
		t.Errorf("SENT expected_ack should be the request tag 4242")
	}
	if gotTo != id {
		t.Errorf("SendTelemetry got to=%x", gotTo)
	}
}

func TestSendTelemetrySelf(t *testing.T) {
	var pk [32]byte
	pk[0] = 0xCC
	s := NewServer(Config{Node: &fakeNode{pk: pk, clk: clock.New(), contacts: &stubStore{}}})
	// Self request: [code] + 3 bytes, len 4.
	resp := collectResponses(t, s, cmd(serial.CmdSendTelemetryReq, 0, 0, 0))
	if resp[0][0] != serial.PushCodeTelemetryResponse || len(resp[0]) != 12 {
		t.Fatalf("expected self TelemetryResponse (12 bytes), got %v", resp[0])
	}
	if !bytes.Equal(resp[0][2:8], pk[:6]) {
		t.Error("self telemetry prefix should be our own pubkey")
	}
	// Firmware always adds the battery voltage: channel 1, LPP voltage (116),
	// in 0.01 V units. Its float math turns 4200 mV into 4.19 V.
	if !bytes.Equal(resp[0][8:], []byte{1, 116, 0x01, 0xA3}) {
		t.Errorf("self telemetry LPP = %x, want 0174 01a3", resp[0][8:])
	}
}

func TestSendTelemetryReqUnknownContact(t *testing.T) {
	s := NewServer(Config{
		Node:          &fakeNode{clk: clock.New(), contacts: &stubStore{}},
		SendTelemetry: func(context.Context, core.MeshCoreID) (uint32, error) { return 0, nil },
	})
	var id core.MeshCoreID
	payload := append([]byte{serial.CmdSendTelemetryReq, 0, 0, 0}, id[:]...)
	resp := collectResponses(t, s, cmd(payload...))
	if resp[0][0] != serial.RespCodeErr || resp[0][1] != serial.ErrCodeNotFound {
		t.Fatalf("expected NotFound, got %v", resp[0])
	}
}

func TestTelemetryResponsePush(t *testing.T) {
	var handler func(any)
	s := NewServer(Config{
		Node:   &fakeNode{clk: clock.New(), contacts: &stubStore{}},
		Events: func(h func(any)) { handler = h },
	})
	var out bytes.Buffer
	sess := &session{srv: s, w: &out, ctx: context.Background()}
	s.addSession(sess)

	var from core.MeshCoreID
	from[0] = 0x55
	data := []byte{0x01, 0x02, 0x03}
	handler(&event.TelemetryResponse{Event: event.Event{From: from}, Data: data})

	frames := decodeFrames(&out)
	if len(frames) != 1 || frames[0][0] != serial.PushCodeTelemetryResponse {
		t.Fatalf("expected TelemetryResponse push, got %v", frames)
	}
	if !bytes.Equal(frames[0][2:8], from[:6]) || !bytes.Equal(frames[0][8:], data) {
		t.Errorf("prefix/data mismatch: %x", frames[0])
	}
}

func TestSendTracePath(t *testing.T) {
	var gotTag, gotAuth uint32
	var gotFlags uint8
	var gotPath []byte
	s := NewServer(Config{
		Node: &fakeNode{clk: clock.New(), contacts: &stubStore{}},
		SendTrace: func(_ context.Context, tag, authCode uint32, flags uint8, path []byte) error {
			gotTag, gotAuth, gotFlags, gotPath = tag, authCode, flags, path
			return nil
		},
	})
	payload := []byte{serial.CmdSendTracePath}
	payload = binary.LittleEndian.AppendUint32(payload, 0xAABBCCDD) // tag
	payload = binary.LittleEndian.AppendUint32(payload, 0x11223344) // auth
	payload = append(payload, 0x00, 0xAA, 0xBB)                     // flags + 2 relay hashes

	resp := collectResponses(t, s, cmd(payload...))
	if resp[0][0] != serial.RespCodeSent {
		t.Fatalf("expected SENT, got %v", resp[0])
	}
	if binary.LittleEndian.Uint32(resp[0][2:6]) != 0xAABBCCDD {
		t.Error("SENT expected_ack should be the tag")
	}
	if gotTag != 0xAABBCCDD || gotAuth != 0x11223344 || gotFlags != 0 || !bytes.Equal(gotPath, []byte{0xAA, 0xBB}) {
		t.Errorf("SendTrace got tag=%x auth=%x flags=%d path=%x", gotTag, gotAuth, gotFlags, gotPath)
	}
}

func TestSendTracePathShort(t *testing.T) {
	s := NewServer(Config{
		Node:      &fakeNode{clk: clock.New(), contacts: &stubStore{}},
		SendTrace: func(context.Context, uint32, uint32, uint8, []byte) error { return nil },
	})
	resp := collectResponses(t, s, cmd(serial.CmdSendTracePath, 0, 0, 0, 0, 0, 0, 0, 0, 0))
	if resp[0][0] != serial.RespCodeErr || resp[0][1] != serial.ErrCodeIllegalArg {
		t.Fatalf("expected IllegalArg, got %v", resp[0])
	}
}

func TestTraceDataPush(t *testing.T) {
	var handler func(any)
	s := NewServer(Config{
		Node:   &fakeNode{clk: clock.New(), contacts: &stubStore{}},
		Events: func(h func(any)) { handler = h },
	})
	var out bytes.Buffer
	sess := &session{srv: s, w: &out, ctx: context.Background()}
	s.addSession(sess)

	handler(&event.TraceReceived{
		Event:      event.Event{RawPacket: &codec.Packet{SNR: 7}},
		Tag:        0xAABBCCDD,
		AuthCode:   0x11223344,
		Flags:      0x00,
		SNRs:       []int8{5, -3},
		PathHashes: []byte{0xAA, 0xBB},
	})

	frames := decodeFrames(&out)
	if len(frames) != 1 || frames[0][0] != serial.PushCodeTraceData {
		t.Fatalf("expected TraceData push, got %v", frames)
	}
	f := frames[0] // [code][rsvd][path_len][flags][tag][auth][hashes][snrs][last_snr]
	if f[2] != 2 || f[3] != 0 {
		t.Errorf("path_len/flags = %d/%d", f[2], f[3])
	}
	if binary.LittleEndian.Uint32(f[4:8]) != 0xAABBCCDD || binary.LittleEndian.Uint32(f[8:12]) != 0x11223344 {
		t.Error("tag/auth wrong")
	}
	if !bytes.Equal(f[12:14], []byte{0xAA, 0xBB}) || int8(f[14]) != 5 || int8(f[15]) != -3 || int8(f[16]) != 7 {
		t.Errorf("hashes/snrs/lastSnr wrong: %x", f[12:])
	}
}

func TestSendBinaryReq(t *testing.T) {
	var id core.MeshCoreID
	id[0] = 0x33
	store := &stubStore{list: []*contact.ContactInfo{{ID: id, OutPathLen: 0xFF}}}
	var gotTo core.MeshCoreID
	var gotData []byte
	s := NewServer(Config{
		Node: &fakeNode{clk: clock.New(), contacts: store},
		SendBinaryReq: func(_ context.Context, to core.MeshCoreID, data []byte) (uint32, bool, error) {
			gotTo, gotData = to, data
			return 0x01020304, true, nil
		},
	})

	// [50][pubkey 32][request data]
	payload := append(append([]byte{serial.CmdSendBinaryReq}, id[:]...), 0x06, 0x00, 0x05)
	resp := collectResponses(t, s, cmd(payload...))
	if resp[0][0] != serial.RespCodeSent || resp[0][1] != serial.SentTypeFlood {
		t.Fatalf("expected flood SENT, got %v", resp[0])
	}
	if binary.LittleEndian.Uint32(resp[0][2:6]) != 0x01020304 {
		t.Errorf("SENT tag = %08x, want the request tag", binary.LittleEndian.Uint32(resp[0][2:6]))
	}
	if gotTo != id || !bytes.Equal(gotData, []byte{0x06, 0x00, 0x05}) {
		t.Errorf("SendBinaryReq got to=%x data=%x", gotTo[:4], gotData)
	}
}

func TestSendBinaryReqErrors(t *testing.T) {
	var known, unknown core.MeshCoreID
	known[0], unknown[0] = 0x33, 0x44
	store := &stubStore{list: []*contact.ContactInfo{{ID: known, OutPathLen: 0xFF}}}
	send := func(context.Context, core.MeshCoreID, []byte) (uint32, bool, error) { return 1, false, nil }

	for _, tc := range []struct {
		name    string
		cfgSend func(context.Context, core.MeshCoreID, []byte) (uint32, bool, error)
		payload []byte
		wantErr uint8
	}{
		{"no callback", nil, append(append([]byte{serial.CmdSendBinaryReq}, known[:]...), 1), serial.ErrCodeUnsupportedCmd},
		{"unknown contact", send, append(append([]byte{serial.CmdSendBinaryReq}, unknown[:]...), 1), serial.ErrCodeNotFound},
		{"no request data", send, append([]byte{serial.CmdSendBinaryReq}, known[:]...), serial.ErrCodeIllegalArg},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := NewServer(Config{Node: &fakeNode{clk: clock.New(), contacts: store}, SendBinaryReq: tc.cfgSend})
			resp := collectResponses(t, s, cmd(tc.payload...))
			if resp[0][0] != serial.RespCodeErr || resp[0][1] != tc.wantErr {
				t.Errorf("expected error %d, got %v", tc.wantErr, resp[0])
			}
		})
	}
}

// Matched binary responses and unmatched ones (sensor pushes) both reach the
// app as PUSH_CODE_BINARY_RESPONSE: [code][reserved][tag u32][body].
func TestBinaryResponsePush(t *testing.T) {
	for _, tc := range []struct {
		name string
		evt  func(tag uint32, body []byte) any
	}{
		{"matched", func(tag uint32, body []byte) any { return &event.BinaryResponse{Tag: tag, Data: body} }},
		{"unhandled", func(tag uint32, body []byte) any { return &event.UnhandledResponse{Tag: tag, Content: body} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var handler func(any)
			s := NewServer(Config{
				Node:   &fakeNode{clk: clock.New(), contacts: &stubStore{}},
				Events: func(h func(any)) { handler = h },
			})
			var out bytes.Buffer
			s.addSession(&session{srv: s, w: &out, ctx: context.Background()})

			handler(tc.evt(0xA1B2C3D4, []byte{0x01, 0x02}))

			frames := decodeFrames(&out)
			want := []byte{serial.PushCodeBinaryResponse, 0, 0xD4, 0xC3, 0xB2, 0xA1, 0x01, 0x02}
			if len(frames) != 1 || !bytes.Equal(frames[0], want) {
				t.Errorf("got %x, want %x", frames, want)
			}
		})
	}
}

func TestLoginFailedPush(t *testing.T) {
	var handler func(any)
	s := NewServer(Config{
		Node:   &fakeNode{clk: clock.New(), contacts: &stubStore{}},
		Events: func(h func(any)) { handler = h },
	})
	var out bytes.Buffer
	s.addSession(&session{srv: s, w: &out, ctx: context.Background()})

	var from core.MeshCoreID
	copy(from[:], []byte{1, 2, 3, 4, 5, 6, 7})
	handler(&event.LoginFailed{Event: event.Event{From: from}})

	frames := decodeFrames(&out)
	want := []byte{serial.PushCodeLoginFail, 0, 1, 2, 3, 4, 5, 6}
	if len(frames) != 1 || !bytes.Equal(frames[0], want) {
		t.Errorf("got %x, want %x", frames, want)
	}
}

func TestSendAnonReq(t *testing.T) {
	var to core.MeshCoreID
	to[0] = 0x55
	var gotTo core.MeshCoreID
	var gotData []byte
	s := NewServer(Config{
		Node: &fakeNode{clk: clock.New(), contacts: &stubStore{}}, // not a contact
		SendAnonReq: func(_ context.Context, id core.MeshCoreID, data []byte) (uint32, bool, error) {
			gotTo, gotData = id, data
			return 0x0A0B0C0D, false, nil
		},
	})
	payload := append(append([]byte{serial.CmdSendAnonReq}, to[:]...), 0x07, 0x00)
	resp := collectResponses(t, s, cmd(payload...))
	if resp[0][0] != serial.RespCodeSent || resp[0][1] != serial.SentTypeDirect {
		t.Fatalf("expected direct SENT, got %v", resp[0])
	}
	if binary.LittleEndian.Uint32(resp[0][2:6]) != 0x0A0B0C0D {
		t.Errorf("SENT tag = %08x", binary.LittleEndian.Uint32(resp[0][2:6]))
	}
	if gotTo != to || !bytes.Equal(gotData, []byte{0x07, 0x00}) {
		t.Errorf("SendAnonReq got to=%x data=%x", gotTo[:2], gotData)
	}

	for _, tc := range []struct {
		name    string
		cfg     Config
		payload []byte
		wantErr uint8
	}{
		{"no callback", Config{Node: &fakeNode{clk: clock.New(), contacts: &stubStore{}}}, payload, serial.ErrCodeUnsupportedCmd},
		{"no request data", Config{Node: &fakeNode{clk: clock.New(), contacts: &stubStore{}},
			SendAnonReq: func(context.Context, core.MeshCoreID, []byte) (uint32, bool, error) { return 1, false, nil }},
			append([]byte{serial.CmdSendAnonReq}, to[:]...), serial.ErrCodeIllegalArg},
		{"send fails", Config{Node: &fakeNode{clk: clock.New(), contacts: &stubStore{}},
			SendAnonReq: func(context.Context, core.MeshCoreID, []byte) (uint32, bool, error) {
				return 0, false, errors.New("full")
			}},
			payload, serial.ErrCodeTableFull},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp := collectResponses(t, NewServer(tc.cfg), cmd(tc.payload...))
			if resp[0][0] != serial.RespCodeErr || resp[0][1] != tc.wantErr {
				t.Errorf("expected error %d, got %v", tc.wantErr, resp[0])
			}
		})
	}
}

func TestReceivedMessagesReportRoute(t *testing.T) {
	flood := &codec.Packet{Header: codec.RouteTypeFlood, PathLen: 0x43, SNR: 22}
	direct := &codec.Packet{Header: codec.RouteTypeDirect, PathLen: 2, SNR: -8}

	for _, tc := range []struct {
		name    string
		pkt     *codec.Packet
		pathLen uint8
		snr     int8
	}{
		{"flood", flood, 0x43, 22},
		{"direct", direct, serial.PathLenUnknown, -8},
		{"no packet", nil, serial.PathLenUnknown, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var handler func(any)
			s := NewServer(Config{
				Node:   &fakeNode{clk: clock.New(), contacts: &stubStore{}},
				Events: func(h func(any)) { handler = h },
			})
			handler(&event.GroupTextReceived{
				Event:           event.Event{RawPacket: tc.pkt},
				ChannelKey:      crypto.DefaultChannelKey,
				SenderTimestamp: 1234,
				Message:         "hey",
			})
			handler(&event.TextMessageReceived{Event: event.Event{RawPacket: tc.pkt}, Message: "hi"})

			for _, qm := range s.queue {
				if qm.pathLen != tc.pathLen || qm.snr != tc.snr {
					t.Errorf("path_len/snr = %#x/%d, want %#x/%d", qm.pathLen, qm.snr, tc.pathLen, tc.snr)
				}
			}
			if s.queue[0].senderTS != 1234 {
				t.Errorf("channel timestamp = %d, want the sender's", s.queue[0].senderTS)
			}
		})
	}
}

// connectForRxLogs serves one app over an unbuffered pipe and waits until the
// session exists.
func connectForRxLogs(t *testing.T) (*Server, net.Conn) {
	t.Helper()
	s := NewServer(Config{Node: &fakeNode{clk: clock.New(), contacts: &stubStore{}}})
	app, conn := net.Pipe()
	t.Cleanup(func() { app.Close(); conn.Close() })
	go s.Serve(context.Background(), conn)
	for deadline := time.Now().Add(2 * time.Second); len(s.connectedSessions()) == 0; {
		if time.Now().After(deadline) {
			t.Fatal("session did not start")
		}
		time.Sleep(time.Millisecond)
	}
	app.SetDeadline(time.Now().Add(2 * time.Second))
	return s, app
}

func TestMonitorPacketSendsLogRxData(t *testing.T) {
	s, app := connectForRxLogs(t)
	pkt := codec.NewPacket(codec.PayloadTypeGrpTxt, codec.RouteTypeFlood, []byte{1, 2, 3})
	pkt.PathLen, pkt.PathHashSize, pkt.Path, pkt.SNR = 1, 1, []byte{0x42}, -6

	s.MonitorPacket(codec.NewPacket(codec.PayloadTypeAck, codec.RouteTypeFlood, []byte{9}), transport.PacketSourceLocal)
	s.MonitorPacket(pkt, transport.PacketSourceMQTT)
	go s.pushToSessions(serial.EncodeMsgWaiting()) // blocks until the app reads

	fr := serial.NewFrameReader(app)
	_, first, err := fr.ReadFrame()
	if err != nil {
		t.Fatal(err)
	}
	if first[0] != serial.PushCodeLogRxData || int8(first[1]) != -6 || first[2] != 0 {
		t.Fatalf("first frame = %x, want LOG_RX_DATA for the received packet", first)
	}
	var got codec.Packet
	if err := got.ReadFrom(first[3:]); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Path, pkt.Path) || !bytes.Equal(got.Payload, pkt.Payload) {
		t.Errorf("logged packet = %+v", got)
	}
	_, second, err := fr.ReadFrame()
	if err != nil {
		t.Fatal(err)
	}
	if second[0] != serial.PushCodeMsgWaiting {
		t.Errorf("second frame = %x, want MSG_WAITING after the log", second)
	}
}

func TestMonitorPacketDoesNotBlockOnStalledApp(t *testing.T) {
	s, _ := connectForRxLogs(t) // nothing reads the pipe
	pkt := codec.NewPacket(codec.PayloadTypeAck, codec.RouteTypeFlood, []byte{1})

	done := make(chan struct{})
	go func() {
		defer close(done)
		for range maxQueuedRxLogs * 3 {
			s.MonitorPacket(pkt, transport.PacketSourceMQTT)
		}
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("MonitorPacket blocked on a stalled app")
	}
	sess := s.connectedSessions()[0]
	sess.rxLogMu.Lock()
	defer sess.rxLogMu.Unlock()
	if len(sess.rxLogs) > maxQueuedRxLogs {
		t.Errorf("queued %d frames, limit is %d", len(sess.rxLogs), maxQueuedRxLogs)
	}
}
