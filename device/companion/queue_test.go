package companion

import (
	"bytes"
	"context"
	"testing"

	"github.com/kabili207/meshcore-go/core"
	"github.com/kabili207/meshcore-go/core/clock"
	"github.com/kabili207/meshcore-go/core/codec"
	"github.com/kabili207/meshcore-go/core/codec/serial"
	"github.com/kabili207/meshcore-go/core/crypto"
	"github.com/kabili207/meshcore-go/device/contact"
	"github.com/kabili207/meshcore-go/device/event"
)

func newQueueServer() (*Server, func(any)) {
	var handler func(any)
	node := &fakeNode{clk: clock.New(), contacts: &stubStore{}}
	s := NewServer(Config{Node: node, Events: func(h func(any)) { handler = h }})
	return s, handler
}

func drain(t *testing.T, s *Server) [][]byte {
	t.Helper()
	var msgs [][]byte
	for {
		resp := collectResponses(t, s, cmd(serial.CmdSyncNextMessage))
		if resp[0][0] == serial.RespCodeNoMoreMessages {
			return msgs
		}
		msgs = append(msgs, resp[0])
	}
}

// Firmware onSignedMessageRecv queues the 4-byte author prefix ahead of the
// text, and the app strips it back off.
func TestSignedMessageCarriesAuthorPrefix(t *testing.T) {
	s, handler := newQueueServer()
	var room core.MeshCoreID
	room[0] = 0x77
	handler(&event.TextMessageReceived{
		Event:              event.Event{From: room},
		Message:            "post",
		TxtType:            codec.TxtTypeSigned,
		SenderPubKeyPrefix: []byte{1, 2, 3, 4},
	})
	msgs := drain(t, s)
	if len(msgs) != 1 {
		t.Fatalf("got %d messages", len(msgs))
	}
	if got := string(msgs[0][13:]); got != "\x01\x02\x03\x04post" {
		t.Errorf("text = %q, want author prefix then post", got)
	}
}

// Firmware addToOfflineQueue: a full queue drops its oldest channel message
// for the new one, or the new message when it holds no channel messages.
func TestOfflineQueueCap(t *testing.T) {
	s, handler := newQueueServer()
	dm := func(text string) {
		handler(&event.TextMessageReceived{Message: text})
	}
	ch := func(text string) {
		handler(&event.GroupTextReceived{ChannelKey: crypto.DefaultChannelKey, Message: text})
	}

	ch("c0")
	ch("c1")
	for range offlineQueueSize - 2 {
		dm("d")
	}
	dm("evicts c0")
	dm("evicts c1")
	dm("dropped")

	msgs := drain(t, s)
	if len(msgs) != offlineQueueSize {
		t.Fatalf("queued %d, want %d", len(msgs), offlineQueueSize)
	}
	for i, m := range msgs {
		if m[0] != serial.RespCodeContactMsgRecv {
			t.Errorf("message %d is a channel message: %x", i, m)
		}
	}
	if got := string(msgs[len(msgs)-1][13:]); got != "evicts c1" {
		t.Errorf("last message = %q, want %q", got, "evicts c1")
	}
}

// Firmware CMD_GET_ADVERT_PATH answers from the inbound paths of recent
// adverts, matched on the first 7 bytes of the key.
func TestGetAdvertPath(t *testing.T) {
	s, handler := newQueueServer()
	var id core.MeshCoreID
	id[0], id[6] = 0x51, 0x52

	advert := func(pathLen uint8, path ...byte) {
		handler(&event.AdvertReceived{
			Event:   event.Event{RawPacket: &codec.Packet{PathLen: pathLen, Path: path}},
			Contact: &contact.ContactInfo{ID: id},
			IsNew:   true,
		})
	}
	advert(2, 0xA1, 0xA2)
	advert(0x41, 0xB1, 0xB2) // re-heard over one 2-byte hop: replaces the entry

	resp := collectResponses(t, s, cmd(append([]byte{serial.CmdGetAdvertPath, 0}, id[:]...)...))
	got := resp[0]
	if got[0] != serial.RespCodeAdvertPath || len(got) != 8 || got[5] != 0x41 || got[6] != 0xB1 || got[7] != 0xB2 {
		t.Errorf("ADVERT_PATH = %x", got)
	}

	other := id
	other[6] = 0
	resp = collectResponses(t, s, cmd(append([]byte{serial.CmdGetAdvertPath, 0}, other[:]...)...))
	if resp[0][0] != serial.RespCodeErr || resp[0][1] != serial.ErrCodeNotFound {
		t.Errorf("unknown node: %x, want NOT_FOUND", resp[0])
	}
}

// Firmware onChannelDataRecv queues RESP_CODE_CHANNEL_DATA_RECV, and
// isChannelMsg counts it, so a full queue evicts it like channel text.
func TestChannelDataQueued(t *testing.T) {
	s, handler := newQueueServer()
	handler(&event.GroupDataReceived{
		Event:      event.Event{RawPacket: &codec.Packet{PathLen: 3, SNR: -8}},
		ChannelKey: crypto.DefaultChannelKey,
		DataType:   0x1234,
		Data:       []byte{9, 8, 7},
	})
	msgs := drain(t, s)
	want := []byte{serial.RespCodeChannelDataRecv, 0xF8, 0, 0, 0, 3, 0x34, 0x12, 3, 9, 8, 7}
	if len(msgs) != 1 || !bytes.Equal(msgs[0], want) {
		t.Errorf("queued %x, want %x", msgs, want)
	}
}

func TestChannelDataEvicted(t *testing.T) {
	s, handler := newQueueServer()
	handler(&event.GroupDataReceived{ChannelKey: crypto.DefaultChannelKey, Data: []byte{1}})
	for range offlineQueueSize {
		handler(&event.TextMessageReceived{Message: "d"})
	}
	for _, m := range drain(t, s) {
		if m[0] == serial.RespCodeChannelDataRecv {
			t.Fatal("datagram kept in a full queue, want it evicted for a DM")
		}
	}
}

func TestSendChannelData(t *testing.T) {
	var gotKey, gotData, gotPath []byte
	var gotType uint16
	var gotPathLen uint8
	node := &fakeNode{clk: clock.New(), contacts: &stubStore{}}
	s := NewServer(Config{
		Node: node,
		SendChannelData: func(_ context.Context, key []byte, dataType uint16, data []byte) error {
			gotKey, gotType, gotData = key, dataType, bytes.Clone(data)
			return nil
		},
		SendChannelDataPath: func(_ context.Context, _ []byte, pathLen uint8, path []byte, _ uint16, _ []byte) error {
			gotPathLen, gotPath = pathLen, bytes.Clone(path)
			return nil
		},
	})
	tests := []struct {
		name string
		cmd  []byte
		want []byte
	}{
		{"flood", []byte{serial.CmdSendChannelData, 0, 0xFF, 0x34, 0x12, 1, 2}, serial.EncodeOK()},
		{"direct path", []byte{serial.CmdSendChannelData, 0, 0x41, 0xAA, 0xBB, 0x34, 0x12, 9}, serial.EncodeOK()},
		{"bad path len", []byte{serial.CmdSendChannelData, 0, 0xC1, 0xAA, 0x34, 0x12}, serial.EncodeErr(serial.ErrCodeIllegalArg)},
		{"path cut short", []byte{serial.CmdSendChannelData, 0, 3, 0xAA, 0xBB}, serial.EncodeErr(serial.ErrCodeIllegalArg)},
		{"reserved type", []byte{serial.CmdSendChannelData, 0, 0xFF, 0, 0}, serial.EncodeErr(serial.ErrCodeIllegalArg)},
		{"no channel", []byte{serial.CmdSendChannelData, 5, 0xFF, 1, 0}, serial.EncodeErr(serial.ErrCodeNotFound)},
		{"short", []byte{serial.CmdSendChannelData, 0, 0xFF}, serial.EncodeErr(serial.ErrCodeIllegalArg)},
	}
	for _, tt := range tests {
		resp := collectResponses(t, s, cmd(tt.cmd...))
		if !bytes.Equal(resp[0], tt.want) {
			t.Errorf("%s: got %x, want %x", tt.name, resp[0], tt.want)
		}
	}
	if !bytes.Equal(gotKey, crypto.DefaultChannelKey) || gotType != 0x1234 || !bytes.Equal(gotData, []byte{1, 2}) {
		t.Errorf("sent key=%x type=%#x data=%x", gotKey, gotType, gotData)
	}
	if gotPathLen != 0x41 || !bytes.Equal(gotPath, []byte{0xAA, 0xBB}) {
		t.Errorf("direct path_len=%#x path=%x, want 0x41 aabb", gotPathLen, gotPath)
	}
}
