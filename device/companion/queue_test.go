package companion

import (
	"testing"

	"github.com/kabili207/meshcore-go/core"
	"github.com/kabili207/meshcore-go/core/clock"
	"github.com/kabili207/meshcore-go/core/codec"
	"github.com/kabili207/meshcore-go/core/codec/serial"
	"github.com/kabili207/meshcore-go/core/crypto"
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
