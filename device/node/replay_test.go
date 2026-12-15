package node

import (
	"testing"

	"github.com/kabili207/meshcore-go/core/codec"
	"github.com/kabili207/meshcore-go/core/crypto"
	"github.com/kabili207/meshcore-go/device/room"
	"github.com/kabili207/meshcore-go/transport"
)

// buildAddressed encrypts content from client to b and wraps it as a direct
// packet of the given payload type.
func buildAddressed(t *testing.T, b *BaseNode, client *crypto.KeyPair, payloadType uint8, content []byte) *codec.Packet {
	t.Helper()
	pub := b.PublicKey()
	secret, err := crypto.ComputeSharedSecret(client.PrivateKey, pub[:])
	if err != nil {
		t.Fatal(err)
	}
	encrypted, err := crypto.EncryptAddressedWithSecret(content, secret)
	if err != nil {
		t.Fatal(err)
	}
	mac, ciphertext := codec.SplitMAC(encrypted)
	payload := codec.BuildAddressedPayload(b.ID().Hash(), clientID(client).Hash(), mac, ciphertext)
	return &codec.Packet{
		Header:  (payloadType << codec.PHTypeShift) | codec.RouteTypeDirect,
		Payload: payload,
	}
}

func cliAt(ts uint32, cmd string) []byte {
	return codec.BuildTxtMsgContent(ts, codec.TxtTypeCLI, 0, cmd, nil)
}

func countSent(ct *captureTransport, payloadType uint8) int {
	n := 0
	for _, p := range ct.snapshot() {
		if p.PayloadType() == payloadType {
			n++
		}
	}
	return n
}

// reflect turns a packet the node sent to the client into one that appears to
// come from the client, by swapping the destination and source hashes. Both
// directions use the same ECDH secret, so it still decrypts.
func reflect(sent *codec.Packet) *codec.Packet {
	payload := append([]byte(nil), sent.Payload...)
	payload[0], payload[1] = payload[1], payload[0]
	return &codec.Packet{
		Header:  (codec.PayloadTypeTxtMsg << codec.PHTypeShift) | codec.RouteTypeDirect,
		Payload: payload,
	}
}

func lastSent(ct *captureTransport, payloadType uint8) *codec.Packet {
	var last *codec.Packet
	for _, p := range ct.snapshot() {
		if p.PayloadType() == payloadType {
			last = p
		}
	}
	return last
}

func TestRepeaterCLI_OldTimestampRejected(t *testing.T) {
	n, ct := newTestRepeater(t, "adminpw", "guestpw")
	client, _ := crypto.GenerateKeyPair()
	loginAdmin(t, n, client)

	n.base.processPacket(buildAddressed(t, n.base, client, codec.PayloadTypeTxtMsg, cliAt(300, "set name A")), transport.PacketSourceMQTT)
	n.base.processPacket(buildAddressed(t, n.base, client, codec.PayloadTypeTxtMsg, cliAt(250, "set name B")), transport.PacketSourceMQTT)

	if n.appData.Name != "A" {
		t.Errorf("name = %q, want A: an older command ran", n.appData.Name)
	}
	if got := countSent(ct, codec.PayloadTypeTxtMsg); got != 1 {
		t.Errorf("sent %d CLI replies, want 1", got)
	}
}

// Firmware treats a repeated timestamp as a retry of a command it already ran.
func TestRepeaterCLI_EqualTimestampNotRunAgain(t *testing.T) {
	n, ct := newTestRepeater(t, "adminpw", "guestpw")
	client, _ := crypto.GenerateKeyPair()
	loginAdmin(t, n, client)

	n.base.processPacket(buildAddressed(t, n.base, client, codec.PayloadTypeTxtMsg, cliAt(300, "set name A")), transport.PacketSourceMQTT)
	n.base.processPacket(buildAddressed(t, n.base, client, codec.PayloadTypeTxtMsg, cliAt(300, "set name C")), transport.PacketSourceMQTT)

	if n.appData.Name != "A" {
		t.Errorf("name = %q, want A: a retry ran as a new command", n.appData.Name)
	}
	if got := countSent(ct, codec.PayloadTypeTxtMsg); got != 1 {
		t.Errorf("sent %d CLI replies, want 1", got)
	}
}

func TestRepeaterCLI_ReflectedReplyIgnored(t *testing.T) {
	n, ct := newTestRepeater(t, "adminpw", "guestpw")
	client, _ := crypto.GenerateKeyPair()
	loginAdmin(t, n, client)

	n.base.processPacket(buildAddressed(t, n.base, client, codec.PayloadTypeTxtMsg, cliAt(300, "get role")), transport.PacketSourceMQTT)
	reply := lastSent(ct, codec.PayloadTypeTxtMsg)
	if reply == nil {
		t.Fatal("expected a CLI reply")
	}

	n.base.processPacket(reflect(reply), transport.PacketSourceMQTT)

	if got := countSent(ct, codec.PayloadTypeTxtMsg); got != 1 {
		t.Errorf("sent %d CLI replies, want 1: the reflected reply ran as a command", got)
	}
}

// A packet of another type relabeled as TXT_MSG has binary bytes after its text.
func TestRepeaterCLI_DirtyPaddingIgnored(t *testing.T) {
	n, ct := newTestRepeater(t, "adminpw", "guestpw")
	client, _ := crypto.GenerateKeyPair()
	loginAdmin(t, n, client)

	content := append(cliAt(300, "get role"), 0x00, 0x00, 0x09)
	n.base.processPacket(buildAddressed(t, n.base, client, codec.PayloadTypeTxtMsg, content), transport.PacketSourceMQTT)

	if got := countSent(ct, codec.PayloadTypeTxtMsg); got != 0 {
		t.Errorf("sent %d CLI replies, want 0", got)
	}
}

func TestRepeaterRequest_Replay(t *testing.T) {
	n, ct := newTestRepeater(t, "adminpw", "guestpw")
	client, _ := crypto.GenerateKeyPair()
	loginAdmin(t, n, client)
	base := countResponses(ct)

	send := func(tag uint32, data []byte) {
		n.base.processPacket(buildRepeaterReq(t, n, client, tag, codec.ReqTypeGetStats, data), transport.PacketSourceMQTT)
	}
	send(500, nil)
	send(400, nil)
	send(500, []byte{1}) // same tag, different bytes, so not caught by dedup
	if got := countResponses(ct) - base; got != 1 {
		t.Fatalf("sent %d responses, want 1", got)
	}
	send(501, nil)
	if got := countResponses(ct) - base; got != 2 {
		t.Errorf("sent %d responses, want 2: a newer request was refused", got)
	}
}

func TestRepeaterRequest_RefusedDoesNotAdvance(t *testing.T) {
	n, ct := newTestRepeater(t, "adminpw", "guestpw")
	guest, _ := crypto.GenerateKeyPair()
	n.base.processPacket(buildRepeaterLogin(t, n, guest, 100, "guestpw"), transport.PacketSourceMQTT)
	base := countResponses(ct)

	// Firmware only advances last_req_timestamp when a request gets a reply, so
	// a refused access-list request leaves its tag usable.
	n.base.processPacket(buildRepeaterReq(t, n, guest, 500, codec.ReqTypeGetAccessList, nil), transport.PacketSourceMQTT)
	n.base.processPacket(buildRepeaterReq(t, n, guest, 500, codec.ReqTypeGetStats, nil), transport.PacketSourceMQTT)
	if got := countResponses(ct) - base; got != 1 {
		t.Errorf("sent %d responses, want 1: the refused request used up its tag", got)
	}
}

func TestRepeaterRequest_ReloginKeepsReplayState(t *testing.T) {
	n, ct := newTestRepeater(t, "adminpw", "guestpw")
	client, _ := crypto.GenerateKeyPair()
	loginAdmin(t, n, client)

	n.base.processPacket(buildRepeaterReq(t, n, client, 500, codec.ReqTypeGetStats, nil), transport.PacketSourceMQTT)
	n.base.processPacket(buildRepeaterLogin(t, n, client, 600, "adminpw"), transport.PacketSourceMQTT)
	before := countResponses(ct)

	n.base.processPacket(buildRepeaterReq(t, n, client, 450, codec.ReqTypeGetStats, nil), transport.PacketSourceMQTT)

	if got := countResponses(ct); got != before {
		t.Error("an old request was answered after the client logged in again")
	}
}

func newReplayTestRoom(t *testing.T) (*RoomNode, *captureTransport) {
	t.Helper()
	kp, _ := crypto.GenerateKeyPair()
	n := newPeersTestRoom(t, kp, room.NewMemoryClientStore(20))
	ct := &captureTransport{}
	n.base.Router.AddTransport(ct, transport.PacketSourceMQTT)
	return n, ct
}

func TestRoomCLI_ReflectedReplyIgnored(t *testing.T) {
	n, ct := newReplayTestRoom(t)
	client, _ := crypto.GenerateKeyPair()
	n.base.processPacket(buildRoomLogin(t, n, client, 100, "adminpw"), transport.PacketSourceMQTT)

	n.base.processPacket(buildAddressed(t, n.base, client, codec.PayloadTypeTxtMsg, cliAt(300, "get role")), transport.PacketSourceMQTT)
	reply := lastSent(ct, codec.PayloadTypeTxtMsg)
	if reply == nil {
		t.Fatal("expected a CLI reply")
	}

	n.base.processPacket(reflect(reply), transport.PacketSourceMQTT)

	if got := countSent(ct, codec.PayloadTypeTxtMsg); got != 1 {
		t.Errorf("sent %d CLI replies, want 1: the reflected reply ran as a command", got)
	}
}

// Unlike the repeater, firmware's room server answers a request whose
// timestamp equals the last one.
func TestRoomRequest_Replay(t *testing.T) {
	n, ct := newReplayTestRoom(t)
	client, _ := crypto.GenerateKeyPair()
	n.base.processPacket(buildRoomLogin(t, n, client, 100, "adminpw"), transport.PacketSourceMQTT)
	base := countResponses(ct)

	send := func(tag uint32, data []byte) {
		content := codec.BuildRequestContent(tag, codec.ReqTypeGetAccessList, data)
		n.base.processPacket(buildAddressed(t, n.base, client, codec.PayloadTypeReq, content), transport.PacketSourceMQTT)
	}
	send(500, nil)
	send(500, []byte{0, 0, 1}) // the first two bytes are reserved and must stay zero
	send(400, nil)

	if got := countResponses(ct) - base; got != 2 {
		t.Errorf("sent %d responses, want 2 (equal tag answered, older refused)", got)
	}
}

// Invalid text is neither ACKed nor delivered, matching firmware.
func TestBaseNode_InvalidTextDropped(t *testing.T) {
	n, ct := newReplayTestRoom(t)
	client, _ := crypto.GenerateKeyPair()
	n.base.processPacket(buildRoomLogin(t, n, client, 100, "adminpw"), transport.PacketSourceMQTT)
	texts := countTexts(n)
	acks := countSent(ct, codec.PayloadTypeAck) + countSent(ct, codec.PayloadTypePath)

	content := codec.BuildTxtMsgContent(300, codec.TxtTypePlain, 0, "hi\x01", nil)
	n.base.processPacket(buildAddressed(t, n.base, client, codec.PayloadTypeTxtMsg, content), transport.PacketSourceMQTT)

	if *texts != 0 {
		t.Error("invalid text was delivered")
	}
	if got := countSent(ct, codec.PayloadTypeAck) + countSent(ct, codec.PayloadTypePath); got != acks {
		t.Error("invalid text was ACKed")
	}

	// The same message as valid text gets through, so the drop above is the check's.
	content = codec.BuildTxtMsgContent(301, codec.TxtTypePlain, 0, "hi", nil)
	n.base.processPacket(buildAddressed(t, n.base, client, codec.PayloadTypeTxtMsg, content), transport.PacketSourceMQTT)
	if *texts != 1 {
		t.Errorf("valid text delivered %d times, want 1", *texts)
	}
}
