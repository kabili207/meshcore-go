package companion

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"strings"
	"testing"

	"github.com/kabili207/meshcore-go/core"
	"github.com/kabili207/meshcore-go/core/clock"
	"github.com/kabili207/meshcore-go/core/codec/serial"
	"github.com/kabili207/meshcore-go/device/contact"
)

// Replies firmware gives when a feature is off or has nothing to report.
func TestTrivialReplies(t *testing.T) {
	s, _ := newTestServer()
	key := make([]byte, 32)
	tests := []struct {
		name string
		cmd  []byte
		want []byte
	}{
		{"export private key", []byte{serial.CmdExportPrivateKey}, []byte{serial.RespCodeDisabled}},
		{"import private key", append([]byte{serial.CmdImportPrivateKey}, make([]byte, 64)...), []byte{serial.RespCodeDisabled}},
		{"allowed repeat freq", []byte{serial.CmdGetAllowedRepeatFreq}, []byte{serial.RespAllowedRepeatFreq}},
		{"has connection", append([]byte{serial.CmdHasConnection}, key...), serial.EncodeErr(serial.ErrCodeNotFound)},
		{"logout", append([]byte{serial.CmdLogout}, key...), serial.EncodeOK()},
		{"set custom var", append([]byte{serial.CmdSetCustomVar}, "gps:1"...), serial.EncodeErr(serial.ErrCodeIllegalArg)},
		{"logout short", []byte{serial.CmdLogout}, serial.EncodeErr(serial.ErrCodeUnsupportedCmd)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := collectResponses(t, s, cmd(tt.cmd...))
			if !bytes.Equal(resp[0], tt.want) {
				t.Errorf("got %x, want %x", resp[0], tt.want)
			}
		})
	}
}

// Firmware CMD_GET_CONTACTS reports the total count even when filtered.
func TestContactsStartReportsTotal(t *testing.T) {
	var a, b core.MeshCoreID
	a[0], b[0] = 1, 2
	s, _ := newTestServer(
		&contact.ContactInfo{ID: a, Type: serial.AdvTypeChat, OutPathLen: 0xFF, LastMod: 10},
		&contact.ContactInfo{ID: b, Type: serial.AdvTypeChat, OutPathLen: 0xFF, LastMod: 20},
	)
	resp := collectResponses(t, s, cmd(serial.CmdGetContacts, 15, 0, 0, 0))
	if resp[0][0] != serial.RespCodeContactsStart || resp[0][1] != 2 {
		t.Errorf("CONTACTS_START = %x, want count 2", resp[0])
	}
	if len(resp) != 3 {
		t.Errorf("got %d frames, want start, 1 contact, end", len(resp))
	}
}

// Firmware's contact iterator skips the anon slots, and END_OF_CONTACTS
// carries the newest lastmod among the contacts sent, 0 when none are.
func TestGetContactsSkipsTransient(t *testing.T) {
	var a, b core.MeshCoreID
	a[0], b[0] = 1, 2
	s, _ := newTestServer(
		&contact.ContactInfo{ID: a, Type: serial.AdvTypeChat, OutPathLen: 0xFF, LastMod: 10},
		&contact.ContactInfo{ID: b, OutPathLen: 0xFF, LastMod: 30}, // anon
	)
	resp := collectResponses(t, s, cmd(serial.CmdGetContacts))
	if resp[0][1] != 1 || len(resp) != 3 || resp[2][1] != 10 {
		t.Errorf("frames %x, want count 1, one contact, end lastmod 10", resp)
	}
	resp = collectResponses(t, s, cmd(serial.CmdGetContacts, 50, 0, 0, 0))
	if end := resp[len(resp)-1]; end[0] != serial.RespCodeEndOfContacts || end[1] != 0 {
		t.Errorf("END_OF_CONTACTS = %x, want lastmod 0 when nothing matched", end)
	}
}

func TestSetAdvertNameCapped(t *testing.T) {
	s, _ := newTestServer()
	collectResponses(t, s, cmd(append([]byte{serial.CmdSetAdvertName}, strings.Repeat("n", 40)...)...))
	if got := s.Name(); len(got) != maxNameLen {
		t.Errorf("name is %d bytes, want %d", len(got), maxNameLen)
	}
}

// Firmware MyMesh CMD_SIGN_*: START announces the 8 KiB limit, DATA chunks
// append, FINISH returns the Ed25519 signature over everything appended.
func TestSignSequence(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	node := &fakeNode{clk: clock.New(), contacts: &stubStore{}}
	s := NewServer(Config{Node: node, Sign: func(d []byte) []byte { return ed25519.Sign(priv, d) }})

	resp := collectResponses(t, s, bytes.Join([][]byte{
		cmd(serial.CmdSignFinish),
		cmd(serial.CmdSignStart),
		cmd(append([]byte{serial.CmdSignData}, "hello "...)...),
		cmd(append([]byte{serial.CmdSignData}, "world"...)...),
		cmd(serial.CmdSignFinish),
		cmd(append([]byte{serial.CmdSignData}, "late"...)...),
	}, nil))
	if !bytes.Equal(resp[0], serial.EncodeErr(serial.ErrCodeBadState)) {
		t.Errorf("finish before start = %x, want BAD_STATE", resp[0])
	}
	if !bytes.Equal(resp[1], []byte{serial.RespCodeSignStart, 0, 0, 0x20, 0, 0}) {
		t.Errorf("SIGN_START = %x, want max 8192", resp[1])
	}
	sig := resp[4]
	if sig[0] != serial.RespCodeSignature || !ed25519.Verify(pub, []byte("hello world"), sig[1:]) {
		t.Errorf("SIGNATURE %x does not verify over the appended data", sig)
	}
	if !bytes.Equal(resp[5], serial.EncodeErr(serial.ErrCodeBadState)) {
		t.Errorf("data after finish = %x, want BAD_STATE", resp[5])
	}
}

func TestSignDataTooLong(t *testing.T) {
	node := &fakeNode{clk: clock.New(), contacts: &stubStore{}}
	s := NewServer(Config{Node: node, Sign: func(d []byte) []byte { return make([]byte, 64) }})
	var out bytes.Buffer
	ss := &session{srv: s, w: &out, ctx: context.Background()}
	_ = s.signCmd(ss, []byte{serial.CmdSignStart})
	ss.signData = ss.signData[:maxSignDataLen-1]
	_ = s.signCmd(ss, []byte{serial.CmdSignData, 1, 2})
	frames := decodeFrames(&out)
	if !bytes.Equal(frames[1], serial.EncodeErr(serial.ErrCodeTableFull)) {
		t.Errorf("overflowing chunk = %x, want TABLE_FULL", frames[1])
	}
}
