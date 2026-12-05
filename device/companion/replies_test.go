package companion

import (
	"bytes"
	"strings"
	"testing"

	"github.com/kabili207/meshcore-go/core"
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
		&contact.ContactInfo{ID: a, OutPathLen: 0xFF, LastMod: 10},
		&contact.ContactInfo{ID: b, OutPathLen: 0xFF, LastMod: 20},
	)
	resp := collectResponses(t, s, cmd(serial.CmdGetContacts, 15, 0, 0, 0))
	if resp[0][0] != serial.RespCodeContactsStart || resp[0][1] != 2 {
		t.Errorf("CONTACTS_START = %x, want count 2", resp[0])
	}
	if len(resp) != 3 {
		t.Errorf("got %d frames, want start, 1 contact, end", len(resp))
	}
}

func TestSetAdvertNameCapped(t *testing.T) {
	s, _ := newTestServer()
	collectResponses(t, s, cmd(append([]byte{serial.CmdSetAdvertName}, strings.Repeat("n", 40)...)...))
	if got := s.Name(); len(got) != maxNameLen {
		t.Errorf("name is %d bytes, want %d", len(got), maxNameLen)
	}
}
