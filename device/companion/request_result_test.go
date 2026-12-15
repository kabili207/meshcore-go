package companion

import (
	"context"
	"encoding/binary"
	"testing"
	"time"

	"github.com/kabili207/meshcore-go/core"
	"github.com/kabili207/meshcore-go/core/clock"
	"github.com/kabili207/meshcore-go/core/codec/serial"
	"github.com/kabili207/meshcore-go/device/contact"
)

func TestRequestResultSent(t *testing.T) {
	var id core.MeshCoreID
	id[0], id[1], id[2], id[3] = 0x11, 0x22, 0x33, 0x44
	pubkeyTag := binary.LittleEndian.Uint32(id[:4])
	direct := RequestResult{Tag: 0xA1B2C3D4, EstTimeout: 2345 * time.Millisecond}
	flood := RequestResult{Tag: 0xA1B2C3D4, Flood: true, EstTimeout: 6789 * time.Millisecond}
	fail := func(t *testing.T) { t.Helper(); t.Error("legacy callback called while its Result variant is set") }

	trace := binary.LittleEndian.AppendUint32([]byte{serial.CmdSendTracePath}, 0x0BADF00D)
	trace = append(binary.LittleEndian.AppendUint32(trace, 0), 0x00, 0xAA)

	for _, tc := range []struct {
		name      string
		cfg       func(t *testing.T) Config
		payload   []byte
		wantType  uint8
		wantTag   uint32
		wantEstMS uint32
	}{
		{
			name: "login carries pubkey prefix",
			cfg: func(t *testing.T) Config {
				return Config{
					SendLogin: func(context.Context, core.MeshCoreID, string) error { fail(t); return nil },
					SendLoginResult: func(context.Context, core.MeshCoreID, string) (RequestResult, error) {
						return direct, nil
					},
				}
			},
			payload:  append(append([]byte{serial.CmdSendLogin}, id[:]...), 'p', 'w'),
			wantType: serial.SentTypeDirect, wantTag: pubkeyTag, wantEstMS: 2345,
		},
		{
			name: "status carries tag",
			cfg: func(t *testing.T) Config {
				return Config{
					SendStatus: func(context.Context, core.MeshCoreID) error { fail(t); return nil },
					SendStatusResult: func(context.Context, core.MeshCoreID) (RequestResult, error) {
						return flood, nil
					},
				}
			},
			payload:  append([]byte{serial.CmdSendStatusReq}, id[:]...),
			wantType: serial.SentTypeFlood, wantTag: 0xA1B2C3D4, wantEstMS: 6789,
		},
		{
			name: "telemetry",
			cfg: func(t *testing.T) Config {
				return Config{
					SendTelemetry: func(context.Context, core.MeshCoreID) (uint32, error) { fail(t); return 0, nil },
					SendTelemetryResult: func(context.Context, core.MeshCoreID) (RequestResult, error) {
						return direct, nil
					},
				}
			},
			payload:  append([]byte{serial.CmdSendTelemetryReq, 0, 0, 0}, id[:]...),
			wantType: serial.SentTypeDirect, wantTag: 0xA1B2C3D4, wantEstMS: 2345,
		},
		{
			name: "binary",
			cfg: func(t *testing.T) Config {
				return Config{
					SendBinaryReq: func(context.Context, core.MeshCoreID, []byte) (uint32, bool, error) {
						fail(t)
						return 0, false, nil
					},
					SendBinaryReqResult: func(context.Context, core.MeshCoreID, []byte) (RequestResult, error) {
						return direct, nil
					},
				}
			},
			payload:  append(append([]byte{serial.CmdSendBinaryReq}, id[:]...), 0x06),
			wantType: serial.SentTypeDirect, wantTag: 0xA1B2C3D4, wantEstMS: 2345,
		},
		{
			name: "anon",
			cfg: func(t *testing.T) Config {
				return Config{
					SendAnonReq: func(context.Context, core.MeshCoreID, []byte) (uint32, bool, error) {
						fail(t)
						return 0, false, nil
					},
					SendAnonReqResult: func(context.Context, core.MeshCoreID, []byte) (RequestResult, error) {
						return flood, nil
					},
				}
			},
			payload:  append(append([]byte{serial.CmdSendAnonReq}, id[:]...), 0x07),
			wantType: serial.SentTypeFlood, wantTag: 0xA1B2C3D4, wantEstMS: 6789,
		},
		{
			name: "trace is direct with the app's tag",
			cfg: func(t *testing.T) Config {
				return Config{
					SendTrace: func(context.Context, uint32, uint32, uint8, []byte) error { fail(t); return nil },
					SendTraceResult: func(context.Context, uint32, uint32, uint8, []byte) (RequestResult, error) {
						return flood, nil
					},
				}
			},
			payload:  trace,
			wantType: serial.SentTypeDirect, wantTag: 0x0BADF00D, wantEstMS: 6789,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := tc.cfg(t)
			cfg.Node = &fakeNode{clk: clock.New(), contacts: &stubStore{list: []*contact.ContactInfo{{ID: id, OutPathLen: 0xFF}}}}
			resp := collectResponses(t, NewServer(cfg), cmd(tc.payload...))
			f := resp[0]
			if f[0] != serial.RespCodeSent || len(f) < 10 {
				t.Fatalf("expected SENT, got %x", f)
			}
			if f[1] != tc.wantType {
				t.Errorf("type = %d, want %d", f[1], tc.wantType)
			}
			if got := binary.LittleEndian.Uint32(f[2:6]); got != tc.wantTag {
				t.Errorf("tag = %08x, want %08x", got, tc.wantTag)
			}
			if got := binary.LittleEndian.Uint32(f[6:10]); got != tc.wantEstMS {
				t.Errorf("est timeout = %d, want %d", got, tc.wantEstMS)
			}
		})
	}
}

func TestRequestResultSentLegacy(t *testing.T) {
	var id core.MeshCoreID
	id[0] = 0x55
	for _, flood := range []bool{true, false} {
		s := NewServer(Config{
			Node: &fakeNode{clk: clock.New(), contacts: &stubStore{list: []*contact.ContactInfo{{ID: id, OutPathLen: 0xFF}}}},
			SendBinaryReq: func(context.Context, core.MeshCoreID, []byte) (uint32, bool, error) {
				return 0x01020304, flood, nil
			},
		})
		f := collectResponses(t, s, cmd(append(append([]byte{serial.CmdSendBinaryReq}, id[:]...), 0x06)...))[0]
		wantType, wantEst := uint8(serial.SentTypeDirect), uint32(4000)
		if flood {
			wantType, wantEst = serial.SentTypeFlood, 12000
		}
		if f[1] != wantType || binary.LittleEndian.Uint32(f[6:10]) != wantEst {
			t.Errorf("flood=%v: SENT %x, want type %d est %d", flood, f, wantType, wantEst)
		}
	}
}
