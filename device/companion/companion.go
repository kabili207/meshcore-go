// Package companion serves the MeshCore companion protocol to a host app (a
// phone app, or MeshMonitor via @liamcottle/meshcore.js) over a byte stream. It
// makes a meshcore-go node present itself as a companion device that the app
// connects to and drives: it answers the handshake, streams contacts, relays
// messages, and gateways remote repeater/room admin.
//
// The wire framing and payload codecs live in core/codec/serial. This package
// is the stateful server: it accepts a connection, reads command frames,
// dispatches them, and writes response/push frames. The framing is identical on
// serial and TCP, so ListenAndServe (TCP) and Serve (any stream, e.g. a pty)
// share one dispatch path.
//
// Implemented: the connect handshake, contacts (list/add/remove/import/export),
// device state (time, battery, channels, radio config, stats, auto-add),
// messaging (direct and channel, incoming and outgoing), live contact-update
// pushes, and the remote-admin gateway (login, CLI, status, telemetry). See the
// README for the full command list. Unimplemented commands return RESP_CODE_ERR
// so the app degrades gracefully.
package companion

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"math"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kabili207/meshcore-go/core"
	"github.com/kabili207/meshcore-go/core/clock"
	"github.com/kabili207/meshcore-go/core/codec"
	"github.com/kabili207/meshcore-go/core/codec/serial"
	"github.com/kabili207/meshcore-go/core/crypto"
	"github.com/kabili207/meshcore-go/device/cli"
	"github.com/kabili207/meshcore-go/device/contact"
	"github.com/kabili207/meshcore-go/device/event"
	"github.com/kabili207/meshcore-go/device/router"
	"github.com/kabili207/meshcore-go/device/telemetry"
	"github.com/kabili207/meshcore-go/transport"
)

// maxQueuedRxLogs bounds the LOG_RX_DATA frames waiting for a slow app. Beyond
// it new frames are dropped, since they are diagnostics.
const maxQueuedRxLogs = 64

// Node is the subset of a meshcore-go node the companion server reads. A
// *node.BaseNode satisfies it, so callers pass companionNode.Base().
type Node interface {
	PublicKey() [32]byte
	Contacts() contact.ContactStore
	Clock() *clock.Clock
	// AddChannel registers a group-channel key so the node decrypts incoming
	// messages on it. Returns the channel hash. Called when SET_CHANNEL
	// configures a channel.
	AddChannel(key []byte) uint8
	// RemoveChannel forgets a channel key. Called when SET_CHANNEL deletes or
	// overwrites a channel.
	RemoveChannel(key []byte)
}

// Identity is the static device description the server reports in SELF_INFO and
// DEVICE_INFO. The public key comes from the Node; everything the node does not
// model (radio params, firmware strings) is supplied here.
type Identity struct {
	Name       string
	AdvType    uint8 // advertised role: 1 chat (default), 2 repeater, 3 room
	TxPower    uint8
	MaxTxPower uint8
	Lat, Lon   float64 // degrees; sent as fixed-point x1e6

	RadioFreqMHz float64 // e.g. 915.0
	RadioBWkHz   float64 // e.g. 250
	RadioSF      uint8
	RadioCR      uint8

	FirmwareVerCode  uint8  // protocol/firmware version code; default serial.CompanionFirmwareVerCode
	FirmwareVersion  string // default cli.FirmwareVersion
	BuildDate        string // firmware build date; default cli.FirmwareBuildDate
	Manufacturer     string // model/manufacturer string; default "meshcore-go"
	MaxContacts      int    // default 256
	MaxGroupChannels uint8  // default 8

	// BatteryMilliVolts is reported in GET_BATT_AND_STORAGE; default 4200.
	// StorageUsedKB / StorageTotalKB report flash usage (default 0, no storage).
	BatteryMilliVolts uint16
	StorageUsedKB     uint32
	StorageTotalKB    uint32
}

// Config configures a Server.
type Config struct {
	// Node supplies identity, contacts, and clock. Required.
	Node Node
	// Identity describes the device to report to the app.
	Identity Identity

	// Events, if set, is invoked once during NewServer with the server's event
	// handler; wire it to the node's OnEvent so incoming messages are delivered
	// to connected apps. Without it, no incoming messages are queued.
	Events func(handler func(evt any))

	// SendDM, if set, sends a direct text message to a contact. It returns
	// whether the message went via flood (no known direct path) and invokes
	// onAck when the recipient acknowledges. Without it, CMD_SEND_TXT_MSG
	// returns an error.
	SendDM func(ctx context.Context, to core.MeshCoreID, text string, txtType, attempt uint8, onAck func()) (flood bool, err error)

	// SendChannel, if set, sends a text message to a group channel using its
	// resolved 16-byte key (the server maps the channel index to the key).
	// Without it, CMD_SEND_CHANNEL_TXT_MSG returns an error.
	SendChannel func(ctx context.Context, channelKey []byte, text string) error

	// SendMessage, if set, sends CMD_SEND_TXT_MSG the way firmware's
	// sendMessage does, and takes precedence over SendDM. The app's SENT reply
	// then carries the real ACK hash and timeout. CompanionNode.SendMessage
	// fits with a small adapter.
	SendMessage func(ctx context.Context, to core.MeshCoreID, req MessageRequest) (MessageResult, error)

	// SendChannelMessage, if set, sends CMD_SEND_CHANNEL_TXT_MSG as
	// "<senderName>: <text>" with the app's timestamp, and takes precedence
	// over SendChannel. CompanionNode.SendChannelMessage fits with a small
	// adapter. Through SendChannel, the server adds the name itself.
	SendChannelMessage func(ctx context.Context, channelKey []byte, senderName, text string, timestamp uint32) error

	// SendChannelData, if set, floods a binary datagram on a group channel for
	// CMD_SEND_CHANNEL_DATA. BaseNode.SendGroupData fits with a small adapter.
	// Without it, the command is unsupported.
	SendChannelData func(ctx context.Context, channelKey []byte, dataType uint16, data []byte) error

	// SendChannelDataPath, if set, sends CMD_SEND_CHANNEL_DATA along the app's
	// direct path instead (pathLen is the wire path_len byte). BaseNode.SendGroupData
	// with GroupSendOptions.Direct fits. Without it, a send with a path is
	// unsupported.
	SendChannelDataPath func(ctx context.Context, channelKey []byte, pathLen uint8, path []byte, dataType uint16, data []byte) error

	// SendControlData, if set, sends CMD_SEND_CONTROL_DATA's payload zero-hop.
	// BaseNode.SendControlData fits with a small adapter.
	SendControlData func(ctx context.Context, data []byte) error

	// SendPathDiscovery, if set, floods a path discovery request to a contact
	// for CMD_SEND_PATH_DISCOVERY_REQ, returning its tag and how long to wait.
	// The answer arrives as event.PathDiscoveryResponse, pushed as
	// PATH_DISCOVERY_RESPONSE. CompanionNode.SendPathDiscoveryReq fits with a
	// small adapter.
	SendPathDiscovery func(ctx context.Context, to core.MeshCoreID) (tag uint32, estTimeout time.Duration, err error)

	// SendRawData, if set, sends CMD_SEND_RAW_DATA's payload as RAW_CUSTOM
	// along the app's direct path (pathLen is the wire path_len byte).
	// BaseNode.SendRawData fits.
	SendRawData func(ctx context.Context, pathLen uint8, path, data []byte) error

	// SendRawPacket, if set, queues a packet the app built itself, for
	// CMD_SEND_RAW_PACKET. The server parses and validates it first.
	// Router.SendRaw fits with a small adapter.
	SendRawPacket func(ctx context.Context, pkt *codec.Packet, priority uint8) error

	// Sign, if set, signs data with the node's identity key for the
	// CMD_SIGN_START, CMD_SIGN_DATA and CMD_SIGN_FINISH sequence.
	// BaseNode.Sign fits.
	Sign func(data []byte) []byte

	// HasConnection and Logout, if set, answer CMD_HAS_CONNECTION and
	// CMD_LOGOUT from the node's keep-alive connections to servers it logged
	// into. CompanionNode.IsConnected and CompanionNode.Logout fit. Without
	// them, HAS_CONNECTION answers NOT_FOUND and LOGOUT does nothing.
	HasConnection func(id core.MeshCoreID) bool
	Logout        func(id core.MeshCoreID)

	// ApplySettings, if set, is called with the current settings once in
	// NewServer and again whenever the app changes one, so the node can apply
	// the radio, airtime factor, path hash mode, multi-ACK and auto-add
	// settings. It runs with the server's lock held and must not call back into
	// the Server.
	ApplySettings func(Settings)

	// SendLogin, if set, sends a login request to a remote repeater or room
	// server (for remote admin). The login result arrives asynchronously as an
	// event.LoginResponse, which the server pushes as LOGIN_SUCCESS. Without it,
	// CMD_SEND_LOGIN returns an error.
	SendLogin func(ctx context.Context, to core.MeshCoreID, password string) error

	// SendStatus, if set, requests device status from a remote repeater or room
	// server. The reply arrives as an event.StatusResponse, which the server
	// pushes as STATUS_RESPONSE. Without it, CMD_SEND_STATUS_REQ returns an error.
	SendStatus func(ctx context.Context, to core.MeshCoreID) error

	// SendTelemetry, if set, requests telemetry from a remote node and returns
	// the request tag (used as the SENT correlation). The reply arrives as an
	// event.TelemetryResponse, pushed as TELEMETRY_RESPONSE. Without it, a remote
	// CMD_SEND_TELEMETRY_REQ returns an error; a self request still gets a reply.
	SendTelemetry func(ctx context.Context, to core.MeshCoreID) (tag uint32, err error)

	// SendBinaryReq, if set, sends a request whose body the app supplies
	// (starting with the request type byte) and returns the request tag and
	// whether it was flooded. The reply arrives as an event.BinaryResponse,
	// pushed as BINARY_RESPONSE. Without it, CMD_SEND_BINARY_REQ returns an
	// error. CompanionNode.SendBinaryReq fits this signature.
	SendBinaryReq func(ctx context.Context, to core.MeshCoreID, data []byte) (tag uint32, flood bool, err error)

	// SendAnonReq, if set, sends an anonymous request to any node, contact or
	// not, and returns the request tag and whether it was flooded. The reply
	// arrives as an event.BinaryResponse, pushed as BINARY_RESPONSE. Without
	// it, CMD_SEND_ANON_REQ returns an error. CompanionNode.SendAnonReq fits.
	SendAnonReq func(ctx context.Context, to core.MeshCoreID, data []byte) (tag uint32, flood bool, err error)

	// SendCLIReply, if set, sends the reply to a remote CLI command. It gets the
	// command's timestamp so the reply can be stamped apart from it, and is
	// expected to apply cli.ReplyDelay itself. CompanionNode.SendCLIReply fits.
	// Without it, replies go through SendDM after a server-side delay, and can
	// share the command's timestamp.
	SendCLIReply func(ctx context.Context, to core.MeshCoreID, text string, commandTS uint32) error

	// SendTrace, if set, sends a TRACE along a relay-hash path with the app's tag
	// and auth code. The result arrives as an event.TraceReceived, pushed as
	// TRACE_DATA. Without it, CMD_SEND_TRACE_PATH returns an error.
	SendTrace func(ctx context.Context, tag, authCode uint32, flags uint8, path []byte) error

	// The ...Result variants of the request callbacks above report how the
	// request went out, so SENT carries the real route and timeout. Each one
	// takes precedence over its older counterpart when both are set. The
	// CompanionNode methods of the same names fit with a context adapter.
	SendLoginResult     func(ctx context.Context, to core.MeshCoreID, password string) (RequestResult, error)
	SendStatusResult    func(ctx context.Context, to core.MeshCoreID) (RequestResult, error)
	SendTelemetryResult func(ctx context.Context, to core.MeshCoreID) (RequestResult, error)
	SendBinaryReqResult func(ctx context.Context, to core.MeshCoreID, data []byte) (RequestResult, error)
	SendAnonReqResult   func(ctx context.Context, to core.MeshCoreID, data []byte) (RequestResult, error)
	SendTraceResult     func(ctx context.Context, tag, authCode uint32, flags uint8, path []byte) (RequestResult, error)

	// Stats, if set, provides device statistics for GET_STATS (the app polls
	// this). Without it, GET_STATS still answers with battery and uptime, and
	// zeroed packet/radio counters.
	Stats func() Stats

	// ExportSelf, if set, returns this node's own advert as a serialized packet
	// for EXPORT_CONTACT (self), which the app turns into a share URI/QR. Return
	// nil if it cannot be built. Without it, EXPORT_CONTACT of self is
	// unsupported.
	ExportSelf func() []byte

	// ContactAdvert, if set, returns the last advert packet heard from a node,
	// as firmware saves it, or nil. EXPORT_CONTACT returns it for a contact and
	// SHARE_CONTACT resends it. nodedir.Directory.Advert fits. Without it, both
	// answer NOT_FOUND for anyone but self.
	ContactAdvert func(id core.MeshCoreID) []byte

	// ShareContact, if set, sends a saved advert packet to neighbors only, for
	// SHARE_CONTACT. BaseNode.ShareAdvert fits with a small adapter.
	ShareContact func(ctx context.Context, advert []byte) error

	// AdvertImported, if set, is called with each advert IMPORT_CONTACT accepts,
	// after its signature checks out. Firmware saves an imported advert as if it
	// had been heard, so save it wherever ContactAdvert reads from.
	AdvertImported func(pkt *codec.Packet, advert *codec.AdvertPayload)

	// ImportAdvert, if set, handles IMPORT_CONTACT the way firmware does: the
	// advert is fed back in as if received, so auto-add rules and pushes apply,
	// and the app gets OK once it parses. It takes precedence over the server's
	// own import and AdvertImported. BaseNode.ImportAdvert fits.
	ImportAdvert func(raw []byte) error

	// SetFloodScope, if set, is called with the scope the app's flood traffic
	// should use whenever SET_FLOOD_SCOPE_KEY or SET_DEFAULT_FLOOD_SCOPE changes
	// it. A null key means unscoped. CompanionNode.SetSendScope fits. Without
	// it, the scope commands are remembered but have no effect on sends.
	SetFloodScope func(key router.TransportKey)

	// SendSelfAdvert, if set, sends this node's advert for CMD_SEND_SELF_ADVERT:
	// zero-hop, or flooded with scope (the default flood scope, null for
	// unscoped). appData holds the current name and role, plus the location
	// when the app shares it. CompanionNode.SendSelfAdvert fits. Without it,
	// CMD_SEND_SELF_ADVERT returns an error.
	SendSelfAdvert func(ctx context.Context, appData *codec.AdvertAppData, flood bool, scope router.TransportKey) error

	// Persistence, if set, saves app-configured settings and channels and
	// restores them in NewServer. Saved values take precedence over Identity.
	// Without it, they last until the process exits.
	Persistence Persistence

	// Logger for connection events. Falls back to slog.Default() if nil.
	Logger *slog.Logger
}

// MessageRequest is a direct message the app asked to send.
type MessageRequest struct {
	Text    string
	TxtType uint8
	Attempt uint8

	// Timestamp is the app's timestamp, the same on every retry of a message.
	Timestamp uint32

	// OnACK is called when the recipient acknowledges a plain message.
	OnACK func()
}

// MessageResult describes a sent direct message, as returned in SENT.
type MessageResult struct {
	// ExpectedACK is the ACK hash the recipient will reply with, or zero when
	// no ACK is expected (CLI messages).
	ExpectedACK uint32
	Flood       bool
	EstTimeout  time.Duration
}

// RequestResult describes a sent request, as returned in SENT. Tag is the
// request's tag; a login's SENT carries the recipient's pubkey prefix instead.
type RequestResult struct {
	Tag        uint32
	Flood      bool
	EstTimeout time.Duration
}

// Stats provides device statistics for GET_STATS. Any field the node does not
// track may be left zero; the server fills in battery and uptime itself.
type Stats struct {
	// Packet counters (STATS_TYPE_PACKETS).
	PacketsRecv, PacketsSent          uint32
	SentFlood, SentDirect             uint32
	RecvFlood, RecvDirect, RecvErrors uint32

	// Radio (STATS_TYPE_RADIO); zero on a software node with no RF.
	NoiseFloor           int16
	LastRSSI, LastSNR    int8 // LastSNR is scaled x4 (0.25 dB units)
	TxAirSecs, RxAirSecs uint32

	// Core extras (STATS_TYPE_CORE); battery and uptime are added by the server.
	ErrFlags uint16
	QueueLen uint8
}

// Server serves the companion protocol for one Node over accepted connections.
type Server struct {
	node          Node
	id            Identity
	sendDM        func(ctx context.Context, to core.MeshCoreID, text string, txtType, attempt uint8, onAck func()) (bool, error)
	sendChannel   func(ctx context.Context, channelKey []byte, text string) error
	sendMessage   func(ctx context.Context, to core.MeshCoreID, req MessageRequest) (MessageResult, error)
	sendChanMsg   func(ctx context.Context, channelKey []byte, senderName, text string, timestamp uint32) error
	applySettings func(Settings)
	sendChanData  func(ctx context.Context, channelKey []byte, dataType uint16, data []byte) error
	sendChanPath  func(ctx context.Context, channelKey []byte, pathLen uint8, path []byte, dataType uint16, data []byte) error
	hasConnection func(id core.MeshCoreID) bool
	sendControl   func(ctx context.Context, data []byte) error
	sendDiscovery func(ctx context.Context, to core.MeshCoreID) (uint32, time.Duration, error)
	sign          func(data []byte) []byte
	sendRawData   func(ctx context.Context, pathLen uint8, path, data []byte) error
	sendRawPacket func(ctx context.Context, pkt *codec.Packet, priority uint8) error
	logout        func(id core.MeshCoreID)
	sendLogin     func(ctx context.Context, to core.MeshCoreID, password string) (RequestResult, error)
	sendStatus    func(ctx context.Context, to core.MeshCoreID) (RequestResult, error)
	sendTelemetry func(ctx context.Context, to core.MeshCoreID) (RequestResult, error)
	sendBinaryReq func(ctx context.Context, to core.MeshCoreID, data []byte) (RequestResult, error)
	sendAnonReq   func(ctx context.Context, to core.MeshCoreID, data []byte) (RequestResult, error)
	sendCLIReply  func(ctx context.Context, to core.MeshCoreID, text string, commandTS uint32) error
	sendTrace     func(ctx context.Context, tag, authCode uint32, flags uint8, path []byte) (RequestResult, error)
	stats         func() Stats
	exportSelf    func() []byte
	contactAdvert func(id core.MeshCoreID) []byte
	shareContact  func(ctx context.Context, advert []byte) error
	advertImport  func(pkt *codec.Packet, advert *codec.AdvertPayload)
	importAdvert  func(raw []byte) error
	setFloodScope func(key router.TransportKey)
	sendAdvert    func(ctx context.Context, appData *codec.AdvertAppData, flood bool, scope router.TransportKey) error
	persistence   Persistence
	startTime     time.Time
	log           *slog.Logger

	mu       sync.RWMutex   // guards mutable identity fields and the channel table
	name     string         // current advertised name; SET_ADVERT_NAME updates it
	channels []channelEntry // group channels by index; [0] is Public

	// Mutable radio/tuning params reported in SELF_INFO and GET_TUNING_PARAMS.
	// Freq is kHz, Bw is Hz (matching SELF_INFO); rx/airtime are x1000.
	radioFreqKHz  uint32
	radioBwHz     uint32
	radioSF       uint8
	radioCR       uint8
	txPower       uint8
	rxDelay       uint32
	advLat        int32 // advertised location, degrees x1e6
	advLon        int32
	advLocPolicy  uint8 // CMD_SET_OTHER_PARAMS; nonzero shares the location in adverts
	airtimeFactor uint32

	tzOffset float32 // "tz.offset" CLI setting, hours from UTC

	cliReplyDelay time.Duration // cli.ReplyDelay; tests shorten it

	autoaddConfig  uint8 // CMD_SET/GET_AUTOADD_CONFIG
	autoaddMaxHops uint8

	pathHashMode   uint8 // CMD_SET_PATH_HASH_MODE
	multiAcks      uint8 // CMD_SET_OTHER_PARAMS
	manualAdd      uint8
	telemetryModes uint8

	// Flood scope state, as firmware's send_scope, send_unscoped and
	// default_scope. See floodScopeLocked.
	scopeOverride    router.TransportKey
	scopeUnscoped    bool
	defaultScopeName string
	defaultScopeKey  router.TransportKey

	ackCounter atomic.Uint32 // per-send correlation token for SENT/SEND_CONFIRMED

	advertPaths []advertPath // recently heard adverts, for GET_ADVERT_PATH

	msgMu    sync.Mutex            // guards queue and sessions
	queue    []queuedMessage       // offline incoming-message queue
	sessions map[*session]struct{} // currently connected apps
}

// channelEntry is one configured group channel. secret is 16 bytes, or empty
// for an unconfigured slot.
// channelSecretLen is the size of the 128-bit channel secrets firmware supports.
const channelSecretLen = 16

type channelEntry struct {
	name   string
	secret []byte
}

// active reports whether the slot holds a usable channel. Apps delete a channel
// by writing an empty name and an all-zero secret, and firmware skips any slot
// with an empty name. An all-zero key would otherwise match traffic from nodes
// that never set a key (firmware searchChannelsByHash, v1.18).
func (c channelEntry) active() bool {
	return c.name != "" && len(c.secret) > 0 && !bytes.Equal(c.secret, make([]byte, len(c.secret)))
}

// queuedMessage is an incoming message awaiting CMD_SYNC_NEXT_MESSAGE drain. It
// is either a direct message (senderPrefix set) or a channel message (isChannel
// with channelIdx set).
type queuedMessage struct {
	isChannel    bool // channel text or datagram, which firmware drops first when full
	isData       bool // channel datagram, with channelIdx, dataType and data
	dataType     uint16
	data         []byte
	senderPrefix [6]byte
	channelIdx   uint8
	pathLen      uint8
	txtType      uint8
	senderTS     uint32
	snr          int8
	text         string
}

// NewServer builds a Server, filling in Identity defaults. It panics if
// cfg.Node is nil.
func NewServer(cfg Config) *Server {
	if cfg.Node == nil {
		panic("companion: Config.Node is required")
	}
	id := cfg.Identity
	if id.AdvType == 0 {
		id.AdvType = serial.AdvTypeChat
	}
	if id.FirmwareVerCode == 0 {
		id.FirmwareVerCode = serial.CompanionFirmwareVerCode
	}
	if id.FirmwareVersion == "" {
		id.FirmwareVersion = cli.FirmwareVersion
	}
	if id.BuildDate == "" {
		id.BuildDate = cli.FirmwareBuildDate
	}
	if id.Manufacturer == "" {
		id.Manufacturer = "meshcore-go"
	}
	if id.MaxContacts == 0 {
		id.MaxContacts = 256
	}
	if id.MaxGroupChannels == 0 {
		id.MaxGroupChannels = 8
	}
	if id.BatteryMilliVolts == 0 {
		id.BatteryMilliVolts = 4200
	}
	if id.MaxTxPower == 0 {
		id.MaxTxPower = 22
	}
	if id.TxPower == 0 {
		id.TxPower = 20
	}
	log := cfg.Logger
	if log == nil {
		log = slog.Default()
	}
	// Channel table indexed by channel index; index 0 is the built-in Public
	// channel, the rest start unconfigured until SET_CHANNEL populates them.
	channels := make([]channelEntry, id.MaxGroupChannels)
	channels[0] = channelEntry{name: "Public", secret: crypto.DefaultChannelKey}

	s := &Server{
		node:          cfg.Node,
		id:            id,
		sendDM:        cfg.SendDM,
		sendChannel:   cfg.SendChannel,
		sendMessage:   cfg.SendMessage,
		sendChanMsg:   cfg.SendChannelMessage,
		applySettings: cfg.ApplySettings,
		sendChanData:  cfg.SendChannelData,
		sendChanPath:  cfg.SendChannelDataPath,
		hasConnection: cfg.HasConnection,
		sendControl:   cfg.SendControlData,
		sendDiscovery: cfg.SendPathDiscovery,
		sign:          cfg.Sign,
		sendRawData:   cfg.SendRawData,
		sendRawPacket: cfg.SendRawPacket,
		logout:        cfg.Logout,
		sendLogin:     loginFunc(cfg),
		sendStatus:    statusFunc(cfg),
		sendTelemetry: telemetryFunc(cfg),
		sendBinaryReq: requestFunc(cfg.SendBinaryReqResult, cfg.SendBinaryReq),
		sendAnonReq:   requestFunc(cfg.SendAnonReqResult, cfg.SendAnonReq),
		sendCLIReply:  cfg.SendCLIReply,
		sendTrace:     traceFunc(cfg),
		stats:         cfg.Stats,
		exportSelf:    cfg.ExportSelf,
		contactAdvert: cfg.ContactAdvert,
		shareContact:  cfg.ShareContact,
		advertImport:  cfg.AdvertImported,
		importAdvert:  cfg.ImportAdvert,
		setFloodScope: cfg.SetFloodScope,
		sendAdvert:    cfg.SendSelfAdvert,
		persistence:   cfg.Persistence,
		startTime:     time.Now(),
		log:           log.WithGroup("companion"),
		name:          id.Name,
		channels:      channels,
		radioFreqKHz:  uint32(math.Round(id.RadioFreqMHz * 1000)),
		radioBwHz:     uint32(math.Round(id.RadioBWkHz * 1000)),
		radioSF:       id.RadioSF,
		radioCR:       id.RadioCR,
		txPower:       id.TxPower,
		airtimeFactor: 1000, // firmware's default af, 1.0
		advLat:        degToFixed(id.Lat),
		advLon:        degToFixed(id.Lon),
		sessions:      make(map[*session]struct{}),
		cliReplyDelay: cli.ReplyDelay,
	}
	s.restore()
	s.mu.Lock()
	s.applySettingsToNodeLocked()
	s.mu.Unlock()
	if cfg.Events != nil {
		cfg.Events(s.handleEvent)
	}
	return s
}

// ListenAndServe accepts TCP connections on addr and serves each. MeshMonitor's
// MeshCore backend connects to companion devices over TCP unmodified, so this
// is the primary entry point. It blocks until ctx is cancelled (which closes
// the listener and open connections) or Accept fails.
func (s *Server) ListenAndServe(ctx context.Context, addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	go func() {
		<-ctx.Done()
		ln.Close()
	}()
	s.log.Info("companion server listening", "addr", ln.Addr().String())
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
		go func() {
			defer conn.Close()
			stop := make(chan struct{})
			defer close(stop)
			go func() {
				select {
				case <-ctx.Done():
					conn.Close()
				case <-stop:
				}
			}()
			if err := s.Serve(ctx, conn); err != nil && ctx.Err() == nil {
				s.log.Debug("companion connection ended", "error", err)
			}
		}()
	}
}

// Serve runs the companion protocol over rw until the stream closes or ctx is
// cancelled. Use it directly to serve a pty (the serial path) instead of TCP.
func (s *Server) Serve(ctx context.Context, rw io.ReadWriter) error {
	sess := &session{srv: s, w: rw, ctx: ctx, rxLogWake: make(chan struct{}, 1)}
	s.addSession(sess)
	defer s.removeSession(sess)

	done := make(chan struct{})
	defer close(done)
	go sess.writeRxLogs(done)

	fr := serial.NewFrameReader(rw)
	for {
		marker, payload, err := fr.ReadFrame()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		// Ignore device-marked frames from the app side; only commands are valid.
		if marker != serial.FrameAppToNode || len(payload) == 0 {
			continue
		}
		if err := s.dispatch(sess, payload); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
	}
}

// session is the per-connection state. appTargetVer is negotiated by
// DEVICE_QUERY and selects the incoming-message layout (V3 vs pre-V3).
type session struct {
	srv          *Server
	w            io.Writer
	ctx          context.Context
	mu           sync.Mutex // serializes frame writes (loop replies and async pushes)
	appTargetVer uint8

	rxLogMu   sync.Mutex
	rxLogs    [][]byte
	rxLogWake chan struct{}

	signData []byte // data collected for CMD_SIGN_FINISH; nil when not signing
}

// send frames a payload as a device->app frame and writes it.
func (ss *session) send(payload []byte) error {
	frame, err := serial.EncodeFrame(serial.FrameNodeToApp, payload)
	if err != nil {
		return err
	}
	ss.mu.Lock()
	defer ss.mu.Unlock()
	if err := ss.flushRxLogsLocked(); err != nil {
		return err
	}
	_, err = ss.w.Write(frame)
	return err
}

// queueRxLog queues a LOG_RX_DATA payload without blocking, because it is called
// from the router's receive path. Writing is left to writeRxLogs.
func (ss *session) queueRxLog(payload []byte) {
	ss.rxLogMu.Lock()
	queued := len(ss.rxLogs) < maxQueuedRxLogs
	if queued {
		ss.rxLogs = append(ss.rxLogs, payload)
	}
	ss.rxLogMu.Unlock()
	if !queued {
		return
	}
	select {
	case ss.rxLogWake <- struct{}{}:
	default:
	}
}

func (ss *session) writeRxLogs(done <-chan struct{}) {
	for {
		select {
		case <-done:
			return
		case <-ss.rxLogWake:
			ss.mu.Lock()
			err := ss.flushRxLogsLocked()
			ss.mu.Unlock()
			if err != nil {
				ss.srv.log.Debug("rx log write failed", "error", err)
			}
		}
	}
}

// flushRxLogsLocked writes queued LOG_RX_DATA frames. send calls it first because
// apps match a message to the LOG_RX_DATA that came before it. Callers hold ss.mu.
func (ss *session) flushRxLogsLocked() error {
	ss.rxLogMu.Lock()
	logs := ss.rxLogs
	ss.rxLogs = nil
	ss.rxLogMu.Unlock()

	for _, payload := range logs {
		frame, err := serial.EncodeFrame(serial.FrameNodeToApp, payload)
		if err != nil {
			return err
		}
		if _, err := ss.w.Write(frame); err != nil {
			return err
		}
	}
	return nil
}

// dispatch routes one command frame to its handler.
func (s *Server) dispatch(ss *session, payload []byte) error {
	switch payload[0] {
	case serial.CmdAppStart:
		if name, err := serial.ParseAppStart(payload); err == nil {
			s.log.Info("app connected", "name", name)
		}
		return ss.send(s.selfInfo())

	case serial.CmdDeviceQuery:
		if ver, err := serial.ParseDeviceQuery(payload); err == nil {
			ss.appTargetVer = ver
		}
		return ss.send(s.deviceInfo())

	case serial.CmdGetContacts:
		return s.sendContacts(ss, payload)

	case serial.CmdAddUpdateContact:
		return s.addUpdateContact(ss, payload)

	case serial.CmdRemoveContact:
		return s.removeContact(ss, payload)

	case serial.CmdResetPath:
		return s.resetPath(ss, payload)

	case serial.CmdGetContactByKey:
		return s.getContactByKey(ss, payload)

	case serial.CmdExportContact:
		return s.exportContact(ss, payload)

	case serial.CmdImportContact:
		return s.importContact(ss, payload)

	case serial.CmdShareContact:
		return s.shareContactCmd(ss, payload)

	case serial.CmdSendTxtMsg:
		return s.sendTextMsg(ss, payload)

	case serial.CmdSendChannelTxtMsg:
		return s.sendChannelMsg(ss, payload)

	case serial.CmdSendLogin:
		return s.sendLoginCmd(ss, payload)

	case serial.CmdSendStatusReq:
		return s.sendStatusReq(ss, payload)

	case serial.CmdSendTelemetryReq:
		return s.sendTelemetryReq(ss, payload)

	case serial.CmdSendBinaryReq:
		return s.sendBinaryReqCmd(ss, payload)

	case serial.CmdSendAnonReq:
		return s.sendAnonReqCmd(ss, payload)

	case serial.CmdRunCLICommand:
		return s.runCLICmd(ss, payload)

	case serial.CmdSendTracePath:
		return s.sendTracePath(ss, payload)

	case serial.CmdGetChannel:
		return s.getChannel(ss, payload)

	case serial.CmdSetChannel:
		return s.setChannel(ss, payload)

	case serial.CmdGetDeviceTime:
		return ss.send(serial.EncodeCurrTime(s.node.Clock().GetCurrentTime()))

	case serial.CmdSetDeviceTime:
		// A transport-attached node keeps its own (host) clock; acknowledge the
		// app's set without overriding it.
		return ss.send(serial.EncodeOK())

	case serial.CmdGetBattAndStorage:
		return ss.send(serial.EncodeBattAndStorage(
			s.id.BatteryMilliVolts, s.id.StorageUsedKB, s.id.StorageTotalKB))

	case serial.CmdGetDefaultFloodScope:
		s.mu.RLock()
		name, key := s.defaultScopeName, s.defaultScopeKey
		s.mu.RUnlock()
		return ss.send(serial.EncodeDefaultFloodScope(name, key[:]))

	case serial.CmdSetFloodScopeKey:
		return s.setFloodScopeKey(ss, payload)

	case serial.CmdSetDefaultFloodScope:
		return s.setDefaultFloodScope(ss, payload)

	case serial.CmdGetStats:
		return s.getStats(ss, payload)

	case serial.CmdSetRadioParams:
		return s.setRadioParams(ss, payload)

	case serial.CmdSetRadioTxPower:
		return s.setTxPower(ss, payload)

	case serial.CmdSetTuningParams:
		return s.setTuningParams(ss, payload)

	case serial.CmdGetTuningParams:
		return s.getTuningParams(ss)

	case serial.CmdGetCustomVars:
		// A software node exposes no sensor settings.
		return ss.send(serial.EncodeCustomVars(""))

	case serial.CmdSetCustomVar:
		if len(payload) < 4 {
			return ss.send(serial.EncodeErr(serial.ErrCodeUnsupportedCmd))
		}
		// No sensor settings exist to set (firmware SensorManager default).
		return ss.send(serial.EncodeErr(serial.ErrCodeIllegalArg))

	case serial.CmdGetAutoaddConfig:
		return s.getAutoaddConfig(ss)

	case serial.CmdSetAutoaddConfig:
		return s.setAutoaddConfig(ss, payload)

	case serial.CmdGetAdvertPath:
		return s.getAdvertPath(ss, payload)

	case serial.CmdSyncNextMessage:
		return s.sendNextMessage(ss)

	case serial.CmdSetAdvertName:
		if name, err := serial.ParseSetAdvertName(payload); err == nil {
			name = codec.TruncateUTF8(name, maxNameLen)
			s.setName(name)
			s.log.Info("advert name set", "name", name)
		}
		return ss.send(serial.EncodeOK())

	case serial.CmdSendSelfAdvert:
		return s.sendSelfAdvert(ss, payload)

	case serial.CmdSetAdvertLatLon:
		return s.setAdvertLatLon(ss, payload)

	case serial.CmdSetOtherParams:
		return s.setOtherParams(ss, payload)

	case serial.CmdSetPathHashMode:
		return s.setPathHashMode(ss, payload)

	case serial.CmdSendChannelData:
		return s.sendChannelData(ss, payload)

	case serial.CmdSendRawData:
		return s.sendRawDataCmd(ss, payload)

	case serial.CmdSendRawPacket:
		return s.sendRawPacketCmd(ss, payload)

	case serial.CmdSignStart, serial.CmdSignData, serial.CmdSignFinish:
		return s.signCmd(ss, payload)

	case serial.CmdSendControlData:
		return s.sendControlData(ss, payload)

	case serial.CmdSendPathDiscoveryReq:
		return s.sendPathDiscovery(ss, payload)

	case serial.CmdExportPrivateKey:
		return ss.send([]byte{serial.RespCodeDisabled})

	case serial.CmdGetAllowedRepeatFreq:
		// No ranges: a software node has no radio to repeat on.
		return ss.send([]byte{serial.RespAllowedRepeatFreq})

	case serial.CmdHasConnection, serial.CmdLogout:
		if len(payload) < 1+32 {
			return ss.send(serial.EncodeErr(serial.ErrCodeUnsupportedCmd))
		}
		id := core.MeshCoreID(payload[1:33])
		if payload[0] == serial.CmdLogout {
			if s.logout != nil {
				s.logout(id)
			}
			return ss.send(serial.EncodeOK())
		}
		if s.hasConnection != nil && s.hasConnection(id) {
			return ss.send(serial.EncodeOK())
		}
		return ss.send(serial.EncodeErr(serial.ErrCodeNotFound))

	case serial.CmdImportPrivateKey:
		// Disabled, like export: the app never replaces the node's identity.
		return ss.send([]byte{serial.RespCodeDisabled})

	default:
		// Log the opcode so a real client's command sequence reveals what to
		// implement next. ErrCodeUnsupportedCmd (1) matches the firmware's
		// UNSUPPORTED_CMD wire value.
		s.log.Debug("unsupported command", "cmd", payload[0])
		return ss.send(serial.EncodeErr(serial.ErrCodeUnsupportedCmd))
	}
}

// setOtherParams handles CMD_SET_OTHER_PARAMS:
// [cmd][manual_add][telemetry_modes][adv_loc_policy][multi_acks], where each
// field after manual_add is optional.
func (s *Server) setOtherParams(ss *session, payload []byte) error {
	if len(payload) < 2 {
		return ss.send(serial.EncodeErr(serial.ErrCodeIllegalArg))
	}
	s.mu.Lock()
	s.manualAdd = payload[1]
	if len(payload) >= 3 {
		s.telemetryModes = payload[2] & 0x3F
	}
	if len(payload) >= 4 {
		s.advLocPolicy = payload[3]
	}
	if len(payload) >= 5 {
		s.multiAcks = payload[4]
	}
	s.settingsChangedLocked()
	s.mu.Unlock()
	return ss.send(serial.EncodeOK())
}

// setPathHashMode handles CMD_SET_PATH_HASH_MODE: [cmd][0][mode].
func (s *Server) setPathHashMode(ss *session, payload []byte) error {
	if len(payload) < 3 || payload[1] != 0 {
		return ss.send(serial.EncodeErr(serial.ErrCodeUnsupportedCmd))
	}
	if payload[2] >= 3 {
		return ss.send(serial.EncodeErr(serial.ErrCodeIllegalArg))
	}
	s.mu.Lock()
	s.pathHashMode = payload[2]
	s.settingsChangedLocked()
	s.mu.Unlock()
	return ss.send(serial.EncodeOK())
}

// selfInfo builds the SELF_INFO reply from the node's key and the current
// (mutable) identity: name and radio params may have been changed by SET_*
// commands since construction.
func (s *Server) selfInfo() []byte {
	s.mu.RLock()
	si := &serial.SelfInfo{
		AdvType:           s.id.AdvType,
		TxPower:           s.txPower,
		MaxTxPower:        s.id.MaxTxPower,
		PublicKey:         s.node.PublicKey(),
		AdvLat:            s.advLat,
		AdvLon:            s.advLon,
		AdvLocPolicy:      s.advLocPolicy,
		MultiAcks:         s.multiAcks,
		TelemetryMode:     s.telemetryModes,
		ManualAddContacts: s.manualAdd,
		RadioFreq:         s.radioFreqKHz,
		RadioBw:           s.radioBwHz,
		RadioSf:           s.radioSF,
		RadioCr:           s.radioCR,
		Name:              s.name,
	}
	s.mu.RUnlock()
	return si.Encode()
}

// sendSelfAdvert answers CMD_SEND_SELF_ADVERT. Byte 1 set to 1 floods the
// advert in the default scope; otherwise it goes out zero-hop.
func (s *Server) sendSelfAdvert(ss *session, payload []byte) error {
	if s.sendAdvert == nil {
		return ss.send(serial.EncodeErr(serial.ErrCodeUnsupportedCmd))
	}
	flood := len(payload) >= 2 && payload[1] == 1

	s.mu.RLock()
	ad := &codec.AdvertAppData{NodeType: s.id.AdvType, Name: s.name}
	if s.advLocPolicy != 0 {
		lat, lon := float64(s.advLat)/1e6, float64(s.advLon)/1e6
		ad.Lat, ad.Lon = &lat, &lon
	}
	scope := s.defaultScopeKey
	s.mu.RUnlock()

	if err := s.sendAdvert(ss.ctx, ad, flood, scope); err != nil {
		s.log.Warn("self advert failed", "error", err)
		return ss.send(serial.EncodeErr(serial.ErrCodeTableFull))
	}
	return ss.send(serial.EncodeOK())
}

// setAdvertLatLon answers CMD_SET_ADVERT_LATLON: [lat int32][lon int32] in
// degrees x1e6, optionally followed by an altitude that firmware reserves for
// future use.
func (s *Server) setAdvertLatLon(ss *session, payload []byte) error {
	if len(payload) < 9 {
		return ss.send(serial.EncodeErr(serial.ErrCodeUnsupportedCmd))
	}
	lat := int32(binary.LittleEndian.Uint32(payload[1:5]))
	lon := int32(binary.LittleEndian.Uint32(payload[5:9]))
	if lat < -90e6 || lat > 90e6 || lon < -180e6 || lon > 180e6 {
		return ss.send(serial.EncodeErr(serial.ErrCodeIllegalArg))
	}
	s.mu.Lock()
	s.advLat, s.advLon = lat, lon
	s.saveSettingsLocked()
	s.mu.Unlock()
	return ss.send(serial.EncodeOK())
}

// setFloodScopeKey answers CMD_SET_FLOOD_SCOPE_KEY. Byte 1 is 0 to set (with a
// 16-byte key) or clear (without one) the override scope, or 1 to send
// unscoped. Firmware handles no other value.
func (s *Server) setFloodScopeKey(ss *session, payload []byte) error {
	if len(payload) < 2 || payload[1] > 1 {
		return ss.send(serial.EncodeErr(serial.ErrCodeUnsupportedCmd))
	}
	s.mu.Lock()
	if payload[1] == 1 {
		s.scopeUnscoped = true
	} else {
		s.scopeOverride = router.TransportKey{}
		if len(payload) >= 2+16 {
			copy(s.scopeOverride[:], payload[2:18])
		}
		s.scopeUnscoped = false
	}
	s.applyFloodScopeLocked()
	s.mu.Unlock()
	return ss.send(serial.EncodeOK())
}

// setDefaultFloodScope answers CMD_SET_DEFAULT_FLOOD_SCOPE: [name 31][key 16]
// sets the default scope, and a shorter frame clears it. The name must be
// NUL-terminated within its field and not empty.
func (s *Server) setDefaultFloodScope(ss *session, payload []byte) error {
	var name string
	var key router.TransportKey
	if len(payload) >= 1+31+16 {
		n := bytes.IndexByte(payload[1:32], 0)
		if n <= 0 {
			return ss.send(serial.EncodeErr(serial.ErrCodeIllegalArg))
		}
		name = string(payload[1 : 1+n])
		copy(key[:], payload[32:48])
	}
	s.mu.Lock()
	s.defaultScopeName, s.defaultScopeKey = name, key
	s.applyFloodScopeLocked()
	s.saveSettingsLocked()
	s.mu.Unlock()
	return ss.send(serial.EncodeOK())
}

// floodScopeLocked returns the scope for the app's flood traffic, following
// firmware's MyMesh::sendFloodScoped: unscoped if the app asked for it, else
// the override, else the default scope.
func (s *Server) floodScopeLocked() router.TransportKey {
	switch {
	case s.scopeUnscoped:
		return router.TransportKey{}
	case !s.scopeOverride.IsNull():
		return s.scopeOverride
	default:
		return s.defaultScopeKey
	}
}

func (s *Server) applyFloodScopeLocked() {
	if s.setFloodScope != nil {
		s.setFloodScope(s.floodScopeLocked())
	}
}

// setName updates the advertised name reported in subsequent SELF_INFO replies.
func (s *Server) setName(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.name = name
	s.saveSettingsLocked()
}

// Name returns the current advertised name, which the app can change.
func (s *Server) Name() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.name
}

// getChannel answers CMD_GET_CHANNEL. Configured indices return their name and
// secret; in-range unconfigured indices report empty; out-of-range indices
// return NotFound, matching the firmware.
func (s *Server) getChannel(ss *session, payload []byte) error {
	idx, err := serial.ParseGetChannel(payload)
	if err != nil {
		return ss.send(serial.EncodeErr(serial.ErrCodeIllegalArg))
	}
	s.mu.RLock()
	if int(idx) >= len(s.channels) {
		s.mu.RUnlock()
		return ss.send(serial.EncodeErr(serial.ErrCodeNotFound))
	}
	ch := s.channels[idx]
	s.mu.RUnlock()
	return ss.send((&serial.ChannelInfo{Index: idx, Name: ch.name, Secret: ch.secret}).Encode())
}

// setChannel handles CMD_SET_CHANNEL, storing a channel's name and 128-bit key
// and registering the key with the node so incoming messages on it decrypt.
func (s *Server) setChannel(ss *session, payload []byte) error {
	// The firmware supports only 128-bit secrets; a 256-bit frame is rejected.
	if len(payload) >= serial.SetChannel256Len {
		return ss.send(serial.EncodeErr(serial.ErrCodeUnsupportedCmd))
	}
	idx, name, secret, err := serial.ParseSetChannel(payload)
	if err != nil {
		return ss.send(serial.EncodeErr(serial.ErrCodeIllegalArg))
	}
	entry := channelEntry{name: name, secret: secret}
	s.mu.Lock()
	if int(idx) >= len(s.channels) {
		s.mu.Unlock()
		return ss.send(serial.EncodeErr(serial.ErrCodeNotFound))
	}
	old := s.channels[idx]
	s.channels[idx] = entry
	s.saveChannelLocked(idx)
	// Another slot may hold the same key; it must keep decrypting.
	dropOld := old.active() && !s.keyInUseLocked(old.secret)
	s.mu.Unlock()

	if dropOld {
		s.node.RemoveChannel(old.secret)
	}
	if entry.active() {
		s.node.AddChannel(secret)
	}
	return ss.send(serial.EncodeOK())
}

// keyInUseLocked reports whether any active slot holds key. Callers hold s.mu.
func (s *Server) keyInUseLocked(key []byte) bool {
	for _, ch := range s.channels {
		if ch.active() && bytes.Equal(ch.secret, key) {
			return true
		}
	}
	return false
}

// channelKey returns the 16-byte key for a channel index, or nil if the index is
// out of range or the slot is not active.
func (s *Server) channelKey(idx uint8) []byte {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if int(idx) >= len(s.channels) || !s.channels[idx].active() {
		return nil
	}
	return s.channels[idx].secret
}

// channelIndexForKey finds the index of the active channel whose key is key.
// Matching on the key, not its 1-byte hash, keeps two channels that share a
// hash apart.
func (s *Server) channelIndexForKey(key []byte) (uint8, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for i, ch := range s.channels {
		if ch.active() && bytes.Equal(ch.secret, key) {
			return uint8(i), true
		}
	}
	return 0, false
}

// sendTextMsg handles CMD_SEND_TXT_MSG: resolve the recipient, send the message
// through the node, reply RESP_CODE_SENT, and push PUSH_CODE_SEND_CONFIRMED when
// the recipient acknowledges.
func (s *Server) sendTextMsg(ss *session, payload []byte) error {
	if s.sendMessage != nil {
		return s.sendTextMsgV2(ss, payload)
	}
	if s.sendDM == nil {
		return ss.send(serial.EncodeErr(serial.ErrCodeUnsupportedCmd))
	}
	req, err := serial.ParseSendTxtMsg(payload)
	if err != nil {
		return ss.send(serial.EncodeErr(serial.ErrCodeIllegalArg))
	}
	ct := s.resolveContact(req.DestPrefix)
	if ct == nil {
		return ss.send(serial.EncodeErr(serial.ErrCodeNotFound))
	}

	switch req.TxtType {
	case serial.TxtTypePlain, serial.TxtTypeCLI, serial.TxtTypeCLICommand:
	default:
		return ss.send(serial.EncodeErr(serial.ErrCodeUnsupportedCmd))
	}

	// Remote-admin CLI commands are not ACKed: reply SENT with a zero
	// expected-ack and register no confirmation. The reply returns later as a
	// CONTACT_MSG_RECV with the CLI type, which the app routes as a cli_reply.
	if req.TxtType == serial.TxtTypeCLI || req.TxtType == serial.TxtTypeCLICommand {
		flood, err := s.sendDM(ss.ctx, ct.ID, req.Text, req.TxtType, req.Attempt, nil)
		if err != nil {
			s.log.Warn("cli send failed", "to", ct.ID.String(), "error", err)
			return ss.send(serial.EncodeErr(serial.ErrCodeTableFull))
		}
		sentType := uint8(serial.SentTypeDirect)
		if flood {
			sentType = serial.SentTypeFlood
		}
		return ss.send(serial.EncodeSent(sentType, 0, 8000))
	}

	// The app correlates its RESP_CODE_SENT.expected_ack with the later
	// PUSH_CODE_SEND_CONFIRMED.ack_code; a server-side token keeps that pairing
	// unique regardless of the on-air ACK CRC.
	token := s.ackCounter.Add(1)
	start := time.Now()
	flood, err := s.sendDM(ss.ctx, ct.ID, req.Text, req.TxtType, req.Attempt, func() {
		rtt := uint32(time.Since(start).Milliseconds())
		s.pushToSessions(serial.EncodeSendConfirmed(token, rtt))
	})
	if err != nil {
		s.log.Warn("send failed", "to", ct.ID.String(), "error", err)
		return ss.send(serial.EncodeErr(serial.ErrCodeTableFull))
	}

	sentType := uint8(serial.SentTypeDirect)
	estTimeout := uint32(4000)
	if flood {
		sentType = serial.SentTypeFlood
		estTimeout = 8000
	}
	return ss.send(serial.EncodeSent(sentType, token, estTimeout))
}

// sendTextMsgV2 handles CMD_SEND_TXT_MSG through Config.SendMessage, which
// reports the real ACK hash and timeout (firmware MyMesh CMD_SEND_TXT_MSG).
func (s *Server) sendTextMsgV2(ss *session, payload []byte) error {
	req, err := serial.ParseSendTxtMsg(payload)
	if err != nil {
		return ss.send(serial.EncodeErr(serial.ErrCodeIllegalArg))
	}
	ct := s.resolveContact(req.DestPrefix)
	if ct == nil {
		return ss.send(serial.EncodeErr(serial.ErrCodeNotFound))
	}
	switch req.TxtType {
	case serial.TxtTypePlain, serial.TxtTypeCLI, serial.TxtTypeCLICommand:
	default:
		return ss.send(serial.EncodeErr(serial.ErrCodeUnsupportedCmd))
	}

	// The ACK can arrive before SendMessage returns the hash it is matched by.
	var expected atomic.Uint32
	ready := make(chan struct{})
	start := time.Now()
	res, err := s.sendMessage(ss.ctx, ct.ID, MessageRequest{
		Text:      req.Text,
		TxtType:   req.TxtType,
		Attempt:   req.Attempt,
		Timestamp: req.SenderTS,
		OnACK: func() {
			<-ready
			// Firmware pushes to whichever app is connected, which may have
			// reconnected since sending.
			if ack := expected.Load(); ack != 0 {
				s.pushToSessions(serial.EncodeSendConfirmed(ack, uint32(time.Since(start).Milliseconds())))
			}
		},
	})
	if err == nil {
		expected.Store(res.ExpectedACK)
	}
	close(ready)
	if err != nil {
		s.log.Warn("send failed", "to", ct.ID.String(), "error", err)
		return ss.send(serial.EncodeErr(serial.ErrCodeTableFull))
	}

	sentType := uint8(serial.SentTypeDirect)
	if res.Flood {
		sentType = serial.SentTypeFlood
	}
	return ss.send(serial.EncodeSent(sentType, res.ExpectedACK, uint32(res.EstTimeout.Milliseconds())))
}

// sendChannelMsg handles CMD_SEND_CHANNEL_TXT_MSG. Unlike a direct message, the
// firmware replies with RESP_CODE_OK (not RESP_CODE_SENT) and there is no
// delivery confirmation: group messages are unacknowledged broadcasts.
func (s *Server) sendChannelMsg(ss *session, payload []byte) error {
	if s.sendChannel == nil && s.sendChanMsg == nil {
		return ss.send(serial.EncodeErr(serial.ErrCodeUnsupportedCmd))
	}
	req, err := serial.ParseSendChannelTxtMsg(payload)
	if err != nil {
		return ss.send(serial.EncodeErr(serial.ErrCodeIllegalArg))
	}
	if req.TxtType != 0 { // firmware only accepts TXT_TYPE_PLAIN on a channel
		return ss.send(serial.EncodeErr(serial.ErrCodeUnsupportedCmd))
	}
	key := s.channelKey(req.ChannelIdx)
	if key == nil {
		return ss.send(serial.EncodeErr(serial.ErrCodeNotFound))
	}
	name := s.Name()
	if s.sendChanMsg != nil {
		err = s.sendChanMsg(ss.ctx, key, name, req.Text, req.SenderTS)
	} else {
		prefix := name + ": "
		err = s.sendChannel(ss.ctx, key, prefix+codec.TruncateUTF8(req.Text, codec.MaxTextLen-len(prefix)))
	}
	if err != nil {
		s.log.Warn("channel send failed", "channel", req.ChannelIdx, "error", err)
		return ss.send(serial.EncodeErr(serial.ErrCodeNotFound))
	}
	return ss.send(serial.EncodeOK())
}

// resolveContact finds the stored contact whose public key starts with prefix
// (the 6-byte prefix the app sends), or nil if none match.
func (s *Server) resolveContact(prefix []byte) *contact.ContactInfo {
	var found *contact.ContactInfo
	s.node.Contacts().ForEach(func(c *contact.ContactInfo) bool {
		if bytes.HasPrefix(c.ID[:], prefix) {
			found = c
			return false
		}
		return true
	})
	return found
}

// sendNextMessage drains one queued incoming message, encoded for the session's
// negotiated protocol version, or reports the queue empty.
func (s *Server) sendNextMessage(ss *session) error {
	s.msgMu.Lock()
	if len(s.queue) == 0 {
		s.msgMu.Unlock()
		return ss.send(serial.EncodeNoMoreMessages())
	}
	qm := s.queue[0]
	s.queue = s.queue[1:]
	s.msgMu.Unlock()

	v3 := ss.appTargetVer >= 3
	var frame []byte
	if qm.isData {
		frame = encodeChannelDataRecv(qm)
	} else if qm.isChannel {
		frame = serial.EncodeChannelMsgRecv(v3, qm.snr, qm.channelIdx, qm.pathLen, qm.txtType, qm.senderTS, qm.text)
	} else {
		frame = serial.EncodeContactMsgRecv(v3, qm.snr, qm.senderPrefix[:], qm.pathLen, qm.txtType, qm.senderTS, qm.text)
	}
	return ss.send(frame)
}

// handleEvent receives node events, queuing incoming messages and pushing live
// contact updates to connected apps.
func (s *Server) handleEvent(evt any) {
	switch e := evt.(type) {
	case *event.TextMessageReceived:
		if !s.handleRemoteCLI(e) {
			s.enqueueDM(e)
		}
	case *event.GroupTextReceived:
		s.enqueueChannel(e)
	case *event.GroupDataReceived:
		s.enqueueChannelData(e)
	case *event.AdvertReceived:
		s.pushAdvert(e)
		s.recordAdvertPath(e)
	case *event.LoginResponse:
		s.pushLoginSuccess(e)
	case *event.LoginFailed:
		s.pushToSessions(serial.EncodeLoginFail(e.From[:6]))
	case *event.StatusResponse:
		s.pushStatusResponse(e)
	case *event.TelemetryResponse:
		s.pushTelemetryResponse(e)
	case *event.BinaryResponse:
		s.pushToSessions(serial.EncodeBinaryResponse(e.Tag, e.Data))
	case *event.UnhandledResponse:
		// Firmware v1.18 hands unmatched responses (sensor push telemetry) to
		// the app in the same frame as a matched binary response.
		s.pushToSessions(serial.EncodeBinaryResponse(e.Tag, e.Content))
	case *event.TraceReceived:
		s.pushTraceData(e)
	case *event.ContactPathUpdated:
		if e.Contact != nil {
			s.NotifyPathUpdated(e.Contact.ID)
		}
	case *event.ContactsFull:
		s.NotifyContactsFull()
	case *event.PathDiscoveryResponse:
		s.pushPathDiscovery(e)
	case *event.PacketReceived:
		s.pushControlData(e.RawPacket)
		s.pushRawData(e.RawPacket)
	}
}

// sendLoginCmd handles CMD_SEND_LOGIN: send a login to a remote server and reply
// SENT. The result arrives later as a LoginResponse event, pushed as
// LOGIN_SUCCESS.
func (s *Server) sendLoginCmd(ss *session, payload []byte) error {
	if s.sendLogin == nil {
		return ss.send(serial.EncodeErr(serial.ErrCodeUnsupportedCmd))
	}
	if len(payload) < 1+32 {
		return ss.send(serial.EncodeErr(serial.ErrCodeIllegalArg))
	}
	var to core.MeshCoreID
	copy(to[:], payload[1:33])
	if s.node.Contacts().GetByPubKey(to) == nil {
		return ss.send(serial.EncodeErr(serial.ErrCodeNotFound))
	}
	password := string(payload[33:])
	res, err := s.sendLogin(ss.ctx, to, password)
	if err != nil {
		s.log.Warn("login send failed", "to", to.String(), "error", err)
		return ss.send(serial.EncodeErr(serial.ErrCodeTableFull))
	}
	// The app correlates LOGIN_SUCCESS by the target's pubkey prefix; the SENT
	// frame carries the first 4 pubkey bytes as its expected-ack (firmware parity).
	res.Tag = binary.LittleEndian.Uint32(to[:4])
	return ss.send(encodeRequestSent(res))
}

// pushLoginSuccess emits PUSH_CODE_LOGIN_SUCCESS from a login response event.
func (s *Server) pushLoginSuccess(e *event.LoginResponse) {
	if e.Legacy {
		s.pushToSessions(serial.EncodeLoginSuccessLegacy(e.From[:6]))
		return
	}
	s.pushToSessions(serial.EncodeLoginSuccessByte(
		e.From[:6], e.AdminByte, e.ServerTimestamp, e.Permissions, e.FirmwareVerLevel))
}

// sendStatusReq handles CMD_SEND_STATUS_REQ: request status from a remote server
// and reply SENT. The status blob arrives later as a StatusResponse event.
func (s *Server) sendStatusReq(ss *session, payload []byte) error {
	if s.sendStatus == nil {
		return ss.send(serial.EncodeErr(serial.ErrCodeUnsupportedCmd))
	}
	if len(payload) < 1+32 {
		return ss.send(serial.EncodeErr(serial.ErrCodeIllegalArg))
	}
	var to core.MeshCoreID
	copy(to[:], payload[1:33])
	if s.node.Contacts().GetByPubKey(to) == nil {
		return ss.send(serial.EncodeErr(serial.ErrCodeNotFound))
	}
	res, err := s.sendStatus(ss.ctx, to)
	if err != nil {
		s.log.Warn("status request failed", "to", to.String(), "error", err)
		return ss.send(serial.EncodeErr(serial.ErrCodeTableFull))
	}
	return ss.send(encodeRequestSent(res))
}

// pushStatusResponse emits PUSH_CODE_STATUS_RESPONSE from a status response event.
func (s *Server) pushStatusResponse(e *event.StatusResponse) {
	s.pushToSessions(serial.EncodeStatusResponse(e.From[:6], e.Data))
}

// sendTelemetryReq handles CMD_SEND_TELEMETRY_REQ. A self request (len 4) is
// answered immediately (empty, since a software node has no sensors); a remote
// request ([code][3 reserved][pubkey]) sends a request and replies SENT, with
// the telemetry arriving later as a TelemetryResponse event.
func (s *Server) sendTelemetryReq(ss *session, payload []byte) error {
	if len(payload) <= 4 {
		pk := s.node.PublicKey()
		return ss.send(serial.EncodeTelemetryResponse(pk[:6], s.selfTelemetry()))
	}
	if s.sendTelemetry == nil {
		return ss.send(serial.EncodeErr(serial.ErrCodeUnsupportedCmd))
	}
	if len(payload) < 4+32 {
		return ss.send(serial.EncodeErr(serial.ErrCodeIllegalArg))
	}
	var to core.MeshCoreID
	copy(to[:], payload[4:36])
	if s.node.Contacts().GetByPubKey(to) == nil {
		return ss.send(serial.EncodeErr(serial.ErrCodeNotFound))
	}
	res, err := s.sendTelemetry(ss.ctx, to)
	if err != nil {
		s.log.Warn("telemetry request failed", "to", to.String(), "error", err)
		return ss.send(serial.EncodeErr(serial.ErrCodeTableFull))
	}
	return ss.send(encodeRequestSent(res))
}

// selfTelemetry is the CayenneLPP reading firmware always reports for itself:
// battery voltage on the self channel.
func (s *Server) selfTelemetry() []byte {
	return telemetry.AppendVoltage(nil, telemetry.ChannelSelf, s.id.BatteryMilliVolts)
}

// pushTelemetryResponse emits PUSH_CODE_TELEMETRY_RESPONSE from a telemetry event.
func (s *Server) pushTelemetryResponse(e *event.TelemetryResponse) {
	s.pushToSessions(serial.EncodeTelemetryResponse(e.From[:6], e.Data))
}

// sendBinaryReqCmd handles CMD_SEND_BINARY_REQ: [cmd][pubkey 32][request data].
// It replies SENT with the request tag, and the reply arrives later as a
// BinaryResponse event.
func (s *Server) sendBinaryReqCmd(ss *session, payload []byte) error {
	if s.sendBinaryReq == nil {
		return ss.send(serial.EncodeErr(serial.ErrCodeUnsupportedCmd))
	}
	if len(payload) < 2+32 {
		return ss.send(serial.EncodeErr(serial.ErrCodeIllegalArg))
	}
	var to core.MeshCoreID
	copy(to[:], payload[1:33])
	if s.node.Contacts().GetByPubKey(to) == nil {
		return ss.send(serial.EncodeErr(serial.ErrCodeNotFound))
	}
	res, err := s.sendBinaryReq(ss.ctx, to, payload[33:])
	if err != nil {
		s.log.Warn("binary request failed", "to", to.String(), "error", err)
		return ss.send(serial.EncodeErr(serial.ErrCodeTableFull))
	}
	return ss.send(encodeRequestSent(res))
}

func encodeRequestSent(res RequestResult) []byte {
	var sentType uint8 = serial.SentTypeDirect
	if res.Flood {
		sentType = serial.SentTypeFlood
	}
	return serial.EncodeSent(sentType, res.Tag, uint32(res.EstTimeout.Milliseconds()))
}

// sendAnonReqCmd handles CMD_SEND_ANON_REQ: [cmd][pubkey 32][request data].
// Unlike a binary request, the target needn't be a contact; the node adds a
// transient one. It replies SENT with the request tag.
func (s *Server) sendAnonReqCmd(ss *session, payload []byte) error {
	if s.sendAnonReq == nil {
		return ss.send(serial.EncodeErr(serial.ErrCodeUnsupportedCmd))
	}
	if len(payload) < 2+32 {
		return ss.send(serial.EncodeErr(serial.ErrCodeIllegalArg))
	}
	var to core.MeshCoreID
	copy(to[:], payload[1:33])
	res, err := s.sendAnonReq(ss.ctx, to, payload[33:])
	if err != nil {
		s.log.Warn("anon request failed", "to", to.String(), "error", err)
		return ss.send(serial.EncodeErr(serial.ErrCodeTableFull))
	}
	return ss.send(encodeRequestSent(res))
}

// sendTracePath handles CMD_SEND_TRACE_PATH: send a trace with the app's tag and
// reply SENT. The result arrives later as a TraceReceived event.
func (s *Server) sendTracePath(ss *session, payload []byte) error {
	if s.sendTrace == nil {
		return ss.send(serial.EncodeErr(serial.ErrCodeUnsupportedCmd))
	}
	tag, authCode, flags, path, err := serial.ParseSendTracePath(payload)
	if err != nil {
		return ss.send(serial.EncodeErr(serial.ErrCodeIllegalArg))
	}
	res, err := s.sendTrace(ss.ctx, tag, authCode, flags, path)
	if err != nil {
		s.log.Warn("trace failed", "error", err)
		return ss.send(serial.EncodeErr(serial.ErrCodeTableFull))
	}
	// Firmware reports a trace as direct, correlated by the app's own tag.
	res.Tag, res.Flood = tag, false
	return ss.send(encodeRequestSent(res))
}

// pushTraceData emits PUSH_CODE_TRACE_DATA from a completed-trace event.
func (s *Server) pushTraceData(e *event.TraceReceived) {
	var lastSNR int8
	if e.RawPacket != nil {
		lastSNR = e.RawPacket.SNR
	}
	s.pushToSessions(serial.EncodeTraceData(e.Flags, e.Tag, e.AuthCode, e.PathHashes, e.SNRs, lastSNR))
}

// pushAdvert emits NEW_ADVERT (the full contact frame) for a node that was not
// stored, so the app can offer to add it, or ADVERT (pubkey only) for a stored
// contact, new or not. Firmware's is_new means "not in contacts[]".
func (s *Server) pushAdvert(e *event.AdvertReceived) {
	if e.Contact == nil {
		return
	}
	if !e.Stored {
		s.pushToSessions(contactToWire(e.Contact).EncodeWithCode(serial.PushCodeNewAdvert))
	} else {
		s.pushToSessions(serial.EncodeAdvert([32]byte(e.Contact.ID)))
	}
}

// advertPath is the route an advert took to reach us (firmware AdvertPath).
type advertPath struct {
	prefix  [7]byte
	recvTS  uint32
	pathLen uint8
	path    []byte
}

// advertPathTableSize is firmware's ADVERT_PATH_TABLE_SIZE.
const advertPathTableSize = 16

// recordAdvertPath caches the inbound path of an advert, replacing the entry
// for the same node or else the oldest (firmware onDiscoveredContact).
func (s *Server) recordAdvertPath(e *event.AdvertReceived) {
	if e.Contact == nil || e.RawPacket == nil {
		return
	}
	ap := advertPath{
		recvTS:  s.node.Clock().GetCurrentTime(),
		pathLen: e.RawPacket.PathLen,
		path:    slices.Clone(e.RawPacket.Path),
	}
	copy(ap.prefix[:], e.Contact.ID[:])

	s.mu.Lock()
	defer s.mu.Unlock()
	if i := slices.IndexFunc(s.advertPaths, func(p advertPath) bool { return p.prefix == ap.prefix }); i >= 0 {
		s.advertPaths[i] = ap
		return
	}
	if len(s.advertPaths) < advertPathTableSize {
		s.advertPaths = append(s.advertPaths, ap)
		return
	}
	oldest := 0
	for i, p := range s.advertPaths {
		if p.recvTS < s.advertPaths[oldest].recvTS {
			oldest = i
		}
	}
	s.advertPaths[oldest] = ap
}

// getAdvertPath handles CMD_GET_ADVERT_PATH: [cmd][reserved][pubkey 32]. It
// replies [RESP_CODE_ADVERT_PATH][recv_ts u32][path_len][path].
func (s *Server) getAdvertPath(ss *session, payload []byte) error {
	if len(payload) < 2+32 {
		return ss.send(serial.EncodeErr(serial.ErrCodeUnsupportedCmd))
	}
	var prefix [7]byte
	copy(prefix[:], payload[2:])
	s.mu.RLock()
	i := slices.IndexFunc(s.advertPaths, func(p advertPath) bool { return p.prefix == prefix })
	var ap advertPath
	if i >= 0 {
		ap = s.advertPaths[i]
	}
	s.mu.RUnlock()
	if i < 0 {
		return ss.send(serial.EncodeErr(serial.ErrCodeNotFound))
	}
	b := []byte{serial.RespCodeAdvertPath}
	b = binary.LittleEndian.AppendUint32(b, ap.recvTS)
	b = append(b, ap.pathLen)
	return ss.send(append(b, ap.path...))
}

// NotifyContactDeleted emits PUSH_CODE_CONTACT_DELETED. Wire it to the contact
// store's overwrite/removal callback (e.g. ContactManager.SetOnContactOverwrite).
func (s *Server) NotifyContactDeleted(id core.MeshCoreID) {
	s.pushToSessions(serial.EncodeContactDeleted([32]byte(id)))
}

// NotifyPathUpdated emits PUSH_CODE_PATH_UPDATED for a contact whose route
// changed. The server calls it for event.ContactPathUpdated.
func (s *Server) NotifyPathUpdated(id core.MeshCoreID) {
	s.pushToSessions(serial.EncodePathUpdated([32]byte(id)))
}

// NotifyContactsFull emits PUSH_CODE_CONTACTS_FULL when the contact table is
// full. The server calls it for event.ContactsFull.
func (s *Server) NotifyContactsFull() {
	s.pushToSessions(serial.EncodeContactsFull())
}

// enqueueDM queues an incoming direct message and tickles connected apps.
func (s *Server) enqueueDM(e *event.TextMessageReceived) {
	pathLen, snr := receivedRoute(e.RawPacket)
	qm := queuedMessage{
		pathLen:  pathLen,
		txtType:  e.TxtType,
		senderTS: e.Timestamp,
		snr:      snr,
		text:     e.Message,
	}
	copy(qm.senderPrefix[:], e.From[:])
	// The app reads a signed message's author from the 4 bytes before the
	// text (firmware onSignedMessageRecv). Room servers post this way.
	if e.TxtType == codec.TxtTypeSigned && len(e.SenderPubKeyPrefix) == 4 {
		qm.text = string(e.SenderPubKeyPrefix) + qm.text
	}
	s.enqueue(qm)
}

// enqueueChannel queues an incoming group message under the channel index whose
// key decrypted it. Messages on unknown channels are dropped.
func (s *Server) enqueueChannel(e *event.GroupTextReceived) {
	idx, ok := s.channelIndexForKey(e.ChannelKey)
	if !ok {
		s.log.Debug("dropping message for unknown channel", "hash", e.ChannelHash)
		return
	}
	pathLen, snr := receivedRoute(e.RawPacket)
	s.enqueue(queuedMessage{
		isChannel:  true,
		channelIdx: idx,
		pathLen:    pathLen,
		txtType:    0, // plain
		senderTS:   e.SenderTimestamp,
		snr:        snr,
		text:       e.Message,
	})
}

// enqueueChannelData queues an incoming group datagram as firmware's
// onChannelDataRecv does, dropping any too large for one frame.
func (s *Server) enqueueChannelData(e *event.GroupDataReceived) {
	idx, ok := s.channelIndexForKey(e.ChannelKey)
	if !ok || len(e.Data) > serial.MaxChannelDataLength {
		return
	}
	pathLen, snr := receivedRoute(e.RawPacket)
	s.enqueue(queuedMessage{
		isChannel:  true,
		isData:     true,
		channelIdx: idx,
		pathLen:    pathLen,
		snr:        snr,
		dataType:   e.DataType,
		data:       e.Data,
	})
}

// encodeChannelDataRecv builds RESP_CODE_CHANNEL_DATA_RECV:
// [code][snr][0][0][channel_idx][path_len][data_type u16][data_len][data].
func encodeChannelDataRecv(qm queuedMessage) []byte {
	b := []byte{serial.RespCodeChannelDataRecv, byte(qm.snr), 0, 0, qm.channelIdx, qm.pathLen}
	b = binary.LittleEndian.AppendUint16(b, qm.dataType)
	b = append(b, byte(len(qm.data)))
	return append(b, qm.data...)
}

// sendChannelData handles CMD_SEND_CHANNEL_DATA:
// [cmd][channel_idx][path_len][path][data_type u16][data], where path_len
// 0xFF floods.
func (s *Server) sendChannelData(ss *session, payload []byte) error {
	if s.sendChanData == nil && s.sendChanPath == nil {
		return ss.send(serial.EncodeErr(serial.ErrCodeUnsupportedCmd))
	}
	if len(payload) < 4 {
		return ss.send(serial.EncodeErr(serial.ErrCodeIllegalArg))
	}
	pathLen := payload[2]
	flood := pathLen == serial.PathLenUnknown
	i := 3
	if !flood {
		info := codec.PathInfoFromWireByte(pathLen)
		if !info.IsValid() {
			return ss.send(serial.EncodeErr(serial.ErrCodeIllegalArg))
		}
		i += info.ByteLen()
	}
	if (flood && s.sendChanData == nil) || (!flood && s.sendChanPath == nil) {
		return ss.send(serial.EncodeErr(serial.ErrCodeUnsupportedCmd))
	}
	if len(payload) < i+2 {
		return ss.send(serial.EncodeErr(serial.ErrCodeIllegalArg))
	}
	dataType := binary.LittleEndian.Uint16(payload[i : i+2])
	data := payload[i+2:]
	key := s.channelKey(payload[1])
	switch {
	case key == nil:
		return ss.send(serial.EncodeErr(serial.ErrCodeNotFound))
	case dataType == 0, len(data) > codec.MaxGroupDataLength: // 0 is DATA_TYPE_RESERVED
		return ss.send(serial.EncodeErr(serial.ErrCodeIllegalArg))
	}
	var err error
	if flood {
		err = s.sendChanData(ss.ctx, key, dataType, data)
	} else {
		err = s.sendChanPath(ss.ctx, key, pathLen, payload[3:i], dataType, data)
	}
	if err != nil {
		s.log.Warn("channel data send failed", "channel", payload[1], "error", err)
		return ss.send(serial.EncodeErr(serial.ErrCodeTableFull))
	}
	return ss.send(serial.EncodeOK())
}

// sendRawDataCmd handles CMD_SEND_RAW_DATA: [cmd][path_len][path][data],
// with at least 4 bytes of data. Flood (path_len 0xFF) is not supported, as
// in firmware.
func (s *Server) sendRawDataCmd(ss *session, payload []byte) error {
	if s.sendRawData == nil || len(payload) < 6 {
		return ss.send(serial.EncodeErr(serial.ErrCodeUnsupportedCmd))
	}
	pathLen := payload[1]
	info := codec.PathInfoFromWireByte(pathLen)
	if pathLen == serial.PathLenUnknown || !info.IsValid() {
		return ss.send(serial.EncodeErr(serial.ErrCodeUnsupportedCmd))
	}
	i := 2 + info.ByteLen()
	if i+4 > len(payload) {
		return ss.send(serial.EncodeErr(serial.ErrCodeIllegalArg))
	}
	if err := s.sendRawData(ss.ctx, pathLen, payload[2:i], payload[i:]); err != nil {
		s.log.Warn("raw data send failed", "error", err)
		return ss.send(serial.EncodeErr(serial.ErrCodeTableFull))
	}
	return ss.send(serial.EncodeOK())
}

// sendRawPacketCmd handles CMD_SEND_RAW_PACKET: [cmd][priority][packet].
func (s *Server) sendRawPacketCmd(ss *session, payload []byte) error {
	if s.sendRawPacket == nil || len(payload) < 4 {
		return ss.send(serial.EncodeErr(serial.ErrCodeUnsupportedCmd))
	}
	pkt := &codec.Packet{}
	if err := pkt.ReadFrom(payload[2:]); err != nil || pkt.PayloadVersion() != codec.PayloadVer1 {
		return ss.send(serial.EncodeErr(serial.ErrCodeIllegalArg))
	}
	if err := s.sendRawPacket(ss.ctx, pkt, payload[1]); err != nil {
		s.log.Warn("raw packet send failed", "error", err)
		return ss.send(serial.EncodeErr(serial.ErrCodeTableFull))
	}
	return ss.send(serial.EncodeOK())
}

// pushRawData pushes a RAW_CUSTOM packet that reached us directly as
// PUSH_CODE_RAW_DATA: [code][snr][rssi][0xFF][payload] (firmware
// onRawDataRecv). Like firmware, it is not queued for an absent app.
func (s *Server) pushRawData(pkt *codec.Packet) {
	if pkt == nil || pkt.PayloadType() != codec.PayloadTypeRawCustom || pkt.IsFlood() || pkt.HopCount() != 0 {
		return
	}
	b := []byte{serial.PushCodeRawData, byte(pkt.SNR), 0, 0xFF}
	s.pushToSessions(append(b, pkt.Payload...))
}

// maxSignDataLen is firmware's MAX_SIGN_DATA_LEN.
const maxSignDataLen = 8 * 1024

// signCmd handles the signing sequence: SIGN_START replies with the most data
// it accepts, each SIGN_DATA appends a chunk, and SIGN_FINISH replies with the
// signature (firmware MyMesh CMD_SIGN_*).
func (s *Server) signCmd(ss *session, payload []byte) error {
	if s.sign == nil {
		return ss.send(serial.EncodeErr(serial.ErrCodeUnsupportedCmd))
	}
	switch payload[0] {
	case serial.CmdSignStart:
		ss.signData = make([]byte, 0, maxSignDataLen)
		b := []byte{serial.RespCodeSignStart, 0}
		return ss.send(binary.LittleEndian.AppendUint32(b, maxSignDataLen))
	case serial.CmdSignData:
		switch {
		case len(payload) < 2:
			return ss.send(serial.EncodeErr(serial.ErrCodeUnsupportedCmd))
		case ss.signData == nil:
			return ss.send(serial.EncodeErr(serial.ErrCodeBadState))
		case len(ss.signData)+len(payload)-1 > maxSignDataLen:
			return ss.send(serial.EncodeErr(serial.ErrCodeTableFull))
		}
		ss.signData = append(ss.signData, payload[1:]...)
		return ss.send(serial.EncodeOK())
	default:
		if ss.signData == nil {
			return ss.send(serial.EncodeErr(serial.ErrCodeBadState))
		}
		sig := s.sign(ss.signData)
		ss.signData = nil
		return ss.send(append([]byte{serial.RespCodeSignature}, sig...))
	}
}

// sendControlData handles CMD_SEND_CONTROL_DATA: [cmd][data], where data's
// first byte has the 0x80 flag.
func (s *Server) sendControlData(ss *session, payload []byte) error {
	if s.sendControl == nil || len(payload) < 2 || payload[1]&0x80 == 0 {
		return ss.send(serial.EncodeErr(serial.ErrCodeUnsupportedCmd))
	}
	if err := s.sendControl(ss.ctx, payload[1:]); err != nil {
		s.log.Warn("control data send failed", "error", err)
		return ss.send(serial.EncodeErr(serial.ErrCodeTableFull))
	}
	return ss.send(serial.EncodeOK())
}

// pushControlData pushes a zero-hop CONTROL packet carrying app data as
// PUSH_CODE_CONTROL_DATA: [code][snr][rssi][path_len][payload] (firmware
// Mesh::onRecvPacket and onControlDataRecv). Like firmware, it is not queued
// for an app that isn't connected.
func (s *Server) pushControlData(pkt *codec.Packet) {
	if pkt == nil || pkt.PayloadType() != codec.PayloadTypeControl || pkt.IsFlood() ||
		pkt.HopCount() != 0 || len(pkt.Payload) == 0 || pkt.Payload[0]&0x80 == 0 {
		return
	}
	b := []byte{serial.PushCodeControlData, byte(pkt.SNR), 0, pkt.PathLen}
	s.pushToSessions(append(b, pkt.Payload...))
}

// sendPathDiscovery handles CMD_SEND_PATH_DISCOVERY_REQ: [cmd][0][pubkey 32].
// The request always floods, so SENT reports a flood.
func (s *Server) sendPathDiscovery(ss *session, payload []byte) error {
	if s.sendDiscovery == nil || len(payload) < 2+32 || payload[1] != 0 {
		return ss.send(serial.EncodeErr(serial.ErrCodeUnsupportedCmd))
	}
	to := core.MeshCoreID(payload[2:34])
	if s.node.Contacts().GetByPubKey(to) == nil {
		return ss.send(serial.EncodeErr(serial.ErrCodeNotFound))
	}
	tag, est, err := s.sendDiscovery(ss.ctx, to)
	if err != nil {
		s.log.Warn("path discovery failed", "to", to.String(), "error", err)
		return ss.send(serial.EncodeErr(serial.ErrCodeTableFull))
	}
	return ss.send(serial.EncodeSent(serial.SentTypeFlood, tag, uint32(est.Milliseconds())))
}

// pushPathDiscovery emits PUSH_CODE_PATH_DISCOVERY_RESPONSE:
// [code][0][pubkey prefix 6][out_path_len][out_path][in_path_len][in_path].
func (s *Server) pushPathDiscovery(e *event.PathDiscoveryResponse) {
	b := append([]byte{serial.PushCodePathDiscoveryResponse, 0}, e.From[:6]...)
	b = append(append(b, e.OutPathLen), e.OutPath...)
	b = append(append(b, e.InPathLen), e.InPath...)
	s.pushToSessions(b)
}

// receivedRoute returns the path_len byte and SNR (0.25 dB units) reported for a
// received message. As in firmware, only floods carry a path_len; 0xFF means the
// message arrived direct.
func receivedRoute(pkt *codec.Packet) (pathLen uint8, snr int8) {
	if pkt == nil {
		return serial.PathLenUnknown, 0
	}
	if !pkt.IsFlood() {
		return serial.PathLenUnknown, pkt.SNR
	}
	return pkt.PathLen, pkt.SNR
}

// offlineQueueSize is firmware's OFFLINE_QUEUE_SIZE.
const offlineQueueSize = 16

// enqueue appends a message to the offline queue and tickles connected apps.
// When the queue is full, firmware's addToOfflineQueue makes room by dropping
// the oldest channel message, and drops the new message if there is none.
func (s *Server) enqueue(qm queuedMessage) {
	s.msgMu.Lock()
	if len(s.queue) >= offlineQueueSize {
		if i := slices.IndexFunc(s.queue, func(m queuedMessage) bool { return m.isChannel }); i >= 0 {
			s.queue = append(slices.Delete(s.queue, i, i+1), qm)
		} else {
			s.log.Warn("offline queue full, dropping message")
		}
	} else {
		s.queue = append(s.queue, qm)
	}
	s.msgMu.Unlock()
	s.pushToSessions(serial.EncodeMsgWaiting())
}

// pushToSessions writes an unsolicited push frame to every connected app. Apps
// that are not connected simply miss it, matching the firmware.
func (s *Server) pushToSessions(payload []byte) {
	for _, sess := range s.connectedSessions() {
		if err := sess.send(payload); err != nil {
			s.log.Debug("push failed", "error", err)
		}
	}
}

func (s *Server) connectedSessions() []*session {
	s.msgMu.Lock()
	defer s.msgMu.Unlock()
	sessions := make([]*session, 0, len(s.sessions))
	for sess := range s.sessions {
		sessions = append(sessions, sess)
	}
	return sessions
}

// MonitorPacket sends each received packet to connected apps as LOG_RX_DATA,
// which they use for relay routes and packet logs. Pass it to
// Router.SetPacketMonitor. RSSI is reported as 0 because packets don't carry it.
func (s *Server) MonitorPacket(pkt *codec.Packet, src transport.PacketSource) {
	if src == transport.PacketSourceLocal {
		return
	}
	sessions := s.connectedSessions()
	if len(sessions) == 0 {
		return
	}
	payload := serial.EncodeLogRxData(pkt.SNR, 0, pkt.WriteTo())
	if len(payload) > serial.MaxFrameSize {
		return
	}
	for _, sess := range sessions {
		sess.queueRxLog(payload)
	}
}

func (s *Server) addSession(sess *session) {
	s.msgMu.Lock()
	s.sessions[sess] = struct{}{}
	s.msgMu.Unlock()
}

func (s *Server) removeSession(sess *session) {
	s.msgMu.Lock()
	delete(s.sessions, sess)
	s.msgMu.Unlock()
}

// deviceInfo builds the DEVICE_INFO reply.
func (s *Server) deviceInfo() []byte {
	di := &serial.DeviceInfo{
		FirmwareVerCode:  s.id.FirmwareVerCode,
		MaxContactsDiv2:  uint8(s.id.MaxContacts / 2),
		MaxGroupChannels: s.id.MaxGroupChannels,
		BuildDate:        s.id.BuildDate,
		Manufacturer:     s.id.Manufacturer,
		FirmwareVersion:  s.id.FirmwareVersion,
	}
	s.mu.RLock()
	di.PathHashMode = s.pathHashMode
	s.mu.RUnlock()
	return di.Encode()
}

// sendContacts streams ContactsStart -> Contact* -> EndOfContacts, honoring the
// optional "since" filter (only contacts modified after it).
func (s *Server) sendContacts(ss *session, payload []byte) error {
	// Firmware's iterator skips the anon slots and filters on lastmod > since,
	// with since 0 when absent. END_OF_CONTACTS carries the newest lastmod sent.
	since, _ := serial.ParseGetContactsSince(payload)

	var matched []*contact.ContactInfo
	var count, mostRecent uint32
	s.node.Contacts().ForEach(func(c *contact.ContactInfo) bool {
		if c.IsTransient() {
			return true
		}
		count++
		if c.LastMod > since {
			matched = append(matched, c)
			mostRecent = max(mostRecent, c.LastMod)
		}
		return true
	})

	// Firmware sends the total count, not the filtered count.
	if err := ss.send(serial.EncodeContactsStart(count)); err != nil {
		return err
	}
	for _, c := range matched {
		if err := ss.send(contactToWire(c).Encode()); err != nil {
			return err
		}
	}
	return ss.send(serial.EncodeEndOfContacts(mostRecent))
}

// addUpdateContact handles CMD_ADD_UPDATE_CONTACT: update the app-visible fields
// of an existing contact, or add a new one. Replies OK, or TABLE_FULL if a new
// contact cannot be stored.
func (s *Server) addUpdateContact(ss *session, payload []byte) error {
	c, err := serial.ParseContact(payload)
	if err != nil {
		return ss.send(serial.EncodeErr(serial.ErrCodeIllegalArg))
	}
	var id core.MeshCoreID
	copy(id[:], c.PublicKey[:])

	lastMod := c.LastMod
	if lastMod == 0 {
		lastMod = s.node.Clock().GetCurrentTime()
	}

	store := s.node.Contacts()
	if existing := store.GetByPubKey(id); existing != nil {
		existing.Name = c.Name
		existing.Type = c.Type
		existing.Flags = c.Flags
		existing.OutPathLen = c.OutPathLen
		existing.OutPath = c.OutPath
		existing.LastAdvertTimestamp = c.LastAdvert
		existing.GPSLat = c.GPSLat
		existing.GPSLon = c.GPSLon
		existing.LastMod = lastMod
		if err := store.UpdateContact(existing); err != nil {
			return ss.send(serial.EncodeErr(serial.ErrCodeTableFull))
		}
		return ss.send(serial.EncodeOK())
	}

	ci := &contact.ContactInfo{
		ID:                  id,
		Name:                c.Name,
		Type:                c.Type,
		Flags:               c.Flags,
		OutPathLen:          c.OutPathLen,
		OutPath:             c.OutPath,
		LastAdvertTimestamp: c.LastAdvert,
		GPSLat:              c.GPSLat,
		GPSLon:              c.GPSLon,
		LastMod:             lastMod,
	}
	if _, err := store.AddContact(ci); errors.Is(err, contact.ErrInvalidContact) {
		return ss.send(serial.EncodeErr(serial.ErrCodeIllegalArg))
	} else if err != nil {
		return ss.send(serial.EncodeErr(serial.ErrCodeTableFull))
	}
	return ss.send(serial.EncodeOK())
}

// removeContact handles CMD_REMOVE_CONTACT.
func (s *Server) removeContact(ss *session, payload []byte) error {
	id, ok := parseContactKey(payload)
	if !ok {
		return ss.send(serial.EncodeErr(serial.ErrCodeIllegalArg))
	}
	store := s.node.Contacts()
	if store.GetByPubKey(id) == nil {
		return ss.send(serial.EncodeErr(serial.ErrCodeNotFound))
	}
	if err := store.RemoveContact(id); err != nil {
		return ss.send(serial.EncodeErr(serial.ErrCodeNotFound))
	}
	return ss.send(serial.EncodeOK())
}

// resetPath handles CMD_RESET_PATH: forget a contact's cached direct path so the
// next message floods.
func (s *Server) resetPath(ss *session, payload []byte) error {
	id, ok := parseContactKey(payload)
	if !ok {
		return ss.send(serial.EncodeErr(serial.ErrCodeIllegalArg))
	}
	store := s.node.Contacts()
	ct := store.GetByPubKey(id)
	if ct == nil {
		return ss.send(serial.EncodeErr(serial.ErrCodeNotFound))
	}
	ct.OutPathLen = serial.PathLenUnknown
	ct.OutPath = nil
	if err := store.UpdateContact(ct); err != nil {
		return ss.send(serial.EncodeErr(serial.ErrCodeNotFound))
	}
	return ss.send(serial.EncodeOK())
}

// getContactByKey handles CMD_GET_CONTACT_BY_KEY.
func (s *Server) getContactByKey(ss *session, payload []byte) error {
	id, ok := parseContactKey(payload)
	if !ok {
		return ss.send(serial.EncodeErr(serial.ErrCodeIllegalArg))
	}
	ct := s.node.Contacts().GetByPubKey(id)
	if ct == nil {
		return ss.send(serial.EncodeErr(serial.ErrCodeNotFound))
	}
	return ss.send(contactToWire(ct).Encode())
}

// setRadioParams handles CMD_SET_RADIO_PARAMS, validating and storing the radio
// parameters reported in SELF_INFO. It uses the firmware's validation ranges.
func (s *Server) setRadioParams(ss *session, payload []byte) error {
	rp, err := serial.ParseSetRadioParams(payload)
	if err != nil {
		return ss.send(serial.EncodeErr(serial.ErrCodeIllegalArg))
	}
	if rp.Freq < 150000 || rp.Freq > 2500000 || rp.Bw < 7000 || rp.Bw > 500000 ||
		rp.SF < 5 || rp.SF > 12 || rp.CR < 5 || rp.CR > 8 {
		return ss.send(serial.EncodeErr(serial.ErrCodeIllegalArg))
	}
	s.mu.Lock()
	s.radioFreqKHz, s.radioBwHz, s.radioSF, s.radioCR = rp.Freq, rp.Bw, rp.SF, rp.CR
	s.settingsChangedLocked()
	s.mu.Unlock()
	return ss.send(serial.EncodeOK())
}

// setTxPower handles CMD_SET_RADIO_TX_POWER.
func (s *Server) setTxPower(ss *session, payload []byte) error {
	power, err := serial.ParseSetTxPower(payload)
	if err != nil {
		return ss.send(serial.EncodeErr(serial.ErrCodeIllegalArg))
	}
	if power < -9 || power > int8(s.id.MaxTxPower) {
		return ss.send(serial.EncodeErr(serial.ErrCodeIllegalArg))
	}
	s.mu.Lock()
	s.txPower = uint8(power)
	s.saveSettingsLocked()
	s.mu.Unlock()
	return ss.send(serial.EncodeOK())
}

// setTuningParams handles CMD_SET_TUNING_PARAMS.
func (s *Server) setTuningParams(ss *session, payload []byte) error {
	rx, af, err := serial.ParseSetTuningParams(payload)
	if err != nil {
		return ss.send(serial.EncodeErr(serial.ErrCodeIllegalArg))
	}
	s.mu.Lock()
	s.rxDelay, s.airtimeFactor = rx, af
	s.settingsChangedLocked()
	s.mu.Unlock()
	return ss.send(serial.EncodeOK())
}

// getTuningParams handles CMD_GET_TUNING_PARAMS.
func (s *Server) getTuningParams(ss *session) error {
	s.mu.RLock()
	rx, af := s.rxDelay, s.airtimeFactor
	s.mu.RUnlock()
	return ss.send(serial.EncodeTuningParams(rx, af))
}

// getAutoaddConfig handles CMD_GET_AUTOADD_CONFIG.
func (s *Server) getAutoaddConfig(ss *session) error {
	s.mu.RLock()
	cfg, hops := s.autoaddConfig, s.autoaddMaxHops
	s.mu.RUnlock()
	return ss.send(serial.EncodeAutoaddConfig(cfg, hops))
}

// setAutoaddConfig handles CMD_SET_AUTOADD_CONFIG. The max-hops byte is optional.
func (s *Server) setAutoaddConfig(ss *session, payload []byte) error {
	cfg, hops, hasHops, err := serial.ParseSetAutoaddConfig(payload)
	if err != nil {
		return ss.send(serial.EncodeErr(serial.ErrCodeIllegalArg))
	}
	s.mu.Lock()
	s.autoaddConfig = cfg
	if hasHops {
		s.autoaddMaxHops = hops
	}
	s.settingsChangedLocked()
	s.mu.Unlock()
	return ss.send(serial.EncodeOK())
}

// getStats handles CMD_GET_STATS. The sub-type byte selects core, radio, or
// packet statistics. Battery and uptime are server-owned; the rest come from the
// optional Stats callback (zeroed when it is not set).
func (s *Server) getStats(ss *session, payload []byte) error {
	if len(payload) < 2 {
		return ss.send(serial.EncodeErr(serial.ErrCodeIllegalArg))
	}
	var st Stats
	if s.stats != nil {
		st = s.stats()
	}
	switch payload[1] {
	case serial.StatsTypeCore:
		uptime := uint32(time.Since(s.startTime).Seconds())
		return ss.send(serial.EncodeStatsCore(s.id.BatteryMilliVolts, uptime, st.ErrFlags, st.QueueLen))
	case serial.StatsTypeRadio:
		return ss.send(serial.EncodeStatsRadio(st.NoiseFloor, st.LastRSSI, st.LastSNR, st.TxAirSecs, st.RxAirSecs))
	case serial.StatsTypePackets:
		return ss.send(serial.EncodeStatsPackets(
			st.PacketsRecv, st.PacketsSent, st.SentFlood, st.SentDirect,
			st.RecvFlood, st.RecvDirect, st.RecvErrors))
	default:
		return ss.send(serial.EncodeErr(serial.ErrCodeIllegalArg))
	}
}

// exportContact handles CMD_EXPORT_CONTACT. A frame without a pubkey exports
// this node's own advert (for a share URI/QR); a frame naming a saved contact is
// unsupported because meshcore-go does not store others' advert signatures.
func (s *Server) exportContact(ss *session, payload []byte) error {
	if id, ok := parseContactKey(payload); ok {
		advert := s.savedAdvert(id)
		if advert == nil {
			return ss.send(serial.EncodeErr(serial.ErrCodeNotFound))
		}
		return ss.send(serial.EncodeExportContact(advert))
	}
	if s.exportSelf == nil {
		return ss.send(serial.EncodeErr(serial.ErrCodeUnsupportedCmd))
	}
	data := s.exportSelf()
	if len(data) == 0 {
		return ss.send(serial.EncodeErr(serial.ErrCodeTableFull))
	}
	return ss.send(serial.EncodeExportContact(data))
}

// importContact handles CMD_IMPORT_CONTACT: parse the shared advert packet,
// verify it, and add the contact.
func (s *Server) importContact(ss *session, payload []byte) error {
	if s.importAdvert != nil {
		// Firmware needs more than code + header byte + key + signature.
		if len(payload) <= 2+32+64 {
			return ss.send(serial.EncodeErr(serial.ErrCodeUnsupportedCmd))
		}
		if err := s.importAdvert(payload[1:]); err != nil {
			return ss.send(serial.EncodeErr(serial.ErrCodeIllegalArg))
		}
		return ss.send(serial.EncodeOK())
	}
	if len(payload) < 2 {
		return ss.send(serial.EncodeErr(serial.ErrCodeIllegalArg))
	}
	var pkt codec.Packet
	if err := pkt.ReadFrom(payload[1:]); err != nil {
		return ss.send(serial.EncodeErr(serial.ErrCodeIllegalArg))
	}
	advert, err := codec.ParseAdvertPayload(pkt.Payload)
	if err != nil {
		return ss.send(serial.EncodeErr(serial.ErrCodeIllegalArg))
	}
	result := contact.ProcessAdvert(s.node.Contacts(), advert, s.node.Clock().GetCurrentTime(), true)
	if result.Rejected {
		s.log.Debug("import contact rejected", "reason", result.RejectReason)
		return ss.send(serial.EncodeErr(serial.ErrCodeIllegalArg))
	}
	if s.advertImport != nil {
		s.advertImport(&pkt, advert)
	}
	return ss.send(serial.EncodeOK())
}

// savedAdvert returns a contact's saved advert packet, or nil when the key
// isn't a contact or nothing is saved. Firmware only shares contacts.
func (s *Server) savedAdvert(id core.MeshCoreID) []byte {
	if s.contactAdvert == nil || s.node.Contacts().GetByPubKey(id) == nil {
		return nil
	}
	return s.contactAdvert(id)
}

// shareContactCmd handles CMD_SHARE_CONTACT: [cmd][pubkey], resending the
// contact's saved advert zero-hop.
func (s *Server) shareContactCmd(ss *session, payload []byte) error {
	id, ok := parseContactKey(payload)
	if !ok {
		return ss.send(serial.EncodeErr(serial.ErrCodeIllegalArg))
	}
	if s.shareContact == nil || s.contactAdvert == nil || s.node.Contacts().GetByPubKey(id) == nil {
		return ss.send(serial.EncodeErr(serial.ErrCodeNotFound))
	}
	// Firmware's shareContactZeroHop fails with no saved advert, which the
	// command reports as TABLE_FULL.
	advert := s.contactAdvert(id)
	if advert == nil {
		return ss.send(serial.EncodeErr(serial.ErrCodeTableFull))
	}
	if err := s.shareContact(ss.ctx, advert); err != nil {
		s.log.Warn("share contact failed", "error", err)
		return ss.send(serial.EncodeErr(serial.ErrCodeTableFull))
	}
	return ss.send(serial.EncodeOK())
}

// parseContactKey reads the leading 32-byte public key from a contact command.
func parseContactKey(payload []byte) (core.MeshCoreID, bool) {
	if len(payload) < 1+32 {
		return core.MeshCoreID{}, false
	}
	var id core.MeshCoreID
	copy(id[:], payload[1:33])
	return id, true
}

// contactToWire maps a stored contact to the companion Contact frame.
func contactToWire(c *contact.ContactInfo) *serial.Contact {
	wc := &serial.Contact{
		Type:       c.Type,
		Flags:      c.Flags,
		OutPathLen: c.OutPathLen,
		OutPath:    c.OutPath,
		Name:       c.Name,
		LastAdvert: c.LastAdvertTimestamp,
		GPSLat:     c.GPSLat,
		GPSLon:     c.GPSLon,
		LastMod:    c.LastMod,
	}
	copy(wc.PublicKey[:], c.ID[:])
	return wc
}

// degToFixed converts degrees to the firmware's fixed-point degrees x1e6.
func degToFixed(deg float64) int32 {
	return int32(math.Round(deg * 1e6))
}

// maxNameLen is the longest node name firmware stores (node_name[32] with
// its terminator).
const maxNameLen = 31
