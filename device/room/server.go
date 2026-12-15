// Package room provides a MeshCore room server implementation.
//
// A room server manages connected clients, stores messages (posts), and
// synchronizes posts to clients via a push-based sync loop. This corresponds
// to the firmware's RoomMesh / MyMesh implementation.
//
// The server uses pluggable storage interfaces (ClientStore, PostStore) and
// the contact.ContactStore for peer tracking, allowing alternative backends.
package room

import (
	"context"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kabili207/meshcore-go/core/clock"
	"github.com/kabili207/meshcore-go/core/codec"
	"github.com/kabili207/meshcore-go/device/ack"
	"github.com/kabili207/meshcore-go/device/advert"
	"github.com/kabili207/meshcore-go/device/cli"
	"github.com/kabili207/meshcore-go/device/contact"
	"github.com/kabili207/meshcore-go/device/router"
	"github.com/kabili207/meshcore-go/device/telemetry"
)

// ServerConfig configures a room Server.
type ServerConfig struct {
	// Identity
	PublicKey [32]byte

	// Clock for timestamps
	Clock *clock.Clock

	// AdminPassword is the password granting PermACLAdmin access.
	// If empty, admin access requires being in the client store already.
	AdminPassword string

	// GuestPassword is the password granting PermACLReadWrite access.
	// If empty, guest login falls back to ReadOnly (if AllowReadOnly is true).
	GuestPassword string

	// ReadOnlyPassword backs the "ro.password" CLI key. As in firmware's room
	// server, it isn't used at login; it only has to differ from the others.
	ReadOnlyPassword string

	// AllowReadOnly grants PermACLReadOnly to clients that don't provide
	// a matching password (open room).
	AllowReadOnly bool

	// Storage backends
	Clients  ClientStore
	Posts    PostStore
	Contacts contact.ContactStore

	// Network
	Router     *router.Router
	ACKTracker *ack.Tracker

	// Optional providers for REQ responses. With a Router, a nil Stats
	// becomes a DefaultStatsProvider, which also fills a nil PostCounter.
	// A nil Telemetry gives empty telemetry replies.
	Stats     StatsProvider
	Telemetry telemetry.Provider

	// PostCounter is an optional counter for room-level post statistics.
	// DefaultStatsProvider implements this interface.
	PostCounter PostCounter

	// Name, Lat and Lon seed AppData when it is nil.
	Name string

	// Version overrides the entire "ver" CLI reply verbatim. Leave it empty to
	// use the firmware-format reply built from cli.FirmwareVersion and
	// FirmwareBuildDate, which is what the phone apps expect.
	Version string

	// FirmwareBuildDate is the build date reported in the "ver" CLI reply, in the
	// firmware's "6 Jun 2026" style (day, abbreviated month, year). Combined with
	// cli.FirmwareVersion into "<version> (Build: <date>)". Ignored when Version
	// is set. Empty reports "unknown" as the build date.
	FirmwareBuildDate string

	// Location (decimal degrees). Nil means not set.
	Lat *float64
	Lon *float64

	// OwnerInfo is a free-form owner/contact string exposed via the "owner.info"
	// CLI key. Stored for the app to consume; not applied by the library.
	OwnerInfo string

	// Deprecated: set the radio on the Router. When all four parse, NewServer
	// applies them to it; the CLI's radio keys read and write the Router.
	RadioFreq  string
	RadioBW    string // Deprecated: see RadioFreq.
	RadioSF    string // Deprecated: see RadioFreq.
	RadioCR    string // Deprecated: see RadioFreq.
	RadioModel string // Deprecated: no longer reported; "get radio" returns freq,bw,sf,cr as firmware does.

	// AppData is a pointer to the AdvertAppData used by the advert builder.
	// The name, lat and lon CLI keys read and update it, so later adverts pick
	// up a change. When nil, NewServer builds one from Name, Lat and Lon.
	AppData *codec.AdvertAppData

	// OnSettingChanged is called after a CLI set command successfully updates
	// an in-memory value. The room server application uses this to persist
	// the change to the database. May be nil.
	OnSettingChanged func(key, value string)

	// OnRegionsChanged persists the region map (Router.RegionMap) when the
	// "region save" CLI command runs, receiving the map's MarshalBinary output.
	// If nil, "region save" reports that persistence is unsupported. Region
	// management commands are only available when a RegionMap is set on the
	// Router. May be nil.
	OnRegionsChanged func(data []byte) error

	// Advert interval hooks. When both Get and Set of a pair are non-nil, the
	// corresponding CLI key ("advert.interval" / "flood.advert.interval") is
	// registered so a remote admin can retune advertisement cadence at runtime.
	// The RoomNode wires these to its advert scheduler. Left nil (e.g. a bare
	// room.Server with no scheduler), the keys are not exposed. Intervals are in
	// firmware units: local = value * 2 minutes, flood = value hours; 0 disables.
	GetLocalAdvertInterval func() uint8
	SetLocalAdvertInterval func(uint8)
	GetFloodAdvertInterval func() uint8
	SetFloodAdvertInterval func(uint8)

	// SendAdvert, if set, registers the "advert" (flood) and "advert.zerohop"
	// CLI commands. The RoomNode wires it to its advert scheduler.
	SendAdvert func(flood bool)

	// Multi-ack hooks. When both are non-nil, the "multi.acks" CLI key is
	// registered, letting an admin set the number of redundant ACK copies sent
	// over a known direct path (firmware multi_acks). The RoomNode wires these to
	// its BaseNode. Left nil, the key is not exposed.
	GetMultiAcks func() int
	SetMultiAcks func(int)

	// Model is the "board" CLI reply, firmware's manufacturer name.
	// Default: "meshcore-go".
	Model string

	// BootloaderVersion is returned by "get bootloader.ver". On Go nodes
	// (not running on NRF52 hardware), this is typically "ERROR: unsupported".
	BootloaderVersion string

	// OnReboot, if set, is invoked by the "reboot" CLI command. The library never
	// restarts the process itself; the app decides what to do. Without it,
	// "reboot" reports that it is unsupported.
	OnReboot func()

	// OnSetClock, if set, is invoked by the "time <epoch>" CLI command with the
	// requested epoch seconds. A transport-attached server usually has a better
	// (host) clock than a remote client, so accepting a client's time is opt-in.
	// Without it, "time" reports unsupported. "clock"/"clock sync" only report.
	OnSetClock func(epoch uint32) error

	// CLIHandler is an optional callback for custom CLI commands.
	// Called when no built-in command matches. Return "" for no reply,
	// or "Unknown command" to indicate unrecognized input.
	CLIHandler func(cmd string) string

	// Logger for server events. Falls back to slog.Default() if nil.
	Logger *slog.Logger
}

// Server is a MeshCore room server that manages clients, stores posts,
// and synchronizes messages to connected clients.
type Server struct {
	cfg    ServerConfig
	log    *slog.Logger
	mu     sync.Mutex
	cancel context.CancelFunc
	cli    *cli.Dispatcher
	echo   cli.EchoGuard

	advertLoc atomic.Uint32 // an advert.LocationPolicy, set by "set advert.loc"

	// sender routes responses back to clients. The handler methods (HandleLogin,
	// HandleTextMessage, and so on) need it to reply at all; with it nil the
	// server processes packets and silently produces no output. RoomNode wires
	// BaseNode in via SetSender.
	sender NodeSender

	// Sync loop state
	nextClientIdx int
	nextPush      time.Time        // no push before this; see holdPush
	nowFn         func() time.Time // time.Now, replaced in tests
}

// AdvertLocation reports the "advert.loc" policy, firmware's choice of the
// location adverts carry. RoomNode's advert builder follows it.
func (s *Server) AdvertLocation() advert.LocationPolicy {
	return advert.LocationPolicy(s.advertLoc.Load())
}

// SetSender sets the NodeSender used by event-based handler methods
// (HandleLogin, HandleTextMessage, HandleRequest) and the sync loop.
// This is typically called by the RoomNode during construction.
func (s *Server) SetSender(sender NodeSender) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sender = sender
}

// SetOnSettingChanged sets the callback invoked when a CLI set command
// changes a setting. This is typically called after construction to wire
// in persistence and re-advertisement logic that depends on other components.
func (s *Server) SetOnSettingChanged(fn func(key, value string)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cfg.OnSettingChanged = fn
	// Rebuild the dispatcher so its AfterSet hook picks up the new callback.
	// buildCLI binds the hook at construction time, so a callback wired after
	// NewServer (the common case when persistence depends on other components)
	// would otherwise never fire.
	s.cli = s.buildCLI()
}

// NodeHooks bundles the optional CLI hooks a node wires into the room server
// after construction, once the components they touch (advert scheduler, base
// node) exist. Nil pairs leave the corresponding CLI key unregistered.
type NodeHooks struct {
	GetLocalAdvertInterval func() uint8
	SetLocalAdvertInterval func(uint8)
	GetFloodAdvertInterval func() uint8
	SetFloodAdvertInterval func(uint8)
	GetMultiAcks           func() int
	SetMultiAcks           func(int)
	SendAdvert             func(flood bool)
}

// SetNodeHooks installs node-level CLI hooks (advert intervals, multi-acks) and
// rebuilds the dispatcher so the corresponding keys are registered. Called by
// RoomNode after its scheduler and base node are built.
func (s *Server) SetNodeHooks(h NodeHooks) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cfg.GetLocalAdvertInterval = h.GetLocalAdvertInterval
	s.cfg.SetLocalAdvertInterval = h.SetLocalAdvertInterval
	s.cfg.GetFloodAdvertInterval = h.GetFloodAdvertInterval
	s.cfg.SetFloodAdvertInterval = h.SetFloodAdvertInterval
	s.cfg.GetMultiAcks = h.GetMultiAcks
	s.cfg.SetMultiAcks = h.SetMultiAcks
	s.cfg.SendAdvert = h.SendAdvert
	s.cli = s.buildCLI()
}

// NewServer creates a room server with the given configuration.
func NewServer(cfg ServerConfig) *Server {
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	if cfg.AppData == nil {
		cfg.AppData = &codec.AdvertAppData{NodeType: codec.NodeTypeRoom, Name: cfg.Name, Lat: cfg.Lat, Lon: cfg.Lon}
	}
	if cfg.Router != nil {
		radio := strings.Join([]string{cfg.RadioFreq, cfg.RadioBW, cfg.RadioSF, cfg.RadioCR}, ",")
		if freq, bw, sf, cr, ok := cli.ParseRadio(radio); ok {
			cfg.Router.SetRadio(router.RadioParams{FrequencyMHz: freq, BandwidthKHz: bw, SpreadingFactor: sf, CodingRate: cr})
		}
		if cfg.Stats == nil {
			stats := NewDefaultStatsProvider(cfg.Router)
			cfg.Stats = stats
			if cfg.PostCounter == nil {
				cfg.PostCounter = stats
			}
		}
	}
	s := &Server{
		cfg:   cfg,
		log:   logger.WithGroup("room"),
		nowFn: time.Now,
	}
	s.advertLoc.Store(uint32(advert.LocationPrefs))
	s.cli = s.buildCLI()
	s.syncPeers() // clients restored from persistence
	return s
}

// Start begins the server's background loops (post sync). Blocks until
// the context is cancelled. Typically called in a goroutine:
//
//	go server.Start(ctx)
func (s *Server) Start(ctx context.Context) {
	ctx, cancel := context.WithCancel(ctx)
	s.mu.Lock()
	s.cancel = cancel
	s.mu.Unlock()

	s.runSyncLoop(ctx)
}

// Stop cancels the server's context.
func (s *Server) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cancel != nil {
		s.cancel()
		s.cancel = nil
	}
}
