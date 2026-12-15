package node

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kabili207/meshcore-go/core"
	"github.com/kabili207/meshcore-go/core/codec"
	"github.com/kabili207/meshcore-go/device/acl"
	"github.com/kabili207/meshcore-go/device/advert"
	"github.com/kabili207/meshcore-go/device/cli"
	"github.com/kabili207/meshcore-go/device/contact"
	"github.com/kabili207/meshcore-go/device/event"
	"github.com/kabili207/meshcore-go/device/router"
	"github.com/kabili207/meshcore-go/device/telemetry"
)

// RepeaterConfig configures a RepeaterNode.
type RepeaterConfig struct {
	// PrivateKey is the node's Ed25519 private key (64 bytes: seed + pubkey).
	PrivateKey ed25519.PrivateKey

	// Transports to connect to the mesh network.
	Transports []TransportOption

	// Deprecated: Ignored. The repeater keeps its own peer table holding only
	// its ACL clients, as firmware does. Adverts are still emitted as
	// AdvertReceived events for apps that track nodes themselves.
	Contacts contact.ContactStore

	// AdminPassword grants admin access on login. Empty disables admin login.
	AdminPassword string

	// GuestPassword grants guest access on login. Empty disables guest login.
	GuestPassword string

	// ReadOnlyPassword grants the read-only role on login, firmware's
	// ro.password. Like guest logins, these are never saved and never evict a
	// saved ACL entry. Empty disables it.
	ReadOnlyPassword string

	// MaxClients caps the ACL client table. Default: acl.DefaultMaxClients (32).
	MaxClients int

	// MaxNeighbors caps the directly-heard neighbor table. Default: 32.
	MaxNeighbors int

	// ACLPersistence, if set, makes the client list durable across restarts.
	// Like firmware, it saves every client above guest that isn't a shared
	// login (acl.SavedByDefault). See acl.NewFileStore.
	ACLPersistence acl.Persistence

	// Telemetry, if set, answers GET_TELEMETRY requests by populating a CayenneLPP
	// encoder, and is read every minute for clients subscribed with
	// REQ_TYPE_SUBSCRIBE. Without it, telemetry replies are empty and
	// subscriptions are refused.
	Telemetry telemetry.Provider

	// Version overrides the entire "ver" CLI reply verbatim. Leave it empty to
	// use the firmware-format reply built from cli.FirmwareVersion and
	// FirmwareBuildDate, which is what the phone apps expect.
	Version string

	// FirmwareBuildDate is the build date reported in the "ver" CLI reply, in the
	// firmware's "6 Jun 2026" style (day, abbreviated month, year). Combined with
	// cli.FirmwareVersion into "<version> (Build: <date>)". Ignored when Version
	// is set. Empty reports "unknown" as the build date.
	FirmwareBuildDate string

	// OnRegionsChanged, if set, persists the RegionMap after a "region" CLI edit.
	OnRegionsChanged func(data []byte) error

	// DiscoveryModTime restores the time of the last "region save", which
	// RepeaterNode.DiscoveryModTime reports for saving.
	DiscoveryModTime uint32

	// OnSettingChanged, if set, is called after a successful CLI "set".
	OnSettingChanged func(key, value string)

	// OnReboot, if set, is invoked by the "reboot" CLI command. The library never
	// restarts the process itself; the app decides what to do (restart, exit,
	// reconnect). Without it, "reboot" reports that it is unsupported.
	OnReboot func()

	// OnSetClock, if set, is invoked by the "time <epoch>" CLI command with the
	// requested epoch seconds. A transport-attached node usually carries a better
	// (host) clock than a remote client, so accepting a client's time is opt-in.
	// Return an error to report failure. Without it, "time" reports unsupported.
	OnSetClock func(epoch uint32) error

	// Advertisement
	Name string   // Node name broadcast in adverts.
	Lat  *float64 // Optional GPS latitude.
	Lon  *float64 // Optional GPS longitude.

	// CurrentLocation, if set, gives the live position adverts carry under
	// "set advert.loc share". Without it, share advertises 0,0, as firmware
	// does on a board with no GPS.
	CurrentLocation func() (lat, lon float64)

	// Model is the "board" CLI reply, firmware's manufacturer name.
	// Default: "meshcore-go".
	Model string

	// OwnerInfo is a free-form owner/contact string exposed via the "owner.info"
	// CLI key. Stored for the app to consume; not applied by the library.
	OwnerInfo string

	// AdvertLocalInterval is the local (zero-hop) advert interval in firmware
	// units (value * 2 minutes). Default: 1 (2 minutes).
	AdvertLocalInterval uint8

	// AdvertFloodInterval is the flood advert interval in hours. Default: 47.
	AdvertFloodInterval uint8

	// Radio is the LoRa setup of the mesh this repeater relays for. It sizes
	// the random relay delays (txdelay, direct.txdelay) by packet airtime.
	// Default: router.DefaultRadioParams.
	Radio router.RadioParams

	// EventHandlers registered during construction.
	EventHandlers []event.Handler

	// Logger for node events. Falls back to slog.Default() if nil.
	Logger *slog.Logger
}

// RepeaterNode is a node for packet relaying with a remote admin surface. It
// forwards all packets, advertises its presence, tracks neighbors via advert
// processing, and authenticates admin/guest clients (ACL) for login.
type RepeaterNode struct {
	base            *BaseNode
	advertSched     *advert.Scheduler
	acl             *acl.MemoryStore
	auth            acl.Authenticator
	neighbors       *neighborTable
	discoverLimiter *rateLimiter
	anonLimiter     *rateLimiter
	cli             *cli.Dispatcher
	cliEcho         cli.EchoGuard
	subs            map[core.MeshCoreID]*telemSub // guarded by the router's receive lock
	discoveryMod    atomic.Uint32
	appData         *codec.AdvertAppData
	advertLoc       *atomic.Uint32 // an advert.LocationPolicy
	cfg             RepeaterConfig
	startTime       time.Time
	log             *slog.Logger

	discoverMu           sync.Mutex
	pendingDiscoverTag   uint32
	pendingDiscoverUntil time.Time
}

// NewRepeater creates a RepeaterNode from the given configuration.
func NewRepeater(cfg RepeaterConfig) (*RepeaterNode, error) {
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	// Repeaters don't need auto-ACK
	autoACK := false
	autoUpdateContacts := false

	maxClients := cfg.MaxClients
	if maxClients <= 0 {
		maxClients = acl.DefaultMaxClients
	}
	// Mirrors the ACL (see syncPeers), so it never holds more than the ACL does.
	peers := contact.NewManager(cfg.PrivateKey, contact.ManagerConfig{
		MaxContacts: maxClients,
		Logger:      logger,
	})

	base, err := NewBase(BaseConfig{
		PrivateKey:         cfg.PrivateKey,
		Contacts:           peers,
		Transports:         cfg.Transports,
		ForwardPackets:     true, // always forward
		AutoACK:            &autoACK,
		AutoUpdateContacts: &autoUpdateContacts,
		EventHandlers:      cfg.EventHandlers,
		Logger:             logger,
	})
	if err != nil {
		return nil, fmt.Errorf("create base node: %w", err)
	}
	// Firmware v1.18 repeater default. A persisted loop.detect, applied with
	// LoadConfig, overrides it.
	base.Router.SetLoopDetect(router.LoopDetectMinimal)
	// Firmware's repeater relay delay defaults (txdelay, direct.txdelay).
	base.Router.SetTxDelayFactor(0.5)
	base.Router.SetDirectTxDelayFactor(0.3)
	base.Router.SetAirtimeFactor(1) // firmware's af default, a 50% duty cycle
	base.Router.SetRadio(cfg.Radio)
	// Firmware's repeater always has a region map, so a scoped flood matching no
	// region isn't relayed. An app with saved regions replaces it (SetRegionMap).
	base.Router.SetRegionMap(router.NewRegionMap(nil))

	// Build advert scheduler. Keep the AppData pointer so CLI "set name/lat/lon"
	// takes effect on subsequent adverts.
	clk := base.Clock()
	appData := &codec.AdvertAppData{
		Name:     cfg.Name,
		NodeType: codec.NodeTypeRepeater,
		Lat:      cfg.Lat,
		Lon:      cfg.Lon,
	}
	advertLoc := new(atomic.Uint32)
	advertLoc.Store(uint32(advert.LocationPrefs))
	advertBuilder := advert.NewSelfAdvertBuilder(&advert.SelfAdvertConfig{
		PrivateKey:      cfg.PrivateKey,
		PublicKey:       base.PublicKey(),
		Clock:           clk,
		AppData:         appData,
		Location:        func() advert.LocationPolicy { return advert.LocationPolicy(advertLoc.Load()) },
		CurrentLocation: cfg.CurrentLocation,
	})

	localInterval := cfg.AdvertLocalInterval
	if localInterval == 0 {
		localInterval = advert.DefaultLocalAdvertInterval
	}
	floodInterval := cfg.AdvertFloodInterval
	if floodInterval == 0 {
		floodInterval = advert.InfraFloodAdvertInterval
	}

	scheduler := advert.NewScheduler(base.Router, advertBuilder, advert.SchedulerConfig{
		LocalAdvertInterval: localInterval,
		FloodAdvertInterval: floodInterval,
		FloodScope:          base.Router.DefaultRegionScope,
		Logger:              logger,
	})

	n := &RepeaterNode{
		base:        base,
		advertSched: scheduler,
		acl:         acl.NewMemoryStore(maxClients, acl.WithPersistence(cfg.ACLPersistence)),
		auth: acl.Authenticator{
			// Repeater mapping: admin, read-only and guest passwords, no open access.
			AdminPassword:    cfg.AdminPassword,
			ReadOnlyPassword: cfg.ReadOnlyPassword,
			GuestPassword:    cfg.GuestPassword,
			GuestPerms:       codec.PermACLGuest,
		},
		neighbors: newNeighborTable(cfg.MaxNeighbors),
		// Firmware discover_limiter: max 4 responses every 2 minutes.
		discoverLimiter: newRateLimiter(4, 120),
		// Firmware anon_limiter: max 4 regions/owner/clock replies every 3 minutes.
		anonLimiter: newRateLimiter(4, 180),
		subs:        make(map[core.MeshCoreID]*telemSub),
		appData:     appData,
		advertLoc:   advertLoc,
		cfg:         cfg,
		startTime:   time.Now(),
		log:         logger.WithGroup("repeater"),
	}
	n.discoveryMod.Store(cfg.DiscoveryModTime)
	n.cli = n.buildCLI()
	n.syncPeers() // clients restored from ACLPersistence

	// Wire admin/ACL event handling (login, requests, CLI).
	base.OnEvent(n.dispatchEvents)

	return n, nil
}

// Run starts all components and blocks until ctx is cancelled.
// Starts: transports, router (with forwarding), advert scheduler, and the
// telemetry push loop when a Telemetry provider is set.
func (n *RepeaterNode) Run(ctx context.Context) error {
	if err := n.base.StartTransports(ctx); err != nil {
		return err
	}

	n.base.Router.Start(ctx)

	n.advertSched.SendAfter(false, advert.BootAdvertDelay)
	n.advertSched.Start(ctx)

	if n.cfg.Telemetry != nil {
		go n.telemetryLoop(ctx)
	}

	return nil
}

// OnEvent registers an event handler. Delegates to BaseNode.
func (n *RepeaterNode) OnEvent(fn event.Handler) {
	n.base.OnEvent(fn)
}

// Base returns the underlying BaseNode for advanced use.
func (n *RepeaterNode) Base() *BaseNode { return n.base }

// ID returns the node's MeshCoreID.
func (n *RepeaterNode) ID() core.MeshCoreID { return n.base.ID() }

// AdvertScheduler returns the advert scheduler for manual control.
func (n *RepeaterNode) AdvertScheduler() *advert.Scheduler {
	return n.advertSched
}

// DiscoveryModTime returns the time of the last "region save". A discover
// request whose since field is later gets no answer. Save it from
// OnRegionsChanged and restore it with RepeaterConfig.DiscoveryModTime.
func (n *RepeaterNode) DiscoveryModTime() uint32 {
	return n.discoveryMod.Load()
}

// ACL returns the repeater's client access-control store.
func (n *RepeaterNode) ACL() *acl.MemoryStore {
	return n.acl
}

// SetConfig applies a CLI config key programmatically, firing OnSettingChanged
// (like a remote admin "set key value"). Returns cli.ErrUnknownKey for an
// unknown or read-only key, or the key's validation error.
func (n *RepeaterNode) SetConfig(key, value string) error {
	return n.cli.Set(key, value)
}

// LoadConfig applies a persisted config key WITHOUT firing OnSettingChanged. Use
// it at startup to restore settings loaded from your own store. Apply these
// before Run for guaranteed thread-safety.
func (n *RepeaterNode) LoadConfig(key, value string) error {
	return n.cli.Load(key, value)
}

// GetConfig returns the current value of a CLI config key.
func (n *RepeaterNode) GetConfig(key string) (string, bool) {
	return n.cli.Get(key)
}

// ExecuteCLI runs a raw CLI command line against the repeater's dispatcher and
// returns the reply text, exactly as a remote admin command would, but without
// the ACL check or the companion "NN|" correlation prefix. It lets a local
// console/serial bridge drive the full command set (neighbors, stats-core,
// get/set, ...) that remote admins reach over the air.
//
// It runs under the router's receive lock, like over-the-air CLI and the
// telemetry push loop, so it must not be called from an event handler.
func (n *RepeaterNode) ExecuteCLI(cmd string) string {
	var reply string
	n.base.Router.WithReceiveLock(func() { reply = n.cli.Execute(cmd) })
	return reply
}
