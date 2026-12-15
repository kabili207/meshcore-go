package advert

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/kabili207/meshcore-go/device/router"
)

const (
	// DefaultLocalAdvertInterval is the default local (zero-hop) advert interval
	// in firmware units. Actual interval = value * 2 minutes. This matches the
	// firmware new-install default for repeaters, room servers, and sensors.
	DefaultLocalAdvertInterval = 1 // 2 minutes

	// DefaultFloodAdvertInterval is the default flood advert interval in hours.
	// Kept for backwards compatibility; prefer the per-role defaults below.
	DefaultFloodAdvertInterval = 12 // 12 hours

	// InfraFloodAdvertInterval is the flood advert interval used by repeaters and
	// room servers, matching the firmware new-install default. The odd number is
	// intentional in firmware so infrastructure nodes don't flood in sync.
	InfraFloodAdvertInterval = 47 // 47 hours

	// tickInterval is the resolution of the scheduler's timer check loop.
	tickInterval = time.Second
)

// SchedulerConfig configures the ADVERT scheduler.
type SchedulerConfig struct {
	// LocalAdvertInterval is the interval for zero-hop (local) advertisements.
	// Actual interval = value * 2 minutes. Set to 0 to disable local adverts.
	// Default: 1 (= 2 minutes).
	LocalAdvertInterval uint8

	// FloodAdvertInterval is the interval for flood advertisements in hours.
	// Set to 0 to disable flood adverts.
	// Default: 12 (= 12 hours).
	FloodAdvertInterval uint8

	// FloodScope, if set, gives the scope flood adverts are sent in, read at
	// each send. A null key, or a nil FloodScope, sends them un-scoped.
	FloodScope func() router.TransportKey

	// Logger for scheduler events. Falls back to slog.Default() if nil.
	Logger *slog.Logger
}

// Scheduler periodically broadcasts self-advertisements over the mesh.
// It manages two independent timers: one for local (zero-hop) adverts and
// one for flood adverts. A flood advert also resets the local timer.
//
// This corresponds to the firmware's MyMesh advertisement timer logic.
type Scheduler struct {
	cfg    SchedulerConfig
	log    *slog.Logger
	router *router.Router
	build  AdvertBuilder

	mu              sync.Mutex
	nextLocalAdvert time.Time
	nextFloodAdvert time.Time
	cancel          context.CancelFunc

	// nowFn allows overriding time.Now() for testing.
	nowFn func() time.Time
}

// NewScheduler creates an ADVERT scheduler.
//
// Parameters:
//   - r: the router to send advertisements through
//   - build: a function that creates a fresh ADVERT packet (see NewSelfAdvertBuilder)
//   - cfg: scheduler configuration
func NewScheduler(r *router.Router, build AdvertBuilder, cfg SchedulerConfig) *Scheduler {
	// The scheduler treats its intervals literally: 0 means that advert kind is
	// disabled. Callers that want defaults resolve them before constructing the
	// scheduler (see the node constructors, which apply per-role defaults).
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &Scheduler{
		cfg:    cfg,
		log:    logger.WithGroup("advert"),
		router: r,
		build:  build,
		nowFn:  time.Now,
	}
}

// Start begins the periodic advertisement loop. It blocks until the context
// is cancelled. Typically called in a goroutine:
//
//	go scheduler.Start(ctx)
func (s *Scheduler) Start(ctx context.Context) {
	ctx, cancel := context.WithCancel(ctx)
	s.mu.Lock()
	s.cancel = cancel
	s.mu.Unlock()

	s.resetTimers()

	ticker := time.NewTicker(tickInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.checkTimers()
		}
	}
}

// Stop cancels the scheduler's context, stopping the advertisement loop.
func (s *Scheduler) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cancel != nil {
		s.cancel()
		s.cancel = nil
	}
}

// Delays firmware gives sendSelfAdvertisement.
const (
	// BootAdvertDelay holds the zero-hop advert repeaters and room servers
	// send at startup (firmware main.cpp).
	BootAdvertDelay = 16 * time.Second

	// CLIAdvertDelay holds an advert requested over the CLI, so the CLI
	// reply goes out first (firmware CommonCLI).
	CLIAdvertDelay = 1500 * time.Millisecond
)

// SendNow triggers an immediate advertisement. If flood is true, sends a
// flood advert and resets both timers. Otherwise sends a local (zero-hop)
// advert and resets only the local timer.
func (s *Scheduler) SendNow(flood bool) {
	s.SendAfter(flood, 0)
}

// SendAfter is SendNow with the advert held in the send queue for delay
// first, as firmware's sendSelfAdvertisement(delay_millis, flood) does.
func (s *Scheduler) SendAfter(flood bool, delay time.Duration) {
	pkt := s.build()
	if pkt == nil {
		s.log.Warn("failed to build advert for immediate send")
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if flood {
		s.router.SendFloodWithKeyDelayed(pkt, s.floodScope(), delay)
		s.log.Debug("sent immediate flood advert", "delay", delay)
		s.resetFloodTimerLocked()
		s.resetLocalTimerLocked()
	} else {
		s.router.SendZeroHopDelayed(pkt, delay)
		s.log.Debug("sent immediate local advert", "delay", delay)
		s.resetLocalTimerLocked()
	}
}

// floodScope returns the key flood adverts are sent with.
func (s *Scheduler) floodScope() router.TransportKey {
	if s.cfg.FloodScope == nil {
		return router.TransportKey{}
	}
	return s.cfg.FloodScope()
}

// LocalInterval returns the current local (zero-hop) advert interval in firmware
// units (actual interval = value * 2 minutes).
func (s *Scheduler) LocalInterval() uint8 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cfg.LocalAdvertInterval
}

// FloodInterval returns the current flood advert interval in hours.
func (s *Scheduler) FloodInterval() uint8 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cfg.FloodAdvertInterval
}

// UpdateIntervals updates the scheduling intervals at runtime.
// Setting an interval to 0 disables that timer type.
func (s *Scheduler) UpdateIntervals(localInterval, floodInterval uint8) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.cfg.LocalAdvertInterval = localInterval
	s.cfg.FloodAdvertInterval = floodInterval

	// Recalculate next fire times based on new intervals
	now := s.nowFn()
	if localInterval > 0 {
		s.nextLocalAdvert = now.Add(localAdvertDuration(localInterval))
	} else {
		s.nextLocalAdvert = time.Time{}
	}
	if floodInterval > 0 {
		s.nextFloodAdvert = now.Add(floodAdvertDuration(floodInterval))
	} else {
		s.nextFloodAdvert = time.Time{}
	}
}

// checkTimers checks if either timer has elapsed and sends the appropriate advert.
// Matches the firmware's loop logic: flood check first, then local.
func (s *Scheduler) checkTimers() {
	s.mu.Lock()
	now := s.nowFn()

	// Flood advert check (higher priority — also resets local timer)
	if !s.nextFloodAdvert.IsZero() && !now.Before(s.nextFloodAdvert) {
		s.mu.Unlock()

		pkt := s.build()
		if pkt != nil {
			s.router.SendFloodWithKey(pkt, s.floodScope())
			s.log.Debug("sent scheduled flood advert")
		}

		s.mu.Lock()
		s.resetFloodTimerLocked()
		s.resetLocalTimerLocked()
		s.mu.Unlock()
		return
	}

	// Local advert check
	if !s.nextLocalAdvert.IsZero() && !now.Before(s.nextLocalAdvert) {
		s.mu.Unlock()

		pkt := s.build()
		if pkt != nil {
			s.router.SendZeroHop(pkt)
			s.log.Debug("sent scheduled local advert")
		}

		s.mu.Lock()
		s.resetLocalTimerLocked()
		s.mu.Unlock()
		return
	}

	s.mu.Unlock()
}

// resetTimers initializes both timer deadlines based on current config.
func (s *Scheduler) resetTimers() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.resetLocalTimerLocked()
	s.resetFloodTimerLocked()
}

// resetLocalTimerLocked sets the next local advert time. Must be called with s.mu held.
func (s *Scheduler) resetLocalTimerLocked() {
	if s.cfg.LocalAdvertInterval > 0 {
		s.nextLocalAdvert = s.nowFn().Add(localAdvertDuration(s.cfg.LocalAdvertInterval))
	} else {
		s.nextLocalAdvert = time.Time{}
	}
}

// resetFloodTimerLocked sets the next flood advert time. Must be called with s.mu held.
func (s *Scheduler) resetFloodTimerLocked() {
	if s.cfg.FloodAdvertInterval > 0 {
		s.nextFloodAdvert = s.nowFn().Add(floodAdvertDuration(s.cfg.FloodAdvertInterval))
	} else {
		s.nextFloodAdvert = time.Time{}
	}
}

// localAdvertDuration calculates the actual local advert interval.
// Firmware formula: interval * 2 * 60 * 1000 ms = interval * 2 minutes.
func localAdvertDuration(interval uint8) time.Duration {
	return time.Duration(interval) * 2 * time.Minute
}

// floodAdvertDuration calculates the actual flood advert interval.
// Firmware formula: interval * 60 * 60 * 1000 ms = interval hours.
func floodAdvertDuration(interval uint8) time.Duration {
	return time.Duration(interval) * time.Hour
}
