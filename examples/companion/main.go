// Command companion runs a meshcore-go CompanionNode and exposes it over the
// companion protocol so a host app (MeshMonitor via @liamcottle/meshcore.js, or
// the MeshCore phone app) can connect over TCP and drive it.
//
// With no transport flags it still serves the companion handshake and an empty
// contact list, which is enough to confirm a client can connect. Point it at a
// real LoRa radio (-serial) or an MQTT bridge (-mqtt) to put it on the mesh so
// contacts populate from adverts.
//
//	go run ./examples/companion -listen 127.0.0.1:5000 -name demo
//	go run ./examples/companion -serial /dev/ttyUSB0 -name demo
//
// Then add a MeshCore source in MeshMonitor with connection type TCP, host
// 127.0.0.1, port 5000.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	sloghelper "github.com/kabili207/slog-helper"

	"github.com/kabili207/meshcore-go/core"
	"github.com/kabili207/meshcore-go/core/codec"
	"github.com/kabili207/meshcore-go/device/advert"
	"github.com/kabili207/meshcore-go/device/companion"
	"github.com/kabili207/meshcore-go/device/contact"
	"github.com/kabili207/meshcore-go/device/event"
	"github.com/kabili207/meshcore-go/device/node"
	"github.com/kabili207/meshcore-go/device/nodedir"
	"github.com/kabili207/meshcore-go/device/router"
	"github.com/kabili207/meshcore-go/device/store/sqlite"
	"github.com/kabili207/meshcore-go/transport"
	mqtttransport "github.com/kabili207/meshcore-go/transport/mqtt"
	serialtransport "github.com/kabili207/meshcore-go/transport/serial"
	udptransport "github.com/kabili207/meshcore-go/transport/udp"
)

// batteryMilliVolts is reported to the app and in telemetry. A software node
// has no battery, so this is a fixed full-charge value.
const batteryMilliVolts = 4200

// maxContacts caps the contact table, is reported to the app, and is how many
// nodes the node directory keeps when it prunes stale ones.
const maxContacts = 256

func main() {
	sloghelper.InitFromEnv()

	if err := run(); err != nil {
		slog.Error("Fatal error", "error", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		listen  = flag.String("listen", "127.0.0.1:5000", "companion server TCP listen address")
		name    = flag.String("name", "meshcore-go", "initial advertised name (the saved name is used after the first run)")
		keyPath = flag.String("key", "companion.key", "path to the node key file (created if missing)")
		dbPath  = flag.String("db", "companion.db", "path to the SQLite database for contacts, channels and settings (created if missing)")

		serialPort = flag.String("serial", "", "serial port for the LoRa radio (optional, e.g. /dev/ttyUSB0)")
		baud       = flag.Int("baud", 115200, "serial baud rate")
		mqttBroker = flag.String("mqtt", "", "MQTT bridge broker URL (optional, e.g. tcp://host:1883)")
		mqttTopic  = flag.String("mqtt-topic", "", "MQTT bridge topic (default: the firmware's topic for the framing in use)")
		mqttSecret = flag.String("mqtt-secret", "", "bridge.secret shared with the EastMesh repeaters (optional)")
		mqttRaw    = flag.Bool("mqtt-raw", false, "publish bare packets, for the vrybdpkt firmware fork")
		mqttUser   = flag.String("mqtt-user", "", "MQTT username (optional)")
		mqttPass   = flag.String("mqtt-pass", "", "MQTT password (optional)")
		mqttTLS    = flag.Bool("mqtt-tls", false, "use TLS for the MQTT connection")

		udpEnable = flag.Bool("udp", false, "enable the UDP multicast bridge transport")
		udpGroup  = flag.String("udp-group", udptransport.DefaultGroupAddress, "UDP multicast group address")
		udpPort   = flag.Int("udp-port", udptransport.DefaultPort, "UDP multicast port")
		udpIface  = flag.String("udp-iface", "", "network interface for UDP multicast (optional, e.g. eth0)")

		freq = flag.Float64("freq", 915.0, "initial radio frequency in MHz (reported to the app)")
		bw   = flag.Float64("bw", 250, "initial radio bandwidth in kHz (reported to the app)")
		sf   = flag.Int("sf", 11, "initial radio spreading factor (reported to the app)")
		cr   = flag.Int("cr", 5, "initial radio coding rate (reported to the app)")
	)
	flag.Parse()

	priv, err := loadOrCreateKey(*keyPath)
	if err != nil {
		slog.Error("Failed to load node key", "error", err)
		return err
	}
	pub := priv.Public().(ed25519.PublicKey)
	nodeID := hex.EncodeToString(pub)

	var udpCfg *udptransport.Config
	if *udpEnable {
		udpCfg = &udptransport.Config{
			GroupAddress: *udpGroup,
			Port:         *udpPort,
			Interface:    *udpIface,
		}
	}

	mqttFraming := mqtttransport.FramingBridge
	if *mqttRaw {
		mqttFraming = mqtttransport.FramingRaw
	}

	transports, err := buildTransports(*serialPort, *baud, mqtttransport.Config{
		Broker:   *mqttBroker,
		Topic:    *mqttTopic,
		Framing:  mqttFraming,
		Secret:   *mqttSecret,
		Username: *mqttUser,
		Password: *mqttPass,
		UseTLS:   *mqttTLS,
	}, udpCfg, nodeID)
	if err != nil {
		slog.Error("Failed to configure transport", "error", err)
		return err
	}

	db, err := sqlite.Open(*dbPath)
	if err != nil {
		slog.Error("Failed to open database", "path", *dbPath, "error", err)
		return err
	}
	defer func() {
		if err := db.Close(); err != nil {
			slog.Error("Failed to close database", "path", *dbPath, "error", err)
		}
	}()

	comp, err := node.NewCompanion(node.CompanionConfig{
		PrivateKey: priv,
		Transports: transports,
		Contacts: contact.NewManager(priv, contact.ManagerConfig{
			MaxContacts:       maxContacts,
			OverwriteWhenFull: true,
			Logger:            slog.Default(),
			Persistence:       db,
		}),
		Name:   *name,
		Logger: slog.Default(),
	})
	if err != nil {
		slog.Error("Failed to create companion node", "error", err)
		return err
	}

	nodes := nodedir.New(db, nodedir.Config{PruneAbove: maxContacts, Logger: slog.Default()})
	comp.OnEvent(nodes.HandleEvent)

	comp.OnEvent(func(evt any) {
		switch e := evt.(type) {
		case *event.TextMessageReceived:
			slog.Info("message received", "from", e.From.String(), "text", e.Message)
		case *event.AdvertReceived:
			if e.IsNew {
				slog.Info("new contact", "name", e.Contact.Name, "id", e.Contact.ID.String())
			}
		}
	})

	var srv *companion.Server
	srv = companion.NewServer(companion.Config{
		Node:        comp.Base(),
		Persistence: db,
		Identity: companion.Identity{
			MaxContacts:  maxContacts,
			Name:         *name,
			RadioFreqMHz: *freq,
			RadioBWkHz:   *bw,
			RadioSF:      uint8(*sf),
			RadioCR:      uint8(*cr),

			BatteryMilliVolts: batteryMilliVolts,
		},
		Events: func(h func(evt any)) { comp.OnEvent(h) },
		SendMessage: func(_ context.Context, to core.MeshCoreID, req companion.MessageRequest) (companion.MessageResult, error) {
			res, err := comp.SendMessage(to, req.Text, node.MessageOptions{
				TxtType:   req.TxtType,
				Timestamp: req.Timestamp,
				Attempt:   req.Attempt,
				OnACK:     req.OnACK,
			})
			return companion.MessageResult(res), err
		},
		SendChannelMessage: func(_ context.Context, channelKey []byte, senderName, text string, timestamp uint32) error {
			return comp.SendChannelMessage(channelKey, senderName, text, node.GroupSendOptions{Timestamp: timestamp})
		},
		SendChannelData: func(_ context.Context, channelKey []byte, dataType uint16, data []byte) error {
			return comp.Base().SendGroupData(channelKey, dataType, data, node.GroupSendOptions{})
		},
		SendChannelDataPath: func(_ context.Context, channelKey []byte, pathLen uint8, path []byte, dataType uint16, data []byte) error {
			return comp.Base().SendGroupData(channelKey, dataType, data, node.GroupSendOptions{Direct: true, PathLen: pathLen, Path: path})
		},
		ApplySettings: func(st companion.Settings) {
			r := comp.Base().Router
			r.SetPathHashMode(st.PathHashMode)
			r.SetRadio(router.RadioParams{
				FrequencyMHz:    float64(st.RadioFreqKHz) / 1000,
				BandwidthKHz:    float64(st.RadioBwHz) / 1000,
				SpreadingFactor: st.RadioSF,
				CodingRate:      st.RadioCR,
			})
			r.SetAirtimeFactor(float64(st.AirtimeFactor) / 1000)
			comp.Base().SetExtraAckTransmits(int(st.MultiAcks))
			policy := node.AutoAddPolicy(st.AutoAddPolicy())
			comp.SetAutoAddPolicy(&policy)
			comp.SetTelemetryPolicy(&node.TelemetryPolicy{
				Base:              st.TelemetryModes & 3,
				Location:          st.TelemetryModes >> 2 & 3,
				Environment:       st.TelemetryModes >> 4 & 3,
				BatteryMilliVolts: batteryMilliVolts,
			})
		},
		SendLoginResult: func(_ context.Context, to core.MeshCoreID, password string) (companion.RequestResult, error) {
			return requestResult(comp.SendLoginResult(to, password))
		},
		SendStatusResult: func(_ context.Context, to core.MeshCoreID) (companion.RequestResult, error) {
			return requestResult(comp.SendStatusReqResult(to))
		},
		SendTelemetryResult: func(_ context.Context, to core.MeshCoreID) (companion.RequestResult, error) {
			return requestResult(comp.SendTelemetryReqResult(to))
		},
		SendBinaryReqResult: func(_ context.Context, to core.MeshCoreID, data []byte) (companion.RequestResult, error) {
			return requestResult(comp.SendBinaryReqResult(to, data))
		},
		SendAnonReqResult: func(_ context.Context, to core.MeshCoreID, data []byte) (companion.RequestResult, error) {
			return requestResult(comp.SendAnonReqResult(to, data))
		},
		SendCLIReply: func(_ context.Context, to core.MeshCoreID, text string, commandTS uint32) error {
			return comp.SendCLIReply(to, text, commandTS)
		},
		SendTraceResult: func(_ context.Context, tag, authCode uint32, flags uint8, path []byte) (companion.RequestResult, error) {
			return requestResult(comp.SendTraceResult(tag, authCode, flags, path))
		},
		SetFloodScope: comp.SetSendScope,
		SendControlData: func(_ context.Context, data []byte) error {
			return comp.Base().SendControlData(data)
		},
		SendPathDiscovery: func(_ context.Context, to core.MeshCoreID) (uint32, time.Duration, error) {
			return comp.SendPathDiscoveryReq(to)
		},
		Sign: comp.Base().Sign,
		SendRawData: func(_ context.Context, pathLen uint8, path, data []byte) error {
			return comp.Base().SendRawData(pathLen, path, data)
		},
		SendRawPacket: func(_ context.Context, pkt *codec.Packet, priority uint8) error {
			comp.Base().Router.SendRaw(pkt, priority)
			return nil
		},
		HasConnection: comp.IsConnected,
		Logout:        comp.Logout,
		SendSelfAdvert: func(_ context.Context, appData *codec.AdvertAppData, flood bool, scope router.TransportKey) error {
			return comp.SendSelfAdvert(appData, flood, scope)
		},
		ExportSelf: func() []byte {
			builder := advert.NewSelfAdvertBuilder(&advert.SelfAdvertConfig{
				PrivateKey: priv,
				PublicKey:  comp.Base().PublicKey(),
				Clock:      comp.Base().Clock(),
				AppData:    &codec.AdvertAppData{Name: srv.Name(), NodeType: codec.NodeTypeChat},
			})
			pkt := builder()
			if pkt == nil {
				return nil
			}
			return pkt.WriteTo()
		},
		ContactAdvert: nodes.Advert,
		ShareContact: func(_ context.Context, advert []byte) error {
			return comp.Base().ShareAdvert(advert)
		},
		ImportAdvert: comp.Base().ImportAdvert,
		Stats: func() companion.Stats {
			c := comp.Base().Router.Counters().Snapshot()
			return companion.Stats{
				PacketsRecv: c.PacketsRecv,
				PacketsSent: c.PacketsSent,
				SentFlood:   c.SentFlood,
				SentDirect:  c.SentDirect,
				RecvFlood:   c.RecvFlood,
				RecvDirect:  c.RecvDirect,
			}
		},
		Logger: slog.Default(),
	})

	comp.Base().Router.SetPacketMonitor(srv.MonitorPacket)

	// Push PUSH_CODE_CONTACT_DELETED when the contact table evicts an entry, so
	// the app's contact list stays in sync.
	if mgr, ok := comp.Base().Contacts().(*contact.ContactManager); ok {
		mgr.SetOnContactOverwrite(srv.NotifyContactDeleted)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// One error slot per goroutine we start, so a failing goroutine can report
	// without blocking on an unread channel.
	errc := make(chan error, 2)
	if len(transports) > 0 {
		go func() { errc <- comp.Run(ctx) }()
	} else {
		slog.Warn("no transport configured; serving companion protocol only (no live mesh)")
	}
	go nodes.Run(ctx)
	go func() { errc <- srv.ListenAndServe(ctx, *listen) }()

	slog.Info("companion example running", "listen", *listen, "id", comp.ID().String(), "name", srv.Name())

	select {
	case <-ctx.Done():
		slog.Info("shutting down")
		return nil
	case err := <-errc:
		if err != nil && ctx.Err() == nil {
			return err
		}
		return nil
	}
}

// buildTransports assembles the mesh transports from the serial/MQTT flags. An
// empty result is valid: the node then serves the companion protocol without a
// live mesh connection. mqttCfg is used only when its Broker is set; NodeID and
// Logger are filled in here.
func buildTransports(serialPort string, baud int, mqttCfg mqtttransport.Config, udpCfg *udptransport.Config, nodeID string) ([]node.TransportOption, error) {
	var transports []node.TransportOption

	if serialPort != "" {
		st := serialtransport.New(serialtransport.Config{
			Port:     serialPort,
			BaudRate: baud,
			Logger:   slog.Default(),
		})
		transports = append(transports, node.TransportOption{
			Transport: st,
			Source:    transport.PacketSourceSerial,
			Name:      "serial",
		})
	}

	if mqttCfg.Broker != "" {
		mqttCfg.NodeID = nodeID
		mqttCfg.Logger = slog.Default()
		mt := mqtttransport.New(mqttCfg)
		transports = append(transports, node.TransportOption{
			Transport: mt,
			Source:    transport.PacketSourceMQTT,
			Name:      "mqtt",
		})
	}

	if udpCfg != nil {
		udpCfg.Logger = slog.Default()
		ut := udptransport.New(*udpCfg)
		transports = append(transports, node.TransportOption{
			Transport: ut,
			Source:    transport.PacketSourceUDP,
			Name:      "udp",
		})
	}

	return transports, nil
}

// loadOrCreateKey reads the node's Ed25519 seed (hex) from path, or generates a
// new key and persists its seed there on first run so the node identity is
// stable across restarts.
func loadOrCreateKey(path string) (ed25519.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err == nil {
		seed, decErr := hex.DecodeString(strings.TrimSpace(string(data)))
		if decErr != nil || len(seed) != ed25519.SeedSize {
			return nil, fmt.Errorf("invalid key file %s", path)
		}
		return ed25519.NewKeyFromSeed(seed), nil
	}
	if !os.IsNotExist(err) {
		return nil, err
	}

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, []byte(hex.EncodeToString(priv.Seed())), 0o600); err != nil {
		return nil, err
	}
	slog.Info("generated new node key", "path", path)
	return priv, nil
}

func requestResult(r node.RequestResult, err error) (companion.RequestResult, error) {
	return companion.RequestResult(r), err
}
