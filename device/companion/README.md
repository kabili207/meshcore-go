# device/companion

Serves the MeshCore **companion protocol** to a host app over a byte stream, so
a meshcore-go node presents itself as a companion device that an app connects to
and drives. It answers the connect handshake, streams contacts, exposes device
state, and relays messages both ways. Tested against the official MeshCore app
(`meshcore-flutter`) and compatible with MeshMonitor's MeshCore backend, which
speaks the same protocol over `@liamcottle/meshcore.js`.

The wire framing and payload codecs live in `core/codec/serial`. This package is
the stateful server: it accepts a connection, reads command frames, dispatches
them, and writes response/push frames.

## What it speaks

The companion protocol is a binary frame protocol. Each frame is
`[marker][u16 little-endian payload length][payload]`, where the marker is `0x3c`
for app→device (commands) and `0x3e` for device→app (responses and pushes), and
`payload[0]` is the command/response/push code. The framing is identical on
serial and TCP, so `ListenAndServe` (TCP) and `Serve` (any stream, e.g. a pty)
share one dispatch path. Over BLE the firmware drops the 3-byte header entirely;
this package does not implement BLE.

## Implemented

- **Handshake**: `APP_START` → `SELF_INFO`, `DEVICE_QUERY` → `DEVICE_INFO`. The
  server remembers the app's declared protocol version and uses it to pick the
  V3 vs pre-V3 layout for incoming-message frames.
- **Contacts**: `GET_CONTACTS` streaming with the `since` filter, plus
  `ADD_UPDATE_CONTACT`, `REMOVE_CONTACT`, `GET_CONTACT_BY_KEY`, `RESET_PATH`,
  `IMPORT_CONTACT` (verify and add a shared advert), and `EXPORT_CONTACT` of
  this node for a share URI/QR (via the `ExportSelf` callback). Exporting or
  `SHARE`-ing a saved contact uses the contact's last signed advert, read
  through `ContactAdvert`. A `nodedir.Directory` keeps those, fed from the
  node's events and from `AdvertImported`; `examples/companion` wires it up.
- **Device state**: device time, battery/storage, channels (`GET_CHANNEL` /
  `SET_CHANNEL`, with the built-in Public channel at index 0 and configurable
  128-bit channels at other indices), `GET_STATS`
  (core/radio/packets, wired to the router's packet counters), radio config
  (`SET_RADIO_PARAMS` / `SET_RADIO_TX_POWER` update the params reported in
  `SELF_INFO`, `GET`/`SET_TUNING_PARAMS`), auto-add config
  (`GET`/`SET_AUTOADD_CONFIG`), path hash mode (`SET_PATH_HASH_MODE`, reported
  in `DEVICE_INFO`), the `SET_OTHER_PARAMS` preferences (reported in
  `SELF_INFO`), custom vars, and the advert name and location setters. With
  `ApplySettings` set, settings that affect the mesh (radio, path hash mode,
  multi-ACKs, auto-add) reach the node at startup and on every change.
- **Advert paths**: `GET_ADVERT_PATH` answers from the inbound paths of the last
  16 nodes heard, as firmware does.
- **Self advert**: `SEND_SELF_ADVERT`, zero-hop or flooded in the default
  scope, through the `SendSelfAdvert` callback. The location is included when
  the app shares it (`SET_OTHER_PARAMS`).
- **Flood scope**: `SET_FLOOD_SCOPE_KEY` and `SET`/`GET_DEFAULT_FLOOD_SCOPE`,
  resolved as firmware does and handed to the `SetFloodScope` callback.
- **Direct messaging**: `SEND_TXT_MSG` → `SENT` with a `SEND_CONFIRMED` push on
  delivery, and incoming DMs delivered through the `MSG_WAITING` →
  `SYNC_NEXT_MESSAGE` queue as `CONTACT_MSG_RECV`. Through `SendMessage`, `SENT`
  carries the real ACK hash and timeout and the app's timestamp is kept, so
  retries match firmware. Signed messages (room server posts) carry the author's
  4-byte key prefix before the text.
- **Channel messaging**: `SEND_CHANNEL_TXT_MSG` (replies `OK`, not `SENT`, since
  group sends are unacknowledged broadcasts) sends `"<name>: <text>"`, and
  incoming group messages arrive as `CHANNEL_MSG_RECV`. `SEND_CHANNEL_DATA`
  floods a datagram through `SendChannelData`, or sends it along the app's path
  through `SendChannelDataPath`. Received datagrams arrive as
  `CHANNEL_DATA_RECV`.
- **Remote admin gateway**: `SEND_LOGIN` → `LOGIN_SUCCESS` (via the `SendLogin`
  callback and the node's `LoginResponse` event) logs the app into a repeater or
  room server. Admin CLI then rides the messaging path: the app sends commands
  as `SEND_TXT_MSG` with the CLI type, and replies return as `CONTACT_MSG_RECV`
  of the CLI type, which the app routes as `cli_reply`. `SEND_STATUS_REQ` →
  `STATUS_RESPONSE` (via `SendStatus` and the `StatusResponse` event) forwards a
  repeater's `RepeaterStats` blob for the app's health view, and
  `SEND_TELEMETRY_REQ` → `TELEMETRY_RESPONSE` forwards a remote node's
  CayenneLPP telemetry (a self request replies immediately with the battery
  voltage), and `SEND_TRACE_PATH` → `TRACE_DATA` runs a traceroute along
  a relay-hash path (per-hop SNRs). `SEND_PATH_DISCOVERY_REQ` →
  `PATH_DISCOVERY_RESPONSE` floods a request to a contact and reports the
  routes both ways.
- **Raw sends**: `SEND_RAW_DATA` sends `RAW_CUSTOM` along a direct path (raw
  data that reaches us is pushed as `RAW_DATA`), and `SEND_RAW_PACKET` queues
  a packet the app built.
- **Signing**: `SIGN_START`, `SIGN_DATA` and `SIGN_FINISH` sign up to 8 KiB
  with the node's key through the `Sign` callback.
- **Control data**: `SEND_CONTROL_DATA` sends app control data zero-hop, and
  zero-hop control data from neighbors is pushed as `CONTROL_DATA`.
- **Packet log**: `MonitorPacket` sends every received packet as `LOG_RX_DATA`
  when passed to `Router.SetPacketMonitor`. Apps use it for relay routes and
  packet views. RSSI is reported as 0. A slow app misses frames rather than
  holding up the receive path.
- **Live contact updates**: `NEW_ADVERT` (a first-seen node, sent as the full
  contact frame) and `ADVERT` (a re-heard node) are pushed automatically from the
  node's advert events, so the app's contact list updates without a manual
  refresh. A node that wasn't stored (manual add, too many hops, store full) is
  still reported as `NEW_ADVERT`. `PATH_UPDATED` and `CONTACTS_FULL` are pushed
  from the node's `ContactPathUpdated` and `ContactsFull` events.
  `CONTACT_DELETED` is available as `NotifyContactDeleted` (the example wires it
  to the contact store's eviction callback).

Commands that are not implemented return `RESP_CODE_ERR / UNSUPPORTED_CMD`, which
the app reads as an old-firmware feature gate and degrades gracefully.

## Wiring it

The server reads identity, contacts, and clock through a small `Node` interface
that `CompanionNode.Base()` satisfies. Sending and event delivery come in as
`Config` callbacks, which keeps this package decoupled from `device/node`.

```go
comp, err := node.NewCompanion(node.CompanionConfig{ /* key, transports, ... */ })
if err != nil {
    return err
}

srv := companion.NewServer(companion.Config{
    Node: comp.Base(),
    Identity: companion.Identity{
        Name:         "demo",
        RadioFreqMHz: 915.0,
        RadioBWkHz:   250,
        RadioSF:      11,
        RadioCR:      5,
    },

    // Deliver incoming messages: wire the server's handler to the node's events.
    Events: func(h func(evt any)) { comp.OnEvent(h) },

    // Outgoing direct message. OnACK drives SEND_CONFIRMED.
    SendMessage: func(_ context.Context, to core.MeshCoreID, req companion.MessageRequest) (companion.MessageResult, error) {
        res, err := comp.SendMessage(to, req.Text, node.MessageOptions{
            TxtType: req.TxtType, Timestamp: req.Timestamp, Attempt: req.Attempt, OnACK: req.OnACK,
        })
        return companion.MessageResult(res), err
    },

    // Outgoing channel message. The server resolves the channel index to its
    // key and passes its current name.
    SendChannelMessage: func(_ context.Context, channelKey []byte, name, text string, ts uint32) error {
        return comp.SendChannelMessage(channelKey, name, text, node.GroupSendOptions{Timestamp: ts})
    },

    // Settings the app changes that the node acts on.
    ApplySettings: func(st companion.Settings) {
        comp.Base().Router.SetPathHashMode(st.PathHashMode)
        comp.Base().SetExtraAckTransmits(int(st.MultiAcks))
        policy := node.AutoAddPolicy(st.AutoAddPolicy())
        comp.SetAutoAddPolicy(&policy)
    },
})

go srv.ListenAndServe(ctx, "127.0.0.1:5000")
```

`Identity` supplies everything the node doesn't model itself: radio params
(reported in `SELF_INFO`), firmware strings, GPS, battery, and storage. Sensible
defaults are filled in (firmware version code 14 / "v1.19.0", 4200 mV battery,
Public channel present). Leave the send callbacks and `Events` nil to run a
read-only server, in which case the corresponding commands return an error.
`SendDM` and `SendChannel` are older, simpler forms of `SendMessage` and
`SendChannelMessage`, used when the newer ones are unset.

A runnable example lives in `examples/companion`.

## Saving state

Set `Config.Persistence` to keep app-configured settings and channels across
restarts. They are restored in `NewServer` and take precedence over `Identity`,
which then only supplies first-run values. `device/store/sqlite` implements this
along with `contact.ContactPersistence`, so one database can hold everything:

```go
db, err := sqlite.Open("companion.db")
if err != nil {
    return err
}
defer db.Close()

comp, err := node.NewCompanion(node.CompanionConfig{
    Contacts: contact.NewManager(priv, contact.ManagerConfig{
        MaxContacts: 256, OverwriteWhenFull: true, Persistence: db,
    }),
    /* key, transports, ... */
})
```

## Serving it: TCP vs pty

- **TCP** (`ListenAndServe`): MeshMonitor's MeshCore backend connects to
  companion devices over TCP unmodified, so this is the primary entry point.
- **Serial / pty** (`Serve`): open a pty and hand the master to `Serve` to let a
  serial-only client (or the official app over USB) connect to `/dev/pts/N`.
  Open the port at 115200, 8-N-1, no flow control.

## The reply contract

The firmware replies to different commands with different frame types, and the
distinction is not guessable from the reverse-engineered clients (they get it
wrong). The rule, verified against the firmware source:

- `RESP_CODE_SENT` (followed by a `SEND_CONFIRMED` push) is used only for "send
  to a remote node and await an ACK" commands: `SEND_TXT_MSG`, `SEND_LOGIN`,
  `SEND_ANON_REQ`, `SEND_STATUS_REQ`, `SEND_PATH_DISCOVERY_REQ`,
  `SEND_TELEMETRY_REQ` (to a contact), `SEND_BINARY_REQ`, `SEND_TRACE_PATH`.
- A bare `RESP_CODE_OK` is used for broadcast/raw sends and every config write:
  `SEND_CHANNEL_TXT_MSG`, `SEND_CHANNEL_DATA`, `SEND_SELF_ADVERT`,
  `SEND_RAW_DATA`, `SEND_CONTROL_DATA`, `SEND_RAW_PACKET`, and the `SET_*`
  commands.

Getting this wrong is silent: the app accepts the connection but ignores the
action. A channel send answered with `SENT` instead of `OK`, for instance, left
messages unaccepted until the app reloaded the channel. The `EncodeSent` doc
comment in `core/codec/serial` restates this so future send handlers match it.

## Notes

- **One app at a time.** The incoming-message queue is shared across
  connections and drained by `SYNC_NEXT_MESSAGE`, which matches the firmware's
  single-queue model. Multiple simultaneous apps would race to drain it. It
  holds 16 messages, firmware's limit, and drops the oldest channel message
  first when full.
- **Message routing fields.** Incoming messages report the packet's `path_len`
  when flooded and `0xFF` when direct, as firmware does. `snr` is whatever the
  transport recorded, which is 0 for the serial, MQTT and UDP transports.
- **Error codes and push codes** in `core/codec/serial` match the firmware
  `ERR_CODE_*` / `PUSH_CODE_*` values, which the app decodes directly.
