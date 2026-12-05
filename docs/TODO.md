# Remaining work

The one list of what meshcore-go still lacks compared to MeshCore firmware v1.18.0,
plus a few things to verify. Every item was checked against the code on 2026-10-22.
When you finish one, delete it here. When you find a new gap, add it here, not in
the other docs.

For what already works, see [FEATURE_PARITY.md](FEATURE_PARITY.md). For how each
firmware release was analyzed, see [UPGRADE_1.17.md](UPGRADE_1.17.md) and
[UPGRADE_1.18.md](UPGRADE_1.18.md).

## Companion frame protocol

Partly handled:

- **`CMD_SEND_CHANNEL_DATA`** floods only. A send with an app-supplied path
  returns `ERR_CODE_UNSUPPORTED_CMD`.
- **`CMD_LOGOUT` and `CMD_HAS_CONNECTION`** answer `OK` and `NOT_FOUND` without
  looking at the node's keep-alive connections (`CompanionNode.IsConnected`).
- **The telemetry modes from `CMD_SET_OTHER_PARAMS` are saved but unused.** The
  companion never answers a `GET_TELEMETRY_DATA` request from another node: it
  arrives as `event.RequestReceived`, and neither `device/companion` nor
  `examples/companion` handles it. Firmware's `onContactRequest` answers with at
  least the battery voltage, gated per category (base, location, environment)
  by the telemetry modes and the contact's permission flags.
- **`PUSH_CODE_SEND_CONFIRMED` only reaches the session that sent the message.**
  If the app reconnects before the ACK arrives, which is common over TCP, the
  confirmation is lost and the app retries. Firmware keeps an expected-ACK
  table and pushes to whichever app is connected.

Not handled at all (`ERR_CODE_UNSUPPORTED_CMD`), roughly by priority:

- **`CMD_SEND_CONTROL_DATA`, `CMD_SEND_PATH_DISCOVERY_REQ`.** `BaseNode` can
  already send both.
- **`CMD_SIGN_START` / `CMD_SIGN_DATA` / `CMD_SIGN_FINISH`.**
- **`CMD_SEND_RAW_DATA`, `CMD_SEND_RAW_PACKET`.** Since v1.18, raw data's byte 1 is
  an encoded path length (hash size in the top 2 bits, hop count in the low 6),
  validated like any path.
- **`CMD_SET_CUSTOM_VAR`.** The getter exists.
- **`CMD_IMPORT_PRIVATE_KEY`.** Needs a deliberate decision first, since it moves
  private keys over the wire. `CMD_EXPORT_PRIVATE_KEY` answers
  `RESP_CODE_DISABLED`, as firmware built without key export does.

Hardware commands (`CMD_REBOOT`, `CMD_FACTORY_RESET`, `CMD_SET_DEVICE_PIN`) stay
unsupported on purpose.

## Chat engine

- **When the contact store is full, a known node's learned route is lost.**
  `ProcessAdvert` (`device/contact/helpers.go`) removes the transient entry
  before `AddContact`, so if the add fails the transient and its path are both
  gone. The comment there promises the entry is left untouched. Only companions
  hit this, since repeaters and room servers don't auto-add.

## Repeater and room server

- **The room server has no on-demand `advert` CLI command.** The repeater has one,
  and the room already has an advert scheduler.
- **`setperm` can't add a new client by public key** in either role. It only
  changes existing clients and otherwise answers `ERR: client not found`.
- **The room server's `get radio` returns the radio model.** Firmware returns
  `freq,bw,sf,cr`.
- **Both send a flood advert on boot.** Firmware sends a zero-hop one
  (`advertSched.SendNow(true)` in `device/node/repeater.go` and `room.go`).

## Timing

Relay and reply delays match firmware. Still missing:

- **Airtime budget.** Firmware defers transmits to stay near a 50% duty cycle over a
  1-hour window.
- **Channel sensing (CAD)** before transmitting.
- **SNR-weighted receive delay.** Firmware ships it turned off, and our transports
  carry no SNR, so this is the lowest priority.

These only matter once a Go node fronts real RF, directly or through a bridge.

## Roles not started

- **Sensor.** Telemetry, GPS, min/max/avg history, alerts, and v1.18's subscribe and
  push telemetry. The wire format for subscribe and push is in
  [UPGRADE_1.18.md](UPGRADE_1.18.md), item 9. Companions already forward pushed
  telemetry to the app.
- **KISS modem** (firmware's `kiss_modem`, a radio pipe with a KISS TNC interface).
  The `feat/kiss-modem` branch is the other side of that link: a KISS *transport*
  so a Go node can drive such a modem.

## Observer

- **Move the observer publisher into meshcore-go.** It lives in
  meshcore-room-server, which already sends the format in
  [OBSERVER_MQTT.md](OBSERVER_MQTT.md). Moving it lets mesh-bridge and other apps
  share it.

## To verify

- **Battery voltage in companion self telemetry.** It is encoded as CayenneLPP
  type 116, 2 bytes big-endian in 0.01 V units (`selfTelemetry` in
  `device/companion`), written from the library's documented format, not
  checked against its source.
- **The companion against the official app.** Check that the path hash setting
  sticks, channel sends show the node name, a room server post shows the right
  author, a DM retry doesn't duplicate, and the manual-add toggle survives a
  reconnect.

- **Direct routing over RF bridges.** An old report found direct sends failing
  where floods worked, including on 1-hop paths
  ([archive/COMPANION_NODE_GAPS.md](archive/COMPANION_NODE_GAPS.md), item 6).
  Path returns were sent reversed (`390b121`) and stored paths could carry the
  wrong hash size (`4857934`), but neither explains the 1-hop case. Retest on a
  real bridged mesh.

## Elsewhere

Found while working here, but the fixes belong to other projects:

- **mesh-bridge**, after the next meshcore-go release: drop `mcSendMu` and the
  `SetSendScope`/`ClearSendScope` calls in `sendToMeshCore`, and pass each
  mapping's `regionKey` per send through `BaseNode.SendGroupText`.

- **mesh-mqtt-server** only lets non-observer clients read `packets` and `status`
  (`pkg/hooks/meshcore_observer.go`), so tools can't subscribe to `raw` or
  `neighbors`.
- **CoreScope** reads a `packets_recv` status stat that no uploader sends. The
  observer firmware sends `packets_received`.
