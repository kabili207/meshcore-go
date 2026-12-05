# Remaining work

The one list of what meshcore-go still lacks compared to MeshCore firmware v1.18.0,
plus a few things to verify. Every item was checked against the code on 2026-10-22.
When you finish one, delete it here. When you find a new gap, add it here, not in
the other docs.

For what already works, see [FEATURE_PARITY.md](FEATURE_PARITY.md). For how each
firmware release was analyzed, see [UPGRADE_1.17.md](UPGRADE_1.17.md) and
[UPGRADE_1.18.md](UPGRADE_1.18.md).

## Companion frame protocol

- **`CMD_SHARE_CONTACT`, and `CMD_EXPORT_CONTACT` for a saved contact,** answer
  `ERR_CODE_NOT_FOUND`. Both resend the contact's last signed advert, which
  firmware keeps by key (`getBlobByKey`) and meshcore-go doesn't store.
  Exporting our own advert works.

Hardware commands (`CMD_REBOOT`, `CMD_FACTORY_RESET`, `CMD_SET_DEVICE_PIN`) stay
unsupported on purpose.

## Timing

Relay and reply delays match firmware. Still missing:

- **SNR-weighted receive delay.** Firmware ships it turned off, and our transports
  carry no SNR, so this is the lowest priority. It only matters once a Go node
  fronts real RF, directly or through a bridge.
- **No bundled transport implements `transport.ChannelSensor`**, so channel
  sensing never holds a send yet. A serial transport to a radio that reports
  activity would be the first candidate.

## Roles not started

- **Sensor.** Telemetry, GPS, min/max/avg history, alerts, and v1.18's subscribe and
  push telemetry. The wire format for subscribe and push is in
  [UPGRADE_1.18.md](UPGRADE_1.18.md), item 9. Companions already forward pushed
  telemetry to the app.
- **KISS modem** (firmware's `kiss_modem`, a radio pipe with a KISS TNC interface).
  The `feat/kiss-modem` branch is the other side of that link: a KISS *transport*
  so a Go node can drive such a modem.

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

- **mesh-bridge** keeps its own `meshcore_nodes` table. It can implement
  `nodedir.Store` on it and record through a `nodedir.Directory`, which adds the
  replay check its `handleAdvert` lacks.
- **meshcore-room-server** still has its own `observer/` package. Switch it to
  `device/observer` (`RoomName` becomes `Name`, set `Model`, and adapt `Stats`)
  and delete the copy.
- **mesh-mqtt-server** only lets non-observer clients read `packets` and `status`
  (`pkg/hooks/meshcore_observer.go`), so tools can't subscribe to `raw` or
  `neighbors`.
- **CoreScope** reads a `packets_recv` status stat that no uploader sends. The
  observer firmware sends `packets_received`.
