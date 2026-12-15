# Remaining work

The one list of what meshcore-go still lacks compared to MeshCore firmware v1.19.0,
plus a few things to verify. Every item was checked against the code on 2026-12-15.
When you finish one, delete it here. When you find a new gap, add it here, not in
the other docs.

For what already works, see [FEATURE_PARITY.md](FEATURE_PARITY.md). For how each
firmware release was analyzed, see [UPGRADE_1.17.md](UPGRADE_1.17.md),
[UPGRADE_1.18.md](UPGRADE_1.18.md) and [UPGRADE_1.19.md](UPGRADE_1.19.md).

## Companion frame protocol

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

## Send queue

The router's send queue has no size limit. Firmware drops packets when its
shared packet pool runs out (32 packets on the repeater and room server, 16 on
the companion), but that is a memory limit, not protocol behavior, so Go doesn't
copy it. A cap that small could also drop valid traffic on a fast transport like
MQTT.

Low priority: a generous safety cap would stop a stuck or broken transport from
growing the queue without bound. It should be far above firmware's pool size, so
it never affects normal traffic.

## Roles not started

- **Sensor.** Telemetry, GPS, min/max/avg history, alerts, and v1.18's subscribe and
  push telemetry. The wire format for subscribe and push is in
  [UPGRADE_1.18.md](UPGRADE_1.18.md), item 9. Companions already forward pushed
  telemetry to the app.
- **KISS modem** (firmware's `kiss_modem`, a radio pipe with a KISS TNC interface).
  The `feat/kiss-modem` branch is the other side of that link: a KISS *transport*
  so a Go node can drive such a modem.

## To verify

- **Battery voltage rounding.** `telemetry.AppendVoltage` matches firmware's
  CayenneLPP encoding (type 116, 2 bytes big-endian, 0.01 V), but rounds
  differently. Firmware computes `(mV / 1000.0f) * 100` in single-precision
  float and truncates, so 307 of the 65,536 possible millivolt values come out
  0.01 V lower than Go's `mV / 10`. For example, 4200 mV reads as 4.19 V.
- **The companion against the official app.** Check that the path hash setting
  sticks, channel sends show the node name, a room server post shows the right
  author, a DM retry doesn't duplicate, and the manual-add toggle survives a
  reconnect. The duplicate retry may be fixed by `9ce8d2c`, which stopped ACK
  tracking from expiring before a flood send's estimated timeout.

- **Direct routing over RF bridges.** An old report found direct sends failing
  where floods worked, including on 1-hop paths
  ([archive/COMPANION_NODE_GAPS.md](archive/COMPANION_NODE_GAPS.md), item 6).
  Path returns were sent reversed (`390b121`) and stored paths could carry the
  wrong hash size (`4857934`), but neither explains the 1-hop case. `d53f475`
  likely does: the router deduplicated a direct packet before checking whether
  this node was the next hop, so overhearing the first hop dropped the real
  relay. Retest on a real bridged mesh.

## Elsewhere

Found while working here, but the fixes belong to other projects:

- **mesh-bridge** keeps its own `meshcore_nodes` table. It can implement
  `nodedir.Store` on it and record through a `nodedir.Directory`, which adds the
  replay check its `handleAdvert` lacks.
- **mesh-mqtt-server** only lets non-observer clients read `packets`, `status`
  and `neighbors` (`pkg/hooks/meshcore_observer.go`), so tools can't subscribe
  to `raw`.
- **CoreScope** reads a `packets_recv` status stat that no uploader sends. The
  observer firmware sends `packets_received`. Not rechecked on 2026-12-15:
  CoreScope isn't checked out locally.
