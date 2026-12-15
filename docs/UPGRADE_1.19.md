# Upgrading meshcore-go to firmware v1.19.0

Analysis of upstream `meshcore-dev/MeshCore` between `companion-v1.18.0`
(`81dbae59`, the previous Go baseline) and `companion-v1.19.0` (`a2921870`; the
repeater and room server tags point at the same commit), and what it means for
this repo. The agessaman observer fork and EastMesh are covered at the end.

The local firmware checkout at `~/Projects/PlatformIO/MeshCore` is still at
`81dbae59` with a local change to `variants/heltec_v3/platformio.ini`. The 1.19.0
tags and both fork remotes (`observer`, `eastmesh-au`) are fetched, so everything
here was read from refs without touching the working tree. Fork tags share the
tag namespace with upstream, so check which remote a tag came from before using
it.

## Headline: no wire changes, one security fix

- `FIRMWARE_VER_CODE` stays at **14**. `FIRMWARE_VERSION` is `v1.19.0`.
- No changes to packet header, payload types, path encoding, ACK layout, region
  format or the companion frame protocol. Everything that worked against 1.18
  still works.
- 190 non-merge commits landed. Most are a GPS rework (drivers, `GpsGuard`
  anti-spoofing, a new `gps` CLI), UI and e-ink work, the KISS modem, and boards.
- An unlabeled "sec patch" (item 1) closes a reflection attack on the CLI.
  Checking it showed our repeater is missing replay checks firmware has always
  had. That should be fixed before anything else.

## Items that affect this repo

Ordered by priority.

> **Status:**
>
> | Item | Commit |
> |---|---|
> | 1. Repeater CLI and request replay checks | `7e25fe0` |
> | 1. Text validation, reply echo guard, split request timestamp | `7e25fe0` |
> | 2. Read-only password and shared-login eviction | `c37f9cf` |
> | 3. Repeater telemetry subscribe and push | `aed8830` |
> | 4. Companion `tz.offset` as a float | `26b6093` |
> | 5. Code 0 comments now match firmware | `f62ff16` |
> | Parity review fixes | `39f65d6` |
>
> `7e25fe0` does not set bit 8 in `ErrEvents`, which nothing fills in yet.

### 1. Reflected CLI replies and missing replay checks (critical)

**The attack.** ECDH gives both ends the same shared secret, so a packet from the
node to an admin is encrypted with the same key as one from the admin to the
node. The MAC covers only the ciphertext. An eavesdropper can therefore:

- take the node's CLI reply, swap the source and destination hash bytes, and send
  it back. The node decrypts its own reply as a CLI command from the admin. The
  reply's timestamp is at least the command's, so it passes the replay check.
- relabel any other encrypted packet between admin and node (REQ, RESPONSE) as
  TXT_MSG. Byte 4 of the plaintext is read as the text type, so a request type of
  4 to 7 or 12 to 15 parses as type 1 or 3 CLI, and the remaining bytes run as a
  command. Types 0 to 3 parse as plain text, which the firmware repeater also
  runs as a command from an admin. Our repeater ignores plain text, so only the
  first two ranges apply to us.

**The fix** (`e4f89eb9`), on the repeater, room server and sensor:

- Text whose body is not valid UTF-8 followed only by zero padding is dropped
  (`mesh::isValidUtf8TextAndPadding` in `src/helpers/UTF8Helpers.h`). Control
  characters other than tab, CR and LF are rejected. One non-zero byte straight
  after the NUL is allowed if it is at least 4 and not `0xFF`: that is the
  extended attempt byte from `composeMsgPacket`. A rejection sets
  `ERR_EVENT_DIAG1` (`1 << 8`) in the error flags reported by the next
  GET_STATUS.
- The last 16 CLI replies are remembered as an FNV-1a hash over
  `[timestamp 4][flags 1][text]` (`src/helpers/ReplyEchoGuard.h`). Incoming text
  whose `[timestamp][flags][text up to NUL]` hashes to one of them is dropped.
- Requests get their own replay counter, `last_req_timestamp`. Before this, text
  and requests shared `last_timestamp`. The repeater requires a strictly newer
  request timestamp; the room server accepts equal ones.

`BaseChatMesh` (companions) applies the same UTF-8 and padding check to incoming
direct text before it reaches the app, starting after the 4-byte sender prefix
for signed text. Companions get no echo guard.

**What we do.** Worse than firmware before the patch:

- `RepeaterNode.handleCLIMessage` (`device/node/repeater_cli.go:23`) has no
  timestamp check at all. A captured admin command such as `reboot` replays
  verbatim once it ages out of the router's dedup table, and a reflected reply
  runs as a command. Firmware has always required
  `sender_timestamp >= last_timestamp` here, treating equal as a retry.
- `RepeaterNode.handleRequest` (`device/node/repeater_request.go:36`) has no
  replay check either. Requests are read-only on the repeater, so this matters
  less, but firmware has always had it.
- The room server checks text timestamps (`device/room/handlers.go:169`), but has
  no UTF-8 check, no echo guard, and no request replay check in `HandleRequest`
  (`:252`).
- `codec.ParseTxtMsgContent` (`core/codec/payload.go:331`) cuts at the first NUL
  and validates nothing.
- `ErrEvents` in the repeater and room stats is never set, so it is always 0.

**Fix:**

- Repeater: track `LastTimestamp` on CLI text (accepting equal as a retry, which
  gets no second reply) and a new `acl.Client.LastReqTimestamp` on requests.
- Room server: add `LastReqTimestamp` and check it in `HandleRequest`.
- Add a `codec` validator matching `isValidUtf8TextAndPadding` and apply it in
  the repeater, room server and `BaseNode.handleTxtMsg`. Doing it in
  `handleTxtMsg` covers companions too, but it must run before the auto-ACK,
  since firmware does not ACK rejected text.
- Add a small echo guard type and note every CLI reply sent by the repeater and
  room server.
- Optionally, report bit 8 in `ErrEvents`.

Regression tests: a replayed CLI packet, a reflected reply, and a REQ relabeled
as TXT_MSG must all be dropped.

### 2. Read-only password and shared-login eviction

`ro.password` grants the read-only role at login on repeaters and sensors
(`50b7dd73`, `0b1713f8`). Room servers don't use it at login, but the password
rules below and the eviction order live in shared code (`CommonCLI`,
`ClientACL`), so they apply to room servers too.

- Guest and read-only logins are "shared logins": flagged `shared_login` in RAM,
  never saved, and they don't change the role of a saved entry. There is no new
  permission bit on the wire. An early version used bit 2; it was replaced
  before release.
- `ClientACL::putClient` evicts in this order when full: the oldest unsaved entry
  (permissions 0 or a shared login), then, for a non-shared login only, the
  oldest non-admin. A shared login never evicts a saved entry. If nothing can be
  evicted it returns NULL and the login fails (`d6045b57`).
- The admin, guest and read-only passwords must all differ. `password <new>`,
  `set guest.password` and `set ro.password` reply with an error naming the clash.
  `set ro.password` with no value clears it.
- Sensors now honor `guest.password` (blank disables guest login). Shared-login
  subscribers on a sensor get no location and can't subscribe to GPS deltas.

We protect admins only (`device/acl/store_mem.go:171`) and have no read-only
password. Adding `ReadOnlyPassword` to `RepeaterConfig`, a `Shared` flag on
`acl.Client`, the eviction order, and the CLI key is about 100 lines.

Pre-existing divergence found here: the firmware repeater saves every client with
non-zero permissions (`acl.save(_fs)` with no filter), so roles set with
`setperm` survive a reboot. Our `MemoryStore.persist` saves only admins, and its
comment says firmware does the same, which is true only for the room server
(`saveFilter`).

### 3. Repeater telemetry subscribe and push

Repeaters now answer `REQ_TYPE_SUBSCRIBE` (0x08) and `REQ_TYPE_UNSUBSCRIBE`
(0x09) and push telemetry, copied from the sensor (`7df63ae2`). The wire format
is the one in item 9 of [UPGRADE_1.18.md](UPGRADE_1.18.md), with these
repeater differences:

- `TELEM_SUBSCRIBE_MAX_SECS` is 3600, not about 18 hours.
- Telemetry is read every 60 seconds (`SENSOR_READ_INTERVAL_SECS`): battery
  voltage, board sensors, and MCU temperature when available.
- Read-only role or better is required.

The client side already works: an unmatched RESPONSE is pushed to the app as
`PUSH_CODE_BINARY_RESPONSE` since `57845be`. The server side would be new code in
`device/node`, needing per-client subscription state in `acl.Client`.

### 4. Companion `tz.offset` is a float

`7a0fde29`, `0e63c183`, `b7389353`, `a8e8d01a`. The companion stores the offset
as a float so half- and quarter-hour zones work.

- `set tz.offset` range-checks the parsed float, so `14.5` is now rejected where
  truncation used to accept it.
- `get tz.offset` replies `> %.2f` when the offset is an odd number of quarter
  hours (`> 5.75`), otherwise `> %.1f` (`> 5.5`, `> -5.0`).

Ours truncates to `int8` (`device/companion/cli.go:95`, `companion.go:366`,
`persistence.go:25`). Changing the field to `float32` keeps old JSON readable.

### 5. Transport code 0 now matches firmware

`RegionMap::findMatch` now applies the wildcard's flags to code 0, and
`isFloodHopLimitExceeded` applies `flood.max.unscoped` to a code 0
TRANSPORT_FLOOD (`bd882a2a`). That is exactly the divergence item 4 of the 1.18
doc chose, so behavior is now identical. Only the comments are stale:
`isUnscoped` (`device/router/transport.go:55-64`), `FindMatch`
(`device/router/region.go:143`) and `MaxUnscopedFloodHops`
(`device/router/router.go:110`) all say "unlike firmware".

## Already matching

- **Flood-ACK return-path retry** (`d27a8bc1`). Firmware called
  `markDoNotRetransmit()` before testing `isRouteFlood()`, so
  `handleReturnPathRetry` never ran. Ours always ran
  (`device/node/dispatch.go:193`).
- **Full ACL of admins** (`d6045b57`). Firmware used to evict the last slot even
  if it was an admin. Ours returns `ErrClientsFull`.
- **Empty anon contact slots** (`060fd219`). Firmware's all-zero slots matched
  source hash `0x00` with an all-zero shared secret. Our slots are allocated on
  demand and all-zero keys are rejected (`device/contact/manager.go:164`,
  `device/node/dispatch.go:80`).
- **Duplicate counters saturate at 0xFFFF** (`26e43890`).
- **`CMD_SEND_CHANNEL_TXT_MSG` shorter than 7 bytes** (`56b5f4e9`) and
  **unterminated contact names from the app** (`e296494d`).
  `serial.ParseSendChannelTxtMsg` and `cString` already handle both.

## Explicitly not actionable

- **GPS rework.** `CommonGpsPrefs`, `GpsGuard` and the `gps` CLI. We have no
  GPS CLI.
- **New companion CLI keys:** `ble.name`, `adc.multiplier`, `buzzer`, `ui.*`.
  Hardware only. `docs/companion_cli.md` is new upstream and lists all of them.
- **CLI reply casing.** Some `ok`/`error` replies became `OK`/`Error, ...`, all in
  GPS and sensor commands we don't implement.
- **KISS modem protocol v2** (AGC reset interval, FEM gain). We have no KISS
  transport.
- **GroupData allocations:** Road Events `0x0150`, Knit `0x0160`, MeshTrax
  `0x0170`. After the tag, main also added meshseq `0x0180` and Meshage. Docs
  only.
- **Repeater min/max/avg history** (`25c1867b`). Reverted before release
  (`74f1f5a1`).
- **Radio and platform fixes.** Dropping LoRa packets with no CRC (`c79500e6`),
  the CC310 verify mutex (`ab7b5d87`), CLI reply buffer overflows (`22465869`),
  the `MeshEventListener` UI refactor, STM32 room server, boards. Firmware only.

## Not done

- **`set advert.loc none|share|prefs`** (`bed72861`) replaced `gps advert`, but
  it isn't GPS-only: repeaters and room servers get it too, defaulting to
  `prefs`. `none` keeps lat/lon but leaves them out of adverts. Only `share`
  needs a GPS. We have no such key.
- **mDNS for companions on TCP** (`9a2230b6`, `85bba107`). Firmware advertises
  `_meshcore._tcp` with the hostname `meshcore_<name>` and TXT records for the
  node name, firmware version, protocol version (the version code) and build
  date and time. Our companion serves TCP but doesn't advertise it.

## Forks

### agessaman observer firmware

`observer-firmware` moved from `eaf455a6` to `70078b0b` (2026-12-10). It merged
upstream at `cc2c3fa0` ("ver 1.19.0" on dev), so it is 1.19.0 minus five
board-only commits that went straight to main.

The packet, `/raw` and `/neighbors` JSON, hash, timestamps, topics, JWT, client id,
QoS, retain and will behavior are unchanged. `device/observer` needs no code
change. [OBSERVER_MQTT.md](OBSERVER_MQTT.md) needs:

- the pin re-dated to `70078b0b`, based on 1.19.0, and `firmware_version` now
  `v1.19.0`.
- new `/status` keys: `stats.heap_min`, `stats.reset_reason`, `stats.selfheal`
  and `stats.selfheal_n` (sent only when non-zero), and a `crash` object
  (`task`, `pc`, `exc`, `va`, `sha`, `bt`) present after a panic.
- per-broker IATA (`mqttN.iata`) is now on the production branch, not just dev.
- `mqtt.neighbors` takes `auto|on|off` and defaults to `auto`, which publishes
  `/neighbors` only to presets that opt in. There is also a per-broker
  `mqttN.neighbors`.

Pending on `observer-firmware-dev`: a top-level `role` key in `/status`
(`repeater`, `room_server` or `companion`, `ba48376b`). Cheap to add to
`device/observer`'s status message ahead of time.

### EastMesh

Our baseline was `eastmesh-au/main` at `c0c13365` (2026-08-30, upstream 1.17.1).
It is now `6023dce7` (2026-12-04), merged with upstream at `cc2c3fa0`, so it
carries all of 1.18.0 and 1.19.0. `develop` has the same tree.

The MQTT packet bridge is unchanged: `0xC03E` magic, Fletcher-16, packet, XOR with
`bridge.secret`, topic `meshcore/bridge/packets`, QoS 0, plain TCP only.
`transport/mqtt` and the README are still accurate. There are no mesh wire
changes.

New, and optional for us:

- **Room sync** (`a876022c`). Room servers share posts on
  `meshcore/rooms/<bridge.topic>` at QoS 1 over the same connection
  (`src/helpers/bridges/MQTTRoomSync.cpp`):
  - Frame: `'E' 'R' 0x01 | nonce[8] | ciphertext | tag[8]`.
  - `K = SHA256("eastmesh-room-sync-v1" 0x00 topic 0x00 bridge.secret)`.
    AES-128-CTR with `K[0:16]` and counter `nonce[8] || block index u64 BE`. Tag is
    HMAC-SHA256 with all of `K` over header, nonce and ciphertext, truncated to 8.
  - Plaintext: `origin prefix[8] | msg_id[4] | author pubkey[32] | post
    timestamp u32 LE | text_len u8 | text` (at most 151 bytes).
  - Receivers drop their own origin, dedup (origin, msg_id) over 32 slots, and
    drop posts older than 24 hours. On the mesh a synced post looks like an
    ordinary push from the original author.

  Supporting it would be a room server feature, not a transport change.
- **`bridge.gateway on`** (`c85eac5f`). A node with `repeat off` still forwards
  packets that came from the bridge onto LoRa. A Go node on MQTT can reach LoRa
  through such a gateway with no change on our side.

EastMesh also publishes observer JSON (`src/helpers/mqtt/MQTTUplink.cpp`) that
differs from agessaman's:

- direct `path` is a summary string, `"path_{count}x{size}_{bytes}b"`
- `time` is `HH:MM:SS` and `date` is `DD/MM/YYYY`
- the status will is a retained `offline`
- there is no `/neighbors` topic

It could be a third column in OBSERVER_MQTT.md.
