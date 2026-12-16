# Changelog

Notable changes to this project. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions aim to
follow [Semantic Versioning](https://semver.org/). Pre-1.0, minor releases may
contain breaking changes; those are called out explicitly below.

## [0.4.0] - 2026-12-16

### Fixed

- **Relays go back out the transport they arrived on.** The router used to
  skip the source transport when relaying, so a node whose only link is one
  transport (an MQTT-only repeater, say) never relayed anything: not floods,
  not direct packets, not TRACE. Firmware hands every packet it transmits to
  its bridge (`bridge.source logTx`, the default), and receivers drop the echo
  as already seen. The router now does the same.

### Changed (breaking)

- **`SendQueue.Push` drops its `excludeSource` and `sendToAll` parameters**, and
  `QueueEntry` loses `ExcludeSource` and `SendToAll`, since every queued packet
  now goes to every transport.

  *Migration:* drop the last two arguments to `Push`.

## [0.3.0] - 2026-12-15

### Changed (breaking)

- **`companion.Settings.TZOffset` is a `float32`**, not an `int8`. Firmware
  v1.19 stores the companion's timezone offset as a float so half- and
  quarter-hour zones work. `set tz.offset 5.5` is now kept as 5.5 rather than
  truncated, and the range check applies to the full value, so `14.5` is
  refused. `get tz.offset` replies like firmware: `> 5.75` for an odd number
  of quarter hours, otherwise one decimal (`> 5.5`, `> -5.0`).

  *Migration:* code that assigns an `int8` variable to `TZOffset` needs a
  conversion. Saved settings load unchanged, since whole numbers decode into
  the new type.
- **A flood hop limit of 0 now means 0.** `flood.max`, `flood.max.advert` and
  `flood.max.unscoped` accept 0 to 64 as in firmware, so `flood.max.unscoped 0`
  stops all un-scoped floods from being forwarded. Before, 0 restored the
  default and there was no upper limit. `Router.SetMaxFloodHops`,
  `SetMaxUnscopedFloodHops` and `SetMaxAdvertFloodHops` follow suit: 0 is a
  limit and a negative value restores the default.

  *Migration:* a saved `0` for one of these keys now blocks those floods.
  Callers that passed 0 to a setter to get the default should pass -1.
- **`RepeaterNode.ExecuteCLI` runs under the router's receive lock**, so local
  console commands can't race packet handling or the telemetry push loop. It
  must not be called from an event handler, which already holds the lock.

- **`advert.interval` is in minutes and `flood.advert.interval` is range
  checked**, on the repeater and room server, as in firmware. `advert.interval`
  takes 0 or 60 to 240 minutes and stores half that, in the scheduler's
  2-minute units; `flood.advert.interval` takes 0 or 3 to 168 hours. Before,
  both took the raw stored byte, so `set advert.interval 120` advertised every
  240 minutes.

  *Migration:* a saved `advert.interval` restored with `LoadConfig` is now
  read as minutes. Saved values under 60 are refused and leave the default,
  and larger ones advertise half as often as before.
- **`password` is a saved setting.** On the repeater and room server it now
  fires `OnSettingChanged("password", …)` and can be restored with
  `LoadConfig`, so a remote password change survives a restart, as in
  firmware. It replies `password now: <password>` instead of `OK`, takes every
  word after the command rather than just the first, and like
  `guest.password` and `ro.password` keeps at most 15 bytes.

  *Migration:* an `OnSettingChanged` hook that saves every key now saves the
  admin password too.

- **The room client store is the ACL store.** `room.MemoryClientStore` is now
  an alias of `acl.MemoryStoreOf[ClientInfo, *ClientInfo]`, `room.ClientStore`
  of `acl.StoreOf[*ClientInfo]`, and `room.Option` of `acl.Option`.
  `room.ErrClientsFull` and `ErrClientNotFound` are the `acl` errors, so the
  full-store message is now `client store is full`.

  *Migration:* a custom `ClientStore` keeps compiling and should return the
  `room` errors as before. An `Option` written by hand as a
  `func(*MemoryClientStore)` has to use `room.WithPersistence` or
  `acl.WithPersistFilter` instead.

- **`room.NodeSender` has a `SendTextACK` method.** The room server ACKs
  posts itself now, so a custom sender has to implement it. `BaseNode`
  already does.

### Security

- **Repeaters now refuse replayed CLI commands and requests.** The repeater
  checked no sender timestamp on CLI text or on requests, so a captured admin
  command such as `reboot` could be replayed once it left the dedup table.
  CLI text now needs a timestamp no older than the last one, and an equal
  timestamp counts as a retry that is not run again. Requests need a newer
  timestamp than the last request. Both match firmware.
- **CLI replies sent back as commands are refused**, on repeaters and room
  servers. Node and admin share one ECDH secret, so a listener could swap a
  reply's hash bytes, or relabel another encrypted packet as a text message,
  and have the node run it. As in firmware v1.19, a text message that isn't
  UTF-8 followed by zero padding is now dropped before it is ACKed or
  delivered, in every role. Repeaters and room servers also drop text that
  matches one of their last 16 CLI replies.
- **Requests have their own replay counter**, `acl.Client.LastReqTimestamp`, so
  text and request timestamps no longer interfere. The room server now applies
  it too, accepting an equal timestamp as firmware's room server does.
- **A malformed TRACE packet no longer crashes the node.** A trace whose next
  hop hash was shorter than its flags' hash size sliced past the end of the
  payload and panicked, in every role. Such a trace is now dropped.

### Added

- **`region load` and `region def`** on the repeater and room server, as in
  firmware. `region load` reads an indented region tree, one region per line,
  until a blank line replaces the map with it. While it runs, every CLI line
  goes to the loader untouched. `region def` defines a chain of regions on one
  line. `RegionMap.StartLoad`, `cli.RegionLoadCommand` and
  `cli.Dispatcher.Capture` back them.
- **`advert.loc`** on the repeater and room server picks the location adverts
  carry: `none`, `share` (the live position from the new
  `RepeaterConfig.CurrentLocation` or `RoomConfig.CurrentLocation`, or 0,0
  without one, as on a board with no GPS) or `prefs` (the configured lat and
  lon, the default). `advert.SelfAdvertConfig` gains `Location` and
  `CurrentLocation`, and `room.Server.AdvertLocation` reports the policy.
- **`board`** replies with the new `RepeaterConfig.Model` or
  `room.ServerConfig.Model`, default `meshcore-go`. `get bridge.type`,
  `get pwrmgt.support` and `adc.multiplier` give firmware's replies for a board
  without those features (`cli.HardwareKeys`).
- `codec.ValidTxtMsgText` and `cli.EchoGuard`, the checks above, for roles
  built outside this module.
- **Repeater read-only password** (firmware v1.19 `ro.password`).
  `RepeaterConfig.ReadOnlyPassword` grants the read-only role at login. It is
  checked after the admin password and before the guest password. The
  repeater CLI gains `guest.password` and `ro.password` keys. `set ro.password`
  with no value clears it, through the new `cli.ConfigKey.AllowEmpty`.
- `acl.Client.Shared` and `acl.Authenticator.ReadOnlyPassword`.
- **`region default`** sets the region a node falls back to for scope, as in
  firmware since v1.15. With no argument it shows the current one, and
  `region default <null>` clears it. A name that doesn't exist is created,
  and the region always gets flood allowed. The change is saved right away.
  `RegionMap.DefaultRegion` and `SetDefaultRegion` expose it. It is stored in
  the `/regions2` header bytes that firmware uses, where Go wrote zeros
  before, so existing files load with no default.
  `RegionMap.TransportKeysFor` returns a region's keys.
- **Repeater telemetry subscriptions** (firmware v1.19). A read-only or admin
  client can send `REQ_TYPE_SUBSCRIBE` (0x08) with a push tag, a lifetime
  (capped at an hour) and a CayenneLPP list of minimum deltas. Each minute the
  repeater reads its `Telemetry` provider and pushes the reading to every
  subscriber with a watched value that moved further than its delta. The push
  goes direct when a path is known, otherwise flooded in the region the
  subscribe arrived in, or the `region default` region. `REQ_TYPE_UNSUBSCRIBE`
  (0x09) ends it, as does a new ACL entry for the client. Without a
  `Telemetry` provider a subscribe is refused with a zero timeout.
- `codec.ReqTypeSubscribe` and `ReqTypeUnsubscribe`, `telemetry.Changed` (the
  min-delta check), `event.RequestReceived.RegionID`, `Router.RequestRegion`,
  and `Router.WithReceiveLock`, which the push loop runs under so it doesn't
  race the packet handlers.

- **`crypto.VerifyAdvertPayload`** checks an advert's signature over its raw
  bytes, and `codec.AdvertPayload.RawAppData` keeps the app data as received,
  which `VerifyAdvert` now checks when set.

- **Shared CLI keys in `device/cli`**, the parts of firmware's CommonCLI both
  roles register: `RouterKeys`, `AdvertIntervalKeys`, `MultiAcksKey`,
  `PasswordKeys`, `IdentityKeys`, `RegionCommand` and `FormatClock`.
- **Generic ACL store**: `acl.StoreOf`, `MemoryStoreOf` and
  `NewMemoryStoreOf` hold any struct that embeds `acl.Client`, found through
  `acl.Entry` and the new `Client.ACLClient`. `acl.WithPersistFilter` picks
  which clients are saved; `acl.SavedByDefault` is firmware's rule.
- **`acl.ApplyPermissions`, `acl.SyncPeers` and `acl.RecordPath`**, the
  `setperm`, peer table and PATH handling both roles share.
- `room.Server.HandleContactPathUpdated`, which `RoomNode` wires up.
- `acl.LoginOK` and `acl.AccessList`, the login and GET_ACCESS_LIST responses
  both roles build. `cli.SplitReplyPrefix` handles the app's `NN|` reply
  prefix, and `codec.TruncateUTF8` and `codec.CString` replace the private
  copies each package kept.
- **`telemetry.Battery`**, an optional method for a `telemetry.Provider`.
  When the provider has it, `telemetry.Encode` puts the battery voltage first
  on the self channel, as firmware does in every telemetry reply and
  subscription push. Providers without a battery are unchanged.
- `router.Router.SendFloodReply`, which floods with the path hash size of the
  request being answered, and `ack.PendingACK.Timeout`, a per-entry timeout.
- `room.ClientInfo.PendingAck`, the hash of the pushed post awaiting an ACK.
- **Room server `ro.password`**, with `room.ServerConfig.ReadOnlyPassword`
  behind it. As in firmware's room server it is not used at login; it only
  has to differ from the admin and room passwords.
- **Repeater `GET_OWNER_INFO`** (request type 0x07). Any logged-in client
  can ask for it, and the reply is the firmware version, node name and
  `owner.info`, one per line. The repeater's login response now reports
  version level 2, which tells apps the request is supported.
- **Discover requests honor `since`.** A repeater answers a node discover
  request only if its last `region save` is at or after the request's
  `since` time, as in firmware. `RepeaterNode.DiscoveryModTime` reports that
  time for an `OnRegionsChanged` hook to save, and
  `RepeaterConfig.DiscoveryModTime` restores it.
- **`BaseNode.ImportAdvert` and `companion.Config.ImportAdvert`.** With it set,
  IMPORT_CONTACT works as in firmware: the advert is fed back in as if heard,
  so the auto-add rules, pushes and saved paths apply, and the app gets OK once
  the packet parses. Frames of 98 bytes or fewer get UNSUPPORTED.
  `Router.Loopback` and `dedupe.PacketDeduplicator.Forget` do the feeding.
- `event.LoginResponse.AdminByte` and `Legacy`, and
  `serial.EncodeLoginSuccessByte` and `EncodeLoginSuccessLegacy`, so
  LOGIN_SUCCESS carries the server's byte as is (a room sends 2 for a guest)
  and an old repeater's "OK" gets firmware's 8-byte frame.
- `ack.MaxUntimed`. A `PendingACK` with a negative `Timeout` never expires;
  the tracker keeps the newest 8, like firmware's expected-ACK table.
- **Request results with the real route and timeout.** `node.RequestResult`
  and the `CompanionNode` methods `SendLoginResult`, `SendStatusReqResult`,
  `SendTelemetryReqResult`, `SendBinaryReqResult`, `SendAnonReqResult` and
  `SendTraceResult` report the tag, whether the request flooded, and
  firmware's reply timeout for it. The matching `companion.Config` callbacks
  (`SendLoginResult` and so on, with `companion.RequestResult`) take
  precedence over the older ones, so SENT carries those values as in
  firmware. With only the older callbacks set, SENT keeps the fixed 12 s
  flood and 4 s direct timeouts.
- **CLI dispatcher additions for firmware's command forms.**
  `Dispatcher.ExecuteFrom` takes the sender timestamp, 0 for the local
  console. `Dispatcher.Handle` registers a command that gets a `cli.Call`
  with the rest of the line and that timestamp. New `ConfigKey` fields:
  - `Verbatim` keeps a value's spaces.
  - `Reply` replaces the "OK".
  - `Raw` drops the "> " prefix.
  - `SerialOnly` hides a key from remote CLI.

  A `cli.ReplyError` becomes the whole reply. Also new: `cli.OwnerInfoKey`,
  `ClockSync`, `SetTime`, `MaxNameLen` and `MaxOwnerInfoLen`.
- **`clock sync`, `clear stats` and `room.post`.** `clock sync` sets the clock
  through `OnSetClock` to one second past the command's timestamp, as in
  firmware. The repeater gains `clear stats`. On the room server, `room.post`
  stores a post from the room itself.
- **Companion radio keys in the CLI.** As firmware's companion does, the
  companion's CLI takes `set radio`, `af`, `dutycycle`, `tx`, `rxdelay`,
  `path.hash.mode` and `multi.acks`. They change the same settings as the
  serial commands, with firmware's replies. Keys for hardware the companion
  doesn't model, such as `cad` and `radio.rxgain`, stay unknown. A command
  also ends at an embedded NUL byte, as in firmware.
- `router.Router.SetRegionGatesForward`, which `RoomNode` turns off: as in
  firmware's room server, a room keeps its region map for scopes but forwards
  floods whatever the map says.

### Changed

- **`region put` allows flood** on the region it creates or moves and replies
  `OK - (flood allowed)`, as in firmware. Before, a new region denied flood.
- **Flooded replies use the default region's scope** when the request's scope
  can't be determined. It takes precedence over `router.Config.DefaultReplyScope`,
  which still applies when no default region is set.
- **Guest and read-only logins on a repeater are shared logins.** They are
  marked `acl.Client.Shared`, never change the role of a saved client, and
  never evict one. An admin who logs in with the guest password stays an admin,
  where before they were demoted. The login response reports the role the
  client actually has.
- **`acl.MemoryStore` evicts unsaved clients first.** When full, it evicts the
  least recently active guest or shared client. Only if there is none does a
  non-shared client evict the oldest non-admin, and a shared one gets
  `ErrClientsFull`. This matches firmware's `ClientACL::putClient`.
- **The repeater's admin, guest and read-only passwords must all differ.**
  `password`, `set guest.password` and `set ro.password` refuse a value that
  matches one of the other two. The room server applies the same rule to its
  admin and guest passwords, as firmware's shared CLI does.
- **`room.MemoryClientStore` evicts guests first**, then the least recently
  active non-admin, as firmware's shared `ClientACL::putClient` does on room
  servers.
- **A repeater request only uses up its timestamp when it gets a reply.** A
  refused or unknown request no longer advances the client's replay counter or
  activity time, matching firmware.
- **The `region default` scope also covers a node's own floods**, as
  firmware's `default_scope` does. Repeater and room server flood adverts go
  out in it. `Router.SendFloodScoped` and `SendFloodAsRelay`, and so ACKs,
  room post pushes and other originated floods, use it when no `SendScope` is
  set. `SendScope` is now an override, like the companion firmware's
  `send_scope`, rather than the only source of scope.
  `advert.SchedulerConfig.FloodScope` and `Router.DefaultRegionScope` expose
  the default scope. The router caches it, as firmware does, so code that
  edits a `RegionMap` directly calls `Router.RefreshDefaultScope` afterwards.
  The region CLI and `SetRegionMap` already do.
- **An un-scoped request through a wildcard that denies flood** now gets its
  reply in the default scope rather than un-scoped, as in firmware.
- **Version strings report firmware v1.19.0** (`cli.FirmwareVersion`,
  build date 3 Dec 2026). The version code stays 14.

- **`Packet.MarkDoNotRetransmit` no longer overwrites the header.** It sets a
  flag that `IsMarkedDoNotRetransmit` reports, so a marked packet keeps its
  type and route for code still handling it. A packet with firmware's `0xFF`
  header still counts as marked.
- **`RouterCounters.RecvFlood` and `RecvDirect` count every reception**,
  duplicates included, as firmware's `n_recv_flood` and `n_recv_direct` do.
- **A repeater starts with an empty region map**, as firmware's does, so the
  `region` CLI works without app setup and a flood scoped to an unknown region
  isn't relayed. An app with saved regions replaces it with `SetRegionMap`.

- **The room server's radio settings reach its router.** `radio`, `freq`,
  `bw`, `sf` and `cr` set `Router.SetRadio`, so airtime estimates and the
  `af` budget use them. Before, they were stored as text the router never saw.
  `get radio` prints the frequency with firmware's float formatting, like the
  repeater's.
- **The room server has firmware's relay defaults and keys**: `af` 1.0,
  `txdelay` 0.5 and `direct.txdelay` 0.2, set by `NewRoom` unless the router
  already has its own, and the `txdelay` and `direct.txdelay` keys.
- **A room server's name and location live in its advert app data.** `NewRoom`
  hands the server the same `AdvertAppData` its advert builder reads, so `get
  name` shows the configured name and `set name` changes the next advert.
- **Password clashes are refused with firmware's wording**, and the room
  server now checks against the read-only password too. `set guest.password`
  with no value clears it, as firmware's `set guest.password ` does.
- **Minus signs typed as U+2212** are accepted for `lat` and `lon` on the
  repeater as well as the room server.

- **The repeater saves read-only and read-write clients**, not just admins.
  Firmware's `ClientACL::save` skips only guests and shared logins. The room
  server still saves only admins, as firmware's does.
- **Clients loaded from persistence start with no activity**, as in firmware,
  so they are the first non-admins evicted until they are heard from again.
- **A client's route is saved with its ACL entry.** A PATH packet now updates
  the client's entry, which persists it and marks the client active, and a
  restored client's peer entry starts with that route. The room server's
  `HandlePath` no longer copies the route; `HandleContactPathUpdated` does, for
  every PATH rather than only those with an unknown payload.
- **A direct login to a repeater keeps the client's saved route.** Only a
  flooded login resets it, as in firmware. The room server now resets the
  saved route on a flooded login as well as the peer's.
- **`setperm` updates the peer table at once**, so a client it adds can send
  commands straight away and one it removes can't. On the room server it also
  clears `Shared`, as on the repeater.
- **A direct login to the room server is answered direct** along the client's
  stored path, as the repeater already did. Firmware's room floods only when
  it has no path. The lookup now happens in `BaseNode` for every anonymous
  request.
- **GET_ACCESS_LIST returns up to 23 entries** on both roles, where it stopped
  at 8. Firmware's loop can reach 25, but past 23 the reply no longer fits in a
  datagram and firmware sends nothing; Go stops at 23 instead.
- **The room's login response reports 0 in byte 6 for read-only clients.**
  Firmware sets 2 only for a client with no permissions.
- **Leading spaces before an `NN|` prefix are skipped** on the repeater and
  room server, as in firmware, so the prefix still comes back in the reply.
- **CLI replies are text messages on both roles.** A reply to a flooded
  command was sent inside a PATH return, which firmware clients ignore. It
  now goes direct along the client's stored path, or floods, as firmware's
  does.
- **Flooded replies use the requester's path hash size**, as firmware's
  `sendFloodReply` does, instead of this node's own `path.hash.mode`.
- **The room server ACKs posts the way firmware's does.** It no longer uses
  `BaseNode`'s auto-ACK: a post gets a 4-byte ACK, direct or flooded, never a
  PATH return. Guests, older timestamps and signed text get no ACK, and
  signed text is ignored altogether.
- **Room sync waits for each pushed post's ACK** before pushing that client
  anything else, instead of re-sending the post every round. The wait is
  firmware's: 12 s when flooded, otherwise 4 s plus 2 s per hop plus one. A
  login or a new post holds all pushes back for 2 s, a login or direct
  keep-alive drops the pending ACK, and any accepted request resets the push
  failure count.
- **A flooded keep-alive is ignored by the room server**, as in firmware. A
  direct one updates the sync point even when no path is known to answer it.
- **Telemetry and status requests are always answered**, as firmware always
  answers them. With no `Telemetry` provider the repeater and room server send
  empty telemetry, where before they sent nothing. A room server with a
  `Router` and no `Stats` uses a `DefaultStatsProvider`, which also counts
  posts when `PostCounter` is unset. A repeater unsubscribe is answered with
  or without a provider.
- **TRACE relaying follows firmware.** A relayed TRACE waits the direct relay
  delay instead of going out at once. Only a TRACE this node relays is
  deduplicated, so one that ends here reaches the app each time it arrives.
  The dedup hash covers `path_len` as two bytes, as firmware's `uint16_t` does.
- **A relayed direct ACK is a fresh packet**, as firmware's `createAck` makes
  it: plain DIRECT, with no transport codes. Before, Go kept the incoming
  header and codes.
- **Send priorities depend on the packet type.** Floods go out at 2 for PATH,
  3 for ADVERT and 1 for the rest, and direct sends at 1 for PATH and 0 for
  the rest, as firmware's `sendFlood` and `sendDirect` do. Before, every flood
  sender used a fixed priority, so adverts could crowd out data.
- **`codec.ParsePathContent` masks the extra type to its low 4 bits**, as
  firmware does; the upper bits are reserved.
- **The companion matches firmware's chat behavior:**
  - A message sent without an `OnTimeout` callback is confirmed whenever its
    ACK arrives, rather than dropped after `ACKTimeout`.
  - Plain and signed DMs set the sender's `LastMod`, and signed ones (room
    posts) raise `SyncSince`, so a room login asks only for newer posts.
  - An auto-added contact is pushed as ADVERT. NEW_ADVERT is only for nodes
    that weren't stored.
  - GET_CONTACTS leaves out transient contacts and counts only the rest.
    END_OF_CONTACTS carries the newest lastmod among the contacts sent, and
    the since filter also applies when the app sends none (since 0).
  - The offline queue evicts channel datagrams like channel text when full.
  - The answer to a path discovery no longer replaces the contact's path or
    pushes PATH_UPDATED.
  - No keep-alives are sent, and a login only counts as a connection when
    the server asks for keep-alives, as firmware v1.19 does.
    `CompanionConfig.KeepAliveInterval` is deprecated and ignored.
  - `CompanionNode.Run` no longer floods an advert at startup.
  - With `SendStatusResult` set, a status request's SENT carries the request
    tag rather than the recipient's pubkey prefix, and a trace's SENT carries
    firmware's direct timeout for the path.
- **The repeater and room server CLI reply as firmware does:**
  - `get` replies start with "> ", except `get acl` and `bootloader.ver`.
  - A `set` on an unknown key, or one with no value, replies
    `unknown config: <rest of line>`.
  - Error replies use firmware's wording, such as `Error, max 64`,
    `ERROR: af must be 0-9` and `Error, bad chars`.
  - Success replies follow firmware too: `OK - repeat is now ON`, `OK - 50.0%`
    for `dutycycle`, `OK - Advert sent`, `OK - Discover sent` and
    `(OK - stats reset)`.
  - A `set` value is the rest of the line. Names, passwords and `owner.info`
    keep their spaces, and `set guest.password ` with a trailing space
    clears it.
  - Names keep at most 31 bytes, `owner.info` 119 and posts 150. A `|` in
    `owner.info` is stored as a newline.
  - `public.key` is uppercase hex. `clock` doesn't zero-pad the day and month.
  - `neighbors` lists `<id>:<secs ago>:<snr x4>` lines, or `-none-`.
    `neighbor.remove` replies OK even when nothing matched.
  - `time` refuses to move the clock backward.
  - `repeat` turns forwarding on for any value but `off`, and
    `allow.read.only` turns read-only logins off for any value but `on`.
  - `get acl` and the `stats-*` commands work only from the local console.
  - The repeater runs CLI sent as plain text by an admin, and ACKs it.

  `set radio` still replies `OK` rather than `OK - reboot to apply`, because
  the change takes effect immediately.
- **Battery voltage rounds as in firmware.** Firmware converts millivolts to
  volts as a float before CayenneLPP truncates to 0.01 V, so some readings come
  out 0.01 V low: 4200 mV is reported as 4.19 V. `telemetry.AppendVoltage` now
  does the same.
- **A PATH reply too long for firmware is not sent.** When the path plus the
  reply exceed firmware's 166-byte `MAX_COMBINED_PATH`, `SendReply` returns an
  error and sends nothing, as firmware's `createPathReturn` does.

### Deprecated

- **`node.CompanionConfig.KeepAliveInterval`.** The companion sends no
  keep-alives, as in firmware v1.19, so it is ignored.
- **`cli.SetClock`.** Use `cli.SetTime`, which refuses to move the clock
  backward and replies as firmware does.
- **`router.Config.DefaultReplyScope`.** It stood in for firmware's
  `default_scope` before `region default` was ported. Set a default region
  instead. It still applies when no default region is set, and will be
  removed, along with the `SendScope` fallback for replies.
- **`RoomNode.SetSendScope` and `ClearSendScope`.** Firmware's room server has
  no send scope override; use `region default`. They still work until removed.
- **`room.ServerConfig.RadioFreq`, `RadioBW`, `RadioSF` and `RadioCR`.** Set the
  radio on the router. `NewServer` applies them to it when all four parse.

### Fixed

- `set af nan` and `set dutycycle nan` are refused, as in firmware v1.19. NaN
  passed the range checks and switched off the airtime budget.
- The repeater's `set txdelay nan` and `set direct.txdelay nan` are refused.
  NaN passed the range check, and the next relay panicked.
- **Overheard direct packets are no longer dropped later.** The router
  deduplicated every packet before checking whether it was the next hop, and
  the dedup hash ignores the path. A node that heard the first hop of a direct
  route then dropped the relay meant for it as a duplicate. As in firmware, a
  direct packet with a path is now only recorded once this node relays it.
- **Packets for this node aren't re-flooded.** Once a node decrypts a flooded
  message, request, response, path or anonymous request, the flood stops there.
- **Advert signatures are checked over the bytes as received**, at most 32 of
  them, as firmware does. Re-encoding the parsed fields failed validly signed
  adverts with Latin-1 or NUL bytes in the name, and a repeater then refused
  to relay them. A signed advert whose app data won't parse is relayed too.
- **The router relays only what firmware relays.** It no longer floods
  RAW_CUSTOM, CONTROL, TRACE, unknown payload types, or the ACK inside a
  flooded multipart, and it drops packets shorter than firmware's per-type
  minimums. Discovery CONTROL is accepted only zero-hop direct.
- **A relayed flood's path can't overflow.** The router refused to add its hash
  only at the hop limits, so a path with 2- or 3-byte hashes could pass 64
  bytes, and a 64th 1-byte hop wrapped the hop count to 0.
- The companion's `get radio` prints the bandwidth as firmware does (`250`,
  not `250.0`).
- The companion cuts received message text to fit a 176-byte frame, as
  firmware does. A longer message, such as a full-length remote CLI reply,
  failed to encode, closed the app connection and was lost.
- The companion's `get tx` prints a negative power as `> -5`, not `> 251`.

## [0.2.0] - 2026-12-13

### Changed (breaking)

- **Room servers no longer forward packets by default.** Firmware's room server
  ships with forwarding off and, since v1.18, refuses `set repeat on`.
  `node.NewRoom` now builds its router with forwarding off.
  `RoomConfig.ForwardPackets` still turns it on, but is deprecated. A router
  passed in through `RoomConfig.Router` keeps its own setting, as before.

  *Migration:* to keep a room server relaying, set
  `RoomConfig.ForwardPackets` to true, or better, run a repeater alongside it.

- **Removed APIs left over from the room server's legacy dispatch path.**
  - `Router.SendFloodReply` and `Router.SendFloodPathReply` are gone. Resolve
    the scope with `Router.ResolveReplyScope` and send with
    `SendFloodWithKey` / `SendFloodPathWithKey` (or their `Delayed` forms), as
    `BaseNode.SendReply` does.
  - `room.ServerConfig.PrivateKey` is gone. Only the removed packet-based login
    read it. `BaseNode` decrypts logins before the room server sees them.

  *Migration:* drop `PrivateKey` from a `room.ServerConfig` literal.
  `node.RoomConfig.PrivateKey` is unchanged.

- **Group channels are identified by their key, not their 1-byte hash.**
  `BaseNode.SendChannelText`, `BaseNode.SendChannelData`, and the
  `CompanionNode.SendChannelText` wrapper now take the channel key (`[]byte`)
  instead of the channel hash (`uint8`). `RemoveChannel` now takes the key as
  well. `AddChannel(key []byte) uint8` is unchanged.

  *Why:* a channel hash is only the first byte of `SHA256(key)`, so two channels
  can collide on it. Identifying a channel by hash left sends ambiguous under a
  collision (no way to know which key to encrypt with).

  *Migration:* pass the channel key wherever you previously passed the hash. The
  hash is derived internally. Sends no longer require the channel to be
  registered first, so `SendChannelText`/`SendChannelData` no longer return an
  "unknown channel" error.

- **Room telemetry uses a shared, encoder-based provider.** The room's
  `room.TelemetryProvider` interface (`GetTelemetry(permMask uint8) []byte`) was
  removed in favor of `telemetry.Provider`
  (`QuerySensors(permissions uint8, enc cayennelpp.Encoder)`) from the new
  `device/telemetry` package. `ServerConfig.Telemetry` now takes a
  `telemetry.Provider`.

  *Migration:* implement `QuerySensors` and populate the passed CayenneLPP encoder
  instead of returning pre-encoded bytes. Encoding uses
  `github.com/TheThingsNetwork/go-cayenne-lib`. The permission mask semantics are
  unchanged (guests get base telemetry only).

- **The MQTT transport defaults to the EastMesh firmware's bridge format.**
  `mqtt.Config` gained `Framing` and `Secret`. The zero value, `FramingBridge`,
  wraps each packet in a magic + Fletcher-16 frame XORed with `Secret` and
  defaults the topic to `meshcore/bridge/packets`, matching the MQTT bridge in
  [xJARiD/MeshCore-EastMesh](https://github.com/xJARiD/MeshCore-EastMesh).

  *Why:* the [vrybdpkt/MeshCore](https://github.com/vrybdpkt/MeshCore) fork the
  transport was aligned with has had no commits since February 2026. EastMesh
  is actively maintained by the Eastern Australia mesh network.

  *Migration:* to keep talking to vrybdpkt repeaters, set
  `Framing: mqtt.FramingRaw`. That restores bare-packet payloads and the
  `meshcore/bridge` default topic. The two formats can't share a topic: each
  side drops the other's messages.

### Added

- **A chat layer on `CompanionNode`**, following firmware's `BaseChatMesh`:
  - `SendMessage` sends a DM with the caller's timestamp and attempt count and
    returns the expected ACK hash and an airtime-based timeout, so app retries
    aren't seen as new messages.
  - `SendChannelMessage` sends channel text as `"<name>: <text>"`, trimmed to
    fit. `BaseNode`'s channel sends still send text unchanged, for bridges.
  - `SetAutoAddPolicy` applies the app's manual-add, per-type and max-hops
    settings. A new node that isn't stored is still reported, with
    `AdvertReceived.Stored` false, and a full store emits `event.ContactsFull`.
  - `event.ContactPathUpdated` fires when a PATH changes a contact's route.
  - Contacts' telemetry requests are answered under `SetTelemetryPolicy`.
  - `SendPathDiscoveryReq`, answered through `event.PathDiscoveryResponse`.
  - `BaseNode.SendControlData`, `SendRawData`, `Sign` and `ShareAdvert`.

- **The companion server uses the chat layer** through new optional `Config`
  callbacks, keeping the old ones as fallbacks: `SendMessage`,
  `SendChannelMessage`, `ApplySettings`, `SendChannelData` and
  `SendChannelDataPath`, `HasConnection`, `Logout`, `SendControlData`,
  `SendPathDiscovery`, `Sign`, `SendRawData`, `SendRawPacket`, `ContactAdvert`,
  `ShareContact` and `AdvertImported`. With them it now handles
  `SET_PATH_HASH_MODE`, `GET_ADVERT_PATH`, `SEND_CHANNEL_DATA` (flood or along
  a path), `SEND_PATH_DISCOVERY_REQ`, `SEND_CONTROL_DATA`, the sign commands,
  `SEND_RAW_DATA`, `SEND_RAW_PACKET`, and `SHARE_CONTACT` and `EXPORT_CONTACT`
  for saved contacts. Only the three hardware commands remain unsupported.

- **Per-send flood scope.** `BaseNode.SendGroupText` and `SendGroupData` take
  `GroupSendOptions` (scope, relay origin, timestamp, or a direct path),
  `SendText` takes `WithScope`, and `Router.SendFloodAsRelayWithKey` is new. A
  nil scope keeps using the router's.

- **Airtime budget and channel sensing.** `Router.SetAirtimeFactor` holds sends
  to a duty cycle of 1/(1+af) over an hour, as firmware does. A transport that
  implements the new `transport.ChannelSensor` holds sends while its channel is
  busy, for up to 4 seconds. The router alone has no limit.

- **`device/nodedir`**, a directory of every node heard advertising, with lookup
  by key or name and each node's signed advert for sharing. A replayed advert
  can't roll a node back. Nodes not heard in 90 days (`Config.MaxAge`) are
  pruned, oldest first, while there are more than `Config.PruneAbove`. It comes
  with an in-memory store, and `device/store/sqlite` implements it too.

- **`device/observer`**, the observer MQTT publisher, moved here from
  meshcore-room-server so other apps can share it.

- **CLI:** the repeater gains `radio`, `freq`, `af` and `dutycycle`. The room
  server gains `af`, `dutycycle`, `advert` and `advert.zerohop`.
  `router.RadioParams` gains `FrequencyMHz`.

- **`LOG_RX_DATA` for companion apps.** `companion.Server.MonitorPacket` plugs
  into `Router.SetPacketMonitor` and sends each received packet to connected
  apps, as firmware does. `examples/companion` turns it on.

- **SQLite storage for companion nodes.** `device/store/sqlite` saves contacts,
  channels and settings to one database, committing each change as it happens.
  `companion.Config.Persistence` restores channels and settings at startup, and
  `examples/companion` uses this through its new `-db` flag.

- **Self adverts on request.** `CMD_SEND_SELF_ADVERT` now sends an advert
  through the new `Config.SendSelfAdvert` callback, zero-hop or, with byte 1
  set to 1, flooded in the default scope, as firmware does. It carries the
  current name, and the location when the app turned on location sharing
  (byte 3 of `CMD_SET_OTHER_PARAMS`, now reported back in `SELF_INFO`). The
  new `CompanionNode.SendSelfAdvert` fits the callback. Without the callback
  the command now returns `ERR_CODE_UNSUPPORTED_CMD` instead of an OK that sent
  nothing.

- **The app can set the node's location.** `CMD_SET_ADVERT_LATLON` now updates
  the coordinates `SELF_INFO` reports, and rejects ones outside ±90° / ±180°
  with `ERR_CODE_ILLEGAL_ARG`, as firmware does. Before, it replied OK and
  dropped them.

- **Flood scope from the app.** The companion server now handles
  `CMD_SET_FLOOD_SCOPE_KEY`, `CMD_SET_DEFAULT_FLOOD_SCOPE` and
  `CMD_GET_DEFAULT_FLOOD_SCOPE` like firmware. The app's flood traffic goes
  unscoped if the app asked for that, else to the override key, else to the
  default scope. The new `Config.SetFloodScope` callback receives that scope
  whenever it changes; `CompanionNode.SetSendScope` fits it. Before, both
  setters replied OK and did nothing, and the getter always reported no scope.

- **Login failures reach the app.** When a server with a pending login answers
  with anything but success, the companion node emits the new
  `event.LoginFailed`, and the companion server pushes `PUSH_CODE_LOGIN_FAIL`,
  as firmware does. A legacy server's plain `"OK"` reply is accepted as
  success. Firmware servers send nothing for a wrong password, so this fires on
  unexpected replies rather than on bad passwords.

- **Companion CLI** (firmware v1.18). The companion server answers
  `CMD_RUN_CLI_COMMAND` with `RESP_CODE_CLI_REPLY`. It supports `get/set name`,
  `board`, `ver`, `get/set tz.offset`, and the read-only `get radio`, `get freq`
  and `get tx`, with firmware's reply strings and the optional `NN|` prefix.
  Hardware commands such as `reboot` and radio setters reply `Unknown command`.
  A `TXT_TYPE_CLI_COMMAND` from a contact with the new `contact.FlagRemoteCLI`
  runs the same CLI and is answered over the mesh. From other contacts it still
  goes to the app. Also adds `cli.Ftoa` (firmware's float formatting),
  `codec.IsValidAdvertName`, and the contact telemetry permission flags.

- **Room server `repeat` key.** `get repeat` and `set repeat off` work, and
  `set repeat on` replies `ERR - repeat now deprecated`, as in firmware v1.18.
  The `RoomConfig.ForwardPackets` option still controls forwarding at startup.

- **Anonymous requests from the app.** `CompanionNode.SendAnonReq` sends an
  ANON_REQ with a caller-supplied body to any node. A target that isn't a
  contact is first added as a transient contact with a zero-hop path, as
  firmware does, so the reply can be decrypted. The reply arrives as
  `event.BinaryResponse`. The companion server handles `CMD_SEND_ANON_REQ`
  through the new `Config.SendAnonReq`.

- **Binary requests and unhandled responses.** `CompanionNode.SendBinaryReq`
  sends a request with a caller-supplied body and reports the reply as
  `event.BinaryResponse`. A response that matches no pending request, such as
  sensor push telemetry, is now reported as `event.UnhandledResponse` instead of
  being dropped. The companion server handles `CMD_SEND_BINARY_REQ` through the
  new `Config.SendBinaryReq` and pushes both events as
  `PUSH_CODE_BINARY_RESPONSE`, as firmware v1.18 does.

- **`TXT_TYPE_CLI_COMMAND` (3)**, the explicit CLI command text type from
  firmware v1.18, as `codec.TxtTypeCLICommand` and `serial.TxtTypeCLICommand`.
  Repeaters and room servers run it as an admin CLI command, exactly like type 1,
  and reply with type 1. Newer apps send it, and previously got no answer. The
  companion server accepts it from the app and sends it without ACK tracking.

- Firmware-format `ver`/`version` CLI reply: `cli.FirmwareVersion` (the targeted
  firmware version, e.g. `v1.16.0`) plus `cli.FormatVersion` build the
  `"<version> (Build: <date>)"` string the phone apps parse to gate editing. Both
  the room and repeater now accept `version` as an alias for `ver` and expose a
  `FirmwareBuildDate` config field for the caller to supply the build date. Set
  `Version` to override the whole reply verbatim. Previously `ver` returned the
  bare string `meshcore-go`.
- Shared `device/telemetry` package: the `Provider` interface, `TELEM_PERM_*` mask
  bits, `ChannelSelf`, and `Mask`/`Encode` helpers. The repeater
  (`RepeaterConfig.Telemetry`) and room both answer `GET_TELEMETRY` through it.
- Repeater ANON_REQ handlers for regions, owner-info, and clock
  (direct-routed only, rate-limited to 4 per 3 minutes).
- Shared CLI dispatcher (`device/cli`) mounted by the room and repeater, covering
  the firmware `CommonCLI` config/admin subset: get/set keys, `get acl`, `setperm`,
  `clock`, `time`/`reboot` (via opt-in `OnSetClock`/`OnReboot` callbacks), `region`,
  `stats-*`, flood caps, and `owner.info`; plus repeater-only `advert`,
  `neighbors`, `neighbor.remove`, `discover.neighbors`, `advert.interval`,
  `flood.advert.interval`, `multi.acks`, and room-only `password`.
- Opt-in persistence: `RepeaterConfig.ACLPersistence` and the room's
  `MemoryClientStore.WithPersistence` (both reuse `acl.FileStore`; admins survive a
  restart, transient state does not), plus `contact.FileContactStore`.
- Repeater control plane: ACL-based admin/guest login, `GET_STATUS`,
  `GET_ACCESS_LIST`, `GET_NEIGHBOURS`, a directly-heard neighbor table, and node
  discovery.
- Companion client features: channel messaging, client login + keep-alive,
  telemetry requests, path reset/discovery, and TRACE.
- `event.GroupDataReceived` now carries a `DataType` field (the firmware GRP_DATA
  `data_type`), so consumers can dispatch on the payload format.
- Programmatic access to CLI config keys. `cli.Dispatcher` gained `Set`, `Load`
  (applies without firing the AfterSet/persist hook), and `Get`; `RepeaterNode`
  and the room `Server` expose `SetConfig`/`LoadConfig`/`GetConfig`. `LoadConfig`
  lets an app restore settings from its own store at startup without writing them
  straight back. Unknown or read-only keys return `cli.ErrUnknownKey`.
- `codec.EncodeBridgeFrame` / `codec.DecodeBridgeFrame`, the datagram framing the
  firmware's ESP-NOW bridge and the EastMesh MQTT bridge share.

### Changed

- **Repeaters default to firmware's airtime factor of 1.0**, a 50% duty cycle,
  so a busy repeater can now defer sends. `set af 0` lifts the limit. The
  companion server also starts at af 1.0, and `SET_TUNING_PARAMS` now reaches
  the node through `ApplySettings`.

- **Repeater and room server adverts are sent as firmware sends them.** At boot
  both send a zero-hop advert after 16 seconds instead of flooding at once, and
  the CLI advert commands wait 1.5 seconds so their reply goes out first.

- **`setperm` follows firmware** in both roles: the guest role deletes a client
  by key prefix, and any other role needs the full key. The room server's
  `get radio` returns `freq,bw,sf,cr`, and `ServerConfig.RadioModel` is no
  longer reported.

- **The packet monitor sees MULTIPART receptions** as heard, not the ACK
  rebuilt from them.

- **Repeaters keep peers only for their ACL clients**, as firmware does. Adverts
  no longer enter the repeater's contact table, so on a busy mesh they can't
  evict a logged-in admin and stop its commands decrypting. Admins restored
  from `ACLPersistence` can send commands without logging in again. Every
  verified advert is still emitted as `AdvertReceived`, now with a nil
  `Contact`. `RepeaterConfig.Contacts` is deprecated and ignored.

- **Room servers keep their contact store holding only logged-in clients.**
  Adverts no longer enter `RoomConfig.Contacts`, which fixes the same eviction
  for room clients, whose posts and pushed sync both depend on it. The store
  is still the caller's, so it stays persisted, but the room server removes
  anything that isn't a current client, including contacts an app loaded from
  its own database. Size it for at least `Room.Clients`' capacity.

- **Contact routes are learned only from PATH packets**, as in firmware. Adverts
  and other flooded packets no longer set or replace a contact's direct path.

- **Firmware v1.18.0 is now the target.** The companion server reports
  `FIRMWARE_VER_CODE` 14 (was 13), which tells apps `CMD_RUN_CLI_COMMAND`
  exists. `cli.FirmwareVersion`, the `ver` reply for the repeater and room
  server and the companion's default version string, is `v1.18.0` (was
  `v1.16.0`). The companion's default build date comes from the new
  `cli.FirmwareBuildDate`. Apps use these values to decide which settings to
  offer, so they may now show 1.17 and 1.18 options. Ones we don't support
  reply as unknown keys. Set `Identity.FirmwareVersion` or the roles' `Version`
  to report something else.

- `acl.DefaultMaxClients` and `room.DefaultMaxClients` go from 20 to 32,
  matching firmware v1.18's `MAX_CLIENTS`.

- Repeaters no longer answer node discovery when forwarding is off, or when both
  advert intervals are 0. Firmware v1.18 treats the latter as a node that
  doesn't want to be found.

- **Transport code 0 is treated as un-scoped**, as in firmware v1.18. Such a
  TRANSPORT_FLOOD follows the wildcard region instead of being dropped as an
  unknown scope, counts against `MaxUnscopedFloodHops`, gets an un-scoped reply,
  and skips `ValidateTransportCode` (which also stops the validator from dropping
  the zero-hop `{0, 0}` contact share). Firmware still forwards code 0 when the
  wildcard denies flooding and doesn't cap it with `flood.max.unscoped`. We
  apply both limits, so code 0 can't be used to get un-scoped traffic past a
  repeater configured to block it.

- Repeaters default to `loop.detect minimal`, as in firmware v1.18. Firmware
  applies this to new installs only. Here it applies to any repeater that has no
  persisted `loop.detect`, since only changed settings are persisted. To keep the
  old behavior, load `loop.detect off` with `LoadConfig`.

### Fixed

- **Router settings are safe to change while routing.** The repeater CLI
  changed them with no synchronization. Each packet now reads one snapshot.
  The same goes for `ExtraAckTransmits`.

- **DM ACKs are matched.** `SendText` expected an ACK hash keyed by the
  recipient's key instead of ours, so `WithOnACK` never fired and companion
  apps never got `SEND_CONFIRMED`.

- **Room server posts show the right author** in companion apps. Signed
  messages now carry the 4-byte author prefix before the text, and the offline
  queue is capped at firmware's 16 messages.

- **A transient contact survives an advert that can't be stored.** It was
  removed before the add, so a full store lost the route replies use.

- **Small companion replies match firmware**: `EXPORT_PRIVATE_KEY`,
  `GET_ALLOWED_REPEAT_FREQ`, `CONTACTS_START`'s count, `SET_ADVERT_NAME`'s
  31-byte limit, `SET_CUSTOM_VAR`, and battery voltage in self telemetry.

- **Room server admins are persisted when they log in.** Login set the
  client's permissions after `AddClient` and never called `UpdateClient`, so
  `MemoryClientStore` never saw an admin to save.

- **`UpdateClient` no longer zeroes the path when passed a stored client**, in
  both `acl.MemoryStore` and `room.MemoryClientStore`. The repeater's
  `setperm` command hit this.

- **Contacts with an all-zero public key are rejected.** That key is a
  small-order point, so its ECDH shared secret is all zeros, and an advert for
  it can be forged without a private key. `AddContact` returns the new
  `contact.ErrInvalidContact`, `ProcessAdvert` rejects such adverts before
  touching the store, persisted records with it are skipped on load, and the
  companion answers `CMD_ADD_UPDATE_CONTACT` with `ERR_CODE_ILLEGAL_ARG`.
  Ported from firmware `dev` (`060fd219`), which skips empty contact slots.

- **Duplicate packet counts in repeater and room server stats saturate at
  65535** instead of wrapping, as on firmware `dev` (`26e43890`).

- **Companions answer flooded PATH packets with a reciprocal PATH**, so the
  sender also learns a direct route. The reply to our own path discovery is
  excluded, as in firmware. If a peer with a known route keeps flooding ACKs or
  responses, the PATH is sent again after 3 seconds.

- **Zero-hop floods now get a PATH return.** They were treated as if they had no
  flood path, so direct neighbors never learned a route to each other.
  `ReplyContext.HasFloodPath` is now true for any flooded packet, and `FloodPath`
  is empty rather than nil when there were no hops.

- **Companion apps now get real routing data for received messages.** Messages
  report the packet's `path_len` and SNR instead of always `0xFF` and 0, and
  channel messages carry the sender's timestamp through the new
  `GroupTextReceived.SenderTimestamp`.

- **`CMD_ADD_UPDATE_CONTACT` keeps multi-byte paths.** `ParseContact` read the
  packed path length as a byte count.

- **Persisted contacts now match the contact table.** Evicted contacts are
  deleted from the `ContactPersistence` backend instead of returning on restart,
  and paths learned from PATH packets are saved.

- **`ContactManager.UpdateContact` no longer zeroes the path when passed a stored
  contact.** Updating an existing contact with `CMD_ADD_UPDATE_CONTACT` hit this.

- **`FileContactStore.Flush` is safe to call concurrently.** Overlapping writes
  could fail or leave an older snapshot on disk.

- **Changing a router's send scope raced with sends.** `SetSendScope` and
  `ClearSendScope` wrote the scope while senders read it unlocked. Both now
  hold the router's lock, so a companion app can change scope safely.

- **Relays went out instantly.** Firmware's repeater waits a random 0 to
  5 × airtime × factor before relaying, so neighbors relaying the same packet
  don't transmit over each other. The router now does too, which matters once a
  transport bridges to RF.
  - Floods use `TxDelayFactor` (firmware `txdelay`). Direct packets use
    `DirectTxDelayFactor` (`direct.txdelay`).
  - Forwarded direct ACKs send their `ExtraAckTransmits` multipart copies
    first, 300ms apart. A relayed multipart ACK waits for the copies still
    coming.
  - Repeater discovery responses wait 4× the flood delay.
  - `NewRepeater` sets firmware's 0.5 / 0.3 factors, and the repeater CLI gains
    `txdelay` and `direct.txdelay` (0 to 2).
  - Airtime comes from `router.RadioParams.Airtime`, a port of RadioLib's
    time-on-air formula. Set `RepeaterConfig.Radio` (or `router.Config.Radio`)
    to the mesh's radio, which defaults to firmware's 869.618,62.5,8,5.
  - Other roles keep a zero delay factor and relay as before.

- **`set name` accepted characters firmware rejects.** The repeater and room
  server now refuse names containing `[ ] \ : , ? *` with `Error: bad chars`,
  as firmware's CommonCLI does (`cli.ErrBadNameChars`). A name like that,
  persisted before this change, fails `LoadConfig` and keeps the configured
  default.

- **A crafted packet could crash any node.** Decryption panicked when the
  ciphertext wasn't a whole number of AES blocks. A sender can produce a valid MAC
  for any length on an anonymous request (they pick the ephemeral key) or on a
  public channel, so one packet was enough. Such ciphertext is now rejected with
  `crypto.ErrUnalignedCiphertext`, matching firmware v1.18.

- **Remote companion CLI replies could share their command's timestamp.** The
  new `CompanionNode.SendCLIReply` stamps the reply with `cli.ReplyTimestamp`
  and holds it for `cli.ReplyDelay` in the router's send queue. The companion
  server uses it through the new optional `Config.SendCLIReply`. Without that
  callback it falls back to `SendDM` as before.

- **CLI replies could share their command's timestamp.** The repeater and room
  server now stamp CLI replies with the unique clock and bump the timestamp by
  one when it equals the command's, as firmware does, so the apps' CLI view
  keeps command and reply apart. The rule is `cli.ReplyTimestamp`.

- **Signed messages were ACKed with a bare ACK.** A companion ACKing a room
  post now does what firmware does, as it already did for plain messages: it
  piggybacks the ACK on a path return when the post arrived by flood, and sends
  the multi-ack copies otherwise.

- **Path returns carried the path backwards.** A path return tells the
  requester its route to us, which is the flood path exactly as received:
  relays append their hash, and a direct route is consumed from the front.
  Firmware's `createPathReturn` sends it unchanged. We reversed it, so with two
  or more hops the requester stored a route whose first hop wasn't its neighbor.
  On an MQTT bridge every repeater hears every packet, which hid this. Over RF,
  direct routing back to us failed. `event.ReplyContext.FloodPath` now holds the
  path as received. Code that read it as the reversed path should call
  `codec.ReverseFloodPath` on the original packet instead. Our own stored route
  back to a flood sender is still the reverse, which is correct.

- **Stored paths with a different hash size were sent mislabeled.**
  `Router.SendDirect` encoded every path with this router's own
  `PathHashMode`. A path learned from a peer using 2- or 3-byte hashes went out
  with the wrong hop count and hash size (2 hops of 2 bytes became 4 hops of
  1 byte), so relays misrouted it. The new `Router.SendDirectPath` takes the
  path's encoded `path_len` byte and keeps its encoding, as firmware's
  `sendDirect` does. Replies, ACKs (multipart copies included), contact sends,
  DMs and companion requests all use it now. `SendDirect` is unchanged for raw
  paths that carry no encoding.

- **Regular contacts could take the anonymous contact slots.** Firmware keeps
  its `MAX_ANON_CONTACTS` slots reserved, so regular contacts only ever get
  `MAX_CONTACTS`. Ours let regular contacts grow into them. A repeater, which
  adds every advert it hears, could fill every slot on a busy mesh, after which
  a client login got no contact entry and its requests couldn't be decrypted.
  Regular contacts are now capped at `MaxContacts`.

- **An advert from an anonymous contact promoted it in place.** It is now
  replaced by a real contact allocated from the regular pool, as firmware does,
  keeping the anonymous entry's learned path (firmware drops it, but our
  repeaters and room servers route replies to logged-in clients through it). If
  the advert isn't auto-added, the anonymous entry is left alone instead of
  being promoted.

- **Anonymous requests got the wrong reply route.** The repeater now picks
  the route the way firmware's `chooseReplyRoute` does:
  - a flood request gets a path return
  - otherwise the reply goes direct along the path the request supplied, and
    a supplied path of zero hops now means zero-hop direct (it used to flood)
  - otherwise it goes along the stored path of a client on the access list,
    so a direct re-login is answered direct instead of flooded
  - otherwise it floods

  `BaseNode` also resolves the reply scope for anonymous requests, which it
  did only for addressed ones, so a flooded login reply is no longer sent
  unscoped.

- **Replies to zero-hop neighbors were flooded.** `ReplyContext.HasDirectPath`
  required path bytes, so a known zero-hop path (`DirectPathLen` 0) counted as
  no path. It now follows the field's documented contract, where only `0xFF`
  means unknown. Room keep-alives from zero-hop clients are now answered, as in
  firmware. Code that builds a `ReplyContext` by hand must set `DirectPathLen`
  to `contact.PathUnknown` for "no path". `BaseNode` already does.

- **Replies and ACKs went out with no delay.** Firmware holds them briefly so
  the requester's radio has switched back to receive, which matters whenever a
  transport bridges to RF. We now use the same delays:
  - Responses to requests and logins: 300ms (`router.ServerResponseDelay`).
    This is the default for anything sent with `BaseNode.SendReply`.
  - Repeater and remote companion CLI replies: 600ms (`cli.ReplyDelay`). The
    room server uses 300ms for CLI replies, as firmware does.
  - Text message ACKs: 200ms (`router.TxtAckDelay`), including an ACK carried
    in a path return. With multi-acks on, the multipart copies now go first,
    300ms apart (`router.MultiAckSpacing`), then the ACK, matching firmware's
    order. We used to send the ACK first.
  - `SendACK` and `SendACKPayload`, which answer requests such as a room
    keep-alive: 300ms.

  `event.ReplyContext.Delay` overrides the reply delay. The router gained
  `SendDirectDelayed`, `SendFloodScopedDelayed`, `SendFloodWithKeyDelayed` and
  `SendFloodPathWithKeyDelayed`. Delays only apply while the router is started.

- **A rejected login stayed pending.** Any response from a server with a pending
  login is now taken as the login reply and clears it, as in firmware. Before,
  only a successful login cleared it, so the rejection was dropped and later
  responses from that server were checked against the stale login.

- **Channel messages could be attributed to the wrong channel.** Group events
  carried only the 1-byte channel hash, which two channels share about 1 time in
  256. `event.GroupTextReceived` and `event.GroupDataReceived` now also carry
  `ChannelKey`, a copy of the key that decrypted the message. The companion
  server uses it to pick the channel slot, so a message on one channel no longer
  shows up under another channel with the same hash. Code that maps channels by
  `ChannelHash` should switch to `ChannelKey`.

- **Back-to-back CLI commands lost their replies.** `CompanionNode.SendText`
  stamped CLI messages with the plain clock, so two commands in the same second
  shared a timestamp and the admin node treated the second as a retry. CLI
  messages now use the unique clock, as firmware does.

- **The companion server now rejects text types firmware doesn't allow.**
  `CMD_SEND_TXT_MSG` with any type other than plain (0), CLI (1) or CLI command
  (3) returns `ERR_CODE_UNSUPPORTED_CMD`. Signed (2) used to be sent as is.

- **Deleting a channel from the app turned its slot into a null-key sink.** Apps
  delete a channel with `CMD_SET_CHANNEL`, an empty name and an all-zero secret.
  The companion server registered that zero key with the node, delivered traffic
  from nodes with an unset key to the app as if it belonged to the deleted slot,
  and accepted sends on it. It also never unregistered the slot's previous key,
  so deleted and overwritten channels kept decrypting. A slot now counts only
  when it has a name and a nonzero secret, the rule firmware v1.18 applies in
  `searchChannelsByHash`. `companion.Node` gained `RemoveChannel(key []byte)`;
  `*node.BaseNode` already implements it.

- **Group channels that share a 1-byte hash now all decode.** `BaseNode` keeps
  every key registered under a hash and tries each on inbound `GRP_TXT`/`GRP_DATA`,
  letting MAC verification select the right one. This matches firmware's
  `searchChannelsByHash` behavior. Previously the last-registered key won and any
  colliding channel silently stopped decoding.
- **Non-plain group text is now dropped.** Inbound `GRP_TXT` with a text type
  other than plain is discarded instead of surfaced, matching firmware (group
  channels only carry plain text).

## [0.1.0]

Initial tagged release: wire protocol, crypto, codec, MQTT/serial transports, and
the base node/router foundation.
