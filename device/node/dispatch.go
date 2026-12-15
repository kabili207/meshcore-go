package node

import (
	"time"

	"github.com/kabili207/meshcore-go/core"
	"github.com/kabili207/meshcore-go/core/codec"
	"github.com/kabili207/meshcore-go/core/crypto"
	"github.com/kabili207/meshcore-go/device/contact"
	"github.com/kabili207/meshcore-go/device/event"
	"github.com/kabili207/meshcore-go/device/router"
	"github.com/kabili207/meshcore-go/transport"
)

// processPacket is the main dispatch pipeline. It is registered as the
// router's PacketHandler and converts raw packets into typed events.
func (b *BaseNode) processPacket(pkt *codec.Packet, src transport.PacketSource) {
	switch pkt.PayloadType() {
	case codec.PayloadTypeAdvert:
		b.handleAdvert(pkt, src)
	case codec.PayloadTypeTxtMsg:
		b.handleTxtMsg(pkt, src)
	case codec.PayloadTypeAck:
		b.handleAck(pkt, src)
	case codec.PayloadTypeAnonReq:
		b.handleAnonReq(pkt, src)
	case codec.PayloadTypeReq:
		b.handleReq(pkt, src)
	case codec.PayloadTypeResponse:
		b.handleResponse(pkt, src)
	case codec.PayloadTypePath:
		b.handlePath(pkt, src)
	case codec.PayloadTypeGrpTxt:
		b.handleGrpTxt(pkt, src)
	case codec.PayloadTypeGrpData:
		b.handleGrpData(pkt, src)
	case codec.PayloadTypeTrace:
		b.handleTraceComplete(pkt, src)
	default:
		b.emitEvent(&event.PacketReceived{
			Event: b.baseEvent(pkt, src, core.MeshCoreID{}),
		})
	}
}

// baseEvent constructs the common Event fields.
func (b *BaseNode) baseEvent(pkt *codec.Packet, src transport.PacketSource, from core.MeshCoreID) event.Event {
	return event.Event{
		From:      from,
		Timestamp: time.Now(),
		RawPacket: pkt,
		Source:    src,
	}
}

// handleAdvert processes an ADVERT packet: verify signature, update contacts,
// then emit AdvertReceived.
func (b *BaseNode) handleAdvert(pkt *codec.Packet, src transport.PacketSource) {
	// Verify the signature before doing anything else, including forwarding.
	// Firmware checks it over the raw bytes ahead of routeRecvPacket, so a forged
	// advert is never re-flooded and a signed one is, even if it won't parse.
	if !crypto.VerifyAdvertPayload(pkt.Payload) {
		pkt.MarkDoNotRetransmit()
		b.log.Debug("advert signature invalid, dropping")
		return
	}

	advert, err := codec.ParseAdvertPayload(pkt.Payload)
	if err != nil {
		b.log.Debug("failed to parse advert", "error", err)
		return
	}

	var advertID core.MeshCoreID
	copy(advertID[:], advert.PubKey[:])

	// Anyone can forge a valid signature for the all-zero key. ProcessAdvert
	// rejects it too, but nodes without auto-update never call that.
	if advertID.IsZero() {
		b.log.Debug("advert has an all-zero key, dropping")
		return
	}

	if b.autoUpdateContacts {
		autoAdd := true
		var opts contact.AdvertOptions
		if p := b.autoAdd.Load(); p != nil {
			autoAdd = advert.AppData == nil || p.addsType(advert.AppData.NodeType)
			opts = contact.AdvertOptions{HopCount: int(pkt.PathInfo().HopCount), MaxAutoAddHops: p.MaxHops}
		}
		result := contact.ProcessAdvert(b.contacts, advert, b.clock.GetCurrentTime(), autoAdd, opts)
		if result.Rejected && !result.NotStored {
			b.log.Debug("advert rejected", "reason", result.RejectReason)
			return
		}

		b.emitEvent(&event.AdvertReceived{
			Event:   b.baseEvent(pkt, src, advertID),
			Advert:  advert,
			Contact: result.Contact,
			IsNew:   result.IsNew || result.NotStored,
			Stored:  !result.NotStored,
		})
		if result.ContactsFull {
			b.emitEvent(&event.ContactsFull{Event: b.baseEvent(pkt, src, advertID)})
		}
	} else {
		// Even without auto-update, still emit the event
		b.emitEvent(&event.AdvertReceived{
			Event:  b.baseEvent(pkt, src, advertID),
			Advert: advert,
		})
	}
}

// handleTxtMsg processes an addressed TXT_MSG packet: find sender, decrypt,
// parse content, auto-ACK, then emit TextMessageReceived.
func (b *BaseNode) handleTxtMsg(pkt *codec.Packet, src transport.PacketSource) {
	ct, secret, plaintext := b.decryptAddressed(pkt)
	if ct == nil {
		return
	}

	content, err := codec.ParseTxtMsgContent(plaintext)
	if err != nil {
		b.log.Debug("failed to parse txt msg", "error", err)
		return
	}
	// Checked before the ACK: firmware neither ACKs nor delivers it.
	if !codec.ValidTxtMsgText(plaintext, content) {
		b.log.Debug("txt msg is not valid text, dropping", "peer", ct.ID.String())
		return
	}

	reply := b.buildReplyContext(pkt, ct, secret)

	// Auto-ACK before emitting event (matches firmware behavior).
	if b.autoACK {
		switch content.TxtType {
		case codec.TxtTypePlain:
			// Since v1.16 plain text-message ACKs are the 6-byte extended form
			// (hash + tail attempt byte + random), keyed by the sender's pubkey.
			ackData := codec.TrimTxtMsgContent(plaintext, content)
			ackHash := crypto.ComputeAckHash(ackData, ct.ID[:])
			b.ackTextMessage(reply, ct, codec.BuildPlainTextAck(ackHash, plaintext, ackData))
		case codec.TxtTypeSigned:
			// Signed messages (e.g. a room server pushing a post) are ACKed with
			// a 4-byte hash keyed by the receiver's own pubkey, over the signed
			// content.
			ackData := codec.TrimTxtMsgContent(plaintext, content)
			ackHash := crypto.ComputeAckHash(ackData, b.id[:])
			b.ackTextMessage(reply, ct, codec.BuildAckPayload(ackHash))
		}
	}

	b.emitEvent(&event.TextMessageReceived{
		Event:              b.baseEvent(pkt, src, ct.ID),
		Reply:              reply,
		Message:            content.Message,
		TxtType:            content.TxtType,
		Attempt:            content.Attempt,
		Timestamp:          content.Timestamp,
		SenderPubKeyPrefix: content.SenderPubKeyPrefix,
	})
}

// ackTextMessage ACKs a received text message the way firmware's
// onPeerDataRecv does for plain and signed text. A flooded message gets one
// PATH return that both carries the ACK and tells the sender its route to us.
// Without it the sender never learns the path and keeps flooding. Otherwise
// the ACK goes out through sendTextAck.
func (b *BaseNode) ackTextMessage(reply event.ReplyContext, ct *contact.ContactInfo, ackPayload []byte) {
	if !reply.HasFloodPath() {
		b.sendTextAck(ct, ackPayload)
		return
	}
	reply.Delay = router.TxtAckDelay
	if err := b.sendPathReturn(reply, ct.ID, codec.PayloadTypeAck, ackPayload); err != nil {
		b.log.Debug("failed to send path-return ack", "error", err)
	}
}

// handleAck processes an ACK packet: resolve in tracker, then emit AckReceived.
func (b *BaseNode) handleAck(pkt *codec.Packet, src transport.PacketSource) {
	if len(pkt.Payload) < codec.AckSize {
		return
	}
	ackPayload, err := codec.ParseAckPayload(pkt.Payload)
	if err != nil {
		return
	}

	// Resolve pending ACK if tracker is configured
	if b.ack != nil {
		if peer, ok := b.ack.ResolvePeer(ackPayload.Checksum); ok {
			if ct := b.contacts.GetByPubKey(peer); ct != nil {
				b.retryReturnPath(pkt, ct)
			}
		}
	}

	b.emitEvent(&event.AckReceived{
		Event:    b.baseEvent(pkt, src, core.MeshCoreID{}),
		Checksum: ackPayload.Checksum,
	})
}

// handleAnonReq processes an ANON_REQ packet: decrypt with ephemeral key,
// then emit AnonRequestReceived.
func (b *BaseNode) handleAnonReq(pkt *codec.Packet, src transport.PacketSource) {
	anonPayload, err := codec.ParseAnonReqPayload(pkt.Payload)
	if err != nil {
		b.log.Debug("failed to parse anon req", "error", err)
		return
	}

	// Match firmware: drop anon requests not addressed to us.
	if anonPayload.DestHash != b.id.Hash() {
		return
	}

	// Decrypt using our private key and the sender's ephemeral public key
	plaintext, err := crypto.DecryptAnonymous(
		codec.PrependMAC(anonPayload.MAC, anonPayload.Ciphertext),
		b.privateKey,
		anonPayload.PubKey[:],
	)
	if err != nil {
		b.log.Debug("failed to decrypt anon req", "error", err)
		return
	}
	pkt.MarkDoNotRetransmit()

	// Compute shared secret for reply encryption
	secret, err := crypto.ComputeSharedSecret(b.privateKey, anonPayload.PubKey[:])
	if err != nil {
		b.log.Debug("failed to compute shared secret for anon req", "error", err)
		return
	}

	var senderID core.MeshCoreID
	copy(senderID[:], anonPayload.PubKey[:])

	reply := event.ReplyContext{
		SharedSecret:  secret,
		DirectPathLen: contact.PathUnknown,
		ReplyScope:    b.Router.ResolveReplyScope(pkt),
		PathHashSize:  pkt.PathHashSize,
	}
	if pkt.IsFlood() {
		reply.FloodPath = append([]byte{}, pkt.Path...) // non-nil even with no hops
	} else if ct := b.contacts.GetByPubKey(senderID); ct != nil && ct.HasDirectPath() {
		// Firmware's chooseReplyRoute: answer a direct request from a known
		// peer along its stored path, and flood only when there is none.
		reply.DirectPath = append([]byte(nil), ct.OutPath...)
		reply.DirectPathLen = ct.OutPathLen
	}

	b.emitEvent(&event.AnonRequestReceived{
		Event:           b.baseEvent(pkt, src, senderID),
		Reply:           reply,
		EphemeralPubKey: anonPayload.PubKey,
		Plaintext:       plaintext,
	})
}

// handleReq processes an addressed REQ packet: decrypt, parse request header,
// then emit RequestReceived.
func (b *BaseNode) handleReq(pkt *codec.Packet, src transport.PacketSource) {
	ct, secret, plaintext := b.decryptAddressed(pkt)
	if ct == nil {
		return
	}

	content, err := codec.ParseRequestContent(plaintext)
	if err != nil {
		b.log.Debug("failed to parse request", "error", err)
		return
	}

	reply := b.buildReplyContext(pkt, ct, secret)

	var regionID uint16
	if region := b.Router.RequestRegion(pkt); region != nil {
		regionID = region.ID
	}

	b.emitEvent(&event.RequestReceived{
		Event:       b.baseEvent(pkt, src, ct.ID),
		Reply:       reply,
		RequestType: content.RequestType,
		RequestData: content.RequestData,
		Tag:         content.Timestamp,
		RegionID:    regionID,
	})
}

// handleResponse processes an addressed RESPONSE packet: decrypt, parse
// response header, then emit ResponseReceived.
func (b *BaseNode) handleResponse(pkt *codec.Packet, src transport.PacketSource) {
	ct, secret, plaintext := b.decryptAddressed(pkt)
	if ct == nil {
		return
	}

	content, err := codec.ParseResponseContent(plaintext)
	if err != nil {
		b.log.Debug("failed to parse response", "error", err)
		return
	}

	b.retryReturnPath(pkt, ct)

	reply := b.buildReplyContext(pkt, ct, secret)

	b.emitEvent(&event.ResponseReceived{
		Event:   b.baseEvent(pkt, src, ct.ID),
		Reply:   reply,
		Tag:     content.Tag,
		Content: content.Content,
	})
}

// handlePath processes an addressed PATH packet: decrypt, update contact
// routing, then emit inner event (for known types) or PathReceived.
func (b *BaseNode) handlePath(pkt *codec.Packet, src transport.PacketSource) {
	ct, secret, plaintext := b.decryptAddressed(pkt)
	if ct == nil {
		return
	}

	pathContent, err := codec.ParsePathContent(plaintext)
	if err != nil {
		b.log.Debug("failed to parse path", "error", err)
		return
	}

	// Firmware's companion takes the answer to its path discovery before the
	// base class stores the path, so a discovery leaves the contact alone.
	reciprocate := false
	if b.reciprocatePath != nil {
		r, consumed := b.reciprocatePath(pkt, src, ct, pathContent)
		if consumed {
			return
		}
		reciprocate = r && pkt.IsFlood()
	}

	nowTS := b.clock.GetCurrentTime()
	if updated, _, _, err := contact.ProcessPath(b.contacts, ct.ID, pathContent, nowTS); err == nil {
		b.emitEvent(&event.ContactPathUpdated{
			Event:   b.baseEvent(pkt, src, ct.ID),
			Contact: updated,
		})
	}

	if reciprocate {
		if err := b.sendReciprocalPath(pkt, secret, ct.ID, pathContent.PathLen, pathContent.Path, reciprocalPathDelay); err != nil {
			b.log.Debug("failed to send reciprocal path", "error", err)
		}
	}

	reply := b.buildReplyContext(pkt, ct, secret)

	// Unwrap known inner types into their own events
	switch pathContent.ExtraType {
	case codec.PayloadTypeAck:
		if len(pathContent.Extra) >= codec.AckSize {
			ackPayload, err := codec.ParseAckPayload(pathContent.Extra)
			if err == nil {
				if b.ack != nil {
					b.ack.Resolve(ackPayload.Checksum)
				}
				b.emitEvent(&event.AckReceived{
					Event:    b.baseEvent(pkt, src, ct.ID),
					Checksum: ackPayload.Checksum,
				})
				return
			}
		}

	case codec.PayloadTypeResponse:
		if len(pathContent.Extra) >= 4 {
			respContent, err := codec.ParseResponseContent(pathContent.Extra)
			if err == nil {
				b.emitEvent(&event.ResponseReceived{
					Event:   b.baseEvent(pkt, src, ct.ID),
					Reply:   reply,
					Tag:     respContent.Tag,
					Content: respContent.Content,
				})
				return
			}
		}
	}

	// Unknown inner type — emit PathReceived
	b.emitEvent(&event.PathReceived{
		Event:      b.baseEvent(pkt, src, ct.ID),
		Reply:      reply,
		ReturnPath: pathContent.Path,
		InnerType:  pathContent.ExtraType,
		InnerData:  pathContent.Extra,
	})
}

// decryptGroup tries every key registered under the channel hash and returns
// the first plaintext whose MAC verifies, along with that key. This mirrors
// firmware's searchChannelsByHash + try-each-decrypt loop: a 1-byte hash can
// collide across channels, so MAC verification is what actually selects the
// right key.
func (b *BaseNode) decryptGroup(hash uint8, mac uint16, ciphertext []byte) (plaintext, key []byte, ok bool) {
	for _, k := range b.channelKeys(hash) {
		pt, err := crypto.DecryptGroupMessage(codec.PrependMAC(mac, ciphertext), k)
		if err == nil {
			return pt, append([]byte(nil), k...), true
		}
	}
	return nil, nil, false
}

// handleGrpTxt processes a group text message.
func (b *BaseNode) handleGrpTxt(pkt *codec.Packet, src transport.PacketSource) {
	grp, err := codec.ParseGroupPayload(pkt.Payload)
	if err != nil {
		b.log.Debug("failed to parse group text", "error", err)
		return
	}

	plaintext, key, ok := b.decryptGroup(grp.ChannelHash, grp.MAC, grp.Ciphertext)
	if !ok {
		return // no registered key for this hash decrypted (MAC failed on all)
	}
	timestamp, txtType, message, err := crypto.ParseGrpTxtPlaintext(plaintext)
	if err != nil {
		b.log.Debug("failed to parse group text plaintext", "error", err)
		return
	}
	// Group channels only carry plain text; firmware drops any other type.
	if txtType != codec.TxtTypePlain {
		b.log.Debug("dropping unsupported group text type", "type", txtType)
		return
	}

	b.emitEvent(&event.GroupTextReceived{
		Event:           b.baseEvent(pkt, src, core.MeshCoreID{}),
		ChannelHash:     grp.ChannelHash,
		ChannelKey:      key,
		SenderTimestamp: timestamp,
		Message:         message,
	})
}

// handleGrpData processes a group datagram.
func (b *BaseNode) handleGrpData(pkt *codec.Packet, src transport.PacketSource) {
	grp, err := codec.ParseGroupPayload(pkt.Payload)
	if err != nil {
		b.log.Debug("failed to parse group data", "error", err)
		return
	}

	plaintext, key, ok := b.decryptGroup(grp.ChannelHash, grp.MAC, grp.Ciphertext)
	if !ok {
		return // no registered key for this hash decrypted (MAC failed on all)
	}
	content, err := crypto.ParseGrpDataContent(plaintext)
	if err != nil {
		b.log.Debug("failed to parse group data content", "error", err)
		return
	}

	b.emitEvent(&event.GroupDataReceived{
		Event:       b.baseEvent(pkt, src, core.MeshCoreID{}),
		ChannelHash: grp.ChannelHash,
		ChannelKey:  key,
		DataType:    content.DataType,
		Data:        content.Data,
	})
}

// handleTraceComplete processes a TRACE packet that has returned to the
// initiator (delivered by the router once the route is fully traversed) and
// emits a TraceReceived event with the per-hop SNRs. For a completed trace the
// packet's Path[] holds the collected SNR bytes and PathLen is the hop count.
func (b *BaseNode) handleTraceComplete(pkt *codec.Packet, src transport.PacketSource) {
	trace, err := codec.ParseTracePayload(pkt.Payload)
	if err != nil {
		b.log.Debug("failed to parse trace", "error", err)
		return
	}
	snrs := make([]int8, 0, pkt.PathLen)
	for i := 0; i < int(pkt.PathLen) && i < len(pkt.Path); i++ {
		snrs = append(snrs, int8(pkt.Path[i]))
	}
	b.emitEvent(&event.TraceReceived{
		Event:      b.baseEvent(pkt, src, core.MeshCoreID{}),
		Tag:        trace.Tag,
		AuthCode:   trace.AuthCode,
		Flags:      trace.Flags,
		SNRs:       snrs,
		PathHashes: trace.PathHashes,
	})
}

// decryptAddressed handles the common addressed packet decryption flow:
// parse addressed header, search contacts by source hash, try decrypting
// with each candidate's shared secret. Returns the matching contact,
// shared secret, and decrypted plaintext, or nil if decryption fails.
func (b *BaseNode) decryptAddressed(pkt *codec.Packet) (*contact.ContactInfo, []byte, []byte) {
	if len(pkt.Payload) < codec.AddressedHeaderSize {
		return nil, nil, nil
	}

	addrPayload, err := codec.ParseAddressedPayload(pkt.Payload)
	if err != nil {
		b.log.Debug("failed to parse addressed payload", "error", err)
		return nil, nil, nil
	}

	// Match firmware's isHashMatch() check: only attempt decrypt if the
	// destination hash matches our own. Without this, every addressed packet
	// transiting a busy MQTT broker triggers a candidate search and decrypt
	// attempt, producing log spam.
	if addrPayload.DestHash != b.id.Hash() {
		return nil, nil, nil
	}

	candidates := b.contacts.SearchByHash(addrPayload.SrcHash)
	if len(candidates) == 0 {
		b.log.Debug("unknown sender hash", "hash", addrPayload.SrcHash)
		return nil, nil, nil
	}

	for _, ct := range candidates {
		secret, err := b.contacts.GetSharedSecret(ct.ID)
		if err != nil {
			continue
		}

		plaintext, err := crypto.DecryptAddressedWithSecret(
			codec.PrependMAC(addrPayload.MAC, addrPayload.Ciphertext),
			secret,
		)
		if err != nil {
			continue
		}

		pkt.MarkDoNotRetransmit() // it was for us, so the flood stops here
		return ct, secret, plaintext
	}

	b.log.Debug("could not decrypt addressed payload")
	return nil, nil, nil
}
