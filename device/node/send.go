package node

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/kabili207/meshcore-go/core"
	"github.com/kabili207/meshcore-go/core/codec"
	"github.com/kabili207/meshcore-go/core/crypto"
	"github.com/kabili207/meshcore-go/device/ack"
	"github.com/kabili207/meshcore-go/device/cli"
	"github.com/kabili207/meshcore-go/device/router"
)

// SendOption configures optional behavior for SendText.
type SendOption func(*sendOptions)

type sendOptions struct {
	txtType    uint8
	attempt    uint8
	onACK      func()
	onTimeout  func()
	maxChunks  int
	chunkDelay time.Duration
	scope      *router.TransportKey

	// Set by SendCLIReply: hold the message in the send queue, and stamp it
	// with cli.ReplyTimestamp against the command's timestamp.
	delay     time.Duration
	replyToTS *uint32
}

func defaultSendOptions() sendOptions {
	return sendOptions{
		txtType:    codec.TxtTypePlain,
		attempt:    0,
		maxChunks:  1,
		chunkDelay: 500 * time.Millisecond,
	}
}

// WithTxtType sets the text message type. Default: TxtTypePlain.
// Use codec.TxtTypeCLI for room server CLI commands.
func WithTxtType(t uint8) SendOption {
	return func(o *sendOptions) { o.txtType = t }
}

// WithAttempt sets the retry attempt number (0-3). Default: 0.
func WithAttempt(a uint8) SendOption {
	return func(o *sendOptions) { o.attempt = a }
}

// WithOnACK sets a callback invoked when the message is acknowledged.
func WithOnACK(fn func()) SendOption {
	return func(o *sendOptions) { o.onACK = fn }
}

// WithOnTimeout sets a callback invoked when the message times out.
func WithOnTimeout(fn func()) SendOption {
	return func(o *sendOptions) { o.onTimeout = fn }
}

// WithScope floods the message in the given region scope instead of the
// router's send scope. A zero key sends un-scoped. Direct sends are never
// scoped.
func WithScope(key router.TransportKey) SendOption {
	return func(o *sendOptions) { o.scope = &key }
}

// WithMaxChunks sets the maximum number of chunks for long messages.
// Default: 1 (no chunking). Set to 3 for BBS-style multi-chunk replies.
func WithMaxChunks(n int) SendOption {
	return func(o *sendOptions) { o.maxChunks = n }
}

// WithChunkDelay sets the delay between sending chunks. Default: 500ms.
func WithChunkDelay(d time.Duration) SendOption {
	return func(o *sendOptions) { o.chunkDelay = d }
}

// SendText encrypts and sends a text message to a peer. Long messages are
// automatically split into chunks up to MaxChunks. Each chunk is a separate
// radio transmission with TxtTypePlain (default).
//
// The method handles: shared secret lookup, plaintext construction, encryption,
// addressed payload building, header construction, and routing (direct if path
// known, flood otherwise).
func (n *CompanionNode) SendText(ctx context.Context, to core.MeshCoreID, message string, opts ...SendOption) error {
	o := defaultSendOptions()
	for _, fn := range opts {
		fn(&o)
	}

	chunks := splitMessage(message, codec.MaxTextLen)
	if len(chunks) > o.maxChunks {
		chunks = chunks[:o.maxChunks]
		last := chunks[o.maxChunks-1]
		const indicator = "\n[truncated]"
		if len(last)+len(indicator) <= codec.MaxTextLen {
			chunks[o.maxChunks-1] = last + indicator
		}
	}

	for i, chunk := range chunks {
		if i > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(o.chunkDelay):
			}
		}
		if err := n.sendTextChunk(to, chunk, o); err != nil {
			return err
		}
	}
	return nil
}

// sendTextChunk sends a single text message chunk.
func (n *CompanionNode) sendTextChunk(to core.MeshCoreID, message string, o sendOptions) error {
	ts := n.clk.GetCurrentTime()
	if isCLIType(o.txtType) {
		// Admin nodes treat a repeated timestamp as a retry and don't reply, so
		// two commands in the same second would lose the second reply.
		ts = n.clk.GetCurrentTimeUnique()
	}
	if o.replyToTS != nil {
		ts = cli.ReplyTimestamp(ts, *o.replyToTS)
	}
	_, err := n.sendTxtMsg(to, txtMsg{
		timestamp: ts,
		txtType:   o.txtType,
		attempt:   o.attempt,
		text:      message,
		scope:     o.scope,
		delay:     o.delay,
		onACK:     o.onACK,
		onTimeout: o.onTimeout,
	})
	return err
}

func isCLIType(t uint8) bool {
	return t == codec.TxtTypeCLI || t == codec.TxtTypeCLICommand
}

// ErrTextTooLong is returned by SendMessage for text over codec.MaxTextLen.
var ErrTextTooLong = errors.New("text too long")

// MessageOptions configures SendMessage.
type MessageOptions struct {
	// TxtType is the message type: codec.TxtTypePlain (default),
	// codec.TxtTypeCLI or codec.TxtTypeCLICommand.
	TxtType uint8

	// Timestamp stamps a plain message. A companion app sends the same
	// timestamp on every retry of a message, so the recipient can recognize
	// the retry. Zero uses the node clock. CLI messages always use a unique
	// node timestamp, as firmware does, so admin nodes don't drop them as
	// replays.
	Timestamp uint32

	// Attempt is the sender's retry count, starting at 0.
	Attempt uint8

	// Scope floods the message in this region scope instead of the router's
	// send scope (see WithScope).
	Scope *router.TransportKey

	// OnACK and OnTimeout are called when the recipient ACKs a plain message,
	// or when the ACK tracker gives up. CLI messages are not ACKed.
	OnACK     func()
	OnTimeout func()
}

// SendResult describes a sent message, as firmware's sendMessage reports it to
// the companion app.
type SendResult struct {
	// ExpectedACK is the ACK hash the recipient will reply with. Zero for CLI
	// messages, which are not ACKed.
	ExpectedACK uint32

	// Flood is true when the message was flooded because no direct path to the
	// recipient is known.
	Flood bool

	// EstTimeout is how long to wait for the ACK before retrying, from the
	// packet's airtime and route (firmware calcFloodTimeoutMillisFor and
	// calcDirectTimeoutMillisFor).
	EstTimeout time.Duration
}

// SendMessage sends one text message to a contact the way firmware's
// BaseChatMesh::sendMessage and sendCommandData do. Unlike SendText it never
// splits the text, uses the caller's timestamp and attempt, and reports the
// expected ACK and timeout, which is what a companion app needs to track
// delivery and retry.
func (n *CompanionNode) SendMessage(to core.MeshCoreID, text string, opts MessageOptions) (SendResult, error) {
	if len(text) > codec.MaxTextLen ||
		(opts.TxtType == codec.TxtTypePlain && opts.Attempt > 3 && len(text) > codec.MaxTextLen-2) {
		return SendResult{}, ErrTextTooLong
	}
	switch opts.TxtType {
	case codec.TxtTypePlain, codec.TxtTypeCLI, codec.TxtTypeCLICommand:
	default:
		return SendResult{}, fmt.Errorf("unsupported text type %d", opts.TxtType)
	}

	m := txtMsg{
		timestamp: opts.Timestamp,
		txtType:   opts.TxtType,
		attempt:   opts.Attempt,
		text:      text,
		scope:     opts.Scope,
	}
	switch {
	case isCLIType(opts.TxtType):
		m.timestamp = n.clk.GetCurrentTimeUnique()
	case m.timestamp == 0:
		m.timestamp = n.clk.GetCurrentTime()
	}
	if opts.TxtType == codec.TxtTypePlain {
		m.onACK, m.onTimeout = opts.OnACK, opts.OnTimeout
	}

	res, err := n.sendTxtMsg(to, m)
	if err != nil {
		return SendResult{}, err
	}
	if isCLIType(opts.TxtType) {
		res.ExpectedACK = 0
	}
	return res, nil
}

// txtMsg is one TXT_MSG to send, with every field already resolved.
type txtMsg struct {
	timestamp        uint32
	txtType, attempt uint8
	text             string
	scope            *router.TransportKey
	delay            time.Duration
	onACK, onTimeout func()
}

// sendTxtMsg encrypts and routes one TXT_MSG: direct when the contact has a
// path, flooded otherwise. The ACK is tracked when a callback is set.
func (n *CompanionNode) sendTxtMsg(to core.MeshCoreID, m txtMsg) (SendResult, error) {
	secret, err := n.base.contacts.GetSharedSecret(to)
	if err != nil {
		return SendResult{}, fmt.Errorf("get shared secret for %s: %w", to, err)
	}

	plaintext := codec.BuildTxtMsgContent(m.timestamp, m.txtType, m.attempt, m.text, nil)
	ackData := codec.TrimTxtMsgContent(plaintext, &codec.TxtMsgContent{TxtType: m.txtType, Message: m.text})
	if m.txtType == codec.TxtTypePlain && m.attempt > 3 {
		// The type byte holds only the low 2 bits of the attempt, so firmware
		// appends the full count after the text's NUL (composeMsgPacket).
		plaintext = append(plaintext, 0, m.attempt)
	}
	// The recipient keys the ACK by the sender's (our) public key (firmware
	// BaseChatMesh::onPeerDataRecv).
	res := SendResult{ExpectedACK: crypto.ComputeAckHash(ackData, n.base.id[:])}

	encrypted, err := crypto.EncryptAddressedWithSecret(plaintext, secret)
	if err != nil {
		return SendResult{}, fmt.Errorf("encrypt message: %w", err)
	}
	mac, ciphertext := codec.SplitMAC(encrypted)
	payload := codec.BuildAddressedPayload(to.Hash(), n.base.id.Hash(), mac, ciphertext)
	pkt := codec.NewPacket(codec.PayloadTypeTxtMsg, codec.RouteTypeFlood, payload)

	// Track before sending so an ACK can't arrive untracked.
	if m.onACK != nil || m.onTimeout != nil {
		p := ack.PendingACK{Peer: to, OnACK: m.onACK, OnTimeout: m.onTimeout}
		if m.onTimeout == nil {
			// Firmware's companion matches a late ACK however long it takes.
			p.Timeout = -1
		}
		n.ackTracker.Track(res.ExpectedACK, p)
	}

	airtimeMS := n.airtimeMS(pkt)

	ct := n.base.contacts.GetByPubKey(to)
	if ct != nil && ct.HasDirectPath() {
		n.base.Router.SendDirectPath(pkt, ct.OutPathLen, ct.OutPath, m.delay)
		res.EstTimeout = directTimeout(airtimeMS, ct.OutPathLen)
	} else {
		if m.scope != nil {
			n.base.Router.SendFloodWithKeyDelayed(pkt, *m.scope, m.delay)
		} else {
			n.base.Router.SendFloodScopedDelayed(pkt, m.delay)
		}
		res.Flood = true
		res.EstTimeout = floodTimeout(airtimeMS)
	}

	n.log.Debug("sent text",
		"to", to.String()[:16],
		"len", len(m.text),
		"type", codec.TxtTypeName(m.txtType),
		"flood", res.Flood)
	return res, nil
}

// Firmware companion_radio send timeouts, in milliseconds (MyMesh.cpp).
const (
	sendTimeoutBaseMS   = 500
	floodTimeoutFactor  = 16
	directPerHopFactor  = 6
	directPerHopExtraMS = 250
)

// airtimeMS estimates pkt's airtime as firmware does before routing, when it
// has no path or transport codes yet (getRawLength: 2 + payload).
func (n *CompanionNode) airtimeMS(pkt *codec.Packet) uint32 {
	return uint32(n.base.Router.Radio().Airtime(2 + len(pkt.Payload)).Milliseconds())
}

// floodTimeout is firmware's calcFloodTimeoutMillisFor.
func floodTimeout(airtimeMS uint32) time.Duration {
	return time.Duration(sendTimeoutBaseMS+floodTimeoutFactor*airtimeMS) * time.Millisecond
}

// directTimeout is firmware's calcDirectTimeoutMillisFor, which counts the low
// 6 bits of pathLen as hops.
func directTimeout(airtimeMS uint32, pathLen uint8) time.Duration {
	hops := uint32(pathLen & 63)
	return time.Duration(sendTimeoutBaseMS+(airtimeMS*directPerHopFactor+directPerHopExtraMS)*(hops+1)) * time.Millisecond
}

// SendCLIReply answers a remote CLI command (TXT_TYPE_CLI_COMMAND) with its
// reply as TXT_TYPE_CLI, the way firmware's onCLICommandRecv does. The reply
// waits cli.ReplyDelay in the send queue, and its timestamp never matches the
// command's (see cli.ReplyTimestamp). The router must be started for the delay
// to apply.
func (n *CompanionNode) SendCLIReply(to core.MeshCoreID, text string, commandTS uint32) error {
	return n.SendText(context.Background(), to, text, WithTxtType(codec.TxtTypeCLI), func(o *sendOptions) {
		o.delay = cli.ReplyDelay
		o.replyToTS = &commandTS
	})
}

// splitMessage breaks a message into chunks that fit within the DM size limit.
// Splits on newline boundaries when possible, otherwise at the byte limit.
func splitMessage(msg string, maxLen int) []string {
	if len(msg) <= maxLen {
		return []string{msg}
	}

	var chunks []string
	for len(msg) > 0 {
		if len(msg) <= maxLen {
			chunks = append(chunks, msg)
			break
		}

		cut := maxLen
		for i := cut - 1; i > 0; i-- {
			if msg[i] == '\n' {
				cut = i + 1
				break
			}
		}

		chunks = append(chunks, msg[:cut])
		msg = msg[cut:]
	}
	return chunks
}
