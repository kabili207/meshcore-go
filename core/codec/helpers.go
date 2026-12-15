package codec

import (
	"bytes"
	"unicode/utf8"
)

// NewPacket creates a packet with the header correctly constructed from
// the payload type and route type, avoiding manual bit shifting.
func NewPacket(payloadType, routeType uint8, payload []byte) *Packet {
	return &Packet{
		Header:  (payloadType << PHTypeShift) | (routeType & PHRouteMask),
		Payload: payload,
	}
}

// ReverseFloodPath extracts and reverses the flood path from a packet.
// The flood path lists relay hashes from sender → this node. Reversing it
// gives a direct route from this node → relays → sender.
// Hashes are reversed in HashSize-byte chunks to support variable-width
// path hashes (1, 2, or 3 bytes per hop).
// Returns nil if the packet has no path.
func ReverseFloodPath(pkt *Packet) []byte {
	if pkt == nil {
		return nil
	}
	info := pkt.PathInfo()
	if info.HopCount == 0 {
		return nil
	}

	hashSize := int(info.HashSize)
	hopCount := int(info.HopCount)
	path := make([]byte, len(pkt.Path))

	for i := 0; i < hopCount; i++ {
		srcOff := i * hashSize
		dstOff := (hopCount - 1 - i) * hashSize
		copy(path[dstOff:dstOff+hashSize], pkt.Path[srcOff:srcOff+hashSize])
	}
	return path
}

// ValidTxtMsgText reports whether the text of a decrypted TXT_MSG is UTF-8 with
// no control characters other than tab, CR and LF, followed only by zero
// padding. It ports firmware's isValidUtf8TextAndPadding, which v1.19 added to
// stop other encrypted payloads being relabeled as text and run as CLI
// commands. One non-zero byte straight after the NUL is allowed when it is at
// least 4 and not 0xFF: the extended attempt byte firmware's composeMsgPacket
// writes there.
func ValidTxtMsgText(plaintext []byte, content *TxtMsgContent) bool {
	headerSize := 5
	if content.TxtType == TxtTypeSigned {
		headerSize = 9
	}
	if len(plaintext) < headerSize {
		return false
	}
	data := plaintext[headerSize:]

	nullPos := -1
	for i := 0; i < len(data); {
		b := data[i]
		if nullPos >= 0 {
			if b != 0 && (i != nullPos+1 || b < 4 || b == 0xFF) {
				return false
			}
			i++
			continue
		}
		if b == 0 {
			nullPos = i
			i++
			continue
		}

		var seqLen int
		switch {
		case b < 0x20 && b != '\t' && b != '\n' && b != '\r':
			return false
		case b <= 0x7F:
			seqLen = 1
		case b >= 0xC2 && b <= 0xDF:
			seqLen = 2
		case b >= 0xE0 && b <= 0xEF:
			seqLen = 3
		case b >= 0xF0 && b <= 0xF4:
			seqLen = 4
		default:
			return false
		}
		if i+seqLen > len(data) {
			return false
		}
		for _, c := range data[i+1 : i+seqLen] {
			if c&0xC0 != 0x80 {
				return false
			}
		}
		i += seqLen
	}
	return true
}

// TrimTxtMsgContent returns the plaintext trimmed to the actual content length,
// stripping AES-128 ECB block padding. The firmware computes ACK hashes using
// header + strlen(text), so we must match that exactly.
//
// For plain/CLI messages: 5 + len(message text before first null byte)
// For signed messages:    9 + len(message text before first null byte)
func TrimTxtMsgContent(plaintext []byte, content *TxtMsgContent) []byte {
	headerSize := 5
	if content.TxtType == TxtTypeSigned {
		headerSize = 9
	}

	if len(plaintext) <= headerSize {
		return plaintext
	}

	textBytes := plaintext[headerSize:]
	if idx := bytes.IndexByte(textBytes, 0); idx >= 0 {
		return plaintext[:headerSize+idx]
	}

	return plaintext
}

// TrimRequestContent returns the plaintext trimmed to the actual request content
// length, stripping AES-128 ECB block padding.
func TrimRequestContent(plaintext []byte, content *RequestContent) []byte {
	switch content.RequestType {
	case ReqTypeKeepalive:
		// timestamp(4) + type(1) + sync_since(4) = 9 bytes
		if len(plaintext) >= 9 {
			return plaintext[:9]
		}
	default:
		return bytes.TrimRight(plaintext, "\x00")
	}
	return plaintext
}

// validUTF8Prefix returns the longest prefix of s that is at most maxBytes long
// and ends on a rune boundary, dropping any trailing partial rune. Runes that
// are already invalid in s (surrogates, overlong forms, bad continuation bytes)
// terminate the prefix, matching firmware's validUtf8PrefixLength rather than
// Go's usual replacement-character behavior.
func validUTF8Prefix(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if maxBytes > len(s) {
		maxBytes = len(s)
	}

	end := 0
	for end < maxBytes {
		r, size := utf8.DecodeRuneInString(s[end:])
		// RuneError with size 1 means the bytes at end are not valid UTF-8.
		// A real U+FFFD in the input decodes with size 3 and is kept.
		if r == utf8.RuneError && size == 1 {
			break
		}
		if end+size > maxBytes {
			break
		}
		end += size
	}
	return s[:end]
}

// TruncateUTF8 cuts s to at most n bytes, backing up so no character is split.
func TruncateUTF8(s string, n int) string {
	if n <= 0 {
		return ""
	}
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// CString returns b up to its first NUL, as firmware reads a C string.
func CString(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		return string(b[:i])
	}
	return string(b)
}
