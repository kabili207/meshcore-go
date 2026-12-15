package acl

import (
	"crypto/rand"
	"encoding/binary"

	"github.com/kabili207/meshcore-go/core/codec"
	"github.com/kabili207/meshcore-go/core/crypto"
)

// LoginResponseSize is the size of a login-OK response.
const LoginResponseSize = 13

// maxResponseData is the most plaintext firmware's createDatagram accepts.
const maxResponseData = codec.MaxPacketPayload - crypto.CipherMACSize - (crypto.CipherBlockSize - 1)

// LoginOK builds firmware's login-OK response: timestamp(4), RESP_SERVER_LOGIN_OK,
// a legacy zero, kind, the client's permissions, 4 random bytes so a resent
// response hashes differently, and the role's FIRMWARE_VER_LEVEL.
func LoginOK(now uint32, kind, perms, version uint8) []byte {
	resp := make([]byte, LoginResponseSize)
	binary.LittleEndian.PutUint32(resp[0:4], now)
	resp[4] = codec.RespServerLoginOK
	resp[6] = kind
	resp[7] = perms
	_, _ = rand.Read(resp[8:12])
	resp[12] = version
	return resp
}

// AccessList builds the response to REQ_TYPE_GET_ACCESS_LIST: tag, then a 6-byte
// key prefix and the permissions of each client include accepts. ok is false
// when the reserved request bytes are set, which firmware leaves unanswered.
//
// Firmware's loop fills its 184-byte buffer, so past 23 entries createDatagram
// refuses the reply and nothing is sent. This stops at 23 instead.
func AccessList[E any, P Entry[E]](s StoreOf[P], tag uint32, reqData []byte, include func(*Client) bool) (resp []byte, ok bool) {
	if len(reqData) >= 2 && (reqData[0] != 0 || reqData[1] != 0) {
		return nil, false
	}
	const prefixSize, entrySize = 6, 7
	resp = binary.LittleEndian.AppendUint32(make([]byte, 0, maxResponseData), tag)
	s.ForEach(func(e P) bool {
		c := e.ACLClient()
		if !include(c) {
			return true
		}
		if len(resp)+entrySize > maxResponseData {
			return false
		}
		resp = append(append(resp, c.ID[:prefixSize]...), c.Permissions)
		return true
	})
	return resp, true
}
