package lyra

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
)

// File-channel control plane: logical Sync proof exchange, PortBinding,
// PeerPort request/response and the sender's ServiceRequest. Mirrors
// vendor/mi-clip/src/file_channel.rs and share_sender.rs.

const maxShareServiceLen = 256

type fileIncoming struct {
	peerID  uint8
	nonce   uint32
	service string
}

func shareSupportedService(service string) bool {
	return service == sharePCService || service == sharePhoneService || isClipboardFileService(service)
}

func sharePeerKey(peerCert *x509.Certificate) (*ecdsa.PublicKey, error) {
	if peerCert == nil {
		return nil, errors.New("lyra: missing peer device certificate")
	}
	key, ok := peerCert.PublicKey.(*ecdsa.PublicKey)
	if !ok || key.Curve == nil || key.Curve.Params().Name != "P-256" {
		return nil, errors.New("lyra: peer device key is not P-256")
	}
	return key, nil
}

// verifyShareProof verifies a file-channel credential group:
//
//	group { 1: 1, 3: credential { 1: 2, 3: proof { 1: challenge(32), 2: sig } } }
//
// The signature is ECDSA-SHA256 over the 32-byte challenge.
func verifyShareProof(group []byte, peerCert *x509.Certificate) error {
	fields, err := parseFieldsLimit(group, 4096)
	if err != nil {
		return errors.New("lyra: malformed file-channel credential")
	}
	if kind, ok := integerField(group, 1); !ok || kind != 1 {
		return errors.New("lyra: unsupported file-channel credential group")
	}
	credential, err := shareUniqueBytesIn(fields, 3)
	if err != nil {
		return errors.New("lyra: missing file-channel credential")
	}
	credentialFields, err := parseFieldsLimit(credential, 2048)
	if err != nil {
		return errors.New("lyra: malformed file-channel credential")
	}
	if kind, ok := integerField(credential, 1); !ok || kind != 2 {
		return errors.New("lyra: unsupported file-channel credential type")
	}
	proof, err := shareUniqueBytesIn(credentialFields, 3)
	if err != nil {
		return errors.New("lyra: missing file-channel proof")
	}
	proofFields, err := parseFieldsLimit(proof, 2048)
	if err != nil {
		return errors.New("lyra: malformed file-channel proof")
	}
	challenge, err := shareUniqueBytesIn(proofFields, 1)
	if err != nil || len(challenge) != 32 {
		return errors.New("lyra: invalid file-channel challenge")
	}
	signature, err := shareUniqueBytesIn(proofFields, 2)
	if err != nil || len(signature) == 0 || len(signature) > 256 {
		return errors.New("lyra: invalid file-channel signature")
	}
	key, err := sharePeerKey(peerCert)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(challenge)
	if !ecdsa.VerifyASN1(key, digest[:], signature) {
		return errors.New("lyra: file-channel peer signature failed")
	}
	return nil
}

// decodeShareSyncIncoming parses one plaintext file-channel Sync request.
// destination is 0 for a phone-initiated request and this side's logical
// channel id for the phone's response to an outgoing share.
func decodeShareSyncIncoming(logical []byte, sessionKey []byte, peerCert *x509.Certificate, destination uint8) (*fileIncoming, error) {
	if len(sessionKey) != 32 {
		return nil, nil
	}
	fields, err := parseFieldsLimit(logical, 4096)
	if err != nil {
		return nil, nil
	}
	if flag, _ := integerField(logical, 4); flag != 0 {
		return nil, nil
	}
	inner, err := shareUniqueBytesIn(fields, 5)
	if err != nil {
		return nil, nil
	}
	if kind, _ := integerField(inner, 1); kind != logicalKindSync {
		return nil, nil
	}
	sync, ok := bytesField(inner, 6)
	if !ok {
		return nil, errors.New("lyra: malformed file-channel sync info")
	}
	syncFields, err := parseFieldsLimit(sync, 4096)
	if err != nil {
		return nil, errors.New("lyra: malformed file-channel sync info")
	}
	var serviceName []byte
	haveService := false
	for _, f := range syncFields {
		if f.id != 4 {
			continue
		}
		if f.wireType != 2 {
			return nil, errors.New("lyra: invalid file-channel service name")
		}
		if haveService {
			return nil, errors.New("lyra: duplicate file-channel service name")
		}
		serviceName = f.bytes
		haveService = true
	}
	var service string
	switch {
	case len(serviceName) == 0:
		if destination == 0 {
			return nil, nil
		}
		// A server's sync response need not echo the requested service name;
		// the credential and enrolled peer signature still authenticate it.
		service = sharePhoneService
	case string(serviceName) == sharePCService:
		service = sharePCService
	case string(serviceName) == sharePhoneService:
		service = sharePhoneService
	case isClipboardFileService(string(serviceName)):
		service = string(serviceName)
	default:
		return nil, nil
	}
	if dest, _ := integerField(logical, 2); dest != uint64(destination) {
		return nil, errors.New("lyra: unexpected file-channel destination")
	}
	rawPeer, _ := integerField(logical, 1)
	if rawPeer > 0xff || uint8(rawPeer) <= 1 {
		return nil, errors.New("lyra: invalid file-channel source")
	}
	rawNonce, ok := integerField(logical, 3)
	if !ok || rawNonce > math.MaxUint32 {
		return nil, errors.New("lyra: missing channel nonce")
	}
	encrypted, err := shareUniqueBytesIn(syncFields, 6)
	if err != nil || len(encrypted) < 28 || len(encrypted) > 2048 {
		return nil, fmt.Errorf("lyra: invalid file-channel credential size (err=%v len=%d syncFields=%d)", err, len(encrypted), len(syncFields))
	}
	clear, err := aesGCMOpen(sessionKey, encrypted)
	if err != nil {
		return nil, errors.New("lyra: file-channel credential authentication failed")
	}
	if err := verifyShareProof(clear, peerCert); err != nil {
		return nil, err
	}
	return &fileIncoming{peerID: uint8(rawPeer), nonce: uint32(rawNonce), service: service}, nil
}

// encodeShareSyncReply builds the LogicalInner (kind 5 Sync) that proves this
// device's identity over the live session key.
func encodeShareSyncReply(sessionKey []byte, creds *credentials, uid, service string) ([]byte, error) {
	if len(sessionKey) != 32 || creds == nil || creds.deviceKey == nil {
		return nil, errors.New("lyra: missing session key for share channel")
	}
	if !shareSupportedService(service) {
		return nil, errors.New("lyra: unsupported share service")
	}
	challenge, err := randomBytes(32)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(challenge)
	signature, err := ecdsa.SignASN1(rand.Reader, creds.deviceKey, digest[:])
	if err != nil {
		return nil, fmt.Errorf("lyra: file-channel challenge signature failed: %w", err)
	}
	proof := appendBytesField(nil, 1, challenge)
	proof = appendBytesField(proof, 2, signature)
	credential := appendIntegerField(nil, 1, 2)
	credential = appendBytesField(credential, 3, proof)
	group := appendIntegerField(nil, 1, 1)
	group = appendBytesField(group, 3, credential)
	encrypted, err := aesGCMSeal(sessionKey, group)
	if err != nil {
		return nil, err
	}
	salt, err := randomBytes(8)
	if err != nil {
		return nil, err
	}
	uidDigest := sha256.Sum256([]byte(uid))
	hash := sha256.New()
	hash.Write(salt)
	hash.Write(uidDigest[:])
	feature := appendBytesField(nil, 1, salt)
	feature = appendBytesField(feature, 2, hash.Sum(nil))
	sync := appendIntegerField(nil, 1, shareTimeoutMS)
	sync = appendIntegerField(sync, 2, shareTrust)
	sync = appendIntegerField(sync, 3, 1)
	sync = appendBytesField(sync, 4, []byte(service))
	sync = appendBytesField(sync, 5, feature)
	sync = appendBytesField(sync, 6, encrypted)
	return wrapLogicalInner(logicalKindSync, 6, sync), nil
}

// --- PortBinding -----------------------------------------------------------

type shareFilePortBinding struct {
	clientID    uint32
	transferKey [32]byte
	userKey     [32]byte
}

// parseShareFilePortBinding extracts the bulk keys committed inside the encrypted
// ServiceRequest user_data; the later plaintext port request must match them.
func parseShareFilePortBinding(user []byte) (shareFilePortBinding, error) {
	var out shareFilePortBinding
	if len(user) > 4096 {
		return out, errors.New("lyra: oversized bulk user info")
	}
	userFields, err := parseFieldsLimit(user, 4096)
	if err != nil {
		return out, errors.New("lyra: malformed bulk user info")
	}
	platform, ok := integerField(user, 1)
	if !ok || (platform != 1 && platform != 5) {
		return out, errors.New("lyra: unsupported bulk peer platform")
	}
	config, err := shareUniqueBytesIn(userFields, 10)
	if err != nil || len(config) > 4096 {
		return out, errors.New("lyra: missing bulk user config")
	}
	configFields, err := parseFieldsLimit(config, 4096)
	if err != nil {
		return out, errors.New("lyra: malformed bulk user config")
	}
	clientID, ok := integerField(config, 1)
	if !ok || clientID > math.MaxUint32 {
		return out, errors.New("lyra: missing bulk client ID")
	}
	transferKey, err := shareUniqueBytesIn(configFields, 4)
	if err != nil || len(transferKey) != 32 {
		return out, errors.New("lyra: missing bulk transfer key")
	}
	userKey, err := shareUniqueBytesIn(configFields, 5)
	if err != nil || len(userKey) != 32 {
		return out, errors.New("lyra: missing bulk user key")
	}
	out.clientID = uint32(clientID)
	copy(out.transferKey[:], transferKey)
	copy(out.userKey[:], userKey)
	return out, nil
}

type sharePortRequest struct {
	clientID    uint32
	channelType uint32
	token       uint32
	transferKey [32]byte
	userKey     [32]byte
}

// verify checks the plaintext PeerPortRequest against the authenticated
// commitment.
func (b shareFilePortBinding) verify(request sharePortRequest) error {
	if request.channelType != 1 || b.clientID != request.clientID {
		return errors.New("lyra: bulk control identity differs from authenticated request")
	}
	keysMatch := subtle.ConstantTimeCompare(b.transferKey[:], request.transferKey[:]) == 1 &&
		subtle.ConstantTimeCompare(b.userKey[:], request.userKey[:]) == 1
	if !keysMatch {
		return errors.New("lyra: bulk control keys differ from authenticated request")
	}
	return nil
}

func decodeSharePortRequest(body []byte) (sharePortRequest, error) {
	var out sharePortRequest
	if len(body) > 512 {
		return out, errors.New("lyra: oversized peer-port request")
	}
	fields, err := parseFieldsLimit(body, 512)
	if err != nil {
		return out, errors.New("lyra: malformed peer-port request")
	}
	clientID, err := shareUniqueIntegerIn(fields, 1)
	if err != nil || clientID == 0 || clientID > math.MaxInt32 {
		return out, errors.New("lyra: invalid bulk client ID")
	}
	channelType, err := shareUniqueIntegerIn(fields, 2)
	if err != nil || channelType != 1 {
		return out, errors.New("lyra: unsupported bulk transport type")
	}
	// Native protobuf int32 encodes a negative nonce as a sign-extended
	// ten-byte varint; preserve its 32-bit pattern.
	token, err := shareUniqueIntegerIn(fields, 3)
	if err != nil {
		return out, errors.New("lyra: missing bulk nonce")
	}
	if token > math.MaxUint32 && token < 0xffffffff80000000 {
		return out, errors.New("lyra: invalid bulk nonce width")
	}
	transferKey, err := shareUniqueBytesIn(fields, 4)
	if err != nil || len(transferKey) != 32 {
		return out, errors.New("lyra: invalid bulk transfer key")
	}
	userKey, err := shareUniqueBytesIn(fields, 5)
	if err != nil || len(userKey) != 32 {
		return out, errors.New("lyra: invalid bulk user key")
	}
	out.clientID = uint32(clientID)
	out.channelType = uint32(channelType)
	out.token = uint32(token)
	copy(out.transferKey[:], transferKey)
	copy(out.userKey[:], userKey)
	return out, nil
}

// encodeShareControl builds the 16-byte ChannelControl header plus body.
func encodeShareControl(kind uint8, messageID uint16, body []byte) ([]byte, error) {
	size := channelControlHeaderLen + len(body)
	if size > 0xffff {
		return nil, fmt.Errorf("lyra: share control too large: %d bytes", size)
	}
	out := make([]byte, channelControlHeaderLen, size)
	out[0] = channelControlHeaderLen
	out[2] = kind
	out[3] = channelControlHeaderLen
	binary.BigEndian.PutUint16(out[4:6], uint16(size))
	if messageID != 0 {
		out[6] = 0x12
		binary.BigEndian.PutUint16(out[7:9], messageID)
	}
	return append(out, body...), nil
}

func encodeSharePortRequest(clientID, nonce uint32, transferKey, userKey []byte) ([]byte, error) {
	if len(transferKey) != 32 || len(userKey) != 32 || clientID == 0 || clientID > math.MaxInt32 {
		return nil, errors.New("lyra: invalid share port request")
	}
	body := appendIntegerField(nil, 1, uint64(clientID))
	body = appendIntegerField(body, 2, 1)
	body = appendIntegerField(body, 3, uint64(nonce))
	body = appendBytesField(body, 4, transferKey)
	body = appendBytesField(body, 5, userKey)
	return encodeShareControl(2, 0, body)
}

func encodeSharePortResponse(clientID, serverID uint32, port uint16) ([]byte, error) {
	if serverID == 0 || port == 0 || clientID == 0 || clientID > math.MaxInt32 {
		return nil, errors.New("lyra: invalid bulk listener")
	}
	body := appendIntegerField(nil, 1, uint64(clientID))
	body = appendIntegerField(body, 2, uint64(serverID))
	body = appendIntegerField(body, 3, uint64(port))
	body = appendIntegerField(body, 5, 1)
	return encodeShareControl(3, 0, body)
}

// encodeShareSenderRequest builds the LogicalInner ServiceRequest that opens
// an outgoing share on the phone's transfer service. It mirrors
// share_sender.rs logical_request() including the Express link envelope that
// the phone's listener requires in UserInfo.userData.
func encodeShareSenderRequest(clientID uint32, key, userKey []byte) ([]byte, error) {
	if len(key) != 32 || len(userKey) != 32 || clientID == 0 {
		return nil, errors.New("lyra: invalid share request keys")
	}
	config := appendIntegerField(nil, 1, uint64(clientID))
	config = appendBytesField(config, 4, key)
	config = appendBytesField(config, 5, userKey)

	inner, err := encodeTLV(5, 0, nil)
	if err != nil {
		return nil, err
	}
	link, err := tlvUnion(1, tlvKindUnionU, inner)
	if err != nil {
		return nil, err
	}
	user := appendIntegerField(nil, 1, 5)
	user = appendBytesField(user, 2, []byte(sharePCPackage))
	user = appendBytesField(user, 4, []byte(base64.StdEncoding.EncodeToString(link)))
	user = appendBytesField(user, 10, config)

	body := appendIntegerField(nil, 1, 1)
	body = appendBytesField(body, 2, []byte(sharePhoneService))
	body = appendBytesField(body, 3, user)
	body = appendIntegerField(body, 4, shareTrust)
	body = appendIntegerField(body, 5, 10000)
	body = appendIntegerField(body, 6, 128)
	body = appendIntegerField(body, 7, 1)
	out := appendIntegerField(nil, 1, 1)
	out = appendBytesField(out, 2, body)
	return out, nil
}

// decodeShareServiceResponse returns the status code from a ServiceResponse
// LogicalInner body ({1:0, 3:{1:0}}).
func decodeShareServiceResponse(inner []byte) (uint32, error) {
	body, ok := bytesField(inner, 3)
	if !ok {
		return 0, errors.New("lyra: missing share service response")
	}
	code, _ := integerField(body, 1)
	if code > math.MaxUint32 {
		return 0, errors.New("lyra: invalid share service response code")
	}
	return uint32(code), nil
}

// decodeShareControlPayload decrypts a 0x29 file-channel payload with the
// session key: [slot, mode, ...]. Mode 1 is AES-GCM; mode 0 is plaintext.
func decodeShareControlPayload(body []byte, sessionKey []byte) ([]byte, error) {
	if len(body) < 2 {
		return nil, errors.New("lyra: truncated share control frame")
	}
	switch body[1] {
	case 1:
		if len(body) < 2+28 {
			return nil, errors.New("lyra: truncated encrypted share control")
		}
		return aesGCMOpen(sessionKey, body[2:])
	case 0:
		return body[2:], nil
	default:
		return nil, fmt.Errorf("lyra: unexpected share control mode %d", body[1])
	}
}

// encodeShareCloseFrame builds the 0x11 logical Close response for a share
// channel, used when this side aborts an active share.
func encodeShareCloseFrame(local, remote uint8, full uint32, reason uint64) ([]byte, error) {
	return encodeLogicalFrame(logicalEnvelope{
		local:  local,
		remote: remote,
		full:   full,
		body:   encodeLogicalClose(reason),
	})
}
