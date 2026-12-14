package lyra

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// Logical channel envelope and service payload codecs (lyra.proto).

const (
	logicalKindServiceRequest  uint64 = 1
	logicalKindServiceResponse uint64 = 2
	logicalKindAck             uint64 = 3
	logicalKindClose           uint64 = 4
	logicalKindSync            uint64 = 5
	logicalKindAuth            uint64 = 6
	logicalKindUpgrade         uint64 = 7

	clipboardServicePhone = "com.milink.service:universalClipboard"
	clipboardTrustPair    = 16
	clipboardTimeoutMS    = 30000
	clipboardPlatform     = 2 // Windows sdk platform id used by the reference client

	channelControlHeaderLen = 16
)

var errLogicalEnvelope = errors.New("lyra: malformed logical envelope")

type logicalEnvelope struct {
	local     uint8
	remote    uint8
	full      uint32
	encrypted bool
	body      []byte
}

// encodeLogicalFrame builds a complete 0x11 frame:
//
//	mesh2 { frame { 1:local, 2:remote, 3:full, 4:encrypted, 5:body } }
func encodeLogicalFrame(env logicalEnvelope) ([]byte, error) {
	frame := appendIntegerField(nil, 1, uint64(env.local))
	if env.remote != 0 {
		frame = appendIntegerField(frame, 2, uint64(env.remote))
	}
	frame = appendIntegerField(frame, 3, uint64(env.full))
	if env.encrypted {
		frame = appendIntegerField(frame, 4, 1)
	}
	frame = appendBytesField(frame, 5, env.body)
	outer := appendBytesField(nil, 1, frame)
	return encodeFrame(0x11, appendBytesField(nil, 2, outer))
}

// decodeLogicalEnvelope decodes the body of a 0x11 frame (without the 4-byte
// frame header).
func decodeLogicalEnvelope(body []byte) (logicalEnvelope, error) {
	_, env, err := decodeLogicalEnvelopeRaw(body)
	return env, err
}

// decodeLogicalEnvelopeRaw also returns the raw logical message (fields
// 1..5), which file-channel Sync requests are verified against.
func decodeLogicalEnvelopeRaw(body []byte) ([]byte, logicalEnvelope, error) {
	var out logicalEnvelope
	outer, ok := bytesField(body, 2)
	if !ok {
		return nil, out, errLogicalEnvelope
	}
	frame, ok := bytesField(outer, 1)
	if !ok {
		return nil, out, errLogicalEnvelope
	}
	local, ok := integerField(frame, 1)
	if !ok || local > 0xff {
		return nil, out, errLogicalEnvelope
	}
	remote, _ := integerField(frame, 2)
	if remote > 0xff {
		return nil, out, errLogicalEnvelope
	}
	full, ok := integerField(frame, 3)
	if !ok || full > 0xffffffff {
		return nil, out, errLogicalEnvelope
	}
	encrypted, _ := integerField(frame, 4)
	inner, ok := bytesField(frame, 5)
	if !ok {
		return nil, out, errLogicalEnvelope
	}
	out.local = uint8(local)
	out.remote = uint8(remote)
	out.full = uint32(full)
	out.encrypted = encrypted != 0
	out.body = inner
	return frame, out, nil
}

func logicalFullFromFrameBody(body []byte) (uint32, bool) {
	env, err := decodeLogicalEnvelope(body)
	if err != nil {
		return 0, false
	}
	return env.full, true
}

func wrapLogicalInner(kind uint64, field uint32, payload []byte) []byte {
	inner := appendIntegerField(nil, 1, kind)
	return appendBytesField(inner, field, payload)
}

func encodeLogicalSync(timeoutMS, trust uint64, service string, uidFeature []byte) []byte {
	sync := appendIntegerField(nil, 1, timeoutMS)
	sync = appendIntegerField(sync, 2, trust)
	sync = appendBytesField(sync, 4, []byte(service))
	if len(uidFeature) > 0 {
		sync = appendBytesField(sync, 5, uidFeature)
	}
	return sync
}

func encodeUidFeature(nonce, digest []byte) []byte {
	out := appendBytesField(nil, 1, nonce)
	out = appendBytesField(out, 2, digest)
	return out
}

// encodeUserInfo encodes lyra.proto UserInfo used as ServiceRequest.user_data.
func encodeUserInfo(platform uint32, packageName string, userData []byte, version uint64) []byte {
	out := appendIntegerField(nil, 1, uint64(platform))
	if packageName != "" {
		out = appendBytesField(out, 2, []byte(packageName))
	}
	if len(userData) > 0 {
		out = appendBytesField(out, 4, userData)
	}
	out = appendIntegerField(out, 6, version)
	return out
}

func encodeServiceRequest(service string, userData []byte, trust, timeoutMS uint64) []byte {
	out := appendIntegerField(nil, 1, 1)
	out = appendBytesField(out, 2, []byte(service))
	if len(userData) > 0 {
		out = appendBytesField(out, 3, userData)
	}
	out = appendIntegerField(out, 4, trust)
	out = appendIntegerField(out, 5, timeoutMS)
	out = appendIntegerField(out, 7, 1)
	return out
}

type serviceRequestFields struct {
	version   uint64
	service   string
	userData  []byte
	trust     uint64
	timeoutMS uint64
	flag      uint64
}

func decodeServiceRequest(data []byte) (serviceRequestFields, error) {
	var out serviceRequestFields
	if _, err := parseFields(data); err != nil {
		return out, errLogicalEnvelope
	}
	out.version, _ = integerField(data, 1)
	service, ok := bytesField(data, 2)
	if !ok {
		return out, errLogicalEnvelope
	}
	out.service = string(service)
	out.userData, _ = bytesField(data, 3)
	out.trust, _ = integerField(data, 4)
	out.timeoutMS, _ = integerField(data, 5)
	out.flag, _ = integerField(data, 7)
	return out, nil
}

func encodeServiceResponse(status uint64, userData []byte, version uint64) []byte {
	out := appendIntegerField(nil, 1, status)
	if len(userData) > 0 {
		out = appendBytesField(out, 2, userData)
	}
	if version != 0 {
		out = appendIntegerField(out, 3, version)
	}
	return out
}

func decodeServiceResponse(data []byte) (uint64, error) {
	if _, err := parseFields(data); err != nil {
		return 0, errLogicalEnvelope
	}
	status, _ := integerField(data, 1)
	return status, nil
}

func encodeLogicalAckEmpty() []byte {
	inner := appendIntegerField(nil, 1, logicalKindAck)
	return appendBytesField(inner, 4, nil)
}

func encodeLogicalClose(reason uint64) []byte {
	closeBody := appendIntegerField(nil, 1, reason)
	inner := appendIntegerField(nil, 1, logicalKindClose)
	return appendBytesField(inner, 5, closeBody)
}

// --- SDK channel control packets (inside encrypted 0x29 data frames) ------

var errChannelControl = errors.New("lyra: malformed channel control")

type channelControl struct {
	kind uint8
	body []byte
}

func encodeChannelControl(kind uint8, body []byte) ([]byte, error) {
	size := channelControlHeaderLen + len(body)
	if size > 0xffff {
		return nil, fmt.Errorf("lyra: channel control too large: %d bytes", size)
	}
	out := make([]byte, channelControlHeaderLen, size)
	out[0] = channelControlHeaderLen
	out[2] = kind
	out[3] = channelControlHeaderLen
	binary.BigEndian.PutUint16(out[4:6], uint16(size))
	return append(out, body...), nil
}

func decodeChannelControl(packet []byte) (channelControl, error) {
	var out channelControl
	if len(packet) < channelControlHeaderLen || len(packet) > 0xffff {
		return out, errChannelControl
	}
	if packet[0] != channelControlHeaderLen || packet[1] != 0 || packet[3] != channelControlHeaderLen {
		return out, errChannelControl
	}
	if int(binary.BigEndian.Uint16(packet[4:6])) != len(packet) {
		return out, errChannelControl
	}
	if packet[2] < 1 || packet[2] > 7 {
		return out, errChannelControl
	}
	messageID := binary.BigEndian.Uint16(packet[7:9])
	if (packet[6] == 0) != (messageID == 0) {
		return out, errChannelControl
	}
	if packet[6] != 0 && packet[6] != 0x12 {
		return out, errChannelControl
	}
	for _, b := range packet[9:16] {
		if b != 0 {
			return out, errChannelControl
		}
	}
	out.kind = packet[2]
	out.body = packet[channelControlHeaderLen:]
	return out, nil
}

type peerPortRequest struct {
	id      uint64
	version uint64
	full    uint64
	key     []byte
}

func encodePeerPortRequest(id uint64, full uint32, key []byte) []byte {
	out := appendIntegerField(nil, 1, id)
	out = appendIntegerField(out, 2, 1)
	out = appendIntegerField(out, 3, uint64(full))
	out = appendBytesField(out, 4, key)
	return out
}

func decodePeerPortRequest(data []byte) (peerPortRequest, error) {
	var out peerPortRequest
	if _, err := parseFields(data); err != nil {
		return out, errChannelControl
	}
	id, ok := integerField(data, 1)
	if !ok {
		return out, errChannelControl
	}
	key, ok := bytesField(data, 4)
	if !ok {
		return out, errChannelControl
	}
	out.id = id
	out.version, _ = integerField(data, 2)
	out.full, _ = integerField(data, 3)
	out.key = append([]byte(nil), key...)
	return out, nil
}

type peerPortResponse struct {
	requestID uint64
	sdkID     uint32
	port      uint16
	version   uint64
}

func encodePeerPortResponse(requestID uint64, sdkID uint32, port uint16) []byte {
	out := appendIntegerField(nil, 1, requestID)
	out = appendIntegerField(out, 2, uint64(sdkID))
	out = appendIntegerField(out, 3, uint64(port))
	out = appendIntegerField(out, 5, 1)
	return out
}

func decodePeerPortResponse(data []byte) (peerPortResponse, error) {
	var out peerPortResponse
	if _, err := parseFields(data); err != nil {
		return out, errChannelControl
	}
	requestID, ok := integerField(data, 1)
	if !ok {
		return out, errChannelControl
	}
	sdkID, ok := integerField(data, 2)
	if !ok || sdkID > 0xffffffff {
		return out, errChannelControl
	}
	port, ok := integerField(data, 3)
	if !ok || port == 0 || port > 0xffff {
		return out, errChannelControl
	}
	out.requestID = requestID
	out.sdkID = uint32(sdkID)
	out.port = uint16(port)
	out.version, _ = integerField(data, 5)
	return out, nil
}

// encodeSDKDataFrame builds a 0x29 SDK data frame carrying an encrypted
// ChannelControl payload: [slot, 1] + ciphertext.
func encodeSDKDataFrame(slot uint8, ciphertext []byte) ([]byte, error) {
	body := make([]byte, 0, 2+len(ciphertext))
	body = append(body, slot, 1)
	body = append(body, ciphertext...)
	return encodeFrame(0x29, body)
}
