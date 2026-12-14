package lyra

import "errors"

// Account-pair AuthExchange / AuthEnvelope codec for logical service channels.
// The outer logical envelope carries AuthExchange (LogicalInner field 7) whose
// payload is an AuthEnvelope with family=2, subkind=4 and a PairAuthMessage.
var errAuthEnvelope = errors.New("lyra: malformed auth envelope")

const (
	authFamilyPair    uint64 = 2
	authSubkindCommon uint64 = 4

	authPairClientNotify   uint64 = 1
	authPairServerNotify   uint64 = 2
	authPairClientFinished uint64 = 3
	authPairServerFinished uint64 = 4

	pairCapability uint64 = 16
	pairCipher     uint64 = 8
)

type encryptionSuite struct {
	id         uint64
	nonce      []byte
	capability uint64
	cipher     uint64
	pointKind  uint64
	point      []byte
}

type authEnvelope struct {
	family              uint64
	subkind             uint64
	pairKind            uint64
	suite               *encryptionSuite
	encryptedCredential []byte
	encryptedProof      []byte
	hasProof            bool
}

func encodeEncryptionSuite(suite encryptionSuite) []byte {
	out := appendIntegerField(nil, 1, suite.id)
	out = appendBytesField(out, 2, suite.nonce)
	out = appendIntegerField(out, 3, suite.capability)
	out = appendIntegerField(out, 4, suite.cipher)
	point := appendIntegerField(nil, 1, suite.pointKind)
	point = appendBytesField(point, 2, suite.point)
	out = appendBytesField(out, 5, point)
	return out
}

func decodeEncryptionSuite(data []byte) (encryptionSuite, error) {
	var out encryptionSuite
	if value, ok := integerField(data, 1); ok {
		out.id = value
	}
	nonce, ok := bytesField(data, 2)
	if !ok {
		return out, errAuthEnvelope
	}
	out.nonce = append([]byte(nil), nonce...)
	if value, ok := integerField(data, 3); ok {
		out.capability = value
	}
	if value, ok := integerField(data, 4); ok {
		out.cipher = value
	}
	point, ok := bytesField(data, 5)
	if !ok {
		return out, errAuthEnvelope
	}
	if value, ok := integerField(point, 1); ok {
		out.pointKind = value
	}
	pointData, ok := bytesField(point, 2)
	if !ok {
		return out, errAuthEnvelope
	}
	out.point = append([]byte(nil), pointData...)
	return out, nil
}

func encodeAuthFlag() []byte {
	return appendIntegerField(nil, 1, 1)
}

func wrapPairEnvelope(pairKind uint64, bodyField uint32, body []byte) []byte {
	pair := appendIntegerField(nil, 1, pairKind)
	pair = appendBytesField(pair, bodyField, body)
	envelope := appendIntegerField(nil, 1, authFamilyPair)
	envelope = appendIntegerField(envelope, 2, authSubkindCommon)
	envelope = appendBytesField(envelope, 6, pair)
	return envelope
}

func encodePairClientNotify(nonce []byte, point []byte) []byte {
	suite := encryptionSuite{
		id:         1,
		nonce:      nonce,
		capability: pairCapability,
		cipher:     pairCipher,
		pointKind:  1,
		point:      point,
	}
	notify := appendBytesField(nil, 1, encodeEncryptionSuite(suite))
	notify = appendBytesField(notify, 2, encodeAuthFlag())
	notify = appendBytesField(notify, 3, encodeAuthFlag())
	return wrapPairEnvelope(authPairClientNotify, 2, notify)
}

func encodePairServerNotify(suite encryptionSuite, encryptedCredential []byte) []byte {
	notify := appendBytesField(nil, 1, encodeEncryptionSuite(suite))
	notify = appendBytesField(notify, 2, encryptedCredential)
	notify = appendBytesField(notify, 3, encodeAuthFlag())
	notify = appendBytesField(notify, 4, encodeAuthFlag())
	return wrapPairEnvelope(authPairServerNotify, 3, notify)
}

func encodePairClientFinished(encryptedCredential []byte) []byte {
	finished := appendBytesField(nil, 1, encryptedCredential)
	return wrapPairEnvelope(authPairClientFinished, 4, finished)
}

func encodePairServerFinished(encryptedProof []byte) []byte {
	proof := appendBytesField(nil, 1, encryptedProof)
	return wrapPairEnvelope(authPairServerFinished, 5, proof)
}

func decodeAuthEnvelope(data []byte) (authEnvelope, error) {
	var out authEnvelope
	if _, err := parseFields(data); err != nil {
		return out, errAuthEnvelope
	}
	out.family, _ = integerField(data, 1)
	out.subkind, _ = integerField(data, 2)
	if out.subkind == 1 {
		return out, errors.New("lyra: phone rejected account authentication")
	}
	if out.family != authFamilyPair || out.subkind != authSubkindCommon {
		return out, errAuthEnvelope
	}
	pair, ok := bytesField(data, 6)
	if !ok {
		return out, errAuthEnvelope
	}
	out.pairKind, _ = integerField(pair, 1)
	switch out.pairKind {
	case authPairClientNotify, authPairServerNotify:
		field := uint32(2)
		if out.pairKind == authPairServerNotify {
			field = 3
		}
		body, ok := bytesField(pair, field)
		if !ok {
			return out, errAuthEnvelope
		}
		suite, ok := bytesField(body, 1)
		if !ok {
			return out, errAuthEnvelope
		}
		decoded, err := decodeEncryptionSuite(suite)
		if err != nil {
			return out, err
		}
		out.suite = &decoded
		if out.pairKind == authPairServerNotify {
			credential, ok := bytesField(body, 2)
			if !ok {
				return out, errAuthEnvelope
			}
			out.encryptedCredential = append([]byte(nil), credential...)
		}
	case authPairClientFinished:
		body, ok := bytesField(pair, 4)
		if !ok {
			return out, errAuthEnvelope
		}
		credential, ok := bytesField(body, 1)
		if !ok {
			return out, errAuthEnvelope
		}
		out.encryptedCredential = append([]byte(nil), credential...)
	case authPairServerFinished:
		body, ok := bytesField(pair, 5)
		if !ok {
			return out, errAuthEnvelope
		}
		proof, ok := bytesField(body, 1)
		if !ok {
			return out, errAuthEnvelope
		}
		out.encryptedProof = append([]byte(nil), proof...)
		out.hasProof = true
	default:
		return out, errAuthEnvelope
	}
	return out, nil
}

// encodeAuthExchange wraps an AuthEnvelope payload in LogicalInner.auth's
// AuthExchange message (kind is always 1 for account pairing).
func encodeAuthExchange(payload []byte) []byte {
	out := appendIntegerField(nil, 1, 1)
	out = appendBytesField(out, 2, payload)
	return out
}

func decodeAuthExchange(data []byte) (payload []byte, err error) {
	payload, ok := bytesField(data, 2)
	if !ok {
		return nil, errAuthEnvelope
	}
	return payload, nil
}
