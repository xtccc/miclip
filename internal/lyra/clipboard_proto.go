package lyra

import (
	"errors"
)

// UniversalClipboard control protobuf (features.proto) encoder/decoder.
const (
	clipboardKindTextRequest    uint64 = 0
	clipboardKindTextResponse   uint64 = 2
	clipboardKindFileInfoReq    uint64 = 1
	clipboardKindFileInfoResp   uint64 = 3
	clipboardKindFileContentReq uint64 = 4
	clipboardKindFileFailure    uint64 = 5
)

var errClipboardEnvelope = errors.New("lyra: malformed clipboard envelope")

type clipboardTextRequest struct {
	sequence uint32
	item     uint64
	code     uint32
}

type clipboardTextResponse struct {
	sequence uint32
	item     uint64
	code     uint32
	status   uint64
	text     string
}

type clipboardEnvelope struct {
	kind         uint64
	textRequest  *clipboardTextRequest
	textResponse *clipboardTextResponse
}

// encodeClipboardTextRequest encodes ClipboardEnvelope{kind=0, text_request}.
// Explicit initial values are emitted because the phone's proto2 receiver
// expects set optionals (kind=0 is semantically significant).
func encodeClipboardTextRequest(sequence uint32, item uint64, code uint32) []byte {
	request := appendIntegerField(nil, 1, uint64(sequence))
	request = appendIntegerField(request, 2, item)
	request = appendIntegerField(request, 3, uint64(code))

	envelope := appendIntegerField(nil, 1, clipboardKindTextRequest)
	envelope = appendBytesField(envelope, 2, request)
	return envelope
}

// encodeClipboardTextResponse is the phone/server side encoder, used by tests
// and available for future local clipboard serving.
func encodeClipboardTextResponse(response clipboardTextResponse) []byte {
	body := appendIntegerField(nil, 1, uint64(response.sequence))
	body = appendIntegerField(body, 2, response.item)
	body = appendIntegerField(body, 3, uint64(response.code))
	body = appendIntegerField(body, 4, response.status)
	if response.text != "" {
		body = appendBytesField(body, 5, []byte(response.text))
	}
	envelope := appendIntegerField(nil, 1, clipboardKindTextResponse)
	envelope = appendBytesField(envelope, 4, body)
	return envelope
}

func decodeClipboardEnvelope(data []byte) (clipboardEnvelope, error) {
	var out clipboardEnvelope
	fields, err := parseFields(data)
	if err != nil {
		return out, errClipboardEnvelope
	}
	kindFound := false
	for _, field := range fields {
		if field.wireType == 0 && field.id == 1 {
			out.kind = field.integer
			kindFound = true
		}
	}
	if !kindFound {
		// proto2 optional defaults 0; keep accepting a request without kind.
		out.kind = clipboardKindTextRequest
	}
	switch out.kind {
	case clipboardKindTextRequest:
		body, ok := bytesField(data, 2)
		if !ok {
			return out, errClipboardEnvelope
		}
		request := &clipboardTextRequest{}
		if value, ok := integerField(body, 1); ok {
			request.sequence = uint32(value)
		}
		if value, ok := integerField(body, 2); ok {
			request.item = value
		}
		if value, ok := integerField(body, 3); ok {
			request.code = uint32(value)
		}
		out.textRequest = request
	case clipboardKindTextResponse:
		body, ok := bytesField(data, 4)
		if !ok {
			return out, errClipboardEnvelope
		}
		response := &clipboardTextResponse{}
		if value, ok := integerField(body, 1); ok {
			response.sequence = uint32(value)
		}
		if value, ok := integerField(body, 2); ok {
			response.item = value
		}
		if value, ok := integerField(body, 3); ok {
			response.code = uint32(value)
		}
		if value, ok := integerField(body, 4); ok {
			response.status = value
		}
		if value, ok := bytesField(body, 5); ok {
			response.text = string(value)
		}
		out.textResponse = response
	default:
		// File/history envelopes are valid on the wire; expose only kind.
	}
	return out, nil
}
