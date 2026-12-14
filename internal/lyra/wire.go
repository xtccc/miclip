package lyra

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// Bounded parsers for the two on-wire formats used by Lyra:
//
//   - protobuf-style TLV fields (device info, auth, logical messages, networking)
//   - the 24-byte KCP-lite segment header.
//
// Every parser returns an error on malformed or oversized input; callers must
// not grow allocations based on unvalidated length prefixes.

const (
	// maxWireInput bounds a single TLV blob (128 KiB), matching the Rust
	// wire::fields limit.
	maxWireInput = 131072
	// maxWireFields bounds field count so hostile input cannot force large
	// allocations.
	maxWireFields = 1024
	// maxWireID is the largest protobuf field number we accept.
	maxWireID = 536870911

	frameHeaderSize = 4

	kcpHeaderSize   = 24
	kcpMagic        = 0x12345678
	kcpCommandPush  = 81
	kcpCommandAck   = 82
	kcpCommandWask  = 83
	kcpCommandWin   = 84
	kcpSendWindow   = 128
	kcpReceiveLimit = 32
)

var (
	errWireTruncated = errors.New("lyra: truncated TLV field")
	errWireMalformed = errors.New("lyra: malformed TLV field")
	errWireBounds    = errors.New("lyra: TLV bounds exceeded")
	errFrame         = errors.New("lyra: malformed frame")
	errSegment       = errors.New("lyra: malformed KCP segment")
)

// wireField is one decoded TLV field. Only one of integer/bytes is meaningful,
// selected by wireType (0 = integer, 1/2/5 = bytes, fixed widths included).
type wireField struct {
	id       uint32
	wireType int
	integer  uint64
	bytes    []byte
}

func readVarint(input []byte, pos *int) (uint64, error) {
	var result uint64
	for i := 0; i < 10; i++ {
		if *pos >= len(input) {
			return 0, errWireTruncated
		}
		b := input[*pos]
		*pos++
		if i == 9 && b > 1 {
			return 0, errWireMalformed
		}
		result |= uint64(b&0x7f) << (7 * i)
		if b&0x80 == 0 {
			return result, nil
		}
	}
	return 0, errWireMalformed
}

func appendVarint(out []byte, value uint64) []byte {
	for value > 127 {
		out = append(out, byte(value)|0x80)
		value >>= 7
	}
	return append(out, byte(value))
}

// appendIntegerField appends a varint field (wire type 0).
func appendIntegerField(out []byte, id uint32, value uint64) []byte {
	out = appendVarint(out, uint64(id)<<3)
	return appendVarint(out, value)
}

// appendBytesField appends a length-delimited field (wire type 2).
func appendBytesField(out []byte, id uint32, value []byte) []byte {
	out = appendVarint(out, uint64(id)<<3|2)
	out = appendVarint(out, uint64(len(value)))
	return append(out, value...)
}

func parseFields(input []byte) ([]wireField, error) {
	return parseFieldsLimit(input, maxWireInput)
}

// parseFieldsLimit mirrors the Rust decoder: at most maximum bytes, at most
// maxWireFields fields, only wire types 0, 1, 2 and 5. Groups are rejected.
func parseFieldsLimit(input []byte, maximum int) ([]wireField, error) {
	if maximum < 0 || len(input) > maximum {
		return nil, errWireBounds
	}
	fields := make([]wireField, 0, 8)
	pos := 0
	for pos < len(input) {
		if len(fields) == maxWireFields {
			return nil, errWireBounds
		}
		key, err := readVarint(input, &pos)
		if err != nil {
			return nil, err
		}
		id := key >> 3
		if id == 0 || id > maxWireID {
			return nil, errWireMalformed
		}
		field := wireField{id: uint32(id), wireType: int(key & 7)}
		switch field.wireType {
		case 0:
			value, err := readVarint(input, &pos)
			if err != nil {
				return nil, err
			}
			field.integer = value
		case 1, 2, 5:
			var length uint64
			switch field.wireType {
			case 1:
				length = 8
			case 5:
				length = 4
			default:
				value, err := readVarint(input, &pos)
				if err != nil {
					return nil, err
				}
				length = value
			}
			if length > uint64(len(input)-pos) {
				return nil, errWireTruncated
			}
			end := pos + int(length)
			field.bytes = input[pos:end]
			pos = end
		default:
			return nil, errWireMalformed
		}
		fields = append(fields, field)
	}
	return fields, nil
}

// bytesField returns the last length-delimited field with the given id, as the
// Rust wire::bytes_field does.
func bytesField(input []byte, id uint32) ([]byte, bool) {
	fields, err := parseFields(input)
	if err != nil {
		return nil, false
	}
	for i := len(fields) - 1; i >= 0; i-- {
		if fields[i].wireType == 2 && fields[i].id == id {
			return fields[i].bytes, true
		}
	}
	return nil, false
}

// integerField returns the first varint field with the given id.
func integerField(input []byte, id uint32) (uint64, bool) {
	fields, err := parseFields(input)
	if err != nil {
		return 0, false
	}
	for _, field := range fields {
		if field.wireType == 0 && field.id == id {
			return field.integer, true
		}
	}
	return 0, false
}

func hasIntegerField(input []byte, id uint32, value uint64) bool {
	got, ok := integerField(input, id)
	return ok && got == value
}

// containsIntegerField mirrors Rust's Field::contains: any matching varint
// counts, not just the first occurrence of the id.
func containsIntegerField(input []byte, id uint32, value uint64) bool {
	fields, err := parseFields(input)
	if err != nil {
		return false
	}
	for _, field := range fields {
		if field.wireType == 0 && field.id == id && field.integer == value {
			return true
		}
	}
	return false
}

// nestedField walks a chain of length-delimited fields, like handshake.rs
// nested(). It is the safe way to address deep handshake structures.
func nestedField(input []byte, path ...uint32) ([]byte, bool) {
	cur := input
	for _, id := range path {
		next, ok := bytesField(cur, id)
		if !ok {
			return nil, false
		}
		cur = next
	}
	return cur, true
}

// --- frames -------------------------------------------------------------

// encodeFrame builds the thin Lyra frame:
//
//	kind u8 | 4 u8 | len_be16 | body
//
// len includes the four header bytes.
func encodeFrame(kind byte, body []byte) ([]byte, error) {
	size := len(body) + frameHeaderSize
	if size > 0xffff {
		return nil, fmt.Errorf("lyra: frame body too large: %d bytes", len(body))
	}
	out := make([]byte, frameHeaderSize, size)
	out[0] = kind
	out[1] = 4
	binary.BigEndian.PutUint16(out[2:4], uint16(size))
	return append(out, body...), nil
}

// decodeFrame validates and splits a frame. It rejects both truncation and
// trailing bytes so one KCP message always maps to exactly one frame.
func decodeFrame(data []byte) (byte, []byte, error) {
	if len(data) < frameHeaderSize || data[1] != 4 {
		return 0, nil, errFrame
	}
	size := int(binary.BigEndian.Uint16(data[2:4]))
	if size < frameHeaderSize || size != len(data) {
		return 0, nil, errFrame
	}
	return data[0], data[frameHeaderSize:], nil
}

// --- KCP-lite segments --------------------------------------------------

type kcpSegment struct {
	command   byte
	fragment  byte
	window    uint16
	timestamp uint32
	sequence  uint32
	next      uint32
	body      []byte
}

// parseSegments decodes one or more concatenated 24-byte-header segments.
func parseSegments(input []byte) ([]kcpSegment, error) {
	if len(input) == 0 || len(input) > 65535 {
		return nil, errSegment
	}
	var out []kcpSegment
	pos := 0
	for pos < len(input) {
		if len(input)-pos < kcpHeaderSize {
			return nil, errSegment
		}
		header := input[pos : pos+kcpHeaderSize]
		if binary.LittleEndian.Uint32(header[0:4]) != kcpMagic {
			return nil, errSegment
		}
		command := header[4]
		if command < kcpCommandPush || command > kcpCommandWin {
			return nil, errSegment
		}
		length := binary.LittleEndian.Uint32(header[20:24])
		remaining := len(input) - pos - kcpHeaderSize
		if uint64(length) > uint64(remaining) {
			return nil, errSegment
		}
		end := pos + kcpHeaderSize + int(length)
		out = append(out, kcpSegment{
			command:   command,
			fragment:  header[5],
			window:    binary.LittleEndian.Uint16(header[6:8]),
			timestamp: binary.LittleEndian.Uint32(header[8:12]),
			sequence:  binary.LittleEndian.Uint32(header[12:16]),
			next:      binary.LittleEndian.Uint32(header[16:20]),
			body:      input[pos+kcpHeaderSize : end],
		})
		pos = end
	}
	return out, nil
}

// kcpPacket builds one segment. The Rust implementation always writes a
// window of 128 and fragments are patched in by the sender afterwards.
func kcpPacket(command, fragment byte, timestamp, sequence, next uint32, body []byte) []byte {
	out := make([]byte, kcpHeaderSize, kcpHeaderSize+len(body))
	binary.LittleEndian.PutUint32(out[0:4], kcpMagic)
	out[4] = command
	out[5] = fragment
	binary.LittleEndian.PutUint16(out[6:8], kcpSendWindow)
	binary.LittleEndian.PutUint32(out[8:12], timestamp)
	binary.LittleEndian.PutUint32(out[12:16], sequence)
	binary.LittleEndian.PutUint32(out[16:20], next)
	binary.LittleEndian.PutUint32(out[20:24], uint32(len(body)))
	return append(out, body...)
}
