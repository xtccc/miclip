package lyra

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
)

// Bounded codecs for the directly-encrypted clipboard SDK event channel over
// the port-negotiated KCP socket, matching mi-clip file_transport.rs.
//
//	sealed packet: 81 04 | len_be16(total) | iv12 | ciphertext | tag16
//	TLV node:      kind_be16 | tag_be16 | len_be32 | value
//	union frame:   TLV(0x101, 0xffff, selected_tag_be16 || TLV(kind, tag, value))
const (
	fileTLVMaxPacket   = 65535
	fileTLVOverhead    = 4 + 12 + 16
	fileTLVMaxNodes    = 64
	fileTLVMaxChunk    = 16384
	fileTLVMaxStreamID = math.MaxInt32
	fileLongMaxFile    = int64(8) * 1024 * 1024 * 1024
)

var errFileTLV = errors.New("lyra: malformed bulk TLV frame")

type fileTLVNode struct {
	kind  uint16
	tag   uint16
	value []byte
}

func validFileTLV(kind uint16, length int) bool {
	switch kind {
	case 1, 6:
		return length == 1
	case 2, 7:
		return length == 2
	case 3, 8:
		return length == 4
	case 4, 9:
		return length == 8
	case 5, 0x100, 0x101:
		return true
	default:
		return false
	}
}

func decodeFileTLVNodes(input []byte) ([]fileTLVNode, error) {
	if len(input) > fileTLVMaxPacket {
		return nil, fmt.Errorf("%w: oversized TLV list", errFileTLV)
	}
	rest := input
	out := make([]fileTLVNode, 0, 8)
	for len(rest) > 0 {
		if len(out) >= fileTLVMaxNodes || len(rest) < 8 {
			return nil, fmt.Errorf("%w: invalid TLV list", errFileTLV)
		}
		kind := binary.BigEndian.Uint16(rest[0:2])
		tag := binary.BigEndian.Uint16(rest[2:4])
		length := binary.BigEndian.Uint32(rest[4:8])
		if uint64(length) > uint64(len(rest)-8) {
			return nil, fmt.Errorf("%w: truncated TLV value", errFileTLV)
		}
		if !validFileTLV(kind, int(length)) {
			return nil, fmt.Errorf("%w: unsupported TLV type or width", errFileTLV)
		}
		value := make([]byte, int(length))
		copy(value, rest[8:8+int(length)])
		out = append(out, fileTLVNode{kind: kind, tag: tag, value: value})
		rest = rest[8+int(length):]
	}
	return out, nil
}

func encodeFileTLV(kind, tag uint16, value []byte) ([]byte, error) {
	if len(value) > fileTLVMaxPacket-8 {
		return nil, fmt.Errorf("%w: oversized TLV value", errFileTLV)
	}
	if !validFileTLV(kind, len(value)) {
		return nil, fmt.Errorf("%w: unsupported TLV type or width", errFileTLV)
	}
	out := make([]byte, 8, 8+len(value))
	binary.BigEndian.PutUint16(out[0:2], kind)
	binary.BigEndian.PutUint16(out[2:4], tag)
	binary.BigEndian.PutUint32(out[4:8], uint32(len(value)))
	out = append(out, value...)
	return out, nil
}

func encodeFileUnion(tag, kind uint16, value []byte) ([]byte, error) {
	branch, err := encodeFileTLV(kind, tag, value)
	if err != nil {
		return nil, err
	}
	body := make([]byte, 0, 2+len(branch))
	body = binary.BigEndian.AppendUint16(body, tag)
	body = append(body, branch...)
	return encodeFileTLV(0x101, 0xffff, body)
}

// decodeFileFrame requires exactly one selected branch of the root union.
func decodeFileFrame(input []byte) (fileTLVNode, error) {
	root, err := decodeFileTLVNodes(input)
	if err != nil {
		return fileTLVNode{}, err
	}
	if len(root) != 1 || root[0].kind != 0x101 || root[0].tag != 0xffff {
		return fileTLVNode{}, fmt.Errorf("%w: invalid root", errFileTLV)
	}
	if len(root[0].value) < 2 {
		return fileTLVNode{}, fmt.Errorf("%w: missing union selector", errFileTLV)
	}
	selected := binary.BigEndian.Uint16(root[0].value[0:2])
	branches, err := decodeFileTLVNodes(root[0].value[2:])
	if err != nil {
		return fileTLVNode{}, err
	}
	if len(branches) != 1 || branches[0].tag != selected {
		return fileTLVNode{}, fmt.Errorf("%w: invalid union", errFileTLV)
	}
	return branches[0], nil
}

// sealBulkPacket encrypts one bulk channel message with the transfer key
// committed by the authenticated logical request.
func sealBulkPacket(key, plaintext []byte) ([]byte, error) {
	if len(plaintext) == 0 || len(plaintext) > fileTLVMaxPacket-fileTLVOverhead {
		return nil, errors.New("lyra: invalid bulk packet size")
	}
	encrypted, err := aesGCMSeal(key, plaintext)
	if err != nil {
		return nil, err
	}
	total := len(encrypted) + 4
	if total > fileTLVMaxPacket {
		return nil, errors.New("lyra: bulk packet too large")
	}
	out := make([]byte, 0, total)
	out = append(out, 0x81, 0x04)
	out = binary.BigEndian.AppendUint16(out, uint16(total))
	out = append(out, encrypted...)
	return out, nil
}

// openBulkPacket decodes one complete, unfragmented encrypted bulk packet.
func openBulkPacket(key, packet []byte) ([]byte, error) {
	if len(packet) < fileTLVOverhead+1 || len(packet) > fileTLVMaxPacket {
		return nil, errors.New("lyra: invalid bulk packet length")
	}
	header := 0
	switch {
	case len(packet) >= 4 && packet[0] == 0x81 && packet[1] == 0x04:
		header = 4
	case len(packet) >= 8 && packet[0] == 0x82 && (packet[1] == 0x58 || packet[1] == 0x18):
		if packet[4] != 0 || packet[5] != 0 || packet[6] != 0 || packet[7] != 1 {
			return nil, errors.New("lyra: multipart bulk packet requires reassembly")
		}
		header = 8
	default:
		return nil, fmt.Errorf("lyra: unsupported bulk packet header (%02x/%02x)", packet[0], packet[1])
	}
	if int(binary.BigEndian.Uint16(packet[2:4])) != len(packet) {
		return nil, errors.New("lyra: incomplete bulk packet")
	}
	if len(packet)-header < 28 {
		return nil, errors.New("lyra: truncated bulk packet")
	}
	return aesGCMOpen(key, packet[header:])
}

// validateFileDatagram mirrors file_transport.rs::validate_datagram: every
// KCP segment must use the fixed conversation and a supported command.
func validateFileDatagram(packet []byte) error {
	if len(packet) == 0 || len(packet) > fileTLVMaxPacket {
		return errors.New("lyra: invalid bulk datagram size")
	}
	count := 0
	rest := packet
	for len(rest) > 0 {
		count++
		if count > 64 || len(rest) < 24 {
			return errors.New("lyra: invalid reliable bulk segment")
		}
		if binary.LittleEndian.Uint32(rest[0:4]) != sdkKCPConv {
			return errors.New("lyra: unknown reliable bulk conversation")
		}
		command := rest[4]
		if command < 81 || command > 84 {
			return errors.New("lyra: unsupported reliable bulk command")
		}
		if rest[5] >= 128 {
			return errors.New("lyra: too many reliable bulk fragments")
		}
		length := binary.LittleEndian.Uint32(rest[20:24])
		if length > 2048 || uint64(length) > uint64(len(rest)-24) {
			return errors.New("lyra: invalid reliable bulk segment length")
		}
		if command != 81 && length != 0 {
			return errors.New("lyra: unexpected reliable bulk control payload")
		}
		rest = rest[24+int(length):]
	}
	return nil
}

// fileNegotiationReply answers the plaintext client-info frame that starts
// the SDK event socket. It negotiates framing only, never peer trust.
func fileNegotiationReply(input []byte, serverID uint32) ([]byte, bool, error) {
	branch, err := decodeFileFrame(input)
	if err != nil {
		return nil, false, err
	}
	if branch.kind != 0x100 || branch.tag != 0 {
		return nil, false, nil
	}
	fields, err := decodeFileTLVNodes(branch.value)
	if err != nil {
		return nil, false, err
	}
	if len(fields) != 3 {
		return nil, false, fmt.Errorf("%w: invalid client-info fields", errFileTLV)
	}
	integer := func(tag uint16) (uint32, error) {
		var found *fileTLVNode
		for i := range fields {
			if fields[i].tag == tag {
				if found != nil {
					return 0, fmt.Errorf("%w: duplicate client-info field", errFileTLV)
				}
				found = &fields[i]
			}
		}
		if found == nil || found.kind != 3 || len(found.value) != 4 {
			return 0, fmt.Errorf("%w: missing or invalid client-info field", errFileTLV)
		}
		return binary.BigEndian.Uint32(found.value), nil
	}
	id, err := integer(0)
	if err != nil {
		return nil, false, err
	}
	version, err := integer(1)
	if err != nil {
		return nil, false, err
	}
	maximum, err := integer(2)
	if err != nil {
		return nil, false, err
	}
	if serverID == 0 || id != serverID {
		return nil, false, errors.New("lyra: wrong bulk server identity")
	}
	if version != 1 {
		return nil, false, errors.New("lyra: unsupported bulk event protocol version")
	}
	if maximum < 32 || maximum > 0xff00 {
		return nil, false, errors.New("lyra: invalid bulk event packet limit")
	}
	serverIDBytes := binary.BigEndian.AppendUint32(nil, serverID)
	maximumBytes := binary.BigEndian.AppendUint32(nil, maximum)
	server, err := encodeFileTLV(3, 0, serverIDBytes)
	if err != nil {
		return nil, false, err
	}
	second, err := encodeFileTLV(3, 1, maximumBytes)
	if err != nil {
		return nil, false, err
	}
	reply, err := encodeFileUnion(4, 0x100, append(server, second...))
	if err != nil {
		return nil, false, err
	}
	return reply, true, nil
}

// sdkBytes wraps a direct protobuf ClipboardEnvelope reply.
func sdkBytes(reply []byte) ([]byte, error) {
	if len(reply) > 61440 {
		return nil, errors.New("lyra: oversized clipboard response")
	}
	body, err := encodeFileTLV(5, 0, reply)
	if err != nil {
		return nil, err
	}
	return encodeFileUnion(1, 0x100, body)
}

// sdkStream builds the SDK stream header (packet type 1) carrying length,
// MIME, name and an empty tag, matching the native synthetic encoder.
func sdkStream(id uint32, size int64, name, mime string) ([]byte, error) {
	if id == 0 || id > fileTLVMaxStreamID || size < 0 || size > fileLongMaxFile || !validClipboardName(name) {
		return nil, errors.New("lyra: invalid clipboard stream")
	}
	if len(mime) == 0 || len(mime) > 128 {
		return nil, errors.New("lyra: invalid file MIME")
	}
	for i := 0; i < len(mime); i++ {
		if mime[i] < 0x21 || mime[i] > 0x7e {
			return nil, errors.New("lyra: invalid file MIME")
		}
	}
	length := make([]byte, 8)
	binary.BigEndian.PutUint64(length, uint64(size))
	header, err := encodeFileTLV(4, 0, length)
	if err != nil {
		return nil, err
	}
	for _, item := range []struct {
		tag   uint16
		value []byte
	}{{1, []byte(mime)}, {2, []byte(name)}, {3, nil}} {
		part, err := encodeFileTLV(5, item.tag, item.value)
		if err != nil {
			return nil, err
		}
		header = append(header, part...)
	}
	detailTLV, err := encodeFileTLV(0x100, 0, header)
	if err != nil {
		return nil, err
	}
	payload := []byte{0, 0}
	payload = append(payload, detailTLV...)
	idBytes := binary.BigEndian.AppendUint32(nil, id)
	oneBytes := binary.BigEndian.AppendUint32(nil, 1)
	part0, err := encodeFileTLV(3, 0, idBytes)
	if err != nil {
		return nil, err
	}
	part1, err := encodeFileTLV(3, 1, oneBytes)
	if err != nil {
		return nil, err
	}
	part2, err := encodeFileTLV(0x101, 2, payload)
	if err != nil {
		return nil, err
	}
	fields := append(part0, part1...)
	fields = append(fields, part2...)
	return encodeFileUnion(2, 0x100, fields)
}

func sdkEvent(id, event uint32) ([]byte, error) {
	if id == 0 || event < 2 || event > 5 {
		return nil, errors.New("lyra: invalid clipboard stream event")
	}
	idBytes := binary.BigEndian.AppendUint32(nil, id)
	eventBytes := binary.BigEndian.AppendUint32(nil, event)
	part0, err := encodeFileTLV(3, 0, idBytes)
	if err != nil {
		return nil, err
	}
	part1, err := encodeFileTLV(3, 1, eventBytes)
	if err != nil {
		return nil, err
	}
	part2, err := encodeFileTLV(0x101, 2, []byte{0xff, 0xff})
	if err != nil {
		return nil, err
	}
	fields := append(part0, part1...)
	fields = append(fields, part2...)
	return encodeFileUnion(2, 0x100, fields)
}

func sdkEventValue(packet fileTLVNode) (uint32, uint32, error) {
	if packet.kind != 0x100 || packet.tag != 2 {
		return 0, 0, errors.New("lyra: unexpected clipboard frame")
	}
	fields, err := decodeFileTLVNodes(packet.value)
	if err != nil {
		return 0, 0, err
	}
	if len(fields) != 3 ||
		fields[0].kind != 3 || fields[0].tag != 0 || len(fields[0].value) != 4 ||
		fields[1].kind != 3 || fields[1].tag != 1 || len(fields[1].value) != 4 ||
		fields[2].kind != 0x101 || fields[2].tag != 2 ||
		len(fields[2].value) != 2 || fields[2].value[0] != 0xff || fields[2].value[1] != 0xff {
		return 0, 0, errors.New("lyra: invalid clipboard stream event")
	}
	id := binary.BigEndian.Uint32(fields[0].value)
	event := binary.BigEndian.Uint32(fields[1].value)
	if id == 0 || event < 2 || event > 5 {
		return 0, 0, errors.New("lyra: unknown clipboard stream event")
	}
	return id, event, nil
}

func sdkData(id uint32, offset int64, data []byte) ([]byte, error) {
	if id == 0 || len(data) > fileTLVMaxChunk || offset < 0 {
		return nil, errors.New("lyra: invalid clipboard data chunk")
	}
	idBytes := binary.BigEndian.AppendUint32(nil, id)
	offsetBytes := make([]byte, 8)
	binary.BigEndian.PutUint64(offsetBytes, uint64(offset))
	countBytes := binary.BigEndian.AppendUint32(nil, uint32(len(data)))
	fields, err := encodeFileTLV(3, 0, idBytes)
	if err != nil {
		return nil, err
	}
	for _, item := range []struct {
		kind  uint16
		tag   uint16
		value []byte
	}{
		{4, 1, offsetBytes},
		{3, 2, countBytes},
		{5, 3, data},
	} {
		part, err := encodeFileTLV(item.kind, item.tag, item.value)
		if err != nil {
			return nil, err
		}
		fields = append(fields, part...)
	}
	return encodeFileUnion(3, 0x100, fields)
}
