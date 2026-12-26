package lyra

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
)

// Native Mi Share file channel building blocks: the Express/SDK TLV framing
// carried inside AES-256-GCM "bulk" packets over the separate KCP socket.
// Mirrors vendor/mi-clip/src/file_transport.rs.

const (
	shareMaxPacket  = 0xffff
	bulkOverhead    = 4 + 12 + 16
	shareMaxExpress = 61440
	shareMaxControl = 4 * 1024 * 1024
	shareMaxNodes   = 64

	tlvKindRoot   uint16 = 0x101
	tlvKindBytes  uint16 = 0x101
	tlvTagRoot    uint16 = 0xffff
	tlvKindUnionU uint16 = 0x100
)

var (
	errShareTLV     = errors.New("lyra: malformed share TLV")
	errShareBulk    = errors.New("lyra: invalid share bulk packet")
	errShareControl = errors.New("lyra: malformed share control message")
)

type tlvNode struct {
	kind  uint16
	tag   uint16
	value []byte
}

func validTLVWidth(kind uint16, length int) bool {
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
	}
	return false
}

// parseTLVNodes decodes a flat list of TLV nodes with strict type/width checks.
func parseTLVNodes(input []byte) ([]tlvNode, error) {
	if len(input) > shareMaxPacket {
		return nil, errShareTLV
	}
	rest := input
	var nodes []tlvNode
	for len(rest) > 0 {
		if len(nodes) >= shareMaxNodes || len(rest) < 8 {
			return nil, errShareTLV
		}
		kind := binary.BigEndian.Uint16(rest[0:2])
		tag := binary.BigEndian.Uint16(rest[2:4])
		length := binary.BigEndian.Uint32(rest[4:8])
		if uint64(length) > uint64(len(rest)-8) {
			return nil, errShareTLV
		}
		value := rest[8 : 8+int(length)]
		if !validTLVWidth(kind, int(length)) {
			return nil, errShareTLV
		}
		nodes = append(nodes, tlvNode{kind: kind, tag: tag, value: value})
		rest = rest[8+int(length):]
	}
	return nodes, nil
}

func encodeTLV(kind, tag uint16, value []byte) ([]byte, error) {
	if len(value) > shareMaxPacket-8 || !validTLVWidth(kind, len(value)) {
		return nil, errShareTLV
	}
	out := make([]byte, 0, 8+len(value))
	out = binary.BigEndian.AppendUint16(out, kind)
	out = binary.BigEndian.AppendUint16(out, tag)
	out = binary.BigEndian.AppendUint32(out, uint32(len(value)))
	out = append(out, value...)
	return out, nil
}

func appendTLV(out []byte, kind, tag uint16, value []byte) ([]byte, error) {
	item, err := encodeTLV(kind, tag, value)
	if err != nil {
		return nil, err
	}
	return append(out, item...), nil
}

// tlvFrame requires exactly one selected branch of the root union:
// a single 0x101/0xffff node whose value is selector_be16 + one branch.
func tlvFrame(input []byte) (tlvNode, error) {
	root, err := parseTLVNodes(input)
	if err != nil {
		return tlvNode{}, err
	}
	if len(root) != 1 || root[0].kind != tlvKindRoot || root[0].tag != tlvTagRoot {
		return tlvNode{}, errShareTLV
	}
	if len(root[0].value) < 2 {
		return tlvNode{}, errShareTLV
	}
	selected := binary.BigEndian.Uint16(root[0].value[:2])
	branches, err := parseTLVNodes(root[0].value[2:])
	if err != nil {
		return tlvNode{}, err
	}
	if len(branches) != 1 || branches[0].tag != selected {
		return tlvNode{}, errShareTLV
	}
	return branches[0], nil
}

// tlvUnion wraps one branch as tag_be16 || tlv(kind, tag, value) inside the
// root union node.
func tlvUnion(tag, kind uint16, value []byte) ([]byte, error) {
	branch, err := encodeTLV(kind, tag, value)
	if err != nil {
		return nil, err
	}
	body := make([]byte, 0, 2+len(branch))
	body = binary.BigEndian.AppendUint16(body, tag)
	body = append(body, branch...)
	return encodeTLV(tlvKindRoot, tlvTagRoot, body)
}

// bulkSeal encrypts one control packet:
//
//	81 04 | length_be16 | nonce(12) | AES-256-GCM(transfer_key, plaintext)
func bulkSeal(key, plaintext []byte) ([]byte, error) {
	if len(key) != 32 {
		return nil, errShareBulk
	}
	if len(plaintext) == 0 || len(plaintext) > shareMaxPacket-bulkOverhead {
		return nil, errShareBulk
	}
	nonce, err := randomBytes(12)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, 4+len(plaintext)+gcm.Overhead())
	out = append(out, 0x81, 0x04)
	out = binary.BigEndian.AppendUint16(out, uint16(len(plaintext)+bulkOverhead))
	out = append(out, nonce...)
	return gcm.Seal(out, nonce, plaintext, nil), nil
}

// bulkOpen decrypts one complete, unfragmented security-enabled packet.
func bulkOpen(key, packet []byte) ([]byte, error) {
	if len(key) != 32 {
		return nil, errShareBulk
	}
	if len(packet) < bulkOverhead+1 || len(packet) > shareMaxPacket {
		return nil, errShareBulk
	}
	header := 0
	switch {
	case packet[0] == 0x81 && packet[1] == 0x04:
		header = 4
	case packet[0] == 0x82 && (packet[1] == 0x18 || packet[1] == 0x58) && len(packet) >= 8:
		if packet[4] != 0 || packet[5] != 0 || packet[6] != 0 || packet[7] != 1 {
			return nil, errShareBulk
		}
		header = 8
	default:
		return nil, errShareBulk
	}
	if int(binary.BigEndian.Uint16(packet[2:4])) != len(packet) {
		return nil, errShareBulk
	}
	if len(packet) < header+12+16 {
		return nil, errShareBulk
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := packet[header : header+12]
	plaintext, err := gcm.Open(nil, nonce, packet[header+12:], nil)
	if err != nil {
		return nil, errShareBulk
	}
	return plaintext, nil
}

// validateBulkDatagram checks the KCP segments of one incoming file-channel
// datagram before handing them to the reliability engine.
func validateBulkDatagram(packet []byte) error {
	if len(packet) == 0 || len(packet) > shareMaxPacket {
		return errors.New("lyra: invalid file datagram size")
	}
	rest := packet
	count := 0
	for len(rest) > 0 {
		count++
		if count > 64 || len(rest) < 24 {
			return errors.New("lyra: invalid file KCP segment")
		}
		if binary.LittleEndian.Uint32(rest[0:4]) != sdkKCPConv {
			return errors.New("lyra: unknown file KCP conversation")
		}
		command := rest[4]
		if command < 81 || command > 84 {
			return errors.New("lyra: unsupported file KCP command")
		}
		if rest[5] >= 128 {
			return errors.New("lyra: too many file KCP fragments")
		}
		length := int(binary.LittleEndian.Uint32(rest[20:24]))
		if length > 2048 || length > len(rest)-24 {
			return errors.New("lyra: invalid file KCP segment length")
		}
		if command != 81 && length != 0 {
			return errors.New("lyra: unexpected file KCP control payload")
		}
		rest = rest[24+length:]
	}
	return nil
}

func tlvUniqueNode(nodes []tlvNode, tag uint16, kind uint16) ([]byte, error) {
	var found []byte
	count := 0
	for _, node := range nodes {
		if node.tag != tag {
			continue
		}
		count++
		if node.kind != kind {
			return nil, errShareTLV
		}
		found = node.value
	}
	if count != 1 {
		return nil, errShareTLV
	}
	return found, nil
}

func tlvUint32(nodes []tlvNode, tag uint16) (uint32, error) {
	value, err := tlvUniqueNode(nodes, tag, 3)
	if err != nil || len(value) != 4 {
		return 0, errShareTLV
	}
	return binary.BigEndian.Uint32(value), nil
}

// negotiationReply answers the phone's plaintext SDK client-info frame with
// the server-info frame that negotiates event framing.
func negotiationReply(input []byte, serverID uint32) ([]byte, error) {
	client, err := tlvFrame(input)
	if err != nil {
		return nil, nil
	}
	if client.kind != tlvKindUnionU || client.tag != 0 {
		return nil, nil
	}
	fields, err := parseTLVNodes(client.value)
	if err != nil || len(fields) != 3 {
		return nil, errShareTLV
	}
	if serverID == 0 {
		return nil, errShareTLV
	}
	id, err := tlvUint32(fields, 0)
	if err != nil || id != serverID {
		return nil, errShareTLV
	}
	version, err := tlvUint32(fields, 1)
	if err != nil || version != 1 {
		return nil, errShareTLV
	}
	maximum, err := tlvUint32(fields, 2)
	if err != nil || maximum < 32 || maximum > 0xff00 {
		return nil, errShareTLV
	}
	server := make([]byte, 0, 32)
	server, err = appendTLV(server, 3, 0, binary.BigEndian.AppendUint32(nil, serverID))
	if err != nil {
		return nil, err
	}
	server, err = appendTLV(server, 3, 1, binary.BigEndian.AppendUint32(nil, maximum))
	if err != nil {
		return nil, err
	}
	return tlvUnion(4, tlvKindUnionU, server)
}

// dataSocketOffer advertises this side's TCP data listener port and the
// ephemeral 16-byte record key inside an encrypted event packet.
func dataSocketOffer(port uint16, challenge []byte) ([]byte, error) {
	if port == 0 || len(challenge) != 16 {
		return nil, errShareControl
	}
	handshake := make([]byte, 0, 64)
	var err error
	if handshake, err = appendTLV(handshake, 3, 0, binary.BigEndian.AppendUint32(nil, 0)); err != nil {
		return nil, err
	}
	if handshake, err = appendTLV(handshake, 3, 1, binary.BigEndian.AppendUint32(nil, 1)); err != nil {
		return nil, err
	}
	if handshake, err = appendTLV(handshake, 3, 2, binary.BigEndian.AppendUint32(nil, 0)); err != nil {
		return nil, err
	}
	if handshake, err = appendTLV(handshake, 3, 3, binary.BigEndian.AppendUint32(nil, uint32(port))); err != nil {
		return nil, err
	}
	if handshake, err = appendTLV(handshake, 5, 4, challenge); err != nil {
		return nil, err
	}
	if handshake, err = appendTLV(handshake, 1, 5, []byte{1}); err != nil {
		return nil, err
	}
	express, err := tlvUnion(1, tlvKindUnionU, handshake)
	if err != nil {
		return nil, err
	}
	inner, err := encodeTLV(5, 0, express)
	if err != nil {
		return nil, err
	}
	return tlvUnion(1, tlvKindUnionU, inner)
}

// byteMessage wraps an Express byte payload (manifest, acceptance, completion).
func byteMessage(id uint32, payload []byte) ([]byte, error) {
	if len(payload) > shareMaxExpress {
		return nil, errShareControl
	}
	fields := make([]byte, 0, 32+len(payload))
	var err error
	if fields, err = appendTLV(fields, 3, 0, binary.BigEndian.AppendUint32(nil, id)); err != nil {
		return nil, err
	}
	if fields, err = appendTLV(fields, 5, 1, payload); err != nil {
		return nil, err
	}
	if fields, err = appendTLV(fields, 1, 2, []byte{0}); err != nil {
		return nil, err
	}
	express, err := tlvUnion(2, tlvKindUnionU, fields)
	if err != nil {
		return nil, err
	}
	inner, err := encodeTLV(5, 0, express)
	if err != nil {
		return nil, err
	}
	return tlvUnion(1, tlvKindUnionU, inner)
}

// sdkBytes wraps a raw SDK-level payload without the Express byte layer.
func shareSDKBytes(payload []byte) ([]byte, error) {
	if len(payload) > shareMaxExpress {
		return nil, errShareControl
	}
	inner, err := encodeTLV(5, 0, payload)
	if err != nil {
		return nil, err
	}
	return tlvUnion(1, tlvKindUnionU, inner)
}

type streamOffer struct {
	id        uint32
	hasLength bool
	length    uint64
	name      string
	tag       []byte
}

// parseStreamOffer decodes a StreamSnd offer (0x100/3). It returns ok=false
// when the packet is not a stream offer.
func parseStreamOffer(input []byte) (streamOffer, bool, error) {
	var out streamOffer
	packet, err := tlvFrame(input)
	if err != nil {
		return out, false, err
	}
	if packet.kind != tlvKindUnionU || packet.tag != 3 {
		return out, false, nil
	}
	fields, err := parseTLVNodes(packet.value)
	if err != nil || len(fields) != 6 {
		return out, false, errShareTLV
	}
	if _, err := tlvUint32(fields, 0); err != nil {
		return out, false, err
	}
	id, err := tlvUint32(fields, 1)
	if err != nil {
		return out, false, err
	}
	rawLength, err := tlvUniqueNode(fields, 2, 4)
	if err != nil || len(rawLength) != 8 {
		return out, false, errShareTLV
	}
	length := int64(binary.BigEndian.Uint64(rawLength))
	if _, err := tlvUniqueNode(fields, 3, 5); err != nil {
		return out, false, err
	}
	rawName, err := tlvUniqueNode(fields, 4, 5)
	if err != nil {
		return out, false, err
	}
	tag, err := tlvUniqueNode(fields, 5, 5)
	if err != nil {
		return out, false, err
	}
	name := string(rawName)
	if id > 0x7fffffff || length < -1 || length > int64(maxShareFileSize) {
		return out, false, errShareControl
	}
	if !validShareName(name) {
		return out, false, errShareControl
	}
	out.id = id
	out.hasLength = length >= 0
	if out.hasLength {
		out.length = uint64(length)
	}
	out.name = name
	out.tag = append([]byte(nil), tag...)
	return out, true, nil
}

// streamResult reports the fate of one received stream back to the phone
// sender (MiContPacketTransferState: 1 success). The native sender waits for
// this receipt before announcing the next file.
func streamResult(id uint32, result int32) ([]byte, error) {
	fields := make([]byte, 0, 32)
	var err error
	if fields, err = appendTLV(fields, 3, 1, binary.BigEndian.AppendUint32(nil, id)); err != nil {
		return nil, err
	}
	if fields, err = appendTLV(fields, 3, 2, binary.BigEndian.AppendUint32(nil, uint32(result))); err != nil {
		return nil, err
	}
	express, err := tlvUnion(5, 0x100, fields)
	if err != nil {
		return nil, err
	}
	return shareSDKBytes(express)
}

// streamBegin acknowledges a stream offer and selects transfer mode 2 (the
// separate TCP data socket).
func streamBegin(id uint32) ([]byte, error) {
	fields := make([]byte, 0, 32)
	var err error
	if fields, err = appendTLV(fields, 3, 0, binary.BigEndian.AppendUint32(nil, 0)); err != nil {
		return nil, err
	}
	if fields, err = appendTLV(fields, 3, 1, binary.BigEndian.AppendUint32(nil, id)); err != nil {
		return nil, err
	}
	if fields, err = appendTLV(fields, 3, 2, binary.BigEndian.AppendUint32(nil, 2)); err != nil {
		return nil, err
	}
	express, err := tlvUnion(4, tlvKindUnionU, fields)
	if err != nil {
		return nil, err
	}
	inner, err := encodeTLV(5, 0, express)
	if err != nil {
		return nil, err
	}
	return tlvUnion(1, tlvKindUnionU, inner)
}

// bytesAssembler reassembles Express byte packets (0x100/2) that span several
// event records.
type bytesAssembler struct {
	has bool
	id  uint32
	buf []byte
}

func (a *bytesAssembler) push(packet []byte) ([]byte, bool, error) {
	branch, err := tlvFrame(packet)
	if err != nil {
		return nil, false, err
	}
	if branch.kind != tlvKindUnionU || branch.tag != 2 {
		return nil, false, nil
	}
	fields, err := parseTLVNodes(branch.value)
	if err != nil || len(fields) != 3 {
		return nil, false, errShareControl
	}
	idBytes, err := tlvUniqueNode(fields, 0, 3)
	if err != nil || len(idBytes) != 4 {
		return nil, false, errShareControl
	}
	id := binary.BigEndian.Uint32(idBytes)
	chunk, err := tlvUniqueNode(fields, 1, 5)
	if err != nil || len(chunk) > shareMaxExpress {
		return nil, false, errShareControl
	}
	moreBytes, err := tlvUniqueNode(fields, 2, 1)
	if err != nil || len(moreBytes) != 1 || moreBytes[0] > 1 {
		return nil, false, errShareControl
	}
	if a.has && a.id != id {
		return nil, false, errors.New("lyra: interleaved share byte packets")
	}
	if len(a.buf)+len(chunk) > shareMaxControl {
		return nil, false, errors.New("lyra: oversized share control message")
	}
	a.has = true
	a.id = id
	a.buf = append(a.buf, chunk...)
	if moreBytes[0] == 0 {
		out := a.buf
		a.buf = nil
		a.has = false
		return out, true, nil
	}
	return nil, false, nil
}

// newShareKCPLink builds the KCP session used by the file event socket with
// the native parameters: nodelay(1,20,2,1), window 32/128, MTU 1400.
func newShareKCPLink() *kcpLink {
	link := &kcpLink{}
	link.kcp = NewKCP(sdkKCPConv, func(buf []byte, size int) {
		if size <= 0 {
			return
		}
		chunk := make([]byte, size)
		copy(chunk, buf[:size])
		link.output = append(link.output, chunk)
	})
	link.kcp.NoDelay(1, 20, 2, 1)
	link.kcp.WndSize(32, 128)
	link.kcp.SetMtu(1400)
	return link
}

func (l *kcpLink) waitSnd() int {
	if l == nil || l.kcp == nil {
		return 0
	}
	return l.kcp.WaitSnd()
}

// description helpers for logs -------------------------------------------------

func describeShareStream(offer streamOffer) string {
	return fmt.Sprintf("stream=%d name=%q tag=%q", offer.id, offer.name, offer.tag)
}
