package lyra

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
)

// mtuLimit is referenced by the vendored KCP buffer pool (originally in kcp-go
// sess.go, which is not copied).
const mtuLimit = 1500

// SDK media channel framing, association and encrypted fragment codecs,
// mirroring HyperClix messages/media.rs and session/actor/sdk.rs.

var mediaMagic = [4]byte{1, 1, 255, 255}

// SDK KCP parameters used by the reference client.
const (
	sdkKCPConv    uint32 = 0x12345678
	sdkKCPMTU            = 1400
	sdkSendWindow        = 4096
	sdkRecvWindow        = 4096
)

var errMediaPacket = errors.New("lyra: malformed SDK media packet")

type mediaPacket struct {
	kind   uint16
	values map[uint16][]byte
}

func (p mediaPacket) value(tag uint16) ([]byte, bool) {
	v, ok := p.values[tag]
	return v, ok
}

func (p mediaPacket) id() uint32 {
	value, ok := p.value(0)
	if !ok || len(value) != 4 {
		return 0
	}
	return binary.BigEndian.Uint32(value)
}

func decodeMediaPacket(data []byte) (mediaPacket, error) {
	var out mediaPacket
	if len(data) < 18 || data[0] != mediaMagic[0] || data[1] != mediaMagic[1] || data[2] != mediaMagic[2] || data[3] != mediaMagic[3] {
		return out, errMediaPacket
	}
	out.kind = binary.BigEndian.Uint16(data[8:10])
	out.values = make(map[uint16][]byte)
	offset := 18
	for offset < len(data) {
		if offset+8 > len(data) {
			return out, errMediaPacket
		}
		tag := binary.BigEndian.Uint16(data[offset+2 : offset+4])
		length := binary.BigEndian.Uint32(data[offset+4 : offset+8])
		offset += 8
		if uint64(length) > uint64(len(data)-offset) {
			return out, errMediaPacket
		}
		value := make([]byte, int(length))
		copy(value, data[offset:offset+int(length)])
		out.values[tag] = value
		offset += int(length)
	}
	return out, nil
}

// encodeMediaApplicationData wraps one application payload as a kind-1 media
// packet (TLV tag 0 carries the payload), matching media.rs application_data.
func encodeMediaApplicationData(data []byte) []byte {
	itemLen := 8 + len(data)
	bodyLen := 10 + itemLen
	out := make([]byte, 0, 8+bodyLen)
	out = append(out, mediaMagic[:]...)
	out = binary.BigEndian.AppendUint32(out, uint32(bodyLen))
	out = append(out, 0, 1, 1, 0, 0, 1)
	out = binary.BigEndian.AppendUint32(out, uint32(itemLen))
	out = append(out, 0, 5, 0, 0)
	out = binary.BigEndian.AppendUint32(out, uint32(len(data)))
	out = append(out, data...)
	return out
}

// mediaAssociationTemplate is the 54-byte client association frame; the SDK
// id occupies bytes 26..30.
var mediaAssociationTemplate = []byte{
	0x01, 0x01, 0xff, 0xff, 0x00, 0x00, 0x00, 0x2e,
	0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x24, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x04, 0x00, 0x00, 0x00, 0x02, 0x00, 0x03,
	0x00, 0x01, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00,
	0x00, 0x01, 0x00, 0x03, 0x00, 0x02, 0x00, 0x00,
	0x00, 0x04, 0x00, 0x00, 0xff, 0x00,
}

func encodeMediaAssociation(sdkID uint32) []byte {
	frame := append([]byte(nil), mediaAssociationTemplate...)
	if len(frame) >= 30 {
		binary.BigEndian.PutUint32(frame[26:30], sdkID)
	}
	return frame
}

func encodeMediaServerInfo(sdkID uint32) []byte {
	values := make([]byte, 0, 40)
	values = append(values, 0, 3, 0, 0, 0, 0, 0, 4)
	values = binary.BigEndian.AppendUint32(values, sdkID)
	values = append(values, 0, 3, 0, 1, 0, 0, 0, 4, 0, 0, 255, 0)
	body := []byte{0, 4, 1, 0, 0, 4}
	body = binary.BigEndian.AppendUint32(body, uint32(len(values)))
	body = append(body, values...)
	out := make([]byte, 0, 8+len(body))
	out = append(out, mediaMagic[:]...)
	out = binary.BigEndian.AppendUint32(out, uint32(len(body)))
	out = append(out, body...)
	return out
}

// mediaEncrypt encrypts one SDK media payload:
//
//	82 58 | len_be16(total) | 00 00 00 01 | iv(12) | ciphertext | tag(16)
func mediaEncrypt(key, plain []byte) ([]byte, error) {
	encrypted, err := aesGCMSeal(key, plain)
	if err != nil {
		return nil, err
	}
	total := len(encrypted) + 8
	if total > 0xffff {
		return nil, fmt.Errorf("lyra: SDK media frame too large: %d bytes", total)
	}
	out := make([]byte, 0, total)
	out = append(out, 0x82, 0x58)
	out = binary.BigEndian.AppendUint16(out, uint16(total))
	out = append(out, 0, 0, 0, 1)
	out = append(out, encrypted...)
	return out, nil
}

type mediaFragment struct {
	index      uint16
	count      uint16
	ciphertext []byte
}

// parseMediaFragment extracts one encrypted fragment. Clear association/
// server_info packets start with mediaMagic and are not fragments.
func parseMediaFragment(packet []byte) (mediaFragment, bool, error) {
	var out mediaFragment
	if len(packet) >= 4 && packet[0] == mediaMagic[0] && packet[1] == mediaMagic[1] && packet[2] == mediaMagic[2] && packet[3] == mediaMagic[3] {
		return out, false, nil
	}
	if len(packet) < 4 {
		return out, false, errMediaPacket
	}
	header := int(packet[1] & 15)
	if header < 4 || header > len(packet) {
		return out, false, errMediaPacket
	}
	if header == 8 {
		if len(packet) < 8 {
			return out, false, errMediaPacket
		}
		out.index = binary.BigEndian.Uint16(packet[4:6])
		out.count = binary.BigEndian.Uint16(packet[6:8])
		if out.count == 0 {
			return out, false, errMediaPacket
		}
	} else {
		out.index = 0
		out.count = 1
	}
	out.ciphertext = packet[header:]
	if len(out.ciphertext) < 28 {
		return out, false, errMediaPacket
	}
	return out, true, nil
}

// --- logical channel crypto helpers shared by the fetch worker and tests ---

func deriveChannelKey(shared, clientNonce, serverNonce []byte) ([]byte, error) {
	if len(shared) != 32 || len(clientNonce) != 32 || len(serverNonce) != 32 {
		return nil, errors.New("lyra: invalid channel key material")
	}
	context := make([]byte, 0, 64)
	context = append(context, clientNonce...)
	context = append(context, serverNonce...)
	key, err := hkdfSHA256(shared, hkdfSalt, context)
	if err != nil {
		return nil, err
	}
	return key, nil
}

func sha256Sum(data []byte) []byte {
	sum := sha256.Sum256(data)
	return sum[:]
}

func hkdfSHA256(ikm, salt, info []byte) ([]byte, error) {
	key, err := hkdf.Key(sha256.New, ikm, salt, string(info), 32)
	if err != nil {
		return nil, fmt.Errorf("lyra: channel key derivation failed: %w", err)
	}
	return key, nil
}

func buildPairCredential(creds *credentials, ownPublic, peerPublic []byte) ([]byte, error) {
	if creds == nil || creds.deviceKey == nil || creds.deviceCert == nil {
		return nil, errors.New("lyra: missing credentials for channel auth")
	}
	signed := make([]byte, 0, len(ownPublic)+len(peerPublic))
	signed = append(signed, ownPublic...)
	signed = append(signed, peerPublic...)
	digest := sha256.Sum256(signed)
	signature, err := ecdsa.SignASN1(rand.Reader, creds.deviceKey, digest[:])
	if err != nil {
		return nil, err
	}
	credential := appendBytesField(nil, 1, creds.deviceCert.Raw)
	credential = appendBytesField(credential, 2, signature)
	return credential, nil
}

func validateSuite(suite *encryptionSuite) error {
	if suite == nil {
		return errors.New("lyra: missing authentication suite")
	}
	if suite.id != 1 || suite.capability&pairCapability != pairCapability || suite.cipher&pairCipher != pairCipher {
		return errors.New("lyra: phone returned an unsupported account cipher suite")
	}
	if suite.pointKind != 1 || len(suite.nonce) != 32 || len(suite.point) != 65 || suite.point[0] != 4 {
		return errors.New("lyra: invalid authentication suite key or nonce")
	}
	return nil
}

func computeShared(ephemeral *ecdh.PrivateKey, peerPublic []byte) ([]byte, error) {
	public, err := ecdh.P256().NewPublicKey(peerPublic)
	if err != nil {
		return nil, errors.New("lyra: invalid peer ephemeral key")
	}
	shared, err := ephemeral.ECDH(public)
	if err != nil {
		return nil, fmt.Errorf("lyra: ECDH failed: %w", err)
	}
	return shared, nil
}

// --- KCP wrapper -----------------------------------------------------------

type kcpLink struct {
	kcp    *KCP
	output [][]byte
}

func newKCPLink() *kcpLink {
	link := &kcpLink{}
	link.kcp = NewKCP(sdkKCPConv, func(buf []byte, size int) {
		if size <= 0 {
			return
		}
		chunk := make([]byte, size)
		copy(chunk, buf[:size])
		link.output = append(link.output, chunk)
	})
	link.kcp.NoDelay(1, 10, 2, 1)
	link.kcp.WndSize(sdkSendWindow, sdkRecvWindow)
	link.kcp.SetMtu(sdkKCPMTU)
	return link
}

func (l *kcpLink) send(data []byte) error {
	if result := l.kcp.Send(data); result < 0 {
		return fmt.Errorf("lyra: KCP send failed: %d", result)
	}
	return nil
}

func (l *kcpLink) input(packet []byte) {
	if len(packet) == 0 {
		return
	}
	// Malformed datagrams from the network are ignored; KCP keeps state.
	_ = l.kcp.Input(packet, IKCP_PACKET_REGULAR, true)
}

func (l *kcpLink) update() {
	l.kcp.Update()
}

func (l *kcpLink) takeOutput() [][]byte {
	out := l.output
	l.output = nil
	return out
}

func (l *kcpLink) receive() [][]byte {
	var messages [][]byte
	for {
		size := l.kcp.PeekSize()
		if size < 0 {
			break
		}
		if size > 1<<20 {
			break
		}
		buffer := make([]byte, size)
		n := l.kcp.Recv(buffer)
		if n < 0 {
			break
		}
		message := make([]byte, n)
		copy(message, buffer[:n])
		messages = append(messages, message)
	}
	return messages
}

func randomUint32() (uint32, error) {
	var buf [4]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint32(buf[:]), nil
}

func localIPFromConn(conn *net.UDPConn) net.IP {
	if conn == nil {
		return nil
	}
	addr, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok || addr.IP == nil || addr.IP.IsUnspecified() {
		return nil
	}
	return addr.IP
}

func remoteIPFromConn(conn *net.UDPConn) net.IP {
	if conn == nil {
		return nil
	}
	addr, ok := conn.RemoteAddr().(*net.UDPAddr)
	if !ok {
		return nil
	}
	return addr.IP
}
