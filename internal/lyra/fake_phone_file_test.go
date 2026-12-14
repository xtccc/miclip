package lyra

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"
)

const (
	ffIdle = iota
	ffAwaitSyncReply
	ffAwaitServiceResponse
	ffAwaitPortResponse
	ffAwaitServerInfo
	ffAwaitInfoResponse
	ffAwaitContentResponse
	ffReceiving
	ffDone
)

type fakeFileInfoRow struct {
	name string
	size uint64
}

type fakeFileReceived struct {
	id   uint32
	name string
	mime string
	size int64
	data []byte
}

type fileServeResult struct {
	seq      uint8
	advanced bool
	name     string
	mimes    []byte
	rows     []fakeFileInfoRow
	received []fakeFileReceived
	acked    int
	failure  string
}

type fakeStream struct {
	id       uint32
	name     string
	mime     string
	expected int64
	received []byte
	ended    bool
}

type fakeFilePhoneState struct {
	phone *fakePhone

	service    string
	readers    int
	completeAt bool
	// modifyBeforeContent runs after the info response is parsed and before
	// the first content request is sent (used to simulate stale files).
	modifyBeforeContent  func()
	modifyAfterFirstData func()

	state       int
	seq         uint8
	annName     string
	annMimes    []byte
	fileNonce   uint32
	pcLocal     uint8
	clientID    uint32
	token       uint32
	transferKey [32]byte
	userKey     [32]byte
	port        uint16
	udp         *net.UDPConn
	kcp         *kcpLink

	rows            []fakeFileInfoRow
	expectedStreams int
	streams         map[uint32]*fakeStream
	acked           bool
	result          fileServeResult
	done            chan fileServeResult
	finished        bool
}

func newFakeFilePhoneState(phone *fakePhone) *fakeFilePhoneState {
	key1 := bytes.Repeat([]byte{0x41}, 32)
	key2 := bytes.Repeat([]byte{0x42}, 32)
	st := &fakeFilePhoneState{
		phone:    phone,
		service:  inboundClipboardServicePhone,
		readers:  1,
		state:    ffIdle,
		clientID: 136,
		token:    123,
		streams:  make(map[uint32]*fakeStream),
		done:     make(chan fileServeResult, 1),
	}
	copy(st.transferKey[:], key1)
	copy(st.userKey[:], key2)
	return st
}

func (st *fakeFilePhoneState) close() {
	if st.udp != nil {
		_ = st.udp.Close()
		st.udp = nil
	}
}

func (st *fakeFilePhoneState) step() error {
	return nil
}

func (st *fakeFilePhoneState) finish(failure string) {
	if st.finished {
		return
	}
	st.finished = true
	st.result.failure = failure
	st.result.seq = st.seq
	st.result.name = st.annName
	st.result.mimes = append([]byte(nil), st.annMimes...)
	st.result.rows = append([]fakeFileInfoRow(nil), st.rows...)
	ids := make([]uint32, 0, len(st.streams))
	for id := range st.streams {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	for _, id := range ids {
		stream := st.streams[id]
		st.result.received = append(st.result.received, fakeFileReceived{
			id:   id,
			name: stream.name,
			mime: stream.mime,
			size: stream.expected,
			data: append([]byte(nil), stream.received...),
		})
	}
	st.result.acked = len(st.streams)
	if st.acked {
		st.result.acked = len(st.streams)
	}
	st.state = ffDone
	select {
	case st.done <- st.result:
	default:
	}
}

func (f *fakePhone) handleMainNetworking(body []byte) error {
	if len(body) < 2 || body[1] != 1 {
		return nil
	}
	clear, err := aesGCMOpen(f.sessionKey, body[2:])
	if err != nil {
		return fmt.Errorf("fake phone: main networking decrypt: %w", err)
	}
	if len(clear) == 0 || clear[0] != 1 {
		// Networking capability probe (module 0) or empty payload.
		return nil
	}
	networking := clear[1:]
	if !containsIntegerField(networking, 1, 4) {
		return nil
	}
	message, ok := bytesField(networking, 8)
	if !ok {
		return nil
	}
	packet, ok := bytesField(message, 1)
	if !ok {
		return nil
	}
	ads, err := parseClipboardAdvertisements(packet)
	if err != nil || len(ads) == 0 {
		return nil
	}
	ad := ads[len(ads)-1]
	if ad.sequence == f.file.seq && f.file.state != ffIdle && f.file.annName == string(ad.extended) {
		return nil
	}
	return f.file.onAnnouncement(ad)
}

func (st *fakeFilePhoneState) onAnnouncement(ad clipboardAdvertisement) error {
	f := st.phone
	st.seq = ad.sequence
	st.annName = string(ad.extended)
	st.annMimes = append([]byte(nil), ad.mimes...)
	st.result = fileServeResult{seq: ad.sequence, advanced: ad.advanced, name: st.annName, mimes: append([]byte(nil), ad.mimes...)}
	if st.state != ffIdle {
		return nil
	}
	if !ad.advanced || len(ad.mimes) == 0 {
		return fmt.Errorf("fake phone: file announcement is not advanced: %+v", ad)
	}
	if !validClipboardName(st.annName) {
		return fmt.Errorf("fake phone: unsafe announcement name %q", st.annName)
	}
	nonceBytes, err := randomBytes(4)
	if err != nil {
		return err
	}
	nonce := binary.BigEndian.Uint32(nonceBytes)
	if nonce == 0 || nonce == f.connectionNonce {
		nonce ^= 0x5a5a5a5a
	}
	if nonce == 0 || nonce == f.connectionNonce {
		nonce = 0x1234abcd
	}
	st.fileNonce = nonce
	return st.sendFileSync()
}

func (st *fakeFilePhoneState) sendFileSync() error {
	f := st.phone
	challenge, err := randomBytes(32)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(challenge)
	signature, err := ecdsa.SignASN1(rand.Reader, f.phoneKey, digest[:])
	if err != nil {
		return err
	}
	proof := appendBytesField(nil, 1, challenge)
	proof = appendBytesField(proof, 2, signature)
	credential := appendIntegerField(nil, 1, 2)
	credential = appendBytesField(credential, 3, proof)
	group := appendIntegerField(nil, 1, 1)
	group = appendBytesField(group, 3, credential)
	encrypted, err := aesGCMSeal(f.sessionKey, group)
	if err != nil {
		return err
	}
	sync := appendIntegerField(nil, 1, 15000)
	sync = appendIntegerField(sync, 2, 16)
	sync = appendIntegerField(sync, 3, 1)
	sync = appendBytesField(sync, 4, []byte(st.service))
	sync = appendBytesField(sync, 6, encrypted)
	inner := wrapLogicalInner(logicalKindSync, 6, sync)
	frame, err := encodeLogicalFrame(logicalEnvelope{
		local: f.phoneLocal,
		full:  st.fileNonce,
		body:  inner,
	})
	if err != nil {
		return err
	}
	st.state = ffAwaitSyncReply
	return f.sendMain(frame)
}

func (f *fakePhone) handleFileLogical(env logicalEnvelope) error {
	st := f.file
	if st == nil {
		return nil
	}
	if env.full != st.fileNonce {
		return nil
	}
	clear := env.body
	if env.encrypted {
		decrypted, err := aesGCMOpen(f.sessionKey, env.body)
		if err != nil {
			return fmt.Errorf("fake phone: file logical decrypt: %w", err)
		}
		clear = decrypted
	}
	kind, _ := integerField(clear, 1)
	switch kind {
	case logicalKindSync:
		if st.state != ffAwaitSyncReply {
			return nil
		}
		if env.local == 0 || env.remote != f.phoneLocal {
			return fmt.Errorf("fake phone: unexpected sync reply endpoints local=%d remote=%d", env.local, env.remote)
		}
		st.pcLocal = env.local
		sync, ok := bytesField(clear, 6)
		if !ok {
			return errors.New("fake phone: sync reply missing body")
		}
		serviceBytes, _ := bytesField(sync, 4)
		if string(serviceBytes) != st.service {
			return fmt.Errorf("fake phone: sync reply service %q != %q", serviceBytes, st.service)
		}
		feature, ok := bytesField(sync, 5)
		if !ok {
			return errors.New("fake phone: sync reply missing uid feature")
		}
		salt, _ := bytesField(feature, 1)
		digest, _ := bytesField(feature, 2)
		if len(salt) != 8 || len(digest) != 32 {
			return errors.New("fake phone: invalid sync uid feature")
		}
		uidHash := sha256.Sum256([]byte(testUID))
		material := append(append([]byte(nil), salt...), uidHash[:]...)
		wantDigest := sha256.Sum256(material)
		if !bytes.Equal(digest, wantDigest[:]) {
			return errors.New("fake phone: sync uid feature digest mismatch")
		}
		encryptedCredential, ok := bytesField(sync, 6)
		if !ok {
			return errors.New("fake phone: sync reply missing credential")
		}
		credentialClear, err := aesGCMOpen(f.sessionKey, encryptedCredential)
		if err != nil {
			return fmt.Errorf("fake phone: sync reply credential decrypt: %w", err)
		}
		if group, _ := integerField(credentialClear, 1); group != 1 {
			return errors.New("fake phone: unsupported credential group")
		}
		credential, ok := bytesField(credentialClear, 3)
		if !ok {
			return errors.New("fake phone: missing credential body")
		}
		if credentialType, _ := integerField(credential, 1); credentialType != 2 {
			return errors.New("fake phone: unsupported credential type")
		}
		proof, ok := bytesField(credential, 3)
		if !ok {
			return errors.New("fake phone: missing credential proof")
		}
		challenge, ok := bytesField(proof, 1)
		if !ok || len(challenge) != 32 {
			return errors.New("fake phone: invalid sync challenge")
		}
		signature, ok := bytesField(proof, 2)
		if !ok {
			return errors.New("fake phone: missing sync signature")
		}
		clientKey, err := ecdsaCertificateKey(f.clientCreds.deviceCert)
		if err != nil {
			return err
		}
		challengeDigest := sha256.Sum256(challenge)
		if !ecdsa.VerifyASN1(clientKey, challengeDigest[:], signature) {
			return errors.New("fake phone: PC file-channel proof signature failed")
		}
		return st.sendServiceRequest()
	case logicalKindServiceResponse:
		if st.state != ffAwaitServiceResponse {
			return nil
		}
		responseBody, ok := bytesField(clear, 3)
		if !ok {
			return errors.New("fake phone: service response missing body")
		}
		status, err := decodeServiceResponse(responseBody)
		if err != nil || status != 0 {
			return fmt.Errorf("fake phone: service response status=%d err=%v", status, err)
		}
		return st.sendPortRequest()
	default:
		return nil
	}
}

func (st *fakeFilePhoneState) sendServiceRequest() error {
	f := st.phone
	config := appendIntegerField(nil, 1, uint64(st.clientID))
	config = appendBytesField(config, 4, st.transferKey[:])
	config = appendBytesField(config, 5, st.userKey[:])
	userData := appendIntegerField(nil, 1, 5)
	userData = appendBytesField(userData, 10, config)
	request := encodeServiceRequest(st.service, userData, clipboardTrustPair, clipboardTimeoutMS)
	inner := wrapLogicalInner(logicalKindServiceRequest, 2, request)
	encrypted, err := aesGCMSeal(f.sessionKey, inner)
	if err != nil {
		return err
	}
	frame, err := encodeLogicalFrame(logicalEnvelope{
		local:     f.phoneLocal,
		remote:    st.pcLocal,
		full:      st.fileNonce,
		encrypted: true,
		body:      encrypted,
	})
	if err != nil {
		return err
	}
	st.state = ffAwaitServiceResponse
	return f.sendMain(frame)
}

func (st *fakeFilePhoneState) sendPortRequest() error {
	f := st.phone
	body := appendIntegerField(nil, 1, uint64(st.clientID))
	body = appendIntegerField(body, 2, 1)
	body = appendIntegerField(body, 3, uint64(st.token))
	body = appendBytesField(body, 4, st.transferKey[:])
	body = appendBytesField(body, 5, st.userKey[:])
	control, err := encodeChannelControl(2, body)
	if err != nil {
		return err
	}
	encrypted, err := aesGCMSeal(f.sessionKey, control)
	if err != nil {
		return err
	}
	frame, err := encodeSDKDataFrame(st.pcLocal, encrypted)
	if err != nil {
		return err
	}
	st.state = ffAwaitPortResponse
	return f.sendMain(frame)
}

func (f *fakePhone) handleFilePortResponse(body []byte) error {
	st := f.file
	if st == nil {
		return nil
	}
	if len(body) < 2 || body[1] != 0 {
		return fmt.Errorf("fake phone: expected plaintext port response, mode=%d", body[1])
	}
	control, err := decodeChannelControl(body[2:])
	if err != nil {
		return fmt.Errorf("fake phone: port response control: %w", err)
	}
	if control.kind != 3 {
		return fmt.Errorf("fake phone: expected port response kind 3 got %d", control.kind)
	}
	requestID, ok := integerField(control.body, 1)
	if !ok || requestID != uint64(st.clientID) {
		return fmt.Errorf("fake phone: port response request id = %d", requestID)
	}
	serverID, ok := integerField(control.body, 2)
	if !ok {
		return errors.New("fake phone: port response missing server id")
	}
	port, ok := integerField(control.body, 3)
	if !ok || port == 0 || port > 0xffff {
		return errors.New("fake phone: port response invalid port")
	}
	version, _ := integerField(control.body, 5)
	if serverID != 1 || version != 1 {
		return fmt.Errorf("fake phone: port response server=%d version=%d", serverID, version)
	}
	if st.state != ffAwaitPortResponse {
		return nil
	}
	st.port = uint16(port)
	conn, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)})
	if err != nil {
		return fmt.Errorf("fake phone: dial file event port: %w", err)
	}
	st.udp = conn
	st.kcp = newFileEventKCPLink()
	go func() {
		buffer := make([]byte, 65536)
		for {
			n, err := conn.Read(buffer)
			if err != nil {
				return
			}
			data := make([]byte, n)
			copy(data, buffer[:n])
			select {
			case st.phone.fileUDPIn <- data:
			case <-st.phone.done:
				return
			}
		}
	}()
	// Plaintext client-info negotiation frame, matching the native phone.
	info, err := encodeFileTLV(3, 0, binaryBE32(1))
	if err != nil {
		return err
	}
	for _, item := range []struct {
		tag   uint16
		value uint32
	}{{1, 1}, {2, 0xff00}} {
		part, err := encodeFileTLV(3, item.tag, binaryBE32(item.value))
		if err != nil {
			return err
		}
		info = append(info, part...)
	}
	negotiation, err := encodeFileUnion(0, 0x100, info)
	if err != nil {
		return err
	}
	if err := st.kcp.send(negotiation); err != nil {
		return err
	}
	st.state = ffAwaitServerInfo
	return nil
}

func (f *fakePhone) handleFileUDP(data []byte) error {
	st := f.file
	if st == nil || st.kcp == nil {
		return nil
	}
	st.kcp.input(data)
	return f.pumpFileKCP(false)
}

func (f *fakePhone) pumpFileKCP(update bool) error {
	st := f.file
	if st == nil || st.kcp == nil || st.udp == nil {
		return nil
	}
	if update {
		st.kcp.update()
	}
	st.kcp.kcp.flush(IKCP_FLUSH_FULL)
	for _, packet := range st.kcp.takeOutput() {
		if _, err := st.udp.Write(packet); err != nil {
			// The PC closes its UDP socket after a failed transfer; a
			// connected UDP socket reports the resulting ICMP as ECONNREFUSED.
			if errors.Is(err, syscall.ECONNREFUSED) {
				continue
			}
			return err
		}
	}
	for _, message := range st.kcp.receive() {
		if err := st.handleFileMessage(message); err != nil {
			return err
		}
	}
	return nil
}

func (st *fakeFilePhoneState) sendSealedFrame(frame []byte) error {
	sealed, err := sealBulkPacket(st.transferKey[:], frame)
	if err != nil {
		return err
	}
	return st.kcp.send(sealed)
}

func fakeFileEnvelopeRequest(kind uint64, field uint32, body []byte) []byte {
	out := appendIntegerField(nil, 1, kind)
	return appendBytesField(out, field, body)
}

func (st *fakeFilePhoneState) sendInfoRequest() error {
	body := appendIntegerField(nil, 1, uint64(st.seq))
	request := fakeFileEnvelopeRequest(1, 3, body)
	encoded, err := sdkBytes(request)
	if err != nil {
		return err
	}
	if err := st.sendSealedFrame(encoded); err != nil {
		return err
	}
	st.state = ffAwaitInfoResponse
	return nil
}

func (st *fakeFilePhoneState) sendContentRequest(item uint64) error {
	body := appendIntegerField(nil, 1, uint64(st.seq))
	body = appendIntegerField(body, 2, item)
	request := fakeFileEnvelopeRequest(4, 6, body)
	encoded, err := sdkBytes(request)
	if err != nil {
		return err
	}
	return st.sendSealedFrame(encoded)
}

func (st *fakeFilePhoneState) sendStreamEvent(id, event uint32) error {
	frame, err := sdkEvent(id, event)
	if err != nil {
		return err
	}
	return st.sendSealedFrame(frame)
}

func (st *fakeFilePhoneState) handleFileMessage(raw []byte) error {
	clear, err := openBulkPacket(st.transferKey[:], raw)
	if err != nil {
		node, frameErr := decodeFileFrame(raw)
		if frameErr != nil {
			return fmt.Errorf("fake phone: file message is neither sealed nor TLV: %v", frameErr)
		}
		if node.kind != 0x100 || node.tag != 4 {
			return fmt.Errorf("fake phone: expected server_info frame, got kind=%d tag=%d", node.kind, node.tag)
		}
		fields, err := decodeFileTLVNodes(node.value)
		if err != nil || len(fields) != 2 {
			return fmt.Errorf("fake phone: invalid server info fields: %v", err)
		}
		if !bytes.Equal(fields[0].value, []byte{0, 0, 0, 1}) || !bytes.Equal(fields[1].value, []byte{0, 0, 0xff, 0}) {
			return fmt.Errorf("fake phone: unexpected server info values %x/%x", fields[0].value, fields[1].value)
		}
		if st.state != ffAwaitServerInfo {
			return nil
		}
		return st.sendInfoRequest()
	}
	node, err := decodeFileFrame(clear)
	if err != nil {
		return err
	}
	if node.kind != 0x100 {
		return fmt.Errorf("fake phone: unexpected branch kind %d tag %d", node.kind, node.tag)
	}
	switch node.tag {
	case 1:
		fields, err := decodeFileTLVNodes(node.value)
		if err != nil || len(fields) != 1 || fields[0].kind != 5 || fields[0].tag != 0 {
			return errors.New("fake phone: invalid clipboard byte frame")
		}
		envelope := fields[0].value
		root, err := parseFields(envelope)
		if err != nil {
			return err
		}
		kind, _ := integerField(envelope, 1)
		switch kind {
		case 3:
			body, ok := bytesField(envelope, 5)
			if !ok {
				return errors.New("fake phone: info response missing body")
			}
			fields, err := parseFields(body)
			if err != nil {
				return err
			}
			seq, _ := integerField(body, 1)
			if seq != uint64(st.seq) {
				return fmt.Errorf("fake phone: info response seq=%d want %d", seq, st.seq)
			}
			if status, ok := integerField(body, 2); ok && status != 0 {
				st.finish(fmt.Sprintf("file info rejected status=%d", status))
				return nil
			}
			var rows []fakeFileInfoRow
			for _, field := range fields {
				if field.id != 3 || field.wireType != 2 {
					continue
				}
				rowFields, err := parseFields(field.bytes)
				if err != nil {
					return err
				}
				rowIndex, _ := integerField(field.bytes, 1)
				if rowIndex != uint64(len(rows)) {
					return fmt.Errorf("fake phone: unexpected info row index %d", rowIndex)
				}
				info, ok := bytesField(field.bytes, 2)
				if !ok {
					return errors.New("fake phone: info row missing meta")
				}
				name, ok := bytesField(info, 1)
				if !ok {
					return errors.New("fake phone: info row missing name")
				}
				size, _ := integerField(info, 2)
				_ = rowFields
				rows = append(rows, fakeFileInfoRow{name: string(name), size: size})
			}
			if len(rows) == 0 {
				st.finish("empty file info response")
				return nil
			}
			st.rows = rows
			st.result.rows = rows
			st.expectedStreams = len(rows) * st.readers
			if st.modifyBeforeContent != nil {
				st.modifyBeforeContent()
			}
			for index := range rows {
				for r := 0; r < st.readers; r++ {
					if err := st.sendContentRequest(uint64(index)); err != nil {
						return err
					}
				}
			}
			st.state = ffAwaitContentResponse
			return nil
		case 5:
			body, ok := bytesField(envelope, 7)
			if !ok {
				return errors.New("fake phone: content response missing body")
			}
			seq, _ := integerField(body, 1)
			if seq != uint64(st.seq) {
				return fmt.Errorf("fake phone: content response seq=%d want %d", seq, st.seq)
			}
			if status, ok := integerField(body, 3); ok && status != 0 {
				st.finish(fmt.Sprintf("file content rejected status=%d", status))
				return nil
			}
			_ = root
			return nil
		default:
			return fmt.Errorf("fake phone: unexpected clipboard envelope kind %d", kind)
		}
	case 2:
		fields, err := decodeFileTLVNodes(node.value)
		if err != nil || len(fields) != 3 || fields[0].kind != 3 || fields[0].tag != 0 || fields[1].kind != 3 || fields[1].tag != 1 {
			return fmt.Errorf("fake phone: invalid stream frame: %v", err)
		}
		id := binary.BigEndian.Uint32(fields[0].value)
		packetType := binary.BigEndian.Uint32(fields[1].value)
		if packetType != 1 {
			return fmt.Errorf("fake phone: unexpected stream packet type %d", packetType)
		}
		if fields[2].kind != 0x101 || fields[2].tag != 2 || len(fields[2].value) < 2 || fields[2].value[0] != 0 || fields[2].value[1] != 0 {
			return errors.New("fake phone: invalid stream header detail")
		}
		groups, err := decodeFileTLVNodes(fields[2].value[2:])
		if err != nil || len(groups) != 1 || groups[0].kind != 0x100 || groups[0].tag != 0 {
			return errors.New("fake phone: invalid stream header metadata group")
		}
		attrs, err := decodeFileTLVNodes(groups[0].value)
		if err != nil || len(attrs) != 4 {
			return errors.New("fake phone: invalid stream header metadata")
		}
		if attrs[0].kind != 4 || attrs[0].tag != 0 || len(attrs[0].value) != 8 {
			return errors.New("fake phone: invalid stream length")
		}
		expected := int64(binary.BigEndian.Uint64(attrs[0].value))
		if attrs[1].tag != 1 || attrs[2].tag != 2 || attrs[3].tag != 3 {
			return errors.New("fake phone: invalid stream metadata tags")
		}
		if _, exists := st.streams[id]; exists {
			return errors.New("fake phone: duplicate stream id")
		}
		st.streams[id] = &fakeStream{
			id:       id,
			name:     string(attrs[2].value),
			mime:     string(attrs[1].value),
			expected: expected,
		}
		if len(st.streams) > st.expectedStreams && st.expectedStreams > 0 {
			return fmt.Errorf("fake phone: too many streams (%d > %d)", len(st.streams), st.expectedStreams)
		}
		return st.sendStreamEvent(id, 2)
	case 3:
		fields, err := decodeFileTLVNodes(node.value)
		if err != nil || len(fields) != 4 ||
			fields[0].kind != 3 || fields[0].tag != 0 ||
			fields[1].kind != 4 || fields[1].tag != 1 ||
			fields[2].kind != 3 || fields[2].tag != 2 ||
			fields[3].kind != 5 || fields[3].tag != 3 {
			return errors.New("fake phone: invalid stream data frame")
		}
		id := binary.BigEndian.Uint32(fields[0].value)
		offset := int64(binary.BigEndian.Uint64(fields[1].value))
		count := binary.BigEndian.Uint32(fields[2].value)
		data := fields[3].value
		if int(count) != len(data) {
			return fmt.Errorf("fake phone: stream data count %d != payload %d", count, len(data))
		}
		stream := st.streams[id]
		if stream == nil {
			return fmt.Errorf("fake phone: data for unknown stream %d", id)
		}
		if stream.ended {
			return nil
		}
		if offset != int64(len(stream.received)) {
			return fmt.Errorf("fake phone: stream offset %d != received %d", offset, len(stream.received))
		}
		if len(data) == 0 {
			if stream.expected >= 0 && offset != stream.expected {
				return fmt.Errorf("fake phone: EOF offset %d != declared %d", offset, stream.expected)
			}
			stream.ended = true
		} else {
			if stream.expected >= 0 && int64(len(stream.received))+int64(len(data)) > stream.expected {
				return fmt.Errorf("fake phone: stream exceeds declared length %d", stream.expected)
			}
			stream.received = append(stream.received, data...)
			if st.modifyAfterFirstData != nil {
				hook := st.modifyAfterFirstData
				st.modifyAfterFirstData = nil
				hook()
			}
			if st.completeAt && stream.expected >= 0 && int64(len(stream.received)) == stream.expected {
				stream.ended = true
			}
		}
		if !st.acked && st.expectedStreams > 0 && len(st.streams) == st.expectedStreams {
			allEnded := true
			for _, candidate := range st.streams {
				if !candidate.ended {
					allEnded = false
					break
				}
			}
			if allEnded {
				st.acked = true
				ids := make([]uint32, 0, len(st.streams))
				for streamID := range st.streams {
					ids = append(ids, streamID)
				}
				sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
				for _, streamID := range ids {
					if err := st.sendStreamEvent(streamID, 3); err != nil {
						return err
					}
				}
				st.finish("")
			}
		}
		return nil
	default:
		return fmt.Errorf("fake phone: unsupported stream frame tag %d", node.tag)
	}
}

func startFileSession(t *testing.T, phone *fakePhone, logs *syncLogRecorder) (context.CancelFunc, *Client, chan error) {
	t.Helper()
	client := New(Options{
		OnText: func(string) {},
		Logf:   logs.logf,
	})
	cancel, done := startFileSessionWithClient(t, phone, logs, client)
	return cancel, client, done
}

func startFileSessionWithClient(t *testing.T, phone *fakePhone, logs *syncLogRecorder, client *Client) (context.CancelFunc, chan error) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	phone.start(ctx)
	device := discoveredDevice{
		ID:         "01020304",
		DeviceType: peerKindPhone,
		Model:      "FakePhone",
		Host:       "127.0.0.1",
		Port:       phone.port,
		IPs:        []net.IP{net.ParseIP("127.0.0.1")},
	}
	sess := newSession(client, device, phone.clientCreds)
	client.devices[device.ID] = &deviceState{id: device.ID, online: true, lastSeen: time.Now(), session: sess}
	done := make(chan error, 1)
	go func() {
		err := sess.connectAndServe(ctx)
		if err != nil && ctx.Err() == nil {
			logs.logf("session connectAndServe ended: %v", err)
		}
		done <- err
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-phone.done:
		case <-time.After(2 * time.Second):
		}
	})
	return cancel, done
}

func waitForLog(t *testing.T, logs *syncLogRecorder, substring string, timeout time.Duration, phone *fakePhone) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if logs.contains(substring) {
			return
		}
		select {
		case err := <-phone.errCh:
			t.Fatalf("fake phone error: %v\nlogs:\n%s", err, logs.String())
		case <-time.After(5 * time.Millisecond):
		}
	}
	t.Fatalf("timed out waiting for log %q\nlogs:\n%s", substring, logs.String())
}

func waitFileResult(t *testing.T, phone *fakePhone, logs *syncLogRecorder, timeout time.Duration) fileServeResult {
	t.Helper()
	deadline := time.After(timeout)
	for {
		select {
		case result := <-phone.file.done:
			return result
		case err := <-phone.errCh:
			t.Fatalf("fake phone error: %v\nlogs:\n%s", err, logs.String())
		case <-deadline:
			t.Fatalf("timed out waiting for clipboard file result\nlogs:\n%s", logs.String())
		}
	}
}

func writeTestClipboardFile(t *testing.T, name string, data []byte) string {
	t.Helper()
	root := t.TempDir()
	path := root + "/" + name
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	return path
}

func TestOfferWithoutSessionStoredAndAnnouncedOnConnect(t *testing.T) {
	phone := newFakePhone(t, fakePhoneServeFiles)
	logs := &syncLogRecorder{}
	client := New(Options{OnText: func(string) {}, Logf: logs.logf})
	path := writeTestClipboardFile(t, "pending.bin", bytes.Repeat([]byte{0x19}, 5000))
	if err := client.OfferClipboardFiles(context.Background(), []string{path}); err != nil {
		t.Fatalf("OfferClipboardFiles without session: %v", err)
	}
	if !logs.contains("stored; no connected phone") {
		t.Fatalf("missing stored log:\n%s", logs.String())
	}
	// A fresh client with no connected phone still retains the snapshot.
	if offer := client.acquireCurrentOffer(); offer == nil {
		t.Fatal("offer not retained without session")
	} else {
		if offer.sequence != 1 || len(offer.files) != 1 {
			t.Fatalf("offer = seq %d files %d", offer.sequence, len(offer.files))
		}
		offer.release()
	}
	_, _ = startFileSessionWithClient(t, phone, logs, client)
	waitForLog(t, logs, "re-announced to", 5*time.Second, phone)
	result := waitFileResult(t, phone, logs, 10*time.Second)
	if result.failure != "" {
		t.Fatalf("serve failed: %s", result.failure)
	}
	if result.seq != 1 || len(result.received) != 1 || len(result.received[0].data) != 5000 {
		t.Fatalf("result = %+v", result)
	}
}

func TestFakePhoneServesClipboardFile(t *testing.T) {
	phone := newFakePhone(t, fakePhoneServeFiles)
	logs := &syncLogRecorder{}
	_, client, _ := startFileSession(t, phone, logs)
	waitForLog(t, logs, "session 01020304 authenticated", 5*time.Second, phone)

	content := make([]byte, 700_000)
	for i := range content {
		content[i] = byte(i % 251)
	}
	path := writeTestClipboardFile(t, "synthetic.bin", content)
	if err := client.OfferClipboardFiles(context.Background(), []string{path}); err != nil {
		t.Fatalf("OfferClipboardFiles: %v", err)
	}
	result := waitFileResult(t, phone, logs, 10*time.Second)
	if result.failure != "" {
		t.Fatalf("file serve failed: %s\nlogs:\n%s", result.failure, logs.String())
	}
	if result.seq != 1 || !result.advanced || result.name != "synthetic.bin" || !bytes.Equal(result.mimes, []byte{0}) {
		t.Fatalf("announcement = seq %d advanced %v name %q mimes %v", result.seq, result.advanced, result.name, result.mimes)
	}
	if len(result.rows) != 1 || result.rows[0].name != "synthetic.bin" || result.rows[0].size != uint64(len(content)) {
		t.Fatalf("rows = %+v", result.rows)
	}
	if len(result.received) != 1 || !bytes.Equal(result.received[0].data, content) {
		t.Fatalf("received streams = %d, bytes equal=%v", len(result.received), len(result.received) == 1 && bytes.Equal(result.received[0].data, content))
	}
	if result.received[0].name != "synthetic.bin" || result.received[0].mime != "application/octet-stream" {
		t.Fatalf("stream meta = %+v", result.received[0])
	}
	waitForLog(t, logs, "clipboard file transfer complete", 3*time.Second, phone)
	for _, want := range []string{
		"clipboard offer seq=1",
		"clipboard file channel opened by",
		"clipboard file channel accepted",
		"clipboard file event socket opened",
		"clipboard file KCP peer connected",
		"clipboard file event framing negotiated",
		"clipboard file info sent",
		"clipboard file content queued",
		"clipboard file stream accepted by phone",
		"clipboard file stream sending",
		"clipboard file stream end queued",
	} {
		if !logs.contains(want) {
			t.Fatalf("missing log %q\nlogs:\n%s", want, logs.String())
		}
	}
}

func TestFakePhoneServesClipboardImageToTwoReaders(t *testing.T) {
	phone := newFakePhone(t, fakePhoneServeFiles)
	phone.file.readers = 2
	logs := &syncLogRecorder{}
	_, client, _ := startFileSession(t, phone, logs)
	waitForLog(t, logs, "session 01020304 authenticated", 5*time.Second, phone)

	png := append([]byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}, bytes.Repeat([]byte{0x5a}, 90_000)...)
	if err := client.OfferClipboardImage(context.Background(), png); err != nil {
		t.Fatalf("OfferClipboardImage: %v", err)
	}
	result := waitFileResult(t, phone, logs, 10*time.Second)
	if result.failure != "" {
		t.Fatalf("image serve failed: %s\nlogs:\n%s", result.failure, logs.String())
	}
	if !bytes.Equal(result.mimes, []byte{157}) {
		t.Fatalf("image mime codes = %v", result.mimes)
	}
	if len(result.rows) != 1 || result.rows[0].name == "" || result.rows[0].size != uint64(len(png)) {
		t.Fatalf("image rows = %+v", result.rows)
	}
	if !strings.HasPrefix(result.rows[0].name, "Clipboard-") || !strings.HasSuffix(result.rows[0].name, ".png") {
		t.Fatalf("image name = %q", result.rows[0].name)
	}
	// Two concurrent readers must both receive the full image bytes.
	if len(result.received) != 2 {
		t.Fatalf("received streams = %d, want 2", len(result.received))
	}
	for _, stream := range result.received {
		if !bytes.Equal(stream.data, png) {
			t.Fatalf("stream %d bytes differ (got %d want %d)", stream.id, len(stream.data), len(png))
		}
		if stream.mime != "image/png" || stream.name != result.rows[0].name {
			t.Fatalf("stream meta = %+v", stream)
		}
	}
	waitForLog(t, logs, "clipboard file transfer complete", 3*time.Second, phone)
}

func TestFakePhoneImageCompletesOnDeclaredSize(t *testing.T) {
	phone := newFakePhone(t, fakePhoneServeFiles)
	phone.file.completeAt = true
	logs := &syncLogRecorder{}
	_, client, _ := startFileSession(t, phone, logs)
	waitForLog(t, logs, "session 01020304 authenticated", 5*time.Second, phone)
	png := append([]byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}, bytes.Repeat([]byte{0x31}, 50_000)...)
	if err := client.OfferClipboardImage(context.Background(), png); err != nil {
		t.Fatalf("OfferClipboardImage: %v", err)
	}
	result := waitFileResult(t, phone, logs, 10*time.Second)
	if result.failure != "" {
		t.Fatalf("image serve failed: %s", result.failure)
	}
	if len(result.received) != 1 || !bytes.Equal(result.received[0].data, png) {
		t.Fatalf("received bytes differ")
	}
}

func TestFakePhoneServesMultipleFiles(t *testing.T) {
	phone := newFakePhone(t, fakePhoneServeFiles)
	logs := &syncLogRecorder{}
	_, client, _ := startFileSession(t, phone, logs)
	waitForLog(t, logs, "session 01020304 authenticated", 5*time.Second, phone)

	pdf := bytes.Repeat([]byte{0x25}, 40_000)
	note := []byte("你好，文件剪贴板")
	root := t.TempDir()
	pdfPath := root + "/report.pdf"
	txtPath := root + "/note.txt"
	if err := os.WriteFile(pdfPath, pdf, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(txtPath, note, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := client.OfferClipboardFiles(context.Background(), []string{pdfPath, txtPath}); err != nil {
		t.Fatalf("OfferClipboardFiles: %v", err)
	}
	result := waitFileResult(t, phone, logs, 10*time.Second)
	if result.failure != "" {
		t.Fatalf("multi-file serve failed: %s\nlogs:\n%s", result.failure, logs.String())
	}
	if len(result.rows) != 2 || result.rows[0].name != "report.pdf" || result.rows[0].size != uint64(len(pdf)) ||
		result.rows[1].name != "note.txt" || result.rows[1].size != uint64(len(note)) {
		t.Fatalf("rows = %+v", result.rows)
	}
	if len(result.received) != 2 {
		t.Fatalf("received = %d streams", len(result.received))
	}
	byName := map[string][]byte{}
	for _, stream := range result.received {
		byName[stream.name] = stream.data
	}
	if !bytes.Equal(byName["report.pdf"], pdf) || byName["report.pdf"] == nil {
		t.Fatalf("pdf stream bytes differ")
	}
	if !bytes.Equal(byName["note.txt"], note) {
		t.Fatalf("txt stream bytes differ: %q", byName["note.txt"])
	}
	mimes := map[string]bool{}
	for _, stream := range result.received {
		mimes[stream.name+"@"+stream.mime] = true
	}
	if !mimes["report.pdf@application/pdf"] || !mimes["note.txt@text/plain"] {
		t.Fatalf("stream mimes = %v", mimes)
	}
}

func TestFakePhoneStaleFileFailsWithoutSendingBytes(t *testing.T) {
	phone := newFakePhone(t, fakePhoneServeFiles)
	logs := &syncLogRecorder{}
	path := writeTestClipboardFile(t, "stale.bin", bytes.Repeat([]byte{0x7f}, 20_000))
	phone.file.modifyBeforeContent = func() {
		_ = os.Remove(path)
	}
	_, client, _ := startFileSession(t, phone, logs)
	waitForLog(t, logs, "session 01020304 authenticated", 5*time.Second, phone)

	if err := client.OfferClipboardFiles(context.Background(), []string{path}); err != nil {
		t.Fatalf("OfferClipboardFiles: %v", err)
	}
	waitForLog(t, logs, "clipboard file transfer failed", 5*time.Second, phone)
	if logs.contains("clipboard file stream sending") || logs.contains("clipboard file content queued") {
		t.Fatalf("stale file produced stream logs:\n%s", logs.String())
	}
	select {
	case result := <-phone.file.done:
		if result.failure == "" && len(result.received) > 0 {
			t.Fatalf("stale file unexpectedly delivered %d streams", len(result.received))
		}
	default:
	}
	select {
	case err := <-phone.errCh:
		t.Fatalf("fake phone error: %v", err)
	default:
	}
}

func TestFakePhoneModifiedFileFailsMidRead(t *testing.T) {
	phone := newFakePhone(t, fakePhoneServeFiles)
	logs := &syncLogRecorder{}
	content := bytes.Repeat([]byte{0x33}, 300_000)
	path := writeTestClipboardFile(t, "changing.bin", content)
	phone.file.modifyAfterFirstData = func() {
		_ = os.WriteFile(path, []byte("modified private replacement"), 0o600)
	}
	_, client, _ := startFileSession(t, phone, logs)
	waitForLog(t, logs, "session 01020304 authenticated", 5*time.Second, phone)

	if err := client.OfferClipboardFiles(context.Background(), []string{path}); err != nil {
		t.Fatalf("OfferClipboardFiles: %v", err)
	}
	waitForLog(t, logs, "clipboard file transfer failed", 8*time.Second, phone)
	// No stream may complete with altered bytes.
	select {
	case result := <-phone.file.done:
		if result.failure == "" {
			for _, stream := range result.received {
				if !bytes.Equal(stream.data, content) {
					t.Fatalf("delivered modified bytes (%d bytes)", len(stream.data))
				}
			}
		}
	default:
	}
}

func TestFakePhoneFileReplacementOfferSupersedes(t *testing.T) {
	phone := newFakePhone(t, fakePhoneServeFiles)
	logs := &syncLogRecorder{}
	_, client, _ := startFileSession(t, phone, logs)
	waitForLog(t, logs, "session 01020304 authenticated", 5*time.Second, phone)

	path1 := writeTestClipboardFile(t, "first.bin", []byte("first"))
	if err := client.OfferClipboardFiles(context.Background(), []string{path1}); err != nil {
		t.Fatal(err)
	}
	waitForLog(t, logs, "clipboard offer seq=1", 3*time.Second, phone)
	// A new local copy replaces the older offer and increments sequence.
	path2 := writeTestClipboardFile(t, "second.bin", []byte("second-content"))
	if err := client.OfferClipboardFiles(context.Background(), []string{path2}); err != nil {
		t.Fatal(err)
	}
	waitForLog(t, logs, "clipboard offer seq=2", 3*time.Second, phone)
	if offer := client.acquireCurrentOffer(); offer == nil || offer.sequence != 2 || offer.files[0].name != "second.bin" {
		t.Fatalf("current offer = %+v", offer)
	}
}

func TestSessionRoutingCoexistsWithFetchAndInbound(t *testing.T) {
	sess := &session{nextLocal: 2, auxOut: make(chan queuedFrame, 8)}
	fetchIn := make(chan fetchMessage, 4)
	fetch := &richFetchJob{local: 2, full: 0x11112222, in: fetchIn}
	inboundIn := make(chan fetchMessage, 4)
	inbound := &clipboardFileService{local: 3, peerID: 0x92, nonce: 0x33334444, in: inboundIn}
	sess.fetch = fetch
	sess.inbound = inbound

	fileSync, err := encodeLogicalFrame(logicalEnvelope{
		local:  0x92,
		remote: 3,
		full:   0x33334444,
		body:   wrapLogicalInner(logicalKindSync, 6, encodeLogicalSync(15000, 16, clipboardServicePhone, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	_, fileSyncBody, err := decodeFrame(fileSync)
	if err != nil {
		t.Fatal(err)
	}
	if !sess.routeFetchFrame(0x11, fileSyncBody) {
		t.Fatal("inbound file frame was not routed")
	}
	select {
	case msg := <-inboundIn:
		if msg.kind != 0x11 {
			t.Fatalf("inbound got kind %#x", msg.kind)
		}
	default:
		t.Fatal("inbound service did not receive frame")
	}
	if len(fetchIn) != 0 {
		t.Fatal("outbound fetch received inbound file frame")
	}

	fetchFrame, err := encodeLogicalFrame(logicalEnvelope{local: 2, full: 0x11112222, body: wrapLogicalInner(logicalKindSync, 6, encodeLogicalSync(30000, 16, clipboardServicePhone, nil))})
	if err != nil {
		t.Fatal(err)
	}
	_, fetchBody, _ := decodeFrame(fetchFrame)
	if !sess.routeFetchFrame(0x11, fetchBody) {
		t.Fatal("fetch frame was not routed")
	}
	if len(fetchIn) != 1 {
		t.Fatal("fetch did not receive frame")
	}

	if sess.routeFetchFrame(0x29, []byte{1, 1, 2, 3}) {
		t.Fatal("main networking slot 1 was consumed")
	}
	if !sess.routeFetchFrame(0x29, []byte{3, 1, 2, 3}) {
		t.Fatal("inbound 0x29 slot 3 was not routed")
	}
	select {
	case msg := <-inboundIn:
		if msg.kind != 0x29 {
			t.Fatalf("inbound 0x29 kind %#x", msg.kind)
		}
	default:
		t.Fatal("inbound did not receive 0x29 slot 3")
	}
	if !sess.routeFetchFrame(0x29, []byte{2, 1, 9}) {
		t.Fatal("fetch 0x29 slot 2 was not routed")
	}
	if len(fetchIn) != 2 {
		t.Fatal("fetch did not receive 0x29 slot 2")
	}
	if _, err := decodeLogicalFrameBody(fileSyncBody); err != nil {
		t.Fatal(err)
	}

	// Allocator never hands out an id already used by fetch or inbound.
	sess.mu.Lock()
	next := sess.allocateLocalLocked()
	sess.mu.Unlock()
	if next == 2 || next == 3 {
		t.Fatalf("allocator returned busy local %d", next)
	}
}

func decodeLogicalFrameBody(body []byte) (logicalEnvelope, error) {
	return decodeLogicalEnvelope(body)
}
