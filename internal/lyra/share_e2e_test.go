package lyra

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Fake phone that initiates a native Mi Share transfer (phone -> computer),
// mirroring the Android sender side of file_channel.rs / share_sender.rs.

type shareTestFile struct {
	name string
	data []byte
	mime string
}

type phoneOutStream struct {
	id        uint32
	index     int
	announced bool
	requested bool
	sent      bool
	acked     bool
}

type phoneInboundSender struct {
	t        *testing.T
	phone    *fakePhone
	files    []shareTestFile
	task     string
	nonce    uint32
	key      [32]byte
	userKey  [32]byte
	clientID uint32

	// fault injection
	tamperProof     bool
	stopBeforePort  bool
	badOfferName    string
	badRecordOffset bool
	// sequential emulates the native phone sender, which announces the next
	// file only after the computer acknowledges the previous stream.
	sequential bool

	mainCh chan shareMainFrame
	udpIn  chan []byte
	done   chan error

	// goroutine-local state
	sessionKey      []byte
	clientLocal     uint8
	replyVerified   bool
	serviceSent     bool
	serviceAccepted bool
	portRequestSent bool
	clientInfoSent  bool
	udp             *net.UDPConn
	kcp             *kcpLink
	serverAddr      *net.UDPAddr
	dataKey         []byte
	tcp             net.Conn
	manifest        []byte
	streams         []phoneOutStream
	assembler       bytesAssembler
	finishSent      bool
	completed       bool
}

func newPhoneInboundSender(t *testing.T, phone *fakePhone, files []shareTestFile) *phoneInboundSender {
	sender := &phoneInboundSender{
		t:        t,
		phone:    phone,
		files:    files,
		task:     "phonetask01",
		nonce:    0x4d3c2b1a,
		clientID: 1,
		mainCh:   make(chan shareMainFrame, 32),
		udpIn:    make(chan []byte, 64),
		done:     make(chan error, 1),
	}
	if _, err := rand.Read(sender.key[:]); err != nil {
		t.Fatalf("share key: %v", err)
	}
	if _, err := rand.Read(sender.userKey[:]); err != nil {
		t.Fatalf("share user key: %v", err)
	}
	phone.hook = sender.hook
	return sender
}

func (s *phoneInboundSender) start(ctx context.Context) {
	go func() {
		s.done <- s.run(ctx)
	}()
}

func (s *phoneInboundSender) hook(kind byte, body []byte) (bool, error) {
	switch kind {
	case 0x11:
		env, err := decodeLogicalEnvelope(body)
		if err != nil || env.full != s.nonce {
			return false, nil
		}
		select {
		case s.mainCh <- shareMainFrame{kind: kind, body: body}:
			return true, nil
		default:
			return true, errors.New("phone share main queue full")
		}
	case 0x29:
		if len(body) >= 2 && body[0] != 1 {
			select {
			case s.mainCh <- shareMainFrame{kind: kind, body: body}:
				return true, nil
			default:
				return true, errors.New("phone share main queue full")
			}
		}
	}
	return false, nil
}

func (s *phoneInboundSender) close() {
	if s.tcp != nil {
		_ = s.tcp.Close()
		s.tcp = nil
	}
	if s.udp != nil {
		_ = s.udp.Close()
		s.udp = nil
	}
}

func (s *phoneInboundSender) buildProofGroup() ([]byte, error) {
	var signingKey *ecdsa.PrivateKey
	if s.tamperProof {
		other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		signingKey = other
	} else {
		signingKey = s.phone.phoneKey
	}
	challenge, err := randomBytes(32)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(challenge)
	signature, err := ecdsa.SignASN1(rand.Reader, signingKey, digest[:])
	if err != nil {
		return nil, err
	}
	proof := appendBytesField(nil, 1, challenge)
	proof = appendBytesField(proof, 2, signature)
	credential := appendIntegerField(nil, 1, 2)
	credential = appendBytesField(credential, 3, proof)
	group := appendIntegerField(nil, 1, 1)
	group = appendBytesField(group, 3, credential)
	return group, nil
}

func (s *phoneInboundSender) buildSyncRequest() ([]byte, error) {
	group, err := s.buildProofGroup()
	if err != nil {
		return nil, err
	}
	encrypted, err := aesGCMSeal(s.sessionKey, group)
	if err != nil {
		return nil, err
	}
	salt, err := randomBytes(8)
	if err != nil {
		return nil, err
	}
	uidDigest := sha256.Sum256([]byte(s.phone.clientCreds.uid))
	hash := sha256.New()
	hash.Write(salt)
	hash.Write(uidDigest[:])
	feature := appendBytesField(nil, 1, salt)
	feature = appendBytesField(feature, 2, hash.Sum(nil))
	sync := appendIntegerField(nil, 1, 15000)
	sync = appendIntegerField(sync, 2, 48)
	sync = appendIntegerField(sync, 3, 1)
	sync = appendBytesField(sync, 4, []byte(sharePCService))
	sync = appendBytesField(sync, 5, feature)
	sync = appendBytesField(sync, 6, encrypted)
	inner := wrapLogicalInner(logicalKindSync, 6, sync)
	logical := appendIntegerField(nil, 1, uint64(s.phone.phoneLocal))
	logical = appendIntegerField(logical, 3, uint64(s.nonce))
	logical = appendBytesField(logical, 5, inner)
	return encodeFrame(0x11, appendBytesField(nil, 2, appendBytesField(nil, 1, logical)))
}

func (s *phoneInboundSender) buildServiceRequestInner() []byte {
	config := appendIntegerField(nil, 1, uint64(s.clientID))
	config = appendBytesField(config, 4, s.key[:])
	config = appendBytesField(config, 5, s.userKey[:])
	user := appendIntegerField(nil, 1, 1) // Android platform
	user = appendBytesField(user, 10, config)
	body := appendIntegerField(nil, 1, 1)
	body = appendBytesField(body, 2, []byte(sharePCService))
	body = appendBytesField(body, 3, user)
	body = appendIntegerField(body, 4, 48)
	body = appendIntegerField(body, 5, 10000)
	body = appendIntegerField(body, 6, 128)
	body = appendIntegerField(body, 7, 1)
	return wrapLogicalInner(logicalKindServiceRequest, 2, body)
}

func (s *phoneInboundSender) run(ctx context.Context) error {
	defer s.close()
	select {
	case <-s.phone.mainReady:
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(3 * time.Second):
		return errors.New("phone: main connection never became ready")
	}
	s.sessionKey = s.phone.sessionKey
	request, err := s.buildSyncRequest()
	if err != nil {
		return err
	}
	if err := s.phone.queueMain(request); err != nil {
		return err
	}
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case frame := <-s.mainCh:
			if err := s.handleMain(frame); err != nil {
				return err
			}
		case data := <-s.udpIn:
			if s.kcp == nil {
				continue
			}
			s.kcp.input(data)
			if err := s.pumpKCP(); err != nil {
				return err
			}
		case <-ticker.C:
			if s.kcp != nil {
				if err := s.pumpKCP(); err != nil {
					return err
				}
			}
			if s.completed {
				return nil
			}
		}
	}
}

func (s *phoneInboundSender) handleMain(frame shareMainFrame) error {
	switch frame.kind {
	case 0x11:
		env, err := decodeLogicalEnvelope(frame.body)
		if err != nil {
			return err
		}
		if env.full != s.nonce {
			return nil
		}
		if !s.replyVerified {
			if env.encrypted {
				return errors.New("phone: unexpected encrypted reply before verification")
			}
			if env.remote != s.phone.phoneLocal {
				return fmt.Errorf("phone: reply remote = %d", env.remote)
			}
			if kind, _ := integerField(env.body, 1); kind != logicalKindSync {
				return errors.New("phone: reply is not a sync")
			}
			sync, ok := bytesField(env.body, 6)
			if !ok {
				return errors.New("phone: reply missing sync body")
			}
			if service, _ := bytesField(sync, 4); string(service) != sharePCService {
				return fmt.Errorf("phone: reply service = %q", service)
			}
			encrypted, err := shareUniqueBytes(sync, 6, 4096)
			if err != nil {
				return err
			}
			clear, err := aesGCMOpen(s.sessionKey, encrypted)
			if err != nil {
				return fmt.Errorf("phone: reply credential decrypt: %w", err)
			}
			if err := verifyShareProof(clear, s.phone.clientCreds.deviceCert); err != nil {
				return fmt.Errorf("phone: client proof: %w", err)
			}
			s.clientLocal = env.local
			s.replyVerified = true
			reply, err := logicalPacket(uint64(s.phone.phoneLocal), uint64(s.clientLocal), uint64(s.nonce), s.sessionKey, s.buildServiceRequestInner())
			if err != nil {
				return err
			}
			if err := s.phone.queueMain(reply); err != nil {
				return err
			}
			s.serviceSent = true
			return nil
		}
		if !env.encrypted {
			if kind, _ := integerField(env.body, 1); kind == logicalKindClose {
				return errors.New("phone: computer closed share channel")
			}
			return nil
		}
		clear, err := aesGCMOpen(s.sessionKey, env.body)
		if err != nil {
			return fmt.Errorf("phone: logical decrypt: %w", err)
		}
		kind, _ := integerField(clear, 1)
		switch kind {
		case logicalKindServiceResponse:
			response, _ := bytesField(clear, 3)
			if code, _ := integerField(response, 1); code != 0 {
				return fmt.Errorf("phone: service rejected code %d", code)
			}
			s.serviceAccepted = true
			if s.stopBeforePort {
				return nil
			}
			control, err := encodeSharePortRequest(s.clientID, s.nonce, s.key[:], s.userKey[:])
			if err != nil {
				return err
			}
			payload := append([]byte{s.clientLocal, 0}, control...)
			out, err := encodeFrame(0x29, payload)
			if err != nil {
				return err
			}
			s.portRequestSent = true
			return s.phone.queueMain(out)
		case logicalKindClose:
			return errors.New("phone: computer closed share channel after service")
		}
		return nil
	case 0x29:
		if len(frame.body) < 2 || frame.body[0] != s.phone.phoneLocal {
			return nil
		}
		clear, err := decodeShareControlPayload(frame.body, s.sessionKey)
		if err != nil {
			return fmt.Errorf("phone: port response payload: %w", err)
		}
		control, err := decodeChannelControl(clear)
		if err != nil {
			return fmt.Errorf("phone: port response control: %w", err)
		}
		if control.kind != 3 {
			return fmt.Errorf("phone: expected port response, got kind %d", control.kind)
		}
		response, err := decodePeerPortResponse(control.body)
		if err != nil {
			return err
		}
		if uint64(s.clientID) != response.requestID {
			return fmt.Errorf("phone: port response client id %d", response.requestID)
		}
		if response.sdkID == 0 || response.port == 0 {
			return errors.New("phone: invalid port response")
		}
		return s.openEventChannel(response.sdkID, response.port)
	}
	return nil
}

func (s *phoneInboundSender) openEventChannel(serverID uint32, port uint16) error {
	if s.portRequestSent == false {
		return errors.New("phone: port response before request")
	}
	if s.udp != nil {
		return nil
	}
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		return err
	}
	s.udp = udp
	s.serverAddr = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)}
	s.kcp = newShareKCPLink()
	go func() {
		buffer := make([]byte, 65535)
		for {
			n, _, err := udp.ReadFromUDP(buffer)
			if err != nil {
				return
			}
			data := make([]byte, n)
			copy(data, buffer[:n])
			select {
			case s.udpIn <- data:
			case <-time.After(2 * time.Second):
				return
			}
		}
	}()
	fields := make([]byte, 0, 32)
	fields, _ = appendTLV(fields, 3, 0, binary.BigEndian.AppendUint32(nil, serverID))
	fields, _ = appendTLV(fields, 3, 1, binary.BigEndian.AppendUint32(nil, 1))
	fields, _ = appendTLV(fields, 3, 2, binary.BigEndian.AppendUint32(nil, 0xff00))
	info, err := tlvUnion(0, 0x100, fields)
	if err != nil {
		return err
	}
	if err := s.kcp.send(info); err != nil {
		return err
	}
	s.clientInfoSent = true
	return s.pumpKCP()
}

func (s *phoneInboundSender) pumpKCP() error {
	for iteration := 0; iteration < 8; iteration++ {
		if s.kcp == nil || s.udp == nil || s.serverAddr == nil {
			return nil
		}
		s.kcp.update()
		for _, packet := range s.kcp.takeOutput() {
			if _, err := s.udp.WriteToUDP(packet, s.serverAddr); err != nil {
				return err
			}
		}
		messages := s.kcp.receive()
		if len(messages) == 0 {
			return nil
		}
		for _, message := range messages {
			if err := s.handleKCPMessage(message); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *phoneInboundSender) sendSealed(plaintext []byte) error {
	sealed, err := bulkSeal(s.key[:], plaintext)
	if err != nil {
		return err
	}
	return s.kcp.send(sealed)
}

func (s *phoneInboundSender) handleKCPMessage(message []byte) error {
	if plaintext, err := bulkOpen(s.key[:], message); err == nil {
		return s.handleSealed(plaintext)
	}
	if branch, err := tlvFrame(message); err == nil && branch.kind == 0x100 && branch.tag == 4 {
		// Plaintext server-info reply.
		return nil
	}
	return errors.New("phone: unexpected KCP message from computer")
}

func (s *phoneInboundSender) handleSealed(plaintext []byte) error {
	outer, err := tlvFrame(plaintext)
	if err != nil || outer.kind != 0x100 || outer.tag != 1 {
		return fmt.Errorf("phone: unexpected sealed frame: %v", err)
	}
	fields, err := parseTLVNodes(outer.value)
	if err != nil || len(fields) != 1 || fields[0].kind != 5 || fields[0].tag != 0 {
		return errors.New("phone: malformed sealed frame fields")
	}
	express := fields[0].value
	complete, done, err := s.assembler.push(express)
	if err != nil {
		return err
	}
	inner, err := tlvFrame(express)
	if err != nil {
		return err
	}
	if inner.kind != 0x100 {
		return fmt.Errorf("phone: unexpected express kind %x", inner.kind)
	}
	switch inner.tag {
	case 1:
		return s.handleSocketOffer(inner.value)
	case 2:
		if done {
			return s.handleControlMessage(complete)
		}
		return nil
	case 4:
		return s.handleStreamBegin(inner.value)
	case 5:
		return s.handleStreamResult(inner.value)
	}
	return fmt.Errorf("phone: unexpected express tag %d", inner.tag)
}

func (s *phoneInboundSender) handleSocketOffer(value []byte) error {
	if s.tcp != nil {
		return errors.New("phone: duplicate socket offer")
	}
	fields, err := parseTLVNodes(value)
	if err != nil {
		return err
	}
	portBytes, err := tlvUniqueNode(fields, 3, 3)
	if err != nil || len(portBytes) != 4 {
		return errors.New("phone: socket offer missing port")
	}
	port := binary.BigEndian.Uint32(portBytes)
	key, err := tlvUniqueNode(fields, 4, 5)
	if err != nil || len(key) != 16 {
		return errors.New("phone: socket offer missing key")
	}
	if port == 0 {
		return errors.New("phone: invalid data port")
	}
	conn, err := net.DialTimeout("tcp4", net.JoinHostPort("127.0.0.1", fmt.Sprintf("%d", port)), 3*time.Second)
	if err != nil {
		return fmt.Errorf("phone: connect data socket: %w", err)
	}
	s.tcp = conn
	s.dataKey = append([]byte(nil), key...)
	manifest, err := s.buildManifest()
	if err != nil {
		return err
	}
	s.manifest = manifest
	message, err := byteMessage(0, manifest)
	if err != nil {
		return err
	}
	return s.sendSealed(message)
}

func (s *phoneInboundSender) buildManifest() ([]byte, error) {
	files := make([]outgoingShareFile, 0, len(s.files))
	for _, file := range s.files {
		mime := file.mime
		if mime == "" {
			mime = "application/octet-stream"
		}
		files = append(files, outgoingShareFile{name: file.name, size: uint64(len(file.data)), mime: mime})
	}
	return encodeShareRequest("Test phone", s.task, files)
}

func (s *phoneInboundSender) announceStream(index int) error {
	stream := &s.streams[index]
	file := s.files[stream.index]
	mime := file.mime
	if mime == "" {
		mime = "application/octet-stream"
	}
	offerFields := make([]byte, 0, 128)
	offerFields, _ = appendTLV(offerFields, 3, 0, binary.BigEndian.AppendUint32(nil, 0))
	offerFields, _ = appendTLV(offerFields, 3, 1, binary.BigEndian.AppendUint32(nil, stream.id))
	offerFields, _ = appendTLV(offerFields, 4, 2, binary.BigEndian.AppendUint64(nil, uint64(len(file.data))))
	offerFields, _ = appendTLV(offerFields, 5, 3, []byte(mime))
	name := file.name
	if s.badOfferName != "" && index == 0 {
		name = s.badOfferName
	}
	offerFields, _ = appendTLV(offerFields, 5, 4, []byte(name))
	offerFields, _ = appendTLV(offerFields, 5, 5, []byte(fmt.Sprintf("file_id_%d", stream.index)))
	express, err := tlvUnion(3, 0x100, offerFields)
	if err != nil {
		return err
	}
	wrapped, err := shareSDKBytes(express)
	if err != nil {
		return err
	}
	if err := s.sendSealed(wrapped); err != nil {
		return err
	}
	stream.announced = true
	return nil
}

func (s *phoneInboundSender) sendFinish() error {
	finish, err := byteMessage(0, encodeShareFinish())
	if err != nil {
		return err
	}
	if err := s.sendSealed(finish); err != nil {
		return err
	}
	s.finishSent = true
	return nil
}

func (s *phoneInboundSender) handleStreamResult(value []byte) error {
	fields, err := parseTLVNodes(value)
	if err != nil {
		return err
	}
	idBytes, err := tlvUniqueNode(fields, 1, 3)
	if err != nil || len(idBytes) != 4 {
		return errors.New("phone: stream result missing id")
	}
	id := binary.BigEndian.Uint32(idBytes)
	resultBytes, err := tlvUniqueNode(fields, 2, 3)
	if err != nil || len(resultBytes) != 4 {
		return errors.New("phone: stream result missing state")
	}
	if result := int32(binary.BigEndian.Uint32(resultBytes)); result != 1 {
		return fmt.Errorf("phone: stream %d rejected with %d", id, result)
	}
	for i := range s.streams {
		stream := &s.streams[i]
		if stream.id != id {
			continue
		}
		if !stream.sent || !stream.requested {
			return fmt.Errorf("phone: premature stream result for %d", id)
		}
		stream.acked = true
		for next := range s.streams {
			if !s.streams[next].announced {
				if err := s.announceStream(next); err != nil {
					return err
				}
				return s.pumpKCP()
			}
		}
		if s.allStreamsSent() && !s.finishSent {
			if err := s.sendFinish(); err != nil {
				return err
			}
			return s.pumpKCP()
		}
		return nil
	}
	return fmt.Errorf("phone: stream result for unknown stream %d", id)
}

func (s *phoneInboundSender) handleControlMessage(message []byte) error {
	command, _ := integerField(message, 1)
	body, _ := bytesField(message, 2)
	switch command {
	case 2:
		if err := decodeShareAccept(body, s.task); err != nil {
			return fmt.Errorf("phone: acceptance rejected: %w", err)
		}
		s.streams = nil
		for index := range s.files {
			id := uint32(index + 1)
			s.streams = append(s.streams, phoneOutStream{id: id, index: index})
		}
		limit := len(s.streams)
		if s.sequential {
			limit = 1
		}
		for index := 0; index < limit; index++ {
			if err := s.announceStream(index); err != nil {
				return err
			}
		}
		return s.pumpKCP()
	case 8:
		if s.finishSent == false {
			return errors.New("phone: completion before finish")
		}
		if value, _ := integerField(body, 1); value != 1 {
			return fmt.Errorf("phone: completion body kind %d", value)
		}
		s.completed = true
		return nil
	}
	return fmt.Errorf("phone: unexpected control command %d", command)
}

func (s *phoneInboundSender) handleStreamBegin(value []byte) error {
	fields, err := parseTLVNodes(value)
	if err != nil {
		return err
	}
	idBytes, err := tlvUniqueNode(fields, 1, 3)
	if err != nil || len(idBytes) != 4 {
		return errors.New("phone: stream begin missing id")
	}
	id := binary.BigEndian.Uint32(idBytes)
	modeBytes, err := tlvUniqueNode(fields, 2, 3)
	if err != nil || len(modeBytes) != 4 || binary.BigEndian.Uint32(modeBytes) != 2 {
		return errors.New("phone: unsupported stream mode")
	}
	for i := range s.streams {
		stream := &s.streams[i]
		if stream.id != id {
			continue
		}
		if stream.requested {
			return errors.New("phone: duplicate stream begin")
		}
		stream.requested = true
		if s.tcp == nil || len(s.dataKey) != 16 {
			return errors.New("phone: stream begin before data socket")
		}
		data := s.files[stream.index].data
		chunkSize := 64 * 1024
		offset := 0
		for offset < len(data) {
			end := offset + chunkSize
			if end > len(data) {
				end = len(data)
			}
			chunkOffset := uint64(offset)
			if s.badRecordOffset && stream.index == 0 && offset == 0 {
				chunkOffset = 1
			}
			record, err := sealShareRecord(s.dataKey, id, chunkOffset, data[offset:end])
			if err != nil {
				return err
			}
			if _, err := s.tcp.Write(record); err != nil {
				return fmt.Errorf("phone: write data record: %w", err)
			}
			offset = end
		}
		endRecord, err := sealShareRecord(s.dataKey, id, uint64(len(data)), nil)
		if err != nil {
			return err
		}
		if _, err := s.tcp.Write(endRecord); err != nil {
			return fmt.Errorf("phone: write end record: %w", err)
		}
		stream.sent = true
		if s.allStreamsSent() && !s.finishSent {
			if err := s.sendFinish(); err != nil {
				return err
			}
		}
		return s.pumpKCP()
	}
	return fmt.Errorf("phone: unknown stream id %d", id)
}

func (s *phoneInboundSender) allStreamsSent() bool {
	if len(s.streams) == 0 {
		return false
	}
	for _, stream := range s.streams {
		if !stream.sent {
			return false
		}
	}
	return true
}

// --- share test harness ----------------------------------------------------

type shareRecorder struct {
	events chan ShareEvent
}

func (r *shareRecorder) callback(ev ShareEvent) {
	select {
	case r.events <- ev:
	default:
	}
}

func startSessionWithSharePhone(t *testing.T, phone *fakePhone, logs *syncLogRecorder, opts Options) (context.CancelFunc, *Client) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	phone.start(ctx)
	if opts.Logf == nil {
		opts.Logf = logs.logf
	}
	client := New(opts)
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
		done <- sess.connectAndServe(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-phone.done:
		case <-time.After(2 * time.Second):
		}
	})
	return cancel, client
}

func waitForSharePhase(t *testing.T, events <-chan ShareEvent, phone *fakePhone, senderDone <-chan error, logs *syncLogRecorder, want SharePhase, timeout time.Duration) ShareEvent {
	t.Helper()
	deadline := time.After(timeout)
	var seen []ShareEvent
	for {
		select {
		case ev := <-events:
			seen = append(seen, ev)
			if ev.Phase == want {
				return ev
			}
		case err := <-phone.errCh:
			t.Fatalf("fake phone error: %v\nlogs:\n%s\nevents: %+v", err, logs.String(), seen)
		case err := <-senderDone:
			senderDone = nil
			// When the receiver rejects a malformed transfer it closes the
			// TCP socket; the sender's in-flight write may legitimately fail
			// with ECONNRESET/EPIPE. The ShareFailed event is the assertion.
			if err != nil && want != ShareFailed {
				t.Fatalf("share sender failed: %v\nlogs:\n%s\nevents: %+v", err, logs.String(), seen)
			}
		case <-deadline:
			t.Fatalf("timed out waiting for share phase %q\nlogs:\n%s\nevents: %+v", want, logs.String(), seen)
		}
	}
}

func sampleShareFiles() []shareTestFile {
	big := make([]byte, 150000)
	for i := range big {
		big[i] = byte(i % 251)
	}
	return []shareTestFile{
		{name: "notes.txt", data: []byte("hello share\n"), mime: "text/plain"},
		{name: "media.bin", data: big},
	}
}

func TestFakePhoneInboundShareReceive(t *testing.T) {
	phone := newFakePhone(t, fakePhoneNoClipboard)
	sender := newPhoneInboundSender(t, phone, sampleShareFiles())
	logs := &syncLogRecorder{}
	recorder := &shareRecorder{events: make(chan ShareEvent, 512)}
	receiveDir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	_, client := startSessionWithSharePhone(t, phone, logs, Options{
		ReceiveDir: receiveDir,
		OnShare:    recorder.callback,
	})
	defer cancel()
	sender.start(ctx)

	completed := waitForSharePhase(t, recorder.events, phone, sender.done, logs, ShareCompleted, 10*time.Second)
	if completed.Direction != "in" || completed.FileCount != 2 || len(completed.Files) != 2 {
		t.Fatalf("completed event = %+v", completed)
	}
	if completed.Transferred == 0 || completed.Transferred != completed.Total {
		t.Fatalf("completed bytes = %d/%d", completed.Transferred, completed.Total)
	}
	files := sampleShareFiles()
	for i, file := range files {
		path := filepath.Join(receiveDir, file.name)
		if completed.Files[i] != path {
			t.Fatalf("saved path[%d] = %q, want %q", i, completed.Files[i], path)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read saved %s: %v", path, err)
		}
		if !bytes.Equal(data, file.data) {
			t.Fatalf("saved %s content mismatch (%d bytes vs %d)", path, len(data), len(file.data))
		}
	}
	entries, err := os.ReadDir(receiveDir)
	if err != nil || len(entries) != 2 {
		t.Fatalf("receive dir entries = %d, %v", len(entries), err)
	}
	for _, name := range []string{
		"verified phone request", "accepted logical request", "port response sent",
		"event framing negotiated", "validated manifest", "committed", "all 2 file(s) committed", "received 2 file(s)",
	} {
		if !logs.contains(name) {
			t.Fatalf("missing log %q:\n%s", name, logs.String())
		}
	}
	// The fake sender's view of the exchange.
	if !sender.replyVerified || !sender.serviceAccepted || !sender.finishSent {
		t.Fatalf("sender state: verified=%v accepted=%v finish=%v", sender.replyVerified, sender.serviceAccepted, sender.finishSent)
	}
	if client.shareBusy() {
		t.Fatal("share slot still busy after completion")
	}
}

func TestFakePhoneInboundShareSequentialStreams(t *testing.T) {
	phone := newFakePhone(t, fakePhoneNoClipboard)
	sender := newPhoneInboundSender(t, phone, sampleShareFiles())
	sender.sequential = true
	logs := &syncLogRecorder{}
	recorder := &shareRecorder{events: make(chan ShareEvent, 256)}
	receiveDir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	_, client := startSessionWithSharePhone(t, phone, logs, Options{
		ReceiveDir: receiveDir,
		OnShare:    recorder.callback,
	})
	defer cancel()
	sender.start(ctx)

	completed := waitForSharePhase(t, recorder.events, phone, sender.done, logs, ShareCompleted, 10*time.Second)
	if completed.Direction != "in" || completed.FileCount != 2 {
		t.Fatalf("completed event = %+v", completed)
	}
	for _, stream := range sender.streams {
		if !stream.acked {
			t.Fatalf("stream %d was not acknowledged\nlogs:\n%s", stream.id, logs.String())
		}
	}
	if !sender.finishSent || !sender.completed {
		t.Fatalf("sender state: finish=%v completed=%v\nlogs:\n%s", sender.finishSent, sender.completed, logs.String())
	}
	for i, file := range sampleShareFiles() {
		data, err := os.ReadFile(filepath.Join(receiveDir, file.name))
		if err != nil || !bytes.Equal(data, file.data) {
			t.Fatalf("saved file %d mismatch (%d bytes): %v", i, len(data), err)
		}
	}
	if client.shareBusy() {
		t.Fatal("share slot still busy after completion")
	}
}

func TestFakePhoneInboundShareRejectsBadProof(t *testing.T) {
	phone := newFakePhone(t, fakePhoneNoClipboard)
	sender := newPhoneInboundSender(t, phone, sampleShareFiles())
	sender.tamperProof = true
	logs := &syncLogRecorder{}
	recorder := &shareRecorder{events: make(chan ShareEvent, 64)}
	ctx, cancel := context.WithCancel(context.Background())
	_, client := startSessionWithSharePhone(t, phone, logs, Options{ReceiveDir: t.TempDir(), OnShare: recorder.callback})
	defer cancel()
	sender.start(ctx)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && !logs.contains("ignoring invalid file share request") {
		time.Sleep(5 * time.Millisecond)
	}
	if !logs.contains("ignoring invalid file share request") {
		t.Fatalf("missing invalid request log:\n%s", logs.String())
	}
	select {
	case ev := <-recorder.events:
		t.Fatalf("invalid proof produced share event: %+v", ev)
	case <-time.After(100 * time.Millisecond):
	}
	if client.shareBusy() {
		t.Fatal("invalid proof claimed the share slot")
	}
}

func TestFakePhoneInboundShareTimeoutReleasesSlot(t *testing.T) {
	oldTimeout := shareInboundPhaseTimeout
	shareInboundPhaseTimeout = 80 * time.Millisecond
	defer func() { shareInboundPhaseTimeout = oldTimeout }()

	phone := newFakePhone(t, fakePhoneNoClipboard)
	sender := newPhoneInboundSender(t, phone, sampleShareFiles())
	sender.stopBeforePort = true
	logs := &syncLogRecorder{}
	recorder := &shareRecorder{events: make(chan ShareEvent, 128)}
	ctx, cancel := context.WithCancel(context.Background())
	_, client := startSessionWithSharePhone(t, phone, logs, Options{ReceiveDir: t.TempDir(), OnShare: recorder.callback})
	defer cancel()
	sender.start(ctx)

	failed := waitForSharePhase(t, recorder.events, phone, sender.done, logs, ShareFailed, 5*time.Second)
	if failed.Err == nil || !strings.Contains(failed.Err.Error(), "timed out") {
		t.Fatalf("failed event = %+v", failed)
	}
	if client.shareBusy() {
		t.Fatal("share slot still busy after timeout")
	}
}

func TestFakePhoneInboundShareRejectsUnknownStream(t *testing.T) {
	phone := newFakePhone(t, fakePhoneNoClipboard)
	sender := newPhoneInboundSender(t, phone, sampleShareFiles())
	sender.badOfferName = "other.bin"
	logs := &syncLogRecorder{}
	recorder := &shareRecorder{events: make(chan ShareEvent, 128)}
	receiveDir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	_, client := startSessionWithSharePhone(t, phone, logs, Options{ReceiveDir: receiveDir, OnShare: recorder.callback})
	defer cancel()
	sender.start(ctx)

	failed := waitForSharePhase(t, recorder.events, phone, sender.done, logs, ShareFailed, 8*time.Second)
	if failed.Err == nil || !strings.Contains(failed.Err.Error(), "manifest") {
		t.Fatalf("failed event = %+v", failed)
	}
	entries, err := os.ReadDir(receiveDir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("receive dir not empty after failure: %d entries %v", len(entries), err)
	}
	if client.shareBusy() {
		t.Fatal("share slot still busy after failure")
	}
}

func TestFakePhoneInboundShareRejectsBadRecordOffset(t *testing.T) {
	phone := newFakePhone(t, fakePhoneNoClipboard)
	sender := newPhoneInboundSender(t, phone, sampleShareFiles())
	sender.badRecordOffset = true
	logs := &syncLogRecorder{}
	recorder := &shareRecorder{events: make(chan ShareEvent, 512)}
	receiveDir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	_, client := startSessionWithSharePhone(t, phone, logs, Options{ReceiveDir: receiveDir, OnShare: recorder.callback})
	defer cancel()
	sender.start(ctx)

	failed := waitForSharePhase(t, recorder.events, phone, sender.done, logs, ShareFailed, 8*time.Second)
	if failed.Err == nil || !strings.Contains(failed.Err.Error(), "offset") {
		t.Fatalf("failed event = %+v", failed)
	}
	// The first record was written to a private temporary file; nothing may be
	// published under the final name.
	entries, err := os.ReadDir(receiveDir)
	if err != nil {
		t.Fatalf("read receive dir: %v", err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".miclip-incoming-") {
			t.Fatalf("temporary file left behind: %s", entry.Name())
		}
		if entry.Name() == "notes.txt" || entry.Name() == "media.bin" {
			t.Fatalf("corrupt transfer published %s", entry.Name())
		}
	}
	if client.shareBusy() {
		t.Fatal("share slot still busy after failure")
	}
}
