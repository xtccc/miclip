package lyra

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Fake phone that receives a computer-initiated native Mi Share transfer
// (computer -> phone): it authenticates the channel proof, validates the
// PeerPortRequest against the authenticated commitment, hosts the TCP data
// listener, then accepts the manifest and requests each file stream.

type phoneReceiveStream struct {
	id       uint32
	index    int
	name     string
	size     uint64
	received []byte
	ended    bool
	saved    bool
}

type phoneOutboundReceiver struct {
	t     *testing.T
	phone *fakePhone

	// fault injection / behaviour switches
	rejectChannel    bool
	declineManifest  bool
	androidAccept    bool
	omitServiceEcho  bool
	ignoreRequest    bool
	failStreamResult bool

	mainCh chan shareMainFrame
	udpIn  chan phoneDatagram
	tcpIn  chan []byte
	tcpEOF chan struct{}
	tcpCh  chan net.Conn
	done   chan error

	// goroutine-local state
	sessionKey     []byte
	clientLocal    uint8
	nonce          uint32
	requestSeen    bool
	serviceSeen    bool
	ackSeen        bool
	binding        *shareFilePortBinding
	serverID       uint32
	transferKey    [32]byte
	portRequest    sharePortRequest
	linkValue      string
	udp            *net.UDPConn
	peerAddr       *net.UDPAddr
	kcp            *kcpLink
	tcpListener    *net.TCPListener
	tcpConn        net.Conn
	dataKey        []byte
	offerSent      bool
	assembler      bytesAssembler
	manifest       *shareManifest
	streams        []phoneReceiveStream
	tcpBuf         []byte
	finishReceived bool
	completed      bool
	completedAt    time.Time
	declined       bool
}

type phoneDatagram struct {
	data []byte
	addr *net.UDPAddr
}

func newPhoneOutboundReceiver(t *testing.T, phone *fakePhone) *phoneOutboundReceiver {
	receiver := &phoneOutboundReceiver{
		t:        t,
		phone:    phone,
		mainCh:   make(chan shareMainFrame, 32),
		udpIn:    make(chan phoneDatagram, 64),
		tcpIn:    make(chan []byte, 64),
		tcpEOF:   make(chan struct{}, 1),
		tcpCh:    make(chan net.Conn, 2),
		done:     make(chan error, 1),
		serverID: 0x11223344,
	}
	phone.hook = receiver.hook
	return receiver
}

func (p *phoneOutboundReceiver) start(ctx context.Context) {
	go func() { p.done <- p.run(ctx) }()
}

func (p *phoneOutboundReceiver) hook(kind byte, body []byte) (bool, error) {
	switch kind {
	case 0x11:
		env, err := decodeLogicalEnvelope(body)
		if err != nil || env.full == p.phone.connectionNonce {
			return false, nil
		}
		select {
		case p.mainCh <- shareMainFrame{kind: kind, body: body}:
			return true, nil
		default:
			return true, errors.New("phone receiver main queue full")
		}
	case 0x29:
		if len(body) >= 2 && body[0] != 1 {
			select {
			case p.mainCh <- shareMainFrame{kind: kind, body: body}:
				return true, nil
			default:
				return true, errors.New("phone receiver main queue full")
			}
		}
	}
	return false, nil
}

func (p *phoneOutboundReceiver) close() {
	if p.tcpConn != nil {
		_ = p.tcpConn.Close()
		p.tcpConn = nil
	}
	if p.tcpListener != nil {
		_ = p.tcpListener.Close()
		p.tcpListener = nil
	}
	if p.udp != nil {
		_ = p.udp.Close()
		p.udp = nil
	}
}

func (p *phoneOutboundReceiver) buildSyncResponse(service string) ([]byte, error) {
	challenge, err := randomBytes(32)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(challenge)
	signature, err := ecdsa.SignASN1(rand.Reader, p.phone.phoneKey, digest[:])
	if err != nil {
		return nil, err
	}
	proof := appendBytesField(nil, 1, challenge)
	proof = appendBytesField(proof, 2, signature)
	credential := appendIntegerField(nil, 1, 2)
	credential = appendBytesField(credential, 3, proof)
	group := appendIntegerField(nil, 1, 1)
	group = appendBytesField(group, 3, credential)
	encrypted, err := aesGCMSeal(p.sessionKey, group)
	if err != nil {
		return nil, err
	}
	salt, err := randomBytes(8)
	if err != nil {
		return nil, err
	}
	uidDigest := sha256.Sum256([]byte(p.phone.clientCreds.uid))
	hash := sha256.New()
	hash.Write(salt)
	hash.Write(uidDigest[:])
	feature := appendBytesField(nil, 1, salt)
	feature = appendBytesField(feature, 2, hash.Sum(nil))
	sync := appendIntegerField(nil, 1, 15000)
	sync = appendIntegerField(sync, 2, 48)
	sync = appendIntegerField(sync, 3, 1)
	if service != "" {
		sync = appendBytesField(sync, 4, []byte(service))
	}
	sync = appendBytesField(sync, 5, feature)
	sync = appendBytesField(sync, 6, encrypted)
	inner := wrapLogicalInner(logicalKindSync, 6, sync)
	return encodeLogicalFrame(logicalEnvelope{
		local:  p.phone.phoneLocal,
		remote: p.clientLocal,
		full:   p.nonce,
		body:   inner,
	})
}

func (p *phoneOutboundReceiver) run(ctx context.Context) error {
	defer p.close()
	select {
	case <-p.phone.mainReady:
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(3 * time.Second):
		return errors.New("phone receiver: main connection never became ready")
	}
	p.sessionKey = p.phone.sessionKey
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case frame := <-p.mainCh:
			if err := p.handleMain(frame); err != nil {
				return err
			}
		case datagram := <-p.udpIn:
			if p.kcp == nil {
				continue
			}
			if p.peerAddr == nil {
				copyAddr := *datagram.addr
				p.peerAddr = &copyAddr
			}
			p.kcp.input(datagram.data)
			if err := p.pumpKCP(); err != nil {
				return err
			}
		case conn := <-p.tcpCh:
			if p.tcpConn != nil {
				_ = conn.Close()
				continue
			}
			p.tcpConn = conn
			go p.readTCP(conn)
		case chunk := <-p.tcpIn:
			p.tcpBuf = append(p.tcpBuf, chunk...)
			if err := p.processTCP(); err != nil {
				return err
			}
		case <-p.tcpEOF:
			if !p.completed {
				return errors.New("phone receiver: TCP closed early")
			}
		case <-ticker.C:
			if p.kcp != nil {
				if err := p.pumpKCP(); err != nil {
					return err
				}
			}
			if p.completed {
				if p.kcp == nil || p.kcp.waitSnd() == 0 {
					if p.completedAt.IsZero() {
						p.completedAt = time.Now()
					} else if time.Since(p.completedAt) >= 30*time.Millisecond {
						return nil
					}
				} else if time.Since(p.completedAt) >= time.Second {
					return nil
				}
			}
		}
	}
}

func (p *phoneOutboundReceiver) handleMain(frame shareMainFrame) error {
	switch frame.kind {
	case 0x11:
		raw, env, err := decodeLogicalEnvelopeRaw(frame.body)
		if err != nil {
			return nil
		}
		if !p.requestSeen {
			if env.encrypted {
				return errors.New("phone receiver: request must be plaintext sync")
			}
			incoming, err := decodeShareSyncIncoming(raw, p.sessionKey, p.phone.clientCreds.deviceCert, 0)
			if err != nil || incoming == nil {
				return fmt.Errorf("phone receiver: invalid share request: %v", err)
			}
			if incoming.service != sharePhoneService {
				return fmt.Errorf("phone receiver: request service = %q", incoming.service)
			}
			p.requestSeen = true
			p.clientLocal = env.local
			p.nonce = env.full
			if p.ignoreRequest {
				return nil
			}
			service := sharePhoneService
			if p.omitServiceEcho {
				service = ""
			}
			response, err := p.buildSyncResponse(service)
			if err != nil {
				return err
			}
			return p.phone.queueMain(response)
		}
		if env.full != p.nonce {
			return nil
		}
		if !env.encrypted {
			if kind, _ := integerField(env.body, 1); kind == logicalKindClose {
				return nil
			}
			return nil
		}
		clear, err := aesGCMOpen(p.sessionKey, env.body)
		if err != nil {
			return fmt.Errorf("phone receiver: logical decrypt: %w", err)
		}
		kind, _ := integerField(clear, 1)
		switch kind {
		case logicalKindServiceRequest:
			if p.serviceSeen {
				return nil
			}
			requestBytes, ok := bytesField(clear, 2)
			if !ok {
				return errors.New("phone receiver: service request missing body")
			}
			request, err := decodeServiceRequest(requestBytes)
			if err != nil {
				return err
			}
			if request.service != sharePhoneService {
				return fmt.Errorf("phone receiver: service = %q", request.service)
			}
			userFields, err := parseFieldsLimit(request.userData, 4096)
			if err != nil {
				return err
			}
			if platform, _ := integerField(request.userData, 1); platform != 5 {
				return fmt.Errorf("phone receiver: platform = %d", platform)
			}
			if pkg, _ := shareUniqueBytesIn(userFields, 2); string(pkg) != sharePCPackage {
				return fmt.Errorf("phone receiver: package = %q", pkg)
			}
			linkBytes, err := shareUniqueBytesIn(userFields, 4)
			if err != nil {
				return errors.New("phone receiver: missing express link")
			}
			p.linkValue = string(linkBytes)
			binding, err := parseShareFilePortBinding(request.userData)
			if err != nil {
				return err
			}
			p.binding = &binding
			p.serviceSeen = true
			response := wrapLogicalInner(logicalKindServiceResponse, 3, appendIntegerField(nil, 3, 1))
			if p.rejectChannel {
				response = wrapLogicalInner(logicalKindServiceResponse, 3, appendIntegerField(nil, 1, 7))
			}
			encrypted, err := aesGCMSeal(p.sessionKey, response)
			if err != nil {
				return err
			}
			reply, err := encodeLogicalFrame(logicalEnvelope{
				local:     p.phone.phoneLocal,
				remote:    p.clientLocal,
				full:      p.nonce,
				encrypted: true,
				body:      encrypted,
			})
			if err != nil {
				return err
			}
			return p.phone.queueMain(reply)
		case logicalKindAck:
			p.ackSeen = true
		case logicalKindClose:
			return errors.New("phone receiver: computer closed share channel")
		}
		return nil
	case 0x29:
		if len(frame.body) < 2 || frame.body[0] != p.phone.phoneLocal {
			return nil
		}
		if p.binding == nil {
			return errors.New("phone receiver: port request before service request")
		}
		clear, err := decodeShareControlPayload(frame.body, p.sessionKey)
		if err != nil {
			return fmt.Errorf("phone receiver: port request payload: %w", err)
		}
		control, err := decodeChannelControl(clear)
		if err != nil {
			return fmt.Errorf("phone receiver: port request control: %w", err)
		}
		if control.kind != 2 {
			return fmt.Errorf("phone receiver: expected port request, got %d", control.kind)
		}
		request, err := decodeSharePortRequest(control.body)
		if err != nil {
			return err
		}
		if err := p.binding.verify(request); err != nil {
			return fmt.Errorf("phone receiver: port request commitment: %w", err)
		}
		if request.token != p.nonce {
			return errors.New("phone receiver: port request nonce mismatch")
		}
		p.portRequest = request
		p.transferKey = request.transferKey
		return p.openEventSocket(request.clientID)
	}
	return nil
}

func (p *phoneOutboundReceiver) openEventSocket(clientID uint32) error {
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		return err
	}
	p.udp = udp
	p.kcp = newShareKCPLink()
	response, err := encodeSharePortResponse(clientID, p.serverID, uint16(udp.LocalAddr().(*net.UDPAddr).Port))
	if err != nil {
		return err
	}
	payload := append([]byte{p.clientLocal, 0}, response...)
	frame, err := encodeFrame(0x29, payload)
	if err != nil {
		return err
	}
	if err := p.phone.queueMain(frame); err != nil {
		return err
	}
	go func() {
		buffer := make([]byte, 65535)
		for {
			n, addr, err := udp.ReadFromUDP(buffer)
			if err != nil {
				return
			}
			data := make([]byte, n)
			copy(data, buffer[:n])
			select {
			case p.udpIn <- phoneDatagram{data: data, addr: addr}:
			case <-time.After(2 * time.Second):
				return
			}
		}
	}()
	return nil
}

func (p *phoneOutboundReceiver) readTCP(conn net.Conn) {
	buffer := make([]byte, 65536)
	for {
		n, err := conn.Read(buffer)
		if n > 0 {
			data := make([]byte, n)
			copy(data, buffer[:n])
			select {
			case p.tcpIn <- data:
			case <-time.After(2 * time.Second):
				return
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				select {
				case p.tcpEOF <- struct{}{}:
				default:
				}
			}
			return
		}
	}
}

func (p *phoneOutboundReceiver) pumpKCP() error {
	for iteration := 0; iteration < 8; iteration++ {
		if p.kcp == nil || p.udp == nil || p.peerAddr == nil {
			return nil
		}
		p.kcp.update()
		for _, packet := range p.kcp.takeOutput() {
			if _, err := p.udp.WriteToUDP(packet, p.peerAddr); err != nil {
				return err
			}
		}
		messages := p.kcp.receive()
		if len(messages) == 0 {
			return nil
		}
		for _, message := range messages {
			if err := p.handleKCPMessage(message); err != nil {
				return err
			}
		}
	}
	return nil
}

func (p *phoneOutboundReceiver) sendSealed(plaintext []byte) error {
	sealed, err := bulkSeal(p.transferKey[:], plaintext)
	if err != nil {
		return err
	}
	return p.kcp.send(sealed)
}

func (p *phoneOutboundReceiver) handleKCPMessage(message []byte) error {
	if plaintext, err := bulkOpen(p.transferKey[:], message); err == nil {
		return p.handleSealed(plaintext)
	}
	branch, err := tlvFrame(message)
	if err != nil || branch.kind != 0x100 || branch.tag != 0 {
		return errors.New("phone receiver: unexpected KCP message")
	}
	fields, err := parseTLVNodes(branch.value)
	if err != nil || len(fields) != 3 {
		return errors.New("phone receiver: invalid client-info")
	}
	serverID, err := tlvUint32(fields, 0)
	if err != nil || serverID != p.serverID {
		return errors.New("phone receiver: wrong server id in client-info")
	}
	version, err := tlvUint32(fields, 1)
	if err != nil || version != 1 {
		return errors.New("phone receiver: unsupported event protocol version")
	}
	maximum, err := tlvUint32(fields, 2)
	if err != nil || maximum < 32 || maximum > 0xff00 {
		return errors.New("phone receiver: invalid event packet limit")
	}
	reply := make([]byte, 0, 32)
	reply, _ = appendTLV(reply, 3, 0, binary.BigEndian.AppendUint32(nil, p.serverID))
	reply, _ = appendTLV(reply, 3, 1, binary.BigEndian.AppendUint32(nil, maximum))
	info, err := tlvUnion(4, 0x100, reply)
	if err != nil {
		return err
	}
	if err := p.kcp.send(info); err != nil {
		return err
	}
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		return err
	}
	p.tcpListener = listener
	challenge := make([]byte, 16)
	if _, err := rand.Read(challenge); err != nil {
		return err
	}
	p.dataKey = challenge
	offer, err := dataSocketOffer(uint16(listener.Addr().(*net.TCPAddr).Port), challenge)
	if err != nil {
		return err
	}
	if err := p.sendSealed(offer); err != nil {
		return err
	}
	p.offerSent = true
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		_ = listener.Close()
		select {
		case p.tcpCh <- conn:
		case <-time.After(2 * time.Second):
			_ = conn.Close()
		}
	}()
	return nil
}

func (p *phoneOutboundReceiver) handleSealed(plaintext []byte) error {
	outer, err := tlvFrame(plaintext)
	if err != nil || outer.kind != 0x100 || outer.tag != 1 {
		return errors.New("phone receiver: unsupported sealed event")
	}
	fields, err := parseTLVNodes(outer.value)
	if err != nil {
		return err
	}
	expressBytes, err := tlvUniqueNode(fields, 0, 5)
	if err != nil {
		return errors.New("phone receiver: missing express payload")
	}
	complete, done, err := p.assembler.push(expressBytes)
	if err != nil {
		return err
	}
	if done {
		return p.handleControlMessage(complete)
	}
	return nil
}

func (p *phoneOutboundReceiver) handleControlMessage(message []byte) error {
	command, _ := integerField(message, 1)
	body, _ := bytesField(message, 2)
	switch command {
	case 1:
		manifest, err := decodeShareRequest(message, maxOutgoingShareSize)
		if err != nil {
			return fmt.Errorf("phone receiver: manifest: %w", err)
		}
		if !validShareIdentifier(manifest.task) || len(manifest.files) == 0 {
			return errors.New("phone receiver: invalid manifest task or files")
		}
		p.manifest = &manifest
		p.streams = p.streams[:0]
		for index, file := range manifest.files {
			p.streams = append(p.streams, phoneReceiveStream{id: uint32(index + 1), index: index, name: file.name, size: file.size})
		}
		if p.declineManifest {
			response := appendIntegerField(nil, 1, uint64(manifest.kind))
			response = appendIntegerField(response, 3, 1)
			root := appendIntegerField(nil, 1, 2)
			root = appendBytesField(root, 2, response)
			msg, err := byteMessage(0, root)
			if err != nil {
				return err
			}
			if err := p.sendSealed(msg); err != nil {
				return err
			}
			p.declined = true
			return p.pumpKCP()
		}
		var response []byte
		if p.androidAccept {
			response = appendIntegerField(nil, 1, uint64(manifest.kind))
			root := appendIntegerField(nil, 1, 2)
			root = appendBytesField(root, 2, response)
			response = root
		} else {
			response = encodeShareAccept(manifest)
		}
		msg, err := byteMessage(0, response)
		if err != nil {
			return err
		}
		if err := p.sendSealed(msg); err != nil {
			return err
		}
		for index := range manifest.files {
			id := uint32(index + 1)
			fields := make([]byte, 0, 32)
			fields, _ = appendTLV(fields, 3, 1, binary.BigEndian.AppendUint32(nil, id))
			fields, _ = appendTLV(fields, 3, 2, binary.BigEndian.AppendUint32(nil, 2))
			express, err := tlvUnion(4, 0x100, fields)
			if err != nil {
				return err
			}
			wrapped, err := shareSDKBytes(express)
			if err != nil {
				return err
			}
			if err := p.sendSealed(wrapped); err != nil {
				return err
			}
		}
		return p.pumpKCP()
	case 7:
		if p.manifest == nil {
			return errors.New("phone receiver: finish before manifest")
		}
		for _, stream := range p.streams {
			if !stream.saved || !stream.ended {
				return errors.New("phone receiver: finish before all streams saved")
			}
		}
		completion := encodeShareCompletion(*p.manifest)
		msg, err := byteMessage(0, completion)
		if err != nil {
			return err
		}
		if err := p.sendSealed(msg); err != nil {
			return err
		}
		p.finishReceived = true
		p.completed = true
		p.completedAt = time.Now()
		return nil
	case 8:
		_ = body
		return errors.New("phone receiver: unexpected completion from sender")
	}
	return fmt.Errorf("phone receiver: unexpected control command %d", command)
}

func (p *phoneOutboundReceiver) processTCP() error {
	consumed := 0
	for len(p.tcpBuf)-consumed >= 10 {
		rest := p.tcpBuf[consumed:]
		size, err := shareRecordSize(rest)
		if err != nil {
			return fmt.Errorf("phone receiver: %w", err)
		}
		if size > len(rest) {
			break
		}
		if len(p.dataKey) != 16 {
			return errors.New("phone receiver: record before socket offer")
		}
		chunk, err := openShareRecord(p.dataKey, rest[:size])
		if err != nil {
			return fmt.Errorf("phone receiver: %w", err)
		}
		var stream *phoneReceiveStream
		for i := range p.streams {
			if p.streams[i].id == chunk.stream {
				stream = &p.streams[i]
				break
			}
		}
		if stream == nil {
			return fmt.Errorf("phone receiver: unknown stream %d", chunk.stream)
		}
		if chunk.offset != uint64(len(stream.received)) {
			return fmt.Errorf("phone receiver: stream %d offset %d != %d", chunk.stream, chunk.offset, len(stream.received))
		}
		if len(chunk.data) == 0 {
			if uint64(len(stream.received)) != stream.size {
				return fmt.Errorf("phone receiver: stream %d ended at %d of %d bytes", chunk.stream, len(stream.received), stream.size)
			}
			stream.ended = true
			resultCode := int32(1)
			if p.failStreamResult {
				resultCode = 3
			}
			fields := make([]byte, 0, 32)
			fields, _ = appendTLV(fields, 3, 1, binary.BigEndian.AppendUint32(nil, stream.id))
			fields, _ = appendTLV(fields, 3, 2, binary.BigEndian.AppendUint32(nil, uint32(resultCode)))
			express, err := tlvUnion(5, 0x100, fields)
			if err != nil {
				return err
			}
			wrapped, err := shareSDKBytes(express)
			if err != nil {
				return err
			}
			if err := p.sendSealed(wrapped); err != nil {
				return err
			}
			if p.failStreamResult {
				return p.pumpKCP()
			}
			stream.saved = true
			if err := p.pumpKCP(); err != nil {
				return err
			}
		} else {
			stream.received = append(stream.received, chunk.data...)
		}
		consumed += size
	}
	if consumed > 0 {
		p.tcpBuf = append([]byte(nil), p.tcpBuf[consumed:]...)
	}
	return nil
}

// taskName keeps the struct layout stable when declarations are edited.
func (p *phoneOutboundReceiver) task() string { return "" }

// --- outbound share tests --------------------------------------------------

func waitSessionReady(t *testing.T, logs *syncLogRecorder) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if logs.contains("session 01020304 authenticated") {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("session never authenticated:\n%s", logs.String())
}

func writeShareSource(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write source %s: %v", name, err)
	}
	return path
}

func sampleOutgoingFiles(t *testing.T) ([]string, []shareTestFile) {
	t.Helper()
	big := make([]byte, 100000)
	for i := range big {
		big[i] = byte((i*7 + 3) % 251)
	}
	files := []shareTestFile{
		{name: "report.txt", data: []byte("share from computer\n")},
		{name: "clip.bin", data: big},
	}
	dir := t.TempDir()
	paths := make([]string, 0, len(files))
	for _, file := range files {
		paths = append(paths, writeShareSource(t, dir, file.name, file.data))
	}
	return paths, files
}

func TestShareSenderLogicalRequestGolden(t *testing.T) {
	key := bytes.Repeat([]byte{0x11}, 32)
	userKey := bytes.Repeat([]byte{0x22}, 32)
	inner, err := encodeShareSenderRequest(1, key, userKey)
	if err != nil {
		t.Fatalf("encodeShareSenderRequest: %v", err)
	}
	if kind, _ := integerField(inner, 1); kind != 1 {
		t.Fatalf("inner kind = %d", kind)
	}
	body, ok := bytesField(inner, 2)
	if !ok {
		t.Fatal("missing service request body")
	}
	request, err := decodeServiceRequest(body)
	if err != nil {
		t.Fatalf("decodeServiceRequest: %v", err)
	}
	if request.service != sharePhoneService || request.trust != 48 || request.version != 1 {
		t.Fatalf("request = %+v", request)
	}
	if request.timeoutMS != 10000 || request.flag != 1 {
		t.Fatalf("request timing = %+v", request)
	}
	// Captured body: version 1, wifi medium, confirmation flag, stream limits.
	if value, _ := integerField(body, 4); value != 48 {
		t.Fatalf("body field4 = %d", value)
	}
	if value, _ := integerField(body, 6); value != 128 {
		t.Fatalf("body field6 = %d", value)
	}
	user := request.userData
	if platform, _ := integerField(user, 1); platform != 5 {
		t.Fatalf("user platform = %d", platform)
	}
	userFields, _ := parseFields(user)
	if pkg, _ := shareUniqueBytesIn(userFields, 2); string(pkg) != sharePCPackage {
		t.Fatalf("user package = %q", pkg)
	}
	linkB64, err := shareUniqueBytesIn(userFields, 4)
	if err != nil {
		t.Fatalf("missing link: %v", err)
	}
	link, err := base64.StdEncoding.DecodeString(string(linkB64))
	if err != nil {
		t.Fatalf("link base64: %v", err)
	}
	wantLink := []byte{1, 1, 255, 255, 0, 0, 0, 18, 0, 1, 1, 0, 0, 1, 0, 0, 0, 8, 0, 5, 0, 0, 0, 0, 0, 0}
	if !bytes.Equal(link, wantLink) {
		t.Fatalf("link = %v, want %v", link, wantLink)
	}
	binding, err := parseShareFilePortBinding(user)
	if err != nil {
		t.Fatalf("parseShareFilePortBinding: %v", err)
	}
	if binding.clientID != 1 || !bytes.Equal(binding.transferKey[:], key) || !bytes.Equal(binding.userKey[:], userKey) {
		t.Fatalf("binding = %+v", binding)
	}
	portRequest, err := encodeSharePortRequest(1, 0x12345678, key, userKey)
	if err != nil {
		t.Fatalf("encodeSharePortRequest: %v", err)
	}
	control, err := decodeChannelControl(portRequest)
	if err != nil || control.kind != 2 {
		t.Fatalf("port request control = %+v, %v", control, err)
	}
	decoded, err := decodeSharePortRequest(control.body)
	if err != nil {
		t.Fatalf("decodeSharePortRequest: %v", err)
	}
	if decoded.channelType != 1 || decoded.clientID != 1 || decoded.token != 0x12345678 {
		t.Fatalf("decoded = %+v", decoded)
	}
	if err := binding.verify(decoded); err != nil {
		t.Fatalf("binding.verify: %v", err)
	}
	bad := decoded
	bad.transferKey[0] ^= 1
	if err := binding.verify(bad); err == nil {
		t.Fatal("tampered transfer key accepted")
	}
	bad = decoded
	bad.clientID++
	if err := binding.verify(bad); err == nil {
		t.Fatal("tampered client id accepted")
	}
	// A sign-extended negative int32 nonce keeps its 32-bit bit pattern.
	signed := appendIntegerField(nil, 1, 1)
	signed = appendIntegerField(signed, 2, 1)
	signed = appendIntegerField(signed, 3, 0xffffffff80000000)
	signed = appendBytesField(signed, 4, key)
	signed = appendBytesField(signed, 5, userKey)
	if parsed, err := decodeSharePortRequest(signed); err != nil || parsed.token != 0x80000000 {
		t.Fatalf("sign-extended nonce = %+v, %v", parsed, err)
	}
}

func TestFakePhoneOutboundShareSend(t *testing.T) {
	phone := newFakePhone(t, fakePhoneNoClipboard)
	receiver := newPhoneOutboundReceiver(t, phone)
	logs := &syncLogRecorder{}
	recorder := &shareRecorder{events: make(chan ShareEvent, 1024)}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_, client := startSessionWithSharePhone(t, phone, logs, Options{ReceiveDir: t.TempDir(), OnShare: recorder.callback})
	receiver.start(ctx)
	waitSessionReady(t, logs)
	paths, files := sampleOutgoingFiles(t)

	done := make(chan error, 1)
	go func() { done <- client.SendFiles(ctx, "01020304", paths) }()
	completed := waitForSharePhase(t, recorder.events, phone, done, logs, ShareCompleted, 10*time.Second)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("SendFiles: %v\nlogs:\n%s", err, logs.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("SendFiles did not return\nlogs:\n%s", logs.String())
	}
	if completed.Direction != "out" || completed.FileCount != 2 || len(completed.Files) != 2 {
		t.Fatalf("completed = %+v", completed)
	}
	if completed.Transferred != completed.Total || completed.Total != uint64(len(files[0].data)+len(files[1].data)) {
		t.Fatalf("completed bytes = %d/%d", completed.Transferred, completed.Total)
	}
	select {
	case err := <-receiver.done:
		if err != nil {
			t.Fatalf("phone receiver: %v\nlogs:\n%s", err, logs.String())
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("phone receiver did not finish\nlogs:\n%s", logs.String())
	}
	if receiver.manifest == nil || len(receiver.manifest.files) != 2 {
		t.Fatalf("manifest = %+v", receiver.manifest)
	}
	if receiver.manifest.files[0].name != "report.txt" || receiver.manifest.files[0].size != uint64(len(files[0].data)) {
		t.Fatalf("manifest file[0] = %+v", receiver.manifest.files[0])
	}
	if receiver.manifest.files[1].name != "clip.bin" || receiver.manifest.files[1].size != uint64(len(files[1].data)) {
		t.Fatalf("manifest file[1] = %+v", receiver.manifest.files[1])
	}
	if len(receiver.streams) != 2 {
		t.Fatalf("streams = %d", len(receiver.streams))
	}
	for i, file := range files {
		if !receiver.streams[i].saved || !receiver.streams[i].ended {
			t.Fatalf("stream %d not saved", i)
		}
		if !bytes.Equal(receiver.streams[i].received, file.data) {
			t.Fatalf("stream %d content mismatch (%d vs %d bytes)", i, len(receiver.streams[i].received), len(file.data))
		}
	}
	if !receiver.finishReceived || !receiver.ackSeen || !receiver.offerSent {
		t.Fatalf("phone state: finish=%v ack=%v offer=%v", receiver.finishReceived, receiver.ackSeen, receiver.offerSent)
	}
	if receiver.linkValue == "" {
		t.Fatal("sender request did not carry the express link")
	}
	if client.shareBusy() {
		t.Fatal("share slot still busy after completion")
	}
	for _, want := range []string{
		"phone service proof verified", "channel accepted", "phone accepted secure port",
		"manifest sent", "manifest accepted", "phone requested stream",
		"phone saved", "all files saved", "shared 2 file(s)",
	} {
		if !logs.contains(want) {
			t.Fatalf("missing log %q:\n%s", want, logs.String())
		}
	}
}

func TestFakePhoneOutboundShareAndroidAcceptAndOmittedServiceEcho(t *testing.T) {
	phone := newFakePhone(t, fakePhoneNoClipboard)
	receiver := newPhoneOutboundReceiver(t, phone)
	receiver.androidAccept = true
	receiver.omitServiceEcho = true
	logs := &syncLogRecorder{}
	recorder := &shareRecorder{events: make(chan ShareEvent, 1024)}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_, client := startSessionWithSharePhone(t, phone, logs, Options{ReceiveDir: t.TempDir(), OnShare: recorder.callback})
	receiver.start(ctx)
	waitSessionReady(t, logs)
	paths, _ := sampleOutgoingFiles(t)
	errCh := make(chan error, 1)
	go func() { errCh <- client.SendFiles(ctx, "", paths) }()
	_ = waitForSharePhase(t, recorder.events, phone, nil, logs, ShareCompleted, 10*time.Second)
	if err := <-errCh; err != nil {
		t.Fatalf("SendFiles: %v\nlogs:\n%s", err, logs.String())
	}
}

func TestFakePhoneOutboundSharePhoneRejectsChannel(t *testing.T) {
	phone := newFakePhone(t, fakePhoneNoClipboard)
	receiver := newPhoneOutboundReceiver(t, phone)
	receiver.rejectChannel = true
	logs := &syncLogRecorder{}
	recorder := &shareRecorder{events: make(chan ShareEvent, 256)}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_, client := startSessionWithSharePhone(t, phone, logs, Options{ReceiveDir: t.TempDir(), OnShare: recorder.callback})
	receiver.start(ctx)
	waitSessionReady(t, logs)
	paths, _ := sampleOutgoingFiles(t)
	err := client.SendFiles(ctx, "01020304", paths)
	if err == nil || !strings.Contains(err.Error(), "rejected the share channel (code 7)") {
		t.Fatalf("SendFiles error = %v\nlogs:\n%s", err, logs.String())
	}
	failed := waitForSharePhase(t, recorder.events, phone, nil, logs, ShareFailed, 3*time.Second)
	if failed.Err == nil {
		t.Fatalf("failed event = %+v", failed)
	}
	if client.shareBusy() {
		t.Fatal("share slot still busy after rejection")
	}
}

func TestFakePhoneOutboundSharePhoneDeclinesManifest(t *testing.T) {
	phone := newFakePhone(t, fakePhoneNoClipboard)
	receiver := newPhoneOutboundReceiver(t, phone)
	receiver.declineManifest = true
	logs := &syncLogRecorder{}
	recorder := &shareRecorder{events: make(chan ShareEvent, 256)}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_, client := startSessionWithSharePhone(t, phone, logs, Options{ReceiveDir: t.TempDir(), OnShare: recorder.callback})
	receiver.start(ctx)
	waitSessionReady(t, logs)
	paths, _ := sampleOutgoingFiles(t)
	err := client.SendFiles(ctx, "01020304", paths)
	if err == nil || !strings.Contains(err.Error(), "declined") {
		t.Fatalf("SendFiles error = %v\nlogs:\n%s", err, logs.String())
	}
	_ = waitForSharePhase(t, recorder.events, phone, nil, logs, ShareFailed, 3*time.Second)
	if client.shareBusy() {
		t.Fatal("share slot still busy after decline")
	}
}

func TestFakePhoneOutboundShareStreamFailure(t *testing.T) {
	phone := newFakePhone(t, fakePhoneNoClipboard)
	receiver := newPhoneOutboundReceiver(t, phone)
	receiver.failStreamResult = true
	logs := &syncLogRecorder{}
	recorder := &shareRecorder{events: make(chan ShareEvent, 512)}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_, client := startSessionWithSharePhone(t, phone, logs, Options{ReceiveDir: t.TempDir(), OnShare: recorder.callback})
	receiver.start(ctx)
	waitSessionReady(t, logs)
	paths, _ := sampleOutgoingFiles(t)
	err := client.SendFiles(ctx, "01020304", paths)
	// Depending on scheduling the sender may observe the phone's failure
	// receipt before or after its TCP write fails.
	if err == nil || !(strings.Contains(err.Error(), "failed to save share stream (3)") || strings.Contains(err.Error(), "write share data socket")) {
		t.Fatalf("SendFiles error = %v\nlogs:\n%s", err, logs.String())
	}
	_ = waitForSharePhase(t, recorder.events, phone, nil, logs, ShareFailed, 3*time.Second)
	if client.shareBusy() {
		t.Fatal("share slot still busy after stream failure")
	}
}

func TestFakePhoneOutboundShareCancelled(t *testing.T) {
	phone := newFakePhone(t, fakePhoneNoClipboard)
	receiver := newPhoneOutboundReceiver(t, phone)
	receiver.ignoreRequest = true
	logs := &syncLogRecorder{}
	recorder := &shareRecorder{events: make(chan ShareEvent, 256)}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_, client := startSessionWithSharePhone(t, phone, logs, Options{ReceiveDir: t.TempDir(), OnShare: recorder.callback})
	receiver.start(ctx)
	waitSessionReady(t, logs)
	paths, _ := sampleOutgoingFiles(t)
	shareCtx, shareCancel := context.WithCancel(ctx)
	errCh := make(chan error, 1)
	go func() { errCh <- client.SendFiles(shareCtx, "01020304", paths) }()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && !logs.contains("requesting channel") {
		time.Sleep(5 * time.Millisecond)
	}
	shareCancel()
	select {
	case err := <-errCh:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("SendFiles error = %v, want context.Canceled", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("SendFiles did not return after cancel\nlogs:\n%s", logs.String())
	}
	cancelled := waitForSharePhase(t, recorder.events, phone, nil, logs, ShareCancelled, 3*time.Second)
	if cancelled.Direction != "out" {
		t.Fatalf("cancelled event = %+v", cancelled)
	}
	if client.shareBusy() {
		t.Fatal("share slot still busy after cancel")
	}
}

func TestFakePhoneOutboundShareTimeout(t *testing.T) {
	oldIdle := shareSenderIdleTimeout
	shareSenderIdleTimeout = 70 * time.Millisecond
	defer func() { shareSenderIdleTimeout = oldIdle }()

	phone := newFakePhone(t, fakePhoneNoClipboard)
	receiver := newPhoneOutboundReceiver(t, phone)
	receiver.ignoreRequest = true
	logs := &syncLogRecorder{}
	recorder := &shareRecorder{events: make(chan ShareEvent, 256)}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_, client := startSessionWithSharePhone(t, phone, logs, Options{ReceiveDir: t.TempDir(), OnShare: recorder.callback})
	receiver.start(ctx)
	waitSessionReady(t, logs)
	paths, _ := sampleOutgoingFiles(t)
	err := client.SendFiles(ctx, "01020304", paths)
	if err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("SendFiles error = %v\nlogs:\n%s", err, logs.String())
	}
	_ = waitForSharePhase(t, recorder.events, phone, nil, logs, ShareFailed, 3*time.Second)
	if client.shareBusy() {
		t.Fatal("share slot still busy after timeout")
	}
}

func TestSendFilesInputValidation(t *testing.T) {
	client := New(Options{})
	ctx := context.Background()
	if err := client.SendFiles(ctx, "", nil); err == nil {
		t.Fatal("empty selection accepted")
	}
	dir := t.TempDir()
	path := writeShareSource(t, dir, "file.txt", []byte("x"))
	if err := client.SendFiles(ctx, "", []string{path}); err == nil || !strings.Contains(err.Error(), "no connected phone") {
		t.Fatalf("no phone error = %v", err)
	}
	if err := client.SendFiles(ctx, "missing", []string{path}); err == nil || !strings.Contains(err.Error(), "no connected phone") {
		t.Fatalf("missing target error = %v", err)
	}
	if err := client.SendFiles(ctx, "", []string{filepath.Join(dir, "absent.bin")}); err == nil {
		t.Fatal("missing file accepted")
	}
	if err := client.SendFiles(ctx, "", []string{dir}); err == nil {
		t.Fatal("directory accepted as share source")
	}
	if err := client.SendFiles(ctx, "", []string{""}); err == nil {
		t.Fatal("empty path accepted")
	}
	// A held share slot rejects concurrent sends.
	if !client.claimShare() {
		t.Fatal("claimShare failed on idle client")
	}
	if err := client.SendFiles(ctx, "", []string{path}); err == nil || !strings.Contains(err.Error(), "no connected phone") {
		t.Fatalf("busy check order error = %v", err)
	}
	client.releaseShare()
	if client.shareBusy() {
		t.Fatal("share slot not released")
	}
}
