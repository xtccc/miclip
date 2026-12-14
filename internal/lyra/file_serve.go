package lyra

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"math"
	"net"
	"time"
)

// Inbound universalClipboard file service: the phone opens a server-side
// logical channel on the authenticated main connection, commits the bulk
// keys inside the encrypted ServiceRequest, requests our KCP port via
// ChannelControl, and then fetches files over a dedicated KCP event socket
// encrypted with the committed transfer key. This mirrors the verified
// mi-clip file_channel.rs design.

const (
	inboundClipboardServicePhone    = "com.milink.service:universalClipboard"
	inboundClipboardServiceHyper    = "com.xiaomi.hyperConnect:universalClipboard"
	inboundClipboardServicePC       = "pcmanager:universalClipboard"
	fileEventMetaTimeoutMS          = 15000
	fileEventTrust                  = 48
	fileEventIdleTimeout            = 60 * time.Second
	fileEventLinger                 = 3 * time.Second
	fileEventTick                   = 10 * time.Millisecond
	fileEventServerID               = 1
	fileEventMaxControlBody         = 512
	fileEventMaxBindingSize         = 4096
	fileEventMaxSends               = 128
	fileEventMaxSndWindow           = 64
	fileEventFlushChunksPerTick     = 4
	fileEventReadBufferSize         = 65536
	fileEventMaxMessagesPerDatagram = 64
)

var errClipboardServiceDone = errors.New("lyra: clipboard file service done")

func clipboardFileServiceName(service string) bool {
	switch service {
	case inboundClipboardServicePhone, inboundClipboardServiceHyper, inboundClipboardServicePC:
		return true
	}
	return false
}

type inboundFileRequest struct {
	peerID  uint8
	nonce   uint32
	service string
}

// parseInboundFileSync recognises the phone's plaintext LogicalSync carrying
// an AES-GCM(sessionKey) credential and a P-256 signature over a 32-byte
// challenge by the enrolled phone device certificate. It returns a non-empty
// issue only when the frame is addressed to this service but invalid.
func (h *handshake) parseInboundFileSync(logical []byte) (*inboundFileRequest, string) {
	inner, ok := bytesField(logical, 5)
	if !ok {
		return nil, ""
	}
	if kind, _ := integerField(inner, 1); kind != logicalKindSync {
		return nil, ""
	}
	sync, ok := bytesField(inner, 6)
	if !ok {
		return nil, ""
	}
	serviceBytes, ok := bytesField(sync, 4)
	if !ok {
		return nil, ""
	}
	service := string(serviceBytes)
	if !clipboardFileServiceName(service) {
		return nil, ""
	}
	if len(h.sessionKey) != 32 {
		return nil, "file-channel sync before session key"
	}
	if len(logical) > 4096 {
		return nil, "oversized file-channel request"
	}
	if destination, _ := integerField(logical, 2); destination != 0 {
		return nil, "unexpected file-channel destination"
	}
	peerRaw, ok := integerField(logical, 1)
	if !ok || peerRaw <= 1 || peerRaw > 0xff {
		return nil, "invalid file-channel source"
	}
	nonceRaw, ok := integerField(logical, 3)
	if !ok || nonceRaw > math.MaxUint32 {
		return nil, "missing or invalid channel nonce"
	}
	encrypted, ok := bytesField(sync, 6)
	if !ok || len(encrypted) < 28 || len(encrypted) > 2048 {
		return nil, "invalid file-channel credential size"
	}
	clear, err := aesGCMOpen(h.sessionKey, encrypted)
	if err != nil {
		return nil, "file-channel credential authentication failed"
	}
	if group, _ := integerField(clear, 1); group != 1 {
		return nil, "unsupported file-channel credential group"
	}
	credential, ok := bytesField(clear, 3)
	if !ok {
		return nil, "missing file-channel credential"
	}
	if credentialType, _ := integerField(credential, 1); credentialType != 2 {
		return nil, "unsupported file-channel credential type"
	}
	proof, ok := bytesField(credential, 3)
	if !ok {
		return nil, "missing file-channel proof"
	}
	challenge, ok := bytesField(proof, 1)
	if !ok || len(challenge) != 32 {
		return nil, "invalid file-channel challenge"
	}
	signature, ok := bytesField(proof, 2)
	if !ok || len(signature) == 0 {
		return nil, "missing file-channel signature"
	}
	if h.peerCert == nil {
		return nil, "file-channel peer certificate unavailable"
	}
	peerKey, err := ecdsaCertificateKey(h.peerCert)
	if err != nil {
		return nil, "invalid file-channel peer key"
	}
	digest := sha256.Sum256(challenge)
	if !ecdsa.VerifyASN1(peerKey, digest[:], signature) {
		return nil, "file-channel peer signature failed"
	}
	return &inboundFileRequest{peerID: uint8(peerRaw), nonce: uint32(nonceRaw), service: service}, ""
}

// buildInboundFileReply builds the plaintext LogicalSync response with our
// reciprocal role credential encrypted by the main session key. Only the
// credential inside the sync stays encrypted; the outer logical frame is
// plaintext per the native exchange.
func (h *handshake) buildInboundFileReply(req *inboundFileRequest, local uint8) ([]byte, error) {
	if req == nil || local == 0 || len(h.sessionKey) != 32 || h.creds == nil {
		return nil, errLogicalEnvelope
	}
	challenge, err := randomBytes(32)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(challenge)
	signature, err := ecdsa.SignASN1(rand.Reader, h.creds.deviceKey, digest[:])
	if err != nil {
		return nil, fmt.Errorf("lyra: file-channel reply signature failed: %w", err)
	}
	proof := appendBytesField(nil, 1, challenge)
	proof = appendBytesField(proof, 2, signature)
	credential := appendIntegerField(nil, 1, 2)
	credential = appendBytesField(credential, 3, proof)
	group := appendIntegerField(nil, 1, 1)
	group = appendBytesField(group, 3, credential)
	encrypted, err := aesGCMSeal(h.sessionKey, group)
	if err != nil {
		return nil, err
	}
	salt, err := randomBytes(8)
	if err != nil {
		return nil, err
	}
	uidHash := sha256.Sum256([]byte(h.creds.uid))
	material := make([]byte, 0, len(salt)+len(uidHash))
	material = append(material, salt...)
	material = append(material, uidHash[:]...)
	uidDigest := sha256.Sum256(material)
	feature := encodeUidFeature(salt, uidDigest[:])

	sync := appendIntegerField(nil, 1, fileEventMetaTimeoutMS)
	sync = appendIntegerField(sync, 2, fileEventTrust)
	sync = appendIntegerField(sync, 3, 1)
	sync = appendBytesField(sync, 4, []byte(req.service))
	sync = appendBytesField(sync, 5, feature)
	sync = appendBytesField(sync, 6, encrypted)
	inner := wrapLogicalInner(logicalKindSync, 6, sync)
	return encodeLogicalFrame(logicalEnvelope{
		local:  local,
		remote: req.peerID,
		full:   req.nonce,
		body:   inner,
	})
}

// --- PortBinding / PortRequest validation ---------------------------------

type filePortBinding struct {
	clientID    uint32
	transferKey [32]byte
	userKey     [32]byte
}

func parseFilePortBinding(user []byte) (*filePortBinding, error) {
	if len(user) == 0 || len(user) > fileEventMaxBindingSize {
		return nil, errors.New("lyra: invalid bulk user info")
	}
	platform, ok := integerField(user, 1)
	if !ok || (platform != 1 && platform != 5) {
		return nil, errors.New("lyra: unsupported bulk peer platform")
	}
	config, ok := bytesField(user, 10)
	if !ok {
		return nil, errors.New("lyra: missing bulk user config")
	}
	clientID, ok := integerField(config, 1)
	if !ok || clientID > math.MaxUint32 {
		return nil, errors.New("lyra: missing bulk client ID")
	}
	transferKey, ok := bytesField(config, 4)
	if !ok || len(transferKey) != 32 {
		return nil, errors.New("lyra: invalid bulk transfer key")
	}
	userKey, ok := bytesField(config, 5)
	if !ok || len(userKey) != 32 {
		return nil, errors.New("lyra: invalid bulk user key")
	}
	binding := &filePortBinding{clientID: uint32(clientID)}
	copy(binding.transferKey[:], transferKey)
	copy(binding.userKey[:], userKey)
	return binding, nil
}

func (b *filePortBinding) verify(req filePortRequest) error {
	if req.channelType != 1 || b.clientID != req.clientID {
		return errors.New("lyra: bulk control identity differs from authenticated request")
	}
	if subtle.ConstantTimeCompare(b.transferKey[:], req.transferKey[:]) != 1 ||
		subtle.ConstantTimeCompare(b.userKey[:], req.userKey[:]) != 1 {
		return errors.New("lyra: bulk control keys differ from authenticated request")
	}
	return nil
}

type filePortRequest struct {
	channelType uint32
	clientID    uint32
	token       uint32
	transferKey [32]byte
	userKey     [32]byte
}

func decodeFilePortRequest(body []byte) (filePortRequest, error) {
	var out filePortRequest
	if len(body) > fileEventMaxControlBody {
		return out, errors.New("lyra: oversized peer-port request")
	}
	field := func(id uint32) (uint32, error) {
		value, ok := integerField(body, id)
		if !ok || value > math.MaxUint32 {
			return 0, errors.New("lyra: missing or invalid peer-port integer")
		}
		return uint32(value), nil
	}
	clientID, err := field(1)
	if err != nil {
		return out, err
	}
	if clientID == 0 || clientID > math.MaxInt32 {
		return out, errors.New("lyra: invalid bulk client ID")
	}
	channelType, err := field(2)
	if err != nil {
		return out, err
	}
	if channelType != 1 {
		return out, errors.New("lyra: unsupported bulk transport type")
	}
	// Native protobuf int32 encodes a negative nonce as a sign-extended
	// ten-byte varint; preserve the low 32 bits.
	tokenRaw, ok := integerField(body, 3)
	if !ok {
		return out, errors.New("lyra: missing bulk nonce")
	}
	if tokenRaw > math.MaxUint32 && tokenRaw < 0xffffffff80000000 {
		return out, errors.New("lyra: invalid bulk nonce width")
	}
	transferKey, ok := bytesField(body, 4)
	if !ok || len(transferKey) != 32 {
		return out, errors.New("lyra: missing bulk transfer key")
	}
	userKey, ok := bytesField(body, 5)
	if !ok || len(userKey) != 32 {
		return out, errors.New("lyra: missing bulk user key")
	}
	out.channelType = channelType
	out.clientID = clientID
	out.token = uint32(tokenRaw)
	copy(out.transferKey[:], transferKey)
	copy(out.userKey[:], userKey)
	return out, nil
}

func encodeInboundPortResponse(clientID, serverID uint32, port uint16) []byte {
	out := appendIntegerField(nil, 1, uint64(clientID))
	out = appendIntegerField(out, 2, uint64(serverID))
	out = appendIntegerField(out, 3, uint64(port))
	out = appendIntegerField(out, 5, 1)
	return out
}

// encodePlainSDKDataFrame builds a 0x29 ChannelControl carrier with explicit
// mode 0 (plaintext), used for the inbound port response exactly as the
// native client sends it.
func encodePlainSDKDataFrame(slot uint8, control []byte) ([]byte, error) {
	body := make([]byte, 0, 2+len(control))
	body = append(body, slot, 0)
	body = append(body, control...)
	return encodeFrame(0x29, body)
}

// --- KCP file event service -----------------------------------------------

func newFileEventKCPLink() *kcpLink {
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
	link.kcp.SetMtu(sdkKCPMTU)
	return link
}

type clipboardSend struct {
	index   int
	id      uint32
	ready   bool
	offset  int64
	ending  bool
	started bool
	half    bool
}

type udpDatagram struct {
	data []byte
	addr *net.UDPAddr
}

type clipboardFileService struct {
	session    *session
	client     *Client
	uid        string
	peerKey    *ecdsa.PublicKey
	sessionKey []byte
	localIP    net.IP
	peerIP     net.IP
	peerID     uint8
	local      uint8
	nonce      uint32
	service    string
	generation uint64
	ctx        context.Context
	cancel     context.CancelFunc
	in         chan fetchMessage
	done       chan struct{}

	binding     *filePortBinding
	offer       *clipboardOffer
	transferKey [32]byte

	udp      *net.UDPConn
	tcp      *net.TCPListener
	udpIn    chan udpDatagram
	peerAddr *net.UDPAddr
	kcp      *kcpLink
	sends    []*clipboardSend
	sent     int

	negotiated   bool
	completedAt  time.Time
	lastActivity time.Time
}

func (svc *clipboardFileService) logf(format string, args ...any) {
	if svc.client != nil {
		svc.client.logf(format, args...)
	}
}

func (svc *clipboardFileService) touch() {
	svc.lastActivity = time.Now()
}

func openFileEventSockets(localIP net.IP) (*net.UDPConn, *net.TCPListener, uint16, error) {
	if localIP == nil || localIP.IsUnspecified() {
		return nil, nil, 0, errors.New("lyra: bulk listener requires a specific local interface")
	}
	network := "tcp4"
	udpNetwork := "udp4"
	if localIP.To4() == nil {
		network = "tcp6"
		udpNetwork = "udp6"
	}
	var lastErr error
	for attempt := 0; attempt < 5; attempt++ {
		listener, err := net.ListenTCP(network, &net.TCPAddr{IP: localIP, Port: 0})
		if err != nil {
			lastErr = err
			break
		}
		port := listener.Addr().(*net.TCPAddr).Port
		udp, err := net.ListenUDP(udpNetwork, &net.UDPAddr{IP: localIP, Port: port})
		if err != nil {
			_ = listener.Close()
			lastErr = err
			continue
		}
		return udp, listener, uint16(port), nil
	}
	if lastErr == nil {
		lastErr = errors.New("could not bind clipboard file event socket")
	}
	return nil, nil, 0, lastErr
}

func (svc *clipboardFileService) readUDP(sock *net.UDPConn) {
	buffer := make([]byte, fileEventReadBufferSize)
	for {
		n, addr, err := sock.ReadFromUDP(buffer)
		if err != nil {
			return
		}
		if svc.peerIP != nil && (addr.IP == nil || !addr.IP.Equal(svc.peerIP)) {
			continue
		}
		data := make([]byte, n)
		copy(data, buffer[:n])
		copyAddr := *addr
		select {
		case svc.udpIn <- udpDatagram{data: data, addr: &copyAddr}:
		case <-svc.ctx.Done():
			return
		}
	}
}

func (svc *clipboardFileService) sendFrame(frame []byte) error {
	select {
	case svc.session.auxOut <- queuedFrame{data: frame, generation: svc.generation}:
		return nil
	default:
		return errors.New("lyra: clipboard send queue is full")
	}
}

func (svc *clipboardFileService) cleanup() {
	if svc.cancel != nil {
		svc.cancel()
	}
	if svc.udp != nil {
		_ = svc.udp.Close()
		svc.udp = nil
	}
	if svc.tcp != nil {
		_ = svc.tcp.Close()
		svc.tcp = nil
	}
	if svc.offer != nil {
		svc.offer.release()
		svc.offer = nil
	}
}

func (svc *clipboardFileService) run() {
	defer func() {
		svc.cleanup()
		svc.session.clearInbound(svc)
		close(svc.done)
	}()
	ticker := time.NewTicker(fileEventTick)
	defer ticker.Stop()
	for {
		select {
		case <-svc.ctx.Done():
			return
		case message := <-svc.in:
			if err := svc.handleMainFrame(message.kind, message.body); err != nil {
				if errors.Is(err, errClipboardServiceDone) {
					return
				}
				if svc.ctx.Err() == nil {
					svc.logf("lyra: clipboard file transfer failed for %s: %v", svc.session.id, err)
				}
				return
			}
		case datagram := <-svc.udpIn:
			if err := svc.handleUDPDatagram(datagram); err != nil {
				if svc.ctx.Err() == nil {
					svc.logf("lyra: clipboard file transfer failed for %s: %v", svc.session.id, err)
				}
				return
			}
		case <-ticker.C:
			if err := svc.tick(); err != nil {
				if errors.Is(err, errClipboardServiceDone) {
					return
				}
				if svc.ctx.Err() == nil {
					svc.logf("lyra: clipboard file transfer failed for %s: %v", svc.session.id, err)
				}
				return
			}
		}
	}
}

func (svc *clipboardFileService) handleMainFrame(kind byte, body []byte) error {
	switch kind {
	case 0x11:
		env, err := decodeLogicalEnvelope(body)
		if err != nil || env.full != svc.nonce {
			return nil
		}
		clear := env.body
		if env.encrypted {
			if len(svc.sessionKey) != 32 {
				return nil
			}
			decrypted, err := aesGCMOpen(svc.sessionKey, env.body)
			if err != nil {
				return errors.New("file-channel request authentication failed")
			}
			clear = decrypted
		}
		innerKind, _ := integerField(clear, 1)
		switch innerKind {
		case logicalKindServiceRequest:
			requestBytes, ok := bytesField(clear, 2)
			if !ok {
				return errors.New("missing file-channel service request")
			}
			fields, err := decodeServiceRequest(requestBytes)
			if err != nil {
				return err
			}
			if fields.service != svc.service {
				return errors.New("unexpected file-channel service")
			}
			binding, err := parseFilePortBinding(fields.userData)
			if err != nil {
				return err
			}
			svc.binding = binding
			responseBody := appendIntegerField(nil, 3, 1)
			inner := wrapLogicalInner(logicalKindServiceResponse, 3, responseBody)
			encrypted, err := aesGCMSeal(svc.sessionKey, inner)
			if err != nil {
				return err
			}
			frame, err := encodeLogicalFrame(logicalEnvelope{
				local:     svc.local,
				remote:    svc.peerID,
				full:      svc.nonce,
				encrypted: true,
				body:      encrypted,
			})
			if err != nil {
				return err
			}
			if err := svc.sendFrame(frame); err != nil {
				return err
			}
			svc.touch()
			svc.logf("lyra: clipboard file channel accepted for %s (service=%s)", svc.session.id, svc.service)
		case logicalKindClose:
			reason := uint64(0)
			if closeBody, ok := bytesField(clear, 5); ok {
				reason, _ = integerField(closeBody, 1)
			}
			svc.logf("lyra: phone closed clipboard file channel for %s (code %d)", svc.session.id, reason)
			return errClipboardServiceDone
		case logicalKindAck:
		}
		return nil
	case 0x29:
		if len(body) < 2 || body[0] != svc.local {
			return nil
		}
		mode := body[1]
		if mode != 0 && mode != 1 {
			return nil
		}
		clear := body[2:]
		if mode == 1 {
			if len(svc.sessionKey) != 32 {
				return nil
			}
			decrypted, err := aesGCMOpen(svc.sessionKey, clear)
			if err != nil {
				return errors.New("file-channel control authentication failed")
			}
			clear = decrypted
		}
		control, err := decodeChannelControl(clear)
		if err != nil {
			return nil
		}
		if control.kind != 2 {
			return nil
		}
		if svc.udp != nil {
			return nil
		}
		if svc.binding == nil {
			return errors.New("bulk control arrived before authenticated file request")
		}
		request, err := decodeFilePortRequest(control.body)
		if err != nil {
			return err
		}
		if err := svc.binding.verify(request); err != nil {
			return err
		}
		offer := svc.client.acquireCurrentOffer()
		if offer == nil {
			return errors.New("expired clipboard offer")
		}
		udp, tcp, port, err := openFileEventSockets(svc.localIP)
		if err != nil {
			offer.release()
			return err
		}
		svc.offer = offer
		svc.transferKey = request.transferKey
		svc.udp = udp
		svc.tcp = tcp
		svc.udpIn = make(chan udpDatagram, 64)
		go svc.readUDP(udp)

		responseBody := encodeInboundPortResponse(request.clientID, fileEventServerID, port)
		responseControl, err := encodeChannelControl(3, responseBody)
		if err != nil {
			return err
		}
		frame, err := encodePlainSDKDataFrame(svc.peerID, responseControl)
		if err != nil {
			return err
		}
		if err := svc.sendFrame(frame); err != nil {
			return err
		}
		svc.touch()
		svc.logf("lyra: clipboard file event socket opened for %s (port=%d, items=%d)",
			svc.session.id, port, len(offer.files))
	}
	return nil
}

func (svc *clipboardFileService) handleUDPDatagram(datagram udpDatagram) error {
	if len(datagram.data) == 0 || datagram.addr == nil {
		return nil
	}
	if err := validateFileDatagram(datagram.data); err != nil {
		return nil
	}
	if svc.kcp == nil {
		address := *datagram.addr
		svc.peerAddr = &address
		svc.kcp = newFileEventKCPLink()
		svc.logf("lyra: clipboard file KCP peer connected for %s", svc.session.id)
	} else if datagram.addr.Port != svc.peerAddr.Port || !datagram.addr.IP.Equal(svc.peerAddr.IP) {
		return nil
	}
	svc.kcp.input(datagram.data)
	return nil
}

func (svc *clipboardFileService) flushKCP() error {
	if svc.kcp == nil || svc.peerAddr == nil || svc.udp == nil {
		return nil
	}
	svc.kcp.kcp.flush(IKCP_FLUSH_FULL)
	for _, packet := range svc.kcp.takeOutput() {
		if _, err := svc.udp.WriteToUDP(packet, svc.peerAddr); err != nil {
			return fmt.Errorf("clipboard file UDP send failed: %w", err)
		}
	}
	return nil
}

func (svc *clipboardFileService) tick() error {
	if svc.kcp != nil {
		svc.kcp.update()
		if err := svc.flushKCP(); err != nil {
			return err
		}
		for _, message := range svc.kcp.receive() {
			if err := svc.handleKCPMessage(message); err != nil {
				return err
			}
		}
		if err := svc.sendPending(); err != nil {
			return err
		}
		if err := svc.flushKCP(); err != nil {
			return err
		}
	}
	now := time.Now()
	if !svc.lastActivity.IsZero() && now.Sub(svc.lastActivity) > fileEventIdleTimeout {
		return errors.New("clipboard file event transport idle timeout")
	}
	if len(svc.sends) == 0 && svc.sent > 0 && !svc.completedAt.IsZero() && now.Sub(svc.completedAt) > fileEventLinger {
		return errClipboardServiceDone
	}
	return nil
}

func (svc *clipboardFileService) handleKCPMessage(raw []byte) error {
	clear, err := openBulkPacket(svc.transferKey[:], raw)
	if err != nil {
		reply, ok, negotiationErr := fileNegotiationReply(raw, fileEventServerID)
		if negotiationErr != nil {
			return fmt.Errorf("bulk control unrecognized: %v", negotiationErr)
		}
		if !ok {
			return errors.New("unexpected plaintext bulk frame")
		}
		if err := svc.kcp.send(reply); err != nil {
			return err
		}
		svc.touch()
		if !svc.negotiated {
			svc.negotiated = true
			svc.logf("lyra: clipboard file event framing negotiated for %s", svc.session.id)
		}
		return nil
	}
	node, err := decodeFileFrame(clear)
	if err != nil {
		return err
	}
	switch {
	case node.kind == 0x100 && node.tag == 1:
		fields, err := decodeFileTLVNodes(node.value)
		if err != nil {
			return err
		}
		if len(fields) != 1 || fields[0].kind != 5 || fields[0].tag != 0 {
			return errors.New("invalid clipboard byte frame")
		}
		reply, err := replyClipboardFileRequest(fields[0].value, svc.offer)
		if err != nil {
			return fmt.Errorf("clipboard request rejected: %w", err)
		}
		encodedReply, err := sdkBytes(reply.message)
		if err != nil {
			return err
		}
		sealedReply, err := sealBulkPacket(svc.transferKey[:], encodedReply)
		if err != nil {
			return err
		}
		if err := svc.kcp.send(sealedReply); err != nil {
			return err
		}
		switch reply.kind {
		case 1:
			svc.logf("lyra: clipboard file info sent to %s (items=%d)", svc.session.id, reply.items)
		case 4:
			if reply.file == nil {
				return errors.New("clipboard content reply without item")
			}
			if len(svc.sends) >= fileEventMaxSends {
				return errors.New("too many clipboard file requests")
			}
			source, err := svc.offer.check(*reply.file)
			if err != nil {
				return err
			}
			streamID, err := newClipboardStreamID(svc.sends)
			if err != nil {
				return err
			}
			header, err := sdkStream(streamID, source.size, source.name, source.mime)
			if err != nil {
				return err
			}
			sealedHeader, err := sealBulkPacket(svc.transferKey[:], header)
			if err != nil {
				return err
			}
			if err := svc.kcp.send(sealedHeader); err != nil {
				return err
			}
			svc.sends = append(svc.sends, &clipboardSend{index: *reply.file, id: streamID})
			svc.completedAt = time.Time{}
			svc.logf("lyra: clipboard file content queued for %s (item=%d, %d bytes)",
				svc.session.id, *reply.file, source.size)
		}
		svc.touch()
		return nil
	case node.kind == 0x100 && node.tag == 2:
		streamID, event, err := sdkEventValue(node)
		if err != nil {
			return err
		}
		position := -1
		for i, send := range svc.sends {
			if send.id == streamID {
				position = i
				break
			}
		}
		if position < 0 {
			return errors.New("unknown clipboard stream identity")
		}
		send := svc.sends[position]
		switch event {
		case 2:
			send.ready = true
			svc.touch()
			svc.logf("lyra: clipboard file stream accepted by phone for %s (item=%d)", svc.session.id, send.index)
		case 3:
			if !send.ready {
				return errors.New("premature clipboard completion")
			}
			source, err := svc.offer.check(send.index)
			if err != nil {
				return err
			}
			if send.offset != source.size {
				return errors.New("premature clipboard completion")
			}
			svc.sends = append(svc.sends[:position], svc.sends[position+1:]...)
			svc.sent++
			svc.touch()
			svc.logf("lyra: clipboard file transfer complete for %s (item=%d, %d bytes)",
				svc.session.id, send.index, send.offset)
			if len(svc.sends) == 0 {
				svc.completedAt = time.Now()
			}
		default:
			return fmt.Errorf("phone stopped clipboard file request (event %d)", event)
		}
		return nil
	default:
		return fmt.Errorf("unsupported clipboard SDK frame kind=%d tag=%d", node.kind, node.tag)
	}
}

func newClipboardStreamID(sends []*clipboardSend) (uint32, error) {
	for attempt := 0; attempt < 32; attempt++ {
		raw, err := randomUint32()
		if err != nil {
			return 0, err
		}
		id := (raw & 0x3fffffff) + 1
		unique := true
		for _, send := range sends {
			if send.id == id {
				unique = false
				break
			}
		}
		if unique {
			return id, nil
		}
	}
	return 0, errors.New("could not allocate clipboard stream identity")
}

func (svc *clipboardFileService) sendPending() error {
	if svc.offer == nil || svc.kcp == nil {
		return nil
	}
	var send *clipboardSend
	for _, candidate := range svc.sends {
		if candidate.ready && !candidate.ending {
			send = candidate
			break
		}
	}
	if send == nil {
		return nil
	}
	previous := send.offset
	for i := 0; i < fileEventFlushChunksPerTick; i++ {
		if svc.kcp.kcp.WaitSnd() >= fileEventMaxSndWindow {
			break
		}
		data, err := svc.offer.read(send.index, send.offset)
		if err != nil {
			return fmt.Errorf("clipboard file read failed: %w", err)
		}
		ending := len(data) == 0
		message, err := sdkData(send.id, send.offset, data)
		if err != nil {
			return err
		}
		sealed, err := sealBulkPacket(svc.transferKey[:], message)
		if err != nil {
			return err
		}
		if err := svc.kcp.send(sealed); err != nil {
			return err
		}
		send.offset += int64(len(data))
		send.ending = ending
		svc.touch()
		if ending {
			break
		}
	}
	if send.offset != previous || send.ending {
		source := svc.offer.files[send.index]
		if !send.started {
			send.started = true
			svc.logf("lyra: clipboard file stream sending for %s (item=%d, %d bytes)",
				svc.session.id, send.index, source.size)
		}
		if !send.half && source.size > clipboardFileChunkBytes && send.offset < source.size && send.offset*2 >= source.size {
			send.half = true
			svc.logf("lyra: clipboard file stream at %d/%d bytes for %s (item=%d)",
				send.offset, source.size, svc.session.id, send.index)
		}
		if send.ending {
			svc.logf("lyra: clipboard file stream end queued for %s (item=%d, %d bytes)",
				svc.session.id, send.index, send.offset)
		}
	}
	return nil
}

// --- session integration ---------------------------------------------------

func (svc *clipboardFileService) matchesLogical(body []byte) bool {
	env, err := decodeLogicalEnvelope(body)
	if err != nil {
		return false
	}
	if env.full == svc.nonce {
		return true
	}
	return env.local == svc.peerID && env.remote == svc.local
}

func (svc *clipboardFileService) deliver(message fetchMessage) {
	select {
	case svc.in <- message:
	default:
		// The service worker drains this queue every tick; a full queue can
		// only mean a flood of peer frames, so dropping one is safer than
		// blocking the main connection reader.
	}
}

func (s *session) clearInbound(svc *clipboardFileService) {
	if s == nil {
		return
	}
	s.mu.Lock()
	if s.inbound == svc {
		s.inbound = nil
	}
	s.mu.Unlock()
}

// stopInboundFileService cancels the active phone-opened file service and
// waits briefly for its sockets and goroutine to close.
func (s *session) stopInboundFileService() {
	if s == nil {
		return
	}
	s.mu.Lock()
	svc := s.inbound
	s.inbound = nil
	s.mu.Unlock()
	if svc == nil {
		return
	}
	svc.cancel()
	select {
	case <-svc.done:
	case <-time.After(300 * time.Millisecond):
	}
}

// expireInboundFileService cancels an active file service without waiting,
// called when a newer local clipboard offer supersedes the old snapshot.
func (s *session) expireInboundFileService() {
	if s == nil {
		return
	}
	s.mu.Lock()
	svc := s.inbound
	s.mu.Unlock()
	if svc != nil {
		svc.cancel()
	}
}

func (s *session) startInboundFileService(parent context.Context, h *handshake, conn *net.UDPConn, generation uint64, req *inboundFileRequest, local uint8) {
	if parent == nil || parent.Err() != nil || h == nil || req == nil {
		return
	}
	if h.peerCert == nil {
		s.client.logf("lyra: clipboard file channel from %s ignored: peer certificate unavailable", s.id)
		return
	}
	peerKey, err := ecdsaCertificateKey(h.peerCert)
	if err != nil {
		s.client.logf("lyra: clipboard file channel from %s ignored: invalid peer key", s.id)
		return
	}
	ctx, cancel := context.WithCancel(parent)
	svc := &clipboardFileService{
		session:      s,
		client:       s.client,
		uid:          s.creds.uid,
		peerKey:      peerKey,
		sessionKey:   append([]byte(nil), h.sessionKey...),
		localIP:      localIPFromConn(conn),
		peerIP:       remoteIPFromConn(conn),
		peerID:       req.peerID,
		local:        local,
		nonce:        req.nonce,
		service:      req.service,
		generation:   generation,
		ctx:          ctx,
		cancel:       cancel,
		in:           make(chan fetchMessage, 64),
		done:         make(chan struct{}),
		lastActivity: time.Now(),
	}
	s.mu.Lock()
	old := s.inbound
	s.inbound = svc
	s.mu.Unlock()
	if old != nil {
		old.cancel()
	}
	s.client.logf("lyra: clipboard file channel opened by %s (local=%d remote=%d service=%s)",
		s.id, local, req.peerID, req.service)
	go svc.run()
}
