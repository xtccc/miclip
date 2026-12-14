package lyra

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"net"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

// Rich clipboard fetch: opens com.milink.service:universalClipboard on the
// main connection, exchanges an account-pair AuthEnvelope with a fresh
// ephemeral key, requests the phone's SDK UDP port via ChannelControl, then
// pulls ClipboardEnvelope text over a dedicated KCP media socket.

const (
	richFetchTimeout    = 30 * time.Second
	richPhaseTimeout    = 8 * time.Second
	richPeerPortTimeout = 16 * time.Second
	richMediaTimeout    = 12 * time.Second
	richTextTimeout     = 12 * time.Second
	richFetchPoll       = 20 * time.Millisecond
	richKCPTick         = 10 * time.Millisecond
)

var richPeerPortRetryDelays = []time.Duration{4 * time.Second, 8 * time.Second}

type fetchMessage struct {
	kind byte
	body []byte
}

type richFetchJob struct {
	session    *session
	client     *Client
	creds      *credentials
	uid        string
	peerType   uint64
	ad         clipboardAdvertisement
	local      uint8
	full       uint32
	generation uint64
	ctx        context.Context
	cancel     context.CancelFunc
	in         chan fetchMessage
	done       chan struct{}

	peerLocal atomic.Uint32
	localIP   net.IP
	peerIP    net.IP
}

func (s *session) hasActiveFetch() bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.fetch != nil || s.inbound != nil
}

func (s *session) clearFetch(job *richFetchJob) {
	s.mu.Lock()
	if s.fetch == job {
		s.fetch = nil
	}
	s.mu.Unlock()
}

// stopFetch cancels the active rich clipboard job and makes a best-effort
// logical Close announcement. It is safe to call when no job is active.
func (s *session) stopFetch() {
	s.mu.Lock()
	job := s.fetch
	s.fetch = nil
	s.mu.Unlock()
	if job == nil {
		return
	}
	if peerLocal := job.peerLocal.Load(); peerLocal != 0 && peerLocal <= 0xff {
		closeFrame, err := encodeLogicalFrame(logicalEnvelope{
			local:  job.local,
			remote: uint8(peerLocal),
			full:   job.full,
			body:   encodeLogicalClose(15001),
		})
		if err == nil {
			select {
			case s.auxOut <- queuedFrame{data: closeFrame, generation: job.generation}:
			default:
			}
		}
	}
	job.cancel()
	select {
	case <-job.done:
	case <-time.After(300 * time.Millisecond):
	}
}

// routeFetchFrame forwards a frame that belongs to the active rich fetch job.
// It returns true when the frame was consumed.
func (s *session) routeFetchFrame(kind byte, body []byte) bool {
	if s == nil || len(body) == 0 {
		return false
	}
	s.mu.Lock()
	job := s.fetch
	inbound := s.inbound
	s.mu.Unlock()
	if job == nil && inbound == nil {
		return false
	}
	copyBody := func() []byte { return append([]byte(nil), body...) }
	switch kind {
	case 0x11:
		// Inbound phone-opened clipboard file channels are matched first by
		// their full/nonce and channel endpoints; outbound rich fetch jobs
		// match their own randomly allocated full.
		if inbound != nil && inbound.matchesLogical(body) {
			inbound.deliver(fetchMessage{kind: kind, body: copyBody()})
			return true
		}
		if job != nil {
			if full, ok := logicalFullFromFrameBody(body); ok && full == job.full {
				select {
				case job.in <- fetchMessage{kind: kind, body: copyBody()}:
				default:
				}
				return true
			}
		}
	case 0x29:
		if len(body) < 2 {
			return false
		}
		// Legacy main-connection networking uses destination slot 1.
		if body[0] == 1 {
			return false
		}
		if inbound != nil && body[0] == inbound.local {
			inbound.deliver(fetchMessage{kind: kind, body: copyBody()})
			return true
		}
		// Only this job's slots are consumed so an active native share channel
		// keeps its own control frames.
		if job != nil {
			slot := body[0]
			if slot == job.local || slot == uint8(job.peerLocal.Load()) {
				select {
				case job.in <- fetchMessage{kind: kind, body: copyBody()}:
				default:
				}
				return true
			}
		}
	}
	return false
}

func (s *session) sendAux(ctx context.Context, frame []byte) error {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	select {
	case s.auxOut <- queuedFrame{data: frame, generation: s.currentGeneration()}:
		return nil
	default:
		return errors.New("lyra: clipboard send queue is full")
	}
}

// allocateLocalLocked picks the next free logical channel local id for this
// main connection, avoiding ids in use by an active outbound rich fetch or an
// inbound phone-opened clipboard file service.
func (s *session) allocateLocalLocked() uint8 {
	if s.nextLocal < 2 || s.nextLocal > 127 {
		s.nextLocal = 2
	}
	for i := 0; i < 126; i++ {
		candidate := s.nextLocal
		s.nextLocal++
		if s.nextLocal > 127 {
			s.nextLocal = 2
		}
		if s.fetch != nil && s.fetch.local == candidate {
			continue
		}
		if s.inbound != nil && s.inbound.local == candidate {
			continue
		}
		return candidate
	}
	return 2
}

func (s *session) allocateLocal() uint8 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.allocateLocalLocked()
}

// startRichFetch launches one fetch job. The caller must have stopped any
// previous job (new metadata supersedes old work).
func (s *session) startRichFetch(parent context.Context, h *handshake, conn *net.UDPConn, generation uint64, ad *clipboardAdvertisement) {
	if ad == nil || parent == nil || parent.Err() != nil || h == nil {
		return
	}
	full, err := randomUint32()
	if err != nil {
		s.client.logf("lyra: clipboard channel random source failed: %v", err)
		return
	}
	if full == 0 || full == h.connectionNonce {
		full++
		if full == 0 || full == h.connectionNonce {
			full += 2
		}
	}
	s.mu.Lock()
	local := s.allocateLocalLocked()
	jobCtx, cancel := context.WithCancel(parent)
	peerType := h.peerType
	if peerType == 0 {
		peerType = peerKindPhone
	}
	job := &richFetchJob{
		session:    s,
		client:     s.client,
		creds:      s.creds,
		uid:        s.creds.uid,
		peerType:   peerType,
		ad:         *ad,
		local:      local,
		full:       full,
		generation: generation,
		ctx:        jobCtx,
		cancel:     cancel,
		in:         make(chan fetchMessage, 32),
		done:       make(chan struct{}),
		localIP:    localIPFromConn(conn),
		peerIP:     remoteIPFromConn(conn),
	}
	s.fetch = job
	s.mu.Unlock()
	s.client.logf("lyra: clipboard %s metadata %s; opening SDK channel local=%d full=%08x",
		s.id, ad.describe(), local, full)
	go job.run()
}

func (j *richFetchJob) run() {
	defer func() {
		j.cancel()
		j.session.clearFetch(j)
		close(j.done)
	}()
	ctx, cancel := context.WithTimeout(j.ctx, richFetchTimeout)
	defer cancel()
	run := &richFetchRun{job: j, ctx: ctx}
	err := run.execute()
	if err != nil {
		if j.ctx.Err() == nil {
			j.client.logf("lyra: clipboard fetch from %s failed: %v", j.session.id, err)
		}
	}
}

type richFetchPhase int

const (
	richStateSyncSent richFetchPhase = iota
	richStateAuthNotifySent
	richStateAuthFinishedSent
	richStateServiceRequestSent
	richStatePeerPortWait
	richStateMediaWait
	richStateTextWait
	richStateDone
)

func (p richFetchPhase) String() string {
	switch p {
	case richStateSyncSent:
		return "sync"
	case richStateAuthNotifySent:
		return "auth-notify"
	case richStateAuthFinishedSent:
		return "auth-finished"
	case richStateServiceRequestSent:
		return "service-request"
	case richStatePeerPortWait:
		return "sdk-port"
	case richStateMediaWait:
		return "media"
	case richStateTextWait:
		return "text"
	default:
		return "done"
	}
}

type richFetchRun struct {
	job *richFetchJob
	ctx context.Context

	phase    richFetchPhase
	deadline time.Time

	ephemeral    *ecdh.PrivateKey
	clientNonce  []byte
	clientPublic []byte
	serverNonce  []byte
	serverPublic []byte
	shared       []byte
	channelKey   []byte

	peerLocal uint8

	sdkID      uint32
	transKey   []byte
	mediaSdkID uint32
	retryAt    []time.Time
	retried    int

	mediaSock     *net.UDPConn
	peerMediaAddr *net.UDPAddr
	mediaIn       chan []byte
	kcp           *kcpLink
	mediaReady    bool

	queries     []clipboarTextQuery
	queryIndex  int
	pending     *clipboarTextQuery
	fetchedText string
	haveText    bool

	fragments     map[uint16][]byte
	fragmentCount uint16
}

func (r *richFetchRun) setDeadline(d time.Duration) {
	r.deadline = time.Now().Add(d)
}

func (r *richFetchRun) execute() error {
	ticker := time.NewTicker(richKCPTick)
	defer ticker.Stop()
	defer r.closeMedia()

	if err := r.start(); err != nil {
		return err
	}
	for {
		select {
		case <-r.ctx.Done():
			return r.ctx.Err()
		case msg := <-r.job.in:
			if err := r.handleMainFrame(msg.kind, msg.body); err != nil {
				return err
			}
		case packet := <-r.mediaIn:
			if err := r.handleMediaDatagram(packet); err != nil {
				return err
			}
		case <-ticker.C:
			if err := r.tick(); err != nil {
				return err
			}
		}
		if r.phase == richStateDone {
			return nil
		}
	}
}

func (r *richFetchRun) start() error {
	ephemeral, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("clipboard ephemeral key: %w", err)
	}
	nonce, err := randomBytes(32)
	if err != nil {
		return err
	}
	r.ephemeral = ephemeral
	r.clientNonce = nonce
	r.clientPublic = ephemeral.PublicKey().Bytes()

	uidNonce, err := randomBytes(8)
	if err != nil {
		return err
	}
	uidDigest := sha256Sum(append(append([]byte(nil), uidNonce...), sha256Sum([]byte(r.job.uid))...))
	uidFeature := encodeUidFeature(uidNonce, uidDigest)
	sync := encodeLogicalSync(clipboardTimeoutMS, clipboardTrustPair, clipboardServicePhone, uidFeature)
	inner := wrapLogicalInner(logicalKindSync, 6, sync)
	frame, err := encodeLogicalFrame(logicalEnvelope{
		local: r.job.local,
		full:  r.job.full,
		body:  inner,
	})
	if err != nil {
		return err
	}
	if err := r.job.session.sendAux(r.ctx, frame); err != nil {
		return err
	}
	r.phase = richStateSyncSent
	r.setDeadline(richPhaseTimeout)
	return nil
}

func (r *richFetchRun) handleMainFrame(kind byte, body []byte) error {
	switch kind {
	case 0x11:
		env, err := decodeLogicalEnvelope(body)
		if err != nil {
			return nil
		}
		if env.full != r.job.full {
			return nil
		}
		if env.local != 0 {
			r.peerLocal = env.local
			r.job.peerLocal.Store(uint32(env.local))
		}
		clear := env.body
		if env.encrypted {
			if len(r.channelKey) != 32 {
				return nil
			}
			decrypted, err := aesGCMOpen(r.channelKey, env.body)
			if err != nil {
				return nil
			}
			clear = decrypted
		}
		innerKind, _ := integerField(clear, 1)
		switch innerKind {
		case logicalKindSync:
			if r.phase != richStateSyncSent {
				return nil
			}
			if err := r.sendAuthNotify(); err != nil {
				return err
			}
			r.phase = richStateAuthNotifySent
			r.setDeadline(richPhaseTimeout)
		case logicalKindAuth:
			exchange, ok := bytesField(clear, 7)
			if !ok {
				return errors.New("clipboard auth frame missing exchange")
			}
			payload, err := decodeAuthExchange(exchange)
			if err != nil {
				return err
			}
			authFrame, err := decodeAuthEnvelope(payload)
			if err != nil {
				return err
			}
			switch authFrame.pairKind {
			case authPairServerNotify:
				if r.phase != richStateAuthNotifySent {
					return nil
				}
				if err := r.handleServerNotify(authFrame); err != nil {
					return err
				}
			case authPairServerFinished:
				if r.phase != richStateAuthFinishedSent {
					return nil
				}
				if err := r.handleServerFinished(authFrame); err != nil {
					return err
				}
			default:
				return nil
			}
		case logicalKindServiceResponse:
			if r.phase != richStateServiceRequestSent {
				return nil
			}
			response, ok := bytesField(clear, 3)
			if !ok {
				return errors.New("clipboard service response missing body")
			}
			status, err := decodeServiceResponse(response)
			if err != nil {
				return err
			}
			if status != 0 {
				return fmt.Errorf("phone rejected clipboard service (status %d)", status)
			}
			if err := r.sendLogicalAck(); err != nil {
				return err
			}
			r.job.client.logf("lyra: clipboard service accepted for %s (full=%08x)", r.job.session.id, r.job.full)
			if err := r.beginPeerPort(); err != nil {
				return err
			}
		case logicalKindAck:
			// The phone acknowledged a logical frame; nothing further is needed.
		case logicalKindClose:
			return errors.New("phone closed clipboard channel")
		}
	case 0x29:
		if len(body) < 2 {
			return nil
		}
		slot := body[0]
		encrypted := body[1]&1 != 0
		if slot != r.job.local && slot != r.peerLocal {
			return nil
		}
		if len(r.channelKey) != 32 {
			return nil
		}
		payload := body[2:]
		clear := payload
		if encrypted {
			decrypted, err := aesGCMOpen(r.channelKey, payload)
			if err != nil {
				return nil
			}
			clear = decrypted
		}
		control, err := decodeChannelControl(clear)
		if err != nil {
			return nil
		}
		if control.kind != 3 {
			return nil
		}
		response, err := decodePeerPortResponse(control.body)
		if err != nil {
			return nil
		}
		if response.requestID != uint64(r.sdkID) {
			r.job.client.logf("lyra: ignoring mismatched clipboard SDK port response from %s (want %d got %d)",
				r.job.session.id, r.sdkID, response.requestID)
			return nil
		}
		if r.phase != richStatePeerPortWait {
			return nil
		}
		if response.sdkID == 0 {
			return errors.New("phone returned zero SDK media id")
		}
		r.mediaSdkID = response.sdkID
		if err := r.openMedia(response.port); err != nil {
			return err
		}
		r.phase = richStateMediaWait
		r.setDeadline(richMediaTimeout)
	}
	return nil
}

func (r *richFetchRun) sendAuthNotify() error {
	payload := encodePairClientNotify(r.clientNonce, r.clientPublic)
	inner := wrapLogicalInner(logicalKindAuth, 7, encodeAuthExchange(payload))
	frame, err := encodeLogicalFrame(logicalEnvelope{
		local:  r.job.local,
		remote: r.peerLocal,
		full:   r.job.full,
		body:   inner,
	})
	if err != nil {
		return err
	}
	return r.job.session.sendAux(r.ctx, frame)
}

func (r *richFetchRun) handleServerNotify(authFrame authEnvelope) error {
	if err := validateSuite(authFrame.suite); err != nil {
		return err
	}
	shared, err := computeShared(r.ephemeral, authFrame.suite.point)
	if err != nil {
		return err
	}
	serverPublic := append([]byte(nil), authFrame.suite.point...)
	serverNonce := append([]byte(nil), authFrame.suite.nonce...)
	credential, err := aesGCMOpen(shared, authFrame.encryptedCredential)
	if err != nil {
		return errors.New("clipboard peer credential authentication failed")
	}
	if _, err := verifyPeerCredential(credential, r.job.creds.accountCert, r.job.uid, r.job.peerType,
		serverPublic, r.clientPublic, time.Now()); err != nil {
		return err
	}
	channelKey, err := deriveChannelKey(shared, r.clientNonce, serverNonce)
	if err != nil {
		return err
	}
	ownCredential, err := buildPairCredential(r.job.creds, r.clientPublic, serverPublic)
	if err != nil {
		return err
	}
	encryptedOwn, err := aesGCMSeal(shared, ownCredential)
	if err != nil {
		return err
	}
	payload := encodePairClientFinished(encryptedOwn)
	inner := wrapLogicalInner(logicalKindAuth, 7, encodeAuthExchange(payload))
	frame, err := encodeLogicalFrame(logicalEnvelope{
		local:  r.job.local,
		remote: r.peerLocal,
		full:   r.job.full,
		body:   inner,
	})
	if err != nil {
		return err
	}
	if err := r.job.session.sendAux(r.ctx, frame); err != nil {
		return err
	}
	r.shared = shared
	r.serverPublic = serverPublic
	r.serverNonce = serverNonce
	r.channelKey = channelKey
	r.phase = richStateAuthFinishedSent
	r.setDeadline(richPhaseTimeout)
	return nil
}

func (r *richFetchRun) handleServerFinished(authFrame authEnvelope) error {
	if len(r.channelKey) != 32 || len(r.shared) != 32 {
		return errors.New("clipboard server Finished before channel key")
	}
	proof, err := aesGCMOpen(r.channelKey, authFrame.encryptedProof)
	if err != nil {
		return errors.New("clipboard server Finished authentication failed")
	}
	expected := make([]byte, 0, len(r.shared)+len(r.serverPublic))
	expected = append(expected, r.shared...)
	expected = append(expected, r.serverPublic...)
	if subtle.ConstantTimeCompare(proof, expected) != 1 {
		return errors.New("clipboard server Finished key confirmation mismatch")
	}
	r.job.client.logf("lyra: clipboard channel authenticated for %s (full=%08x)", r.job.session.id, r.job.full)
	userData := encodeUserInfo(clipboardPlatform, "org.xconnect.lab", nil, 1)
	request := encodeServiceRequest(clipboardServicePhone, userData, clipboardTrustPair, clipboardTimeoutMS)
	inner := wrapLogicalInner(logicalKindServiceRequest, 2, request)
	encrypted, err := aesGCMSeal(r.channelKey, inner)
	if err != nil {
		return err
	}
	frame, err := encodeLogicalFrame(logicalEnvelope{
		local:     r.job.local,
		remote:    r.peerLocal,
		full:      r.job.full,
		encrypted: true,
		body:      encrypted,
	})
	if err != nil {
		return err
	}
	if err := r.job.session.sendAux(r.ctx, frame); err != nil {
		return err
	}
	r.phase = richStateServiceRequestSent
	r.setDeadline(richPhaseTimeout)
	return nil
}

func (r *richFetchRun) sendLogicalAck() error {
	inner := encodeLogicalAckEmpty()
	encrypted, err := aesGCMSeal(r.channelKey, inner)
	if err != nil {
		return err
	}
	frame, err := encodeLogicalFrame(logicalEnvelope{
		local:     r.job.local,
		remote:    r.peerLocal,
		full:      r.job.full,
		encrypted: true,
		body:      encrypted,
	})
	if err != nil {
		return err
	}
	return r.job.session.sendAux(r.ctx, frame)
}

func (r *richFetchRun) beginPeerPort() error {
	sdkID, err := randomUint32()
	if err != nil {
		return err
	}
	sdkID &= 0x7fffffff
	if sdkID == 0 {
		sdkID = 1
	}
	transKey, err := randomBytes(32)
	if err != nil {
		return err
	}
	r.sdkID = sdkID
	r.transKey = transKey
	if err := r.sendPeerPortRequest(); err != nil {
		return err
	}
	now := time.Now()
	r.retryAt = make([]time.Time, 0, len(richPeerPortRetryDelays))
	for _, delay := range richPeerPortRetryDelays {
		r.retryAt = append(r.retryAt, now.Add(delay))
	}
	r.retried = 0
	r.phase = richStatePeerPortWait
	r.deadline = now.Add(richPeerPortTimeout)
	return nil
}

func (r *richFetchRun) sendPeerPortRequest() error {
	body := encodePeerPortRequest(uint64(r.sdkID), r.job.full, r.transKey)
	control, err := encodeChannelControl(2, body)
	if err != nil {
		return err
	}
	encrypted, err := aesGCMSeal(r.channelKey, control)
	if err != nil {
		return err
	}
	slot := r.peerLocal
	if slot == 0 {
		slot = r.job.local
	}
	frame, err := encodeSDKDataFrame(slot, encrypted)
	if err != nil {
		return err
	}
	return r.job.session.sendAux(r.ctx, frame)
}

func (r *richFetchRun) openMedia(port uint16) error {
	network := "udp4"
	if r.job.peerIP != nil && r.job.peerIP.To4() == nil {
		network = "udp6"
	}
	var localAddr *net.UDPAddr
	if r.job.localIP != nil {
		localAddr = &net.UDPAddr{IP: r.job.localIP, Port: 0}
	}
	sock, err := net.ListenUDP(network, localAddr)
	if err != nil {
		return fmt.Errorf("bind clipboard SDK media socket: %w", err)
	}
	r.mediaSock = sock
	r.peerMediaAddr = &net.UDPAddr{IP: r.job.peerIP, Port: int(port)}
	r.mediaIn = make(chan []byte, 32)
	go r.readMedia(sock, r.job.peerIP)
	kcp := newKCPLink()
	r.kcp = kcp
	if err := kcp.send(encodeMediaAssociation(r.mediaSdkID)); err != nil {
		return err
	}
	if err := r.pumpKCP(true); err != nil {
		return err
	}
	r.job.client.logf("lyra: clipboard SDK media socket opened for %s (%s -> %s, sdk=%08x)",
		r.job.session.id, sock.LocalAddr(), r.peerMediaAddr, r.mediaSdkID)
	return nil
}

func (r *richFetchRun) readMedia(sock *net.UDPConn, peerIP net.IP) {
	buffer := make([]byte, 65535)
	var peer *net.UDPAddr
	for {
		n, source, err := sock.ReadFromUDP(buffer)
		if err != nil {
			return
		}
		if peerIP != nil && (source.IP == nil || !source.IP.Equal(peerIP)) {
			continue
		}
		if peer == nil {
			copyAddr := *source
			peer = &copyAddr
		} else if source.Port != peer.Port || !source.IP.Equal(peer.IP) {
			continue
		}
		data := make([]byte, n)
		copy(data, buffer[:n])
		select {
		case r.mediaIn <- data:
		case <-r.ctx.Done():
			return
		}
	}
}

func (r *richFetchRun) closeMedia() {
	if r.mediaSock != nil {
		_ = r.mediaSock.Close()
		r.mediaSock = nil
	}
	r.kcp = nil
}

func (r *richFetchRun) pumpKCP(update bool) error {
	if r.kcp == nil {
		return nil
	}
	if update {
		r.kcp.update()
	}
	for _, packet := range r.kcp.takeOutput() {
		if r.mediaSock == nil || r.peerMediaAddr == nil {
			continue
		}
		if _, err := r.mediaSock.WriteToUDP(packet, r.peerMediaAddr); err != nil {
			return fmt.Errorf("send clipboard SDK media datagram: %w", err)
		}
	}
	for _, message := range r.kcp.receive() {
		if err := r.handleMediaMessage(message); err != nil {
			return err
		}
	}
	return nil
}

func (r *richFetchRun) handleMediaDatagram(packet []byte) error {
	if r.kcp == nil {
		return nil
	}
	r.kcp.input(packet)
	return r.pumpKCP(false)
}

func (r *richFetchRun) handleMediaMessage(raw []byte) error {
	clear := raw
	isClear := len(raw) >= 4 && raw[0] == mediaMagic[0] && raw[1] == mediaMagic[1] && raw[2] == mediaMagic[2] && raw[3] == mediaMagic[3]
	if !isClear {
		fragment, ok, err := parseMediaFragment(raw)
		if err != nil || !ok {
			return nil
		}
		piece, err := aesGCMOpen(r.transKey, fragment.ciphertext)
		if err != nil {
			return errors.New("clipboard SDK media payload authentication failed")
		}
		if r.fragments == nil || fragment.index == 0 {
			r.fragments = make(map[uint16][]byte)
		}
		r.fragments[fragment.index] = piece
		r.fragmentCount = fragment.count
		if len(r.fragments) != int(fragment.count) {
			return nil
		}
		out := make([]byte, 0)
		for index := 0; index < int(fragment.count); index++ {
			part, ok := r.fragments[uint16(index)]
			if !ok {
				return errors.New("clipboard SDK media missing fragment")
			}
			out = append(out, part...)
		}
		r.fragments = nil
		clear = out
	}
	packet, err := decodeMediaPacket(clear)
	if err != nil {
		return nil
	}
	switch packet.kind {
	case 0, 4:
		if packet.id() != r.mediaSdkID {
			return fmt.Errorf("clipboard SDK media id mismatch: got %#x want %#x", packet.id(), r.mediaSdkID)
		}
		if !r.mediaReady {
			r.mediaReady = true
			r.job.client.logf("lyra: clipboard SDK media channel ready for %s", r.job.session.id)
			return r.beginTextRequests()
		}
	case 1:
		if !r.mediaReady {
			return nil
		}
		data, ok := packet.value(0)
		if !ok {
			return nil
		}
		envelope, err := decodeClipboardEnvelope(data)
		if err != nil {
			return nil
		}
		if envelope.kind != clipboardKindTextResponse || envelope.textResponse == nil {
			return nil
		}
		return r.handleTextResponse(*envelope.textResponse)
	case 2, 3:
		// SDK FILE frames are intentionally ignored for the text pull path.
	}
	return nil
}

func (r *richFetchRun) beginTextRequests() error {
	r.queries = r.job.ad.textQueries()
	if len(r.queries) == 0 {
		r.phase = richStateDone
		return nil
	}
	r.queryIndex = 0
	return r.sendNextTextQuery()
}

func (r *richFetchRun) sendNextTextQuery() error {
	if r.queryIndex >= len(r.queries) {
		r.phase = richStateDone
		if r.haveText && r.fetchedText != "" {
			r.job.client.logf("lyra: clipboard fetched text from %s (seq=%d, %d bytes)",
				r.job.session.id, r.job.ad.sequence, len(r.fetchedText))
			r.job.session.deliverText(r.fetchedText)
		} else {
			r.job.client.logf("lyra: clipboard response from %s had no text (seq=%d)", r.job.session.id, r.job.ad.sequence)
		}
		return nil
	}
	query := r.queries[r.queryIndex]
	request := encodeClipboardTextRequest(uint32(r.job.ad.sequence), uint64(query.item), uint32(query.code))
	packet, err := mediaEncrypt(r.transKey, encodeMediaApplicationData(request))
	if err != nil {
		return err
	}
	if r.kcp == nil {
		return errors.New("clipboard SDK media channel closed")
	}
	if err := r.kcp.send(packet); err != nil {
		return err
	}
	r.job.client.logf("lyra: clipboard requesting seq=%d item=%d code=%d from %s",
		r.job.ad.sequence, query.item, query.code, r.job.session.id)
	r.pending = &query
	r.phase = richStateTextWait
	r.setDeadline(richTextTimeout)
	return r.pumpKCP(true)
}

func (r *richFetchRun) handleTextResponse(response clipboardTextResponse) error {
	if r.pending == nil {
		return nil
	}
	pending := *r.pending
	if uint32(response.sequence) != uint32(r.job.ad.sequence) || response.item != uint64(pending.item) {
		return nil
	}
	if response.code != 0 && response.code != uint32(pending.code) {
		// Some phones omit or mirror the code; only reject an explicit mismatch
		// when it cannot belong to this request.
	}
	switch pending.code {
	case clipboardMimeText:
		if response.status > 1 {
			return fmt.Errorf("phone rejected clipboard text request (status %d)", response.status)
		}
		if response.status == 0 {
			if !utf8.ValidString(response.text) {
				return errors.New("phone returned non-UTF-8 clipboard text")
			}
			r.fetchedText = response.text
			r.haveText = response.text != ""
		} else {
			r.haveText = false
		}
	case clipboardMimeHTML:
		if response.status > 1 && !r.haveText {
			return fmt.Errorf("phone rejected clipboard HTML request (status %d)", response.status)
		}
	}
	r.pending = nil
	r.queryIndex++
	return r.sendNextTextQuery()
}

func (r *richFetchRun) tick() error {
	if r.kcp != nil {
		if err := r.pumpKCP(true); err != nil {
			return err
		}
	}
	if r.phase == richStateDone {
		return nil
	}
	now := time.Now()
	if r.phase == richStatePeerPortWait {
		for r.retried < len(r.retryAt) && !now.Before(r.retryAt[r.retried]) {
			r.retried++
			r.job.client.logf("lyra: clipboard SDK port request retry %d for %s", r.retried, r.job.session.id)
			if err := r.sendPeerPortRequest(); err != nil {
				return err
			}
		}
	}
	if !r.deadline.IsZero() && now.After(r.deadline) {
		return fmt.Errorf("clipboard fetch timed out while waiting for %s", r.phase)
	}
	return nil
}
