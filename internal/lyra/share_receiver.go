package lyra

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// Inbound native Mi Share (phone -> computer). The phone opens a
// miLyraShareTransfer logical channel on the main connection and proves its
// identity over the live session key; once the PeerPortRequest is verified
// against that authenticated commitment, file bytes flow over a separate TCP
// listener with the SDK event channel on KCP over UDP. Mirrors
// vendor/mi-clip/src/file_channel.rs (FileReceiver) and handshake.rs.

const (
	shareServerID         uint32 = 1
	shareReceiveTick             = 5 * time.Millisecond
	shareInboundPhSync           = "sync"
	shareInboundPhPort           = "port"
	shareInboundPhReceive        = "receiving"
	shareInboundPhDone           = "done"
)

var (
	// Tunables; tests may shorten them.
	shareInboundPhaseTimeout   = 16 * time.Second
	shareReceiverIdleTimeout   = 60 * time.Second
	shareCompletionAckWait     = 150 * time.Millisecond
	shareCompletionMaxWait     = 10 * time.Second
	shareReceiverEnginePoll    = 10 * time.Millisecond
	errShareEngineDone         = errors.New("lyra: share receiver done")
	errShareUnexpectedFrameEnd = errors.New("lyra: file connection ended before all files were saved")
)

type savedShareFile struct {
	name string
	path string
	size uint64
}

// inboundShareTask drives one phone-initiated transfer.
type inboundShareTask struct {
	client     *Client
	session    *session
	creds      *credentials
	uid        string
	sessionKey []byte
	peerCert   *x509.Certificate
	peerType   uint64
	local      uint8
	full       uint32
	peerID     uint8
	service    string
	receiveDir string
	generation uint64

	in           chan shareMainFrame
	ctx          context.Context
	cancel       context.CancelFunc
	done         chan struct{}
	activityNano atomic.Int64

	binding  *shareFilePortBinding
	phase    string
	deadline time.Time

	engine     *shareReceiverEngine
	engineCh   chan receiverResult
	startedEng bool

	mu       sync.Mutex
	closed   bool
	saved    []savedShareFile
	received uint64
}

func newInboundShareTask(s *session, h *handshake, local uint8, incoming *fileIncoming, sessionKey []byte) *inboundShareTask {
	ctx, cancel := context.WithCancel(context.Background())
	peerType := h.peerType
	if peerType == 0 {
		peerType = peerKindPhone
	}
	return &inboundShareTask{
		client:     s.client,
		session:    s,
		creds:      s.creds,
		uid:        s.creds.uid,
		sessionKey: sessionKey,
		peerCert:   h.peerCert,
		peerType:   peerType,
		local:      local,
		full:       incoming.nonce,
		peerID:     incoming.peerID,
		service:    incoming.service,
		receiveDir: s.client.receiveDirectory(),
		generation: s.currentGeneration(),
		in:         make(chan shareMainFrame, 16),
		ctx:        ctx,
		cancel:     cancel,
		done:       make(chan struct{}),
		phase:      shareInboundPhSync,
	}
}

func (t *inboundShareTask) fullID() uint32 { return t.full }
func (t *inboundShareTask) localID() uint8 { return t.local }

func (t *inboundShareTask) markActivity(now time.Time) {
	if now.IsZero() {
		now = time.Now()
	}
	t.activityNano.Store(now.UnixNano())
}

func (t *inboundShareTask) activity() time.Time {
	ns := t.activityNano.Load()
	if ns == 0 {
		return time.Time{}
	}
	return time.Unix(0, ns)
}

func (t *inboundShareTask) deliver(frame shareMainFrame) {
	t.markActivity(time.Now())
	select {
	case t.in <- frame:
	default:
		t.client.logf("lyra: share frame queue full for %s; frame dropped", t.session.id)
	}
}

func (t *inboundShareTask) stop() {
	t.cancel()
	if engine := t.engineSnapshot(); engine != nil {
		engine.stop()
	}
}

func (t *inboundShareTask) engineSnapshot() *shareReceiverEngine {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.engine
}

func (t *inboundShareTask) run() {
	err := t.execute()
	t.mu.Lock()
	saved := append([]savedShareFile(nil), t.saved...)
	received := t.received
	t.closed = true
	t.mu.Unlock()
	t.session.clearShare(t)
	if err != nil {
		if errors.Is(err, errShareCancelled) || t.ctx.Err() != nil {
			t.client.logf("lyra: share receive from %s cancelled", t.session.id)
			t.client.emitShare(ShareEvent{TargetID: t.session.id, Direction: "in", Phase: ShareCancelled, Err: err, Transferred: received})
		} else {
			t.client.logf("lyra: share receive from %s failed: %v", t.session.id, err)
			t.client.emitShare(ShareEvent{TargetID: t.session.id, Direction: "in", Phase: ShareFailed, Err: err, Transferred: received})
		}
	} else {
		paths := make([]string, 0, len(saved))
		for _, f := range saved {
			paths = append(paths, f.path)
		}
		t.client.logf("lyra: received %d file(s) from %s into %s", len(paths), t.session.id, t.receiveDir)
		t.client.emitShare(ShareEvent{
			TargetID:    t.session.id,
			Direction:   "in",
			Phase:       ShareCompleted,
			Files:       paths,
			FileCount:   len(paths),
			Transferred: received,
			Total:       received,
		})
	}
	t.cancel()
	t.client.releaseShare()
	close(t.done)
}

func (t *inboundShareTask) execute() error {
	t.markActivity(time.Now())
	t.client.debugf("lyra: share[in]: start session=%s local=%d full=%08x peerID=%d service=%q receiveDir=%q localIP=%v peerIP=%v timeouts(phase=%s idle=%s)",
		t.session.id, t.local, t.full, t.peerID, t.service, t.receiveDir, t.session.localIP(), t.session.peerIP(), shareInboundPhaseTimeout, shareReceiverIdleTimeout)
	inner, err := encodeShareSyncReply(t.sessionKey, t.creds, t.uid, t.service)
	if err != nil {
		return err
	}
	frame, err := encodeLogicalFrame(logicalEnvelope{
		local:  t.local,
		remote: t.peerID,
		full:   t.full,
		body:   inner,
	})
	if err != nil {
		return err
	}
	if err := t.session.sendAux(t.ctx, frame); err != nil {
		return err
	}
	t.client.logf("lyra: share: verified phone request for %s; sent channel credential (local=%d full=%08x)",
		t.session.id, t.local, t.full)
	t.client.emitShare(ShareEvent{TargetID: t.session.id, Direction: "in", Phase: ShareRequested})
	t.phase = shareInboundPhSync
	t.deadline = time.Now().Add(shareInboundPhaseTimeout)

	ticker := time.NewTicker(shareReceiveTick)
	defer ticker.Stop()
	for {
		select {
		case <-t.ctx.Done():
			return errShareCancelled
		case frame := <-t.in:
			if err := t.handleMain(frame); err != nil {
				return err
			}
		case res := <-t.engineCh:
			return t.finishEngine(res)
		case <-ticker.C:
			if t.engineCh != nil {
				select {
				case res := <-t.engineCh:
					return t.finishEngine(res)
				default:
				}
			}
			if !t.deadline.IsZero() && time.Now().After(t.deadline) {
				return fmt.Errorf("lyra: share request timed out while waiting for %s", t.phase)
			}
		}
	}
}

func (t *inboundShareTask) finishEngine(res receiverResult) error {
	if res.err != nil {
		return res.err
	}
	t.mu.Lock()
	t.saved = res.files
	t.received = res.total
	t.mu.Unlock()
	return nil
}

func (t *inboundShareTask) handleMain(frame shareMainFrame) error {
	now := time.Now()
	t.markActivity(now)
	t.client.debugf("lyra: share[in]: main frame kind=0x%02x body=%d phase=%s", frame.kind, len(frame.body), t.phase)
	switch frame.kind {
	case 0x11:
		env, err := decodeLogicalEnvelope(frame.body)
		if err != nil || env.full != t.full {
			return nil
		}
		clear := env.body
		if env.encrypted {
			decrypted, err := aesGCMOpen(t.sessionKey, env.body)
			if err != nil {
				return errors.New("lyra: share logical frame authentication failed")
			}
			clear = decrypted
		}
		innerKind, _ := integerField(clear, 1)
		t.client.debugf("lyra: share[in]: logical inner kind=%d len=%d encrypted=%v phase=%s", innerKind, len(clear), env.encrypted, t.phase)
		switch innerKind {
		case logicalKindSync:
			// Duplicate of the initiating Sync; the credential reply was sent.
		case logicalKindServiceRequest:
			if t.phase != shareInboundPhSync {
				return nil
			}
			requestBytes, ok := bytesField(clear, 2)
			if !ok {
				return errors.New("lyra: share service request missing body")
			}
			request, err := decodeServiceRequest(requestBytes)
			if err != nil {
				return err
			}
			if request.service != t.service {
				return fmt.Errorf("lyra: unexpected file-channel service %q", request.service)
			}
			binding, err := parseShareFilePortBinding(request.userData)
			if err != nil {
				return err
			}
			t.binding = &binding
			response := wrapLogicalInner(logicalKindServiceResponse, 3, appendIntegerField(nil, 3, 1))
			encrypted, err := aesGCMSeal(t.sessionKey, response)
			if err != nil {
				return err
			}
			reply, err := encodeLogicalFrame(logicalEnvelope{
				local:     t.local,
				remote:    t.peerID,
				full:      t.full,
				encrypted: true,
				body:      encrypted,
			})
			if err != nil {
				return err
			}
			if err := t.session.sendAux(t.ctx, reply); err != nil {
				return err
			}
			t.phase = shareInboundPhPort
			t.deadline = now.Add(shareInboundPhaseTimeout)
			t.client.logf("lyra: share: accepted logical request from %s; waiting for SDK port", t.session.id)
		case logicalKindClose:
			if engine := t.engineSnapshot(); engine != nil {
				if engine.isCompleted() {
					t.client.debugf("lyra: share[in]: phone closed channel after completion; phase=%s", t.phase)
					return nil
				}
				t.client.logf("lyra: share[in]: phone closed channel before completion; phase=%s engineProgress=%d local=%v peer=%v", t.phase, engine.progressValue(), t.session.localIP(), t.session.peerIP())
				return errors.New("lyra: phone closed the share channel before all files were saved")
			}
			t.client.debugf("lyra: share[in]: phone closed channel without engine; phase=%s", t.phase)
			t.phase = shareInboundPhDone
			return errors.New("lyra: phone closed the share channel")
		case logicalKindAck:
			// Phone acknowledged a logical frame.
		}
		return nil
	case 0x29:
		if len(frame.body) < 2 || frame.body[0] != t.local {
			return nil
		}
		if t.phase != shareInboundPhPort || t.binding == nil {
			if t.phase == shareInboundPhReceive {
				return nil
			}
			return errors.New("lyra: bulk control arrived before authenticated file request")
		}
		t.client.debugf("lyra: share[in]: bulk control frame body=%d phase=%s", len(frame.body), t.phase)
		clear, err := decodeShareControlPayload(frame.body, t.sessionKey)
		if err != nil {
			t.client.logf("lyra: share[in]: bulk control decrypt failed: %v", err)
			return nil
		}
		control, err := decodeChannelControl(clear)
		if err != nil {
			t.client.logf("lyra: share[in]: bulk control decode failed: %v", err)
			return nil
		}
		t.client.debugf("lyra: share[in]: bulk control kind=%d body=%d", control.kind, len(control.body))
		if control.kind != 2 {
			return nil
		}
		request, err := decodeSharePortRequest(control.body)
		if err != nil {
			t.client.logf("lyra: share[in]: port request decode failed: %v", err)
			return err
		}
		if err := t.binding.verify(request); err != nil {
			t.client.logf("lyra: share[in]: port request verification failed: %v", err)
			return err
		}
		t.client.debugf("lyra: share[in]: verified port request clientID=%d localIP=%v peerIP=%v", request.clientID, t.session.localIP(), t.session.peerIP())
		engine, err := newShareReceiverEngine(t.session.localIP(), t.session.peerIP(), t.receiveDir, request.transferKey, t)
		if err != nil {
			t.client.logf("lyra: share[in]: create receiver engine failed: %v", err)
			return err
		}
		t.client.debugf("lyra: share[in]: receiver engine bound port tcp=%d udp=%d local=%v peer=%v", engine.port, engine.port, t.session.localIP(), t.session.peerIP())
		response, err := encodeSharePortResponse(request.clientID, shareServerID, engine.port)
		if err != nil {
			engine.stop()
			return err
		}
		// 0x29 data control frames are addressed to the peer's logical
		// channel id, matching the outgoing share path and the reference
		// mi-clip implementation. Using t.local here only works while both
		// sides happen to allocate the same id; after a reconnect the local
		// counter continues while the phone restarts at 2, so the phone
		// silently ignores the port response.
		payload := append([]byte{t.peerID, 0}, response...)
		reply, err := encodeFrame(0x29, payload)
		if err != nil {
			engine.stop()
			return err
		}
		if err := t.session.sendAux(t.ctx, reply); err != nil {
			engine.stop()
			return err
		}
		t.mu.Lock()
		t.engine = engine
		t.engineCh = engine.result
		t.mu.Unlock()
		t.phase = shareInboundPhReceive
		t.deadline = time.Time{}
		t.client.logf("lyra: share: port response sent for %s (local=%v tcp=%d udp=%d); waiting for phone data", t.session.id, t.session.localIP(), engine.port, engine.port)
		go engine.serve()
	}
	return nil
}

// --- receiver engine -------------------------------------------------------

type shareDatagram struct {
	data []byte
	addr *net.UDPAddr
}

type receiverResult struct {
	files []savedShareFile
	total uint64
	err   error
}

type engineStream struct {
	id       uint32
	index    int
	receiver *shareStreamReceiver
}

type shareReceiverEngine struct {
	client      *Client
	targetID    string
	receiveDir  string
	transferKey [32]byte
	peerIP      net.IP

	ctx    context.Context
	cancel context.CancelFunc
	result chan receiverResult

	tcpListener *net.TCPListener
	udpConn     *net.UDPConn
	port        uint16

	udpIn     chan shareDatagram
	tcpConnCh chan net.Conn
	tcpIn     chan []byte
	tcpEOF    chan struct{}
	tcpErr    chan error

	peerAddr     *net.UDPAddr
	kcp          *kcpLink
	started      time.Time
	lastActivity time.Time
	dataKey      []byte
	negotiated   bool

	manifest       *shareManifest
	expected       []shareFileInfo
	saved          []bool
	savedPaths     []string
	completion     []byte
	completionSent bool
	completionAt   time.Time
	ackTime        time.Time
	totalExpected  uint64
	assembler      bytesAssembler
	receivers      []*engineStream
	tcpBuf         []byte
	tcpConn        net.Conn

	mu        sync.Mutex
	completed bool
	closed    bool
	progress  uint64
	owner     *inboundShareTask
}

func newShareReceiverEngine(localIP, peerIP net.IP, receiveDir string, transferKey [32]byte, owner *inboundShareTask) (*shareReceiverEngine, error) {
	if localIP == nil || localIP.IsUnspecified() {
		return nil, errors.New("lyra: bulk listener requires a specific local interface")
	}
	network := "tcp4"
	udpNetwork := "udp4"
	if localIP.To4() == nil {
		network = "tcp6"
		udpNetwork = "udp6"
	}
	// The TCP and UDP sockets must share a port. Asking the OS for a TCP
	// ephemeral port can land inside a UDP port exclusion range (for example
	// the dynamic ranges Hyper-V/WinNAT reserve on Windows), in which case the
	// UDP bind fails with access denied. Retry with another TCP ephemeral port.
	var (
		listener *net.TCPListener
		udpConn  *net.UDPConn
		port     int
	)
	for attempt := 0; attempt < 32; attempt++ {
		var err error
		listener, err = net.ListenTCP(network, &net.TCPAddr{IP: localIP, Port: 0})
		if err != nil {
			return nil, fmt.Errorf("lyra: bind share data listener: %w", err)
		}
		port = listener.Addr().(*net.TCPAddr).Port
		udpConn, err = net.ListenUDP(udpNetwork, &net.UDPAddr{IP: localIP, Port: port})
		if err == nil {
			break
		}
		_ = listener.Close()
		listener = nil
		udpConn = nil
		if attempt == 31 {
			return nil, fmt.Errorf("lyra: bind share event socket: %w", err)
		}
	}
	if listener == nil || udpConn == nil {
		return nil, errors.New("lyra: bind share event socket: no port available")
	}
	targetID := ""
	client := (*Client)(nil)
	if owner != nil {
		targetID = owner.session.id
		client = owner.client
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &shareReceiverEngine{
		client:      client,
		targetID:    targetID,
		receiveDir:  receiveDir,
		transferKey: transferKey,
		peerIP:      peerIP,
		ctx:         ctx,
		cancel:      cancel,
		result:      make(chan receiverResult, 1),
		tcpListener: listener,
		udpConn:     udpConn,
		port:        uint16(port),
		udpIn:       make(chan shareDatagram, 64),
		tcpConnCh:   make(chan net.Conn, 1),
		tcpIn:       make(chan []byte, 32),
		tcpEOF:      make(chan struct{}, 1),
		tcpErr:      make(chan error, 1),
		owner:       owner,
	}, nil
}

func (e *shareReceiverEngine) stop() {
	e.cancel()
	if e.udpConn != nil {
		_ = e.udpConn.Close()
	}
	if e.tcpListener != nil {
		_ = e.tcpListener.Close()
	}
	if e.tcpConn != nil {
		_ = e.tcpConn.Close()
	}
}

func (e *shareReceiverEngine) isCompleted() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.completed
}

func (e *shareReceiverEngine) progressValue() uint64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.progress
}

func (e *shareReceiverEngine) logf(format string, args ...any) {
	if e.client != nil {
		e.client.logf(format, args...)
	}
}

func (e *shareReceiverEngine) debugf(format string, args ...any) {
	if e.client != nil {
		e.client.debugf(format, args...)
	}
}

func (e *shareReceiverEngine) serve() {
	started := time.Now()
	e.logf("lyra: share[in]: engine listening local=%s peer=%v tcp=%d udp=%d receiveDir=%q", e.tcpListener.Addr(), e.peerIP, e.port, e.port, e.receiveDir)
	res := receiverResult{}
	runErr := e.runLoop(started)
	e.debugf("lyra: share[in]: engine serve stopped err=%v saved=%d/%d progress=%d", runErr, len(e.saved), len(e.expected), e.progressValue())
	if errors.Is(runErr, errShareEngineDone) {
		runErr = nil
	}
	e.stop()
	for _, entry := range e.receivers {
		if entry.index < len(e.saved) && !e.saved[entry.index] {
			entry.receiver.abort()
		}
	}
	if runErr != nil {
		res.err = runErr
	} else {
		for index, ok := range e.saved {
			if ok {
				res.files = append(res.files, savedShareFile{name: e.expected[index].name, path: e.savedPaths[index], size: e.expected[index].size})
				res.total += e.expected[index].size
			}
		}
	}
	e.mu.Lock()
	e.closed = true
	e.mu.Unlock()
	e.result <- res
}

func (e *shareReceiverEngine) runLoop(started time.Time) error {
	e.started = started
	e.lastActivity = started
	go e.readUDP()
	go e.acceptTCP()
	ticker := time.NewTicker(shareReceiverEnginePoll)
	defer ticker.Stop()
	for {
		select {
		case <-e.ctx.Done():
			return errShareCancelled
		case datagram := <-e.udpIn:
			if err := e.handleDatagram(datagram); err != nil {
				return err
			}
		case conn := <-e.tcpConnCh:
			if e.tcpConn != nil {
				e.debugf("lyra: share[in]: extra TCP connection rejected (%s)", conn.RemoteAddr())
				_ = conn.Close()
				continue
			}
			e.tcpConn = conn
			e.lastActivity = time.Now()
			if e.owner != nil {
				e.owner.markActivity(e.lastActivity)
			}
			e.logf("lyra: share: phone TCP data socket connected (%s)", conn.RemoteAddr())
			go e.readTCP(conn)
		case chunk := <-e.tcpIn:
			e.lastActivity = time.Now()
			if e.owner != nil {
				e.owner.markActivity(e.lastActivity)
			}
			e.debugf("lyra: share[in]: TCP read %d bytes (pending=%d)", len(chunk), len(e.tcpBuf))
			e.tcpBuf = append(e.tcpBuf, chunk...)
			if err := e.processTCP(); err != nil {
				e.logf("lyra: share[in]: processTCP failed: %v", err)
				return err
			}
		case <-e.tcpEOF:
			e.debugf("lyra: share[in]: TCP EOF completed=%v saved=%d/%d buffered=%d", e.isCompleted(), len(e.saved), len(e.expected), len(e.tcpBuf))
			if e.isCompleted() {
				return errShareEngineDone
			}
			return errShareUnexpectedFrameEnd
		case err := <-e.tcpErr:
			e.logf("lyra: share[in]: TCP read error: %v", err)
			return err
		case now := <-ticker.C:
			if err := e.tick(now); err != nil {
				if errors.Is(err, errShareEngineDone) {
					return err
				}
				return err
			}
		}
	}
}

func (e *shareReceiverEngine) readUDP() {
	buffer := make([]byte, 65535)
	var pinned *net.UDPAddr
	rejected := 0
	for {
		n, source, err := e.udpConn.ReadFromUDP(buffer)
		if err != nil {
			if e.ctx.Err() == nil {
				e.debugf("lyra: share[in]: UDP read error: %v", err)
			}
			return
		}
		if e.peerIP != nil && (source.IP == nil || !source.IP.Equal(e.peerIP)) {
			if rejected < 3 {
				rejected++
				e.logf("lyra: share[in]: UDP datagram from unexpected %s (want %v)", source, e.peerIP)
			}
			continue
		}
		if pinned == nil {
			copyAddr := *source
			pinned = &copyAddr
			e.debugf("lyra: share[in]: UDP peer pinned to %s", source)
		} else if source.Port != pinned.Port || !source.IP.Equal(pinned.IP) {
			if rejected < 3 {
				rejected++
				e.debugf("lyra: share[in]: UDP datagram from unexpected %s (pinned %s)", source, pinned)
			}
			continue
		}
		data := make([]byte, n)
		copy(data, buffer[:n])
		select {
		case e.udpIn <- shareDatagram{data: data, addr: source}:
		case <-e.ctx.Done():
			return
		}
	}
}

func (e *shareReceiverEngine) acceptTCP() {
	delivered := false
	for {
		conn, err := e.tcpListener.Accept()
		if err != nil {
			if e.ctx.Err() == nil {
				e.debugf("lyra: share[in]: TCP accept error: %v", err)
			}
			return
		}
		e.logf("lyra: share[in]: TCP connection from %s (local=%s)", conn.RemoteAddr(), conn.LocalAddr())
		remote, ok := conn.RemoteAddr().(*net.TCPAddr)
		if !ok || (e.peerIP != nil && (remote.IP == nil || !remote.IP.Equal(e.peerIP))) || delivered {
			e.logf("lyra: share[in]: TCP connection rejected ok=%v remote=%v peerIP=%v delivered=%v", ok, remote, e.peerIP, delivered)
			_ = conn.Close()
			continue
		}
		select {
		case e.tcpConnCh <- conn:
			delivered = true
		case <-e.ctx.Done():
			_ = conn.Close()
			return
		}
	}
}

func (e *shareReceiverEngine) readTCP(conn net.Conn) {
	buffer := make([]byte, 65536)
	for {
		n, err := conn.Read(buffer)
		if n > 0 {
			data := make([]byte, n)
			copy(data, buffer[:n])
			select {
			case e.tcpIn <- data:
			case <-e.ctx.Done():
				return
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				select {
				case e.tcpEOF <- struct{}{}:
				default:
				}
			} else {
				select {
				case e.tcpErr <- err:
				default:
				}
			}
			return
		}
	}
}

func (e *shareReceiverEngine) handleDatagram(datagram shareDatagram) error {
	if err := validateBulkDatagram(datagram.data); err != nil {
		e.debugf("lyra: share[in]: invalid UDP datagram from %s len=%d: %v", datagram.addr, len(datagram.data), err)
		return err
	}
	now := time.Now()
	if e.kcp == nil {
		e.debugf("lyra: share[in]: first valid UDP datagram len=%d from %s", len(datagram.data), datagram.addr)
		pinned := *datagram.addr
		e.peerAddr = &pinned
		e.kcp = newShareKCPLink()
		e.logf("lyra: share: reliable UDP peer connected for %s (%s)", e.targetID, datagram.addr)
	}
	e.lastActivity = now
	if e.owner != nil {
		e.owner.markActivity(now)
	}
	e.kcp.input(datagram.data)
	return e.pumpKCP()
}

func (e *shareReceiverEngine) pumpKCP() error {
	for iteration := 0; iteration < 8; iteration++ {
		if e.kcp == nil {
			return nil
		}
		e.kcp.update()
		for _, packet := range e.kcp.takeOutput() {
			if e.peerAddr == nil {
				continue
			}
			if _, err := e.udpConn.WriteToUDP(packet, e.peerAddr); err != nil {
				return fmt.Errorf("lyra: send share event datagram: %w", err)
			}
		}
		messages := e.kcp.receive()
		if len(messages) == 0 {
			return nil
		}
		for _, message := range messages {
			if len(message) > shareMaxPacket {
				return errors.New("lyra: oversized share event")
			}
			if err := e.handleMessage(message); err != nil {
				return err
			}
		}
	}
	return nil
}

func (e *shareReceiverEngine) sendSealed(plaintext []byte) error {
	if e.kcp == nil {
		return errors.New("lyra: share event transport closed")
	}
	sealed, err := bulkSeal(e.transferKey[:], plaintext)
	if err != nil {
		return err
	}
	return e.kcp.send(sealed)
}

func (e *shareReceiverEngine) handleMessage(message []byte) error {
	if plaintext, err := bulkOpen(e.transferKey[:], message); err == nil {
		e.lastActivity = time.Now()
		branch, err := tlvFrame(plaintext)
		if err != nil {
			e.debugf("lyra: share[in]: sealed message TLV error: %v", err)
			return nil
		}
		e.debugf("lyra: share[in]: sealed message kind=0x%x tag=%d len=%d", branch.kind, branch.tag, len(branch.value))
		if branch.kind == 0x100 && branch.tag == 1 {
			fields, err := parseTLVNodes(branch.value)
			if err != nil {
				return nil
			}
			for _, field := range fields {
				if field.kind == 5 && field.tag == 0 {
					return e.handleExpressData(field.value)
				}
			}
		}
		return nil
	}
	if reply, err := negotiationReply(message, shareServerID); err == nil && reply != nil {
		e.lastActivity = time.Now()
		if info, ferr := tlvFrame(message); ferr == nil {
			if fields, ferr := parseTLVNodes(info.value); ferr == nil {
				if maximum, ferr := tlvUniqueNode(fields, 2, 3); ferr == nil && len(maximum) == 4 {
					e.logf("lyra: share: phone SDK packet limit %d", binary.BigEndian.Uint32(maximum))
				}
			}
		}
		// The server-info framing reply is plaintext; only the socket offer is
		// sealed with the transfer key, as in file_channel.rs.
		if err := e.kcp.send(reply); err != nil {
			return err
		}
		challenge := make([]byte, 16)
		if _, err := rand.Read(challenge); err != nil {
			return err
		}
		e.dataKey = challenge
		offer, err := dataSocketOffer(e.port, challenge)
		if err != nil {
			return err
		}
		if err := e.sendSealed(offer); err != nil {
			return err
		}
		e.negotiated = true
		e.logf("lyra: share: event framing negotiated for %s; encrypted TCP socket offer sent (port=%d)", e.targetID, e.port)
		return nil
	}
	if _, err := tlvFrame(message); err != nil {
		e.debugf("lyra: share[in]: unsealed message is not a valid TLV (len=%d): %v", len(message), err)
		return errShareUnexpectedFrameEnd
	}
	e.debugf("lyra: share[in]: unsealed message neither negotiation reply nor sealed data (len=%d)", len(message))
	return errShareUnexpectedFrameEnd
}

func (e *shareReceiverEngine) handleExpressData(data []byte) error {
	if complete, done, err := e.assembler.push(data); err != nil {
		return err
	} else if done {
		if e.manifest == nil {
			manifest, err := decodeShareRequest(complete, maxShareFileSize)
			if err != nil {
				return err
			}
			e.manifest = &manifest
			e.expected = manifest.files
			e.saved = make([]bool, len(manifest.files))
			e.savedPaths = make([]string, len(manifest.files))
			e.completion = encodeShareCompletion(manifest)
			var total uint64
			names := make([]string, 0, len(manifest.files))
			for _, file := range manifest.files {
				total += file.size
				names = append(names, file.name)
			}
			e.totalExpected = total
			accept := encodeShareAccept(manifest)
			message, err := byteMessage(0, accept)
			if err != nil {
				return err
			}
			if err := e.sendSealed(message); err != nil {
				return err
			}
			e.logf("lyra: share: validated manifest from %s (%d files, %d bytes); acceptance sent", e.targetID, len(names), total)
			e.emitOffer(names, total)
		} else {
			e.lastActivity = time.Now()
		}
	}
	if offer, ok, err := parseStreamOffer(data); err != nil {
		e.debugf("lyra: share[in]: stream offer parse failed: %v", err)
		return err
	} else if ok {
		e.debugf("lyra: share[in]: stream offer id=%d name=%q len=%d hasLength=%v", offer.id, offer.name, offer.length, offer.hasLength)
		return e.handleStreamOffer(offer)
	}
	return nil
}

func (e *shareReceiverEngine) handleStreamOffer(offer streamOffer) error {
	if e.manifest == nil {
		return errors.New("lyra: stream offer before manifest")
	}
	index := -1
	for i, expected := range e.expected {
		if expected.name == offer.name && expected.id == string(offer.tag) && (!offer.hasLength || offer.length == expected.size) {
			index = i
			break
		}
	}
	if index < 0 {
		return errors.New("lyra: stream differs from accepted file manifest")
	}
	if e.saved[index] {
		return errors.New("lyra: file already received in this transfer")
	}
	exists := false
	for _, entry := range e.receivers {
		if entry.id == offer.id && entry.index == index {
			exists = true
			continue
		}
		if entry.id == offer.id || entry.index == index {
			return errors.New("lyra: conflicting file stream identity")
		}
	}
	if !exists {
		receiver, err := newShareStreamReceiver(offer.id, index, e.receiveDir, offer.name, e.expected[index].size)
		if err != nil {
			return err
		}
		e.receivers = append(e.receivers, &engineStream{id: offer.id, index: index, receiver: receiver})
	}
	message, err := streamBegin(offer.id)
	if err != nil {
		return err
	}
	if err := e.sendSealed(message); err != nil {
		return err
	}
	e.lastActivity = time.Now()
	e.logf("lyra: share: stream %d matched manifest entry %q (%d bytes); receive-begin sent", offer.id, offer.name, e.expected[index].size)
	e.emitProgress()
	return nil
}

func (e *shareReceiverEngine) processTCP() error {
	consumed := 0
	for len(e.tcpBuf)-consumed >= 10 {
		rest := e.tcpBuf[consumed:]
		size, err := shareRecordSize(rest)
		if err != nil {
			return err
		}
		if size > len(rest) {
			break
		}
		if len(e.dataKey) != 16 {
			e.debugf("lyra: share[in]: TCP record %d bytes arrived before key negotiation", size)
			return errors.New("lyra: file data arrived before key negotiation")
		}
		chunk, err := openShareRecord(e.dataKey, rest[:size])
		if err != nil {
			e.debugf("lyra: share[in]: open TCP record size=%d failed: %v", size, err)
			return err
		}
		e.debugf("lyra: share[in]: TCP record stream=%d offset=%d data=%d", chunk.stream, chunk.offset, len(chunk.data))
		var entry *engineStream
		for _, candidate := range e.receivers {
			if candidate.id == chunk.stream {
				entry = candidate
				break
			}
		}
		if entry == nil {
			return errors.New("lyra: unrequested file data stream")
		}
		ended, savedPath, err := entry.receiver.push(chunk)
		if err != nil {
			e.logf("lyra: share[in]: push stream=%d offset=%d failed: %v", chunk.stream, chunk.offset, err)
			return err
		}
		if ended {
			e.saved[entry.index] = true
			e.savedPaths[entry.index] = savedPath
			e.logf("lyra: share: verified end record and committed %q (stream %d)", e.expected[entry.index].name, entry.id)
			message, err := streamResult(entry.id, 1)
			if err != nil {
				return err
			}
			if err := e.sendSealed(message); err != nil {
				return err
			}
			if err := e.pumpKCP(); err != nil {
				return err
			}
		}
		e.lastActivity = time.Now()
		e.emitProgress()
		consumed += size
	}
	if consumed > 0 {
		e.tcpBuf = append([]byte(nil), e.tcpBuf[consumed:]...)
	}
	if len(e.tcpBuf) > maxStreamRecord+10 {
		return errors.New("lyra: oversized pending file data")
	}
	return e.maybeComplete()
}

func (e *shareReceiverEngine) emitProgress() {
	var received uint64
	for _, entry := range e.receivers {
		received += entry.receiver.received
	}
	e.mu.Lock()
	e.progress = received
	e.mu.Unlock()
	if e.client != nil {
		e.client.emitShare(ShareEvent{
			TargetID:    e.targetID,
			Direction:   "in",
			Phase:       ShareReceiving,
			Transferred: received,
			Total:       e.totalExpected,
			FileCount:   len(e.expected),
		})
	}
}

func (e *shareReceiverEngine) emitOffer(names []string, total uint64) {
	if e.client != nil {
		e.client.emitShare(ShareEvent{
			TargetID:  e.targetID,
			Direction: "in",
			Phase:     ShareOffer,
			Files:     names,
			FileCount: len(names),
			Total:     total,
		})
	}
}

func (e *shareReceiverEngine) maybeComplete() error {
	if e.manifest == nil || len(e.saved) == 0 {
		return nil
	}
	for _, ok := range e.saved {
		if !ok {
			return nil
		}
	}
	if e.completionSent {
		return nil
	}
	message, err := byteMessage(0, e.completion)
	if err != nil {
		return err
	}
	if err := e.sendSealed(message); err != nil {
		return err
	}
	now := time.Now()
	e.completionSent = true
	e.completionAt = now
	e.mu.Lock()
	e.completed = true
	e.mu.Unlock()
	e.logf("lyra: share: all %d file(s) committed for %s; encrypted completion sent", len(e.saved), e.targetID)
	return e.pumpKCP()
}

func (e *shareReceiverEngine) tick(now time.Time) error {
	if e.kcp != nil {
		if err := e.pumpKCP(); err != nil {
			return err
		}
	}
	if e.isCompleted() {
		if e.kcp == nil || e.kcp.waitSnd() == 0 {
			if e.ackTime.IsZero() {
				e.ackTime = now
			} else if now.Sub(e.ackTime) >= shareCompletionAckWait {
				return errShareEngineDone
			}
		} else if now.Sub(e.completionAt) >= shareCompletionMaxWait {
			return errShareEngineDone
		}
	}
	if now.Sub(e.lastActivity) >= shareReceiverIdleTimeout {
		if e.isCompleted() {
			return errShareEngineDone
		}
		return errors.New("lyra: file connection idle timeout")
	}
	return nil
}
