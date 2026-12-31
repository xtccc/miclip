package lyra

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
	"time"
)

// Outgoing native Mi Share (computer -> phone). Mirrors
// vendor/mi-clip/src/share_sender.rs and the outgoing parts of handshake.rs:
// the main connection carries a miLyraShareTransfer logical channel that the
// phone prompts the user for; control (manifest, stream offers, receipts)
// runs over the separate KCP event channel and file bytes over TCP.

const (
	shareSenderPhSyncReply       = "sync-reply"
	shareSenderPhServiceResponse = "service-response"
	shareSenderPhPortResponse    = "port-response"
	shareSenderPhTransfer        = "transfer"
	shareSendChunk               = 16 * 1024
)

var (
	// Tunables; tests may shorten them.
	shareSenderIdleTimeout    = 60 * time.Second
	shareSenderTotalTimeout   = 600 * time.Second
	shareSenderConnectTimeout = 3 * time.Second
	shareSenderPoll           = 5 * time.Millisecond
	shareSenderProgressEvery  = 80 * time.Millisecond
	shareSenderWriteTimeout   = 250 * time.Millisecond
)

type outgoingLocalFile struct {
	name string
	path string
	size uint64
	mime string
}

type outgoingStream struct {
	id        uint32
	index     int
	offset    uint64
	requested bool
	ended     bool
	saved     bool
	file      *os.File
}

// outgoingShareTask drives one computer-initiated transfer.
type outgoingShareTask struct {
	client     *Client
	session    *session
	creds      *credentials
	uid        string
	sessionKey []byte
	peerCert   *x509.Certificate
	peerType   uint64
	generation uint64
	local      uint8
	full       uint32
	key        [32]byte
	userKey    [32]byte
	clientID   uint32
	taskID     string
	files      []outgoingLocalFile
	total      uint64

	in     chan shareMainFrame
	udpIn  chan []byte
	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}
	result error

	// goroutine-local state
	started        time.Time
	lastActivity   time.Time
	activityNano   atomic.Int64
	phase          string
	peerID         uint8
	accepted       bool
	announced      bool
	finishSent     bool
	complete       bool
	udp            *net.UDPConn
	kcp            *kcpLink
	tcp            net.Conn
	dataKey        []byte
	manifest       []byte
	streams        []outgoingStream
	assembler      bytesAssembler
	pending        []byte
	pendingStream  uint32
	pendingOffset  int
	stalledSince   time.Time
	lastProgressAt time.Time
	transferBase   uint64
}

func newOutgoingShareTask(client *Client, sess *session, sessionKey []byte, creds *credentials, peerCert *x509.Certificate, generation uint64, local uint8, files []outgoingLocalFile, total uint64) (*outgoingShareTask, error) {
	var key, userKey [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		return nil, err
	}
	if _, err := rand.Read(userKey[:]); err != nil {
		return nil, err
	}
	nonce, err := randomUint32()
	if err != nil {
		return nil, err
	}
	nonce &= 0x7fffffff
	if nonce == 0 {
		nonce = 1
	}
	taskBytes := make([]byte, 8)
	if _, err := rand.Read(taskBytes); err != nil {
		return nil, err
	}
	var peerType uint64 = peerKindPhone
	ctx, cancel := context.WithCancel(context.Background())
	return &outgoingShareTask{
		client:     client,
		session:    sess,
		creds:      creds,
		uid:        creds.uid,
		sessionKey: sessionKey,
		peerCert:   peerCert,
		peerType:   peerType,
		generation: generation,
		local:      local,
		full:       nonce,
		key:        key,
		userKey:    userKey,
		clientID:   1,
		taskID:     hex.EncodeToString(taskBytes),
		files:      files,
		total:      total,
		in:         make(chan shareMainFrame, 16),
		udpIn:      make(chan []byte, 64),
		ctx:        ctx,
		cancel:     cancel,
		done:       make(chan struct{}),
	}, nil
}

func (t *outgoingShareTask) fullID() uint32 { return t.full }
func (t *outgoingShareTask) localID() uint8 { return t.local }

func (t *outgoingShareTask) markActivity(now time.Time) {
	t.lastActivity = now
	t.activityNano.Store(now.UnixNano())
}

func (t *outgoingShareTask) activity() time.Time {
	ns := t.activityNano.Load()
	if ns == 0 {
		return time.Time{}
	}
	return time.Unix(0, ns)
}

func (t *outgoingShareTask) deliver(frame shareMainFrame) {
	select {
	case t.in <- frame:
	default:
		t.client.logf("lyra: share frame queue full for %s; frame dropped", t.session.id)
	}
}

func (t *outgoingShareTask) stop() {
	t.cancel()
	if t.tcp != nil {
		_ = t.tcp.Close()
	}
	if t.udp != nil {
		_ = t.udp.Close()
	}
}

func (t *outgoingShareTask) emit(event ShareEvent) {
	event.TargetID = t.session.id
	event.Direction = "out"
	t.client.emitShare(event)
}

func (t *outgoingShareTask) run() {
	err := t.execute()
	t.cleanup()
	t.session.clearShare(t)
	if err != nil {
		if errors.Is(err, errShareCancelled) || t.ctx.Err() != nil {
			t.emit(ShareEvent{Phase: ShareCancelled, Err: err})
			t.client.logf("lyra: share to %s cancelled", t.session.id)
		} else {
			t.emit(ShareEvent{Phase: ShareFailed, Err: err})
			t.client.logf("lyra: share to %s failed: %v", t.session.id, err)
		}
	} else {
		paths := make([]string, 0, len(t.files))
		names := make([]string, 0, len(t.files))
		for _, f := range t.files {
			paths = append(paths, f.path)
			names = append(names, f.name)
		}
		transferred := t.transferred()
		t.client.logf("lyra: shared %d file(s) (%d bytes) to %s", len(t.files), transferred, t.session.id)
		t.emit(ShareEvent{
			Phase:       ShareCompleted,
			Files:       paths,
			File:        names[0],
			FileCount:   len(t.files),
			Transferred: transferred,
			Total:       t.total,
		})
	}
	t.result = err
	t.cancel()
	t.client.releaseShare()
	close(t.done)
}

func (t *outgoingShareTask) cleanup() {
	if t.tcp != nil {
		_ = t.tcp.Close()
		t.tcp = nil
	}
	if t.udp != nil {
		_ = t.udp.Close()
		t.udp = nil
	}
	for i := range t.streams {
		if t.streams[i].file != nil {
			_ = t.streams[i].file.Close()
			t.streams[i].file = nil
		}
	}
}

func (t *outgoingShareTask) transferred() uint64 {
	var total uint64
	for _, stream := range t.streams {
		total += stream.offset
	}
	return total
}

func (t *outgoingShareTask) execute() error {
	t.started = time.Now()
	t.markActivity(t.started)
	inner, err := encodeShareSyncReply(t.sessionKey, t.creds, t.uid, sharePhoneService)
	if err != nil {
		return err
	}
	frame, err := encodeLogicalFrame(logicalEnvelope{
		local: t.local,
		full:  t.full,
		body:  inner,
	})
	if err != nil {
		return err
	}
	if err := t.session.sendAux(t.ctx, frame); err != nil {
		return err
	}
	t.phase = shareSenderPhSyncReply
	t.client.logf("lyra: share: requesting channel to %s (local=%d full=%08x, %d file(s))",
		t.session.id, t.local, t.full, len(t.files))

	ticker := time.NewTicker(shareSenderPoll)
	defer ticker.Stop()
	for {
		select {
		case <-t.ctx.Done():
			return errShareCancelled
		case frame := <-t.in:
			if err := t.handleMain(frame); err != nil {
				return err
			}
		case data := <-t.udpIn:
			if t.kcp == nil {
				continue
			}
			t.kcp.input(data)
			if err := t.pumpKCP(); err != nil {
				return err
			}
		case <-ticker.C:
			if t.kcp != nil {
				if err := t.pumpKCP(); err != nil {
					return err
				}
			}
			if t.tcp != nil {
				if err := t.pumpTCP(); err != nil {
					return err
				}
			}
			if t.complete {
				return nil
			}
			if err := t.checkTimeout(time.Now()); err != nil {
				return err
			}
		}
	}
}

func (t *outgoingShareTask) checkTimeout(now time.Time) error {
	if now.Sub(t.lastActivity) >= shareSenderIdleTimeout {
		return fmt.Errorf("lyra: share timed out (no activity for %s, accepted=%t)", shareSenderIdleTimeout, t.accepted)
	}
	if !t.accepted && now.Sub(t.started) >= shareSenderTotalTimeout {
		return errors.New("lyra: share timed out waiting for phone acceptance")
	}
	return nil
}

func (t *outgoingShareTask) handleMain(frame shareMainFrame) error {
	switch frame.kind {
	case 0x11:
		raw, env, err := decodeLogicalEnvelopeRaw(frame.body)
		if err != nil || env.full != t.full {
			return nil
		}
		if t.phase == shareSenderPhSyncReply {
			if env.encrypted {
				return nil
			}
			incoming, err := decodeShareSyncIncoming(raw, t.sessionKey, t.peerCert, t.local)
			if err != nil {
				sample := raw
				if len(sample) > 512 {
					sample = sample[:512]
				}
				t.client.logf("lyra: share: bad sync reply from %s (local=%d full=%08x logical=%d body=%d): %v; frame=%x",
					t.session.id, t.local, t.full, len(raw), len(frame.body), err, sample)
				return fmt.Errorf("lyra: share handshake failed: %w", err)
			}
			if incoming == nil {
				return nil
			}
			if incoming.service != sharePhoneService {
				return errors.New("lyra: share handshake: unexpected service proof")
			}
			if incoming.nonce != t.full {
				return errors.New("lyra: share handshake: unexpected nonce")
			}
			t.peerID = incoming.peerID
			request, err := encodeShareSenderRequest(t.clientID, t.key[:], t.userKey[:])
			if err != nil {
				return err
			}
			reply, err := logicalPacket(uint64(t.local), uint64(t.peerID), uint64(t.full), t.sessionKey, request)
			if err != nil {
				return err
			}
			if err := t.session.sendAux(t.ctx, reply); err != nil {
				return err
			}
			t.markActivity(time.Now())
			t.phase = shareSenderPhServiceResponse
			t.client.logf("lyra: share: phone service proof verified for %s; requested logical channel", t.session.id)
			return nil
		}
		if !env.encrypted {
			if kind, _ := integerField(env.body, 1); kind == logicalKindClose {
				return errors.New("lyra: phone closed the share channel")
			}
			return nil
		}
		clear, err := aesGCMOpen(t.sessionKey, env.body)
		if err != nil {
			return errors.New("lyra: share logical frame authentication failed")
		}
		kind, _ := integerField(clear, 1)
		switch kind {
		case logicalKindServiceResponse:
			if t.phase != shareSenderPhServiceResponse {
				return nil
			}
			code, err := decodeShareServiceResponse(clear)
			if err != nil {
				return err
			}
			if code != 0 {
				return fmt.Errorf("lyra: phone rejected the share channel (code %d)", code)
			}
			ack, err := logicalPacket(uint64(t.local), uint64(t.peerID), uint64(t.full), t.sessionKey, encodeLogicalAckEmpty())
			if err != nil {
				return err
			}
			if err := t.session.sendAux(t.ctx, ack); err != nil {
				return err
			}
			control, err := encodeSharePortRequest(t.clientID, t.full, t.key[:], t.userKey[:])
			if err != nil {
				return err
			}
			payload := append([]byte{t.peerID, 0}, control...)
			portFrame, err := encodeFrame(0x29, payload)
			if err != nil {
				return err
			}
			if err := t.session.sendAux(t.ctx, portFrame); err != nil {
				return err
			}
			t.markActivity(time.Now())
			t.phase = shareSenderPhPortResponse
			t.client.logf("lyra: share: channel accepted by %s; requesting transfer port", t.session.id)
		case logicalKindClose:
			return errors.New("lyra: phone closed the share channel")
		}
		return nil
	case 0x29:
		if len(frame.body) < 2 || frame.body[0] != t.local {
			return nil
		}
		if t.phase != shareSenderPhPortResponse {
			return nil
		}
		clear, err := decodeShareControlPayload(frame.body, t.sessionKey)
		if err != nil {
			return nil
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
			return err
		}
		if response.requestID != uint64(t.clientID) {
			return errors.New("lyra: wrong share client identity in port response")
		}
		if response.sdkID == 0 || response.port == 0 {
			return errors.New("lyra: invalid share peer port")
		}
		return t.connectEventChannel(response.sdkID, response.port)
	}
	return nil
}

func (t *outgoingShareTask) connectEventChannel(serverID uint32, port uint16) error {
	if t.udp != nil {
		return errors.New("lyra: unexpected outgoing port response")
	}
	peerIP := t.session.peerIP()
	if peerIP == nil {
		return errors.New("lyra: share peer address unavailable")
	}
	network := "udp4"
	tcpNetwork := "tcp4"
	if peerIP.To4() == nil {
		network = "udp6"
		tcpNetwork = "tcp6"
	}
	_ = tcpNetwork
	address := &net.UDPAddr{IP: peerIP, Port: int(port)}
	conn, err := net.DialUDP(network, nil, address)
	if err != nil {
		return fmt.Errorf("lyra: open share event socket: %w", err)
	}
	t.udp = conn
	t.kcp = newShareKCPLink()
	fields := make([]byte, 0, 32)
	fields, _ = appendTLV(fields, 3, 0, binary.BigEndian.AppendUint32(nil, serverID))
	fields, _ = appendTLV(fields, 3, 1, binary.BigEndian.AppendUint32(nil, 1))
	fields, _ = appendTLV(fields, 3, 2, binary.BigEndian.AppendUint32(nil, 0xff00))
	info, err := tlvUnion(0, 0x100, fields)
	if err != nil {
		return err
	}
	if err := t.kcp.send(info); err != nil {
		return err
	}
	go t.readUDP(conn)
	t.markActivity(time.Now())
	t.phase = shareSenderPhTransfer
	t.client.logf("lyra: share: phone accepted secure port; event channel opened for %s (sdk=%d port=%d)",
		t.session.id, serverID, port)
	return t.pumpKCP()
}

func (t *outgoingShareTask) readUDP(conn *net.UDPConn) {
	buffer := make([]byte, 65535)
	for {
		n, err := conn.Read(buffer)
		if err != nil {
			return
		}
		data := make([]byte, n)
		copy(data, buffer[:n])
		select {
		case t.udpIn <- data:
		case <-t.ctx.Done():
			return
		}
	}
}

func (t *outgoingShareTask) pumpKCP() error {
	for iteration := 0; iteration < 8; iteration++ {
		if t.kcp == nil || t.udp == nil {
			return nil
		}
		t.kcp.update()
		for _, packet := range t.kcp.takeOutput() {
			if _, err := t.udp.Write(packet); err != nil {
				return fmt.Errorf("lyra: send share event datagram: %w", err)
			}
		}
		messages := t.kcp.receive()
		if len(messages) == 0 {
			return nil
		}
		for _, message := range messages {
			if len(message) > shareMaxPacket {
				return errors.New("lyra: oversized share event")
			}
			if err := t.handleKCPMessage(message); err != nil {
				return err
			}
		}
	}
	return nil
}

func (t *outgoingShareTask) sendSealed(plaintext []byte) error {
	if t.kcp == nil {
		return errors.New("lyra: share transport unavailable")
	}
	sealed, err := bulkSeal(t.key[:], plaintext)
	if err != nil {
		return err
	}
	return t.kcp.send(sealed)
}

func (t *outgoingShareTask) handleKCPMessage(message []byte) error {
	if branch, err := tlvFrame(message); err == nil && branch.kind == 0x100 && branch.tag == 4 {
		// Plaintext SDK server-info; no file data is authorized by it.
		return nil
	}
	plaintext, err := bulkOpen(t.key[:], message)
	if err != nil {
		return errors.New("lyra: share event authentication failed")
	}
	t.markActivity(time.Now())
	outer, err := tlvFrame(plaintext)
	if err != nil || outer.kind != 0x100 || outer.tag != 1 {
		return errors.New("lyra: unsupported share event")
	}
	fields, err := parseTLVNodes(outer.value)
	if err != nil {
		return errors.New("lyra: malformed share event")
	}
	expressBytes, err := tlvUniqueNode(fields, 0, 5)
	if err != nil {
		return errors.New("lyra: malformed share event payload")
	}
	inner, err := tlvFrame(expressBytes)
	if err != nil || inner.kind != 0x100 {
		return errors.New("lyra: unsupported share response")
	}
	switch inner.tag {
	case 1:
		return t.handleSocketOffer(inner.value)
	case 2:
		complete, done, err := t.assembler.push(expressBytes)
		if err != nil {
			return err
		}
		if done {
			return t.handleControlMessage(complete)
		}
		return nil
	case 4:
		return t.handleStreamRequest(inner.value)
	case 5:
		return t.handleStreamResult(inner.value)
	}
	return fmt.Errorf("lyra: unsupported share response %#x/%d", inner.kind, inner.tag)
}

func (t *outgoingShareTask) handleSocketOffer(value []byte) error {
	if t.tcp != nil {
		return errors.New("lyra: duplicate share socket offer")
	}
	fields, err := parseTLVNodes(value)
	if err != nil {
		return err
	}
	portBytes, err := tlvUniqueNode(fields, 3, 3)
	if err != nil || len(portBytes) != 4 {
		return errors.New("lyra: share socket offer missing port")
	}
	port := binary.BigEndian.Uint32(portBytes)
	key, err := tlvUniqueNode(fields, 4, 5)
	if err != nil || len(key) != 16 {
		return errors.New("lyra: share socket offer missing key")
	}
	if port == 0 || port > 0xffff {
		return errors.New("lyra: invalid share data port")
	}
	peerIP := t.session.peerIP()
	if peerIP == nil {
		return errors.New("lyra: share peer address unavailable")
	}
	network := "tcp4"
	if peerIP.To4() == nil {
		network = "tcp6"
	}
	conn, err := net.DialTimeout(network, net.JoinHostPort(peerIP.String(), fmt.Sprintf("%d", port)), shareSenderConnectTimeout)
	if err != nil {
		return fmt.Errorf("lyra: connect share data socket: %w", err)
	}
	t.tcp = conn
	t.dataKey = append([]byte(nil), key...)
	manifest, err := t.buildManifest()
	if err != nil {
		return err
	}
	t.manifest = manifest
	message, err := byteMessage(0, manifest)
	if err != nil {
		return err
	}
	if err := t.sendSealed(message); err != nil {
		return err
	}
	t.announced = true
	t.markActivity(time.Now())
	t.client.logf("lyra: share: manifest sent to %s; waiting for phone acceptance", t.session.id)
	t.emit(ShareEvent{
		Phase:     ShareWaiting,
		Files:     t.fileNames(),
		FileCount: len(t.files),
		Total:     t.total,
	})
	return t.pumpKCP()
}

func (t *outgoingShareTask) fileNames() []string {
	names := make([]string, 0, len(t.files))
	for _, f := range t.files {
		names = append(names, f.name)
	}
	return names
}

func (t *outgoingShareTask) buildManifest() ([]byte, error) {
	files := make([]outgoingShareFile, 0, len(t.files))
	for _, f := range t.files {
		files = append(files, outgoingShareFile{name: f.name, size: f.size, mime: f.mime})
	}
	return encodeShareRequest(localDeviceName(), t.taskID, files)
}

func (t *outgoingShareTask) announceStreams() error {
	for index, file := range t.files {
		id := uint32(index + 1)
		fields := make([]byte, 0, 128)
		fields, _ = appendTLV(fields, 3, 0, binary.BigEndian.AppendUint32(nil, 0))
		fields, _ = appendTLV(fields, 3, 1, binary.BigEndian.AppendUint32(nil, id))
		fields, _ = appendTLV(fields, 4, 2, binary.BigEndian.AppendUint64(nil, file.size))
		fields, _ = appendTLV(fields, 5, 3, []byte(file.mime))
		fields, _ = appendTLV(fields, 5, 4, []byte(file.name))
		fields, _ = appendTLV(fields, 5, 5, []byte(fmt.Sprintf("file_id_%d", index)))
		express, err := tlvUnion(3, 0x100, fields)
		if err != nil {
			return err
		}
		wrapped, err := shareSDKBytes(express)
		if err != nil {
			return err
		}
		if err := t.sendSealed(wrapped); err != nil {
			return err
		}
		t.streams = append(t.streams, outgoingStream{id: id, index: index})
	}
	return nil
}

func (t *outgoingShareTask) handleControlMessage(message []byte) error {
	command, _ := integerField(message, 1)
	body, _ := bytesField(message, 2)
	switch command {
	case 2:
		if !t.announced || t.accepted {
			return errors.New("lyra: unexpected share acceptance")
		}
		response, ok := bytesField(message, 2)
		if !ok {
			return errors.New("lyra: missing share acceptance body")
		}
		if err := decodeShareAccept(response, t.taskID); err != nil {
			return err
		}
		t.accepted = true
		t.markActivity(time.Now())
		t.client.logf("lyra: share: manifest accepted by %s; announcing %d stream(s)", t.session.id, len(t.files))
		if err := t.announceStreams(); err != nil {
			return err
		}
		return t.pumpKCP()
	case 8:
		if !t.accepted {
			return errors.New("lyra: premature share completion")
		}
		if kind, _ := integerField(body, 1); kind != 1 {
			return errors.New("lyra: unexpected share completion kind")
		}
		for _, stream := range t.streams {
			if !stream.saved || !stream.ended {
				return errors.New("lyra: premature share completion")
			}
		}
		if len(t.pending) != 0 || len(t.streams) == 0 {
			return errors.New("lyra: premature share completion")
		}
		t.complete = true
		return nil
	}
	return errors.New("lyra: phone cancelled or rejected file sharing")
}

func (t *outgoingShareTask) handleStreamRequest(value []byte) error {
	fields, err := parseTLVNodes(value)
	if err != nil {
		return err
	}
	idBytes, err := tlvUniqueNode(fields, 1, 3)
	if err != nil || len(idBytes) != 4 {
		return errors.New("lyra: share stream request missing id")
	}
	id := binary.BigEndian.Uint32(idBytes)
	modeBytes, err := tlvUniqueNode(fields, 2, 3)
	if err != nil || len(modeBytes) != 4 || binary.BigEndian.Uint32(modeBytes) != 2 {
		return errors.New("lyra: unsupported share transfer mode")
	}
	for i := range t.streams {
		stream := &t.streams[i]
		if stream.id != id {
			continue
		}
		if stream.requested {
			return errors.New("lyra: duplicate share stream request")
		}
		stream.requested = true
		t.markActivity(time.Now())
		t.client.logf("lyra: share: phone requested stream %d (%s)", id, t.files[stream.index].name)
		return nil
	}
	return errors.New("lyra: unknown share stream")
}

func (t *outgoingShareTask) handleStreamResult(value []byte) error {
	fields, err := parseTLVNodes(value)
	if err != nil {
		return err
	}
	idBytes, err := tlvUniqueNode(fields, 1, 3)
	if err != nil || len(idBytes) != 4 {
		return errors.New("lyra: share stream result missing id")
	}
	id := binary.BigEndian.Uint32(idBytes)
	resultBytes, err := tlvUniqueNode(fields, 2, 3)
	if err != nil || len(resultBytes) != 4 {
		return errors.New("lyra: share stream result missing state")
	}
	result := int32(binary.BigEndian.Uint32(resultBytes))
	if result != 1 {
		return fmt.Errorf("lyra: phone failed to save share stream (%d)", result)
	}
	for i := range t.streams {
		stream := &t.streams[i]
		if stream.id != id {
			continue
		}
		if !stream.requested || !stream.ended || (len(t.pending) != 0 && t.pendingStream == id) {
			return errors.New("lyra: premature share stream completion")
		}
		if !stream.saved {
			stream.saved = true
			file := t.files[stream.index]
			t.client.logf("lyra: share: phone saved %q (stream %d)", file.name, id)
			t.emit(ShareEvent{
				Phase:       ShareFileDone,
				File:        file.name,
				Files:       []string{file.path},
				FileIndex:   stream.index + 1,
				FileCount:   len(t.files),
				Transferred: t.transferred(),
				Total:       t.total,
			})
		}
		return nil
	}
	return errors.New("lyra: unknown share stream completion")
}

func (t *outgoingShareTask) maybeFinish() error {
	if !t.accepted || t.finishSent || len(t.streams) == 0 || len(t.pending) != 0 {
		return nil
	}
	saved := 0
	for _, stream := range t.streams {
		if !stream.requested || !stream.ended {
			return nil
		}
		if stream.saved {
			saved++
		}
	}
	if saved != len(t.streams) {
		return nil
	}
	finish, err := byteMessage(0, encodeShareFinish())
	if err != nil {
		return err
	}
	if err := t.sendSealed(finish); err != nil {
		return err
	}
	t.finishSent = true
	t.markActivity(time.Now())
	t.client.logf("lyra: share: all files saved by %s; waiting for final confirmation", t.session.id)
	return t.pumpKCP()
}

func (t *outgoingShareTask) emitProgress(force bool) {
	if !t.accepted || len(t.streams) == 0 {
		return
	}
	now := time.Now()
	if !force && now.Sub(t.lastProgressAt) < shareSenderProgressEvery {
		return
	}
	t.lastProgressAt = now
	file := ""
	index := 0
	for _, stream := range t.streams {
		if stream.requested && !stream.ended {
			file = t.files[stream.index].name
			index = stream.index + 1
			break
		}
	}
	t.emit(ShareEvent{
		Phase:       ShareSending,
		File:        file,
		FileIndex:   index,
		FileCount:   len(t.files),
		Transferred: t.transferred(),
		Total:       t.total,
	})
}

func (t *outgoingShareTask) pumpTCP() error {
	if t.tcp == nil || len(t.dataKey) != 16 {
		return nil
	}
	for batch := 0; batch < 64; batch++ {
		if len(t.pending) == 0 {
			var stream *outgoingStream
			for i := range t.streams {
				candidate := &t.streams[i]
				if candidate.requested && !candidate.ended {
					stream = candidate
					break
				}
			}
			if stream == nil {
				break
			}
			file := t.files[stream.index]
			if stream.file == nil {
				opened, err := os.Open(file.path)
				if err != nil {
					return fmt.Errorf("lyra: open share source: %w", err)
				}
				stream.file = opened
			}
			size := file.size
			if stream.offset > size {
				return errors.New("lyra: share source changed during transfer")
			}
			chunkSize := shareSendChunk
			if remaining := size - stream.offset; remaining < uint64(chunkSize) {
				chunkSize = int(remaining)
			}
			data := make([]byte, chunkSize)
			if chunkSize > 0 {
				n, err := stream.file.ReadAt(data, int64(stream.offset))
				if err != nil && !errors.Is(err, io.EOF) {
					return fmt.Errorf("lyra: read share source: %w", err)
				}
				if n != chunkSize {
					return errors.New("lyra: share source changed during transfer")
				}
			}
			record, err := sealShareRecord(t.dataKey, stream.id, stream.offset, data)
			if err != nil {
				return err
			}
			t.pending = record
			t.pendingStream = stream.id
			t.pendingOffset = 0
			stream.offset += uint64(len(data))
			if len(data) == 0 {
				stream.ended = true
			}
		}
		_ = t.tcp.SetWriteDeadline(time.Now().Add(shareSenderWriteTimeout))
		written, err := t.tcp.Write(t.pending[t.pendingOffset:])
		if written > 0 {
			t.pendingOffset += written
			now := time.Now()
			t.markActivity(now)
			if t.pendingOffset == len(t.pending) {
				t.pending = nil
				t.pendingOffset = 0
				stream := &t.streams[0]
				for i := range t.streams {
					if t.streams[i].id == t.pendingStream {
						stream = &t.streams[i]
						break
					}
				}
				t.emitProgress(stream.ended)
			}
		}
		if err != nil {
			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				if t.stalledSince.IsZero() {
					t.stalledSince = time.Now()
				}
				break
			}
			return fmt.Errorf("lyra: write share data socket: %w", err)
		}
		t.stalledSince = time.Time{}
	}
	return t.maybeFinish()
}

func guessShareMime(name string) string {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".txt", ".md", ".log", ".csv":
		return "text/plain"
	case ".json":
		return "application/json"
	case ".jpg", ".jpeg":
		return "image/jpeg"
	case ".png":
		return "image/png"
	case ".gif":
		return "image/gif"
	case ".webp":
		return "image/webp"
	case ".heic":
		return "image/heic"
	case ".mp4":
		return "video/mp4"
	case ".mov":
		return "video/quicktime"
	case ".mp3":
		return "audio/mpeg"
	case ".pdf":
		return "application/pdf"
	case ".zip":
		return "application/zip"
	}
	return "application/octet-stream"
}

// SendFiles sends local files to a connected phone using native Mi Share. The
// phone shows its own receive confirmation; the call blocks until the phone
// confirms every file, the context is cancelled, or the transfer fails.
// Progress and per-file events are delivered through Options.OnShare. Only
// one share task (incoming or outgoing) may run at a time.
func (c *Client) SendFiles(ctx context.Context, targetID string, paths []string) error {
	if c == nil {
		return errors.New("lyra: nil client")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(paths) == 0 {
		return errors.New("lyra: no files selected to send")
	}
	if len(paths) > maxShareFiles {
		return fmt.Errorf("lyra: too many files selected (%d > %d)", len(paths), maxShareFiles)
	}
	files := make([]outgoingLocalFile, 0, len(paths))
	var total uint64
	for _, path := range paths {
		if strings.TrimSpace(path) == "" {
			return errors.New("lyra: empty share path")
		}
		info, err := os.Stat(path)
		if err != nil {
			return fmt.Errorf("lyra: share source: %w", err)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("lyra: share source is not a regular file: %s", path)
		}
		name := filepath.Base(path)
		if !validShareName(name) {
			return fmt.Errorf("lyra: unsafe share filename %q", name)
		}
		if info.Size() < 0 || uint64(info.Size()) > maxShareFileSize {
			return fmt.Errorf("lyra: share file exceeds the size limit: %s", name)
		}
		size := uint64(info.Size())
		if total > maxOutgoingShareSize-size {
			return errors.New("lyra: selected files exceed the share size limit")
		}
		total += size
		files = append(files, outgoingLocalFile{name: name, path: path, size: size, mime: guessShareMime(name)})
	}

	sess, err := c.connectedSession(targetID)
	if err != nil {
		return err
	}
	if !c.claimShare() {
		return errors.New("lyra: another share task is active")
	}
	key, creds, peerCert, generation, ok := sess.shareSessionKey()
	if !ok {
		c.releaseShare()
		return errors.New("lyra: phone is not connected")
	}
	local := sess.allocLocal()
	task, err := newOutgoingShareTask(c, sess, key, creds, peerCert, generation, local, files, total)
	if err != nil {
		c.releaseShare()
		return err
	}
	if !sess.setShare(task) {
		c.releaseShare()
		return errors.New("lyra: share channel is busy")
	}
	go task.run()
	select {
	case <-ctx.Done():
		task.stop()
		<-task.done
		return ctx.Err()
	case <-task.done:
		if errors.Is(task.result, errShareCancelled) {
			return errors.New("lyra: share cancelled")
		}
		return task.result
	}
}

// connectedSession finds the session addressed by targetID (empty picks the
// only connected phone).
func (c *Client) connectedSession(targetID string) (*session, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	ids := make([]string, 0, len(c.devices))
	sessions := make(map[string]*session, len(c.devices))
	for id, state := range c.devices {
		if state.session != nil && state.connected {
			ids = append(ids, id)
			sessions[id] = state.session
		}
	}
	if len(ids) == 0 {
		return nil, errors.New("lyra: no connected phone")
	}
	if targetID == "" {
		if len(ids) == 1 {
			return sessions[ids[0]], nil
		}
		sort.Strings(ids)
		return nil, fmt.Errorf("lyra: multiple phones connected (%s); choose a target", strings.Join(ids, ", "))
	}
	if sess, ok := sessions[targetID]; ok {
		return sess, nil
	}
	return nil, fmt.Errorf("lyra: device %s is not connected", targetID)
}
