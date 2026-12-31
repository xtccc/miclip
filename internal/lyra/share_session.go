package lyra

import (
	"crypto/x509"
	"errors"
	"net"
	"os"
	"path/filepath"
	"time"
)

// Session/Client integration for native Mi Share transfers. One share task
// (incoming or outgoing) may be active at a time; the main connection loop
// routes its logical/file-control frames to the task goroutine.

type shareMainFrame struct {
	kind byte
	body []byte
}

type shareHandler interface {
	fullID() uint32
	localID() uint8
	deliver(frame shareMainFrame)
	stop()
	// activity reports the latest main- or data-channel progress so long
	// transfers keep the main session alive.
	activity() time.Time
}

func (s *session) allocLocal() uint8 {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.nextLocal < 2 || s.nextLocal > 127 {
		s.nextLocal = 2
	}
	local := s.nextLocal
	s.nextLocal++
	if s.nextLocal > 127 {
		s.nextLocal = 2
	}
	return local
}

// shareSnapshot returns the active share task, if any.
func (s *session) shareSnapshot() shareHandler {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.activeShare
}

// setShare installs the active share task unless another one is running.
func (s *session) setShare(handler shareHandler) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.activeShare != nil {
		return false
	}
	s.activeShare = handler
	return true
}

func (s *session) clearShare(handler shareHandler) {
	s.mu.Lock()
	if s.activeShare == handler {
		s.activeShare = nil
	}
	s.mu.Unlock()
}

// stopShare cancels the active share task, if any. Called when the main
// connection attempt ends so share goroutines never outlive their session.
func (s *session) stopShare() {
	s.mu.Lock()
	handler := s.activeShare
	s.mu.Unlock()
	if handler != nil {
		handler.stop()
	}
}

// shareSessionKey returns the live session key, credentials and peer
// certificate needed to open an outgoing share.
func (s *session) shareSessionKey() (key []byte, creds *credentials, peerCert *x509.Certificate, generation uint64, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.connected || len(s.key) != 32 || s.peerCert == nil {
		return nil, nil, nil, 0, false
	}
	return append([]byte(nil), s.key...), s.creds, s.peerCert, s.generation, true
}

// inboundShareSyncService extracts the requested service name from a
// plaintext inbound logical Sync envelope without authenticating it.
func inboundShareSyncService(raw []byte) string {
	fields, err := parseFieldsLimit(raw, 4096)
	if err != nil {
		return ""
	}
	inner, err := shareUniqueBytesIn(fields, 5)
	if err != nil {
		return ""
	}
	if kind, _ := integerField(inner, 1); kind != logicalKindSync {
		return ""
	}
	sync, ok := bytesField(inner, 6)
	if !ok {
		return ""
	}
	syncFields, err := parseFieldsLimit(sync, 4096)
	if err != nil {
		return ""
	}
	service, err := shareUniqueBytesIn(syncFields, 4)
	if err != nil {
		return ""
	}
	return string(service)
}

// routeShareFrame hands a frame that belongs to the active share task to it.
// When no task is active it recognises a phone-initiated file-channel Sync
// request (logical destination 0) and starts the inbound receiver.
func (s *session) routeShareFrame(kind byte, body []byte, h *handshake) bool {
	if s == nil || len(body) == 0 {
		return false
	}
	if active := s.shareSnapshot(); active != nil {
		switch kind {
		case 0x11:
			env, err := decodeLogicalEnvelope(body)
			if err != nil || env.full != active.fullID() {
				return false
			}
			active.deliver(shareMainFrame{kind: kind, body: append([]byte(nil), body...)})
			return true
		case 0x29:
			if len(body) >= 2 && body[0] == active.localID() {
				active.deliver(shareMainFrame{kind: kind, body: append([]byte(nil), body...)})
				return true
			}
		}
		return false
	}
	if kind != 0x11 || h == nil || len(h.sessionKey) != 32 || h.peerCert == nil {
		return false
	}
	raw, env, err := decodeLogicalEnvelopeRaw(body)
	if err != nil {
		return false
	}
	if env.full == h.connectionNonce || env.encrypted {
		return false
	}
	if innerKind, _ := integerField(env.body, 1); innerKind != logicalKindSync {
		return false
	}
	// Only a phone-initiated file-channel request omits the destination
	// (logical field 2 == 0). Clipboard channel Sync replies carry the
	// client's channel id there and belong to the rich fetch worker.
	if destination, _ := integerField(raw, 2); destination != 0 {
		return false
	}
	// Clipboard file channels (path A) use the same plaintext Sync shape but
	// a different credential layout. Let the main handshake handle them
	// before attempting native-share proof verification.
	if isClipboardFileService(inboundShareSyncService(raw)) {
		return false
	}
	incoming, err := decodeShareSyncIncoming(raw, h.sessionKey, h.peerCert, 0)
	if err != nil {
		s.client.logf("lyra: ignoring invalid file share request from %s: %v", s.id, err)
		return true
	}
	if incoming == nil {
		return false
	}
	if incoming.service != sharePCService {
		if isClipboardFileService(incoming.service) {
			// Clipboard file channels (path A) are handled by the main
			// handshake and its inbound clipboard file service.
			return false
		}
		s.client.logf("lyra: ignoring unsupported file channel service %q from %s", incoming.service, s.id)
		return true
	}
	if !s.client.claimShare() {
		s.client.logf("lyra: ignoring file share request from %s: another share task is active", s.id)
		return true
	}
	local := s.allocLocal()
	key := append([]byte(nil), h.sessionKey...)
	task := newInboundShareTask(s, h, local, incoming, key)
	if !s.setShare(task) {
		s.client.releaseShare()
		return true
	}
	go task.run()
	// Deliver the Sync request that started this task as its first frame.
	task.deliver(shareMainFrame{kind: kind, body: append([]byte(nil), body...)})
	return true
}

// --- Client-level share state ---------------------------------------------

// claimShare reserves the single share slot. It returns false when another
// share transfer is already running.
func (c *Client) claimShare() bool {
	if c == nil {
		return false
	}
	c.shareMu.Lock()
	defer c.shareMu.Unlock()
	if c.shareActive {
		return false
	}
	c.shareActive = true
	return true
}

func (c *Client) releaseShare() {
	if c == nil {
		return
	}
	c.shareMu.Lock()
	c.shareActive = false
	c.shareMu.Unlock()
}

func (c *Client) shareBusy() bool {
	if c == nil {
		return false
	}
	c.shareMu.Lock()
	defer c.shareMu.Unlock()
	return c.shareActive
}

func (c *Client) emitShare(event ShareEvent) {
	if c == nil {
		return
	}
	if callback := c.opts.OnShare; callback != nil {
		callback(event)
	}
}

var errShareCancelled = errors.New("lyra: share cancelled")

// receiveDirectory is where native-share files are saved: Options.ReceiveDir,
// or ~/Downloads when unset.
func (c *Client) receiveDirectory() string {
	if c == nil {
		return ""
	}
	if dir := c.opts.ReceiveDir; dir != "" {
		return dir
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, "Downloads")
}

func (s *session) localIP() net.IP {
	s.mu.Lock()
	conn := s.conn
	s.mu.Unlock()
	return localIPFromConn(conn)
}

func (s *session) peerIP() net.IP {
	s.mu.Lock()
	conn := s.conn
	s.mu.Unlock()
	return remoteIPFromConn(conn)
}
