package lyra

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	handshakeTimeout = 20 * time.Second
	// A disconnected device is marked offline when neither mDNS announcements
	// nor session packets have been seen for this long. A device with an
	// authenticated, connected session stays online regardless of this TTL:
	// phone mDNS answers can be sparse and the session itself decides when it
	// is idle or broken. Devices without a running session are forgotten after
	// deviceForgetAfter so the list does not grow forever.
	deviceOnlineTTL   = 180 * time.Second
	deviceForgetAfter = 10 * time.Minute
	reconnectMin      = time.Second
	reconnectMax      = 30 * time.Second
	sessionQueue      = 32
)

// Keepalive and health thresholds: probe after 5s idle, report stale after
// 15s, disconnect after 25s. This stays well above one lost UDP packet while
// surfacing phone Wi-Fi disconnects much faster than the original 15/30/45s.
var (
	sessionProbeAfter   = 5 * time.Second
	sessionStaleAfter   = 15 * time.Second
	sessionTimeoutAfter = 25 * time.Second
)

type phoneHealth int

const (
	phoneHealthy phoneHealth = iota
	phoneStale
	phoneTimedOut
)

func phoneProbeDue(idle, sinceProbe time.Duration) bool {
	return idle >= sessionProbeAfter && sinceProbe >= sessionProbeAfter
}

func phoneHealthAt(idle time.Duration) phoneHealth {
	if idle >= sessionTimeoutAfter {
		return phoneTimedOut
	}
	if idle >= sessionStaleAfter {
		return phoneStale
	}
	return phoneHealthy
}

// Client is the sync engine. Run discovers phones and keeps sessions alive
// until ctx is canceled. SendText is safe to call from any goroutine.
type Client struct {
	opts Options

	mu      sync.Mutex
	ctx     context.Context
	creds   *credentials
	devices map[string]*deviceState
	lastErr string
	running bool
	wg      sync.WaitGroup

	// cached is the endpoint cache loaded at Run start and injected once
	// after the mDNS grace period. mdnsIDs records the devices a real mDNS
	// answer already reported, so a cached record never shadows or duplicates
	// them.
	cached       []cachedEndpoint
	cachePending bool
	mdnsIDs      map[string]bool

	// Cross-subnet discovery (opt-in) probes configured CIDRs with unicast
	// mDNS queries. crossSubnetWake interrupts the idle wait when settings
	// change.
	crossSubnetEnabled    bool
	crossSubnetCIDRs      []string
	crossSubnetGen        uint64
	crossSubnetWake       chan struct{}
	crossSubnetScanCancel context.CancelFunc

	// offerMu guards the current local clipboard offer and its sequence.
	offerMu  sync.Mutex
	offer    *clipboardOffer
	offerSeq uint8

	// Native Mi Share: one share task (incoming or outgoing) at a time.
	shareMu     sync.Mutex
	shareActive bool
}

type deviceState struct {
	id         string
	name       string
	model      string
	address    string
	deviceType uint8
	connected  bool
	online     bool
	health     DeviceHealth
	lastSeen   time.Time
	session    *session
	cancel     context.CancelFunc
}

type sessionTarget struct {
	host string
	port int
	ips  []net.IP
}

type queuedFrame struct {
	data       []byte
	generation uint64
}

// session owns one phone connection. run reconnects with exponential backoff;
// a single goroutine reads the socket and writes every frame, so the
// transport needs no locks. SendText only feeds the buffered queue.
type session struct {
	client *Client
	id     string
	creds  *credentials

	mu           sync.Mutex
	target       sessionTarget
	targetName   string
	conn         *net.UDPConn
	connected    bool
	key          []byte
	generation   uint64
	sequence     uint8
	lastText     string
	out          chan queuedFrame
	auxOut       chan queuedFrame
	fetch        *richFetchJob
	inbound      *clipboardFileService
	activeShare  shareHandler
	peerCert     *x509.Certificate
	nextLocal    uint8
	offerSeqSent uint8
}

func New(opts Options) *Client {
	c := &Client{
		opts:    opts,
		devices: make(map[string]*deviceState),
	}
	c.crossSubnetEnabled = opts.CrossSubnetDiscovery
	c.crossSubnetCIDRs = append([]string(nil), opts.CrossSubnetCIDRs...)
	return c
}

var debugLogging bool

// SetDebug enables verbose protocol diagnostics through the client's logger.
func SetDebug(enabled bool) { debugLogging = enabled }

func (c *Client) logf(format string, args ...any) {
	if c != nil && c.opts.Logf != nil {
		c.opts.Logf(format, args...)
	}
}

func (c *Client) debugf(format string, args ...any) {
	if debugLogging {
		c.logf(format, args...)
	}
}

// Run browses for phones and keeps one session goroutine per discovered
// device until ctx is canceled. It returns ctx.Err() on shutdown, or a
// credentials error before any network activity.
func (c *Client) Run(ctx context.Context) error {
	if c == nil {
		return errors.New("lyra: nil client")
	}
	if ctx == nil {
		return errors.New("lyra: nil context")
	}
	creds, err := parseCredentials(c.opts.Credentials)
	if err != nil {
		c.mu.Lock()
		c.lastErr = err.Error()
		c.mu.Unlock()
		c.emitStatus()
		return err
	}
	runCtx, cancel := context.WithCancel(ctx)

	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		cancel()
		return errors.New("lyra: client is already running")
	}
	c.running = true
	c.ctx = runCtx
	c.creds = creds
	c.devices = make(map[string]*deviceState)
	c.lastErr = ""
	c.cached = loadEndpointCache(c.opts.EndpointCachePath)
	c.cachePending = len(c.cached) > 0
	c.mdnsIDs = make(map[string]bool)
	c.crossSubnetWake = make(chan struct{}, 1)
	c.mu.Unlock()

	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		c.browseLoop(runCtx)
	}()
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		c.expireDevices(runCtx)
	}()
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		c.cachedEndpointFallback(runCtx, cachedEndpointGrace)
	}()
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		c.crossSubnetLoop(runCtx)
	}()

	<-runCtx.Done()
	c.wg.Wait()

	c.mu.Lock()
	c.running = false
	c.ctx = nil
	c.cached = nil
	c.cachePending = false
	c.mdnsIDs = nil
	c.crossSubnetWake = nil
	c.mu.Unlock()
	cancel()
	return runCtx.Err()
}

// SendText encrypts text for every authenticated session and queues it for
// transmission. It returns nil when no phone is connected: recording history
// is the app's job, and a disconnected client should not turn a local copy
// into an error. Empty or non-UTF-8 text and content above the 3072-byte
// inline protocol limit are rejected.
func (c *Client) SendText(ctx context.Context, text string) error {
	if c == nil {
		return errors.New("lyra: nil client")
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	if len(text) == 0 {
		return errors.New("lyra: empty text")
	}
	if !utf8.ValidString(text) {
		return errors.New("lyra: text is not valid UTF-8")
	}
	if len(text) > maxInlineText {
		return fmt.Errorf("lyra: text exceeds the %d-byte inline limit", maxInlineText)
	}

	c.mu.Lock()
	sessions := make([]*session, 0, len(c.devices))
	for _, device := range c.devices {
		if device.session != nil && device.connected {
			sessions = append(sessions, device.session)
		}
	}
	c.mu.Unlock()

	for _, sess := range sessions {
		if err := sess.queueText(ctx, text); err != nil {
			c.logf("lyra: queueing text for %s failed: %v", sess.id, err)
		}
	}
	return nil
}

// Devices returns a stable snapshot for the UI.
func (c *Client) Devices() []Device {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	devices := make([]Device, 0, len(c.devices))
	for _, state := range c.devices {
		devices = append(devices, Device{
			ID:        state.id,
			Name:      state.name,
			Model:     state.model,
			Address:   state.address,
			Connected: state.connected,
			Online:    state.online,
			Health:    state.health,
		})
	}
	c.mu.Unlock()
	sort.Slice(devices, func(i, j int) bool { return devices[i].ID < devices[j].ID })
	return devices
}

func (c *Client) emitStatus() {
	callback := c.opts.OnStatus
	if callback == nil {
		return
	}
	c.mu.Lock()
	devices := make([]Device, 0, len(c.devices))
	for _, state := range c.devices {
		devices = append(devices, Device{
			ID:        state.id,
			Name:      state.name,
			Model:     state.model,
			Address:   state.address,
			Connected: state.connected,
			Online:    state.online,
			Health:    state.health,
		})
	}
	lastErr := c.lastErr
	c.mu.Unlock()
	sort.Slice(devices, func(i, j int) bool { return devices[i].ID < devices[j].ID })
	callback(Status{Devices: devices, LastError: lastErr})
}

// setDeviceHealth records the authenticated session's health and notifies
// listeners only on real transitions.
func (c *Client) setDeviceHealth(id string, health DeviceHealth) {
	c.mu.Lock()
	state := c.devices[id]
	if state == nil || !state.connected || state.health == health {
		c.mu.Unlock()
		return
	}
	previous := state.health
	state.health = health
	c.mu.Unlock()
	switch health {
	case DeviceHealthStale:
		c.logf("lyra: device %s connection stale after %s without packets", id, sessionStaleAfter)
	case DeviceHealthHealthy:
		if previous == DeviceHealthStale {
			c.logf("lyra: device %s connection healthy", id)
		}
	}
	c.emitStatus()
}

func (c *Client) updateSessionState(s *session, connected bool, err error) {
	c.mu.Lock()
	state := c.devices[s.id]
	if state == nil || state.session != s {
		c.mu.Unlock()
		return
	}
	onlineLog := ""
	state.connected = connected
	if connected {
		state.lastSeen = time.Now()
		state.health = DeviceHealthHealthy
		if !state.online {
			state.online = true
			onlineLog = fmt.Sprintf("lyra: device %s online via session", s.id)
		}
		c.lastErr = ""
	} else {
		state.health = ""
		if err != nil {
			// Keep the UI online flag until deviceOnlineTTL expires since
			// lastSeen; a reconnect often succeeds well before that.
			c.lastErr = err.Error()
		}
	}
	c.mu.Unlock()
	if onlineLog != "" {
		c.logf("%s", onlineLog)
	}
	c.emitStatus()
}

// handleDiscovered registers or refreshes a phone and starts its session once.
func (c *Client) handleDiscovered(device discoveredDevice) {
	c.mu.Lock()
	if !c.running || c.ctx == nil || c.ctx.Err() != nil {
		c.mu.Unlock()
		return
	}
	if device.cached && c.mdnsIDs[device.ID] {
		// A real mDNS answer for this id arrived first: never let a stale
		// cached endpoint overwrite it or start a duplicate session.
		c.mu.Unlock()
		return
	}
	runCtx := c.ctx

	state := c.devices[device.ID]
	changed := false
	if state == nil {
		state = &deviceState{id: device.ID}
		c.devices[device.ID] = state
		changed = true
	}
	debugLog := ""
	if c.opts.DebugFrames {
		if device.cached {
			debugLog = fmt.Sprintf("lyra: cached %s at %s", device.ID, device.displayAddress())
		} else {
			debugLog = fmt.Sprintf("lyra: mDNS %s at %s", device.ID, device.displayAddress())
		}
	}
	onlineLog := ""
	if !device.cached {
		state.lastSeen = time.Now()
		if !state.online {
			state.online = true
			changed = true
			onlineLog = fmt.Sprintf("lyra: device %s online via mDNS", device.ID)
		}
	}
	// A cached endpoint only starts a session; it proves nothing about
	// presence. online stays false until the session authenticates through
	// updateSessionState, or a real mDNS answer arrives for the device.
	name := device.Model
	if name == "" {
		name = device.Host
	}
	if state.name != name {
		state.name = name
		changed = true
	}
	if state.model != device.Model {
		state.model = device.Model
		changed = true
	}
	if address := device.displayAddress(); state.address != address {
		state.address = address
		changed = true
	}
	if state.deviceType != device.DeviceType {
		state.deviceType = device.DeviceType
		changed = true
	}
	var startCtx context.Context
	var startSess *session
	if state.session == nil {
		startCtx, state.cancel = context.WithCancel(runCtx)
		state.session = newSession(c, device, c.creds)
		startSess = state.session
	}
	sess := state.session
	c.mu.Unlock()

	if debugLog != "" {
		c.logf("%s", debugLog)
	}
	if onlineLog != "" {
		c.logf("%s", onlineLog)
	}
	if startSess != nil {
		c.wg.Add(1)
		go func() {
			defer c.wg.Done()
			startSess.run(startCtx)
		}()
	}
	sess.setTarget(device)
	if changed {
		c.emitStatus()
	}
}

// touchDevice refreshes liveness from a session packet, so a phone whose
// mDNS is quiet but whose session still answers stays online.
func (c *Client) touchDevice(id string) {
	c.mu.Lock()
	state := c.devices[id]
	changed := false
	onlineLog := ""
	if state != nil {
		state.lastSeen = time.Now()
		if !state.online {
			state.online = true
			changed = true
			onlineLog = fmt.Sprintf("lyra: device %s online via session", id)
		}
	}
	c.mu.Unlock()
	if onlineLog != "" {
		c.logf("%s", onlineLog)
	}
	if changed {
		c.emitStatus()
	}
}

// isDeviceOnline reports whether a device should be shown online at now.
// A connected device has an authenticated session and stays online even when
// mDNS is sparse or no packets arrive; the session's own idle handling owns
// its lifecycle. A disconnected device stays online until deviceOnlineTTL has
// passed since the last mDNS answer or session frame.
func isDeviceOnline(connected bool, lastSeen, now time.Time, ttl time.Duration) bool {
	if connected {
		return true
	}
	if lastSeen.IsZero() {
		return false
	}
	return now.Sub(lastSeen) <= ttl
}

// deviceExpiry is the action the background sweep takes for one device.
type deviceExpiry struct {
	markOffline bool
	forget      bool
}

// evaluateDeviceExpiry decides UI presence for one device at now. It is pure
// so tests can drive it with an injected clock.
func evaluateDeviceExpiry(state *deviceState, now time.Time, ttl, forgetAfter time.Duration) deviceExpiry {
	if state == nil {
		return deviceExpiry{}
	}
	var action deviceExpiry
	if state.online && !isDeviceOnline(state.connected, state.lastSeen, now, ttl) {
		action.markOffline = true
	}
	// Never forget a device whose session goroutine may still be running or
	// reconnecting: dropping its state would orphan the session and let the
	// next mDNS answer start a duplicate one.
	if state.session == nil && !state.connected && !state.online && !action.markOffline &&
		(now.Sub(state.lastSeen) > forgetAfter) {
		action.forget = true
	}
	return action
}

// sweepDevices applies one expiry pass at now. It only changes the UI online
// flag; it never cancels a session or clears state.session. Session lifetime
// belongs to session.run. Logs are emitted only on real state transitions.
func (c *Client) sweepDevices(now time.Time) bool {
	changed := false
	var offlineLogs []string
	c.mu.Lock()
	for id, state := range c.devices {
		action := evaluateDeviceExpiry(state, now, deviceOnlineTTL, deviceForgetAfter)
		if action.markOffline {
			age := now.Sub(state.lastSeen).Round(time.Second)
			offlineLogs = append(offlineLogs, fmt.Sprintf("lyra: device %s offline via expire after %s without mDNS/session traffic", id, age))
			state.online = false
			changed = true
		}
		if action.forget {
			delete(c.devices, id)
			changed = true
		}
	}
	c.mu.Unlock()
	for _, line := range offlineLogs {
		c.logf("%s", line)
	}
	if changed {
		c.emitStatus()
	}
	return changed
}

// expireDevices runs the periodic presence sweep. It only toggles the UI
// online flag; authenticated sessions are left alone.
func (c *Client) expireDevices(ctx context.Context) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		c.sweepDevices(time.Now())
	}
}

func newSession(client *Client, device discoveredDevice, creds *credentials) *session {
	sequence := uint8(1)
	if value, err := randomBytes(1); err == nil {
		sequence = value[0]%127 + 1
	}
	sess := &session{
		client:    client,
		id:        device.ID,
		creds:     creds,
		sequence:  sequence,
		out:       make(chan queuedFrame, sessionQueue),
		auxOut:    make(chan queuedFrame, sessionQueue),
		nextLocal: 2,
	}
	sess.setTarget(device)
	return sess
}

func targetIdentity(target sessionTarget) string {
	first := ""
	if len(target.ips) > 0 {
		first = target.ips[0].String()
	}
	return strings.Join([]string{target.host, strconv.Itoa(target.port), first}, "|")
}

// setTarget updates the endpoint. Fallback addresses can appear later via
// mDNS without disturbing a healthy session; only a changed primary endpoint
// forces a reconnect.
func (s *session) setTarget(device discoveredDevice) {
	target := sessionTarget{
		host: device.Host,
		port: device.Port,
		ips:  append([]net.IP(nil), device.IPs...),
	}
	name := targetIdentity(target)

	s.mu.Lock()
	changed := s.targetName != name
	s.target = target
	s.targetName = name
	conn := s.conn
	s.mu.Unlock()

	if changed {
		s.client.debugf("lyra: session %s target updated to %s port=%d ips=%v (existing conn=%v)", s.id, target.host, target.port, target.ips, conn != nil)
	}
	if changed && conn != nil {
		_ = conn.Close()
	}
}

func (s *session) targetSnapshot() sessionTarget {
	s.mu.Lock()
	defer s.mu.Unlock()
	return sessionTarget{
		host: s.target.host,
		port: s.target.port,
		ips:  append([]net.IP(nil), s.target.ips...),
	}
}

func (s *session) setConn(conn *net.UDPConn) {
	s.mu.Lock()
	s.conn = conn
	s.mu.Unlock()
}

func (s *session) clearConn(conn *net.UDPConn) {
	s.mu.Lock()
	if s.conn == conn {
		s.conn = nil
	}
	s.mu.Unlock()
}

func (s *session) currentGeneration() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.generation
}

func (s *session) setConnected(key []byte) {
	s.mu.Lock()
	s.connected = true
	s.key = append([]byte(nil), key...)
	s.generation++
	s.mu.Unlock()
	s.client.updateSessionState(s, true, nil)
}

func (s *session) setDisconnected(err error) {
	s.mu.Lock()
	wasConnected := s.connected
	s.connected = false
	s.key = nil
	s.peerCert = nil
	s.generation++
	s.offerSeqSent = 0
	s.mu.Unlock()
	s.discardQueue()
	if wasConnected || err != nil {
		s.client.updateSessionState(s, false, err)
	}
}

func (s *session) discardQueue() {
	for {
		select {
		case <-s.out:
		default:
			return
		}
	}
}

// queueText encrypts with the current session key. The generation tag makes
// sure a frame built just before a disconnect can never be replayed on a new
// session key after reconnect.
func (s *session) queueText(ctx context.Context, text string) error {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	s.mu.Lock()
	if !s.connected || len(s.key) != 32 {
		s.mu.Unlock()
		return errors.New("lyra: session is not connected")
	}
	sequence := (s.sequence % 127) + 1
	s.sequence = sequence
	key := append([]byte(nil), s.key...)
	generation := s.generation
	s.mu.Unlock()

	frame, err := textFrame(key, text, sequence)
	if err != nil {
		return err
	}
	select {
	case s.out <- queuedFrame{data: frame, generation: generation}:
	default:
		return errors.New("lyra: session send queue is full")
	}

	s.mu.Lock()
	s.lastText = text
	s.mu.Unlock()
	return nil
}

func (s *session) deliverText(text string) {
	s.mu.Lock()
	duplicate := s.lastText == text
	if !duplicate {
		s.lastText = text
	}
	s.mu.Unlock()
	if duplicate {
		return
	}
	s.client.logf("lyra: received text from %s (%d bytes)", s.id, len(text))
	if callback := s.client.opts.OnText; callback != nil {
		callback(text)
	}
}

func (s *session) run(ctx context.Context) {
	backoff := reconnectMin
	for ctx.Err() == nil {
		started := time.Now()
		err := s.connectAndServe(ctx)
		if ctx.Err() != nil {
			// Quiet shutdown: do not surface context cancellation as a
			// connection error in the UI.
			s.setDisconnected(nil)
			return
		}
		s.setDisconnected(err)
		if time.Since(started) > 30*time.Second {
			backoff = reconnectMin
		}
		s.client.logf("lyra: session %s: %v; retrying in %s", s.id, err, backoff)
		if !sleepContext(ctx, backoff) {
			return
		}
		if backoff < reconnectMax {
			backoff *= 2
			if backoff > reconnectMax {
				backoff = reconnectMax
			}
		}
	}
}

// connectAndServe runs one authenticated connection attempt. It never returns
// nil: every exit is a disconnect reason for the backoff loop.
func (s *session) connectAndServe(ctx context.Context) error {
	target := s.targetSnapshot()
	conn, err := dialDevice(ctx, target)
	if err != nil {
		return err
	}
	s.setConn(conn)
	s.client.debugf("lyra: session %s socket local=%v remote=%v", s.id, conn.LocalAddr(), conn.RemoteAddr())
	defer func() {
		s.clearConn(conn)
		_ = conn.Close()
	}()

	attemptCtx, cancelAttempt := context.WithCancel(ctx)
	defer cancelAttempt()
	defer s.stopFetch()
	defer s.stopInboundFileService()
	defer func() {
		if share := s.shareSnapshot(); share != nil {
			s.client.logf("lyra: session %s closing with active share task; aborting it", s.id)
		}
		s.stopShare()
		s.client.debugf("lyra: session %s connection cleanup done", s.id)
	}()

	transport := newTransport(conn)
	handshake, err := newHandshake(s.creds)
	if err != nil {
		return err
	}
	request, err := handshake.requestFrame(time.Now())
	if err != nil {
		return err
	}
	if err := transport.send(request); err != nil {
		return err
	}

	host := target.host
	if len(target.ips) > 0 {
		host = target.ips[0].String()
	}
	s.client.logf("lyra: connecting to %s at %s:%d", s.id, host, target.port)

	s.discardQueue()
	deadline := time.Now().Add(handshakeTimeout)
	lastReceived := time.Now()
	lastProbe := time.Now()
	connected := false

	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if connected {
			generation := s.currentGeneration()
			for {
				sent := false
				select {
				case queued := <-s.out:
					sent = true
					if queued.generation != generation {
						continue
					}
					if err := transport.send(queued.data); err != nil {
						return err
					}
				default:
				}
				select {
				case aux := <-s.auxOut:
					sent = true
					if aux.generation != generation {
						continue
					}
					if err := transport.send(aux.data); err != nil {
						return err
					}
				default:
				}
				if !sent {
					break
				}
			}
		}

		if connected {
			// Native file transfers run their own TCP/UDP channels; their
			// progress also keeps the main session alive, matching the
			// reference client's share-activity tracking.
			if share := s.shareSnapshot(); share != nil {
				if at := share.activity(); !at.IsZero() && at.After(lastReceived) {
					lastReceived = at
				}
			}
		}
		now := time.Now()
		if !connected && !now.Before(deadline) {
			return errors.New("lyra: phone authentication timed out")
		}
		if connected {
			idle := now.Sub(lastReceived)
			switch phoneHealthAt(idle) {
			case phoneTimedOut:
				s.client.setDeviceHealth(s.id, DeviceHealthStale)
				return fmt.Errorf("lyra: phone connection timed out after %s without packets", sessionTimeoutAfter)
			case phoneStale:
				s.client.setDeviceHealth(s.id, DeviceHealthStale)
			default:
				s.client.setDeviceHealth(s.id, DeviceHealthHealthy)
			}
			if handshake.networkReady && phoneProbeDue(idle, now.Sub(lastProbe)) {
				probe, err := handshake.networkingProbe()
				if err != nil {
					return err
				}
				if err := transport.send(probe); err != nil {
					return err
				}
				lastProbe = now
				s.client.debugf("lyra: keepalive probe sent to %s after %s idle", s.id, idle)
			}
		}
		poll := transportPoll
		if connected && s.hasActiveFetch() {
			poll = richFetchPoll
		}
		waitUntil := now.Add(poll)
		if connected {
			for _, next := range []time.Time{
				lastReceived.Add(sessionStaleAfter),
				lastReceived.Add(sessionTimeoutAfter),
			} {
				if next.After(now) && next.Before(waitUntil) {
					waitUntil = next
				}
			}
			if handshake.networkReady {
				probeAt := lastReceived.Add(sessionProbeAfter)
				if at := lastProbe.Add(sessionProbeAfter); at.After(probeAt) {
					probeAt = at
				}
				if probeAt.After(now) && probeAt.Before(waitUntil) {
					waitUntil = probeAt
				}
			}
		}
		if !connected && deadline.Before(waitUntil) {
			waitUntil = deadline
		}

		message, err := transport.receive(waitUntil)
		if err != nil {
			return err
		}
		if message == nil {
			continue
		}
		lastReceived = time.Now()
		s.client.touchDevice(s.id)

		kind, body, err := decodeFrame(message)
		if err != nil {
			s.client.logf("lyra: ignoring malformed frame (%d bytes)", len(message))
			continue
		}
		if s.client.opts.DebugFrames {
			sample := body
			if len(sample) > 160 {
				sample = sample[:160]
			}
			s.client.logf("lyra: frame 0x%02x from %s (%d bytes) body=%x", kind, s.id, len(message), sample)
		}
		if s.routeShareFrame(kind, body, handshake) {
			continue
		}
		if s.routeFetchFrame(kind, body) {
			continue
		}
		out, event, err := handshake.handle(kind, body)
		if err != nil {
			return err
		}
		if event.inboundFileIssue != "" {
			s.client.logf("lyra: ignoring invalid inbound clipboard file channel from %s: %s", s.id, event.inboundFileIssue)
		}
		var inboundLocal uint8
		var inboundReply []byte
		if event.inboundFile != nil {
			s.stopInboundFileService()
			inboundLocal = s.allocateLocal()
			reply, replyErr := handshake.buildInboundFileReply(event.inboundFile, inboundLocal)
			if replyErr != nil {
				s.client.logf("lyra: clipboard file channel reply for %s failed: %v", s.id, replyErr)
			} else {
				inboundReply = reply
				out = append(out, reply)
			}
		}
		for _, frame := range out {
			if err := transport.send(frame); err != nil {
				return err
			}
		}
		if event.connected && !connected {
			connected = true
			s.setConnected(handshake.sessionKey)
			s.mu.Lock()
			s.peerCert = handshake.peerCert
			s.mu.Unlock()
			s.client.logf("lyra: session %s authenticated", s.id)
			s.announceCurrentOffer()
		}
		if event.inboundFile != nil && len(inboundReply) > 0 {
			s.startInboundFileService(attemptCtx, handshake, conn, s.currentGeneration(), event.inboundFile, inboundLocal)
		}
		if event.gotText || event.unsupported || event.fetch != nil {
			// Every new clipboard advertisement supersedes earlier work.
			if s.hasActiveFetch() {
				s.client.logf("lyra: clipboard fetch from %s superseded by newer metadata", s.id)
			}
			s.stopFetch()
		}
		if event.fetch != nil {
			s.startRichFetch(attemptCtx, handshake, conn, s.currentGeneration(), event.fetch)
		}
		if event.gotText {
			s.deliverText(event.text)
		}
		if event.unsupported {
			s.client.logf("lyra: clipboard content from %s is not supported inline text; ignored (%s)", s.id, event.unsupportedDetail)
		}
	}
}

// dialDevice tries the mDNS A/AAAA addresses first, then falls back to
// resolving the advertised host name.
func dialDevice(ctx context.Context, target sessionTarget) (*net.UDPConn, error) {
	var firstErr error
	for _, ip := range target.ips {
		if ip == nil || ip.IsUnspecified() {
			continue
		}
		conn, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: ip, Port: target.port})
		if err == nil {
			return conn, nil
		}
		firstErr = err
	}
	lookupCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(lookupCtx, target.host)
	if err != nil {
		if firstErr != nil {
			return nil, firstErr
		}
		return nil, err
	}
	for _, addr := range addrs {
		if addr.IP == nil || addr.IP.IsLoopback() || addr.IP.IsUnspecified() {
			continue
		}
		conn, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: addr.IP, Port: target.port})
		if err == nil {
			return conn, nil
		}
		firstErr = err
	}
	if firstErr != nil {
		return nil, firstErr
	}
	return nil, fmt.Errorf("lyra: no usable address for %s", target.host)
}
