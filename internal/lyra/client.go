package lyra

import (
	"context"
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
	sessionIdle      = 120 * time.Second
	// A device is marked offline when neither mDNS announcements nor session
	// packets have been seen for this long, and forgotten after a while so
	// the device list does not grow forever.
	deviceOnlineTTL   = 45 * time.Second
	deviceForgetAfter = 10 * time.Minute
	reconnectMin      = time.Second
	reconnectMax      = 30 * time.Second
	sessionQueue      = 32
)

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
}

type deviceState struct {
	id         string
	name       string
	model      string
	address    string
	deviceType uint8
	connected  bool
	online     bool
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

	mu         sync.Mutex
	target     sessionTarget
	targetName string
	conn       *net.UDPConn
	connected  bool
	key        []byte
	generation uint64
	sequence   uint8
	lastText   string
	out        chan queuedFrame
}

func New(opts Options) *Client {
	return &Client{
		opts:    opts,
		devices: make(map[string]*deviceState),
	}
}

func (c *Client) logf(format string, args ...any) {
	if c != nil && c.opts.Logf != nil {
		c.opts.Logf(format, args...)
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

	<-runCtx.Done()
	c.wg.Wait()

	c.mu.Lock()
	c.running = false
	c.ctx = nil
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
		})
	}
	lastErr := c.lastErr
	c.mu.Unlock()
	sort.Slice(devices, func(i, j int) bool { return devices[i].ID < devices[j].ID })
	callback(Status{Devices: devices, LastError: lastErr})
}

func (c *Client) updateSessionState(s *session, connected bool, err error) {
	c.mu.Lock()
	state := c.devices[s.id]
	if state == nil || state.session != s {
		c.mu.Unlock()
		return
	}
	state.connected = connected
	if connected {
		state.online = true
		state.lastSeen = time.Now()
		c.lastErr = ""
	} else if err != nil {
		c.lastErr = err.Error()
	}
	c.mu.Unlock()
	c.emitStatus()
}

// handleDiscovered registers or refreshes a phone and starts its session once.
func (c *Client) handleDiscovered(device discoveredDevice) {
	c.mu.Lock()
	if !c.running || c.ctx == nil || c.ctx.Err() != nil {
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
	state.lastSeen = time.Now()
	if !state.online {
		state.online = true
		changed = true
	}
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
	if state != nil {
		state.lastSeen = time.Now()
		if !state.online {
			state.online = true
			changed = true
		}
	}
	c.mu.Unlock()
	if changed {
		c.emitStatus()
	}
}

// expireDevices marks devices offline when neither mDNS nor session traffic
// arrives for deviceOnlineTTL, and forgets them after deviceForgetAfter.
func (c *Client) expireDevices(ctx context.Context) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		now := time.Now()
		changed := false
		c.mu.Lock()
		for id, state := range c.devices {
			if state.online && now.Sub(state.lastSeen) > deviceOnlineTTL {
				state.online = false
				state.connected = false
				if state.cancel != nil {
					state.cancel()
					state.cancel = nil
				}
				state.session = nil
				changed = true
			}
			if !state.online && now.Sub(state.lastSeen) > deviceForgetAfter {
				delete(c.devices, id)
				changed = true
			}
		}
		c.mu.Unlock()
		if changed {
			c.emitStatus()
		}
	}
}

func newSession(client *Client, device discoveredDevice, creds *credentials) *session {
	sequence := uint8(1)
	if value, err := randomBytes(1); err == nil {
		sequence = value[0]%127 + 1
	}
	sess := &session{
		client:   client,
		id:       device.ID,
		creds:    creds,
		sequence: sequence,
		out:      make(chan queuedFrame, sessionQueue),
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
	s.generation++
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
	defer func() {
		s.clearConn(conn)
		_ = conn.Close()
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
	connected := false

	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if connected {
			generation := s.currentGeneration()
			for {
				select {
				case queued := <-s.out:
					if queued.generation != generation {
						continue
					}
					if err := transport.send(queued.data); err != nil {
						return err
					}
					continue
				default:
				}
				break
			}
		}

		now := time.Now()
		if !connected && now.After(deadline) {
			return errors.New("lyra: phone authentication timed out")
		}
		if connected && now.Sub(lastReceived) > sessionIdle {
			return errors.New("lyra: phone connection timed out")
		}
		waitUntil := now.Add(transportPoll)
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
		out, event, err := handshake.handle(kind, body)
		if err != nil {
			return err
		}
		for _, frame := range out {
			if err := transport.send(frame); err != nil {
				return err
			}
		}
		if event.connected && !connected {
			connected = true
			s.setConnected(handshake.sessionKey)
			s.client.logf("lyra: session %s authenticated", s.id)
		}
		if event.gotText {
			s.deliverText(event.text)
		}
		if event.unsupported {
			s.client.logf("lyra: clipboard content from %s is not inline text; ignored (%s)", s.id, event.unsupportedDetail)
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
