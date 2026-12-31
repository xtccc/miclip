package lyra

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestSendTextWithoutSessionsReturnsNil(t *testing.T) {
	client := New(Options{})
	if devices := client.Devices(); len(devices) != 0 {
		t.Fatalf("devices = %v", devices)
	}
	if err := client.SendText(context.Background(), "hello"); err != nil {
		t.Fatalf("SendText without sessions: %v", err)
	}
}

func TestSendTextValidatesInlineLimit(t *testing.T) {
	client := New(Options{})
	if err := client.SendText(context.Background(), ""); err == nil {
		t.Fatal("accepted empty text")
	}
	if err := client.SendText(context.Background(), string([]byte{0xff})); err == nil {
		t.Fatal("accepted invalid UTF-8")
	}
	if err := client.SendText(context.Background(), strings.Repeat("x", maxInlineText+1)); err == nil {
		t.Fatal("accepted text beyond the inline limit")
	}
	if err := client.SendText(context.Background(), strings.Repeat("x", maxInlineText)); err != nil {
		t.Fatalf("rejected text at the inline limit: %v", err)
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := client.SendText(canceled, "hello"); err == nil {
		t.Fatal("accepted a canceled context")
	}
}

func TestNewClientDefaults(t *testing.T) {
	client := New(Options{})
	if client == nil || client.devices == nil {
		t.Fatal("New did not initialize the client")
	}
	// Callbacks are optional; these must not panic.
	client.logf("test %d", 1)
	client.emitStatus()
	if err := (*Client)(nil).Run(context.Background()); err == nil {
		t.Fatal("nil client Run returned nil")
	}
}

type logRecorder struct {
	mu    sync.Mutex
	lines []string
}

func (r *logRecorder) logf(format string, args ...any) {
	r.mu.Lock()
	r.lines = append(r.lines, fmt.Sprintf(format, args...))
	r.mu.Unlock()
}

func (r *logRecorder) count(substr string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, line := range r.lines {
		if strings.Contains(line, substr) {
			n++
		}
	}
	return n
}

func TestIsDeviceOnline(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	ttl := 180 * time.Second
	cases := []struct {
		name      string
		connected bool
		lastSeen  time.Time
		want      bool
	}{
		{"connected despite long silence", true, now.Add(-10 * time.Minute), true},
		{"connected with zero lastSeen", true, time.Time{}, true},
		{"disconnected within TTL", false, now.Add(-179 * time.Second), true},
		{"disconnected at TTL boundary", false, now.Add(-ttl), true},
		{"disconnected past TTL", false, now.Add(-ttl - time.Second), false},
		{"disconnected never seen", false, time.Time{}, false},
	}
	for _, tc := range cases {
		if got := isDeviceOnline(tc.connected, tc.lastSeen, now, ttl); got != tc.want {
			t.Errorf("%s: isDeviceOnline = %v, want %v", tc.name, got, tc.want)
		}
	}
	if deviceOnlineTTL < 120*time.Second || deviceOnlineTTL > 180*time.Second {
		t.Fatalf("deviceOnlineTTL = %s, want within 120s..180s", deviceOnlineTTL)
	}
	if sessionProbeAfter != 15*time.Second || sessionStaleAfter != 30*time.Second || sessionTimeoutAfter != 45*time.Second {
		t.Fatalf("keepalive thresholds = %s/%s/%s, want 15s/30s/45s",
			sessionProbeAfter, sessionStaleAfter, sessionTimeoutAfter)
	}
}

func TestPhoneHealthThresholds(t *testing.T) {
	if !phoneProbeDue(sessionProbeAfter, sessionProbeAfter) {
		t.Fatal("probe should be due when idle and probe intervals elapsed")
	}
	if phoneProbeDue(sessionProbeAfter-time.Millisecond, sessionProbeAfter) {
		t.Fatal("probe fired before idle threshold")
	}
	if phoneProbeDue(sessionStaleAfter, sessionProbeAfter-time.Millisecond) {
		t.Fatal("probe was not rate limited by last probe time")
	}
	if got := phoneHealthAt(sessionStaleAfter - time.Millisecond); got != phoneHealthy {
		t.Fatalf("health before stale threshold = %v, want healthy", got)
	}
	if got := phoneHealthAt(sessionStaleAfter); got != phoneStale {
		t.Fatalf("health at stale threshold = %v, want stale", got)
	}
	if got := phoneHealthAt(sessionTimeoutAfter); got != phoneTimedOut {
		t.Fatalf("health at timeout threshold = %v, want timed out", got)
	}
}

func TestSetDeviceHealthTransitionsAndLogsOnce(t *testing.T) {
	logs := &logRecorder{}
	client := New(Options{Logf: logs.logf})
	client.devices["AAAA"] = &deviceState{id: "AAAA", connected: true, online: true, health: DeviceHealthHealthy}

	client.setDeviceHealth("AAAA", DeviceHealthStale)
	if got := client.devices["AAAA"].health; got != DeviceHealthStale {
		t.Fatalf("health = %q, want stale", got)
	}
	client.setDeviceHealth("AAAA", DeviceHealthStale)
	if logs.count("connection stale") != 1 {
		t.Fatalf("stale log count = %d, want 1", logs.count("connection stale"))
	}
	client.setDeviceHealth("AAAA", DeviceHealthHealthy)
	client.setDeviceHealth("AAAA", DeviceHealthHealthy)
	if got := client.devices["AAAA"].health; got != DeviceHealthHealthy {
		t.Fatalf("health = %q, want healthy", got)
	}
	if logs.count("connection healthy") != 1 {
		t.Fatalf("healthy log count = %d, want 1", logs.count("connection healthy"))
	}
}

func TestSessionKeepaliveProbesThenMarksStaleAndTimesOut(t *testing.T) {
	oldProbe, oldStale, oldTimeout, oldDebug := sessionProbeAfter, sessionStaleAfter, sessionTimeoutAfter, debugLogging
	sessionProbeAfter, sessionStaleAfter, sessionTimeoutAfter, debugLogging = 250*time.Millisecond, 600*time.Millisecond, 900*time.Millisecond, true
	t.Cleanup(func() {
		sessionProbeAfter, sessionStaleAfter, sessionTimeoutAfter, debugLogging = oldProbe, oldStale, oldTimeout, oldDebug
	})

	phone := newFakePhone(t, fakePhoneNoClipboard)
	logs := &syncLogRecorder{}
	_, done, _ := startSessionWithFakePhone(t, phone, logs)
	waitForLog(t, logs, "session 01020304 authenticated", 5*time.Second, phone)
	waitForLog(t, logs, "keepalive probe sent", 5*time.Second, phone)
	waitForLog(t, logs, "connection stale", 5*time.Second, phone)

	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "connection timed out after") {
			t.Fatalf("connectAndServe error = %v, want keepalive timeout", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("session did not time out after silent phone\nlogs:\n%s", logs.String())
	}
	if got := strings.Count(logs.String(), "connection stale"); got != 1 {
		t.Fatalf("stale log count = %d, want 1\nlogs:\n%s", got, logs.String())
	}
}

func TestEvaluateDeviceExpiry(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	ttl := 180 * time.Second
	forgetAfter := 10 * time.Minute
	running := &session{id: "A"}

	cases := []struct {
		name  string
		state *deviceState
		want  deviceExpiry
	}{
		{
			name:  "connected session never expires",
			state: &deviceState{online: true, connected: true, lastSeen: now.Add(-time.Hour), session: running},
			want:  deviceExpiry{},
		},
		{
			name:  "disconnected within ttl stays online",
			state: &deviceState{online: true, connected: false, lastSeen: now.Add(-ttl), session: running},
			want:  deviceExpiry{},
		},
		{
			name:  "disconnected past ttl marked offline",
			state: &deviceState{online: true, connected: false, lastSeen: now.Add(-ttl - time.Second), session: running},
			want:  deviceExpiry{markOffline: true},
		},
		{
			name:  "offline device with session is not forgotten",
			state: &deviceState{online: false, connected: false, lastSeen: now.Add(-forgetAfter - time.Hour), session: running},
			want:  deviceExpiry{},
		},
		{
			name:  "offline device without session is forgotten",
			state: &deviceState{online: false, connected: false, lastSeen: now.Add(-forgetAfter - time.Second)},
			want:  deviceExpiry{forget: true},
		},
		{
			name:  "fresh offline device remains",
			state: &deviceState{online: false, connected: false, lastSeen: now.Add(-time.Minute)},
			want:  deviceExpiry{},
		},
	}
	for _, tc := range cases {
		if got := evaluateDeviceExpiry(tc.state, now, ttl, forgetAfter); got != tc.want {
			t.Errorf("%s: evaluateDeviceExpiry = %+v, want %+v", tc.name, got, tc.want)
		}
	}
}

func TestSweepKeepsConnectedDeviceOnlineWithoutCanceling(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	logs := &logRecorder{}
	client := New(Options{Logf: logs.logf})
	sess := &session{id: "AAAA"}
	canceled := false
	state := &deviceState{
		id:        "AAAA",
		online:    true,
		connected: true,
		lastSeen:  now.Add(-10 * time.Minute),
		session:   sess,
		cancel:    func() { canceled = true },
	}
	client.devices["AAAA"] = state

	if client.sweepDevices(now) {
		t.Fatal("sweep changed state of a connected device")
	}
	if client.sweepDevices(now.Add(6 * time.Hour)) {
		t.Fatal("sweep changed state of a long-silent connected device")
	}
	if canceled {
		t.Fatal("sweep canceled the session of a connected device")
	}
	if state.session != sess {
		t.Fatal("sweep dropped state.session of a connected device")
	}
	if !state.online || !state.connected {
		t.Fatalf("connected device offline: online=%v connected=%v", state.online, state.connected)
	}
	if client.devices["AAAA"] != state {
		t.Fatal("connected device was removed from the device table")
	}
	if logs.count("offline") != 0 {
		t.Fatal("sweep logged an offline transition for a connected device")
	}
}

func TestSweepMarksDisconnectedOfflineOnceAndKeepsSession(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	logs := &logRecorder{}
	client := New(Options{Logf: logs.logf})
	sess := &session{id: "BBBB"}
	canceled := false
	state := &deviceState{
		id:        "BBBB",
		online:    true,
		connected: false,
		lastSeen:  now.Add(-deviceOnlineTTL - time.Second),
		session:   sess,
		cancel:    func() { canceled = true },
	}
	client.devices["BBBB"] = state

	if !client.sweepDevices(now) {
		t.Fatal("sweep did not mark a disconnected device offline after TTL")
	}
	if state.online {
		t.Fatal("disconnected device still online after TTL")
	}
	if canceled {
		t.Fatal("sweep canceled a session while expiring presence")
	}
	if state.session != sess {
		t.Fatal("sweep cleared state.session while expiring presence")
	}
	if logs.count("offline via expire") != 1 {
		t.Fatalf("offline via expire log count = %d, want 1", logs.count("offline via expire"))
	}

	// Repeated sweeps must neither re-log nor delete the state backing the
	// still-running session, even long after deviceForgetAfter.
	for i := 0; i < 3; i++ {
		if client.sweepDevices(now.Add(time.Duration(i+1) * 2 * time.Second)) {
			t.Fatal("sweep reported a change for an already-offline device")
		}
	}
	if client.sweepDevices(now.Add(deviceForgetAfter + time.Hour)) {
		t.Fatal("sweep reported a change long after offline")
	}
	if logs.count("offline via expire") != 1 {
		t.Fatalf("offline log repeated: count = %d", logs.count("offline via expire"))
	}
	if client.devices["BBBB"] != state || state.session != sess {
		t.Fatal("device state or session pointer was dropped while the session is retained")
	}
}

func TestSweepForgetsOnlyDevicelessEntries(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	client := New(Options{})
	client.devices["gone"] = &deviceState{
		id:       "gone",
		online:   false,
		lastSeen: now.Add(-deviceForgetAfter - time.Second),
	}
	client.devices["live"] = &deviceState{
		id:       "live",
		online:   false,
		lastSeen: now.Add(-deviceForgetAfter - time.Second),
		session:  &session{id: "live"},
	}
	if !client.sweepDevices(now) {
		t.Fatal("sweep did not forget an offline device without a session")
	}
	if _, ok := client.devices["gone"]; ok {
		t.Fatal("offline device without session was not forgotten")
	}
	if _, ok := client.devices["live"]; !ok {
		t.Fatal("device with a retained session was forgotten")
	}
}

func TestTouchAndSessionAuthMarkOnlineWithSessionSource(t *testing.T) {
	logs := &logRecorder{}
	client := New(Options{Logf: logs.logf})
	old := time.Now().Add(-time.Hour)
	state := &deviceState{id: "CCCC", lastSeen: old}
	client.devices["CCCC"] = state

	client.touchDevice("CCCC")
	if !state.online {
		t.Fatal("touchDevice did not mark the device online")
	}
	if time.Since(state.lastSeen) > time.Second {
		t.Fatal("touchDevice did not refresh lastSeen")
	}
	if logs.count("online via session") != 1 {
		t.Fatalf("online via session log count = %d, want 1", logs.count("online via session"))
	}
	client.touchDevice("CCCC")
	if logs.count("online via session") != 1 {
		t.Fatal("touchDevice logged on every frame instead of on transition")
	}

	state.online = false
	state.connected = false
	state.lastSeen = old
	sess := &session{id: "CCCC", client: client}
	state.session = sess
	client.updateSessionState(sess, true, nil)
	if !state.online || !state.connected {
		t.Fatal("session authentication did not mark the device online and connected")
	}
	if time.Since(state.lastSeen) > time.Second {
		t.Fatal("session authentication did not refresh lastSeen")
	}
	if logs.count("online via session") != 2 {
		t.Fatalf("online via session log count after auth = %d, want 2", logs.count("online via session"))
	}

	// A disconnect must not flip the UI offline immediately.
	state.lastSeen = time.Now()
	client.updateSessionState(sess, false, nil)
	if !state.online {
		t.Fatal("disconnect marked the device offline immediately")
	}
	if state.connected {
		t.Fatal("disconnect left the device connected")
	}
}

func TestHandleDiscoveredRefreshesLastSeenAndStartsOneSession(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	logs := &logRecorder{}
	client := New(Options{Logf: logs.logf})
	client.running = true
	client.ctx = ctx
	client.creds = &credentials{}
	device := discoveredDevice{
		ID:         "01020304",
		DeviceType: 1,
		Model:      "Test",
		Host:       "phone.local",
		Port:       4660,
		IPs:        []net.IP{net.ParseIP("192.0.2.9")},
	}

	client.handleDiscovered(device)
	state := client.devices[device.ID]
	if state == nil {
		t.Fatal("handleDiscovered did not register the device")
	}
	if state.session == nil {
		t.Fatal("handleDiscovered did not start a session")
	}
	first := state.session
	if !state.online {
		t.Fatal("handleDiscovered did not mark the device online")
	}
	if time.Since(state.lastSeen) > time.Second {
		t.Fatal("handleDiscovered did not refresh lastSeen")
	}
	if logs.count("online via mDNS") != 1 {
		t.Fatalf("online via mDNS log count = %d, want 1", logs.count("online via mDNS"))
	}

	state.lastSeen = time.Now().Add(-time.Minute)
	for i := 0; i < 5; i++ {
		client.handleDiscovered(device)
		if client.devices[device.ID].session != first {
			t.Fatal("repeated mDNS answers replaced the session")
		}
	}
	if len(client.devices) != 1 {
		t.Fatalf("device table size = %d, want 1", len(client.devices))
	}
	if time.Since(state.lastSeen) > time.Second {
		t.Fatal("repeated discovery did not refresh lastSeen")
	}
	if logs.count("online via mDNS") != 1 {
		t.Fatalf("online via mDNS logged %d times, want only on transition", logs.count("online via mDNS"))
	}

	cancel()
	client.wg.Wait()
}
