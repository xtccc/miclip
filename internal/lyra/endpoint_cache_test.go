package lyra

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func cachedTestDevice(id string, ip string, port int, model string) discoveredDevice {
	return discoveredDevice{
		ID:         id,
		DeviceType: 1,
		Model:      model,
		Host:       "phone.local",
		Port:       port,
		IPs:        []net.IP{net.ParseIP(ip)},
	}
}

func TestEndpointCacheEncodeDecodeRoundTrip(t *testing.T) {
	seen := time.Unix(1_700_000_000, 0).UTC()
	entries := []cachedEndpoint{
		{
			ID:         "01020304",
			Host:       "phone.local",
			Port:       4660,
			IPs:        []string{"192.0.2.9", "2001:db8::9"},
			DeviceType: 1,
			Model:      "Xiaomi 15",
			LastSeen:   seen,
		},
	}
	data, err := encodeEndpointCache(entries)
	if err != nil {
		t.Fatalf("encodeEndpointCache: %v", err)
	}

	// The on-disk shape must contain LAN discovery fields only.
	var raw struct {
		Version   int                      `json:"version"`
		Endpoints []map[string]interface{} `json:"endpoints"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatalf("encoded cache is not JSON: %v", err)
	}
	if raw.Version != endpointCacheVersion {
		t.Fatalf("version = %d, want %d", raw.Version, endpointCacheVersion)
	}
	if len(raw.Endpoints) != 1 {
		t.Fatalf("endpoints = %d, want 1", len(raw.Endpoints))
	}
	allowed := map[string]bool{
		"id": true, "host": true, "port": true, "ips": true,
		"deviceType": true, "model": true, "lastSeen": true,
	}
	for key := range raw.Endpoints[0] {
		if !allowed[key] {
			t.Fatalf("cache record carries unexpected field %q", key)
		}
	}
	for _, secret := range []string{"token", "secret", "privateKey", "serviceToken", "password"} {
		if strings.Contains(strings.ToLower(string(data)), strings.ToLower(secret)) {
			t.Fatalf("cache contains credential-like field %q", secret)
		}
	}

	decoded := decodeEndpointCache(data)
	if len(decoded) != 1 {
		t.Fatalf("decoded %d entries, want 1", len(decoded))
	}
	got := decoded[0]
	if got.ID != "01020304" || got.Host != "phone.local" || got.Port != 4660 || got.DeviceType != 1 || got.Model != "Xiaomi 15" {
		t.Fatalf("decoded entry = %+v", got)
	}
	if len(got.IPs) != 2 || got.IPs[0] != "192.0.2.9" || got.IPs[1] != "2001:db8::9" {
		t.Fatalf("decoded ips = %v", got.IPs)
	}
	if !got.LastSeen.Equal(seen) {
		t.Fatalf("decoded lastSeen = %s, want %s", got.LastSeen, seen)
	}

	// IPv6-only entries survive; IPv4 is ordered first when both exist.
	ordered, err := encodeEndpointCache([]cachedEndpoint{{
		ID:       "0A0B0C0D",
		Host:     "tablet.local",
		Port:     5000,
		IPs:      []string{"2001:db8::a", "192.0.2.10"},
		LastSeen: seen,
	}})
	if err != nil {
		t.Fatalf("encodeEndpointCache(ordered): %v", err)
	}
	decoded = decodeEndpointCache(ordered)
	if len(decoded) != 1 || len(decoded[0].IPs) != 2 || decoded[0].IPs[0] != "192.0.2.10" {
		t.Fatalf("ordered ips = %+v", decoded)
	}
}

func TestDecodeEndpointCacheIgnoresBrokenInput(t *testing.T) {
	cases := map[string][]byte{
		"empty":       nil,
		"whitespace":  []byte("  \n"),
		"garbage":     []byte("not json"),
		"truncated":   []byte(`{"version":1,"endpoints":[{"id":"0102`),
		"wrong type":  []byte(`[]`),
		"no version":  []byte(`{"endpoints":[]}`),
		"old version": []byte(`{"version":0,"endpoints":[]}`),
		"new version": []byte(`{"version":99,"endpoints":[]}`),
		"oversized":   []byte(strings.Repeat("x", endpointCacheMaxBytes+1)),
	}
	for name, data := range cases {
		if got := decodeEndpointCache(data); len(got) != 0 {
			t.Errorf("%s: decoded %+v, want no entries", name, got)
		}
	}

	// Individual bad records are dropped while good ones survive.
	data := []byte(`{
		"version": 1,
		"endpoints": [
			{"id":"ZZZZZZZZ","host":"phone.local","port":4660,"ips":["192.0.2.9"],"lastSeen":"2023-11-14T22:13:20Z"},
			{"id":"01020304","host":"phone.local","port":0,"ips":["192.0.2.9"],"lastSeen":"2023-11-14T22:13:20Z"},
			{"id":"01020304","host":"phone.local","port":4660,"ips":["127.0.0.1","::1"],"lastSeen":"2023-11-14T22:13:20Z"},
			{"id":"0a0b0c0d","host":"tablet.local","port":5000,"ips":["192.0.2.10"],"lastSeen":"2023-11-14T22:13:20Z"}
		]
	}`)
	got := decodeEndpointCache(data)
	if len(got) != 1 || got[0].ID != "0A0B0C0D" || got[0].IPs[0] != "192.0.2.10" {
		t.Fatalf("decoded mixed cache = %+v", got)
	}

	// Unknown fields are ignored, not copied into the result.
	withExtra := []byte(`{"version":1,"endpoints":[{"id":"01020304","host":"phone.local","port":4660,"ips":["192.0.2.9"],"model":"Phone","lastSeen":"2023-11-14T22:13:20Z","serviceToken":"leak","privateKey":"leak"}]}`)
	got = decodeEndpointCache(withExtra)
	if len(got) != 1 || got[0].Model != "Phone" {
		t.Fatalf("decoded extra fields = %+v", got)
	}
	resaved, err := encodeEndpointCache(got)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(resaved), "leak") {
		t.Fatal("unknown credential-like field was preserved on re-encode")
	}
}

func TestSanitizeCachedEndpointRejectsLocalAndHostileRecords(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	base := cachedEndpoint{
		ID:       "01020304",
		Host:     "phone.local",
		Port:     4660,
		IPs:      []string{"192.0.2.9"},
		LastSeen: now,
	}

	// Loopback, unspecified and this machine's own addresses are filtered.
	localIPs := []string{"127.0.0.1", "::1", "0.0.0.0", "::", "127.0.0.2"}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, addr := range addrs {
			var ip net.IP
			switch value := addr.(type) {
			case *net.IPNet:
				ip = value.IP
			case *net.IPAddr:
				ip = value.IP
			}
			if ip != nil && !ip.IsLoopback() && !ip.IsUnspecified() && ip.To4() != nil {
				localIPs = append(localIPs, ip.String())
				break
			}
		}
	}
	for _, ip := range localIPs {
		entry := base
		entry.IPs = []string{ip}
		if clean, ok := sanitizeCachedEndpoint(entry); ok {
			t.Fatalf("accepted local-only address %s: %+v", ip, clean)
		}
		entry.IPs = []string{ip, "192.0.2.9"}
		clean, ok := sanitizeCachedEndpoint(entry)
		if !ok {
			t.Fatalf("rejected entry with one public address alongside %s", ip)
		}
		if len(clean.IPs) != 1 || clean.IPs[0] != "192.0.2.9" {
			t.Fatalf("local address %s survived sanitize: %v", ip, clean.IPs)
		}
	}

	if _, ok := sanitizeCachedEndpoint(cachedEndpoint{ID: "01020304", Port: 4660, IPs: []string{"not-an-ip"}, LastSeen: now}); ok {
		t.Fatal("accepted a record with no parseable IP")
	}
	for _, badID := range []string{"", "0102030", "010203045", "0102030G", "0102 304", "phone"} {
		entry := base
		entry.ID = badID
		if _, ok := sanitizeCachedEndpoint(entry); ok {
			t.Fatalf("accepted malformed device id %q", badID)
		}
	}
	for _, badPort := range []int{-1, 0, 65536, 70000} {
		entry := base
		entry.Port = badPort
		if _, ok := sanitizeCachedEndpoint(entry); ok {
			t.Fatalf("accepted port %d", badPort)
		}
	}

	// Duplicate addresses collapse and IPv4 is preferred.
	entry := base
	entry.ID = "0a0b0c0d"
	entry.IPs = []string{"2001:db8::1", "203.0.113.7", "203.0.113.7", "2001:db8::1"}
	clean, ok := sanitizeCachedEndpoint(entry)
	if !ok {
		t.Fatal("rejected a valid IPv4+IPv6 entry")
	}
	if clean.ID != "0A0B0C0D" {
		t.Fatalf("id not normalized to upper case: %q", clean.ID)
	}
	if len(clean.IPs) != 2 || clean.IPs[0] != "203.0.113.7" || clean.IPs[1] != "2001:db8::1" {
		t.Fatalf("deduped ips = %v", clean.IPs)
	}

	// Hostile model names are dropped, the rest of the record survives.
	entry = base
	entry.Model = "Phone\x00\nEvil"
	clean, ok = sanitizeCachedEndpoint(entry)
	if !ok || clean.Model != "" {
		t.Fatalf("hostile model = %q, ok = %v", clean.Model, ok)
	}
	entry = base
	entry.Host = strings.Repeat("a", 300)
	clean, ok = sanitizeCachedEndpoint(entry)
	if !ok || clean.Host != "" {
		t.Fatalf("oversized host not cleared: %+v", clean)
	}
}

func TestSelectCachedEndpointsExpiryDedupeAndLimit(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	mk := func(id string, age time.Duration, ip string) cachedEndpoint {
		return cachedEndpoint{
			ID: id, Host: "phone.local", Port: 4660, IPs: []string{ip},
			LastSeen: now.Add(-age),
		}
	}

	entries := []cachedEndpoint{
		mk("00000001", 25*time.Hour, "192.0.2.1"), // expired
		mk("00000002", endpointCacheTTL, "192.0.2.2"),
		mk("00000003", time.Hour, "192.0.2.3"),
		mk("00000003", 2*time.Hour, "192.0.2.30"),  // older duplicate of 3
		mk("00000004", -25*time.Hour, "192.0.2.4"), // bogus future timestamp
		mk("00000005", 0, "192.0.2.5"),
	}
	got := selectCachedEndpoints(entries, now, endpointCacheTTL, 8)
	if len(got) != 3 {
		t.Fatalf("selected %d entries, want 3: %+v", len(got), got)
	}
	wantOrder := []string{"00000005", "00000003", "00000002"}
	for i, id := range wantOrder {
		if got[i].ID != id {
			t.Fatalf("order[%d] = %s, want %s", i, got[i].ID, id)
		}
	}
	if got[1].IPs[0] != "192.0.2.3" {
		t.Fatalf("duplicate kept older record: %v", got[1].IPs)
	}

	// Limit keeps the newest entries, and a zero/negative limit keeps none.
	limited := selectCachedEndpoints(entries, now, endpointCacheTTL, 2)
	if len(limited) != 2 || limited[0].ID != "00000005" || limited[1].ID != "00000003" {
		t.Fatalf("limited = %+v", limited)
	}
	if got := selectCachedEndpoints(entries, now, endpointCacheTTL, 0); got != nil {
		t.Fatalf("limit 0 returned %+v", got)
	}

	// Equal timestamps tie-break on device id for deterministic output.
	tie := time.Unix(1_700_000_000, 0)
	tied := []cachedEndpoint{
		{ID: "0000000B", Host: "b.local", Port: 1, IPs: []string{"192.0.2.20"}, LastSeen: tie},
		{ID: "0000000A", Host: "a.local", Port: 1, IPs: []string{"192.0.2.10"}, LastSeen: tie},
	}
	got = selectCachedEndpoints(tied, tie, endpointCacheTTL, 8)
	if len(got) != 2 || got[0].ID != "0000000A" || got[1].ID != "0000000B" {
		t.Fatalf("tie order = %+v", got)
	}

	// Select must not mutate its input slice.
	if entries[2].ID != "00000003" || entries[2].LastSeen.Equal(now) {
		t.Fatalf("input mutated: %+v", entries[2])
	}
}

func TestMergeEndpointCacheUpdatesDedupesBoundsAndPrunes(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	previous := []cachedEndpoint{
		{ID: "00000001", Host: "old.local", Port: 4000, IPs: []string{"192.0.2.1"}, DeviceType: 1, Model: "Phone", LastSeen: now.Add(-time.Hour)},
		{ID: "00000002", Host: "expired.local", Port: 4001, IPs: []string{"192.0.2.2"}, DeviceType: 1, LastSeen: now.Add(-25 * time.Hour)},
		{ID: "00000003", Host: "other.local", Port: 4002, IPs: []string{"192.0.2.3"}, DeviceType: 1, LastSeen: now.Add(-2 * time.Hour)},
	}

	// Same device id with a new address and no model (encrypted advertisement):
	// the record is replaced, the old model is kept, the ip changes.
	updated := mergeEndpointCache(previous, cachedTestDevice("00000001", "198.51.100.5", 4660, ""), now)
	if len(updated) != 2 {
		t.Fatalf("merged %d entries, want 2: %+v", len(updated), updated)
	}
	if updated[0].ID != "00000001" {
		t.Fatalf("newest entry = %s, want 00000001", updated[0].ID)
	}
	first := updated[0]
	if first.IPs[0] != "198.51.100.5" || first.Port != 4660 || first.Host != "phone.local" {
		t.Fatalf("updated record = %+v", first)
	}
	if first.Model != "Phone" {
		t.Fatalf("model not preserved across encrypted advertisement: %q", first.Model)
	}
	if !first.LastSeen.Equal(now) {
		t.Fatalf("lastSeen = %s, want %s", first.LastSeen, now)
	}
	if updated[1].ID != "00000003" {
		t.Fatalf("second entry = %s, want 00000003", updated[1].ID)
	}

	// A device whose addresses are all local/unsafe is not added.
	unsafe := cachedTestDevice("00000009", "127.0.0.1", 4660, "Bad")
	merged := mergeEndpointCache(previous, unsafe, now)
	for _, e := range merged {
		if e.ID == "00000009" {
			t.Fatal("local-only device entered the cache")
		}
	}

	// More than endpointCacheLimit distinct devices keeps only the newest.
	var many []cachedEndpoint
	for i := 0; i < endpointCacheLimit+3; i++ {
		device := cachedTestDevice(
			fmt.Sprintf("000000%02X", i+1),
			fmt.Sprintf("192.0.2.%d", i+1),
			4000+i,
			"Phone",
		)
		many = mergeEndpointCache(many, device, now.Add(time.Duration(i)*time.Second))
	}
	if len(many) != endpointCacheLimit {
		t.Fatalf("cache kept %d entries, want %d", len(many), endpointCacheLimit)
	}
	for i := 1; i < len(many); i++ {
		if !many[i-1].LastSeen.After(many[i].LastSeen) {
			t.Fatalf("cache not ordered newest first: %+v", many)
		}
	}
	// The oldest entries were dropped.
	for _, e := range many {
		if e.ID == "00000001" || e.ID == "00000002" || e.ID == "00000003" {
			t.Fatalf("kept oldest entry %s above the limit", e.ID)
		}
	}

	// Repeated discovery of the same device is idempotent in count.
	again := mergeEndpointCache(updated, cachedTestDevice("00000001", "198.51.100.5", 4660, ""), now.Add(time.Second))
	if len(again) != 2 {
		t.Fatalf("repeat merge grew cache to %d entries", len(again))
	}
}

func TestDevicesFromCachedEndpointsFiltersExpiredAndLocal(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	entries := []cachedEndpoint{
		{ID: "00000001", Host: "fresh.local", Port: 4660, IPs: []string{"192.0.2.1"}, DeviceType: 2, Model: "Phone", LastSeen: now.Add(-time.Minute)},
		{ID: "00000002", Host: "stale.local", Port: 4660, IPs: []string{"192.0.2.2"}, DeviceType: 1, LastSeen: now.Add(-endpointCacheTTL - time.Second)},
		{ID: "00000003", Host: "local.local", Port: 4660, IPs: []string{"127.0.0.1", "::1"}, DeviceType: 1, LastSeen: now.Add(-time.Minute)},
		{ID: "00000004", Host: "mixed.local", Port: 5000, IPs: []string{"127.0.0.1", "198.51.100.9", "2001:db8::9"}, DeviceType: 3, Model: "Tablet", LastSeen: now.Add(-2 * time.Minute)},
	}
	devices := devicesFromCachedEndpoints(entries, now, endpointCacheTTL, endpointCacheLimit)
	if len(devices) != 2 {
		t.Fatalf("got %d devices, want 2: %+v", len(devices), devices)
	}
	if devices[0].ID != "00000001" || !devices[0].cached || devices[0].displayAddress() != "192.0.2.1:4660" {
		t.Fatalf("first device = %+v", devices[0])
	}
	second := devices[1]
	if second.ID != "00000004" || second.Port != 5000 || second.Model != "Tablet" || second.DeviceType != 3 {
		t.Fatalf("second device = %+v", second)
	}
	if len(second.IPs) != 2 || second.IPs[0].String() != "198.51.100.9" || second.IPs[1].String() != "2001:db8::9" {
		t.Fatalf("second ips = %v", second.IPs)
	}

	if got := devicesFromCachedEndpoints(nil, now, endpointCacheTTL, endpointCacheLimit); len(got) != 0 {
		t.Fatalf("nil cache produced %+v", got)
	}
}

func TestSaveEndpointCacheWritesAtomicallyWithPrivatePermissions(t *testing.T) {
	dir := t.TempDir()
	path := EndpointCachePath(filepath.Join(dir, "data"))
	if filepath.Base(path) != "last-endpoints.json" {
		t.Fatalf("cache file name = %q", filepath.Base(path))
	}
	now := time.Now().Truncate(time.Second)
	first := []cachedEndpoint{{
		ID: "01020304", Host: "phone.local", Port: 4660, IPs: []string{"192.0.2.9"},
		DeviceType: 1, Model: "Phone", LastSeen: now,
	}}
	if err := saveEndpointCache(path, first); err != nil {
		t.Fatalf("saveEndpointCache: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat cache: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("cache permissions = %o, want 600", perm)
	}
	loaded := loadEndpointCache(path)
	if len(loaded) != 1 || loaded[0].ID != "01020304" || !loaded[0].LastSeen.Equal(now) {
		t.Fatalf("loaded cache = %+v", loaded)
	}

	// Overwriting replaces the contents and leaves no temporary files behind.
	if err := saveEndpointCache(path, nil); err != nil {
		t.Fatalf("overwrite cache: %v", err)
	}
	leftovers, err := filepath.Glob(filepath.Join(filepath.Dir(path), ".*.tmp"))
	if err != nil {
		t.Fatal(err)
	}
	if len(leftovers) != 0 {
		t.Fatalf("temporary files left behind: %v", leftovers)
	}
	if got := loadEndpointCache(path); len(got) != 0 {
		t.Fatalf("cache after empty save = %+v", got)
	}

	// A parent that is a regular file is an error, not a panic.
	if err := os.WriteFile(filepath.Join(dir, "plainfile"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := saveEndpointCache(filepath.Join(dir, "plainfile", "cache.json"), nil); err == nil {
		t.Fatal("saved cache under a regular file")
	}

	// Missing or corrupt files load as an empty cache.
	if got := loadEndpointCache(filepath.Join(dir, "missing.json")); len(got) != 0 {
		t.Fatalf("missing cache = %+v", got)
	}
	corrupt := filepath.Join(dir, "corrupt.json")
	if err := os.WriteFile(corrupt, []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := loadEndpointCache(corrupt); len(got) != 0 {
		t.Fatalf("corrupt cache = %+v", got)
	}
	if got := loadEndpointCache(""); len(got) != 0 {
		t.Fatalf("empty path cache = %+v", got)
	}
	if err := saveEndpointCache("", first); err != nil {
		t.Fatalf("save with empty path = %v", err)
	}
}

// runnableTestClient prepares a client that behaves like Run has started but
// without opening any mDNS socket.
func runnableTestClient(t *testing.T, ctx context.Context, opts Options) *Client {
	t.Helper()
	client := New(opts)
	creds := &credentials{}
	client.mu.Lock()
	client.running = true
	client.ctx = ctx
	client.creds = creds
	client.cached = loadEndpointCache(opts.EndpointCachePath)
	client.cachePending = len(client.cached) > 0
	client.mdnsIDs = make(map[string]bool)
	client.mu.Unlock()
	return client
}

func TestCachedFallbackInjectsWhenMDNSIsQuietThenMDNSReusesSession(t *testing.T) {
	dir := t.TempDir()
	cachePath := EndpointCachePath(dir)
	now := time.Now()
	if err := saveEndpointCache(cachePath, []cachedEndpoint{{
		ID: "01020304", Host: "old.local", Port: 4660, IPs: []string{"192.0.2.9"},
		DeviceType: 1, Model: "Cached Phone", LastSeen: now,
	}}); err != nil {
		t.Fatalf("seed cache: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	logs := &logRecorder{}
	client := runnableTestClient(t, ctx, Options{
		Logf:              logs.logf,
		EndpointCachePath: cachePath,
		Credentials: &Credentials{
			UserID: "user-1", ServiceToken: "super-secret-token", PrivateKey: "private-key-material",
		},
	})

	// No mDNS answer within the grace period: the cached endpoint is injected.
	client.cachedEndpointFallback(ctx, 10*time.Millisecond)

	client.mu.Lock()
	state := client.devices["01020304"]
	client.mu.Unlock()
	if state == nil {
		t.Fatal("cached endpoint was not injected into discovery")
	}
	if state.session == nil {
		t.Fatal("cached endpoint did not start a session")
	}
	if state.address != "192.0.2.9:4660" || state.name != "Cached Phone" || state.deviceType != 1 {
		t.Fatalf("cached device state = %+v", state)
	}
	if state.connected {
		t.Fatal("cached endpoint marked connected before authentication")
	}
	if state.online {
		t.Fatal("cached endpoint was shown online before authentication")
	}
	if !state.lastSeen.IsZero() {
		t.Fatalf("cached injection refreshed lastSeen before any real answer: %s", state.lastSeen)
	}
	if logs.count("trying 1 cached endpoint") != 1 {
		t.Fatalf("cache fallback log count = %d, want 1", logs.count("trying 1 cached endpoint"))
	}
	if logs.count("online via mDNS") != 0 || logs.count("online via cached") != 0 || logs.count("online via session") != 0 {
		t.Fatal("cached injection logged an online transition before authentication")
	}
	if devices := client.Devices(); len(devices) != 1 || devices[0].Online || devices[0].Connected {
		t.Fatalf("cached device visible as online before authentication: %+v", devices)
	}
	firstSession := state.session

	// Before authentication the cached device stays offline; T1's sweep must
	// keep both the device and its session even past deviceForgetAfter so the
	// session can continue reconnecting.
	if client.sweepDevices(time.Now().Add(deviceForgetAfter + time.Hour)) {
		t.Fatal("sweep changed an offline, unauthenticated cached device")
	}
	if state.online || state.session != firstSession {
		t.Fatal("sweep altered the offline cached device or dropped its session")
	}
	if logs.count("offline via expire") != 0 {
		t.Fatal("sweep logged an offline transition for a device that was never online")
	}

	// Only a successful session authentication marks the device online.
	client.updateSessionState(firstSession, true, nil)
	if !state.online || !state.connected {
		t.Fatal("session authentication did not mark the cached device online and connected")
	}
	if time.Since(state.lastSeen) > 5*time.Second {
		t.Fatal("session authentication did not refresh lastSeen")
	}
	if logs.count("online via session") != 1 {
		t.Fatalf("online via session log count = %d, want 1", logs.count("online via session"))
	}

	// After a disconnect T1 still bounds presence by deviceOnlineTTL: online
	// stays true briefly, then the sweep marks it offline and keeps the
	// session for reconnecting.
	client.updateSessionState(firstSession, false, nil)
	if !state.online {
		t.Fatal("disconnect marked the cached device offline immediately")
	}
	if !client.sweepDevices(time.Now().Add(deviceOnlineTTL + time.Second)) {
		t.Fatal("sweep did not expire the disconnected cached device past deviceOnlineTTL")
	}
	if state.online {
		t.Fatal("disconnected cached device stayed online past deviceOnlineTTL")
	}
	if state.session != firstSession {
		t.Fatal("sweep dropped the cached device's session")
	}
	if logs.count("offline via expire") != 1 {
		t.Fatalf("offline via expire log count = %d, want 1", logs.count("offline via expire"))
	}

	// A real mDNS answer for the same device id arrives with a new address:
	// it refreshes the target and presence but must not start a second session.
	moved := discoveredDevice{
		ID: "01020304", DeviceType: 1, Model: "Real Phone", Host: "new.local", Port: 5000,
		IPs: []net.IP{net.ParseIP("198.51.100.20")},
	}
	client.noteMDNSDevice(moved)

	client.mu.Lock()
	if len(client.devices) != 1 {
		client.mu.Unlock()
		t.Fatalf("device table size = %d, want 1", len(client.devices))
	}
	state = client.devices["01020304"]
	client.mu.Unlock()
	if state.session != firstSession {
		t.Fatal("mDNS answer after cache injection started a duplicate session")
	}
	if state.address != "198.51.100.20:5000" || state.name != "Real Phone" {
		t.Fatalf("mDNS did not refresh cached device: %+v", state)
	}
	if !state.online {
		t.Fatal("mDNS answer did not mark the device online again")
	}
	target := firstSession.targetSnapshot()
	if target.host != "new.local" || target.port != 5000 || len(target.ips) != 1 || target.ips[0].String() != "198.51.100.20" {
		t.Fatalf("session target not replaced by mDNS address: %+v", target)
	}
	if logs.count("online via mDNS") != 1 {
		t.Fatalf("mDNS online transition log count = %d, want 1", logs.count("online via mDNS"))
	}
	if logs.count("online via cached") != 0 {
		t.Fatal("cached endpoint logged an online transition")
	}

	// The mDNS answer refreshed the endpoint cache, still without credentials.
	raw, err := os.ReadFile(cachePath)
	if err != nil {
		t.Fatalf("read refreshed cache: %v", err)
	}
	for _, secret := range []string{"super-secret-token", "private-key-material", "user-1"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("cache file contains credential %q", secret)
		}
	}
	refreshed := loadEndpointCache(cachePath)
	if len(refreshed) != 1 || refreshed[0].IPs[0] != "198.51.100.20" || refreshed[0].Port != 5000 || refreshed[0].Model != "Real Phone" {
		t.Fatalf("refreshed cache = %+v", refreshed)
	}
	if perm := mustStat(t, cachePath).Mode().Perm(); perm != 0o600 {
		t.Fatalf("refreshed cache permissions = %o, want 600", perm)
	}

	cancel()
	client.wg.Wait()
}

func TestCachedFallbackInjectsOnlyDevicesNotAnnouncedByMDNS(t *testing.T) {
	dir := t.TempDir()
	cachePath := EndpointCachePath(dir)
	now := time.Now()
	// The cache holds tablet A, which mDNS reports during the grace period,
	// and phone B, which mDNS has not reported yet.
	if err := saveEndpointCache(cachePath, []cachedEndpoint{
		{
			ID: "0A0B0C0D", Host: "cached-a.local", Port: 4660, IPs: []string{"192.0.2.9"},
			DeviceType: 3, Model: "Cached Tablet", LastSeen: now,
		},
		{
			ID: "01020304", Host: "cached-b.local", Port: 4661, IPs: []string{"192.0.2.10"},
			DeviceType: 1, Model: "Cached Phone", LastSeen: now,
		},
	}); err != nil {
		t.Fatalf("seed cache: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	logs := &logRecorder{}
	client := runnableTestClient(t, ctx, Options{Logf: logs.logf, EndpointCachePath: cachePath})

	// Tablet A answers mDNS during the grace period with fresh data.
	direct := discoveredDevice{
		ID: "0A0B0C0D", DeviceType: 3, Model: "Direct Tablet", Host: "direct.local", Port: 4700,
		IPs: []net.IP{net.ParseIP("192.0.2.44")},
	}
	client.noteMDNSDevice(direct)
	client.mu.Lock()
	stateA := client.devices["0A0B0C0D"]
	client.mu.Unlock()
	if stateA == nil || stateA.session == nil {
		t.Fatal("mDNS device A was not registered")
	}
	aSession := stateA.session

	// When the grace timer fires only B is injected; A must be left alone.
	client.cachedEndpointFallback(ctx, 10*time.Millisecond)

	client.mu.Lock()
	stateA = client.devices["0A0B0C0D"]
	stateB := client.devices["01020304"]
	count := len(client.devices)
	client.mu.Unlock()
	if stateA == nil || stateB == nil || count != 2 {
		t.Fatalf("device table = %d entries (A=%v B=%v), want both", count, stateA != nil, stateB != nil)
	}
	if stateA.session != aSession {
		t.Fatal("cached record duplicated or replaced the mDNS device's session")
	}
	if stateA.address != "192.0.2.44:4700" || stateA.name != "Direct Tablet" || !stateA.online || stateA.connected {
		t.Fatalf("cached record overwrote the mDNS device: %+v", stateA)
	}
	if stateB.session == nil {
		t.Fatal("cached phone B did not start a session")
	}
	if stateB.address != "192.0.2.10:4661" || stateB.name != "Cached Phone" || stateB.deviceType != 1 {
		t.Fatalf("cached phone B state = %+v", stateB)
	}
	if stateB.online || stateB.connected || !stateB.lastSeen.IsZero() {
		t.Fatalf("cached phone B shown as present before authentication: %+v", stateB)
	}
	if logs.count("trying 1 cached endpoint") != 1 {
		t.Fatalf("cache fallback log count = %d, want 1: %v", logs.count("trying 1 cached endpoint"), logs.lines)
	}
	if logs.count("trying 2 cached endpoint") != 0 {
		t.Fatal("cached fallback counted the mDNS-announced device as injected")
	}
	if logs.count("online via mDNS") != 1 {
		t.Fatalf("online via mDNS log count = %d, want 1 (only tablet A)", logs.count("online via mDNS"))
	}
	if logs.count("online via cached") != 0 {
		t.Fatal("cached injection logged an online transition")
	}
	if got := client.injectCachedEndpoints(time.Now()); got != 0 {
		t.Fatalf("second injection = %d devices, want 0", got)
	}

	cancel()
	client.wg.Wait()
}

func TestCachedFallbackSkipsWhenAllCachedDevicesSeenByMDNS(t *testing.T) {
	dir := t.TempDir()
	cachePath := EndpointCachePath(dir)
	if err := saveEndpointCache(cachePath, []cachedEndpoint{{
		ID: "0A0B0C0D", Host: "cached.local", Port: 4660, IPs: []string{"192.0.2.9"},
		DeviceType: 3, Model: "Cached Tablet", LastSeen: time.Now(),
	}}); err != nil {
		t.Fatalf("seed cache: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	logs := &logRecorder{}
	client := runnableTestClient(t, ctx, Options{Logf: logs.logf, EndpointCachePath: cachePath})

	direct := discoveredDevice{
		ID: "0A0B0C0D", DeviceType: 3, Model: "Direct Tablet", Host: "direct.local", Port: 4700,
		IPs: []net.IP{net.ParseIP("192.0.2.44")},
	}
	client.noteMDNSDevice(direct)
	client.mu.Lock()
	state := client.devices["0A0B0C0D"]
	client.mu.Unlock()
	if state == nil || state.session == nil {
		t.Fatal("mDNS device was not registered")
	}
	firstSession := state.session

	client.cachedEndpointFallback(ctx, 10*time.Millisecond)

	client.mu.Lock()
	count := len(client.devices)
	state = client.devices["0A0B0C0D"]
	client.mu.Unlock()
	if count != 1 || state == nil || state.session != firstSession {
		t.Fatalf("device table changed after an all-reported cache fallback: count=%d state=%+v", count, state)
	}
	if state.address != "192.0.2.44:4700" || state.name != "Direct Tablet" || !state.online {
		t.Fatalf("mDNS device was modified by the cached fallback: %+v", state)
	}
	if logs.count("trying") != 0 {
		t.Fatalf("empty cache fallback logged an injection: %v", logs.lines)
	}

	cancel()
	client.wg.Wait()
}

func TestInjectCachedEndpointsWithNothingUsableStaysSilent(t *testing.T) {
	dir := t.TempDir()
	cachePath := EndpointCachePath(dir)
	now := time.Now()
	if err := saveEndpointCache(cachePath, []cachedEndpoint{
		{ID: "01020304", Host: "stale.local", Port: 4660, IPs: []string{"192.0.2.9"}, DeviceType: 1, LastSeen: now.Add(-endpointCacheTTL - time.Hour)},
		{ID: "05060708", Host: "local.local", Port: 4660, IPs: []string{"127.0.0.1"}, DeviceType: 1, LastSeen: now},
	}); err != nil {
		t.Fatalf("seed cache: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	logs := &logRecorder{}
	client := runnableTestClient(t, ctx, Options{Logf: logs.logf, EndpointCachePath: cachePath})

	if got := client.injectCachedEndpoints(now); got != 0 {
		t.Fatalf("injected %d devices from unusable cache entries, want 0", got)
	}
	client.mu.Lock()
	count := len(client.devices)
	client.mu.Unlock()
	if count != 0 {
		t.Fatalf("device table has %d entries, want 0", count)
	}
	if logs.count("trying") != 0 {
		t.Fatalf("unusable cache logged an injection: %v", logs.lines)
	}
	client.wg.Wait()
}

func TestInjectCachedEndpointsSkipsExpiredAndInjectsOnlyOnce(t *testing.T) {
	dir := t.TempDir()
	cachePath := EndpointCachePath(dir)
	now := time.Now()
	if err := saveEndpointCache(cachePath, []cachedEndpoint{
		{ID: "01020304", Host: "fresh.local", Port: 4660, IPs: []string{"192.0.2.9"}, DeviceType: 1, LastSeen: now},
		{ID: "05060708", Host: "stale.local", Port: 4660, IPs: []string{"192.0.2.10"}, DeviceType: 1, LastSeen: now.Add(-endpointCacheTTL - time.Hour)},
		{ID: "090A0B0C", Host: "local.local", Port: 4660, IPs: []string{"127.0.0.1"}, DeviceType: 1, LastSeen: now},
	}); err != nil {
		t.Fatalf("seed cache: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	logs := &logRecorder{}
	client := runnableTestClient(t, ctx, Options{Logf: logs.logf, EndpointCachePath: cachePath})

	if got := client.injectCachedEndpoints(now); got != 1 {
		t.Fatalf("first injection = %d devices, want 1", got)
	}
	if got := client.injectCachedEndpoints(now); got != 0 {
		t.Fatalf("second injection = %d devices, want 0", got)
	}
	client.mu.Lock()
	_, fresh := client.devices["01020304"]
	_, stale := client.devices["05060708"]
	_, local := client.devices["090A0B0C"]
	count := len(client.devices)
	client.mu.Unlock()
	if !fresh || stale || local || count != 1 {
		t.Fatalf("injected devices: fresh=%v stale=%v local=%v total=%d", fresh, stale, local, count)
	}
	if logs.count("trying 1 cached endpoint") != 1 {
		t.Fatalf("injection log count = %d, want 1", logs.count("trying 1 cached endpoint"))
	}

	cancel()
	client.wg.Wait()
}

func TestCachedFallbackDoesNothingWhenCanceledOrEmpty(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	logs := &logRecorder{}
	client := runnableTestClient(t, ctx, Options{Logf: logs.logf})

	// No cache configured: the fallback returns immediately.
	start := time.Now()
	client.cachedEndpointFallback(ctx, time.Minute)
	if time.Since(start) > time.Second {
		t.Fatal("fallback waited for the grace period with an empty cache")
	}

	// A canceled context before the timer fires never injects.
	dir := t.TempDir()
	cachePath := EndpointCachePath(dir)
	if err := saveEndpointCache(cachePath, []cachedEndpoint{{
		ID: "01020304", Host: "phone.local", Port: 4660, IPs: []string{"192.0.2.9"},
		DeviceType: 1, LastSeen: time.Now(),
	}}); err != nil {
		t.Fatal(err)
	}
	client = runnableTestClient(t, ctx, Options{Logf: logs.logf, EndpointCachePath: cachePath})
	cancel()
	client.cachedEndpointFallback(ctx, 10*time.Millisecond)
	client.mu.Lock()
	count := len(client.devices)
	client.mu.Unlock()
	if count != 0 {
		t.Fatalf("injected %d devices after cancellation", count)
	}
	client.wg.Wait()
}

func TestRememberEndpointAnnouncesOnlyOncePerMinute(t *testing.T) {
	dir := t.TempDir()
	cachePath := EndpointCachePath(dir)
	client := New(Options{EndpointCachePath: cachePath, Logf: (&logRecorder{}).logf})
	device := cachedTestDevice("01020304", "192.0.2.9", 4660, "Phone")

	client.rememberEndpoint(device)
	first := mustStat(t, cachePath).ModTime()
	time.Sleep(10 * time.Millisecond)

	// Same endpoint within endpointCacheRefresh does not rewrite the file.
	client.rememberEndpoint(device)
	if second := mustStat(t, cachePath).ModTime(); !second.Equal(first) {
		t.Fatal("identical endpoint rewrite was not throttled")
	}

	// A changed address is written through immediately.
	moved := cachedTestDevice("01020304", "192.0.2.10", 4660, "Phone")
	client.rememberEndpoint(moved)
	entries := loadEndpointCache(cachePath)
	if len(entries) != 1 || entries[0].IPs[0] != "192.0.2.10" {
		t.Fatalf("cache after move = %+v", entries)
	}

	// A cache that cannot be written never blocks discovery.
	blocked := New(Options{EndpointCachePath: filepath.Join(dir, "blocked", "file")})
	if err := os.WriteFile(filepath.Join(dir, "blocked"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	blocked.rememberEndpoint(device)
	if got := loadEndpointCache(filepath.Join(dir, "blocked", "file")); len(got) != 0 {
		t.Fatalf("blocked cache = %+v", got)
	}
}

func mustStat(t *testing.T, path string) os.FileInfo {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	return info
}
