package lyra

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode"
)

// EndpointCachePath is where discovered LAN endpoints are remembered between
// runs so a restart can try the last known phone before mDNS answers arrive.
func EndpointCachePath(dir string) string {
	return filepath.Join(dir, "last-endpoints.json")
}

const (
	endpointCacheVersion = 1
	// endpointCacheLimit caps how many recent devices are remembered. The Rust
	// client keeps 4 addresses; a few more keeps a phone and a tablet around.
	endpointCacheLimit = 8
	// endpointCacheTTL is how old a cached entry may be before startup ignores
	// it.
	endpointCacheTTL = 24 * time.Hour
	// endpointCacheRefresh throttles lastSeen-only rewrites of the cache file
	// while a phone keeps answering mDNS.
	endpointCacheRefresh = time.Minute
	// cachedEndpointGrace is how long startup waits for a real mDNS answer
	// before falling back to the cache.
	cachedEndpointGrace   = 1500 * time.Millisecond
	endpointCacheMaxBytes = 64 << 10
)

// cachedEndpoint is one LAN discovery record. It deliberately holds only what
// mDNS advertises: device id, host, KCP port, addresses, device type and
// model. Credentials and tokens never belong here.
type cachedEndpoint struct {
	ID         string    `json:"id"`
	Host       string    `json:"host,omitempty"`
	Port       int       `json:"port"`
	IPs        []string  `json:"ips"`
	DeviceType uint8     `json:"deviceType"`
	Model      string    `json:"model,omitempty"`
	LastSeen   time.Time `json:"lastSeen"`
}

type endpointCacheFile struct {
	Version   int              `json:"version"`
	Endpoints []cachedEndpoint `json:"endpoints"`
}

func validCachedDeviceID(id string) bool {
	if len(id) != 8 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if (c < '0' || c > '9') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return true
}

func sanitizeCachedModel(model string) string {
	if len(model) > 256 || strings.IndexFunc(model, unicode.IsControl) >= 0 {
		return ""
	}
	return model
}

// sanitizeCachedEndpoint normalizes one record and rejects anything that
// cannot be a LAN discovery endpoint: malformed device ids, bad ports,
// loopback/unspecified/own-machine addresses and hostile text fields.
func sanitizeCachedEndpoint(e cachedEndpoint) (cachedEndpoint, bool) {
	id := strings.ToUpper(strings.TrimSpace(e.ID))
	if !validCachedDeviceID(id) {
		return cachedEndpoint{}, false
	}
	if e.Port <= 0 || e.Port > 65535 {
		return cachedEndpoint{}, false
	}
	host := strings.TrimSuffix(strings.TrimSpace(e.Host), ".")
	if len(host) > 255 || strings.IndexFunc(host, unicode.IsControl) >= 0 {
		host = ""
	}
	var ipv4, ipv6 []string
	seen := make(map[string]bool, len(e.IPs))
	for _, raw := range e.IPs {
		ip := net.ParseIP(strings.TrimSpace(raw))
		if ip == nil || isLocalAddress(ip) {
			continue
		}
		key := ip.String()
		if seen[key] {
			continue
		}
		seen[key] = true
		if ip.To4() != nil {
			ipv4 = append(ipv4, key)
		} else {
			ipv6 = append(ipv6, key)
		}
	}
	// Prefer IPv4 like the discovery path; an entry without any routable
	// address is useless for reconnecting.
	ips := append(ipv4, ipv6...)
	if len(ips) == 0 {
		return cachedEndpoint{}, false
	}
	return cachedEndpoint{
		ID:         id,
		Host:       host,
		Port:       e.Port,
		IPs:        ips,
		DeviceType: e.DeviceType,
		Model:      sanitizeCachedModel(e.Model),
		LastSeen:   e.LastSeen,
	}, true
}

// endpointFromDevice projects a live discovery result into a cache record.
func endpointFromDevice(device discoveredDevice, now time.Time) (cachedEndpoint, bool) {
	ips := make([]string, 0, len(device.IPs))
	seen := make(map[string]bool, len(device.IPs))
	for _, ip := range device.IPs {
		if ip == nil || isLocalAddress(ip) {
			continue
		}
		key := ip.String()
		if seen[key] {
			continue
		}
		seen[key] = true
		ips = append(ips, key)
	}
	return sanitizeCachedEndpoint(cachedEndpoint{
		ID:         strings.ToUpper(device.ID),
		Host:       device.Host,
		Port:       device.Port,
		IPs:        ips,
		DeviceType: device.DeviceType,
		Model:      device.Model,
		LastSeen:   now,
	})
}

// encodeEndpointCache serializes the records; invalid entries are dropped so a
// malformed record can never be written back.
func encodeEndpointCache(entries []cachedEndpoint) ([]byte, error) {
	file := endpointCacheFile{Version: endpointCacheVersion, Endpoints: []cachedEndpoint{}}
	for _, e := range entries {
		if clean, ok := sanitizeCachedEndpoint(e); ok {
			file.Endpoints = append(file.Endpoints, clean)
		}
	}
	data, err := json.MarshalIndent(file, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// decodeEndpointCache parses a cache file. Empty, truncated or foreign data is
// treated as an empty cache rather than an error: a broken cache must never
// stop discovery.
func decodeEndpointCache(data []byte) []cachedEndpoint {
	if len(data) == 0 || len(data) > endpointCacheMaxBytes {
		return nil
	}
	var file endpointCacheFile
	if err := json.Unmarshal(data, &file); err != nil {
		return nil
	}
	if file.Version != endpointCacheVersion {
		return nil
	}
	out := make([]cachedEndpoint, 0, len(file.Endpoints))
	for _, e := range file.Endpoints {
		if clean, ok := sanitizeCachedEndpoint(e); ok {
			out = append(out, clean)
		}
	}
	return out
}

// selectCachedEndpoints returns the usable, unexpired records: deduplicated by
// device id (newest lastSeen wins), newest first, capped at limit.
func selectCachedEndpoints(entries []cachedEndpoint, now time.Time, ttl time.Duration, limit int) []cachedEndpoint {
	if limit <= 0 {
		return nil
	}
	best := make(map[string]cachedEndpoint, len(entries))
	for _, raw := range entries {
		e, ok := sanitizeCachedEndpoint(raw)
		if !ok || e.LastSeen.IsZero() {
			continue
		}
		age := now.Sub(e.LastSeen)
		if age > ttl || age < -ttl {
			continue
		}
		if prev, exists := best[e.ID]; exists && !e.LastSeen.After(prev.LastSeen) {
			continue
		}
		best[e.ID] = e
	}
	out := make([]cachedEndpoint, 0, len(best))
	for _, e := range best {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].LastSeen.Equal(out[j].LastSeen) {
			return out[i].LastSeen.After(out[j].LastSeen)
		}
		return out[i].ID < out[j].ID
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

// cachedEndpointToDevice converts one record into the discovery shape used by
// handleDiscovered. It re-parses addresses so a cache file can never smuggle
// non-address strings into the dialer.
func cachedEndpointToDevice(e cachedEndpoint) (discoveredDevice, bool) {
	clean, ok := sanitizeCachedEndpoint(e)
	if !ok {
		return discoveredDevice{}, false
	}
	ips := make([]net.IP, 0, len(clean.IPs))
	for _, raw := range clean.IPs {
		ip := net.ParseIP(raw)
		if ip == nil || isLocalAddress(ip) {
			continue
		}
		ips = append(ips, ip)
	}
	if len(ips) == 0 {
		return discoveredDevice{}, false
	}
	return discoveredDevice{
		ID:         clean.ID,
		DeviceType: clean.DeviceType,
		Model:      clean.Model,
		Host:       clean.Host,
		Port:       clean.Port,
		IPs:        ips,
		cached:     true,
	}, true
}

// devicesFromCachedEndpoints is the pure injection step: expired, invalid and
// surplus records are dropped before any session is started.
func devicesFromCachedEndpoints(entries []cachedEndpoint, now time.Time, ttl time.Duration, limit int) []discoveredDevice {
	selected := selectCachedEndpoints(entries, now, ttl, limit)
	devices := make([]discoveredDevice, 0, len(selected))
	for _, e := range selected {
		if device, ok := cachedEndpointToDevice(e); ok {
			devices = append(devices, device)
		}
	}
	return devices
}

// mergeEndpointCache inserts or refreshes one discovered device, drops expired
// records and keeps the newest endpointCacheLimit devices.
func mergeEndpointCache(previous []cachedEndpoint, device discoveredDevice, now time.Time) []cachedEndpoint {
	record, ok := endpointFromDevice(device, now)
	combined := make([]cachedEndpoint, 0, len(previous)+1)
	for _, raw := range previous {
		clean, valid := sanitizeCachedEndpoint(raw)
		if !valid {
			continue
		}
		if !ok || clean.ID != record.ID {
			combined = append(combined, clean)
			continue
		}
		// Encrypted advertisements carry no model; keep the one learned earlier.
		if record.Model == "" {
			record.Model = clean.Model
		}
	}
	if ok {
		combined = append(combined, record)
	}
	return selectCachedEndpoints(combined, now, endpointCacheTTL, endpointCacheLimit)
}

func sameCachedEndpoint(a, b cachedEndpoint) bool {
	if a.ID != b.ID || a.Host != b.Host || a.Port != b.Port ||
		a.DeviceType != b.DeviceType || a.Model != b.Model || len(a.IPs) != len(b.IPs) {
		return false
	}
	for i := range a.IPs {
		if a.IPs[i] != b.IPs[i] {
			return false
		}
	}
	return true
}

// loadEndpointCache reads the cache file. Missing, unreadable or corrupt files
// simply yield no cached endpoints.
func loadEndpointCache(path string) []cachedEndpoint {
	if path == "" {
		return nil
	}
	info, err := os.Stat(path)
	if err != nil || info.Size() <= 0 || info.Size() > endpointCacheMaxBytes {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	return decodeEndpointCache(data)
}

// saveEndpointCache writes the cache atomically: a temporary file in the same
// directory is synced and renamed over the old one, so a crash can never leave
// a half-written JSON document.
func saveEndpointCache(path string, entries []cachedEndpoint) error {
	if path == "" {
		return nil
	}
	data, err := encodeEndpointCache(entries)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".last-endpoints-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	remove := func() { _ = os.Remove(name) }
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		remove()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		remove()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		remove()
		return err
	}
	if err := tmp.Close(); err != nil {
		remove()
		return err
	}
	if err := os.Rename(name, path); err != nil {
		remove()
		return err
	}
	return nil
}

// noteMDNSDevice feeds a real mDNS answer into discovery, records the device
// id so the cached fallback never injects or overwrites it, and refreshes the
// endpoint cache. Cache writes never affect discovery.
func (c *Client) noteMDNSDevice(device discoveredDevice) {
	c.mu.Lock()
	if c.mdnsIDs == nil {
		c.mdnsIDs = make(map[string]bool)
	}
	c.mdnsIDs[device.ID] = true
	c.mu.Unlock()
	c.handleDiscovered(device)
	c.rememberEndpoint(device)
}

// rememberEndpoint updates the in-memory and on-disk endpoint cache from a
// usable discovery result.
func (c *Client) rememberEndpoint(device discoveredDevice) {
	if c.opts.EndpointCachePath == "" {
		return
	}
	now := time.Now()
	record, ok := endpointFromDevice(device, now)
	if !ok {
		return
	}
	c.mu.Lock()
	var match cachedEndpoint
	found := false
	for _, raw := range c.cached {
		clean, valid := sanitizeCachedEndpoint(raw)
		if !valid || clean.ID != record.ID {
			continue
		}
		match, found = clean, true
		if record.Model == "" && clean.Model != "" {
			record.Model = clean.Model
		}
	}
	if found && sameCachedEndpoint(match, record) && now.Sub(match.LastSeen) < endpointCacheRefresh {
		c.mu.Unlock()
		return
	}
	next := mergeEndpointCache(c.cached, device, now)
	c.cached = next
	c.mu.Unlock()
	if err := saveEndpointCache(c.opts.EndpointCachePath, next); err != nil {
		c.logf("lyra: saving endpoint cache failed: %v", err)
	}
}

// cachedEndpointFallback waits out the mDNS grace period and then injects the
// cached endpoints that mDNS has not already reported.
func (c *Client) cachedEndpointFallback(ctx context.Context, grace time.Duration) {
	c.mu.Lock()
	pending := c.cachePending && len(c.cached) > 0
	c.mu.Unlock()
	if !pending {
		return
	}
	timer := time.NewTimer(grace)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return
	case <-timer.C:
	}
	c.injectCachedEndpoints(time.Now())
}

// injectCachedEndpoints feeds unexpired cached endpoints through the same
// handleDiscovered path mDNS uses, once, skipping every device id that mDNS
// already reported. It stays silent when nothing is left to inject.
func (c *Client) injectCachedEndpoints(now time.Time) int {
	c.mu.Lock()
	if !c.running || c.ctx == nil || c.ctx.Err() != nil || !c.cachePending {
		c.mu.Unlock()
		return 0
	}
	c.cachePending = false
	entries := append([]cachedEndpoint(nil), c.cached...)
	reported := make(map[string]bool, len(c.mdnsIDs))
	for id := range c.mdnsIDs {
		reported[id] = true
	}
	c.mu.Unlock()

	candidates := devicesFromCachedEndpoints(entries, now, endpointCacheTTL, endpointCacheLimit)
	devices := make([]discoveredDevice, 0, len(candidates))
	for _, device := range candidates {
		if reported[device.ID] {
			continue
		}
		devices = append(devices, device)
	}
	if len(devices) == 0 {
		return 0
	}
	c.logf("lyra: trying %d cached endpoint(s) not announced by mDNS", len(devices))
	for _, device := range devices {
		// handleDiscovered rechecks mdnsIDs under the lock, so a real mDNS
		// answer racing the timer still wins over the cached record.
		c.handleDiscovered(device)
	}
	return len(devices)
}
