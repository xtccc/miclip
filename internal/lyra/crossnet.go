package lyra

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/miekg/dns"
)

const (
	// maxCrossSubnetHosts bounds one configured scan set so a typo such as
	// 10.0.0.0/8 cannot turn into a network-wide probe storm.
	maxCrossSubnetHosts       = 4096
	crossSubnetMDNSPort       = 5353
	crossSubnetScanInterval   = 30 * time.Second
	crossSubnetQueryTimeout   = 700 * time.Millisecond
	crossSubnetWorkers        = 64
	crossSubnetMaxResponseLen = 4096
)

// ParseCrossSubnetCIDRs parses the UI's comma/whitespace separated CIDR list,
// validates it and returns normalized network strings. An empty value returns
// an empty list, which lets the client fall back to the cached endpoints' /24.
func ParseCrossSubnetCIDRs(input string) ([]string, error) {
	fields := strings.FieldsFunc(input, func(r rune) bool {
		return r == ',' || r == ';' || unicode.IsSpace(r)
	})
	normalized, _, err := normalizeCrossSubnetCIDRs(fields)
	if err != nil {
		return nil, err
	}
	return normalized, nil
}

func normalizeCrossSubnetCIDRs(entries []string) ([]string, []*net.IPNet, error) {
	type candidate struct {
		text string
		ip   net.IP
		net  *net.IPNet
		ones int
		keep bool
	}
	var candidates []candidate
	seen := make(map[string]bool)
	for _, raw := range entries {
		text := strings.TrimSpace(raw)
		if text == "" {
			continue
		}
		ip, network, err := net.ParseCIDR(text)
		if err != nil {
			return nil, nil, fmt.Errorf("无效的 CIDR 网段 %q", text)
		}
		if ip.To4() == nil || network.IP.To4() == nil {
			return nil, nil, fmt.Errorf("仅支持 IPv4 CIDR 网段 %q", text)
		}
		network.IP = network.IP.To4()
		ones, bits := network.Mask.Size()
		if bits != 32 {
			return nil, nil, fmt.Errorf("无效的 IPv4 掩码 %q", text)
		}
		normalized := network.String()
		if seen[normalized] {
			continue
		}
		seen[normalized] = true
		candidates = append(candidates, candidate{
			text: normalized, ip: ip.To4(), net: network, ones: ones, keep: true,
		})
	}
	// Drop CIDRs already covered by a wider CIDR in the list (for example
	// 192.168.0.0/25 inside 192.168.0.0/24) so the same hosts are not probed
	// twice or counted twice against the host limit.
	for i := range candidates {
		for j := range candidates {
			if i == j || candidates[j].ones >= candidates[i].ones {
				continue
			}
			if candidates[j].net.Contains(candidates[i].net.IP) {
				candidates[i].keep = false
				break
			}
		}
	}
	var out []string
	var nets []*net.IPNet
	total := 0
	for _, candidate := range candidates {
		if !candidate.keep {
			continue
		}
		hosts := crossSubnetHostCount(candidate.ones)
		if hosts > maxCrossSubnetHosts || total+hosts > maxCrossSubnetHosts {
			return nil, nil, fmt.Errorf("探测主机总数超过上限 %d（含网段 %s）", maxCrossSubnetHosts, candidate.text)
		}
		total += hosts
		out = append(out, candidate.text)
		nets = append(nets, candidate.net)
	}
	return out, nets, nil
}

func crossSubnetHostCount(ones int) int {
	switch {
	case ones == 32:
		return 1
	case ones == 31:
		return 2
	case ones < 0 || 32-ones >= 31:
		return maxCrossSubnetHosts + 1
	default:
		return (1 << (32 - ones)) - 2
	}
}

// enumerateCrossSubnetTargets expands CIDRs into scannable IPv4 addresses.
// Network and broadcast addresses are skipped for /30 and larger networks.
func enumerateCrossSubnetTargets(networks []*net.IPNet) []net.IP {
	var targets []net.IP
	for _, network := range networks {
		base := network.IP.To4()
		if base == nil || len(base) != 4 {
			continue
		}
		ones, bits := network.Mask.Size()
		if bits != 32 {
			continue
		}
		current := append(net.IP(nil), base...)
		for {
			last := allBitsSet(current, network.Mask)
			if ones <= 30 && (current.Equal(base) || last) {
				// skip network and broadcast addresses
			} else if !current.IsLoopback() && !current.IsUnspecified() && !current.IsMulticast() {
				targets = append(targets, append(net.IP(nil), current...))
			}
			if last {
				break
			}
			incrementIPv4(current)
		}
	}
	return targets
}

func allBitsSet(ip net.IP, mask net.IPMask) bool {
	if len(ip) != len(mask) {
		return false
	}
	for i := range ip {
		if ip[i]&^mask[i] != ^mask[i] {
			return false
		}
	}
	return true
}

func incrementIPv4(ip net.IP) {
	for i := len(ip) - 1; i >= 0; i-- {
		ip[i]++
		if ip[i] != 0 {
			return
		}
	}
}

// fallbackCrossSubnetCIDRs derives one /24 per cached IPv4 endpoint. It is
// only used when the user enabled cross-subnet discovery without entering
// CIDRs, so a previous LAN address still provides a useful starting point.
func fallbackCrossSubnetCIDRs(entries []cachedEndpoint) []string {
	seen := make(map[string]bool)
	var out []string
	for _, entry := range entries {
		for _, raw := range entry.IPs {
			ip := net.ParseIP(strings.TrimSpace(raw))
			v4 := ip.To4()
			if v4 == nil {
				continue
			}
			cidr := fmt.Sprintf("%d.%d.%d.0/24", v4[0], v4[1], v4[2])
			if !seen[cidr] {
				seen[cidr] = true
				out = append(out, cidr)
			}
		}
	}
	sort.Strings(out)
	return out
}

// SetCrossSubnetDiscovery toggles periodic unicast mDNS probing without
// reconnecting the client. CIDRs must already be validated or empty.
func (c *Client) SetCrossSubnetDiscovery(enabled bool, cidrs []string) error {
	normalized, _, err := normalizeCrossSubnetCIDRs(cidrs)
	if err != nil {
		return err
	}
	c.mu.Lock()
	c.crossSubnetEnabled = enabled
	c.crossSubnetCIDRs = append([]string(nil), normalized...)
	c.crossSubnetGen++
	wake := c.crossSubnetWake
	cancelScan := c.crossSubnetScanCancel
	c.mu.Unlock()
	if cancelScan != nil {
		cancelScan()
	}
	if wake != nil {
		select {
		case wake <- struct{}{}:
		default:
		}
	}
	return nil
}

func (c *Client) wakeCrossSubnet() {
	c.mu.Lock()
	wake := c.crossSubnetWake
	c.mu.Unlock()
	if wake != nil {
		select {
		case wake <- struct{}{}:
		default:
		}
	}
}

func (c *Client) crossSubnetLoop(ctx context.Context) {
	for {
		c.mu.Lock()
		enabled := c.crossSubnetEnabled
		gen := c.crossSubnetGen
		cidrs := append([]string(nil), c.crossSubnetCIDRs...)
		cached := append([]cachedEndpoint(nil), c.cached...)
		wake := c.crossSubnetWake
		c.mu.Unlock()

		if !enabled {
			select {
			case <-ctx.Done():
				return
			case <-wake:
				continue
			}
		}
		if len(cidrs) == 0 {
			cidrs = fallbackCrossSubnetCIDRs(cached)
			if len(cidrs) == 0 {
				c.debugf("lyra: cross-subnet discovery enabled but no CIDRs or cached endpoint")
			}
		}
		if len(cidrs) > 0 && ctx.Err() == nil {
			scanCtx, cancelScan := context.WithCancel(ctx)
			c.mu.Lock()
			current := c.crossSubnetEnabled && c.crossSubnetGen == gen
			if current {
				c.crossSubnetScanCancel = cancelScan
			}
			c.mu.Unlock()
			if current {
				c.scanCrossSubnet(scanCtx, cidrs)
				cancelScan()
				c.mu.Lock()
				if c.crossSubnetGen == gen {
					c.crossSubnetScanCancel = nil
				}
				c.mu.Unlock()
			} else {
				cancelScan()
			}
		}
		timer := time.NewTimer(crossSubnetScanInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-wake:
			timer.Stop()
		case <-timer.C:
		}
	}
}

func (c *Client) scanCrossSubnet(ctx context.Context, cidrs []string) {
	_, networks, err := normalizeCrossSubnetCIDRs(cidrs)
	if err != nil {
		c.logf("lyra: cross-subnet discovery skipped invalid CIDR: %v", err)
		return
	}
	targets := enumerateCrossSubnetTargets(networks)
	if len(targets) == 0 {
		return
	}
	c.debugf("lyra: cross-subnet scan cidrs=%v targets=%d", cidrs, len(targets))
	jobs := make(chan net.IP)
	results := make(chan discoveredDevice, len(targets))
	var wg sync.WaitGroup
	for i := 0; i < crossSubnetWorkers && i < len(targets); i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ip := range jobs {
				if ctx.Err() != nil {
					return
				}
				device, ok, err := queryCrossSubnetMDNS(ctx, ip, crossSubnetQueryTimeout)
				if err != nil || !ok {
					continue
				}
				results <- device
			}
		}()
	}
	go func() {
		defer close(jobs)
		for _, ip := range targets {
			select {
			case <-ctx.Done():
				return
			case jobs <- ip:
			}
		}
	}()
	go func() {
		wg.Wait()
		close(results)
	}()

	byID := make(map[string]discoveredDevice)
	for device := range results {
		prev, exists := byID[device.ID]
		if !exists || firstIPString(device) < firstIPString(prev) {
			byID[device.ID] = device
		}
	}
	c.debugf("lyra: cross-subnet scan found %d device(s)", len(byID))
	for _, device := range byID {
		if ctx.Err() != nil {
			return
		}
		c.noteCrossSubnetDevice(device)
	}
}

func firstIPString(device discoveredDevice) string {
	if len(device.IPs) > 0 {
		return device.IPs[0].String()
	}
	return device.Host
}

func (c *Client) noteCrossSubnetDevice(device discoveredDevice) {
	c.mu.Lock()
	var previous string
	for _, raw := range c.cached {
		entry, ok := sanitizeCachedEndpoint(raw)
		if ok && entry.ID == device.ID && len(entry.IPs) > 0 {
			previous = net.JoinHostPort(entry.IPs[0], fmt.Sprint(entry.Port))
			break
		}
	}
	c.mu.Unlock()
	current := device.displayAddress()
	if previous != "" && previous != current {
		c.logf("lyra: cross-subnet discovery moved %s from %s to %s", device.ID, previous, current)
	}
	c.noteMDNSDevice(device)
}

func buildCrossSubnetQuery() ([]byte, error) {
	msg := new(dns.Msg)
	msg.SetQuestion(lyraMDNSService+".local.", dns.TypePTR)
	msg.RecursionDesired = false
	if len(msg.Question) == 1 {
		// QU bit asks the phone's mDNS responder to answer by unicast.
		msg.Question[0].Qclass = dns.ClassINET | 0x8000
	}
	return msg.Pack()
}

func queryCrossSubnetMDNS(ctx context.Context, ip net.IP, timeout time.Duration) (discoveredDevice, bool, error) {
	if ctx.Err() != nil {
		return discoveredDevice{}, false, ctx.Err()
	}
	if ip == nil || ip.To4() == nil {
		return discoveredDevice{}, false, errors.New("lyra: cross-subnet probe needs an IPv4 address")
	}
	payload, err := buildCrossSubnetQuery()
	if err != nil {
		return discoveredDevice{}, false, err
	}
	conn, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: ip, Port: crossSubnetMDNSPort})
	if err != nil {
		return discoveredDevice{}, false, err
	}
	defer conn.Close()
	deadline := time.Now().Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return discoveredDevice{}, false, err
	}
	if _, err := conn.Write(payload); err != nil {
		return discoveredDevice{}, false, err
	}
	buf := make([]byte, crossSubnetMaxResponseLen)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return discoveredDevice{}, false, err
		}
		var response dns.Msg
		if err := response.Unpack(buf[:n]); err != nil {
			continue
		}
		if device, ok := parseCrossSubnetResponse(&response, ip); ok {
			return device, true, nil
		}
		if !time.Now().Before(deadline) {
			return discoveredDevice{}, false, errors.New("lyra: cross-subnet mDNS response had no advertisement")
		}
	}
}

func parseCrossSubnetResponse(response *dns.Msg, ip net.IP) (discoveredDevice, bool) {
	if response == nil {
		return discoveredDevice{}, false
	}
	sections := [][]dns.RR{response.Answer, response.Ns, response.Extra}
	host := ""
	for _, section := range sections {
		for _, rr := range section {
			srv, ok := rr.(*dns.SRV)
			if !ok {
				continue
			}
			candidate := strings.TrimSuffix(strings.TrimSpace(srv.Target), ".")
			if candidate != "" && len(candidate) <= 255 && strings.IndexFunc(candidate, unicode.IsControl) < 0 {
				host = candidate
				break
			}
		}
		if host != "" {
			break
		}
	}
	for _, section := range sections {
		for _, rr := range section {
			txt, ok := rr.(*dns.TXT)
			if !ok {
				continue
			}
			raw, ok := decodeAppDataTXT(txt.Txt)
			if !ok {
				continue
			}
			ad, err := parseAdvertisement(raw)
			if err != nil || ad.KCPPort == 0 {
				continue
			}
			model := ad.Model
			if len(model) > 256 || strings.IndexFunc(model, unicode.IsControl) >= 0 {
				model = ""
			}
			return discoveredDevice{
				ID:         strings.ToUpper(hex.EncodeToString(ad.DeviceID[:])),
				DeviceType: ad.DeviceType,
				Model:      model,
				Host:       host,
				Port:       int(ad.KCPPort),
				IPs:        []net.IP{append(net.IP(nil), ip.To4()...)},
			}, true
		}
	}
	return discoveredDevice{}, false
}
