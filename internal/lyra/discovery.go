package lyra

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/grandcat/zeroconf"
)

// lyraMDNSService is the DNS-SD service phones announce.
const lyraMDNSService = "_lyra-mdns._udp"

var errAdvertisement = errors.New("lyra: invalid mDNS advertisement")

// advertisement is the decoded Xiaomi DNS-SD AppData payload.
type advertisement struct {
	DeviceType uint8
	DeviceID   [4]byte
	KCPPort    uint16
	Model      string
}

// parseAdvertisement mirrors advertisement.rs:
//
//	flags be16 | device_type u8 | device_id [4]u8 |
//	  optional fields selected by flags |
//	  repeated (tag u8, length u8, value)
func parseAdvertisement(raw []byte) (advertisement, error) {
	var ad advertisement
	if len(raw) < 7 || len(raw) > 3072 {
		return ad, errAdvertisement
	}
	flags := binary.BigEndian.Uint16(raw[0:2])
	ad.DeviceType = raw[2]
	copy(ad.DeviceID[:], raw[3:7])

	pos := 7
	for _, optional := range []struct {
		bit    uint16
		length int
	}{{1, 2}, {2, 2}, {4, 3}} {
		if flags&optional.bit != 0 {
			pos += optional.length
		}
	}
	if pos > len(raw) {
		return ad, errAdvertisement
	}

	for pos < len(raw) {
		if len(raw)-pos < 2 {
			return ad, errAdvertisement
		}
		tag := raw[pos]
		length := int(raw[pos+1])
		pos += 2
		if length > len(raw)-pos {
			return ad, errAdvertisement
		}
		value := raw[pos : pos+length]
		switch tag {
		case 0:
			if len(value) == 0 {
				return ad, errAdvertisement
			}
			required := 1
			if value[0]&1 != 0 {
				required++
			}
			if value[0]&8 != 0 {
				required += 2
			}
			if value[0]&16 != 0 {
				required++
			}
			if len(value) < required {
				return ad, errAdvertisement
			}
		case 10:
			if len(value) == 0 {
				return ad, errAdvertisement
			}
			if value[0]&1 != 0 {
				if len(value) < 3 {
					return ad, errAdvertisement
				}
				ad.KCPPort = binary.BigEndian.Uint16(value[1:3])
			}
		case 2:
			// Encrypted advertisements (flag 8) do not carry a usable model.
			if flags&8 != 0 {
				break
			}
			if !utf8.Valid(value) || strings.IndexByte(string(value), 0) >= 0 {
				return ad, errAdvertisement
			}
			ad.Model = string(value)
		}
		pos += length
	}
	return ad, nil
}

// decodeAppDataTXT extracts and base64-decodes the AppData TXT attribute.
func decodeAppDataTXT(txt []string) ([]byte, bool) {
	for _, item := range txt {
		key, value, ok := strings.Cut(item, "=")
		if !ok {
			continue
		}
		if key != "AppData" && key != "appdata" {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(value)
		if err != nil {
			continue
		}
		return raw, true
	}
	return nil, false
}

// discoveredDevice is the discovery result handed to the session layer.
type discoveredDevice struct {
	ID         string
	DeviceType uint8
	Model      string
	Host       string
	Port       int
	IPs        []net.IP
	// cached is true when the device came from the endpoint cache instead of
	// a live mDNS answer.
	cached bool
}

func (d discoveredDevice) displayAddress() string {
	if len(d.IPs) > 0 {
		return net.JoinHostPort(d.IPs[0].String(), fmt.Sprint(d.Port))
	}
	return net.JoinHostPort(d.Host, fmt.Sprint(d.Port))
}

// advertisementFromEntry converts a zeroconf browse result. Entries without
// a decodeable AppData, a usable KCP port or a sane host are ignored.
func advertisementFromEntry(entry *zeroconf.ServiceEntry) (discoveredDevice, bool) {
	if entry == nil {
		return discoveredDevice{}, false
	}
	raw, ok := decodeAppDataTXT(entry.Text)
	if !ok {
		return discoveredDevice{}, false
	}
	ad, err := parseAdvertisement(raw)
	if err != nil || ad.KCPPort == 0 {
		return discoveredDevice{}, false
	}
	host := strings.TrimSuffix(strings.TrimSpace(entry.HostName), ".")
	if host == "" || len(host) > 255 {
		return discoveredDevice{}, false
	}

	var ipv4, ipv6 []net.IP
	seen := make(map[string]bool)
	for _, ip := range append(append([]net.IP{}, entry.AddrIPv4...), entry.AddrIPv6...) {
		if ip == nil || isLocalAddress(ip) {
			continue
		}
		key := ip.String()
		if seen[key] {
			continue
		}
		seen[key] = true
		if ip.To4() != nil {
			ipv4 = append(ipv4, ip)
		} else {
			ipv6 = append(ipv6, ip)
		}
	}
	// Prefer IPv4, matching the Rust client, but keep IPv6 as fallback.
	ips := append(ipv4, ipv6...)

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
		IPs:        ips,
	}, true
}

// isLocalAddress filters addresses that belong to this machine. The Rust
// client probes this by binding a UDP socket to the address; comparing against
// the interface list achieves the same without opening sockets.
func isLocalAddress(ip net.IP) bool {
	if ip == nil || ip.IsLoopback() || ip.IsUnspecified() {
		return true
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, addr := range addrs {
		switch value := addr.(type) {
		case *net.IPNet:
			if value.IP.Equal(ip) {
				return true
			}
		case *net.IPAddr:
			if value.IP.Equal(ip) {
				return true
			}
		}
	}
	return false
}

// browseLoop runs a short mDNS browse over and over. zeroconf reports a
// service once and then keeps the channel open, so a single long browse can
// miss a phone that answered while the resolver was busy; a fresh query every
// few seconds also refreshes lastSeen for the online/offline state.
func (c *Client) browseLoop(ctx context.Context) {
	for ctx.Err() == nil {
		c.browseOnce(ctx, 5*time.Second)
		if !sleepContext(ctx, time.Second) {
			return
		}
	}
}

func (c *Client) browseOnce(parent context.Context, timeout time.Duration) {
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	entries := make(chan *zeroconf.ServiceEntry, 16)
	resolver, err := zeroconf.NewResolver()
	if err != nil {
		c.logf("lyra: mDNS resolver unavailable: %v", err)
		return
	}
	if err := resolver.Browse(ctx, lyraMDNSService, "local.", entries); err != nil {
		c.logf("lyra: mDNS browse unavailable: %v", err)
		return
	}
	for {
		select {
		case entry, ok := <-entries:
			if !ok {
				return
			}
			if device, ok := advertisementFromEntry(entry); ok {
				c.noteMDNSDevice(device)
			}
		case <-ctx.Done():
			return
		}
	}
}

func sleepContext(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
