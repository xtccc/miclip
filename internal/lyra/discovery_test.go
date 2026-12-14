package lyra

import (
	"encoding/base64"
	"net"
	"testing"

	"github.com/grandcat/zeroconf"
)

// syntheticPhone is the fixture from advertisement.rs tests.
var syntheticPhone = []byte{
	0, 0, 1, 1, 2, 3, 4, 10, 3, 1, 0x12, 0x34, 2, 4, 'T', 'e', 's', 't',
}

func TestParseAdvertisementSyntheticPhone(t *testing.T) {
	ad, err := parseAdvertisement(syntheticPhone)
	if err != nil {
		t.Fatalf("parseAdvertisement: %v", err)
	}
	if ad.KCPPort != 0x1234 {
		t.Fatalf("port = %#x", ad.KCPPort)
	}
	if ad.Model != "Test" {
		t.Fatalf("model = %q", ad.Model)
	}
	if ad.DeviceType != 1 {
		t.Fatalf("device type = %d", ad.DeviceType)
	}
	if ad.DeviceID != [4]byte{1, 2, 3, 4} {
		t.Fatalf("device id = %v", ad.DeviceID)
	}
	for end := 0; end < 7; end++ {
		if _, err := parseAdvertisement(syntheticPhone[:end]); err == nil {
			t.Fatalf("accepted header truncated at %d", end)
		}
	}
	encrypted := append([]byte(nil), syntheticPhone...)
	encrypted[1] |= 8
	ad, err = parseAdvertisement(encrypted)
	if err != nil {
		t.Fatalf("encrypted parse: %v", err)
	}
	if ad.Model != "" {
		t.Fatalf("encrypted advertisement exposed model %q", ad.Model)
	}
}

func TestParseAdvertisementSkipsFlaggedOptionalFields(t *testing.T) {
	raw := []byte{
		0, 7, 1, 1, 2, 3, 4,
		0, 0, // flag 1: two bytes
		0, 0, // flag 2: two bytes
		0, 0, 0, // flag 4: three bytes
		10, 3, 1, 0x12, 0x34,
	}
	ad, err := parseAdvertisement(raw)
	if err != nil {
		t.Fatalf("parseAdvertisement: %v", err)
	}
	if ad.KCPPort != 0x1234 {
		t.Fatalf("port = %#x", ad.KCPPort)
	}
}

func TestParseAdvertisementHostileLengthsAndNames(t *testing.T) {
	cases := [][]byte{
		{0, 7, 1, 1, 2, 3, 4},
		{0, 0, 1, 1, 2, 3, 4, 10, 2, 1, 3},
		{0, 0, 1, 1, 2, 3, 4, 2, 1, 0xff},
		{0, 0, 1, 1, 2, 3, 4, 2, 1, 0},
		{0, 0, 1, 1, 2, 3, 4, 0, 1, 1},
		{0, 0, 1, 1, 2, 3, 4, 2, 9},
	}
	for _, input := range cases {
		if _, err := parseAdvertisement(input); err == nil {
			t.Fatalf("accepted hostile advertisement %x", input)
		}
	}
}

func TestParseAdvertisementBoundedRandomInputs(t *testing.T) {
	seed := uint32(0x1234)
	for length := 0; length < 256; length++ {
		input := make([]byte, length)
		for i := range input {
			seed = seed*1664525 + 1013904223
			input[i] = byte(seed >> 24)
		}
		_, _ = parseAdvertisement(input)
	}
}

func TestDecodeAppDataTXT(t *testing.T) {
	encoded := base64.StdEncoding.EncodeToString(syntheticPhone)
	raw, ok := decodeAppDataTXT([]string{"other=1", "AppData=" + encoded})
	if !ok || string(raw) != string(syntheticPhone) {
		t.Fatalf("decodeAppDataTXT = %x, %v", raw, ok)
	}
	if _, ok := decodeAppDataTXT([]string{"other=1", "AppData=!!!"}); ok {
		t.Fatal("accepted invalid base64")
	}
	if _, ok := decodeAppDataTXT(nil); ok {
		t.Fatal("accepted missing AppData")
	}
}

func TestAdvertisementFromEntry(t *testing.T) {
	entry := &zeroconf.ServiceEntry{
		HostName: "phone.local.",
		Text:     []string{"AppData=" + base64.StdEncoding.EncodeToString(syntheticPhone)},
		AddrIPv4: []net.IP{net.ParseIP("192.0.2.9")},
	}
	device, ok := advertisementFromEntry(entry)
	if !ok {
		t.Fatal("advertisementFromEntry rejected a valid fixture")
	}
	if device.ID != "01020304" {
		t.Fatalf("id = %q", device.ID)
	}
	if device.Port != 0x1234 {
		t.Fatalf("port = %d", device.Port)
	}
	if device.Model != "Test" {
		t.Fatalf("model = %q", device.Model)
	}
	if device.Host != "phone.local" {
		t.Fatalf("host = %q", device.Host)
	}
	if len(device.IPs) != 1 || device.IPs[0].String() != "192.0.2.9" {
		t.Fatalf("ips = %v", device.IPs)
	}
	if address := device.displayAddress(); address != "192.0.2.9:4660" {
		t.Fatalf("address = %q", address)
	}

	if _, ok := advertisementFromEntry(nil); ok {
		t.Fatal("accepted a nil entry")
	}
	noPort := []byte{0, 0, 1, 1, 2, 3, 4, 10, 1, 0}
	if _, ok := advertisementFromEntry(&zeroconf.ServiceEntry{
		HostName: "phone.local.",
		Text:     []string{"AppData=" + base64.StdEncoding.EncodeToString(noPort)},
	}); ok {
		t.Fatal("accepted an advertisement without a KCP port")
	}
}

func TestIsLocalAddress(t *testing.T) {
	for _, value := range []string{"127.0.0.1", "::1", "0.0.0.0", "::"} {
		if !isLocalAddress(net.ParseIP(value)) {
			t.Fatalf("%s was not considered local", value)
		}
	}
	if isLocalAddress(net.ParseIP("192.0.2.1")) {
		t.Fatal("documentation address considered local")
	}
}
