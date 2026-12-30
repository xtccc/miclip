package lyra

import (
	"encoding/base64"
	"net"
	"reflect"
	"testing"

	"github.com/miekg/dns"
)

func TestParseCrossSubnetCIDRs(t *testing.T) {
	got, err := ParseCrossSubnetCIDRs("192.168.1.5/23, 10.0.0.0/24 192.168.1.0/23")
	if err != nil {
		t.Fatalf("ParseCrossSubnetCIDRs: %v", err)
	}
	want := []string{"192.168.0.0/23", "10.0.0.0/24"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ParseCrossSubnetCIDRs = %v, want %v", got, want)
	}
	if empty, err := ParseCrossSubnetCIDRs("  "); err != nil || len(empty) != 0 {
		t.Fatalf("empty CIDRs = %v, %v", empty, err)
	}
	for _, input := range []string{
		"192.168.0.0/33",
		"not-a-cidr",
		"fe80::/64",
		"10.0.0.0/16",
		"10.0.0.0/20, 10.1.0.0/21",
	} {
		if _, err := ParseCrossSubnetCIDRs(input); err == nil {
			t.Errorf("ParseCrossSubnetCIDRs(%q) succeeded, want error", input)
		}
	}
}

func TestParseCrossSubnetCIDRsDropsCoveredSubnets(t *testing.T) {
	for _, input := range []string{
		"192.168.0.0/24, 192.168.0.0/25",
		"192.168.0.0/25, 192.168.0.0/24",
	} {
		got, err := ParseCrossSubnetCIDRs(input)
		if err != nil {
			t.Fatalf("ParseCrossSubnetCIDRs(%q): %v", input, err)
		}
		if !reflect.DeepEqual(got, []string{"192.168.0.0/24"}) {
			t.Errorf("ParseCrossSubnetCIDRs(%q) = %v, want [192.168.0.0/24]", input, got)
		}
	}
	// Overlap must not be double-counted against the host limit.
	if _, err := ParseCrossSubnetCIDRs("10.0.0.0/20, 10.0.0.0/24"); err != nil {
		t.Fatalf("overlapping /20 rejected: %v", err)
	}
}

func TestEnumerateCrossSubnetTargets(t *testing.T) {
	_, networks, err := normalizeCrossSubnetCIDRs([]string{"192.0.2.0/30", "192.0.2.8/31", "192.0.2.12/32"})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, ip := range enumerateCrossSubnetTargets(networks) {
		got = append(got, ip.String())
	}
	want := []string{"192.0.2.1", "192.0.2.2", "192.0.2.8", "192.0.2.9", "192.0.2.12"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("targets = %v, want %v", got, want)
	}
}

func TestFallbackCrossSubnetCIDRs(t *testing.T) {
	entries := []cachedEndpoint{
		{ID: "A", IPs: []string{"192.168.0.145", "10.1.2.3"}},
		{ID: "B", IPs: []string{"192.168.0.192", "fe80::1"}},
	}
	got := fallbackCrossSubnetCIDRs(entries)
	want := []string{"10.1.2.0/24", "192.168.0.0/24"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("fallback = %v, want %v", got, want)
	}
}

func TestCrossSubnetQueryAndResponseParsing(t *testing.T) {
	payload, err := buildCrossSubnetQuery()
	if err != nil {
		t.Fatal(err)
	}
	var query dns.Msg
	if err := query.Unpack(payload); err != nil {
		t.Fatal(err)
	}
	if len(query.Question) != 1 {
		t.Fatalf("questions = %v", query.Question)
	}
	q := query.Question[0]
	if q.Name != "_lyra-mdns._udp.local." || q.Qtype != dns.TypePTR || q.Qclass != (dns.ClassINET|0x8000) {
		t.Fatalf("unexpected question %+v", q)
	}

	txt := &dns.TXT{
		Hdr: dns.RR_Header{Name: "_lyra-mdns._udp.local.", Rrtype: dns.TypeTXT, Class: dns.ClassINET},
		Txt: []string{"AppData=" + base64.StdEncoding.EncodeToString(syntheticPhone)},
	}
	srv := &dns.SRV{
		Hdr:    dns.RR_Header{Name: "_lyra-mdns._udp.local.", Rrtype: dns.TypeSRV, Class: dns.ClassINET},
		Target: "4518E40E.local.",
	}
	response := &dns.Msg{Answer: []dns.RR{srv, txt}}
	device, ok := parseCrossSubnetResponse(response, net.ParseIP("192.168.0.192"))
	if !ok {
		t.Fatal("parseCrossSubnetResponse rejected valid response")
	}
	if device.ID != "01020304" || device.Port != 0x1234 || device.Model != "Test" ||
		device.Host != "4518E40E.local" || len(device.IPs) != 1 || device.IPs[0].String() != "192.168.0.192" {
		t.Fatalf("parsed device = %+v", device)
	}
	if _, ok := parseCrossSubnetResponse(&dns.Msg{}, net.ParseIP("192.168.0.192")); ok {
		t.Fatal("accepted response without AppData")
	}
}

func TestClientSetCrossSubnetDiscovery(t *testing.T) {
	client := New(Options{})
	if err := client.SetCrossSubnetDiscovery(true, []string{"192.168.1.9/23"}); err != nil {
		t.Fatal(err)
	}
	client.mu.Lock()
	enabled := client.crossSubnetEnabled
	cidrs := append([]string(nil), client.crossSubnetCIDRs...)
	client.mu.Unlock()
	if !enabled || !reflect.DeepEqual(cidrs, []string{"192.168.0.0/23"}) {
		t.Fatalf("state = %v %v", enabled, cidrs)
	}
	if err := client.SetCrossSubnetDiscovery(false, []string{"192.168.0.0/16"}); err == nil {
		t.Fatal("accepted oversized CIDR")
	}
	client.mu.Lock()
	defer client.mu.Unlock()
	if !client.crossSubnetEnabled || !reflect.DeepEqual(client.crossSubnetCIDRs, []string{"192.168.0.0/23"}) {
		t.Fatalf("invalid update changed state: %v %v", client.crossSubnetEnabled, client.crossSubnetCIDRs)
	}
}
