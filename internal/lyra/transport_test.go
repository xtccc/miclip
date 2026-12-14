package lyra

import (
	"bytes"
	"net"
	"testing"
	"time"
)

func newTestTransport() (*transport, *[][]byte, *time.Time) {
	var written [][]byte
	transport := newTransportWriter(func(packet []byte) error {
		written = append(written, append([]byte(nil), packet...))
		return nil
	})
	now := time.Unix(1700000000, 0)
	transport.start = now
	transport.now = func() time.Time { return now }
	return transport, &written, &now
}

func lastSegment(t *testing.T, written *[][]byte) kcpSegment {
	t.Helper()
	if len(*written) == 0 {
		t.Fatal("no packet written")
	}
	packets, err := parseSegments((*written)[len(*written)-1])
	if err != nil || len(packets) != 1 {
		t.Fatalf("parse written packet: %v (%d segments)", err, len(packets))
	}
	return packets[0]
}

// TestNewTransportWiresSocket guards the bug where newTransport created the
// write closure but left t.conn nil, making every real receive fail with
// "transport has no socket". Loopback only: no packets are exchanged.
func TestNewTransportWiresSocket(t *testing.T) {
	server, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer server.Close()
	client, err := net.DialUDP("udp", nil, server.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	transport := newTransport(client)
	if transport.conn != client {
		t.Fatal("newTransport did not retain the socket")
	}
	message, err := transport.receive(time.Now().Add(20 * time.Millisecond))
	if err != nil {
		t.Fatalf("idle receive on wired socket: %v", err)
	}
	if message != nil {
		t.Fatalf("idle receive returned %d bytes", len(message))
	}
	if err := transport.close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if _, err := transport.receive(time.Now().Add(time.Second)); err == nil {
		t.Fatal("receive after close did not fail")
	}
}

// TestTransportLoopbackReceiveAndAck exercises the real socket receive path,
// reassembly and ack writing over loopback. It is not an interop test.
func TestTransportLoopbackReceiveAndAck(t *testing.T) {
	phone, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer phone.Close()
	client, err := net.DialUDP("udp", nil, phone.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	transport := newTransport(client)
	defer transport.close()

	push := kcpPacket(kcpCommandPush, 0, 42, 0, 0, []byte("hello"))
	if _, err := phone.WriteToUDP(push, client.LocalAddr().(*net.UDPAddr)); err != nil {
		t.Fatalf("write push: %v", err)
	}
	message, err := transport.receive(time.Now().Add(2 * time.Second))
	if err != nil {
		t.Fatalf("receive: %v", err)
	}
	if !bytes.Equal(message, []byte("hello")) {
		t.Fatalf("message = %q", message)
	}

	if err := phone.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}
	buffer := make([]byte, 256)
	n, _, err := phone.ReadFromUDP(buffer)
	if err != nil {
		t.Fatalf("read ack: %v", err)
	}
	segments, err := parseSegments(buffer[:n])
	if err != nil || len(segments) != 1 {
		t.Fatalf("parse ack: %v (%d segments)", err, len(segments))
	}
	if segments[0].command != kcpCommandAck || segments[0].sequence != 0 || segments[0].timestamp != 42 {
		t.Fatalf("ack = %+v", segments[0])
	}
}

func TestTransportReordersFragmentsAndIgnoresDuplicates(t *testing.T) {
	transport, _, _ := newTestTransport()
	tail := kcpPacket(kcpCommandPush, 0, 0, 1, 0, []byte("world"))
	if err := transport.ingest(tail); err != nil {
		t.Fatalf("ingest tail: %v", err)
	}
	if err := transport.ingest(tail); err != nil {
		t.Fatalf("ingest duplicate tail: %v", err)
	}
	if len(transport.ready) != 0 {
		t.Fatal("message assembled before the first fragment")
	}

	head := kcpPacket(kcpCommandPush, 1, 0, 0, 0, []byte("hello "))
	if err := transport.ingest(head); err != nil {
		t.Fatalf("ingest head: %v", err)
	}
	if len(transport.ready) != 1 || string(transport.ready[0]) != "hello world" {
		t.Fatalf("ready = %q", transport.ready)
	}
	transport.ready = nil
	if err := transport.ingest(head); err != nil {
		t.Fatalf("ingest duplicate head: %v", err)
	}
	if len(transport.ready) != 0 {
		t.Fatal("duplicate fragment produced another message")
	}
}

func TestTransportRetransmitsUntilAcknowledged(t *testing.T) {
	transport, written, now := newTestTransport()
	if err := transport.send([]byte("synthetic")); err != nil {
		t.Fatalf("send: %v", err)
	}
	if len(*written) != 1 {
		t.Fatalf("wrote %d packets, want 1", len(*written))
	}
	segment := lastSegment(t, written)
	if string(segment.body) != "synthetic" || segment.command != kcpCommandPush {
		t.Fatalf("segment = %+v", segment)
	}

	*now = now.Add(100 * time.Millisecond)
	if err := transport.flush(); err != nil {
		t.Fatalf("flush: %v", err)
	}
	if len(*written) != 1 {
		t.Fatal("retransmitted before the 350ms timer")
	}
	*now = now.Add(400 * time.Millisecond)
	if err := transport.flush(); err != nil {
		t.Fatalf("flush: %v", err)
	}
	if len(*written) != 2 {
		t.Fatalf("wrote %d packets after timeout, want 2", len(*written))
	}

	if err := transport.ingest(kcpPacket(kcpCommandAck, 0, 0, 0, 1, nil)); err != nil {
		t.Fatalf("ingest ack: %v", err)
	}
	if len(transport.outbound) != 0 {
		t.Fatalf("outbound = %d after ack", len(transport.outbound))
	}
}

func TestTransportAcknowledgesPushesAndAnswersWask(t *testing.T) {
	transport, written, _ := newTestTransport()
	push := kcpPacket(kcpCommandPush, 0, 77, 9, 0, []byte("x"))
	if err := transport.ingest(push); err != nil {
		t.Fatalf("ingest push: %v", err)
	}
	ack := lastSegment(t, written)
	if ack.command != kcpCommandAck || ack.sequence != 9 || ack.timestamp != 77 {
		t.Fatalf("ack = %+v", ack)
	}
	if err := transport.ingest(kcpPacket(kcpCommandWask, 0, 0, 0, 0, nil)); err != nil {
		t.Fatalf("ingest wask: %v", err)
	}
	win := lastSegment(t, written)
	if win.command != kcpCommandWin || win.next != transport.receiveNext {
		t.Fatalf("win = %+v", win)
	}
}

func TestTransportRejectsInconsistentFragments(t *testing.T) {
	transport, _, _ := newTestTransport()
	first := kcpPacket(kcpCommandPush, 2, 0, 0, 0, []byte("a"))
	if err := transport.ingest(first); err != nil {
		t.Fatalf("ingest first: %v", err)
	}
	second := kcpPacket(kcpCommandPush, 0, 0, 1, 0, []byte("b"))
	if err := transport.ingest(second); err == nil {
		t.Fatal("accepted a fragment out of sequence")
	}
}

func TestTransportBoundsPeerSegmentsAndWindow(t *testing.T) {
	transport, _, _ := newTestTransport()
	large := kcpPacket(kcpCommandPush, 0, 0, 0, 0, make([]byte, transportPeerBody+1))
	if err := transport.ingest(large); err == nil {
		t.Fatal("accepted an oversized peer segment")
	}
	badFragment := kcpPacket(kcpCommandPush, 200, 0, 0, 0, []byte("x"))
	if err := transport.ingest(badFragment); err == nil {
		t.Fatal("accepted an invalid fragment count")
	}

	outsideWindow := kcpPacket(kcpCommandPush, 0, 0, transportWindow, 0, []byte("x"))
	if err := transport.ingest(outsideWindow); err != nil {
		t.Fatalf("out-of-window segment returned an error: %v", err)
	}
	if len(transport.ready) != 0 || len(transport.incoming) != 0 {
		t.Fatal("out-of-window segment was buffered")
	}
}

func TestTransportSendWindowAndMessageLimit(t *testing.T) {
	transport, _, _ := newTestTransport()
	big := make([]byte, transportLimit)
	if err := transport.send(big); err != nil {
		t.Fatalf("send limit: %v", err)
	}
	if len(transport.outbound) != (transportLimit+transportPayloadMTU-1)/transportPayloadMTU {
		t.Fatalf("outbound = %d", len(transport.outbound))
	}
	if err := transport.send(big); err == nil {
		t.Fatal("send accepted a full window")
	}
	if err := transport.send(make([]byte, transportLimit+1)); err == nil {
		t.Fatal("send accepted an oversized message")
	}
	if err := transport.send(nil); err == nil {
		t.Fatal("send accepted an empty message")
	}
}

func TestTransportAcksDuplicateSegments(t *testing.T) {
	transport, written, _ := newTestTransport()
	push := kcpPacket(kcpCommandPush, 0, 0, 5, 0, []byte("x"))
	if err := transport.ingest(push); err != nil {
		t.Fatalf("ingest: %v", err)
	}
	count := len(*written)
	if err := transport.ingest(push); err != nil {
		t.Fatalf("ingest duplicate: %v", err)
	}
	if len(*written) <= count {
		t.Fatal("duplicate segment was not acknowledged")
	}
	if ack := lastSegment(t, written); ack.command != kcpCommandAck || ack.sequence != 5 {
		t.Fatalf("ack = %+v", ack)
	}
}

func TestTransportIgnoresMalformedDatagrams(t *testing.T) {
	transport, _, _ := newTestTransport()
	garbage := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	if err := transport.ingest(garbage); err != nil {
		t.Fatalf("ingest garbage: %v", err)
	}
	if len(transport.ready) != 0 {
		t.Fatal("garbage produced a message")
	}
}

func TestTransportReassemblesFragmentSequence(t *testing.T) {
	transport, _, _ := newTestTransport()
	want := bytes.Repeat([]byte("0123456789"), 400)
	if err := transport.send(want); err != nil {
		t.Fatalf("send: %v", err)
	}
	// Feed the sender's fragments, in sequence order, into a fresh receiver
	// to exercise the full multi-fragment path without a socket.
	receiver, _, _ := newTestTransport()
	count := (len(want) + transportPayloadMTU - 1) / transportPayloadMTU
	for i := 0; i < count; i++ {
		start := i * transportPayloadMTU
		end := start + transportPayloadMTU
		if end > len(want) {
			end = len(want)
		}
		packet := kcpPacket(kcpCommandPush, byte(count-i-1), 0, uint32(i), 0, want[start:end])
		if err := receiver.ingest(packet); err != nil {
			t.Fatalf("ingest fragment %d: %v", i, err)
		}
	}
	if len(receiver.ready) != 1 || !bytes.Equal(receiver.ready[0], want) {
		t.Fatalf("reassembled %d messages, want 1 of %d bytes", len(receiver.ready), len(want))
	}
}
