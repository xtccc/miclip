package lyra

import (
	"bytes"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestTextPayloadRoundTrip(t *testing.T) {
	texts := []string{
		"测试 Rust",
		strings.Repeat("x", 127),
		strings.Repeat("y", 128),
		strings.Repeat("z", maxInlineText),
	}
	for _, text := range texts {
		payload, err := textPayload(text, 127)
		if err != nil {
			t.Fatalf("textPayload(%d bytes): %v", len(text), err)
		}
		got, kind := decodeClipboardEvent(payload)
		if kind != clipboardText || got != text {
			t.Fatalf("round trip = %q, %d", got, kind)
		}
	}

	payload, err := textPayload("abc", 1)
	if err != nil {
		t.Fatalf("textPayload: %v", err)
	}
	body, ok := bytesField(payload[1:], 8)
	if !ok {
		t.Fatal("missing message-center envelope")
	}
	packet, ok := bytesField(body, 1)
	if !ok {
		t.Fatal("missing topic packet")
	}
	topics, err := decodeTopics(packet)
	if err != nil || len(topics) != 1 {
		t.Fatalf("decodeTopics: %v, %d topics", err, len(topics))
	}
	if topics[0].id != clipboardTopic || topics[0].sequence != 1 {
		t.Fatalf("topic = %+v", topics[0])
	}
	if !bytes.Equal(topics[0].base, []byte{2, 236}) {
		t.Fatalf("base = %v", topics[0].base)
	}
	if string(topics[0].extension) != "abc" {
		t.Fatalf("extension = %q", topics[0].extension)
	}
}

func TestTextPayloadRejectsEmptyAndOversized(t *testing.T) {
	if _, err := textPayload("", 0); err == nil {
		t.Fatal("accepted empty text")
	}
	if _, err := textPayload(strings.Repeat("x", maxInlineText+1), 0); err == nil {
		t.Fatal("accepted text beyond the inline limit")
	}
	if _, err := textPayload(strings.Repeat("x", maxInlineText), 0); err != nil {
		t.Fatalf("rejected exactly %d bytes: %v", maxInlineText, err)
	}
}

func TestPlaintextHyperOSClipboardPayloadIsDecoded(t *testing.T) {
	// Captured framing from a HyperOS 3 phone: mode-0 local message that still
	// carries the standard message-center topic envelope.
	payload := []byte{
		0x01, 0x08, 0x04, 0x42, 0x1d, 0x0a, 0x1b, 0x00, 0x02, 0x2b, 0x84, 0xec, 0x15, 0xe9,
		0x83, 0xbd, 0xe5, 0xb7, 0xb4, 0xe4, 0xb8, 0x8d, 0xe5, 0xbe, 0x97, 0xe5, 0xb0, 0xb1,
		0xe6, 0x98, 0xaf, 0xe7, 0x9c, 0x8b,
	}
	text, kind := decodeClipboardEvent(payload)
	if kind != clipboardText || text != "都巴不得就是看" {
		t.Fatalf("decoded %q, %d", text, kind)
	}
	if !utf8.ValidString(text) {
		t.Fatal("decoded text is not UTF-8")
	}
}

func TestRelayIsNotClipboard(t *testing.T) {
	topics, err := decodeTopics([]byte{0, 3, 0x49, 0, 0, 0, 0, 0})
	if err != nil {
		t.Fatalf("decodeTopics: %v", err)
	}
	if len(topics) != 1 || topics[0].id != 3 || topics[0].id == clipboardTopic {
		t.Fatalf("topics = %+v", topics)
	}
	if topics[0].sequence != 9 || len(topics[0].base) != 4 || len(topics[0].extension) != 0 {
		t.Fatalf("topic = %+v", topics[0])
	}
}

func TestMultipleTopicsAndTwoByteLength(t *testing.T) {
	packet := []byte{0, 1, 0, 0, 2, 0x21, 0, 236, 0x80, 1}
	packet = append(packet, bytes.Repeat([]byte{'x'}, 128)...)
	topics, err := decodeTopics(packet)
	if err != nil {
		t.Fatalf("decodeTopics: %v", err)
	}
	if len(topics) != 2 {
		t.Fatalf("got %d topics", len(topics))
	}
	if topics[1].id != clipboardTopic || !bytes.Equal(topics[1].base, []byte{0, 236}) {
		t.Fatalf("topic = %+v", topics[1])
	}
	if len(topics[1].extension) != 128 {
		t.Fatalf("extension length = %d", len(topics[1].extension))
	}
}

func TestTruncationCannotBecomeEmptyClipboard(t *testing.T) {
	packet := []byte{0, 2, 0x20, 0, 236, 3, 'a', 'b', 'c'}
	for end := 0; end < len(packet); end++ {
		if _, err := decodeTopics(packet[:end]); err == nil {
			t.Fatalf("accepted prefix %d", end)
		}
	}
	if _, err := decodeTopics(packet); err != nil {
		t.Fatalf("rejected complete packet: %v", err)
	}
	if _, err := decodeTopics([]byte{0, 2, 0, 0x80, 0x80}); err == nil {
		t.Fatal("accepted a three-byte extension length")
	}
	if _, err := decodeTopics([]byte{0, 255, 0, 0}); err == nil {
		t.Fatal("accepted an extended topic definition")
	}
	if _, err := decodeTopics(make([]byte, maxTopicPacket+1)); err == nil {
		t.Fatal("accepted an oversized topic packet")
	}
}

func TestUnsupportedClipboardIsDistinctFromMalformed(t *testing.T) {
	cases := []struct {
		id       byte
		flags    byte
		mime     byte
		expected clipboardEvent
	}{
		{2, 0, 237, clipboardUnsupported},
		{2, 1, 236, clipboardUnsupported},
		{3, 0, 237, clipboardNone},
	}
	for _, c := range cases {
		packet := []byte{0, c.id, 0x20, c.flags, c.mime, 1, 42}
		payload := []byte{1}
		payload = appendIntegerField(payload, 1, 4)
		payload = appendBytesField(payload, 8, appendBytesField(nil, 1, packet))
		if _, kind := decodeClipboardEvent(payload); kind != c.expected {
			t.Fatalf("id=%d flags=%d mime=%d: kind=%d want %d", c.id, c.flags, c.mime, kind, c.expected)
		}
		if _, kind := decodeClipboardEvent(payload[:len(payload)-1]); kind != clipboardNone {
			t.Fatalf("truncated payload decoded as %d", kind)
		}
	}
}

func TestShortTextRequiresClipboardTopicInlineFlagAndTextMime(t *testing.T) {
	base := topic{id: 2, sequence: 0, base: []byte{8, 236}, extension: []byte("测试 Rust")}
	if text, ok := base.shortText(); !ok || text != "测试 Rust" {
		t.Fatalf("shortText = %q, %v", text, ok)
	}
	cases := []topic{
		{id: 3, sequence: 0, base: []byte{8, 236}, extension: []byte("x")},
		{id: 2, sequence: 0, base: []byte{9, 236}, extension: []byte("x")},
		{id: 2, sequence: 0, base: []byte{8, 237}, extension: []byte("x")},
		{id: 2, sequence: 0, base: []byte{8}, extension: []byte("x")},
		{id: 2, sequence: 0, base: []byte{8, 236}, extension: []byte{0xff}},
	}
	for _, value := range cases {
		if _, ok := value.shortText(); ok {
			t.Fatalf("accepted unsupported topic %+v", value)
		}
	}
}

func TestTopicNames(t *testing.T) {
	names := map[uint8]string{1: "power", 2: "universalClipboard", 3: "relay", 4: "handoff", 5: "notify", 9: "unknown"}
	for id, want := range names {
		if got := topicName(id); got != want {
			t.Fatalf("topicName(%d) = %q", id, got)
		}
	}
}
