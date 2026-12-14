package lyra

import (
	"bytes"
	"testing"
)

func TestParseFieldsRoundTrip(t *testing.T) {
	inner := appendIntegerField(nil, 1, 1)
	inner = appendBytesField(inner, 2, []byte("hello"))
	outer := appendIntegerField(nil, 1, 42)
	outer = appendBytesField(outer, 3, inner)
	outer = appendIntegerField(outer, 4, 1<<40)

	fields, err := parseFields(outer)
	if err != nil {
		t.Fatalf("parseFields: %v", err)
	}
	if len(fields) != 3 {
		t.Fatalf("got %d fields, want 3", len(fields))
	}
	if value, ok := integerField(outer, 1); !ok || value != 42 {
		t.Fatalf("integer field 1 = %d, %v", value, ok)
	}
	if value, ok := integerField(outer, 4); !ok || value != 1<<40 {
		t.Fatalf("integer field 4 = %d, %v", value, ok)
	}
	got, ok := bytesField(outer, 3)
	if !ok || !bytes.Equal(got, inner) {
		t.Fatalf("bytes field 3 = %x, %v", got, ok)
	}
	nested, ok := nestedField(outer, 3, 2)
	if !ok || string(nested) != "hello" {
		t.Fatalf("nested field = %q, %v", nested, ok)
	}
}

func TestBytesFieldReturnsLastOccurrence(t *testing.T) {
	value := appendBytesField(nil, 2, []byte("first"))
	value = appendBytesField(value, 2, []byte("second"))
	got, ok := bytesField(value, 2)
	if !ok || string(got) != "second" {
		t.Fatalf("bytesField = %q, %v", got, ok)
	}
}

func TestParseFieldsRejectsHostileInput(t *testing.T) {
	cases := [][]byte{
		{8, 255, 255, 255, 255, 255, 255, 255, 255, 255, 2},
		{0},
		{10, 255, 255, 255, 255, 255, 255, 255, 255, 255, 1},
		{10, 3, 1},
		{11, 0}, // group wire type 3
		{15, 0}, // group wire type 7
		{16, 1, 0},
	}
	for _, input := range cases {
		if _, err := parseFields(input); err == nil {
			t.Fatalf("parseFields(%x) accepted hostile input", input)
		}
	}
	if _, err := parseFieldsLimit(make([]byte, 16), 8); err == nil {
		t.Fatal("parseFieldsLimit accepted oversized input")
	}
}

func TestFrameRoundTrip(t *testing.T) {
	frame, err := encodeFrame(0x09, []byte("device"))
	if err != nil {
		t.Fatalf("encodeFrame: %v", err)
	}
	kind, body, err := decodeFrame(frame)
	if err != nil {
		t.Fatalf("decodeFrame: %v", err)
	}
	if kind != 0x09 || string(body) != "device" {
		t.Fatalf("frame = %x %q", kind, body)
	}
	for end := 0; end < len(frame); end++ {
		if _, _, err := decodeFrame(frame[:end]); err == nil {
			t.Fatalf("decodeFrame accepted prefix %d", end)
		}
	}
	if _, _, err := decodeFrame(append(frame, 0)); err == nil {
		t.Fatal("decodeFrame accepted trailing bytes")
	}
	if _, _, err := decodeFrame([]byte{9, 5, 0, 4}); err == nil {
		t.Fatal("decodeFrame accepted a bad version byte")
	}
	if _, err := encodeFrame(1, make([]byte, 0xffff)); err == nil {
		t.Fatal("encodeFrame accepted an oversized body")
	}
}

func TestKCPPacketAndSegments(t *testing.T) {
	packet := kcpPacket(kcpCommandPush, 0, 123, 0, 0, []byte("test"))
	if len(packet) != kcpHeaderSize+4 {
		t.Fatalf("packet length = %d", len(packet))
	}
	segments, err := parseSegments(packet)
	if err != nil {
		t.Fatalf("parseSegments: %v", err)
	}
	if len(segments) != 1 {
		t.Fatalf("got %d segments", len(segments))
	}
	segment := segments[0]
	if segment.command != kcpCommandPush || segment.timestamp != 123 || string(segment.body) != "test" {
		t.Fatalf("segment = %+v", segment)
	}
	if segment.window != 128 {
		t.Fatalf("window = %d", segment.window)
	}

	for end := 0; end < len(packet); end++ {
		if _, err := parseSegments(packet[:end]); err == nil {
			t.Fatalf("parseSegments accepted prefix %d", end)
		}
	}

	combined := append(append([]byte{}, packet...), kcpPacket(kcpCommandAck, 0, 123, 0, 1, nil)...)
	segments, err = parseSegments(combined)
	if err != nil || len(segments) != 2 {
		t.Fatalf("combined segments = %d, %v", len(segments), err)
	}

	badMagic := append([]byte{}, packet...)
	badMagic[0] ^= 0xff
	if _, err := parseSegments(badMagic); err == nil {
		t.Fatal("accepted bad magic")
	}
	badCommand := append([]byte{}, packet...)
	badCommand[4] = 85
	if _, err := parseSegments(badCommand); err == nil {
		t.Fatal("accepted bad command")
	}
	badLength := append([]byte{}, packet...)
	badLength[20] = 0xff
	if _, err := parseSegments(badLength); err == nil {
		t.Fatal("accepted overlong body")
	}
	if _, err := parseSegments(make([]byte, 65536)); err == nil {
		t.Fatal("accepted oversized datagram")
	}
}
