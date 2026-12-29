package lyra

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func TestLocalServicesAdvertiseNativeShare(t *testing.T) {
	services := localServices()
	want := []struct {
		name string
		pkg  string
		data []byte
	}{
		{"miLyraShare", "com.xiaomi.hyperConnect", []byte{0, 0, 0, 0, 0, 0, 0, 1}},
		{"miLyraShareTransfer", "com.xiaomi.hyperConnect", nil},
		{"universalClipboard", "com.milink.service", []byte{0}},
	}
	if len(services) != len(want) {
		t.Fatalf("services = %d, want %d", len(services), len(want))
	}
	for i, w := range want {
		if services[i].name != w.name || services[i].pkg != w.pkg || !bytes.Equal(services[i].data, w.data) {
			t.Fatalf("service %d = %+v, want %+v", i, services[i], w)
		}
		encoded, err := encodeService(services[i].name, services[i].pkg, services[i].data)
		if err != nil {
			t.Fatalf("encodeService(%s): %v", w.name, err)
		}
		name, _ := bytesField(encoded, 1)
		pkg, _ := bytesField(encoded, 2)
		data, hasData := bytesField(encoded, 3)
		if string(name) != w.name || string(pkg) != w.pkg {
			t.Fatalf("service %d decode = %q@%q", i, name, pkg)
		}
		if (len(w.data) > 0) != hasData || !bytes.Equal(data, w.data) {
			t.Fatalf("service %d data = %x (present=%v), want %x", i, data, hasData, w.data)
		}
	}
	if _, err := encodeService("miLyraShare", "com.xiaomi.hyperConnect", bytes.Repeat([]byte{0}, 1025)); err == nil {
		t.Fatal("oversized service data accepted")
	}
	if _, err := encodeService("bad name", "pkg", nil); err == nil {
		t.Fatal("invalid service identifier accepted")
	}
}

func TestNetworkingProbeAdvertisesShareAndClipboard(t *testing.T) {
	creds := makeTestCredentials(t)
	h, err := newHandshake(creds)
	if err != nil {
		t.Fatalf("newHandshake: %v", err)
	}
	h.sessionKey = bytes.Repeat([]byte{0x55}, 32)
	frame, err := h.networkingProbe()
	if err != nil {
		t.Fatalf("networkingProbe: %v", err)
	}
	_, body, err := decodeFrame(frame)
	if err != nil {
		t.Fatalf("decodeFrame: %v", err)
	}
	plain, err := aesGCMOpen(h.sessionKey, body[2:])
	if err != nil {
		t.Fatalf("open probe: %v", err)
	}
	device, ok := nestedField(plain[1:], 5, 2)
	if !ok {
		t.Fatal("probe has no device block")
	}
	fields, err := parseFields(device)
	if err != nil {
		t.Fatalf("device fields: %v", err)
	}
	seen := map[string][]byte{}
	for _, f := range fields {
		if f.id != 14 || f.wireType != 2 {
			continue
		}
		name, _ := bytesField(f.bytes, 1)
		pkg, _ := bytesField(f.bytes, 2)
		data, _ := bytesField(f.bytes, 3)
		seen[string(name)+"@"+string(pkg)] = append([]byte(nil), data...)
	}
	if !bytes.Equal(seen["miLyraShare@com.xiaomi.hyperConnect"], []byte{0, 0, 0, 0, 0, 0, 0, 1}) {
		t.Fatalf("miLyraShare data = %x", seen["miLyraShare@com.xiaomi.hyperConnect"])
	}
	if data, ok := seen["miLyraShareTransfer@com.xiaomi.hyperConnect"]; !ok || len(data) != 0 {
		t.Fatalf("miLyraShareTransfer = %v (%v)", data, ok)
	}
	if _, ok := seen["universalClipboard@com.milink.service"]; !ok {
		t.Fatal("universalClipboard service missing")
	}
}

func TestTLVRootUnionAndMalformedInputs(t *testing.T) {
	// Golden from file_transport.rs: client-info with version 1.
	wire := []byte{
		1, 1, 255, 255, 0, 0, 0, 22, 0, 0, 1, 0, 0, 0, 0, 0, 0, 12, 0, 3, 0, 0, 0, 0, 0, 4, 0, 0, 0, 1,
	}
	branch, err := tlvFrame(wire)
	if err != nil {
		t.Fatalf("tlvFrame: %v", err)
	}
	if branch.kind != 0x100 || branch.tag != 0 {
		t.Fatalf("branch = %x/%x", branch.kind, branch.tag)
	}
	nodes, err := parseTLVNodes(branch.value)
	if err != nil || len(nodes) != 1 || binary.BigEndian.Uint32(nodes[0].value) != 1 {
		t.Fatalf("branch nodes = %+v, %v", nodes, err)
	}
	for end := 0; end < len(wire); end++ {
		if _, err := tlvFrame(wire[:end]); err == nil {
			t.Fatalf("truncated frame (%d bytes) accepted", end)
		}
	}
	if _, err := parseTLVNodes([]byte{0, 5, 0, 0, 255, 255, 255, 255}); err == nil {
		t.Fatal("unknown TLV kind accepted")
	}
	if _, err := parseTLVNodes([]byte{0, 3, 0, 0, 0, 0, 0, 1, 0}); err == nil {
		t.Fatal("truncated TLV value accepted")
	}
	many := bytes.Repeat(mustTLV(t, 5, 0, nil), 65)
	if _, err := parseTLVNodes(many); err == nil {
		t.Fatal("oversized TLV list accepted")
	}
	ambiguous := append(append([]byte(nil), branch.value...), branch.value...)
	if _, err := tlvFrame(mustTLV(t, 0x101, 0xffff, ambiguous)); err == nil {
		t.Fatal("ambiguous union accepted")
	}
}

func mustTLV(t *testing.T, kind, tag uint16, value []byte) []byte {
	t.Helper()
	out, err := encodeTLV(kind, tag, value)
	if err != nil {
		t.Fatalf("encodeTLV: %v", err)
	}
	return out
}

func TestBulkSealOpenAndDatagrams(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, 32)
	packet, err := bulkSeal(key, []byte("synthetic control"))
	if err != nil {
		t.Fatalf("bulkSeal: %v", err)
	}
	if !bytes.Equal(packet[:4], []byte{0x81, 0x04, 0, 49}) {
		t.Fatalf("bulk header = %x", packet[:4])
	}
	plain, err := bulkOpen(key, packet)
	if err != nil || string(plain) != "synthetic control" {
		t.Fatalf("bulkOpen = %q, %v", plain, err)
	}
	if _, err := bulkOpen(bytes.Repeat([]byte{0x43}, 32), packet); err == nil {
		t.Fatal("wrong key accepted")
	}
	for _, index := range []int{0, 1, 2, 3, 4, 16, len(packet) - 1} {
		bad := append([]byte(nil), packet...)
		bad[index] ^= 1
		if _, err := bulkOpen(key, bad); err == nil {
			t.Fatalf("tampered byte %d accepted", index)
		}
	}
	for end := 0; end < len(packet); end++ {
		if _, err := bulkOpen(key, packet[:end]); err == nil {
			t.Fatalf("truncated bulk (%d) accepted", end)
		}
	}
	if _, err := bulkSeal(key, nil); err == nil {
		t.Fatal("empty bulk accepted")
	}
	// Version two wrapper with the extra four zero/one bytes.
	v2 := append([]byte{0x82, 0x58}, packet[2:4]...)
	v2 = append(v2, 0, 0, 0, 1)
	v2 = append(v2, packet[4:]...)
	binary.BigEndian.PutUint16(v2[2:4], uint16(len(v2)))
	if got, err := bulkOpen(key, v2); err != nil || string(got) != "synthetic control" {
		t.Fatalf("v2 open = %q, %v", got, err)
	}
	v2[7] = 2
	if _, err := bulkOpen(key, v2); err == nil {
		t.Fatal("v2 with wrong version accepted")
	}

	good := []byte{0x78, 0x56, 0x34, 0x12, 81, 0, 32, 0}
	good = append(good, make([]byte, 12)...)
	good = append(good, 3, 0, 0, 0)
	good = append(good, 'a', 'b', 'c')
	if err := validateBulkDatagram(good); err != nil {
		t.Fatalf("validate good datagram: %v", err)
	}
	for end := 0; end < len(good); end++ {
		if err := validateBulkDatagram(good[:end]); err == nil {
			t.Fatalf("truncated datagram (%d) accepted", end)
		}
	}
	for _, edit := range []struct{ index, value int }{{0, 0}, {4, 85}, {5, 128}, {20, 255}} {
		bad := append([]byte(nil), good...)
		bad[edit.index] = byte(edit.value)
		if err := validateBulkDatagram(bad); err == nil {
			t.Fatalf("bad datagram edit %+v accepted", edit)
		}
	}
	ack := append([]byte(nil), good[:24]...)
	ack[4] = 82
	for i := 20; i < 24; i++ {
		ack[i] = 0
	}
	if err := validateBulkDatagram(append(append([]byte(nil), good...), ack...)); err != nil {
		t.Fatalf("joined datagram: %v", err)
	}
}

func TestExpressControlFrames(t *testing.T) {
	// data_socket_offer shape from file_transport.rs.
	offer, err := dataSocketOffer(12345, bytes.Repeat([]byte{0x42}, 16))
	if err != nil {
		t.Fatalf("dataSocketOffer: %v", err)
	}
	sdk, err := tlvFrame(offer)
	if err != nil || sdk.kind != 0x100 || sdk.tag != 1 {
		t.Fatalf("sdk frame = %+v, %v", sdk, err)
	}
	fields, err := parseTLVNodes(sdk.value)
	if err != nil || len(fields) != 1 || fields[0].tag != 0 || fields[0].kind != 5 {
		t.Fatalf("fields = %+v, %v", fields, err)
	}
	handshake, err := tlvFrame(fields[0].value)
	if err != nil || handshake.kind != 0x100 || handshake.tag != 1 {
		t.Fatalf("handshake = %+v, %v", handshake, err)
	}
	hfields, _ := parseTLVNodes(handshake.value)
	if len(hfields) != 6 {
		t.Fatalf("handshake fields = %d", len(hfields))
	}
	if hfields[3].tag != 3 || binary.BigEndian.Uint32(hfields[3].value) != 12345 {
		t.Fatalf("port field = %+v", hfields[3])
	}
	if hfields[4].tag != 4 || !bytes.Equal(hfields[4].value, bytes.Repeat([]byte{0x42}, 16)) {
		t.Fatalf("key field = %+v", hfields[4])
	}
	if hfields[5].kind != 1 || hfields[5].tag != 5 || !bytes.Equal(hfields[5].value, []byte{1}) {
		t.Fatalf("lanes field = %+v", hfields[5])
	}

	// byte_message round trip through the assembler.
	msg, err := byteMessage(7, []byte("hello"))
	if err != nil {
		t.Fatalf("byteMessage: %v", err)
	}
	branch, _ := tlvFrame(msg)
	if branch.kind != 0x100 || branch.tag != 1 {
		t.Fatalf("byte message branch = %x/%x", branch.kind, branch.tag)
	}
	outer, _ := parseTLVNodes(branch.value)
	if len(outer) != 1 || outer[0].tag != 0 || outer[0].kind != 5 {
		t.Fatalf("outer = %+v", outer)
	}
	express, _ := tlvFrame(outer[0].value)
	if express.kind != 0x100 || express.tag != 2 {
		t.Fatalf("express = %x/%x", express.kind, express.tag)
	}

	// Assembler rejects interleaving, accepts multi-chunk messages.
	chunkPacket := func(id uint32, data []byte, more byte) []byte {
		fields := mustTLV(t, 3, 0, binary.BigEndian.AppendUint32(nil, id))
		fields = append(fields, mustTLV(t, 5, 1, data)...)
		fields = append(fields, mustTLV(t, 1, 2, []byte{more})...)
		out, err := tlvUnion(2, 0x100, fields)
		if err != nil {
			t.Fatalf("union: %v", err)
		}
		return out
	}
	var assembler bytesAssembler
	if out, done, err := assembler.push(chunkPacket(3, []byte("first"), 1)); err != nil || done || out != nil {
		t.Fatalf("partial push = %q %v %v", out, done, err)
	}
	if _, _, err := assembler.push(chunkPacket(4, []byte("other"), 0)); err == nil {
		t.Fatal("interleaved chunks accepted")
	}
	assembler = bytesAssembler{}
	assembler.push(chunkPacket(3, []byte("first"), 1))
	out, done, err := assembler.push(chunkPacket(3, []byte("last"), 0))
	if err != nil || !done || string(out) != "firstlast" {
		t.Fatalf("assembled = %q %v %v", out, done, err)
	}
	if _, _, err := assembler.push(chunkPacket(5, []byte("bad"), 2)); err == nil {
		t.Fatal("invalid more flag accepted")
	}
	big := bytes.Repeat([]byte{0}, shareMaxExpress+1)
	if _, err := byteMessage(1, big); err == nil {
		t.Fatal("oversized byte message accepted")
	}
}

func TestNegotiationReply(t *testing.T) {
	clientInfo := func(serverID, version, maximum uint32) []byte {
		fields := mustTLV(t, 3, 0, binary.BigEndian.AppendUint32(nil, serverID))
		fields = append(fields, mustTLV(t, 3, 1, binary.BigEndian.AppendUint32(nil, version))...)
		fields = append(fields, mustTLV(t, 3, 2, binary.BigEndian.AppendUint32(nil, maximum))...)
		out, err := tlvUnion(0, 0x100, fields)
		if err != nil {
			t.Fatalf("union: %v", err)
		}
		return out
	}
	reply, err := negotiationReply(clientInfo(7, 1, 0xff00), 7)
	if err != nil || reply == nil {
		t.Fatalf("negotiationReply = %v, %v", reply, err)
	}
	branch, err := tlvFrame(reply)
	if err != nil || branch.kind != 0x100 || branch.tag != 4 {
		t.Fatalf("reply = %+v, %v", branch, err)
	}
	fields, _ := parseTLVNodes(branch.value)
	if len(fields) != 2 || binary.BigEndian.Uint32(fields[0].value) != 7 || binary.BigEndian.Uint32(fields[1].value) != 0xff00 {
		t.Fatalf("reply fields = %+v", fields)
	}
	if _, err := negotiationReply(clientInfo(8, 1, 0xff00), 7); err == nil {
		t.Fatal("wrong server id accepted")
	}
	if _, err := negotiationReply(clientInfo(7, 2, 0xff00), 7); err == nil {
		t.Fatal("wrong version accepted")
	}
	if _, err := negotiationReply(clientInfo(7, 1, 16), 7); err == nil {
		t.Fatal("too small packet limit accepted")
	}
	other, err := negotiationReply(clientInfo(7, 1, 32), 7)
	if err != nil || other == nil {
		t.Fatalf("minimum maximum rejected: %v", err)
	}
	otherFrame, _ := shareSDKBytes([]byte("x"))
	if reply, err := negotiationReply(otherFrame, 7); err != nil || reply != nil {
		t.Fatalf("non client-info = %v, %v", reply, err)
	}
}

func TestShareManifestEncodeDecodeAcceptAndCompletion(t *testing.T) {
	files := []outgoingShareFile{
		{name: "sample.txt", size: 4, mime: "text/plain"},
		{name: "empty.bin", size: 0, mime: "application/octet-stream"},
	}
	request, err := encodeShareRequest("Clip", "synthetic-task", files)
	if err != nil {
		t.Fatalf("encodeShareRequest: %v", err)
	}
	manifest, err := decodeShareRequest(request, maxShareFileSize)
	if err != nil {
		t.Fatalf("decodeShareRequest: %v", err)
	}
	if manifest.kind != 1 || manifest.task != "synthetic-task" || len(manifest.files) != 2 {
		t.Fatalf("manifest = %+v", manifest)
	}
	if manifest.files[0].name != "sample.txt" || manifest.files[0].size != 4 || manifest.files[0].id != "file_id_0" {
		t.Fatalf("file[0] = %+v", manifest.files[0])
	}
	if manifest.files[1].name != "empty.bin" || manifest.files[1].size != 0 || manifest.files[1].id != "file_id_1" {
		t.Fatalf("file[1] = %+v", manifest.files[1])
	}
	accept := encodeShareAccept(manifest)
	acceptFields, err := parseFields(accept)
	if err != nil || len(acceptFields) != 2 {
		t.Fatalf("accept fields = %+v, %v", acceptFields, err)
	}
	kind, _ := integerField(accept, 1)
	body, _ := bytesField(accept, 2)
	if kind != 2 {
		t.Fatalf("accept kind = %d", kind)
	}
	if code, _ := integerField(body, 1); code != 1 {
		t.Fatalf("accept echoed kind = %d", code)
	}
	if echo, _ := bytesField(body, 2); string(echo) != "synthetic-task" {
		t.Fatalf("accept task echo = %q", echo)
	}
	if reason, ok := integerField(body, 3); !ok || reason != 0 {
		t.Fatalf("accept reason = %d %v", reason, ok)
	}
	if err := decodeShareAccept(body, "synthetic-task"); err != nil {
		t.Fatalf("decodeShareAccept: %v", err)
	}
	// Android may omit the task echo or send only the kind.
	if err := decodeShareAccept([]byte{0x08, 0x01}, "synthetic-task"); err != nil {
		t.Fatalf("android acceptance rejected: %v", err)
	}
	echoed := append([]byte{0x08, 0x01}, appendBytesField(nil, 2, []byte("synthetic-task"))...)
	if err := decodeShareAccept(echoed, "synthetic-task"); err != nil {
		t.Fatalf("echoed acceptance rejected: %v", err)
	}
	if err := decodeShareAccept(echoed, "other-task"); err == nil {
		t.Fatal("wrong task echo accepted")
	}
	duplicate := append(append([]byte(nil), echoed...), appendBytesField(nil, 2, []byte("synthetic-task"))...)
	if err := decodeShareAccept(duplicate, "synthetic-task"); err == nil {
		t.Fatal("duplicate task echo accepted")
	}
	rejected := append([]byte{0x08, 0x01}, appendIntegerField(nil, 3, 1)...)
	if err := decodeShareAccept(rejected, "synthetic-task"); err == nil {
		t.Fatal("rejected acceptance accepted")
	}
	if err := decodeShareAccept([]byte{0x08, 0x02}, "synthetic-task"); err == nil {
		t.Fatal("wrong acceptance kind accepted")
	}

	completion := encodeShareCompletion(manifest)
	if kind, _ := integerField(completion, 1); kind != 8 {
		t.Fatalf("completion kind = %d", kind)
	}
	compBody, _ := bytesField(completion, 2)
	if value, _ := integerField(compBody, 1); value != 1 {
		t.Fatalf("completion echoed kind = %d", value)
	}
	finish := encodeShareFinish()
	if kind, _ := integerField(finish, 1); kind != 7 {
		t.Fatalf("finish kind = %d", kind)
	}
	finishBody, _ := bytesField(finish, 2)
	if value, _ := integerField(finishBody, 1); value != 1 {
		t.Fatalf("finish body = %d", value)
	}

	for name := range map[string]string{
		"../escape": "a", ".": "b", "..": "c", "a\\b": "d", "a:b": "e", "a\x00b": "f", "\xff": "g", "": "h",
	} {
		bad, err := encodeShareRequest("Clip", "task", []outgoingShareFile{{name: name, size: 1, mime: "x"}})
		if err == nil {
			t.Fatalf("unsafe name %q encoded: %v", name, bad)
		}
		if _, err := decodeShareRequest(buildRequestWithName(name, 1), maxShareFileSize); err == nil {
			t.Fatalf("unsafe name %q decoded", name)
		}
	}
	if _, err := decodeShareRequest(buildRequestWithName("large", ^uint64(0)), maxShareFileSize); err == nil {
		t.Fatal("oversized file accepted")
	}
	if _, err := decodeShareRequest(buildRequestWithName("ok.bin", 1), 0); err == nil {
		t.Fatal("total size limit ignored")
	}
	duplicateID := buildRequestWithFiles([]outgoingShareFile{{name: "a", size: 1, mime: "x"}, {name: "b", size: 1, mime: "x"}}, true)
	if _, err := decodeShareRequest(duplicateID, maxShareFileSize); err == nil {
		t.Fatal("duplicate file ids accepted")
	}
	for end := 0; end < len(request); end++ {
		if _, err := decodeShareRequest(request[:end], maxShareFileSize); err == nil {
			t.Fatalf("truncated manifest (%d) accepted", end)
		}
	}
	extra := append(append([]byte(nil), request...), appendIntegerField(nil, 1, 1)...)
	if _, err := decodeShareRequest(extra, maxShareFileSize); err == nil {
		t.Fatal("duplicate root kind accepted")
	}
}

func buildRequestWithName(name string, size uint64) []byte {
	file := appendBytesField(nil, 1, []byte(name))
	file = appendIntegerField(file, 2, size)
	file = appendBytesField(file, 3, []byte("synthetic-file"))
	body := appendIntegerField(nil, 1, 7)
	body = appendBytesField(body, 3, []byte("synthetic-task"))
	body = appendBytesField(body, 5, file)
	root := appendIntegerField(nil, 1, 1)
	return appendBytesField(root, 2, body)
}

func buildRequestWithFiles(files []outgoingShareFile, duplicateID bool) []byte {
	body := appendIntegerField(nil, 1, 7)
	body = appendBytesField(body, 3, []byte("synthetic-task"))
	for i, f := range files {
		id := "file_id_" + string(rune('0'+i))
		if duplicateID {
			id = "same-id"
		}
		file := appendBytesField(nil, 1, []byte(f.name))
		file = appendIntegerField(file, 2, f.size)
		file = appendBytesField(file, 3, []byte(id))
		body = appendBytesField(body, 5, file)
	}
	root := appendIntegerField(nil, 1, 1)
	return appendBytesField(root, 2, body)
}

func TestShareStreamOfferAndBegin(t *testing.T) {
	offerPacket := func(name string, length uint64, id uint32) []byte {
		fields := mustTLV(t, 3, 0, binary.BigEndian.AppendUint32(nil, 32))
		fields = append(fields, mustTLV(t, 3, 1, binary.BigEndian.AppendUint32(nil, id))...)
		fields = append(fields, mustTLV(t, 4, 2, binary.BigEndian.AppendUint64(nil, length))...)
		fields = append(fields, mustTLV(t, 5, 3, []byte("application/octet-stream"))...)
		fields = append(fields, mustTLV(t, 5, 4, []byte(name))...)
		fields = append(fields, mustTLV(t, 5, 5, []byte("file_id_0"))...)
		out, err := tlvUnion(3, 0x100, fields)
		if err != nil {
			t.Fatalf("union: %v", err)
		}
		return out
	}
	input := offerPacket("example.bin", 100, 7)
	offer, ok, err := parseStreamOffer(input)
	if err != nil || !ok {
		t.Fatalf("parseStreamOffer: %v %v", ok, err)
	}
	if offer.id != 7 || !offer.hasLength || offer.length != 100 || offer.name != "example.bin" || string(offer.tag) != "file_id_0" {
		t.Fatalf("offer = %+v", offer)
	}
	begin, err := streamBegin(offer.id)
	if err != nil {
		t.Fatalf("streamBegin: %v", err)
	}
	branch, _ := tlvFrame(begin)
	if branch.kind != 0x100 || branch.tag != 1 {
		t.Fatalf("begin branch = %x/%x", branch.kind, branch.tag)
	}
	outer, _ := parseTLVNodes(branch.value)
	express, err := tlvFrame(outer[0].value)
	if err != nil || express.kind != 0x100 || express.tag != 4 {
		t.Fatalf("stream begin express = %+v, %v", express, err)
	}
	ack, _ := parseTLVNodes(express.value)
	if len(ack) != 3 || binary.BigEndian.Uint32(ack[0].value) != 0 || binary.BigEndian.Uint32(ack[1].value) != 7 || binary.BigEndian.Uint32(ack[2].value) != 2 {
		t.Fatalf("stream begin ack = %+v", ack)
	}
	if _, _, err := parseStreamOffer(offerPacket("../unsafe", 1, 7)); err == nil {
		t.Fatal("unsafe stream name accepted")
	}
	if offer, _, err := parseStreamOffer(offerPacket("unknown", ^uint64(0), 7)); err != nil || offer.hasLength {
		t.Fatalf("unknown length offer = %+v, %v", offer, err)
	}
	if _, _, err := parseStreamOffer(offerPacket("invalid", ^uint64(0)-1, 7)); err == nil {
		t.Fatal("out of range length accepted")
	}
	if _, _, err := parseStreamOffer(offerPacket("large", maxShareFileSize+1, 7)); err == nil {
		t.Fatal("oversized stream length accepted")
	}
	for end := 0; end < len(input); end++ {
		if _, _, err := parseStreamOffer(input[:end]); err == nil {
			t.Fatalf("truncated stream offer (%d) accepted", end)
		}
	}
	// A non-offer frame is not an error.
	sdk, _ := shareSDKBytes([]byte("x"))
	if _, ok, err := parseStreamOffer(sdk); ok || err != nil {
		t.Fatalf("non offer = %v %v", ok, err)
	}
}

func TestShareRecordSealOpenAndTamper(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, 16)
	input, err := sealShareRecord(key, 7, 0, []byte("synthetic file"))
	if err != nil {
		t.Fatalf("sealShareRecord: %v", err)
	}
	chunk, err := openShareRecord(key, input)
	if err != nil {
		t.Fatalf("openShareRecord: %v", err)
	}
	if chunk.stream != 7 || chunk.offset != 0 || string(chunk.data) != "synthetic file" {
		t.Fatalf("chunk = %+v", chunk)
	}
	end, err := sealShareRecord(key, 7, 14, nil)
	if err != nil {
		t.Fatalf("end record: %v", err)
	}
	endChunk, err := openShareRecord(key, end)
	if err != nil || len(endChunk.data) != 0 || endChunk.offset != 14 {
		t.Fatalf("end chunk = %+v, %v", endChunk, err)
	}
	if _, err := openShareRecord(bytes.Repeat([]byte{0x43}, 16), input); err == nil {
		t.Fatal("wrong data key accepted")
	}
	for _, index := range []int{0, 6, 9, 10, 22, len(input) - 1} {
		bad := append([]byte(nil), input...)
		bad[index] ^= 1
		if _, err := openShareRecord(key, bad); err == nil {
			t.Fatalf("tampered byte %d accepted", index)
		}
	}
	for cut := 0; cut < len(input); cut++ {
		if _, err := openShareRecord(key, input[:cut]); err == nil {
			t.Fatalf("truncated record (%d) accepted", cut)
		}
	}
	if _, err := sealShareRecord(key, 1, 0, make([]byte, maxStreamData+1)); err == nil {
		t.Fatal("oversized record data accepted")
	}
	if _, err := openShareRecord(key, input[:10]); err == nil {
		t.Fatal("header-only record accepted")
	}
}

func TestIncomingShareFileStore(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"../escape", "..", "/absolute", "a/b", "a\\b", "C:drive", "nul\x00name", ""} {
		if _, err := createIncomingShareFile(root, name, 3); err == nil {
			t.Fatalf("unsafe name %q accepted", name)
		}
	}
	// Incomplete file: temporary is cleaned up and nothing is published.
	file, err := createIncomingShareFile(root, "sample.txt", 6)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if err := file.write([]byte("abc")); err != nil {
		t.Fatalf("write: %v", err)
	}
	if file.received != 3 {
		t.Fatalf("received = %d", file.received)
	}
	if _, err := file.commit(nil); err == nil {
		t.Fatal("incomplete commit accepted")
	}
	info, err := os.Lstat(file.temporary)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("temp mode = %v, %v", info, err)
	}
	file.abort()
	if _, err := os.Lstat(file.temporary); !os.IsNotExist(err) {
		t.Fatalf("temp not removed: %v", err)
	}
	entries, _ := os.ReadDir(root)
	if len(entries) != 0 {
		t.Fatalf("directory has %d entries after abort", len(entries))
	}
	// Overlong write and checksum mismatch keep the temp unpublished.
	file, _ = createIncomingShareFile(root, "sample.txt", 3)
	if err := file.write([]byte("abcd")); err == nil {
		t.Fatal("overlong write accepted")
	}
	if err := file.write([]byte("abc")); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, err := file.commit(make([]byte, 32)); err == nil {
		t.Fatal("checksum mismatch accepted")
	}
	file.abort()
	entries, _ = os.ReadDir(root)
	if len(entries) != 0 {
		t.Fatalf("directory has %d entries after failed commit", len(entries))
	}
	// Existing files survive; collisions get numbered names.
	if err := os.WriteFile(filepath.Join(root, "sample.txt"), []byte("existing"), 0o600); err != nil {
		t.Fatal(err)
	}
	file, _ = createIncomingShareFile(root, "sample.txt", 3)
	file.write([]byte("a"))
	file.write([]byte("bc"))
	digest := sha256.Sum256([]byte("abc"))
	saved, err := file.commit(digest[:])
	if err != nil {
		t.Fatalf("commit: %v", err)
	}
	if filepath.Base(saved) != "sample (1).txt" {
		t.Fatalf("saved = %s", saved)
	}
	data, _ := os.ReadFile(saved)
	if string(data) != "abc" {
		t.Fatalf("saved data = %q", data)
	}
	original, _ := os.ReadFile(filepath.Join(root, "sample.txt"))
	if string(original) != "existing" {
		t.Fatalf("original overwritten: %q", original)
	}
	entries, _ = os.ReadDir(root)
	if len(entries) != 2 {
		t.Fatalf("directory entries = %d", len(entries))
	}
	if !validShareName("photo 01.png") || !validShareName(".env") {
		t.Fatal("valid names rejected")
	}
	if stem, ext := splitShareName("archive.tar.gz"); stem != "archive.tar" || ext != ".gz" {
		t.Fatalf("split = %q %q", stem, ext)
	}
	if stem, ext := splitShareName(".env"); stem != ".env" || ext != "" {
		t.Fatalf("dotfile split = %q %q", stem, ext)
	}
}

func TestShareDirectoryAllowsSymlinkToRealDirectory(t *testing.T) {
	root := t.TempDir()
	realDir := filepath.Join(root, "real")
	if err := os.Mkdir(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "Downloads")
	if err := os.Symlink(realDir, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if err := shareDirectory(link); err != nil {
		t.Fatalf("symlink to real directory rejected: %v", err)
	}
	file := filepath.Join(root, "not-a-dir")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := shareDirectory(file); err == nil {
		t.Fatal("regular file accepted as receive directory")
	}
	broken := filepath.Join(root, "broken")
	if err := os.Symlink(filepath.Join(root, "missing"), broken); err != nil {
		t.Fatal(err)
	}
	if err := shareDirectory(broken); err == nil {
		t.Fatal("broken symlink accepted as receive directory")
	}
}

func TestShareStreamReceiverValidatesOrderAndEnd(t *testing.T) {
	root := t.TempDir()
	receiver, err := newShareStreamReceiver(7, 0, root, "sample.bin", 4)
	if err != nil {
		t.Fatalf("receiver: %v", err)
	}
	if _, _, err := receiver.push(shareChunk{stream: 8, offset: 0, data: []byte("data")}); err == nil {
		t.Fatal("wrong stream accepted")
	}
	if _, _, err := receiver.push(shareChunk{stream: 7, offset: 1, data: []byte("data")}); err == nil {
		t.Fatal("wrong offset accepted")
	}
	ended, _, err := receiver.push(shareChunk{stream: 7, offset: 0, data: []byte("data")})
	if err != nil || ended {
		t.Fatalf("data push = %v, %v", ended, err)
	}
	if _, err := os.Stat(filepath.Join(root, "sample.bin")); !os.IsNotExist(err) {
		t.Fatal("file published before end record")
	}
	ended, saved, err := receiver.push(shareChunk{stream: 7, offset: 4})
	if err != nil || !ended || filepath.Base(saved) != "sample.bin" {
		t.Fatalf("end push = %v %q %v", ended, saved, err)
	}
	if data, _ := os.ReadFile(filepath.Join(root, "sample.bin")); string(data) != "data" {
		t.Fatalf("saved = %q", data)
	}
	if _, _, err := receiver.push(shareChunk{stream: 7, offset: 4}); err == nil {
		t.Fatal("data after end accepted")
	}

	// Incomplete end record is rejected and leaves no published file.
	partial, _ := newShareStreamReceiver(9, 1, root, "partial.bin", 5)
	partial.push(shareChunk{stream: 9, offset: 0, data: []byte("x")})
	if _, _, err := partial.push(shareChunk{stream: 9, offset: 1}); err == nil {
		t.Fatal("short end record accepted")
	}
	partial.abort()
	if _, err := os.Stat(filepath.Join(root, "partial.bin")); !os.IsNotExist(err) {
		t.Fatal("partial file published")
	}
}
