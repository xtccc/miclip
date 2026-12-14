package lyra

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func mustHex(t *testing.T, text string) []byte {
	t.Helper()
	clean := strings.NewReplacer(" ", "", "\n", "", "\t", "").Replace(text)
	data, err := hex.DecodeString(clean)
	if err != nil {
		t.Fatalf("hex decode: %v", err)
	}
	return data
}

func TestFileSDKFramesGolden(t *testing.T) {
	stream, err := sdkStream(7, 12, "sample.heic", "image/heic")
	if err != nil {
		t.Fatalf("sdkStream: %v", err)
	}
	wantStream := mustHex(t, "0101ffff000000710002010000020000006700030000000000040000000700030001000000040000000101010002000000470000010000000000003d0004000000000008000000000000000c000500010000000a696d6167652f68656963000500020000000b73616d706c652e686569630005000300000000")
	if !bytes.Equal(stream, wantStream) {
		t.Fatalf("sdkStream = %x\nwant        %x", stream, wantStream)
	}
	event, err := sdkEvent(7, 2)
	if err != nil {
		t.Fatalf("sdkEvent: %v", err)
	}
	wantEvent := mustHex(t, "0101ffff0000002c000201000002000000220003000000000004000000070003000100000004000000020101000200000002ffff")
	if !bytes.Equal(event, wantEvent) {
		t.Fatalf("sdkEvent = %x\nwant      %x", event, wantEvent)
	}
	node, err := decodeFileFrame(event)
	if err != nil {
		t.Fatalf("decode event: %v", err)
	}
	id, kind, err := sdkEventValue(node)
	if err != nil || id != 7 || kind != 2 {
		t.Fatalf("sdkEventValue = %d,%d,%v", id, kind, err)
	}
	data, err := sdkData(7, 9, []byte("abc"))
	if err != nil {
		t.Fatalf("sdkData: %v", err)
	}
	wantData := mustHex(t, "0101ffff0000003d00030100000300000033000300000000000400000007000400010000000800000000000000090003000200000004000000030005000300000003616263")
	if !bytes.Equal(data, wantData) {
		t.Fatalf("sdkData = %x\nwant      %x", data, wantData)
	}
	eof, err := sdkData(7, 12, nil)
	if err != nil {
		t.Fatalf("sdkData eof: %v", err)
	}
	wantEOF := mustHex(t, "0101ffff0000003a000301000003000000300003000000000004000000070004000100000008000000000000000c0003000200000004000000000005000300000000")
	if !bytes.Equal(eof, wantEOF) {
		t.Fatalf("sdkData EOF = %x\nwant         %x", eof, wantEOF)
	}
	if _, err := sdkData(7, -1, nil); err == nil {
		t.Fatal("negative offset accepted")
	}
	if _, err := sdkData(7, 0, make([]byte, 16385)); err == nil {
		t.Fatal("oversized chunk accepted")
	}
	if _, err := sdkStream(0, 12, "a.bin", "application/octet-stream"); err == nil {
		t.Fatal("zero stream id accepted")
	}
	if _, err := sdkStream(1, 12, "../escape", "application/octet-stream"); err == nil {
		t.Fatal("unsafe stream name accepted")
	}
	if _, err := sdkStream(1, 12, "a.bin", "bad mime"); err == nil {
		t.Fatal("invalid mime accepted")
	}
	bad := append([]byte(nil), event...)
	bad[len(bad)-1] = 0
	node, err = decodeFileFrame(bad)
	if err != nil {
		t.Fatalf("decode tampered event: %v", err)
	}
	if _, _, err := sdkEventValue(node); err == nil {
		t.Fatal("tampered event accepted")
	}
}

func TestFileAnnouncementGolden(t *testing.T) {
	payload, err := encodeClipboardFilePayload("sample.bin", 7, []byte{0})
	if err != nil {
		t.Fatalf("encode payload: %v", err)
	}
	want := mustHex(t, "01080442120a100002270f000a73616d706c652e62696e")
	if !bytes.Equal(payload, want) {
		t.Fatalf("file payload = %x\nwant          %x", payload, want)
	}
	// Decode the topic record through the existing parser.
	packet, ok := nestedField(payload[1:], 8, 1)
	if !ok {
		t.Fatal("missing message-center packet")
	}
	ads, err := parseClipboardAdvertisements(packet)
	if err != nil || len(ads) != 1 {
		t.Fatalf("parse ads = %+v, %v", ads, err)
	}
	ad := ads[0]
	if ad.sequence != 7 || !ad.advanced || !bytes.Equal(ad.mimes, []byte{0}) || string(ad.extended) != "sample.bin" {
		t.Fatalf("decoded advertisement = %+v", ad)
	}
	if _, inline := ad.inlineText(); inline {
		t.Fatal("file announcement decoded as inline text")
	}
	if queries := ad.textQueries(); len(queries) != 0 {
		t.Fatalf("file announcement produced text queries: %+v", queries)
	}
	// More than seven MIME codes are truncated in the broadcast base, as the
	// native BroadcastCodec does; the extension still carries the first name.
	mimes := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9}
	payload, err = encodeClipboardFilePayload("x.bin", 127, mimes)
	if err != nil {
		t.Fatalf("encode payload: %v", err)
	}
	packet, _ = nestedField(payload[1:], 8, 1)
	ads, err = parseClipboardAdvertisements(packet)
	if err != nil || len(ads) != 1 {
		t.Fatalf("parse ads 2 = %+v, %v", ads, err)
	}
	if ads[0].sequence != 127 || len(ads[0].mimes) != 7 || string(ads[0].extended) != "x.bin" {
		t.Fatalf("truncated advertisement = %+v", ads[0])
	}
	if ads[0].mimes[0] != 1 || ads[0].mimes[6] != 7 {
		t.Fatalf("mimes = %v", ads[0].mimes)
	}
	// Long display names use the two-byte extension length.
	longName := strings.Repeat("a", 240)
	payload, err = encodeClipboardFilePayload(longName, 1, []byte{157})
	if err != nil {
		t.Fatalf("encode long name: %v", err)
	}
	packet, _ = nestedField(payload[1:], 8, 1)
	ads, err = parseClipboardAdvertisements(packet)
	if err != nil || len(ads) != 1 || string(ads[0].extended) != longName {
		t.Fatalf("long name decode: %+v, %v", ads, err)
	}
	if _, err := encodeClipboardFilePayload("", 1, []byte{0}); err == nil {
		t.Fatal("empty name accepted")
	}
	if _, err := encodeClipboardFilePayload(strings.Repeat("a", 241), 1, []byte{0}); err == nil {
		t.Fatal("oversized name accepted")
	}
	if _, err := encodeClipboardFilePayload("a.bin", 1, nil); err == nil {
		t.Fatal("empty mimes accepted")
	}
}

func TestClipboardFileTypeMapping(t *testing.T) {
	cases := map[string]clipboardFileKind{
		"a.heic": {241, "image/heic"},
		"a.HEIF": {242, "image/heif"},
		"a.jpg":  {155, "image/jpeg"},
		"a.jpeg": {155, "image/jpeg"},
		"a.png":  {157, "image/png"},
		"a.gif":  {152, "image/gif"},
		"a.bmp":  {151, "image/bmp"},
		"a.tif":  {159, "image/tiff"},
		"a.svg":  {158, "image/svg+xml"},
		"a.pdf":  {11, "application/pdf"},
		"a.zip":  {18, "application/zip"},
		"a.doc":  {35, "application/msword"},
		"a.docx": {36, "application/vnd.openxmlformats-officedocument.wordprocessingml.document"},
		"a.xlsx": {39, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"},
		"a.pptx": {42, "application/vnd.openxmlformats-officedocument.presentationml.presentation"},
		"a.txt":  {189, "text/plain"},
		"a.mp4":  {222, "video/mp4"},
		"a.mp3":  {138, "audio/mpeg"},
		"a.bin":  {0, "application/octet-stream"},
		"noext":  {0, "application/octet-stream"},
	}
	for name, want := range cases {
		if got := clipboardFileType(name); got != want {
			t.Errorf("fileType(%q) = %+v, want %+v", name, got, want)
		}
	}
	for _, bad := range []string{"", ".", "..", "a/b", "a\\b", "c:d", "nul\x00name", "bad\nname"} {
		if validClipboardName(bad) {
			t.Errorf("validClipboardName(%q) = true", bad)
		}
	}
	if !validClipboardName("Clipboard-0123456789abcdef.png") {
		t.Error("generated image name rejected")
	}
}

func TestClipboardImageOfferReadAndChunking(t *testing.T) {
	content := make([]byte, 40000)
	for i := range content {
		content[i] = byte(i % 251)
	}
	offer, err := newClipboardImageOffer(content, 9)
	if err != nil {
		t.Fatalf("new image offer: %v", err)
	}
	defer offer.release()
	if offer.sequence != 9 || len(offer.files) != 1 {
		t.Fatalf("offer = %+v", offer)
	}
	source := offer.files[0]
	if source.mime != "image/png" || source.code != 157 || source.size != int64(len(content)) {
		t.Fatalf("image source = %+v", source)
	}
	if !strings.HasPrefix(source.name, "Clipboard-") || !strings.HasSuffix(source.name, ".png") || len(source.name) != len("Clipboard-")+16+len(".png") {
		t.Fatalf("image name = %q", source.name)
	}
	var received []byte
	for int64(len(received)) < int64(len(content)) {
		chunk, err := offer.read(0, int64(len(received)))
		if err != nil {
			t.Fatalf("read at %d: %v", len(received), err)
		}
		if len(chunk) == 0 {
			t.Fatalf("empty chunk before end at %d", len(received))
		}
		received = append(received, chunk...)
	}
	if !bytes.Equal(received, content) {
		t.Fatal("image bytes differ")
	}
	eof, err := offer.read(0, int64(len(content)))
	if err != nil || len(eof) != 0 {
		t.Fatalf("EOF read = %d bytes, %v", len(eof), err)
	}
	if _, err := offer.read(0, int64(len(content))+1); err == nil {
		t.Fatal("past-EOF read accepted")
	}
	if _, err := offer.read(1, 0); err == nil {
		t.Fatal("unknown item accepted")
	}
	if _, err := newClipboardImageOffer(nil, 1); err == nil {
		t.Fatal("empty image accepted")
	}
	if _, err := newClipboardImageOffer(make([]byte, clipboardMaxImageBytes+1), 1); err == nil {
		t.Fatal("oversized image accepted")
	}
}

func TestClipboardFileOfferPinsAndDetectsChanges(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "sample.bin")
	if err := os.WriteFile(path, []byte("test"), 0o600); err != nil {
		t.Fatal(err)
	}
	offer, err := newClipboardFilesOffer([]string{path}, 7)
	if err != nil {
		t.Fatalf("new files offer: %v", err)
	}
	defer offer.release()
	if offer.sequence != 7 {
		t.Fatalf("sequence = %d", offer.sequence)
	}
	source, err := offer.check(0)
	if err != nil || source.name != "sample.bin" || source.mime != "application/octet-stream" || source.size != 4 {
		t.Fatalf("check = %+v, %v", source, err)
	}
	data, err := offer.read(0, 0)
	if err != nil || string(data) != "test" {
		t.Fatalf("read = %q, %v", data, err)
	}
	if eof, err := offer.read(0, 4); err != nil || len(eof) != 0 {
		t.Fatalf("EOF = %v, %v", eof, err)
	}
	if _, err := offer.read(0, 5); err == nil {
		t.Fatal("offset past size accepted")
	}
	if _, err := offer.check(1); err == nil {
		t.Fatal("unknown item accepted")
	}

	// Modify in place: fingerprint mismatch must fail before bytes are sent.
	if err := os.WriteFile(path, []byte("changed"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := offer.read(0, 0); err == nil {
		t.Fatal("modified file was served")
	}
	if err := os.WriteFile(path, []byte("test"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Removal after copy fails too.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err := offer.check(0); err == nil {
		t.Fatal("deleted file still valid")
	}
	// Replacing path with a different inode fails even if content matches.
	if err := os.WriteFile(path, []byte("test"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := offer.check(0); err == nil {
		t.Fatal("replaced path was accepted")
	}

	// Offer creation validations.
	if _, err := newClipboardFilesOffer(nil, 1); err == nil {
		t.Fatal("empty file list accepted")
	}
	many := make([]string, 129)
	for i := range many {
		many[i] = path
	}
	if _, err := newClipboardFilesOffer(many, 1); err == nil {
		t.Fatal("129 files accepted")
	}
	if _, err := newClipboardFilesOffer([]string{root}, 1); err == nil {
		t.Fatal("directory accepted")
	}
	if _, err := newClipboardFilesOffer([]string{filepath.Join(root, "missing")}, 1); err == nil {
		t.Fatal("missing file accepted")
	}
	big := filepath.Join(root, "big.bin")
	f, err := os.Create(big)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(clipboardMaxTotalBytes + 1); err != nil {
		_ = f.Close()
		t.Skipf("sparse truncate unavailable: %v", err)
	}
	_ = f.Close()
	if _, err := newClipboardFilesOffer([]string{big}, 1); err == nil {
		t.Fatal("oversized offer accepted")
	}
}

func TestClipboardOfferExpiresAndReleases(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "a.txt")
	if err := os.WriteFile(path, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	offer, err := newClipboardFilesOffer([]string{path}, 3)
	if err != nil {
		t.Fatal(err)
	}
	if !offer.retain() {
		t.Fatal("retain failed")
	}
	offer.markExpired()
	if _, err := offer.read(0, 0); err == nil {
		t.Fatal("expired offer still served")
	}
	if offer.retain() {
		t.Fatal("retained an expired offer")
	}
	offer.release()
	if offer.files[0].file == nil {
		t.Fatal("file closed while service still held a reference")
	}
	offer.release()
	if offer.files[0].file != nil {
		t.Fatal("file handle not closed after last release")
	}
}

func TestClipboardFileReplyGolden(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "sample.bin")
	if err := os.WriteFile(path, []byte("test"), 0o600); err != nil {
		t.Fatal(err)
	}
	offer, err := newClipboardFilesOffer([]string{path}, 7)
	if err != nil {
		t.Fatal(err)
	}
	defer offer.release()

	infoReq := mustHex(t, "08011a020807")
	reply, err := replyClipboardFileRequest(infoReq, offer)
	if err != nil {
		t.Fatalf("info reply: %v", err)
	}
	wantInfo := mustHex(t, "08032a1608071a120800120e0a0a73616d706c652e62696e1004")
	if !bytes.Equal(reply.message, wantInfo) {
		t.Fatalf("info reply = %x\nwant          %x", reply.message, wantInfo)
	}
	if reply.file != nil || reply.kind != 1 || reply.items != 1 {
		t.Fatalf("info reply meta = %+v", reply)
	}

	contentReq := mustHex(t, "080432020807")
	reply, err = replyClipboardFileRequest(contentReq, offer)
	if err != nil {
		t.Fatalf("content reply: %v", err)
	}
	wantContent := mustHex(t, "08053a0408071000")
	if !bytes.Equal(reply.message, wantContent) {
		t.Fatalf("content reply = %x\nwant            %x", reply.message, wantContent)
	}
	if reply.file == nil || *reply.file != 0 || reply.kind != 4 {
		t.Fatalf("content reply meta = %+v", reply)
	}

	// Stale sequence is rejected before any bytes are served.
	staleInfo := mustHex(t, "08011a020806")
	if _, err := replyClipboardFileRequest(staleInfo, offer); err == nil {
		t.Fatal("stale sequence accepted")
	}
	// Unknown item index.
	unknown := mustHex(t, "0804320408071001")
	if _, err := replyClipboardFileRequest(unknown, offer); err == nil {
		t.Fatal("unknown item accepted")
	}
	// Ambiguous envelope and trailing fields are rejected.
	if _, err := replyClipboardFileRequest(mustHex(t, "08011a0208071801"), offer); err == nil {
		t.Fatal("ambiguous envelope accepted")
	}
	if _, err := replyClipboardFileRequest(mustHex(t, "08011a03080701"), offer); err == nil {
		t.Fatal("invalid metadata body accepted")
	}
	if _, err := replyClipboardFileRequest([]byte{0xff, 0xff}, offer); err == nil {
		t.Fatal("malformed request accepted")
	}
	// Failure envelope golden: kind 5 field 7 status 1.
	failure := encodeClipboardFileFailure(7, 0, 1)
	wantFailure := mustHex(t, "08053a06080710001801")
	if !bytes.Equal(failure, wantFailure) {
		t.Fatalf("failure = %x, want %x", failure, wantFailure)
	}
}

func TestFileBulkTransportCodec(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, 32)
	packet, err := sealBulkPacket(key, []byte("synthetic control"))
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	if !bytes.Equal(packet[:4], []byte{0x81, 0x04, 0, 49}) {
		t.Fatalf("seal header = %x", packet[:4])
	}
	plain, err := openBulkPacket(key, packet)
	if err != nil || string(plain) != "synthetic control" {
		t.Fatalf("open = %q, %v", plain, err)
	}
	if _, err := openBulkPacket(bytes.Repeat([]byte{0x43}, 32), packet); err == nil {
		t.Fatal("wrong key accepted")
	}
	for _, index := range []int{0, 1, 2, 3, 4, 16, len(packet) - 1} {
		bad := append([]byte(nil), packet...)
		bad[index] ^= 1
		if _, err := openBulkPacket(key, bad); err == nil {
			t.Fatalf("tampered byte %d accepted", index)
		}
	}
	for end := 0; end < len(packet); end++ {
		if _, err := openBulkPacket(key, packet[:end]); err == nil {
			t.Fatalf("truncated prefix %d accepted", end)
		}
	}
	if _, err := sealBulkPacket(key, nil); err == nil {
		t.Fatal("empty plaintext sealed")
	}
	if _, err := sealBulkPacket(key, make([]byte, fileTLVMaxPacket-fileTLVOverhead+1)); err == nil {
		t.Fatal("oversized plaintext sealed")
	}
	// Version 2 header carries the same nonce/ciphertext from offset 8.
	v2 := []byte{0x82, 0x58}
	v2 = append(v2, byte((len(packet)+4)>>8), byte(len(packet)+4))
	v2 = append(v2, 0, 0, 0, 1)
	v2 = append(v2, packet[4:]...)
	if plain, err := openBulkPacket(key, v2); err != nil || string(plain) != "synthetic control" {
		t.Fatalf("open v2 = %q, %v", plain, err)
	}
	v2[7] = 2
	if _, err := openBulkPacket(key, v2); err == nil {
		t.Fatal("multipart v2 accepted without reassembly")
	}
	largest := bytes.Repeat([]byte{0x5a}, fileTLVMaxPacket-fileTLVOverhead)
	sealed, err := sealBulkPacket(key, largest)
	if err != nil {
		t.Fatalf("seal largest: %v", err)
	}
	if opened, err := openBulkPacket(key, sealed); err != nil || !bytes.Equal(opened, largest) {
		t.Fatalf("open largest: %v", err)
	}
}

func TestFileNegotiationReplyAndDatagramValidation(t *testing.T) {
	// Independently specified union -> client-info -> i32 version=1.
	versionOnly := []byte{1, 1, 255, 255, 0, 0, 0, 22, 0, 0, 1, 0, 0, 0, 0, 0, 0, 12, 0, 3, 0, 0, 0, 0, 0, 4, 0, 0, 0, 1}
	branch, err := decodeFileFrame(versionOnly)
	if err != nil || branch.kind != 0x100 || branch.tag != 0 {
		t.Fatalf("version-only branch = %+v, %v", branch, err)
	}
	versionFields, err := decodeFileTLVNodes(branch.value)
	if err != nil || len(versionFields) != 1 || !bytes.Equal(versionFields[0].value, []byte{0, 0, 0, 1}) {
		t.Fatalf("version-only fields = %+v, %v", versionFields, err)
	}
	fullInfo := makeClientInfo(t, 7, 1, 0xff00)
	reply, ok, err := fileNegotiationReply(fullInfo, 7)
	if err != nil || !ok {
		t.Fatalf("negotiation reply: ok=%v err=%v", ok, err)
	}
	node, err := decodeFileFrame(reply)
	if err != nil || node.kind != 0x100 || node.tag != 4 {
		t.Fatalf("reply branch = %+v, %v", node, err)
	}
	fields, err := decodeFileTLVNodes(node.value)
	if err != nil || len(fields) != 2 {
		t.Fatalf("reply fields = %+v, %v", fields, err)
	}
	if !bytes.Equal(fields[0].value, []byte{0, 0, 0, 7}) || !bytes.Equal(fields[1].value, []byte{0, 0, 0xff, 0}) {
		t.Fatalf("reply values = %x / %x", fields[0].value, fields[1].value)
	}
	// Wrong server identity or version.
	if _, _, err := fileNegotiationReply(makeClientInfo(t, 8, 1, 0xff00), 7); err == nil {
		t.Fatal("wrong server identity accepted")
	}
	if _, _, err := fileNegotiationReply(makeClientInfo(t, 7, 2, 0xff00), 7); err == nil {
		t.Fatal("wrong version accepted")
	}
	if _, _, err := fileNegotiationReply(makeClientInfo(t, 7, 1, 1), 7); err == nil {
		t.Fatal("invalid packet limit accepted")
	}
	// Truncated frames rejected.
	for end := 0; end < len(fullInfo); end++ {
		if reply, ok, err := fileNegotiationReply(fullInfo[:end], 7); err == nil || ok || reply != nil {
			t.Fatalf("truncated prefix %d accepted", end)
		}
	}

	// KCP segment validation mirrors file_transport.rs tests.
	push := []byte{0x78, 0x56, 0x34, 0x12, 81, 0, 32, 0}
	push = append(push, make([]byte, 12)...)
	push = append(push, 3, 0, 0, 0, 'a', 'b', 'c')
	if err := validateFileDatagram(push); err != nil {
		t.Fatalf("valid push rejected: %v", err)
	}
	for end := 0; end < len(push); end++ {
		if err := validateFileDatagram(push[:end]); err == nil {
			t.Fatalf("truncated push %d accepted", end)
		}
	}
	fragmented := append([]byte(nil), push...)
	fragmented[5] = 47
	if err := validateFileDatagram(fragmented); err != nil {
		t.Fatalf("fragmented push rejected: %v", err)
	}
	for _, change := range [][2]int{{0, 0}, {4, 85}, {5, 128}, {20, 255}} {
		bad := append([]byte(nil), push...)
		bad[change[0]] = byte(change[1])
		if err := validateFileDatagram(bad); err == nil {
			t.Fatalf("invalid push change %v accepted", change)
		}
	}
	ack := append([]byte(nil), push[:24]...)
	ack[4] = 82
	for i := 20; i < 24; i++ {
		ack[i] = 0
	}
	if err := validateFileDatagram(ack); err != nil {
		t.Fatalf("valid ack rejected: %v", err)
	}
	joined := append(append([]byte(nil), push...), ack...)
	if err := validateFileDatagram(joined); err != nil {
		t.Fatalf("joined segments rejected: %v", err)
	}
	joined = append(joined, 0)
	if err := validateFileDatagram(joined); err == nil {
		t.Fatal("trailing byte accepted")
	}
}

func makeClientInfo(t *testing.T, serverID, version, maximum uint32) []byte {
	t.Helper()
	info := make([]byte, 0, 36)
	for _, item := range []struct {
		tag   uint16
		value uint32
	}{{0, serverID}, {1, version}, {2, maximum}} {
		part, err := encodeFileTLV(3, item.tag, binaryBE32(item.value))
		if err != nil {
			t.Fatalf("tlv: %v", err)
		}
		info = append(info, part...)
	}
	frame, err := encodeFileUnion(0, 0x100, info)
	if err != nil {
		t.Fatalf("union: %v", err)
	}
	return frame
}

func binaryBE32(value uint32) []byte {
	return []byte{byte(value >> 24), byte(value >> 16), byte(value >> 8), byte(value)}
}

func TestFilePortBindingAndControlValidation(t *testing.T) {
	bindingUser := func(clientID uint64, transferKey, userKey []byte) []byte {
		config := appendIntegerField(nil, 1, clientID)
		config = appendBytesField(config, 4, transferKey)
		config = appendBytesField(config, 5, userKey)
		user := appendIntegerField(nil, 1, 1)
		return appendBytesField(user, 10, config)
	}
	transferKey := bytes.Repeat([]byte{1}, 32)
	userKey := bytes.Repeat([]byte{2}, 32)
	binding, err := parseFilePortBinding(bindingUser(136, transferKey, userKey))
	if err != nil {
		t.Fatalf("parse binding: %v", err)
	}
	body := appendIntegerField(nil, 1, 136)
	body = appendIntegerField(body, 2, 1)
	body = appendIntegerField(body, 3, 123)
	body = appendBytesField(body, 4, transferKey)
	body = appendBytesField(body, 5, userKey)
	packet, err := encodeChannelControl(2, body)
	if err != nil {
		t.Fatalf("control: %v", err)
	}
	control, err := decodeChannelControl(packet)
	if err != nil || control.kind != 2 {
		t.Fatalf("decode control: %+v, %v", control, err)
	}
	request, err := decodeFilePortRequest(control.body)
	if err != nil {
		t.Fatalf("decode port request: %v", err)
	}
	if request.token != 123 {
		t.Fatalf("token = %d", request.token)
	}
	if err := binding.verify(request); err != nil {
		t.Fatalf("verify: %v", err)
	}
	request.transferKey[0] ^= 1
	if err := binding.verify(request); err == nil {
		t.Fatal("mutated transfer key verified")
	}
	request.transferKey[0] ^= 1
	request.clientID++
	if err := binding.verify(request); err == nil {
		t.Fatal("mutated client id verified")
	}
	// Response golden: kind 3 header + body fields 1=136,2=1,3=12345,5=1.
	responseBody := encodeInboundPortResponse(136, 1, 12345)
	if got := integerFieldDebug(responseBody, 3); got != 12345 {
		t.Fatalf("response port = %d", got)
	}
	for _, token := range []uint64{0, 0xffffffff, 0xffffffff80000000, 0xffffffffffffffff} {
		body := appendIntegerField(nil, 1, 145)
		body = appendIntegerField(body, 2, 1)
		body = appendIntegerField(body, 3, token)
		body = appendBytesField(body, 4, transferKey)
		body = appendBytesField(body, 5, userKey)
		packet := append(append([]byte{0x10, 0, 2, 16}, byte((16+len(body))>>8), byte(16+len(body))), make([]byte, 10)...)
		packet = append(packet, body...)
		control, err := decodeChannelControl(packet)
		if err != nil {
			t.Fatalf("control token %#x: %v", token, err)
		}
		req, err := decodeFilePortRequest(control.body)
		if err != nil {
			t.Fatalf("token %#x rejected: %v", token, err)
		}
		if req.token != uint32(token) {
			t.Fatalf("token %#x => %#x", token, req.token)
		}
	}
	for _, bad := range []struct {
		id, kind uint64
	}{
		{0, 1}, {0x80000000, 1}, {145, 2},
	} {
		body := appendIntegerField(nil, 1, bad.id)
		body = appendIntegerField(body, 2, bad.kind)
		body = appendIntegerField(body, 3, 123)
		body = appendBytesField(body, 4, transferKey)
		body = appendBytesField(body, 5, userKey)
		if _, err := decodeFilePortRequest(body); err == nil {
			t.Fatalf("bad port request %+v accepted", bad)
		}
	}
	// Binding requires platform 1/5, client id, and exactly 32-byte keys.
	if _, err := parseFilePortBinding(appendIntegerField(nil, 1, 2)); err == nil {
		t.Fatal("unsupported platform accepted")
	}
	short := bindingUser(136, transferKey[:31], userKey)
	if _, err := parseFilePortBinding(short); err == nil {
		t.Fatal("short transfer key accepted")
	}
}

func integerFieldDebug(data []byte, id uint32) uint64 {
	value, _ := integerField(data, id)
	return value
}

func TestInboundFileSyncValidationAndReply(t *testing.T) {
	clientCreds, _, phoneCert, phoneKey := makeSharedAccount(t)
	sessionKey := bytes.Repeat([]byte{0x55}, 32)
	h := &handshake{creds: clientCreds, sessionKey: sessionKey, peerCert: phoneCert}

	build := func(service string) []byte {
		challenge, err := randomBytes(32)
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256(challenge)
		sig, err := ecdsa.SignASN1(rand.Reader, phoneKey, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		proof := appendBytesField(nil, 1, challenge)
		proof = appendBytesField(proof, 2, sig)
		credential := appendIntegerField(nil, 1, 2)
		credential = appendBytesField(credential, 3, proof)
		group := appendIntegerField(nil, 1, 1)
		group = appendBytesField(group, 3, credential)
		encrypted, err := aesGCMSeal(sessionKey, group)
		if err != nil {
			t.Fatal(err)
		}
		sync := appendBytesField(nil, 4, []byte(service))
		sync = appendBytesField(sync, 6, encrypted)
		inner := wrapLogicalInner(logicalKindSync, 6, sync)
		logical := appendIntegerField(nil, 1, 0x92)
		logical = appendIntegerField(logical, 2, 0)
		logical = appendIntegerField(logical, 3, 1234)
		logical = appendBytesField(logical, 5, inner)
		return logical
	}
	for _, service := range []string{
		inboundClipboardServicePhone,
		inboundClipboardServiceHyper,
		inboundClipboardServicePC,
	} {
		req, issue := h.parseInboundFileSync(build(service))
		if req == nil || issue != "" {
			t.Fatalf("service %s: req=%+v issue=%q", service, req, issue)
		}
		if req.peerID != 0x92 || req.nonce != 1234 || req.service != service {
			t.Fatalf("parsed request = %+v", req)
		}
		reply, err := h.buildInboundFileReply(req, 2)
		if err != nil {
			t.Fatalf("build reply: %v", err)
		}
		kind, body, err := decodeFrame(reply)
		if err != nil || kind != 0x11 {
			t.Fatalf("reply frame kind=%#x err=%v", kind, err)
		}
		env, err := decodeLogicalEnvelope(body)
		if err != nil {
			t.Fatalf("reply envelope: %v", err)
		}
		if env.local != 2 || env.remote != 0x92 || env.full != 1234 || env.encrypted {
			t.Fatalf("reply envelope = %+v", env)
		}
		if innerKind, _ := integerField(env.body, 1); innerKind != logicalKindSync {
			t.Fatalf("reply inner kind = %d", innerKind)
		}
		sync, _ := bytesField(env.body, 6)
		echoed, _ := bytesField(sync, 4)
		if string(echoed) != service {
			t.Fatalf("reply service = %q", echoed)
		}
		if timeout, _ := integerField(sync, 1); timeout != 15000 {
			t.Fatalf("reply timeout = %d", timeout)
		}
		if trust, _ := integerField(sync, 2); trust != 48 {
			t.Fatalf("reply trust = %d", trust)
		}
		if keyIndex, _ := integerField(sync, 3); keyIndex != 1 {
			t.Fatalf("reply key index = %d", keyIndex)
		}
		feature, ok := bytesField(sync, 5)
		if !ok {
			t.Fatal("reply missing uid feature")
		}
		salt, _ := bytesField(feature, 1)
		digest, _ := bytesField(feature, 2)
		uidHash := sha256.Sum256([]byte(clientCreds.uid))
		material := append(append([]byte(nil), salt...), uidHash[:]...)
		want := sha256.Sum256(material)
		if len(salt) != 8 || !bytes.Equal(digest, want[:]) {
			t.Fatal("reply uid feature mismatch")
		}
		encrypted, _ := bytesField(sync, 6)
		if _, err := aesGCMOpen(sessionKey, encrypted); err != nil {
			t.Fatalf("reply credential decrypt: %v", err)
		}
	}

	// Wrong service is ignored without an issue; malformed credential reports.
	req, issue := h.parseInboundFileSync(build("com.milink.service:other"))
	if req != nil || issue != "" {
		t.Fatalf("unknown service accepted: req=%+v issue=%q", req, issue)
	}
	tampered := build(inboundClipboardServicePhone)
	tampered[len(tampered)-1] ^= 1
	if req, issue := h.parseInboundFileSync(tampered); req != nil || issue == "" {
		t.Fatalf("tampered sync accepted: req=%+v issue=%q", req, issue)
	}
	wrongKey := &handshake{creds: clientCreds, sessionKey: bytes.Repeat([]byte{0x66}, 32), peerCert: phoneCert}
	if req, issue := wrongKey.parseInboundFileSync(build(inboundClipboardServicePhone)); req != nil || issue == "" {
		t.Fatalf("wrong session key accepted: req=%+v issue=%q", req, issue)
	}
	noPeer := &handshake{creds: clientCreds, sessionKey: sessionKey}
	if req, issue := noPeer.parseInboundFileSync(build(inboundClipboardServicePhone)); req != nil || issue == "" {
		t.Fatalf("missing peer cert accepted: req=%+v issue=%q", req, issue)
	}
	// Non-sync logical messages are not mistaken for inbound file requests.
	other := appendIntegerField(nil, 1, 0x92)
	other = appendBytesField(other, 5, wrapLogicalInner(logicalKindAuth, 7, []byte{1, 2, 3}))
	if req, issue := h.parseInboundFileSync(other); req != nil || issue != "" {
		t.Fatalf("non-sync accepted: req=%+v issue=%q", req, issue)
	}
}
