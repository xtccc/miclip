package lyra

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"
)

func TestClipboardMimeTable(t *testing.T) {
	if len(clipboardMimeNames) != 243 {
		t.Fatalf("mime table length = %d, want 243", len(clipboardMimeNames))
	}
	cases := map[byte]string{
		0:   "application/octet-stream",
		236: "text/universal",
		237: "text/universal-html",
		238: "image/universal-bmp",
		239: "text/universal-both-text-html",
		240: "image/*",
		242: "image/heif",
	}
	for code, name := range cases {
		if got := clipboardMimeName(code); got != name {
			t.Fatalf("clipboardMimeName(%d) = %q, want %q", code, got, name)
		}
		if got := clipboardMimeCode(name); got != code {
			t.Fatalf("clipboardMimeCode(%q) = %d, want %d", name, got, code)
		}
	}
	if got := clipboardMimeName(250); got != "application/octet-stream" {
		t.Fatalf("unknown mime name = %q", got)
	}
	if clipboardMimeCode("no/such") != 0 {
		t.Fatal("unknown mime code is not 0")
	}
	if !clipboardMimeIsText(236) || !clipboardMimeIsText(239) || clipboardMimeIsText(237) || !clipboardMimeIsHTML(237) {
		t.Fatal("mime classification mismatch")
	}
}

func networkingPayloadForPacket(packet []byte) []byte {
	networking := appendIntegerField(nil, 1, 4)
	networking = appendBytesField(networking, 8, appendBytesField(nil, 1, packet))
	return append([]byte{1}, networking...)
}

func TestCapturedRichClipboardMetadata(t *testing.T) {
	// Captured phone packet when copying rich text in Xiaomi Notes:
	// 00 02 2a 02 ef 00 -> seq=1, advanced=false, mimes=[239], ext empty.
	packet := []byte{0x00, 0x02, 0x2a, 0x02, 0xef, 0x00}
	delivery := decodeClipboardDelivery(networkingPayloadForPacket(packet))
	if delivery.gotText || delivery.unsupported || delivery.fetch == nil {
		t.Fatalf("delivery = %+v", delivery)
	}
	ad := delivery.fetch
	if ad.sequence != 1 || ad.advanced || !bytes.Equal(ad.mimes, []byte{239}) || len(ad.extended) != 0 {
		t.Fatalf("ad = %+v", ad)
	}
	queries := ad.textQueries()
	if len(queries) != 2 || queries[0].item != 0 || queries[0].code != 236 || queries[1].item != 0 || queries[1].code != 237 {
		t.Fatalf("queries = %+v", queries)
	}
}

func TestInlineText236StillWorks(t *testing.T) {
	payload, err := textPayload("旧格式文本", 7)
	if err != nil {
		t.Fatalf("textPayload: %v", err)
	}
	delivery := decodeClipboardDelivery(payload)
	if !delivery.gotText || delivery.text != "旧格式文本" || delivery.fetch != nil || delivery.unsupported {
		t.Fatalf("delivery = %+v", delivery)
	}
	// Legacy decoder API keeps behaving identically.
	if text, kind := decodeClipboardEvent(payload); kind != clipboardText || text != "旧格式文本" {
		t.Fatalf("legacy decode = %q, %d", text, kind)
	}
}

func TestInlineConditionsAndMetadataEdgeCases(t *testing.T) {
	build := func(seq byte, advanced bool, mimes []byte, ext []byte) []byte {
		base := []byte{((seq & 127) << 1)}
		if advanced {
			base[0] |= 1
		}
		base = append(base, mimes...)
		packet := []byte{0, 2, byte(len(base)<<4) | (seq & 15)}
		packet = append(packet, base...)
		if len(ext) < 128 {
			packet = append(packet, byte(len(ext)))
		} else {
			packet = append(packet, byte(len(ext)&127)|0x80, byte(len(ext)>>7))
		}
		packet = append(packet, ext...)
		return networkingPayloadForPacket(packet)
	}
	// old text inline
	d := decodeClipboardDelivery(build(3, false, []byte{236}, []byte("abc")))
	if !d.gotText || d.text != "abc" {
		t.Fatalf("inline text = %+v", d)
	}
	// empty extension is not inline: must fetch
	d = decodeClipboardDelivery(build(3, false, []byte{236}, nil))
	if d.fetch == nil || d.gotText {
		t.Fatalf("empty ext = %+v", d)
	}
	// advanced text is not inline: must fetch
	d = decodeClipboardDelivery(build(3, true, []byte{236}, []byte("abc")))
	if d.fetch == nil || d.gotText {
		t.Fatalf("advanced text = %+v", d)
	}
	// long preview (>=2048) is not inline: must fetch
	d = decodeClipboardDelivery(build(3, false, []byte{236}, bytes.Repeat([]byte("x"), 2048)))
	if d.fetch == nil || d.gotText {
		t.Fatalf("long text = %+v", d)
	}
	// inline html only cannot be delivered as plain text
	d = decodeClipboardDelivery(build(3, false, []byte{237}, []byte("<p>x</p>")))
	if !d.unsupported || d.gotText || d.fetch != nil {
		t.Fatalf("inline html = %+v", d)
	}
	// image / file advertisements stay unsupported and never yield a fetch
	d = decodeClipboardDelivery(build(4, false, []byte{238}, nil))
	if !d.unsupported || d.fetch != nil || d.gotText {
		t.Fatalf("bmp = %+v", d)
	}
	d = decodeClipboardDelivery(build(4, false, []byte{238}, []byte("preview")))
	if !d.unsupported || d.fetch != nil || d.gotText {
		t.Fatalf("bmp preview = %+v", d)
	}
	// html-only non-inline advertisement has no plain-text request plan
	d = decodeClipboardDelivery(build(4, true, []byte{237}, []byte("x")))
	if !d.unsupported || d.fetch != nil {
		t.Fatalf("advanced html = %+v", d)
	}
	// mixed image + text chooses the text item
	d = decodeClipboardDelivery(build(5, false, []byte{238, 239}, nil))
	if d.fetch == nil || len(d.fetch.textQueries()) != 2 || d.fetch.textQueries()[0].item != 1 {
		t.Fatalf("mixed = %+v", d)
	}
	// raw[0] must be 0
	compressed := networkingPayloadForPacket([]byte{1, 2, 0x20, 2, 239, 0})
	if d := decodeClipboardDelivery(compressed); d.gotText || d.fetch != nil || d.unsupported {
		t.Fatalf("compressed packet accepted: %+v", d)
	}
	// not clipboard / wrong module
	if d := decodeClipboardDelivery([]byte{0, 1, 2}); d.gotText || d.fetch != nil || d.unsupported {
		t.Fatalf("non-clipboard accepted: %+v", d)
	}
}

func TestDynamicTopicRegistrationAndPrefix254(t *testing.T) {
	name := []byte(clipboardTopicName)
	registration := append([]byte{0, 2, byte(len(name))}, name...)
	packet := []byte{0}
	// id=255, flags=0x00 (base len 0)
	packet = append(packet, 255, 0x00, byte(len(registration)))
	packet = append(packet, registration...)
	// id=254, flags=0x20 (base len 2, seq low), base=[seq<<1|0, 239]
	packet = append(packet, 254, 0x20, 0x06, 239, 0)
	ads, err := parseClipboardAdvertisements(packet)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(ads) != 1 || ads[0].sequence != 3 || !bytes.Equal(ads[0].mimes, []byte{239}) {
		t.Fatalf("ads = %+v", ads)
	}
	// A different registered name does not activate 254.
	other := []byte("topic.name:other")
	otherReg := append([]byte{0, 2, byte(len(other))}, other...)
	packet2 := []byte{0, 255, 0, byte(len(otherReg))}
	packet2 = append(packet2, otherReg...)
	packet2 = append(packet2, 254, 0x20, 0x06, 239, 0)
	ads, err = parseClipboardAdvertisements(packet2)
	if err != nil {
		t.Fatalf("parse other: %v", err)
	}
	if len(ads) != 0 {
		t.Fatalf("inactive dynamic topic accepted: %+v", ads)
	}
	// Static topic 2 still works after registration.
	packet3 := append([]byte{}, packet...)
	packet3 = append(packet3, 2, 0x20, 0x04, 236, 1, 'x')
	ads, err = parseClipboardAdvertisements(packet3)
	if err != nil || len(ads) != 2 || ads[1].sequence != 2 || ads[1].mimes[0] != 236 {
		t.Fatalf("static after dynamic: %+v, %v", ads, err)
	}
}

func TestClipboardEnvelopeGoldenAndRoundTrip(t *testing.T) {
	golden := []byte{0x08, 0x00, 0x12, 0x07, 0x08, 0x01, 0x10, 0x00, 0x18, 0xec, 0x01}
	encoded := encodeClipboardTextRequest(1, 0, 236)
	if !bytes.Equal(encoded, golden) {
		t.Fatalf("request encoding = %x, want %x", encoded, golden)
	}
	env, err := decodeClipboardEnvelope(encoded)
	if err != nil {
		t.Fatalf("decode request: %v", err)
	}
	if env.kind != clipboardKindTextRequest || env.textRequest == nil {
		t.Fatalf("env = %+v", env)
	}
	if env.textRequest.sequence != 1 || env.textRequest.item != 0 || env.textRequest.code != 236 {
		t.Fatalf("request = %+v", env.textRequest)
	}

	response := clipboardTextResponse{sequence: 1, item: 0, code: 236, status: 0, text: "笔记内容"}
	raw := encodeClipboardTextResponse(response)
	decoded, err := decodeClipboardEnvelope(raw)
	if err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if decoded.kind != clipboardKindTextResponse || decoded.textResponse == nil {
		t.Fatalf("decoded response = %+v", decoded)
	}
	if *decoded.textResponse != response {
		t.Fatalf("response = %+v, want %+v", *decoded.textResponse, response)
	}

	statusOne := encodeClipboardTextResponse(clipboardTextResponse{sequence: 2, item: 1, status: 1})
	decoded, err = decodeClipboardEnvelope(statusOne)
	if err != nil || decoded.textResponse == nil || decoded.textResponse.status != 1 || decoded.textResponse.text != "" {
		t.Fatalf("status one = %+v, %v", decoded, err)
	}

	if _, err := decodeClipboardEnvelope([]byte{0x08}); err == nil {
		t.Fatal("accepted truncated envelope")
	}
	if _, err := decodeClipboardEnvelope([]byte{0x08, 0x02}); err == nil {
		t.Fatal("accepted response envelope without text_response")
	}
	unknown := appendIntegerField(nil, 1, 9)
	decoded, err = decodeClipboardEnvelope(unknown)
	if err != nil || decoded.kind != 9 {
		t.Fatalf("unknown kind = %+v, %v", decoded, err)
	}
}

func TestAuthEnvelopeCodec(t *testing.T) {
	nonce := bytes.Repeat([]byte{0x11}, 32)
	point := append([]byte{4}, bytes.Repeat([]byte{0x22}, 64)...)
	notify := encodePairClientNotify(nonce, point)
	decoded, err := decodeAuthEnvelope(notify)
	if err != nil {
		t.Fatalf("decode notify: %v", err)
	}
	if decoded.family != 2 || decoded.subkind != 4 || decoded.pairKind != 1 || decoded.suite == nil {
		t.Fatalf("notify = %+v", decoded)
	}
	if !bytes.Equal(decoded.suite.nonce, nonce) || !bytes.Equal(decoded.suite.point, point) ||
		decoded.suite.id != 1 || decoded.suite.capability != 16 || decoded.suite.cipher != 8 || decoded.suite.pointKind != 1 {
		t.Fatalf("suite = %+v", decoded.suite)
	}
	// flags are explicitly emitted
	pair := bytesFieldOrFail(t, notify, 6)
	sub := bytesFieldOrFail(t, pair, 2)
	if !bytes.Equal(bytesFieldOrFail(t, sub, 2), []byte{8, 1}) || !bytes.Equal(bytesFieldOrFail(t, sub, 3), []byte{8, 1}) {
		t.Fatal("auth flags are not encoded as enabled=1")
	}

	credential := bytes.Repeat([]byte{0x33}, 40)
	serverNotify := encodePairServerNotify(encryptionSuite{id: 1, nonce: nonce, capability: 16, cipher: 8, pointKind: 1, point: point}, credential)
	decoded, err = decodeAuthEnvelope(serverNotify)
	if err != nil || decoded.pairKind != 2 || !bytes.Equal(decoded.encryptedCredential, credential) {
		t.Fatalf("server notify = %+v, %v", decoded, err)
	}
	clientFinished := encodePairClientFinished(credential)
	decoded, err = decodeAuthEnvelope(clientFinished)
	if err != nil || decoded.pairKind != 3 || !bytes.Equal(decoded.encryptedCredential, credential) {
		t.Fatalf("client finished = %+v, %v", decoded, err)
	}
	proof := encodePairServerFinished(credential)
	decoded, err = decodeAuthEnvelope(proof)
	if err != nil || decoded.pairKind != 4 || !decoded.hasProof || !bytes.Equal(decoded.encryptedProof, credential) {
		t.Fatalf("server finished = %+v, %v", decoded, err)
	}

	rejected := appendIntegerField(nil, 1, 2)
	rejected = appendIntegerField(rejected, 2, 1)
	if _, err := decodeAuthEnvelope(rejected); err == nil {
		t.Fatal("accepted rejected auth subkind")
	}
	if _, err := decodeAuthEnvelope(appendIntegerField(nil, 1, 4)); err == nil {
		t.Fatal("accepted unsupported auth family")
	}
	exchange := encodeAuthExchange(notify)
	payload, err := decodeAuthExchange(exchange)
	if err != nil || !bytes.Equal(payload, notify) {
		t.Fatalf("exchange payload mismatch: %v", err)
	}
}

func bytesFieldOrFail(t *testing.T, input []byte, id uint32) []byte {
	t.Helper()
	value, ok := bytesField(input, id)
	if !ok {
		t.Fatalf("missing bytes field %d in %x", id, input)
	}
	return value
}

func TestChannelControlAndPeerPort(t *testing.T) {
	key := bytes.Repeat([]byte{0x44}, 32)
	requestBody := encodePeerPortRequest(0x0102030405060708, 0xaabbccdd, key)
	ctrl, err := encodeChannelControl(2, requestBody)
	if err != nil {
		t.Fatalf("encode control: %v", err)
	}
	if len(ctrl) != 16+len(requestBody) {
		t.Fatalf("control length = %d", len(ctrl))
	}
	wantHeader := []byte{0x10, 0x00, 0x02, 0x10, 0x00, 0x00}
	binary.BigEndian.PutUint16(wantHeader[4:6], uint16(len(ctrl)))
	wantHeader = append(wantHeader, make([]byte, 10)...)
	if !bytes.Equal(ctrl[:16], wantHeader) {
		t.Fatalf("header = %x, want %x", ctrl[:16], wantHeader)
	}
	decoded, err := decodeChannelControl(ctrl)
	if err != nil || decoded.kind != 2 {
		t.Fatalf("decode control: %+v, %v", decoded, err)
	}
	req, err := decodePeerPortRequest(decoded.body)
	if err != nil {
		t.Fatalf("decode peer port request: %v", err)
	}
	if req.id != 0x0102030405060708 || req.version != 1 || req.full != 0xaabbccdd || !bytes.Equal(req.key, key) {
		t.Fatalf("request = %+v", req)
	}

	respBody := encodePeerPortResponse(0x11223344, 0x55667788, 40000)
	respCtrl, err := encodeChannelControl(3, respBody)
	if err != nil {
		t.Fatalf("encode response control: %v", err)
	}
	decoded, err = decodeChannelControl(respCtrl)
	if err != nil || decoded.kind != 3 {
		t.Fatalf("decode response control: %+v, %v", decoded, err)
	}
	resp, err := decodePeerPortResponse(decoded.body)
	if err != nil {
		t.Fatalf("decode peer port response: %v", err)
	}
	if resp.requestID != 0x11223344 || resp.sdkID != 0x55667788 || resp.port != 40000 || resp.version != 1 {
		t.Fatalf("response = %+v", resp)
	}

	badCases := [][]byte{
		ctrl[:15],
		append(append([]byte{}, ctrl...), 0),
		append(append([]byte{}, ctrl[:2]...), ctrl[2]+0),
	}
	badCases[2][2] = 0
	for index, bad := range badCases {
		if _, err := decodeChannelControl(bad); err == nil {
			t.Fatalf("accepted malformed control %d", index)
		}
	}
	if _, err := decodePeerPortResponse([]byte{0x08, 0x01}); err == nil {
		t.Fatal("accepted missing sdk_id/port")
	}
}

func TestLogicalEnvelopeAndServiceCodecs(t *testing.T) {
	uidFeature := encodeUidFeature(bytes.Repeat([]byte{1}, 8), bytes.Repeat([]byte{2}, 32))
	sync := encodeLogicalSync(clipboardTimeoutMS, clipboardTrustPair, clipboardServicePhone, uidFeature)
	inner := wrapLogicalInner(logicalKindSync, 6, sync)
	frame, err := encodeLogicalFrame(logicalEnvelope{local: 2, remote: 0, full: 0x10203040, encrypted: false, body: inner})
	if err != nil {
		t.Fatalf("encode frame: %v", err)
	}
	kind, body, err := decodeFrame(frame)
	if err != nil || kind != 0x11 {
		t.Fatalf("frame kind=%x err=%v", kind, err)
	}
	env, err := decodeLogicalEnvelope(body)
	if err != nil {
		t.Fatalf("decode logical: %v", err)
	}
	if env.local != 2 || env.remote != 0 || env.full != 0x10203040 || env.encrypted || !bytes.Equal(env.body, inner) {
		t.Fatalf("env = %+v", env)
	}
	if value, _ := integerField(env.body, 1); value != logicalKindSync {
		t.Fatalf("inner kind = %d", value)
	}
	if gotSync, _ := bytesField(env.body, 6); !bytes.Equal(gotSync, sync) {
		t.Fatal("sync mismatch")
	}
	if timeout, _ := integerField(sync, 1); timeout != 30000 {
		t.Fatalf("timeout = %d", timeout)
	}
	if trust, _ := integerField(sync, 2); trust != 16 {
		t.Fatalf("trust = %d", trust)
	}
	if service, _ := bytesField(sync, 4); string(service) != clipboardServicePhone {
		t.Fatalf("service = %q", service)
	}

	userData := encodeUserInfo(clipboardPlatform, "org.xconnect.lab", nil, 1)
	if platform, _ := integerField(userData, 1); platform != 2 {
		t.Fatalf("platform = %d", platform)
	}
	if pkg, _ := bytesField(userData, 2); string(pkg) != "org.xconnect.lab" {
		t.Fatalf("package = %q", pkg)
	}
	if version, _ := integerField(userData, 6); version != 1 {
		t.Fatalf("user info version = %d", version)
	}
	serviceReq := encodeServiceRequest(clipboardServicePhone, userData, clipboardTrustPair, clipboardTimeoutMS)
	fields, err := decodeServiceRequest(serviceReq)
	if err != nil {
		t.Fatalf("decode service request: %v", err)
	}
	if fields.version != 1 || fields.service != clipboardServicePhone || fields.trust != 16 ||
		fields.timeoutMS != 30000 || fields.flag != 1 || !bytes.Equal(fields.userData, userData) {
		t.Fatalf("service request = %+v", fields)
	}
	// zero status must be explicitly emitted
	response := encodeServiceResponse(0, nil, 1)
	if status, err := decodeServiceResponse(response); err != nil || status != 0 {
		t.Fatalf("service response status=%d err=%v", status, err)
	}
	if _, ok := integerField(response, 1); !ok {
		t.Fatal("status=0 field omitted")
	}
	ack := encodeLogicalAckEmpty()
	if value, _ := integerField(ack, 1); value != logicalKindAck {
		t.Fatalf("ack inner kind = %d", value)
	}
	if data, ok := bytesField(ack, 4); !ok || len(data) != 0 {
		t.Fatalf("ack field 4 = %x, %v", data, ok)
	}
	closeInner := encodeLogicalClose(15001)
	if value, _ := integerField(closeInner, 1); value != logicalKindClose {
		t.Fatalf("close kind = %d", value)
	}
	closeBody, _ := bytesField(closeInner, 5)
	if reason, _ := integerField(closeBody, 1); reason != 15001 {
		t.Fatalf("close reason = %d", reason)
	}

	encryptedFrame, err := encodeLogicalFrame(logicalEnvelope{local: 2, remote: 9, full: 7, encrypted: true, body: []byte{8, 3}})
	if err != nil {
		t.Fatalf("encode encrypted frame: %v", err)
	}
	_, encBody, _ := decodeFrame(encryptedFrame)
	encEnv, err := decodeLogicalEnvelope(encBody)
	if err != nil || !encEnv.encrypted || encEnv.remote != 9 || encEnv.local != 2 {
		t.Fatalf("encrypted env = %+v, %v", encEnv, err)
	}
	if _, _, err := decodeFrame(append(frame, 1)); err == nil {
		t.Fatal("accepted trailing frame byte")
	}
}

func TestMediaFramingAssociationAndServerInfo(t *testing.T) {
	assoc := encodeMediaAssociation(0x11223344)
	if len(assoc) != 54 || len(mediaAssociationTemplate) != 54 {
		t.Fatalf("association length = %d/%d, want 54", len(assoc), len(mediaAssociationTemplate))
	}
	if got := binary.BigEndian.Uint32(assoc[26:30]); got != 0x11223344 {
		t.Fatalf("association sdk id = %#x", got)
	}
	packet, err := decodeMediaPacket(assoc)
	if err != nil {
		t.Fatalf("decode association: %v", err)
	}
	if packet.kind != 0 || packet.id() != 0x11223344 {
		t.Fatalf("association packet kind=%d id=%#x", packet.kind, packet.id())
	}

	info := encodeMediaServerInfo(0xaabbccdd)
	packet, err = decodeMediaPacket(info)
	if err != nil {
		t.Fatalf("decode server_info: %v", err)
	}
	if packet.kind != 4 || packet.id() != 0xaabbccdd {
		t.Fatalf("server_info kind=%d id=%#x", packet.kind, packet.id())
	}

	envelope := encodeClipboardTextRequest(1, 0, 236)
	app := encodeMediaApplicationData(envelope)
	if len(app) < 18 || !bytes.Equal(app[:4], mediaMagic[:]) {
		t.Fatalf("application data head = %x", app[:4])
	}
	packet, err = decodeMediaPacket(app)
	if err != nil {
		t.Fatalf("decode application data: %v", err)
	}
	if packet.kind != 1 {
		t.Fatalf("application kind = %d", packet.kind)
	}
	if value, ok := packet.value(0); !ok || !bytes.Equal(value, envelope) {
		t.Fatalf("application value = %x, %v", value, ok)
	}
	if _, err := decodeMediaPacket([]byte{1, 2, 3}); err == nil {
		t.Fatal("accepted truncated media packet")
	}
	bad := append([]byte(nil), app...)
	bad[25] = 0xff
	if _, err := decodeMediaPacket(bad); err == nil {
		t.Fatal("accepted overlong TLV length")
	}
}

func TestMediaEncryptAndFragmentRoundTrip(t *testing.T) {
	key := bytes.Repeat([]byte{0x5a}, 32)
	envelope := encodeClipboardTextRequest(5, 2, 239)
	plain := encodeMediaApplicationData(envelope)
	encrypted, err := mediaEncrypt(key, plain)
	if err != nil {
		t.Fatalf("mediaEncrypt: %v", err)
	}
	if encrypted[0] != 0x82 || encrypted[1] != 0x58 {
		t.Fatalf("magic = %x", encrypted[:2])
	}
	if int(binary.BigEndian.Uint16(encrypted[2:4])) != len(encrypted) {
		t.Fatalf("length field = %d, total %d", binary.BigEndian.Uint16(encrypted[2:4]), len(encrypted))
	}
	if !bytes.Equal(encrypted[4:8], []byte{0, 0, 0, 1}) {
		t.Fatalf("fixed header = %x", encrypted[4:8])
	}
	fragment, ok, err := parseMediaFragment(encrypted)
	if err != nil || !ok {
		t.Fatalf("parse fragment ok=%v err=%v", ok, err)
	}
	if fragment.index != 0 || fragment.count != 1 || !bytes.Equal(fragment.ciphertext, encrypted[8:]) {
		t.Fatalf("fragment = %+v", fragment)
	}
	decrypted, err := aesGCMOpen(key, fragment.ciphertext)
	if err != nil || !bytes.Equal(decrypted, plain) {
		t.Fatalf("decrypted = %x, %v", decrypted, err)
	}

	// Clear packets are not fragments.
	if _, ok, err := parseMediaFragment(encodeMediaAssociation(1)); err != nil || ok {
		t.Fatalf("association treated as fragment: ok=%v err=%v", ok, err)
	}
	// Multi-fragment header parsing.
	piece1, _ := aesGCMSeal(key, []byte("part-one"))
	piece2, _ := aesGCMSeal(key, []byte("part-two"))
	build := func(index, count uint16, ciphertext []byte) []byte {
		total := 8 + len(ciphertext)
		out := []byte{0x82, 0x58, byte(total >> 8), byte(total), byte(index >> 8), byte(index), byte(count >> 8), byte(count)}
		return append(out, ciphertext...)
	}
	first, ok, err := parseMediaFragment(build(0, 2, piece1))
	if err != nil || !ok || first.index != 0 || first.count != 2 {
		t.Fatalf("fragment 0 = %+v, %v, %v", first, ok, err)
	}
	second, ok, err := parseMediaFragment(build(1, 2, piece2))
	if err != nil || !ok || second.index != 1 || second.count != 2 {
		t.Fatalf("fragment 1 = %+v, %v, %v", second, ok, err)
	}
	joined, err := aesGCMOpen(key, first.ciphertext)
	if err != nil {
		t.Fatalf("open first: %v", err)
	}
	joined2, err := aesGCMOpen(key, second.ciphertext)
	if err != nil {
		t.Fatalf("open second: %v", err)
	}
	if string(joined)+string(joined2) != "part-onepart-two" {
		t.Fatalf("joined = %q%q", joined, joined2)
	}
	for _, bad := range [][]byte{{}, {0x82}, {0x82, 0x58, 0, 0, 0, 0, 0, 0}, {0x82, 0x58, 0, 0, 0, 0, 0, 1, 1, 2}} {
		if _, _, err := parseMediaFragment(bad); err == nil {
			t.Fatalf("accepted malformed fragment %x", bad)
		}
	}
}

func TestChannelDerivationAndSuiteValidation(t *testing.T) {
	shared := bytes.Repeat([]byte{0x66}, 32)
	clientNonce := bytes.Repeat([]byte{0x11}, 32)
	serverNonce := bytes.Repeat([]byte{0x22}, 32)
	key1, err := deriveChannelKey(shared, clientNonce, serverNonce)
	if err != nil || len(key1) != 32 {
		t.Fatalf("deriveChannelKey: %d, %v", len(key1), err)
	}
	key2, _ := deriveChannelKey(shared, clientNonce, bytes.Repeat([]byte{0x23}, 32))
	if bytes.Equal(key1, key2) {
		t.Fatal("channel key ignores server nonce")
	}
	key3, _ := deriveChannelKey(shared, serverNonce, clientNonce)
	if bytes.Equal(key1, key3) {
		t.Fatal("channel key ignores nonce order")
	}
	if _, err := deriveChannelKey(shared[:31], clientNonce, serverNonce); err == nil {
		t.Fatal("accepted short shared secret")
	}

	validPoint := append([]byte{4}, bytes.Repeat([]byte{1}, 64)...)
	good := &encryptionSuite{id: 1, nonce: clientNonce, capability: 16, cipher: 8, pointKind: 1, point: validPoint}
	if err := validateSuite(good); err != nil {
		t.Fatalf("valid suite rejected: %v", err)
	}
	for _, mutate := range []func(*encryptionSuite){
		func(s *encryptionSuite) { s.id = 2 },
		func(s *encryptionSuite) { s.capability = 8 },
		func(s *encryptionSuite) { s.cipher = 16 },
		func(s *encryptionSuite) { s.pointKind = 0 },
		func(s *encryptionSuite) { s.nonce = s.nonce[:16] },
		func(s *encryptionSuite) { s.point = s.point[:64] },
		func(s *encryptionSuite) { s.point = append([]byte{2}, s.point[1:]...) },
	} {
		bad := *good
		mutate(&bad)
		if err := validateSuite(&bad); err == nil {
			t.Fatalf("invalid suite accepted: %+v", bad)
		}
	}
	if err := validateSuite(nil); err == nil {
		t.Fatal("nil suite accepted")
	}
}

func TestKCPWrapperLoopback(t *testing.T) {
	client := newKCPLink()
	phone := newKCPLink()
	pump := func() {
		client.update()
		for _, packet := range client.takeOutput() {
			phone.input(packet)
		}
		phone.update()
		for _, packet := range phone.takeOutput() {
			client.input(packet)
		}
	}
	payload := []byte("sdk-media-hello")
	if err := client.send(payload); err != nil {
		t.Fatalf("send: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	var received [][]byte
	for time.Now().Before(deadline) {
		pump()
		received = append(received, phone.receive()...)
		if len(received) > 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if len(received) != 1 || !bytes.Equal(received[0], payload) {
		t.Fatalf("received = %q", received)
	}
	if err := phone.send([]byte("reply")); err != nil {
		t.Fatalf("reply send: %v", err)
	}
	var replies [][]byte
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		pump()
		replies = append(replies, client.receive()...)
		if len(replies) > 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if len(replies) != 1 || string(replies[0]) != "reply" {
		t.Fatalf("replies = %q", replies)
	}
	// Reject oversized application payload split? KCP send accepts any size <= 255*bytes.
	if err := client.send(nil); err == nil {
		t.Fatal("accepted empty KCP send")
	}
}
