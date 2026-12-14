package lyra

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"strconv"
	"strings"
	"testing"
	"time"
)

const testUID = "1234567890"

var testDID = []byte{0xde, 0xad, 0xbe, 0xef}

func testCommonName(t *testing.T, did, uid string, deviceType int) string {
	t.Helper()
	hash := sha256.Sum256([]byte(did + uid))
	return "lyra." + base64.RawURLEncoding.EncodeToString(hash[:]) + "." + did + "." + strconv.Itoa(deviceType)
}

func newTestCA(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "account"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create CA: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse CA: %v", err)
	}
	return cert, key
}

func newTestLeaf(t *testing.T, parent *x509.Certificate, parentKey *ecdsa.PrivateKey, subject pkix.Name, key *ecdsa.PrivateKey, notBefore, notAfter time.Time) *x509.Certificate {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               subject,
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatalf("create leaf: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse leaf: %v", err)
	}
	return cert
}

func pemCertificate(cert *x509.Certificate) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
}

// makeTestCredentials builds a synthetic but structurally correct identity:
// an account "CA" and a device certificate whose CN binds testUID and testDID.
func makeTestCredentials(t *testing.T) *credentials {
	t.Helper()
	accountCert, accountKey := newTestCA(t)
	deviceKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate device key: %v", err)
	}
	did := base64.RawURLEncoding.EncodeToString(testDID)
	cn := testCommonName(t, did, testUID, deviceKindComputer)
	deviceCert := newTestLeaf(t, accountCert, accountKey,
		pkix.Name{CommonName: cn}, deviceKey, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))

	raw := make([]byte, 32)
	deviceKey.D.FillBytes(raw)
	input := &Credentials{
		UserID:      testUID,
		DID:         did,
		PrivateKey:  base64.StdEncoding.EncodeToString(raw),
		AccountCert: pemCertificate(accountCert),
		DeviceCert:  pemCertificate(deviceCert),
	}
	creds, err := parseCredentials(input)
	if err != nil {
		t.Fatalf("parseCredentials: %v", err)
	}
	return creds
}

func TestParseCredentials(t *testing.T) {
	creds := makeTestCredentials(t)
	if creds.deviceID != 0xdeadbeef {
		t.Fatalf("device id = %#x", creds.deviceID)
	}
	if creds.uid != testUID {
		t.Fatalf("uid = %q", creds.uid)
	}
	if creds.deviceECDH == nil || len(creds.deviceECDH.PublicKey().Bytes()) != 65 || creds.deviceECDH.PublicKey().Bytes()[0] != 4 {
		t.Fatal("device ECDH key is not an uncompressed P-256 point")
	}

	bad := &Credentials{UserID: testUID, DID: "!!!", PrivateKey: "!!!"}
	if _, err := parseCredentials(bad); err == nil {
		t.Fatal("accepted invalid credentials")
	}
	withWrongKey := &Credentials{
		UserID:      testUID,
		DID:         base64.RawURLEncoding.EncodeToString(testDID),
		PrivateKey:  base64.StdEncoding.EncodeToString(make([]byte, 32)),
		AccountCert: pemCertificate(creds.accountCert),
		DeviceCert:  pemCertificate(creds.deviceCert),
	}
	if _, err := parseCredentials(withWrongKey); err == nil {
		t.Fatal("accepted a zero device key")
	}
}

func TestRequestFrameStructure(t *testing.T) {
	creds := makeTestCredentials(t)
	h, err := newHandshake(creds)
	if err != nil {
		t.Fatalf("newHandshake: %v", err)
	}
	millis := time.UnixMilli(1700000000123)
	frame, err := h.requestFrame(millis)
	if err != nil {
		t.Fatalf("requestFrame: %v", err)
	}
	kind, body, err := decodeFrame(frame)
	if err != nil {
		t.Fatalf("decodeFrame: %v", err)
	}
	if kind != 0x09 {
		t.Fatalf("kind = %#x", kind)
	}
	physical, ok := nestedField(body, 2, 2)
	if !ok {
		t.Fatal("missing physical envelope")
	}
	if !hasIntegerField(physical, 2, 1) {
		t.Fatal("missing request type")
	}
	request, ok := bytesField(physical, 3)
	if !ok {
		t.Fatal("missing request")
	}
	if value, _ := integerField(request, 1); value != uint64(millis.UnixMilli()) {
		t.Fatalf("timestamp = %d", value)
	}
	info, ok := bytesField(request, 2)
	if !ok {
		t.Fatal("missing device info")
	}
	if value, _ := integerField(info, 5); value != deviceKindComputer {
		t.Fatalf("device type = %d", value)
	}
	if name, _ := bytesField(info, 2); string(name) != "DEADBEEF" {
		t.Fatalf("device id string = %q", name)
	}
	auth, ok := bytesField(request, 4)
	if !ok {
		t.Fatal("missing auth")
	}
	public, ok := nestedField(auth, 2, 1, 5, 6, 8, 7, 2, 6, 2, 1, 5, 2)
	if !ok || !bytes.Equal(public, h.clientPublic) {
		t.Fatalf("auth ephemeral key = %x, %v", public, ok)
	}
}

func TestDeriveSessionKeyAndFinished(t *testing.T) {
	clientEphemeral, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("client key: %v", err)
	}
	serverEphemeral, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("server key: %v", err)
	}
	shared, err := clientEphemeral.ECDH(serverEphemeral.PublicKey())
	if err != nil {
		t.Fatalf("ECDH: %v", err)
	}
	clientRandom := bytes.Repeat([]byte{0x11}, 32)
	serverRandom := bytes.Repeat([]byte{0x22}, 32)
	serverPublic := serverEphemeral.PublicKey().Bytes()

	key, err := deriveSessionKey(shared, clientRandom, serverRandom)
	if err != nil {
		t.Fatalf("deriveSessionKey: %v", err)
	}
	if len(key) != 32 {
		t.Fatalf("key length = %d", len(key))
	}
	other, err := deriveSessionKey(shared, clientRandom, bytes.Repeat([]byte{0x23}, 32))
	if err != nil || bytes.Equal(key, other) {
		t.Fatalf("session key does not depend on the server random (%v)", err)
	}

	confirmation := append(append([]byte{}, shared...), serverPublic...)
	encrypted, err := aesGCMSeal(key, confirmation)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	got, err := verifyFinished(shared, clientRandom, serverRandom, serverPublic, encrypted)
	if err != nil {
		t.Fatalf("verifyFinished: %v", err)
	}
	if !bytes.Equal(got, key) {
		t.Fatal("verified key differs")
	}

	wrong := append([]byte{}, confirmation...)
	wrong[0] ^= 0xff
	encryptedWrong, _ := aesGCMSeal(key, wrong)
	if _, err := verifyFinished(shared, clientRandom, serverRandom, serverPublic, encryptedWrong); err == nil {
		t.Fatal("accepted a wrong key confirmation")
	}
	if _, err := verifyFinished(shared, clientRandom, serverRandom, serverPublic, encrypted[:16]); err == nil {
		t.Fatal("accepted a truncated Finished")
	}
}

func TestVerifyCertificateIdentity(t *testing.T) {
	accountCert, accountKey := newTestCA(t)
	did := base64.RawURLEncoding.EncodeToString(testDID)
	cn := testCommonName(t, did, testUID, peerKindPhone)
	deviceKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("device key: %v", err)
	}
	now := time.Now()
	deviceCert := newTestLeaf(t, accountCert, accountKey, pkix.Name{CommonName: cn}, deviceKey, now.Add(-time.Hour), now.Add(time.Hour))

	if err := verifyCertificate(deviceCert, accountCert, now); err != nil {
		t.Fatalf("verifyCertificate: %v", err)
	}
	if err := verifyCertificateIdentity(deviceCert, testUID, peerKindPhone); err != nil {
		t.Fatalf("verifyCertificateIdentity: %v", err)
	}
	if err := verifyCertificateIdentity(deviceCert, "999", peerKindPhone); err == nil {
		t.Fatal("accepted a certificate for another account")
	}
	if err := verifyCertificateIdentity(deviceCert, testUID, 2); err == nil {
		t.Fatal("accepted a certificate for another device type")
	}
	if err := verifyCertificate(deviceCert, accountCert, now.Add(72*time.Hour)); err == nil {
		t.Fatal("accepted an expired certificate")
	}

	other := &x509.Certificate{RawSubject: []byte("other")}
	if err := verifyCertificateIdentity(other, testUID, peerKindPhone); err == nil {
		t.Fatal("accepted a certificate without a common name")
	}

	ambiguousSubject, err := asn1.Marshal(pkix.RDNSequence{
		pkix.RelativeDistinguishedNameSET{{Type: commonNameOID, Value: cn}},
		pkix.RelativeDistinguishedNameSET{{Type: commonNameOID, Value: cn}},
	})
	if err != nil {
		t.Fatalf("marshal ambiguous subject: %v", err)
	}
	ambiguousTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(7),
		Subject:               pkix.Name{CommonName: cn},
		RawSubject:            ambiguousSubject,
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	ambiguousDER, err := x509.CreateCertificate(rand.Reader, ambiguousTemplate, accountCert, &deviceKey.PublicKey, accountKey)
	if err != nil {
		t.Fatalf("create ambiguous certificate: %v", err)
	}
	ambiguous, err := x509.ParseCertificate(ambiguousDER)
	if err != nil {
		t.Fatalf("parse ambiguous certificate: %v", err)
	}
	if err := verifyCertificateIdentity(ambiguous, testUID, peerKindPhone); err == nil {
		t.Fatal("accepted an ambiguous common name")
	}

	malformed := newTestLeaf(t, accountCert, accountKey, pkix.Name{CommonName: "lyra.a.b"}, deviceKey, now.Add(-time.Hour), now.Add(time.Hour))
	if err := verifyCertificateIdentity(malformed, testUID, peerKindPhone); err == nil {
		t.Fatal("accepted a malformed common name")
	}
}

func TestVerifyCertificateRejectsWrongIssuerAndSignature(t *testing.T) {
	accountCert, accountKey := newTestCA(t)
	otherCert, _ := newTestCA(t)
	deviceKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("device key: %v", err)
	}
	did := base64.RawURLEncoding.EncodeToString(testDID)
	cn := testCommonName(t, did, testUID, peerKindPhone)
	now := time.Now()
	deviceCert := newTestLeaf(t, accountCert, accountKey, pkix.Name{CommonName: cn}, deviceKey, now.Add(-time.Hour), now.Add(time.Hour))

	if err := verifyCertificate(deviceCert, otherCert, now); err == nil {
		t.Fatal("accepted a certificate from another issuer")
	}

	tampered := *deviceCert
	tampered.Signature = append([]byte{}, deviceCert.Signature...)
	tampered.Signature[len(tampered.Signature)-1] ^= 0xff
	if err := verifyCertificate(&tampered, accountCert, now); err == nil {
		t.Fatal("accepted a tampered signature")
	}

	// Sanity check that the synthetic leaf really was signed with SHA-256.
	if deviceCert.SignatureAlgorithm != x509.ECDSAWithSHA256 {
		t.Fatalf("signature algorithm = %v", deviceCert.SignatureAlgorithm)
	}
}

func TestVerifyPeerCredential(t *testing.T) {
	creds := makeTestCredentials(t)
	now := time.Now()
	serverEphemeral, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("server key: %v", err)
	}
	clientEphemeral, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("client key: %v", err)
	}
	serverPublic := serverEphemeral.PublicKey().Bytes()
	clientPublic := clientEphemeral.PublicKey().Bytes()
	signed := append(append([]byte{}, serverPublic...), clientPublic...)
	digest := sha256.Sum256(signed)
	signature, err := ecdsa.SignASN1(rand.Reader, creds.deviceKey, digest[:])
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	credential := appendBytesField(nil, 1, creds.deviceCert.Raw)
	credential = appendBytesField(credential, 2, signature)

	if _, err := verifyPeerCredential(credential, creds.accountCert, testUID, deviceKindComputer, serverPublic, clientPublic, now); err != nil {
		t.Fatalf("verifyPeerCredential: %v", err)
	}
	if _, err := verifyPeerCredential(credential, creds.accountCert, testUID, deviceKindComputer, serverPublic, append(clientPublic, 0), now); err == nil {
		t.Fatal("accepted a signature over the wrong client key")
	}
	if _, err := verifyPeerCredential(credential, creds.accountCert, testUID, peerKindPhone, serverPublic, clientPublic, now); err == nil {
		t.Fatal("accepted a signature for the wrong device type")
	}
	if _, err := verifyPeerCredential([]byte{0x08, 0x01}, creds.accountCert, testUID, deviceKindComputer, serverPublic, clientPublic, now); err == nil {
		t.Fatal("accepted a credential without a certificate")
	}
}

func TestClientFinishedRoundTrip(t *testing.T) {
	creds := makeTestCredentials(t)
	h, err := newHandshake(creds)
	if err != nil {
		t.Fatalf("newHandshake: %v", err)
	}
	h.havePeerInfo = true
	h.peerType = deviceKindComputer

	serverEphemeral, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("server key: %v", err)
	}
	shared, err := h.ephemeral.ECDH(serverEphemeral.PublicKey())
	if err != nil {
		t.Fatalf("ECDH: %v", err)
	}
	serverPublic := serverEphemeral.PublicKey().Bytes()
	serverRandom := bytes.Repeat([]byte{0x33}, 32)

	key := appendIntegerField(nil, 1, 1)
	key = appendBytesField(key, 2, serverPublic)
	suites := appendIntegerField(nil, 1, 1)
	suites = appendBytesField(suites, 2, serverRandom)
	suites = appendIntegerField(suites, 3, 16)
	suites = appendIntegerField(suites, 4, 8)
	suites = appendBytesField(suites, 5, key)
	peerSigned := append(append([]byte{}, serverPublic...), h.clientPublic...)
	peerDigest := sha256.Sum256(peerSigned)
	peerSignature, err := ecdsa.SignASN1(rand.Reader, creds.deviceKey, peerDigest[:])
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	peerCredential := appendBytesField(nil, 1, creds.deviceCert.Raw)
	peerCredential = appendBytesField(peerCredential, 2, peerSignature)
	peerEncrypted, err := aesGCMSeal(shared, peerCredential)
	if err != nil {
		t.Fatalf("seal peer credential: %v", err)
	}
	notify := appendBytesField(nil, 1, suites)
	notify = appendBytesField(notify, 2, peerEncrypted)

	logical := appendIntegerField(nil, 1, 2)
	logical = appendIntegerField(logical, 2, 1)
	logical = appendIntegerField(logical, 3, 77)
	frame, err := h.clientFinished(logical, notify)
	if err != nil {
		t.Fatalf("clientFinished: %v", err)
	}
	if !h.finishedSent {
		t.Fatal("finishedSent not set")
	}
	if !bytes.Equal(h.shared, shared) || !bytes.Equal(h.serverPublic, serverPublic) {
		t.Fatal("handshake state not stored")
	}

	kind, body, err := decodeFrame(frame)
	if err != nil || kind != 0x11 {
		t.Fatalf("frame: kind=%#x err=%v", kind, err)
	}
	inner, ok := nestedField(body, 2, 1, 5, 7, 2, 6, 4, 1)
	if !ok {
		t.Fatal("missing client credential")
	}
	plaintext, err := aesGCMOpen(shared, inner)
	if err != nil {
		t.Fatalf("open client credential: %v", err)
	}
	certDER, _ := bytesField(plaintext, 1)
	if !bytes.Equal(certDER, creds.deviceCert.Raw) {
		t.Fatal("client credential carries the wrong certificate")
	}
	ownSignature, _ := bytesField(plaintext, 2)
	ownSigned := append(append([]byte{}, h.clientPublic...), serverPublic...)
	ownDigest := sha256.Sum256(ownSigned)
	if !ecdsa.VerifyASN1(&creds.deviceKey.PublicKey, ownDigest[:], ownSignature) {
		t.Fatal("client credential signature does not verify")
	}
}

func TestHandleServerFinished(t *testing.T) {
	creds := makeTestCredentials(t)
	h, err := newHandshake(creds)
	if err != nil {
		t.Fatalf("newHandshake: %v", err)
	}
	h.peerType = deviceKindComputer
	h.havePeerInfo = true

	serverEphemeral, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("server key: %v", err)
	}
	shared, err := h.ephemeral.ECDH(serverEphemeral.PublicKey())
	if err != nil {
		t.Fatalf("ECDH: %v", err)
	}
	serverPublic := serverEphemeral.PublicKey().Bytes()
	serverRandom := bytes.Repeat([]byte{0x44}, 32)
	h.shared = shared
	h.serverPublic = serverPublic
	h.serverRandom = serverRandom
	h.serverNotify = []byte{1}

	sessionKey, err := deriveSessionKey(shared, h.clientRandom, serverRandom)
	if err != nil {
		t.Fatalf("deriveSessionKey: %v", err)
	}
	confirmation := append(append([]byte{}, shared...), serverPublic...)
	encrypted, err := aesGCMSeal(sessionKey, confirmation)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	finished := appendBytesField(nil, 1, encrypted)
	finished = appendBytesField(nil, 5, finished)
	finished = appendBytesField(nil, 6, finished)
	finished = appendBytesField(nil, 2, finished)
	finished = appendBytesField(nil, 7, finished)

	logical := appendIntegerField(nil, 1, 2)
	logical = appendIntegerField(logical, 2, 1)
	logical = appendIntegerField(logical, 3, 88)
	logical = appendBytesField(logical, 5, finished)
	body := appendBytesField(nil, 2, appendBytesField(nil, 1, logical))

	out, event, err := h.handle(0x11, body)
	if err != nil {
		t.Fatalf("handle: %v", err)
	}
	if !h.authenticated || !bytes.Equal(h.sessionKey, sessionKey) {
		t.Fatal("session was not marked authenticated")
	}
	if event.connected {
		t.Fatal("connected reported before the logical channel accept")
	}
	if len(out) != 1 {
		t.Fatalf("out = %d frames", len(out))
	}
	kind, requestBody, err := decodeFrame(out[0])
	if err != nil || kind != 0x11 {
		t.Fatalf("request frame: kind=%#x err=%v", kind, err)
	}
	requestLogical, ok := nestedField(requestBody, 2, 1)
	if !ok {
		t.Fatal("request has no logical envelope")
	}
	if value, _ := integerField(requestLogical, 4); value != 1 {
		t.Fatalf("logical encryption flag = %d", value)
	}
	encryptedRequest, ok := bytesField(requestLogical, 5)
	if !ok {
		t.Fatal("request has no encrypted payload")
	}
	plaintext, err := aesGCMOpen(sessionKey, encryptedRequest)
	if err != nil {
		t.Fatalf("open request: %v", err)
	}
	if value, _ := integerField(plaintext, 1); value != 1 {
		t.Fatalf("request inner type = %d", value)
	}
	inner, ok := bytesField(plaintext, 2)
	if !ok {
		t.Fatal("request has no body")
	}
	if value, _ := integerField(inner, 4); value != 16 {
		t.Fatalf("request field 4 = %d", value)
	}
}

func TestHandleEncryptedNetworkingText(t *testing.T) {
	h := &handshake{sessionKey: bytes.Repeat([]byte{0x66}, 32)}
	payload, err := textPayload("hello phone", 3)
	if err != nil {
		t.Fatalf("textPayload: %v", err)
	}
	frame, err := encryptedPayload(h.sessionKey, payload)
	if err != nil {
		t.Fatalf("encryptedPayload: %v", err)
	}
	kind, body, err := decodeFrame(frame)
	if err != nil {
		t.Fatalf("decodeFrame: %v", err)
	}
	out, event, err := h.handle(kind, body)
	if err != nil {
		t.Fatalf("handle: %v", err)
	}
	if len(out) != 0 {
		t.Fatalf("out = %d frames", len(out))
	}
	if !event.gotText || event.text != "hello phone" {
		t.Fatalf("event = %+v", event)
	}

	// HyperOS may deliver the same envelope as a plaintext local message.
	plain := append([]byte{1, 0}, payload...)
	if _, event, err := h.handle(0x29, plain); err != nil || !event.gotText || event.text != "hello phone" {
		t.Fatalf("plaintext event = %+v, %v", event, err)
	}

	// Unrelated mode-0 payloads must not surface as clipboard text.
	unrelated := []byte{1, 0, 1, 2, 3, 4}
	if _, event, err := h.handle(0x29, unrelated); err != nil || event.gotText {
		t.Fatalf("unrelated payload = %+v, %v", event, err)
	}

	// A file destination is ignored rather than treated as text.
	if _, event, err := h.handle(0x29, append([]byte{2, 1}, payload...)); err != nil || event.gotText {
		t.Fatalf("file destination = %+v, %v", event, err)
	}
}

func TestNetworkingProbeCarriesClipboardService(t *testing.T) {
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
	kind, body, err := decodeFrame(frame)
	if err != nil || kind != 0x29 {
		t.Fatalf("probe frame: kind=%#x err=%v", kind, err)
	}
	if len(body) < 2 || body[0] != 1 || body[1] != 1 {
		t.Fatalf("probe prefix = %v", body[:2])
	}
	plaintext, err := aesGCMOpen(h.sessionKey, body[2:])
	if err != nil {
		t.Fatalf("open probe: %v", err)
	}
	if plaintext[0] != 0 {
		t.Fatalf("probe module prefix = %d", plaintext[0])
	}
	device, ok := nestedField(plaintext[1:], 5, 2)
	if !ok {
		t.Fatal("probe has no device block")
	}
	fields, err := parseFields(device)
	if err != nil {
		t.Fatalf("probe device fields: %v", err)
	}
	services := map[string]bool{}
	serviceCount := 0
	for _, field := range fields {
		if field.id != 14 || field.wireType != 2 {
			continue
		}
		serviceCount++
		name, _ := bytesField(field.bytes, 1)
		pkg, _ := bytesField(field.bytes, 2)
		services[string(name)+"@"+string(pkg)] = true
	}
	if serviceCount != 3 ||
		!services["universalClipboard@com.milink.service"] ||
		!services["miLyraShare@com.xiaomi.hyperConnect"] ||
		!services["miLyraShareTransfer@com.xiaomi.hyperConnect"] {
		t.Fatalf("services = %v (count %d)", services, serviceCount)
	}
	group, ok := bytesField(device, 15)
	if !ok {
		t.Fatal("probe has no account proof")
	}
	credential, ok := nestedField(group, 3, 4)
	if !ok {
		t.Fatal("probe has no credential")
	}
	challenge, _ := bytesField(credential, 1)
	signature, _ := bytesField(credential, 3)
	challengeDigest := sha256.Sum256(challenge)
	if !ecdsa.VerifyASN1(&creds.deviceKey.PublicKey, challengeDigest[:], signature) {
		t.Fatal("probe credential signature does not verify")
	}
	if !strings.EqualFold(string(mustBytes(t, device, 3)), "DEADBEEF") {
		t.Fatalf("device id = %q", mustBytes(t, device, 3))
	}
}

func mustBytes(t *testing.T, input []byte, id uint32) []byte {
	t.Helper()
	value, ok := bytesField(input, id)
	if !ok {
		t.Fatalf("missing field %d", id)
	}
	return value
}
