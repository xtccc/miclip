package lyra

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"strconv"
	"strings"
	"time"
)

// Protocol constants. The HKDF salt is a protocol-wide constant shared by
// every account and device; it is not a secret.
const (
	// deviceDisplayName is the fallback name when the OS host name cannot be
	// read. The live host name is advertised so the phone's share sheet shows
	// this Linux machine rather than a generic model label.
	deviceDisplayName  = "Clip"
	devicePlatform     = "Linux standalone"
	deviceKindComputer = 14
	peerKindPhone      = 1
)

// localDeviceName returns this machine's host name, falling back to "Clip"
// when it is unavailable or unusable on the wire.
func localDeviceName() string {
	name, err := os.Hostname()
	if err != nil {
		return deviceDisplayName
	}
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 64 {
		return deviceDisplayName
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return deviceDisplayName
		}
	}
	return name
}

var hkdfSalt = []byte{
	0x32, 0x9b, 0xfc, 0x53, 0x39, 0x36, 0x55, 0xd7,
	0x5a, 0xb0, 0x83, 0x98, 0xca, 0x91, 0x91, 0xef,
	0xfa, 0xa3, 0x37, 0xf2, 0xe0, 0xbe, 0xb5, 0x73,
	0xb1, 0xf9, 0xa3, 0xd0, 0x15, 0x57, 0x64, 0x80,
}

// credentials is the parsed, validated form of Credentials.
type credentials struct {
	uid         string
	did         []byte
	deviceID    uint32
	deviceKey   *ecdsa.PrivateKey
	deviceECDH  *ecdh.PrivateKey
	deviceCert  *x509.Certificate
	accountCert *x509.Certificate
}

func randomBytes(count int) ([]byte, error) {
	out := make([]byte, count)
	if _, err := rand.Read(out); err != nil {
		return nil, fmt.Errorf("lyra: random source failed: %w", err)
	}
	return out, nil
}

func parseCertificatePEM(data string) (*x509.Certificate, error) {
	rest := []byte(data)
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		return x509.ParseCertificate(block.Bytes)
	}
	return nil, errors.New("lyra: no certificate in PEM data")
}

func decodeBase64Flexible(value string) ([]byte, error) {
	trimmed := strings.TrimSpace(value)
	if out, err := base64.StdEncoding.DecodeString(trimmed); err == nil {
		return out, nil
	}
	if out, err := base64.RawStdEncoding.DecodeString(trimmed); err == nil {
		return out, nil
	}
	return base64.RawURLEncoding.DecodeString(trimmed)
}

func parseCredentials(input *Credentials) (*credentials, error) {
	if input == nil {
		return nil, errors.New("lyra: credentials are required")
	}
	uid := strings.TrimSpace(input.UserID)
	if uid == "" {
		return nil, errors.New("lyra: credentials have no userId")
	}
	did, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(input.DID))
	if err != nil || len(did) != 4 {
		return nil, errors.New("lyra: credentials have an invalid device id")
	}
	rawKey, err := decodeBase64Flexible(input.PrivateKey)
	if err != nil || len(rawKey) != 32 {
		return nil, errors.New("lyra: credentials have an invalid device key")
	}

	curve := elliptic.P256()
	x, y := curve.ScalarBaseMult(rawKey)
	key := &ecdsa.PrivateKey{
		PublicKey: ecdsa.PublicKey{Curve: curve, X: x, Y: y},
		D:         new(big.Int).SetBytes(rawKey),
	}
	if key.D.Sign() == 0 || key.D.Cmp(curve.Params().N) >= 0 {
		return nil, errors.New("lyra: device key is outside the P-256 range")
	}
	ecdhKey, err := key.ECDH()
	if err != nil {
		return nil, errors.New("lyra: device key is not usable for ECDH")
	}

	deviceCert, err := parseCertificatePEM(input.DeviceCert)
	if err != nil {
		return nil, fmt.Errorf("lyra: device certificate: %w", err)
	}
	accountCert, err := parseCertificatePEM(input.AccountCert)
	if err != nil {
		return nil, fmt.Errorf("lyra: account certificate: %w", err)
	}
	devicePublic, err := ecdsaCertificateKey(deviceCert)
	if err != nil {
		return nil, fmt.Errorf("lyra: device certificate: %w", err)
	}
	if !devicePublic.Equal(&key.PublicKey) {
		return nil, errors.New("lyra: device certificate does not match the device key")
	}
	if _, err := ecdsaCertificateKey(accountCert); err != nil {
		return nil, fmt.Errorf("lyra: account certificate: %w", err)
	}

	return &credentials{
		uid:         uid,
		did:         did,
		deviceID:    binary.BigEndian.Uint32(did),
		deviceKey:   key,
		deviceECDH:  ecdhKey,
		deviceCert:  deviceCert,
		accountCert: accountCert,
	}, nil
}

func ecdsaCertificateKey(cert *x509.Certificate) (*ecdsa.PublicKey, error) {
	if cert == nil {
		return nil, errors.New("missing certificate")
	}
	public, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return nil, errors.New("certificate key is not ECDSA")
	}
	if public.Curve == nil || public.Curve.Params().Name != "P-256" {
		return nil, errors.New("certificate key is not P-256")
	}
	return public, nil
}

// --- session handshake --------------------------------------------------

type handshake struct {
	creds *credentials

	ephemeral       *ecdh.PrivateKey
	clientPublic    []byte
	clientRandom    []byte
	connectionNonce uint32
	salt            []byte

	peerType     uint64
	havePeerInfo bool
	peerCert     *x509.Certificate

	shared       []byte
	serverPublic []byte
	serverRandom []byte
	serverNotify []byte
	finishedSent bool

	sessionKey    []byte
	authenticated bool
	networkReady  bool
}

func newHandshake(creds *credentials) (*handshake, error) {
	ephemeral, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("lyra: ephemeral key generation failed: %w", err)
	}
	random, err := randomBytes(32)
	if err != nil {
		return nil, err
	}
	nonceBytes, err := randomBytes(4)
	if err != nil {
		return nil, err
	}
	salt, err := randomBytes(8)
	if err != nil {
		return nil, err
	}
	return &handshake{
		creds:           creds,
		ephemeral:       ephemeral,
		clientPublic:    ephemeral.PublicKey().Bytes(),
		clientRandom:    random,
		connectionNonce: binary.BigEndian.Uint32(nonceBytes),
		salt:            salt,
	}, nil
}

// requestFrame builds the 0x09 device-info/auth request.
func (h *handshake) requestFrame(now time.Time) ([]byte, error) {
	hello := h.clientHello()
	auth := h.syncAuth(hello)

	var deviceID [4]byte
	binary.BigEndian.PutUint32(deviceID[:], h.creds.deviceID)

	info := appendBytesField(nil, 2, []byte(fmt.Sprintf("%08X", h.creds.deviceID)))
	info = appendIntegerField(info, 3, 1)
	info = appendBytesField(info, 4, deviceID[:])
	info = appendIntegerField(info, 5, deviceKindComputer)
	info = appendBytesField(info, 6, []byte(localDeviceName()))
	info = appendBytesField(info, 11, []byte(devicePlatform))
	info = appendBytesField(info, 12, appendIntegerField(nil, 1, 1))

	request := appendIntegerField(nil, 1, uint64(now.UnixMilli()))
	request = appendBytesField(request, 2, info)
	request = appendIntegerField(request, 3, 256)
	request = appendBytesField(request, 4, auth)

	physical := appendIntegerField(nil, 1, uint64(h.connectionNonce))
	physical = appendIntegerField(physical, 2, 1)
	physical = appendBytesField(physical, 3, request)

	body := appendBytesField(nil, 2, appendBytesField(nil, 2, physical))
	return encodeFrame(0x09, body)
}

func (h *handshake) clientHello() []byte {
	key := appendIntegerField(nil, 1, 1)
	key = appendBytesField(key, 2, h.clientPublic)

	suites := appendIntegerField(nil, 1, 1)
	suites = appendBytesField(suites, 2, h.clientRandom)
	suites = appendIntegerField(suites, 3, 16)
	suites = appendIntegerField(suites, 4, 8)
	suites = appendBytesField(suites, 5, key)

	notify := appendBytesField(nil, 1, suites)
	notify = appendBytesField(notify, 2, appendIntegerField(nil, 1, 1))
	notify = appendBytesField(notify, 3, appendIntegerField(nil, 1, 1))

	pair := appendIntegerField(nil, 1, 1)
	pair = appendBytesField(pair, 2, notify)

	hello := appendIntegerField(nil, 1, 2)
	hello = appendIntegerField(hello, 2, 4)
	hello = appendBytesField(hello, 6, pair)
	return hello
}

func (h *handshake) syncAuth(hello []byte) []byte {
	uidHash := sha256.Sum256([]byte(h.creds.uid))
	digest := sha256.New()
	digest.Write(h.salt)
	digest.Write(uidHash[:])

	feature := appendBytesField(nil, 1, h.salt)
	feature = appendBytesField(feature, 2, digest.Sum(nil))

	innerHandshake := appendIntegerField(nil, 1, 1)
	innerHandshake = appendBytesField(innerHandshake, 2, hello)

	authInner := appendIntegerField(nil, 1, 6)
	authInner = appendBytesField(authInner, 7, innerHandshake)

	sync := appendIntegerField(nil, 1, 10000)
	sync = appendIntegerField(sync, 2, 16)
	sync = appendBytesField(sync, 4, []byte("00150323"))
	sync = appendBytesField(sync, 5, feature)
	sync = appendBytesField(sync, 8, authInner)

	inner := appendIntegerField(nil, 1, 5)
	inner = appendBytesField(inner, 6, sync)

	logical := appendIntegerField(nil, 1, 1)
	logical = appendIntegerField(logical, 3, uint64(h.connectionNonce))
	logical = appendBytesField(logical, 5, inner)

	return appendBytesField(nil, 2, appendBytesField(nil, 1, logical))
}

// --- server notify / Finished ------------------------------------------

type serverSuites struct {
	random []byte
	public []byte
}

func parseServerSuites(notify []byte) (serverSuites, error) {
	var out serverSuites
	suites, ok := bytesField(notify, 1)
	if !ok {
		return out, errors.New("lyra: missing server cipher suite")
	}
	if !hasIntegerField(suites, 1, 1) || !hasIntegerField(suites, 3, 16) || !hasIntegerField(suites, 4, 8) {
		return out, errors.New("lyra: unsupported server cipher suite")
	}
	random, ok := bytesField(suites, 2)
	if !ok || len(random) != 32 {
		return out, errors.New("lyra: invalid server random")
	}
	key, ok := bytesField(suites, 5)
	if !ok {
		return out, errors.New("lyra: missing server ephemeral key")
	}
	if !hasIntegerField(key, 1, 1) {
		return out, errors.New("lyra: unsupported server key type")
	}
	public, ok := bytesField(key, 2)
	if !ok || len(public) != 65 || public[0] != 4 {
		return out, errors.New("lyra: invalid server ephemeral key format")
	}
	out.random = random
	out.public = public
	return out, nil
}

func (h *handshake) clientFinished(logical, notify []byte) ([]byte, error) {
	suites, err := parseServerSuites(notify)
	if err != nil {
		return nil, err
	}
	peerPublic, err := ecdh.P256().NewPublicKey(suites.public)
	if err != nil {
		return nil, errors.New("lyra: invalid server ephemeral key")
	}
	shared, err := h.ephemeral.ECDH(peerPublic)
	if err != nil {
		return nil, fmt.Errorf("lyra: ECDH failed: %w", err)
	}
	encrypted, ok := bytesField(notify, 2)
	if !ok || len(encrypted) < 28 {
		return nil, errors.New("lyra: truncated peer credential")
	}
	credential, err := aesGCMOpen(shared, encrypted)
	if err != nil {
		return nil, errors.New("lyra: peer credential authentication failed")
	}
	peerCert, err := verifyPeerCredential(credential, h.creds.accountCert, h.creds.uid, h.peerType, suites.public, h.clientPublic, time.Now())
	if err != nil {
		return nil, err
	}
	h.peerCert = peerCert

	signed := append(append([]byte{}, h.clientPublic...), suites.public...)
	digest := sha256.Sum256(signed)
	signature, err := ecdsa.SignASN1(rand.Reader, h.creds.deviceKey, digest[:])
	if err != nil {
		return nil, fmt.Errorf("lyra: device signature failed: %w", err)
	}
	own := appendBytesField(nil, 1, h.creds.deviceCert.Raw)
	own = appendBytesField(own, 2, signature)
	ownEncrypted, err := aesGCMSeal(shared, own)
	if err != nil {
		return nil, err
	}

	pair := appendIntegerField(nil, 1, 3)
	pair = appendBytesField(pair, 4, appendBytesField(nil, 1, ownEncrypted))
	innerHandshake := appendIntegerField(nil, 1, 2)
	innerHandshake = appendIntegerField(innerHandshake, 2, 4)
	innerHandshake = appendBytesField(innerHandshake, 6, pair)
	auth := appendIntegerField(nil, 1, 1)
	auth = appendBytesField(auth, 2, innerHandshake)
	inner := appendIntegerField(nil, 1, 6)
	inner = appendBytesField(inner, 7, auth)

	source, err := requireInteger(logical, 2)
	if err != nil {
		return nil, err
	}
	destination, err := requireInteger(logical, 1)
	if err != nil {
		return nil, err
	}
	nonce, err := requireInteger(logical, 3)
	if err != nil {
		return nil, err
	}
	logicalBody := appendIntegerField(nil, 1, source)
	logicalBody = appendIntegerField(logicalBody, 2, destination)
	logicalBody = appendIntegerField(logicalBody, 3, nonce)
	logicalBody = appendBytesField(logicalBody, 5, inner)

	h.shared = shared
	h.serverPublic = append([]byte(nil), suites.public...)
	h.serverRandom = append([]byte(nil), suites.random...)
	h.peerCert = peerCert
	h.finishedSent = true
	return encodeFrame(0x11, appendBytesField(nil, 2, appendBytesField(nil, 1, logicalBody)))
}

func requireInteger(input []byte, id uint32) (uint64, error) {
	value, ok := integerField(input, id)
	if !ok {
		return 0, errors.New("lyra: missing handshake integer")
	}
	return value, nil
}

// verifyFinished derives the session key and checks the phone's key
// confirmation: AES-GCM(shared || server_public).
func verifyFinished(shared, clientRandom, serverRandom, serverPublic, encrypted []byte) ([]byte, error) {
	if len(shared) != 32 || len(clientRandom) != 32 || len(serverRandom) != 32 || len(serverPublic) != 65 {
		return nil, errors.New("lyra: invalid Finished inputs")
	}
	if len(encrypted) < 28 {
		return nil, errors.New("lyra: truncated server Finished")
	}
	sessionKey, err := deriveSessionKey(shared, clientRandom, serverRandom)
	if err != nil {
		return nil, err
	}
	plaintext, err := aesGCMOpen(sessionKey, encrypted)
	if err != nil {
		return nil, errors.New("lyra: server Finished authentication failed")
	}
	expected := append(append([]byte{}, shared...), serverPublic...)
	if subtle.ConstantTimeCompare(plaintext, expected) != 1 {
		return nil, errors.New("lyra: server Finished key confirmation mismatch")
	}
	return sessionKey, nil
}

func deriveSessionKey(shared, clientRandom, serverRandom []byte) ([]byte, error) {
	if len(shared) != 32 || len(clientRandom) != 32 || len(serverRandom) != 32 {
		return nil, errors.New("lyra: invalid session key material")
	}
	context := append(append([]byte{}, clientRandom...), serverRandom...)
	key, err := hkdf.Key(sha256.New, shared, hkdfSalt, string(context), 32)
	if err != nil {
		return nil, fmt.Errorf("lyra: session key derivation failed: %w", err)
	}
	return key, nil
}

// --- certificate verification ------------------------------------------

var commonNameOID = asn1.ObjectIdentifier{2, 5, 4, 3}

func verifyCertificate(cert, anchor *x509.Certificate, now time.Time) error {
	if cert == nil || anchor == nil {
		return errors.New("lyra: missing peer certificate")
	}
	if subtle.ConstantTimeCompare(cert.RawIssuer, anchor.RawSubject) != 1 {
		return errors.New("lyra: peer certificate issuer mismatch")
	}
	if cert.SignatureAlgorithm != x509.ECDSAWithSHA256 {
		return errors.New("lyra: unsupported peer certificate signature algorithm")
	}
	if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return errors.New("lyra: peer certificate is outside its validity period")
	}
	if now.Before(anchor.NotBefore) || now.After(anchor.NotAfter) {
		return errors.New("lyra: account certificate is outside its validity period")
	}
	anchorKey, err := ecdsaCertificateKey(anchor)
	if err != nil {
		return errors.New("lyra: account certificate key is invalid")
	}
	digest := sha256.Sum256(cert.RawTBSCertificate)
	if !ecdsa.VerifyASN1(anchorKey, digest[:], cert.Signature) {
		return errors.New("lyra: peer certificate signature verification failed")
	}
	return nil
}

// verifyCertificateIdentity checks the Lyra CN:
//
//	lyra.<base64url(sha256(did_raw || userId))>.<did_base64url>.<device_type>
func verifyCertificateIdentity(cert *x509.Certificate, uid string, peerType uint64) error {
	if cert == nil {
		return errors.New("lyra: missing peer certificate")
	}
	count := 0
	commonName := ""
	for _, attribute := range cert.Subject.Names {
		if !attribute.Type.Equal(commonNameOID) {
			continue
		}
		count++
		if value, ok := attribute.Value.(string); ok {
			commonName = value
		}
	}
	if count != 1 {
		return errors.New("lyra: peer certificate common name is ambiguous")
	}
	parts := strings.Split(commonName, ".")
	if len(parts) != 4 || parts[0] != "lyra" || parts[3] != strconv.FormatUint(peerType, 10) {
		return errors.New("lyra: peer certificate device type mismatch")
	}
	did, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(did) < 4 || len(did) > 128 {
		return errors.New("lyra: invalid certificate device identity")
	}
	hash := sha256.Sum256([]byte(parts[2] + uid))
	expected := base64.RawURLEncoding.EncodeToString(hash[:])
	if subtle.ConstantTimeCompare([]byte(parts[1]), []byte(expected)) != 1 {
		return errors.New("lyra: peer certificate belongs to a different account")
	}
	return nil
}

func verifyPeerCredential(credential []byte, anchor *x509.Certificate, uid string, peerType uint64, serverPublic, clientPublic []byte, now time.Time) (*x509.Certificate, error) {
	certDER, ok := bytesField(credential, 1)
	if !ok {
		return nil, errors.New("lyra: peer credential has no certificate")
	}
	signature, ok := bytesField(credential, 2)
	if !ok {
		return nil, errors.New("lyra: peer credential has no signature")
	}
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, errors.New("lyra: peer certificate is not valid DER")
	}
	if err := verifyCertificate(cert, anchor, now); err != nil {
		return nil, err
	}
	if err := verifyCertificateIdentity(cert, uid, peerType); err != nil {
		return nil, err
	}
	public, err := ecdsaCertificateKey(cert)
	if err != nil {
		return nil, err
	}
	signed := append(append([]byte{}, serverPublic...), clientPublic...)
	digest := sha256.Sum256(signed)
	if !ecdsa.VerifyASN1(public, digest[:], signature) {
		return nil, errors.New("lyra: peer ephemeral-key signature verification failed")
	}
	return cert, nil
}

// --- AES-GCM helpers ----------------------------------------------------

func aesGCMSeal(key, plaintext []byte) ([]byte, error) {
	if len(key) != 32 {
		return nil, errors.New("lyra: invalid AES-256 key")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce, err := randomBytes(gcm.NonceSize())
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(nonce)+len(plaintext)+gcm.Overhead())
	out = append(out, nonce...)
	out = gcm.Seal(out, nonce, plaintext, nil)
	return out, nil
}

func aesGCMOpen(key, encrypted []byte) ([]byte, error) {
	if len(key) != 32 {
		return nil, errors.New("lyra: invalid AES-256 key")
	}
	if len(encrypted) < 12+16 {
		return nil, errors.New("lyra: truncated AES-GCM payload")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	plaintext, err := gcm.Open(nil, encrypted[:gcm.NonceSize()], encrypted[gcm.NonceSize():], nil)
	if err != nil {
		return nil, errors.New("lyra: AES-GCM authentication failed")
	}
	return plaintext, nil
}

// --- message handling ---------------------------------------------------

type handshakeEvent struct {
	connected         bool
	text              string
	gotText           bool
	unsupported       bool
	unsupportedDetail string
	fetch             *clipboardAdvertisement
	inboundFile       *inboundFileRequest
	inboundFileIssue  string
}

func applyClipboardDelivery(event *handshakeEvent, delivery clipboardDelivery) {
	if delivery.gotText {
		event.text = delivery.text
		event.gotText = true
		return
	}
	if delivery.fetch != nil {
		event.fetch = delivery.fetch
		return
	}
	if delivery.unsupported {
		event.unsupported = true
		event.unsupportedDetail = delivery.detail
	}
}

// handle consumes one reassembled frame and returns frames that must be sent
// in response. Text is only reported after authentication.
func (h *handshake) handle(kind byte, body []byte) (out [][]byte, event handshakeEvent, err error) {
	// Peer device info may arrive on its own 0x09 frame; parse the same path
	// from every reply as the Rust client does.
	if peerType, ok := peerDeviceType(body); ok {
		h.peerType = peerType
		h.havePeerInfo = true
	}
	switch kind {
	case 0x11:
		if err := h.handleLogical(body, &out, &event); err != nil {
			return nil, event, err
		}
	case 0x21, 0x29:
		if len(h.sessionKey) == 32 {
			var delivery clipboardDelivery
			var err error
			if kind == 0x21 {
				delivery, err = h.handleNetworkingDataFrame(body)
			} else {
				delivery, err = h.handleNetworking(body)
			}
			if err != nil {
				return nil, event, err
			}
			applyClipboardDelivery(&event, delivery)
		}
	}
	// The phone probes liveness with a 0x11 heartbeat; acknowledge it with a
	// 0x09 physical message, mirroring the Rust client.
	if heartbeat, ok := nestedField(body, 2, 2, 6); ok {
		physical := appendIntegerField(nil, 2, 5)
		physical = appendBytesField(physical, 7, heartbeat)
		frame, frameErr := encodeFrame(0x09, appendBytesField(nil, 2, appendBytesField(nil, 2, physical)))
		if frameErr != nil {
			return nil, event, frameErr
		}
		out = append(out, frame)
	}
	return out, event, nil
}

func (h *handshake) handleLogical(body []byte, out *[][]byte, event *handshakeEvent) error {
	physical, ok := bytesField(body, 2)
	if !ok {
		return nil
	}
	logical, ok := bytesField(physical, 1)
	if !ok {
		return nil
	}

	// The phone opens a server-side universalClipboard file channel with a
	// plaintext LogicalSync whose encrypted credential proves its identity.
	if len(h.sessionKey) == 32 && !hasIntegerField(logical, 4, 1) {
		req, issue := h.parseInboundFileSync(logical)
		if issue != "" {
			event.inboundFileIssue = issue
		}
		if req != nil {
			event.inboundFile = req
			return nil
		}
	}

	// Server notify carries the ephemeral key, account certificate and the
	// signature over both ephemeral public keys.
	if notify, ok := nestedField(logical, 5, 7, 2, 6, 3); ok && !h.finishedSent {
		if !h.havePeerInfo {
			return errors.New("lyra: peer device info missing")
		}
		finished, err := h.clientFinished(logical, notify)
		if err != nil {
			return err
		}
		h.serverNotify = append([]byte(nil), body...)
		*out = append(*out, finished)
		return nil
	}

	// Server Finished confirms the derived session key.
	if encrypted, ok := nestedField(logical, 5, 7, 2, 6, 5, 1); ok && !h.authenticated {
		if h.serverNotify == nil {
			return errors.New("lyra: unexpected server Finished")
		}
		sessionKey, err := verifyFinished(h.shared, h.clientRandom, h.serverRandom, h.serverPublic, encrypted)
		if err != nil {
			return err
		}
		h.sessionKey = sessionKey
		h.authenticated = true

		inner := connectionRequest()
		packet, err := logicalPacketFrom(logical, sessionKey, inner)
		if err != nil {
			return err
		}
		*out = append(*out, packet)
		return nil
	}

	if len(h.sessionKey) == 32 && !h.networkReady && hasIntegerField(logical, 4, 1) {
		encrypted, ok := bytesField(logical, 5)
		if !ok {
			return errors.New("lyra: missing encrypted logical payload")
		}
		plaintext, err := aesGCMOpen(h.sessionKey, encrypted)
		if err != nil {
			return err
		}
		switch value, _ := integerField(plaintext, 1); value {
		case 2:
			response, ok := bytesField(plaintext, 3)
			if !ok {
				return errors.New("lyra: missing logical connection response")
			}
			code, _ := integerField(response, 1)
			if code != 0 {
				return fmt.Errorf("lyra: phone rejected logical connection (code %d)", code)
			}
			ack := appendIntegerField(nil, 1, 3)
			ack = appendBytesField(ack, 4, nil)
			packet, err := logicalPacketFrom(logical, h.sessionKey, ack)
			if err != nil {
				return err
			}
			*out = append(*out, packet)
			probe, err := h.networkingProbe()
			if err != nil {
				return err
			}
			*out = append(*out, probe)
			h.networkReady = true
			event.connected = true
		case 1:
			// The phone opens a file-transfer logical channel. This client
			// only advertises universalClipboard, so it is safe to ignore.
		}
	}
	return nil
}

func connectionRequest() []byte {
	request := appendBytesField(nil, 2, []byte("00150323"))
	request = appendIntegerField(request, 4, 16)
	request = appendIntegerField(request, 5, 10000)
	request = appendIntegerField(request, 6, 256)
	request = appendIntegerField(request, 7, 1)
	inner := appendIntegerField(nil, 1, 1)
	return appendBytesField(inner, 2, request)
}

func logicalPacketFrom(logical []byte, key, inner []byte) ([]byte, error) {
	source, err := requireInteger(logical, 2)
	if err != nil {
		return nil, err
	}
	destination, err := requireInteger(logical, 1)
	if err != nil {
		return nil, err
	}
	nonce, err := requireInteger(logical, 3)
	if err != nil {
		return nil, err
	}
	return logicalPacket(source, destination, nonce, key, inner)
}

func logicalPacket(source, destination, nonce uint64, key, inner []byte) ([]byte, error) {
	encrypted, err := aesGCMSeal(key, inner)
	if err != nil {
		return nil, err
	}
	logical := appendIntegerField(nil, 1, source)
	logical = appendIntegerField(logical, 2, destination)
	logical = appendIntegerField(logical, 3, nonce)
	logical = appendIntegerField(logical, 4, 1)
	logical = appendBytesField(logical, 5, encrypted)
	return encodeFrame(0x11, appendBytesField(nil, 2, appendBytesField(nil, 1, logical)))
}

func (h *handshake) handleNetworking(body []byte) (clipboardDelivery, error) {
	if len(body) < 2 {
		return clipboardDelivery{}, errors.New("lyra: truncated networking payload")
	}
	if body[0] != 1 {
		// Destination 2 belongs to the file channel; ignore it.
		return clipboardDelivery{}, nil
	}
	var plaintext []byte
	switch body[1] {
	case 1:
		if len(body) < 2+28 {
			return clipboardDelivery{}, errors.New("lyra: truncated encrypted networking payload")
		}
		decrypted, err := aesGCMOpen(h.sessionKey, body[2:])
		if err != nil {
			return clipboardDelivery{}, err
		}
		plaintext = decrypted
	case 0:
		// HyperOS may deliver clipboard text as a plaintext local message.
		// The UDP socket is connected to the authenticated peer, and only
		// well-formed clipboard topics are accepted below.
		plaintext = body[2:]
	default:
		return clipboardDelivery{}, fmt.Errorf("lyra: unexpected networking encryption mode %d", body[1])
	}
	return decodeClipboardDelivery(plaintext), nil
}

// handleNetworkingDataFrame handles a mesh-4 Networking data frame (0x21):
//
//	body = slot u8 | encrypted NetworkingPayload
//
// Only the main logical slot (1) is accepted.
func (h *handshake) handleNetworkingDataFrame(body []byte) (clipboardDelivery, error) {
	if len(body) < 2 || body[0] != 1 {
		return clipboardDelivery{}, nil
	}
	plaintext, err := aesGCMOpen(h.sessionKey, body[1:])
	if err != nil {
		return clipboardDelivery{}, err
	}
	return decodeClipboardDelivery(plaintext), nil
}

func peerDeviceType(body []byte) (uint64, bool) {
	physical, ok := nestedField(body, 2, 2)
	if !ok || !containsIntegerField(physical, 2, 2) {
		return 0, false
	}
	info, ok := nestedField(physical, 4, 2)
	if !ok {
		return 0, false
	}
	peerType, ok := integerField(info, 5)
	if !ok || peerType == 0 {
		return 0, false
	}
	return peerType, true
}

// --- networking probe ---------------------------------------------------

func validIdentifier(value string) bool {
	if len(value) == 0 || len(value) > 256 {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' {
			continue
		}
		if c == '.' || c == '_' || c == '-' {
			continue
		}
		return false
	}
	return true
}

func encodeService(name, pkg string, data []byte) ([]byte, error) {
	if !validIdentifier(name) || !validIdentifier(pkg) || len(data) > 1024 {
		return nil, errors.New("lyra: invalid service advertisement")
	}
	out := appendBytesField(nil, 1, []byte(name))
	out = appendBytesField(out, 2, []byte(pkg))
	if len(data) > 0 {
		out = appendBytesField(out, 3, data)
	}
	return out, nil
}

// networkingProbe builds the encrypted 0x29 payload that advertises the
// local device and its universalClipboard and native Mi Share services.
func (h *handshake) networkingProbe() ([]byte, error) {
	if len(h.sessionKey) != 32 {
		return nil, errors.New("lyra: networking probe before authentication")
	}
	didHex := strings.ToUpper(hex.EncodeToString(h.creds.did))
	accountHash := sha256.Sum256([]byte(h.creds.uid))
	accountHex := strings.ToUpper(hex.EncodeToString(accountHash[:]))

	deviceName := localDeviceName()
	device := appendBytesField(nil, 1, []byte(deviceName))
	device = appendBytesField(device, 37, []byte(deviceName))
	device = appendIntegerField(device, 2, deviceKindComputer)
	device = appendBytesField(device, 3, []byte(didHex))
	device = appendBytesField(device, 4, []byte(accountHex))
	device = appendIntegerField(device, 16, 2)
	device = appendIntegerField(device, 18, 131072)
	device = appendIntegerField(device, 21, 128)
	device = appendBytesField(device, 23, []byte(didHex))
	device = appendIntegerField(device, 10, 5)
	device = appendBytesField(device, 20, []byte(deviceName))

	for _, advertised := range localServices() {
		service, err := encodeService(advertised.name, advertised.pkg, advertised.data)
		if err != nil {
			return nil, err
		}
		device = appendBytesField(device, 14, service)
	}

	challenge, err := randomBytes(32)
	if err != nil {
		return nil, err
	}
	challengeDigest := sha256.Sum256(challenge)
	signature, err := ecdsa.SignASN1(rand.Reader, h.creds.deviceKey, challengeDigest[:])
	if err != nil {
		return nil, fmt.Errorf("lyra: networking credential signature failed: %w", err)
	}
	certCredential := appendBytesField(nil, 1, challenge)
	certCredential = appendBytesField(certCredential, 2, h.creds.deviceCert.Raw)
	certCredential = appendBytesField(certCredential, 3, signature)
	credential := appendIntegerField(nil, 1, 3)
	credential = appendBytesField(credential, 4, certCredential)
	group := appendIntegerField(nil, 1, 1)
	group = appendBytesField(group, 3, credential)
	device = appendBytesField(device, 15, group)

	sync := appendIntegerField(nil, 1, 1)
	sync = appendBytesField(sync, 2, device)
	networking := appendIntegerField(nil, 1, 1)
	networking = appendIntegerField(networking, 3, 1)
	networking = appendBytesField(networking, 5, sync)

	plaintext := append([]byte{0}, networking...)
	return encryptedPayload(h.sessionKey, plaintext)
}

// encryptedPayload wraps a networking plaintext as a 0x29 frame:
// body = destination 1, mode 1, iv(12) || AES-GCM(key, plaintext).
func encryptedPayload(key, plaintext []byte) ([]byte, error) {
	encrypted, err := aesGCMSeal(key, plaintext)
	if err != nil {
		return nil, err
	}
	body := []byte{1, 1}
	body = append(body, encrypted...)
	return encodeFrame(0x29, body)
}

// textFrame builds the encrypted 0x29 frame for a clipboard text item.
func textFrame(key []byte, text string, sequence uint8) ([]byte, error) {
	payload, err := textPayload(text, sequence)
	if err != nil {
		return nil, err
	}
	return encryptedPayload(key, payload)
}
