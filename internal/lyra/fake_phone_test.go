package lyra

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakePhoneMode int

const (
	fakePhoneRich fakePhoneMode = iota
	fakePhoneInline
	fakePhoneFile
	fakePhoneSupersede
	fakePhoneRetry
	fakePhoneServeFiles
	fakePhoneNoClipboard
)

type fakeMainDatagram struct {
	data []byte
	addr *net.UDPAddr
}

type fakeMediaDatagram struct {
	data []byte
	addr *net.UDPAddr
}

type fakePhone struct {
	t           *testing.T
	mode        fakePhoneMode
	conn        *net.UDPConn
	port        int
	clientCreds *credentials
	accountCert *x509.Certificate
	phoneCert   *x509.Certificate
	phoneKey    *ecdsa.PrivateKey

	mainIn    chan fakeMainDatagram
	mediaIn   chan fakeMediaDatagram
	fileUDPIn chan []byte
	file      *fakeFilePhoneState
	errCh     chan error
	done      chan struct{}

	clientAddr *net.UDPAddr
	tr         *transport

	clientPublic       []byte
	clientRandom       []byte
	shared             []byte
	sessionKey         []byte
	serverRandom       []byte
	serverPublic       []byte
	connectionNonce    uint32
	serverNotifySent   bool
	serverFinishedSent bool
	mainServiceSent    bool
	metadataSent       bool

	// Clipboard logical channel state.
	newLogicalCount           int
	clientLocal               uint8
	phoneLocal                uint8
	channelFull               uint32
	channelClientPub          []byte
	channelClientNonce        []byte
	channelEphemeral          *ecdh.PrivateKey
	channelServerPub          []byte
	channelServerNonce        []byte
	channelShared             []byte
	channelKey                []byte
	channelServerNotifySent   bool
	channelServerFinishedSent bool
	channelServiceSent        bool

	sdkRequestID     uint64
	peerPortRequests int
	mediaSdkID       uint32
	transKey         []byte
	mediaSock        *net.UDPConn
	mediaKCP         *kcpLink
	mediaClientAddr  *net.UDPAddr
	mediaAssociated  bool
	mediaRequests    []clipboardTextRequest
	mediaResponses   []clipboardTextResponse
	syncFulls        []uint32
	targetText       string

	// Native share tests: intercept frames and queue phone-originated frames
	// on the run goroutine (transport is not safe for concurrent use).
	hook      func(kind byte, body []byte) (bool, error)
	outMain   chan []byte
	mainReady chan struct{}
}

func makeSharedAccount(t *testing.T) (*credentials, *x509.Certificate, *x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	accountCert, accountKey := newTestCA(t)
	now := time.Now()
	clientKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("client key: %v", err)
	}
	did := base64.RawURLEncoding.EncodeToString(testDID)
	clientCN := testCommonName(t, did, testUID, deviceKindComputer)
	clientCert := newTestLeaf(t, accountCert, accountKey, pkix.Name{CommonName: clientCN}, clientKey, now.Add(-time.Hour), now.Add(time.Hour))
	clientRaw := make([]byte, 32)
	clientKey.D.FillBytes(clientRaw)
	clientCreds, err := parseCredentials(&Credentials{
		UserID:      testUID,
		DID:         did,
		PrivateKey:  base64.StdEncoding.EncodeToString(clientRaw),
		AccountCert: pemCertificate(accountCert),
		DeviceCert:  pemCertificate(clientCert),
	})
	if err != nil {
		t.Fatalf("parse client credentials: %v", err)
	}
	phoneKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("phone key: %v", err)
	}
	phoneDID := base64.RawURLEncoding.EncodeToString([]byte{0xca, 0xfe, 0xba, 0xbe})
	phoneCN := testCommonName(t, phoneDID, testUID, peerKindPhone)
	phoneCert := newTestLeaf(t, accountCert, accountKey, pkix.Name{CommonName: phoneCN}, phoneKey, now.Add(-time.Hour), now.Add(time.Hour))
	return clientCreds, accountCert, phoneCert, phoneKey
}

func newFakePhone(t *testing.T, mode fakePhoneMode) *fakePhone {
	t.Helper()
	clientCreds, accountCert, phoneCert, phoneKey := makeSharedAccount(t)
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("fake phone listen: %v", err)
	}
	phone := &fakePhone{
		t:           t,
		mode:        mode,
		conn:        conn,
		port:        conn.LocalAddr().(*net.UDPAddr).Port,
		clientCreds: clientCreds,
		accountCert: accountCert,
		phoneCert:   phoneCert,
		phoneKey:    phoneKey,
		mainIn:      make(chan fakeMainDatagram, 64),
		mediaIn:     make(chan fakeMediaDatagram, 64),
		fileUDPIn:   make(chan []byte, 64),
		errCh:       make(chan error, 4),
		done:        make(chan struct{}),
		outMain:     make(chan []byte, 128),
		mainReady:   make(chan struct{}, 1),
		phoneLocal:  0x92,
		mediaSdkID:  0x22334455,
		targetText:  "小米笔记富文本纯文本内容",
	}
	if mode == fakePhoneServeFiles {
		phone.file = newFakeFilePhoneState(phone)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return phone
}

func (f *fakePhone) fail(err error) {
	if err == nil {
		return
	}
	select {
	case f.errCh <- err:
	default:
	}
}

func (f *fakePhone) start(ctx context.Context) {
	go f.readMain(ctx)
	go f.run(ctx)
}

func (f *fakePhone) readMain(ctx context.Context) {
	buffer := make([]byte, 65535)
	for {
		n, addr, err := f.conn.ReadFromUDP(buffer)
		if err != nil {
			return
		}
		data := make([]byte, n)
		copy(data, buffer[:n])
		select {
		case f.mainIn <- fakeMainDatagram{data: data, addr: addr}:
		case <-ctx.Done():
			return
		}
	}
}

func (f *fakePhone) ensureTransport(addr *net.UDPAddr) *transport {
	if f.tr == nil {
		f.clientAddr = addr
		f.tr = newTransportWriter(func(packet []byte) error {
			if f.clientAddr == nil {
				return errors.New("fake phone has no client address")
			}
			_, err := f.conn.WriteToUDP(packet, f.clientAddr)
			return err
		})
	} else {
		f.clientAddr = addr
	}
	return f.tr
}

func (f *fakePhone) sendMain(frame []byte) error {
	if f.tr == nil {
		return errors.New("fake phone transport not ready")
	}
	return f.tr.send(frame)
}

func (f *fakePhone) sendMetadata(payload []byte) error {
	frame, err := encryptedPayload(f.sessionKey, payload)
	if err != nil {
		return err
	}
	return f.sendMain(frame)
}

func (f *fakePhone) run(ctx context.Context) {
	defer close(f.done)
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			if f.mediaSock != nil {
				_ = f.mediaSock.Close()
			}
			if f.file != nil {
				f.file.close()
			}
			return
		case datagram := <-f.mainIn:
			tr := f.ensureTransport(datagram.addr)
			if err := tr.ingest(datagram.data); err != nil {
				f.fail(fmt.Errorf("main ingest: %w", err))
				return
			}
			for len(tr.ready) > 0 {
				message := tr.ready[0]
				tr.ready = tr.ready[1:]
				if err := f.handleMainMessage(message); err != nil {
					f.fail(err)
					return
				}
			}
		case frame := <-f.outMain:
			if err := f.sendMain(frame); err != nil {
				f.fail(err)
				return
			}
		case datagram := <-f.mediaIn:
			if err := f.handleMediaDatagram(datagram); err != nil {
				f.fail(err)
				return
			}
		case data := <-f.fileUDPIn:
			if f.file != nil {
				if err := f.handleFileUDP(data); err != nil {
					f.fail(err)
					return
				}
			}
		case <-ticker.C:
			if f.file != nil {
				if err := f.pumpFileKCP(true); err != nil {
					f.fail(err)
					return
				}
				if err := f.file.step(); err != nil {
					f.fail(err)
					return
				}
			}
			if f.tr != nil {
				if err := f.tr.flush(); err != nil {
					f.fail(err)
					return
				}
			}
			if f.mediaKCP != nil {
				if err := f.pumpMedia(true); err != nil {
					f.fail(err)
					return
				}
			}
		}
	}
}

func (f *fakePhone) queueMain(frame []byte) error {
	select {
	case f.outMain <- frame:
		return nil
	default:
		return errors.New("fake phone main queue full")
	}
}

func (f *fakePhone) handleMainMessage(message []byte) error {
	kind, body, err := decodeFrame(message)
	if err != nil {
		return fmt.Errorf("fake phone decode frame: %w", err)
	}
	if f.hook != nil {
		handled, hookErr := f.hook(kind, append([]byte(nil), body...))
		if hookErr != nil {
			return hookErr
		}
		if handled {
			return nil
		}
	}
	switch kind {
	case 0x09:
		return f.handlePhysical(body)
	case 0x11:
		return f.handleLogical(body)
	case 0x29:
		return f.handleMainData(body)
	default:
		return nil
	}
}

func (f *fakePhone) handlePhysical(body []byte) error {
	physical, ok := nestedField(body, 2, 2)
	if !ok {
		return errors.New("fake phone: missing physical envelope")
	}
	nonce, _ := integerField(physical, 1)
	request, ok := bytesField(physical, 3)
	if !ok {
		return nil // heartbeat ack etc
	}
	auth, ok := bytesField(request, 4)
	if !ok {
		return errors.New("fake phone: missing auth block")
	}
	suites, ok := nestedField(auth, 2, 1, 5, 6, 8, 7, 2, 6, 2, 1)
	if !ok {
		return errors.New("fake phone: missing client suite")
	}
	clientRandom, ok := bytesField(suites, 2)
	if !ok {
		return errors.New("fake phone: missing client random")
	}
	key, ok := nestedField(suites, 5)
	if !ok {
		return errors.New("fake phone: missing client key")
	}
	clientPublic, ok := bytesField(key, 2)
	if !ok || len(clientPublic) != 65 {
		return errors.New("fake phone: invalid client ephemeral key")
	}
	f.connectionNonce = uint32(nonce)
	f.clientRandom = append([]byte(nil), clientRandom...)
	f.clientPublic = append([]byte(nil), clientPublic...)
	f.connectionNonce = uint32(nonce)
	return f.respondPhysicalAndNotify()
}

func (f *fakePhone) respondPhysicalAndNotify() error {
	// 0x09 sync reply carrying the phone device type.
	info := appendIntegerField(nil, 5, peerKindPhone)
	info = appendBytesField(info, 1, []byte("FAKEPHONE"))
	physical := appendIntegerField(nil, 2, 2)
	physical = appendBytesField(physical, 4, appendBytesField(nil, 2, info))
	replyBody := appendBytesField(nil, 2, appendBytesField(nil, 2, physical))
	reply, err := encodeFrame(0x09, replyBody)
	if err != nil {
		return err
	}
	if err := f.sendMain(reply); err != nil {
		return err
	}

	ephemeral, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	serverRandom, err := randomBytes(32)
	if err != nil {
		return err
	}
	shared, err := ephemeral.ECDH(mustPublicKey(f.clientPublic))
	if err != nil {
		return err
	}
	serverPublic := ephemeral.PublicKey().Bytes()
	sessionKey, err := deriveSessionKey(shared, f.clientRandom, serverRandom)
	if err != nil {
		return err
	}
	credential, err := f.buildPhoneCredential(serverPublic, f.clientPublic)
	if err != nil {
		return err
	}
	encryptedCredential, err := aesGCMSeal(shared, credential)
	if err != nil {
		return err
	}
	suite := encryptionSuite{
		id:         1,
		nonce:      serverRandom,
		capability: pairCapability,
		cipher:     pairCipher,
		pointKind:  1,
		point:      serverPublic,
	}
	authEnvelope := encodePairServerNotify(suite, encryptedCredential)
	inner := wrapLogicalInner(logicalKindAuth, 7, encodeAuthExchange(authEnvelope))
	frame, err := encodeLogicalFrame(logicalEnvelope{
		local:  2,
		remote: 1,
		full:   f.connectionNonce,
		body:   inner,
	})
	if err != nil {
		return err
	}
	if err := f.sendMain(frame); err != nil {
		return err
	}
	f.serverRandom = serverRandom
	f.serverPublic = serverPublic
	f.shared = shared
	f.sessionKey = sessionKey
	f.serverNotifySent = true
	return nil
}

func mustPublicKey(data []byte) *ecdh.PublicKey {
	public, err := ecdh.P256().NewPublicKey(data)
	if err != nil {
		panic(err)
	}
	return public
}

func (f *fakePhone) buildPhoneCredential(ownPublic, peerPublic []byte) ([]byte, error) {
	signed := make([]byte, 0, len(ownPublic)+len(peerPublic))
	signed = append(signed, ownPublic...)
	signed = append(signed, peerPublic...)
	digest := sha256.Sum256(signed)
	signature, err := ecdsa.SignASN1(rand.Reader, f.phoneKey, digest[:])
	if err != nil {
		return nil, err
	}
	credential := appendBytesField(nil, 1, f.phoneCert.Raw)
	credential = appendBytesField(credential, 2, signature)
	return credential, nil
}

func (f *fakePhone) handleLogical(body []byte) error {
	env, err := decodeLogicalEnvelope(body)
	if err != nil {
		return err
	}
	if f.mode == fakePhoneServeFiles && env.full != f.connectionNonce {
		f.newLogicalCount++
		return f.handleFileLogical(env)
	}
	if f.channelFull != 0 && env.full == f.channelFull {
		f.newLogicalCount++
		return f.handleClipboardLogical(env)
	}
	if env.full == f.connectionNonce {
		return f.handleMainLogical(env)
	}
	f.newLogicalCount++
	return f.handleClipboardLogical(env)
}

func (f *fakePhone) handleMainLogical(env logicalEnvelope) error {
	clear := env.body
	var err error
	if env.encrypted {
		if len(f.sessionKey) != 32 {
			return errors.New("fake phone: main frame before session key")
		}
		clear, err = aesGCMOpen(f.sessionKey, env.body)
		if err != nil {
			return fmt.Errorf("fake phone main decrypt: %w", err)
		}
	}
	kind, _ := integerField(clear, 1)
	switch kind {
	case logicalKindAuth:
		if !f.serverFinishedSent {
			confirmation := append(append([]byte(nil), f.shared...), f.serverPublic...)
			encryptedProof, err := aesGCMSeal(f.sessionKey, confirmation)
			if err != nil {
				return err
			}
			authEnvelope := encodePairServerFinished(encryptedProof)
			inner := wrapLogicalInner(logicalKindAuth, 7, encodeAuthExchange(authEnvelope))
			frame, err := encodeLogicalFrame(logicalEnvelope{
				local:  2,
				remote: 1,
				full:   f.connectionNonce,
				body:   inner,
			})
			if err != nil {
				return err
			}
			if err := f.sendMain(frame); err != nil {
				return err
			}
			f.serverFinishedSent = true
		}
	case logicalKindServiceRequest:
		requestBytes, ok := bytesField(clear, 2)
		if !ok {
			return errors.New("fake phone: service request missing body")
		}
		if _, err := decodeServiceRequest(requestBytes); err != nil {
			return err
		}
		responseInner := wrapLogicalInner(logicalKindServiceResponse, 3, encodeServiceResponse(0, nil, 1))
		encrypted, err := aesGCMSeal(f.sessionKey, responseInner)
		if err != nil {
			return err
		}
		frame, err := encodeLogicalFrame(logicalEnvelope{
			local:     2,
			remote:    1,
			full:      f.connectionNonce,
			encrypted: true,
			body:      encrypted,
		})
		if err != nil {
			return err
		}
		if err := f.sendMain(frame); err != nil {
			return err
		}
		f.mainServiceSent = true
		select {
		case f.mainReady <- struct{}{}:
		default:
		}
		if !f.metadataSent && f.mode != fakePhoneServeFiles && f.mode != fakePhoneNoClipboard {
			f.metadataSent = true
			payload, err := f.metadataPayload()
			if err != nil {
				return err
			}
			if payload != nil {
				if err := f.sendMetadata(payload); err != nil {
					return err
				}
			}
		}
	case logicalKindAck:
		// main logical acknowledgement; nothing to do
	}
	return nil
}

func (f *fakePhone) metadataPayload() ([]byte, error) {
	switch f.mode {
	case fakePhoneNoClipboard:
		return nil, nil
	case fakePhoneInline:
		return textPayload("手机内联文本", 9)
	case fakePhoneFile:
		// mime 238 image/universal-bmp, no extension
		packet := []byte{0x00, 0x02, 0x2a, 0x02, 238, 0x00}
		return networkingPayloadForPacket(packet), nil
	default:
		// captured rich text packet: 00 02 2a 02 ef 00
		packet := []byte{0x00, 0x02, 0x2a, 0x02, 0xef, 0x00}
		return networkingPayloadForPacket(packet), nil
	}
}

func (f *fakePhone) handleClipboardLogical(env logicalEnvelope) error {
	if !env.encrypted {
		if kind, _ := integerField(env.body, 1); kind == logicalKindClose {
			return nil
		}
	}
	if env.full != f.channelFull {
		f.channelFull = env.full
		f.clientLocal = env.local
		f.channelKey = nil
		f.channelShared = nil
		f.channelServerNotifySent = false
		f.channelServerFinishedSent = false
		f.channelServiceSent = false
	} else if env.local != 0 {
		f.clientLocal = env.local
	}
	clear := env.body
	if env.encrypted {
		if len(f.channelKey) != 32 {
			return errors.New("fake phone: encrypted channel frame before key")
		}
		decrypted, err := aesGCMOpen(f.channelKey, env.body)
		if err != nil {
			return fmt.Errorf("fake phone channel decrypt: %w", err)
		}
		clear = decrypted
	}
	kind, _ := integerField(clear, 1)
	switch kind {
	case logicalKindSync:
		f.syncFulls = append(f.syncFulls, env.full)
		if f.mode == fakePhoneSupersede && len(f.syncFulls) == 1 {
			// Drop the first fetch's sync and supersede it with a newer sequence.
			second := []byte{0x00, 0x02, 0x2c, 0x04, 0xef, 0x00}
			return f.sendMetadata(networkingPayloadForPacket(second))
		}
		sync := encodeLogicalSync(clipboardTimeoutMS, clipboardTrustPair, clipboardServicePhone, nil)
		inner := wrapLogicalInner(logicalKindSync, 6, sync)
		frame, err := encodeLogicalFrame(logicalEnvelope{
			local:  f.phoneLocal,
			remote: f.clientLocal,
			full:   f.channelFull,
			body:   inner,
		})
		if err != nil {
			return err
		}
		return f.sendMain(frame)
	case logicalKindAuth:
		exchange, ok := bytesField(clear, 7)
		if !ok {
			return errors.New("fake phone: auth exchange missing")
		}
		payload, err := decodeAuthExchange(exchange)
		if err != nil {
			return err
		}
		authEnvelope, err := decodeAuthEnvelope(payload)
		if err != nil {
			return err
		}
		switch authEnvelope.pairKind {
		case authPairClientNotify:
			return f.handleChannelClientNotify(authEnvelope)
		case authPairClientFinished:
			return f.handleChannelClientFinished(authEnvelope)
		}
	case logicalKindServiceRequest:
		if !f.channelServiceSent {
			requestBytes, _ := bytesField(clear, 2)
			fields, err := decodeServiceRequest(requestBytes)
			if err != nil {
				return err
			}
			if fields.service != clipboardServicePhone || fields.trust != clipboardTrustPair {
				return fmt.Errorf("fake phone: unexpected clipboard service request %+v", fields)
			}
			responseInner := wrapLogicalInner(logicalKindServiceResponse, 3, encodeServiceResponse(0, nil, 1))
			encrypted, err := aesGCMSeal(f.channelKey, responseInner)
			if err != nil {
				return err
			}
			frame, err := encodeLogicalFrame(logicalEnvelope{
				local:     f.phoneLocal,
				remote:    f.clientLocal,
				full:      f.channelFull,
				encrypted: true,
				body:      encrypted,
			})
			if err != nil {
				return err
			}
			if err := f.sendMain(frame); err != nil {
				return err
			}
			f.channelServiceSent = true
		}
	case logicalKindAck:
		if !f.channelServiceSent {
			return errors.New("fake phone: ack before channel service")
		}
	case logicalKindClose:
		return nil
	}
	return nil
}

func (f *fakePhone) handleChannelClientNotify(authEnvelope authEnvelope) error {
	if err := validateSuite(authEnvelope.suite); err != nil {
		return err
	}
	ephemeral, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	nonce, err := randomBytes(32)
	if err != nil {
		return err
	}
	shared, err := ephemeral.ECDH(mustPublicKey(authEnvelope.suite.point))
	if err != nil {
		return err
	}
	serverPublic := ephemeral.PublicKey().Bytes()
	channelKey, err := deriveChannelKey(shared, authEnvelope.suite.nonce, nonce)
	if err != nil {
		return err
	}
	credential, err := f.buildPhoneCredential(serverPublic, authEnvelope.suite.point)
	if err != nil {
		return err
	}
	encryptedCredential, err := aesGCMSeal(shared, credential)
	if err != nil {
		return err
	}
	suite := encryptionSuite{
		id:         1,
		nonce:      nonce,
		capability: pairCapability,
		cipher:     pairCipher,
		pointKind:  1,
		point:      serverPublic,
	}
	authReply := encodePairServerNotify(suite, encryptedCredential)
	inner := wrapLogicalInner(logicalKindAuth, 7, encodeAuthExchange(authReply))
	frame, err := encodeLogicalFrame(logicalEnvelope{
		local:  f.phoneLocal,
		remote: f.clientLocal,
		full:   f.channelFull,
		body:   inner,
	})
	if err != nil {
		return err
	}
	if err := f.sendMain(frame); err != nil {
		return err
	}
	f.channelClientPub = append([]byte(nil), authEnvelope.suite.point...)
	f.channelClientNonce = append([]byte(nil), authEnvelope.suite.nonce...)
	f.channelEphemeral = ephemeral
	f.channelServerPub = serverPublic
	f.channelServerNonce = nonce
	f.channelShared = shared
	f.channelKey = channelKey
	f.channelServerNotifySent = true
	return nil
}

func (f *fakePhone) handleChannelClientFinished(authEnvelope authEnvelope) error {
	if len(f.channelKey) != 32 || len(f.channelShared) != 32 {
		return errors.New("fake phone: client finished before notify")
	}
	if authEnvelope.pairKind != authPairClientFinished {
		return errors.New("fake phone: unexpected auth pair kind")
	}
	credential, err := aesGCMOpen(f.channelShared, authEnvelope.encryptedCredential)
	if err != nil {
		return fmt.Errorf("fake phone: client credential decrypt: %w", err)
	}
	if _, err := verifyPeerCredential(credential, f.accountCert, testUID, deviceKindComputer,
		f.channelClientPub, f.channelServerPub, time.Now()); err != nil {
		return fmt.Errorf("fake phone: client credential verify: %w", err)
	}
	proof := append(append([]byte(nil), f.channelShared...), f.channelServerPub...)
	encryptedProof, err := aesGCMSeal(f.channelKey, proof)
	if err != nil {
		return err
	}
	authReply := encodePairServerFinished(encryptedProof)
	inner := wrapLogicalInner(logicalKindAuth, 7, encodeAuthExchange(authReply))
	frame, err := encodeLogicalFrame(logicalEnvelope{
		local:  f.phoneLocal,
		remote: f.clientLocal,
		full:   f.channelFull,
		body:   inner,
	})
	if err != nil {
		return err
	}
	f.channelServerFinishedSent = true
	return f.sendMain(frame)
}

func (f *fakePhone) handleMainData(body []byte) error {
	if len(body) < 2 {
		return nil
	}
	if f.mode == fakePhoneServeFiles {
		if body[0] == 1 {
			return f.handleMainNetworking(body)
		}
		if body[0] == f.phoneLocal {
			return f.handleFilePortResponse(body)
		}
		return nil
	}
	if body[0] == 1 {
		// Main-connection networking probe from the client; ignore.
		return nil
	}
	slot := body[0]
	encryptedFlag := body[1]&1 != 0
	if slot != f.phoneLocal {
		return nil
	}
	if len(f.channelKey) != 32 {
		return errors.New("fake phone: SDK control before channel key")
	}
	clear := body[2:]
	if encryptedFlag {
		decrypted, err := aesGCMOpen(f.channelKey, clear)
		if err != nil {
			return fmt.Errorf("fake phone: SDK control decrypt: %w", err)
		}
		clear = decrypted
	}
	control, err := decodeChannelControl(clear)
	if err != nil {
		return fmt.Errorf("fake phone: SDK control decode: %w", err)
	}
	if control.kind != 2 {
		return nil
	}
	request, err := decodePeerPortRequest(control.body)
	if err != nil {
		return err
	}
	if len(request.key) != 32 {
		return errors.New("fake phone: invalid trans key length")
	}
	f.sdkRequestID = request.id
	f.peerPortRequests++
	f.transKey = append([]byte(nil), request.key...)
	if f.mode == fakePhoneRetry && f.peerPortRequests == 1 {
		// Simulate a lost first PeerPortRequest; the client should retry.
		return nil
	}
	if f.mediaSock == nil {
		if err := f.openMedia(); err != nil {
			return err
		}
	}
	responseBody := encodePeerPortResponse(request.id, f.mediaSdkID, uint16(f.mediaSock.LocalAddr().(*net.UDPAddr).Port))
	responseControl, err := encodeChannelControl(3, responseBody)
	if err != nil {
		return err
	}
	encrypted, err := aesGCMSeal(f.channelKey, responseControl)
	if err != nil {
		return err
	}
	frame, err := encodeSDKDataFrame(f.clientLocal, encrypted)
	if err != nil {
		return err
	}
	return f.sendMain(frame)
}

func (f *fakePhone) openMedia() error {
	sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		return err
	}
	f.mediaSock = sock
	f.mediaKCP = newKCPLink()
	go func() {
		buffer := make([]byte, 65535)
		for {
			n, addr, err := sock.ReadFromUDP(buffer)
			if err != nil {
				return
			}
			data := make([]byte, n)
			copy(data, buffer[:n])
			select {
			case f.mediaIn <- fakeMediaDatagram{data: data, addr: addr}:
			case <-f.done:
				return
			}
		}
	}()
	return nil
}

func (f *fakePhone) handleMediaDatagram(datagram fakeMediaDatagram) error {
	if f.mediaKCP == nil {
		return nil
	}
	if f.mediaClientAddr == nil {
		f.mediaClientAddr = datagram.addr
	} else if f.mediaClientAddr.Port != datagram.addr.Port || !f.mediaClientAddr.IP.Equal(datagram.addr.IP) {
		return nil
	}
	f.mediaKCP.input(datagram.data)
	return f.pumpMedia(false)
}

func (f *fakePhone) pumpMedia(update bool) error {
	if f.mediaKCP == nil || f.mediaSock == nil || f.mediaClientAddr == nil {
		return nil
	}
	if update {
		f.mediaKCP.update()
	}
	for _, packet := range f.mediaKCP.takeOutput() {
		if _, err := f.mediaSock.WriteToUDP(packet, f.mediaClientAddr); err != nil {
			return err
		}
	}
	for _, message := range f.mediaKCP.receive() {
		if err := f.handleMediaMessage(message); err != nil {
			return err
		}
	}
	return nil
}

func (f *fakePhone) handleMediaMessage(raw []byte) error {
	clear := raw
	isClear := len(raw) >= 4 && raw[0] == mediaMagic[0] && raw[1] == mediaMagic[1] && raw[2] == mediaMagic[2] && raw[3] == mediaMagic[3]
	if !isClear {
		fragment, ok, err := parseMediaFragment(raw)
		if err != nil || !ok {
			return nil
		}
		piece, err := aesGCMOpen(f.transKey, fragment.ciphertext)
		if err != nil {
			return fmt.Errorf("fake phone media decrypt: %w", err)
		}
		clear = piece
	}
	packet, err := decodeMediaPacket(clear)
	if err != nil {
		return nil
	}
	switch packet.kind {
	case 0, 4:
		if packet.id() != f.mediaSdkID {
			return fmt.Errorf("fake phone: association id %#x != %#x", packet.id(), f.mediaSdkID)
		}
		f.mediaAssociated = true
		if err := f.mediaKCP.send(encodeMediaServerInfo(f.mediaSdkID)); err != nil {
			return err
		}
		return f.pumpMedia(true)
	case 1:
		data, ok := packet.value(0)
		if !ok {
			return nil
		}
		envelope, err := decodeClipboardEnvelope(data)
		if err != nil {
			return fmt.Errorf("fake phone: clipboard envelope decode: %w", err)
		}
		if envelope.kind != clipboardKindTextRequest || envelope.textRequest == nil {
			return nil
		}
		request := *envelope.textRequest
		f.mediaRequests = append(f.mediaRequests, request)
		if (request.sequence != 1 && request.sequence != 2) || request.item != 0 {
			return fmt.Errorf("fake phone: unexpected text request %+v", request)
		}
		var response clipboardTextResponse
		switch request.code {
		case uint32(clipboardMimeText):
			response = clipboardTextResponse{sequence: request.sequence, item: request.item, code: request.code, status: 0, text: f.targetText}
		case uint32(clipboardMimeHTML):
			response = clipboardTextResponse{sequence: request.sequence, item: request.item, code: request.code, status: 0, text: "<p>" + f.targetText + "</p>"}
		default:
			response = clipboardTextResponse{sequence: request.sequence, item: request.item, code: request.code, status: 1}
		}
		f.mediaResponses = append(f.mediaResponses, response)
		encoded := encodeClipboardTextResponse(response)
		encrypted, err := mediaEncrypt(f.transKey, encodeMediaApplicationData(encoded))
		if err != nil {
			return err
		}
		if err := f.mediaKCP.send(encrypted); err != nil {
			return err
		}
		return f.pumpMedia(true)
	case 2, 3:
		// File frames are not used by this test.
	}
	return nil
}

// --- fake phone tests ---------------------------------------------------

type syncLogRecorder struct {
	mu    sync.Mutex
	lines []string
}

func (r *syncLogRecorder) logf(format string, args ...any) {
	r.mu.Lock()
	r.lines = append(r.lines, fmt.Sprintf(format, args...))
	r.mu.Unlock()
}

func (r *syncLogRecorder) String() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return strings.Join(r.lines, "\n")
}

func (r *syncLogRecorder) contains(substr string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, line := range r.lines {
		if strings.Contains(line, substr) {
			return true
		}
	}
	return false
}

func startSessionWithFakePhone(t *testing.T, phone *fakePhone, logs *syncLogRecorder) (context.CancelFunc, chan error, chan string) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	phone.start(ctx)
	texts := make(chan string, 8)
	client := New(Options{
		OnText: func(text string) { texts <- text },
		Logf:   logs.logf,
	})
	device := discoveredDevice{
		ID:         "01020304",
		DeviceType: peerKindPhone,
		Model:      "FakePhone",
		Host:       "127.0.0.1",
		Port:       phone.port,
		IPs:        []net.IP{net.ParseIP("127.0.0.1")},
	}
	sess := newSession(client, device, phone.clientCreds)
	client.devices[device.ID] = &deviceState{id: device.ID, online: true, lastSeen: time.Now(), session: sess}
	done := make(chan error, 1)
	go func() {
		err := sess.connectAndServe(ctx)
		if err != nil && ctx.Err() == nil {
			logs.logf("session connectAndServe ended: %v", err)
		}
		done <- err
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-phone.done:
		case <-time.After(2 * time.Second):
		}
	})
	return cancel, done, texts
}

func waitForText(t *testing.T, texts <-chan string, phone *fakePhone, logs *syncLogRecorder, timeout time.Duration) string {
	t.Helper()
	deadline := time.After(timeout)
	for {
		select {
		case text := <-texts:
			return text
		case err := <-phone.errCh:
			t.Fatalf("fake phone error: %v\nlogs:\n%s", err, logs.String())
		case <-deadline:
			t.Fatalf("timed out waiting for text\nlogs:\n%s", logs.String())
		}
	}
}

func TestFakePhoneRichClipboardFetch239(t *testing.T) {
	phone := newFakePhone(t, fakePhoneRich)
	logs := &syncLogRecorder{}
	_, _, texts := startSessionWithFakePhone(t, phone, logs)

	text := waitForText(t, texts, phone, logs, 8*time.Second)
	if text != phone.targetText {
		t.Fatalf("text = %q, want %q", text, phone.targetText)
	}
	// 239 asks for text first, then html.
	if len(phone.mediaRequests) != 2 {
		t.Fatalf("media requests = %+v, want 2", phone.mediaRequests)
	}
	if phone.mediaRequests[0].code != uint32(clipboardMimeText) || phone.mediaRequests[1].code != uint32(clipboardMimeHTML) {
		t.Fatalf("request order = %+v", phone.mediaRequests)
	}
	if phone.mediaRequests[0].sequence != 1 || phone.mediaRequests[0].item != 0 {
		t.Fatalf("request identity = %+v", phone.mediaRequests[0])
	}
	// Let the worker finish both responses and observe clean completion logs.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !logs.contains("clipboard fetched text") && !logs.contains("had no text") {
		select {
		case err := <-phone.errCh:
			t.Fatalf("fake phone error: %v", err)
		case <-phone.done:
			deadline = time.Time{}
		default:
			time.Sleep(5 * time.Millisecond)
		}
	}
	if !logs.contains("clipboard channel authenticated") || !logs.contains("clipboard service accepted") ||
		!logs.contains("clipboard SDK media socket opened") || !logs.contains("clipboard SDK media channel ready") {
		t.Fatalf("missing progress logs:\n%s", logs.String())
	}
	if len(phone.mediaResponses) != 2 || phone.mediaResponses[1].text != "<p>"+phone.targetText+"</p>" {
		t.Fatalf("media responses = %+v", phone.mediaResponses)
	}
}

func TestFakePhoneInlineText236DoesNotOpenChannel(t *testing.T) {
	phone := newFakePhone(t, fakePhoneInline)
	logs := &syncLogRecorder{}
	_, _, texts := startSessionWithFakePhone(t, phone, logs)

	text := waitForText(t, texts, phone, logs, 5*time.Second)
	if text != "手机内联文本" {
		t.Fatalf("text = %q", text)
	}
	time.Sleep(200 * time.Millisecond)
	if phone.newLogicalCount != 0 {
		t.Fatalf("inline 236 opened %d new logical channels", phone.newLogicalCount)
	}
}

func TestFakePhoneImageFileOfferIsIgnoredWithoutEmptyClipboard(t *testing.T) {
	phone := newFakePhone(t, fakePhoneFile)
	logs := &syncLogRecorder{}
	_, _, texts := startSessionWithFakePhone(t, phone, logs)

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && !logs.contains("not supported inline text") {
		select {
		case err := <-phone.errCh:
			t.Fatalf("fake phone error: %v", err)
		case <-time.After(10 * time.Millisecond):
		}
	}
	if !logs.contains("not supported inline text") {
		t.Fatalf("image offer was not logged as unsupported:\n%s", logs.String())
	}
	select {
	case text := <-texts:
		t.Fatalf("image offer produced clipboard text %q", text)
	case <-time.After(300 * time.Millisecond):
	}
	if phone.newLogicalCount != 0 {
		t.Fatalf("image offer opened %d logical channels", phone.newLogicalCount)
	}
}

func TestFakePhoneNewAdvertisementSupersedesActiveFetch(t *testing.T) {
	phone := newFakePhone(t, fakePhoneSupersede)
	logs := &syncLogRecorder{}
	_, _, texts := startSessionWithFakePhone(t, phone, logs)

	text := waitForText(t, texts, phone, logs, 8*time.Second)
	if text != phone.targetText {
		t.Fatalf("text = %q, want %q", text, phone.targetText)
	}
	if len(phone.syncFulls) < 2 {
		t.Fatalf("sync fulls = %x, want at least two attempts", phone.syncFulls)
	}
	if phone.syncFulls[0] == phone.syncFulls[len(phone.syncFulls)-1] {
		t.Fatalf("second fetch reused the first full: %x", phone.syncFulls)
	}
	if !logs.contains("superseded by newer metadata") {
		t.Fatalf("missing superseded log:\n%s", logs.String())
	}
}

func TestFakePhonePeerPortRequestRetried(t *testing.T) {
	oldDelays := richPeerPortRetryDelays
	richPeerPortRetryDelays = []time.Duration{30 * time.Millisecond, 60 * time.Millisecond}
	defer func() { richPeerPortRetryDelays = oldDelays }()

	phone := newFakePhone(t, fakePhoneRetry)
	logs := &syncLogRecorder{}
	_, _, texts := startSessionWithFakePhone(t, phone, logs)

	text := waitForText(t, texts, phone, logs, 5*time.Second)
	if text != phone.targetText {
		t.Fatalf("text = %q, want %q", text, phone.targetText)
	}
	if phone.peerPortRequests < 2 {
		t.Fatalf("peer port requests = %d, want at least 2", phone.peerPortRequests)
	}
	if !logs.contains("clipboard SDK port request retry 1") {
		t.Fatalf("missing retry log:\n%s", logs.String())
	}
}

func TestFakePhoneRichFetchIgnoresSdkFileFrames(t *testing.T) {
	// Sanity-check the media framing helpers used by the fake phone.
	key := bytes.Repeat([]byte{0x77}, 32)
	fileFrame := encodeMediaApplicationData([]byte("file-frame"))
	fileFrame[8], fileFrame[9] = 0, 2
	encrypted, err := mediaEncrypt(key, fileFrame)
	if err != nil {
		t.Fatalf("mediaEncrypt: %v", err)
	}
	fragment, ok, err := parseMediaFragment(encrypted)
	if err != nil || !ok {
		t.Fatalf("fragment: %v %v", ok, err)
	}
	plain, err := aesGCMOpen(key, fragment.ciphertext)
	if err != nil || !bytes.Equal(plain, fileFrame) {
		t.Fatalf("plain = %x, %v", plain, err)
	}
	if binary.BigEndian.Uint16(plain[8:10]) != 2 {
		t.Fatalf("media kind = %d", binary.BigEndian.Uint16(plain[8:10]))
	}
	if _, err := decodeMediaPacket(plain); err != nil {
		t.Fatalf("decode file media packet: %v", err)
	}
}
