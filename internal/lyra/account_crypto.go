package lyra

// Request encryption, signing and CSR construction for the Xiaomi IDM API.
// The byte-for-byte details follow the Rust client's src/account.rs.

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const accountHexDigits = "0123456789ABCDEF"

// accountECDSAWithSHA256 is AlgorithmIdentifier ecdsa-with-SHA256
// (1.2.840.10045.4.3.2), as written by the Rust client.
var accountECDSAWithSHA256 = []byte{
	0x30, 0x0a,
	0x06, 0x08,
	0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02,
}

// accountSignedForm encrypts plaintext and builds the sorted form body:
//
//	key       = SHA256(ssecurity || nonce)
//	data      = base64(iv || AES-256-GCM(key, iv, plaintext))
//	signature = base64(SHA256("POST&path&data=<data>&rc4_hash__=<salt>&<base64(key)>"))
//
// It returns the URL-encoded body and the request key.
func accountSignedForm(path string, plaintext, security []byte, nonce [12]byte, salt string, iv [12]byte) ([]byte, []byte, error) {
	material := make([]byte, 0, len(security)+len(nonce))
	material = append(material, security...)
	material = append(material, nonce[:]...)
	key := sha256.Sum256(material)

	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, nil, errors.New("account: request encryption failed")
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, errors.New("account: request encryption failed")
	}
	encrypted := make([]byte, 0, len(iv)+len(plaintext)+gcm.Overhead())
	encrypted = append(encrypted, iv[:]...)
	encrypted = gcm.Seal(encrypted, iv[:], plaintext, nil)
	data := base64.StdEncoding.EncodeToString(encrypted)

	input := "POST&" + path + "&data=" + data + "&rc4_hash__=" + salt + "&" +
		base64.StdEncoding.EncodeToString(key[:])
	digest := sha256.Sum256([]byte(input))
	signature := base64.StdEncoding.EncodeToString(digest[:])

	// The Rust client sorts the fields; this literal order is already sorted.
	fields := [...]struct{ name, value string }{
		{"_nonce", base64.StdEncoding.EncodeToString(nonce[:])},
		{"data", data},
		{"rc4_hash__", salt},
		{"signature", signature},
	}
	var body strings.Builder
	for index, field := range fields {
		if index > 0 {
			body.WriteByte('&')
		}
		body.WriteString(field.name)
		body.WriteByte('=')
		body.WriteString(accountEscape(field.value))
	}
	return []byte(body.String()), key[:], nil
}

// accountEscape percent-encodes everything outside RFC 3986's unreserved set,
// using uppercase hex, exactly like the Rust client.
func accountEscape(value string) string {
	var escaped strings.Builder
	escaped.Grow(len(value))
	for index := 0; index < len(value); index++ {
		character := value[index]
		if character >= 'a' && character <= 'z' ||
			character >= 'A' && character <= 'Z' ||
			character >= '0' && character <= '9' ||
			character == '-' || character == '.' || character == '_' || character == '~' {
			escaped.WriteByte(character)
			continue
		}
		escaped.WriteByte('%')
		escaped.WriteByte(accountHexDigits[character>>4])
		escaped.WriteByte(accountHexDigits[character&0x0f])
	}
	return escaped.String()
}

// accountAPI performs one encrypted IDM POST and returns the decoded JSON.
func accountAPI(ctx context.Context, session *accountSession, path string, plaintext []byte) (map[string]any, error) {
	if !accountValidAPIPath(path) {
		return nil, errors.New("account: invalid certificate path")
	}
	security, err := base64.StdEncoding.DecodeString(session.SSecurity)
	if err != nil || len(security) == 0 {
		return nil, errors.New("account: invalid security encoding")
	}
	var nonce [12]byte
	if _, err := io.ReadFull(rand.Reader, nonce[:8]); err != nil {
		return nil, errors.New("account: random generation failed")
	}
	binary.BigEndian.PutUint32(nonce[8:], uint32(time.Now().Unix()/60))

	var saltBytes [8]byte
	if _, err := io.ReadFull(rand.Reader, saltBytes[:]); err != nil {
		return nil, errors.New("account: random generation failed")
	}
	salt := base64.RawURLEncoding.EncodeToString(saltBytes[:])

	var iv [12]byte
	if _, err := io.ReadFull(rand.Reader, iv[:]); err != nil {
		return nil, errors.New("account: random generation failed")
	}
	body, key, err := accountSignedForm(path, plaintext, security, nonce, salt, iv)
	if err != nil {
		return nil, err
	}
	headers := map[string]string{
		"Content-Type":           "application/x-www-form-urlencoded",
		"X-XIAOMI-PROTOCAL-FLAG": "PROTOCAL-HTTPS",
		"MIOT-ENCRYPT-ALGORITHM": "ENCRYPT-AES",
		"SHA-ALGORITHM":          "HASH-SHA256",
		"Cookie":                 "serviceToken=" + session.ServiceToken + "; cUserId=" + session.CUserID,
	}
	raw, response, err := accountHTTP(ctx, http.MethodPost, accountIDMBase+path, body, accountIDMUserAgent, 20*time.Second, headers)
	if err != nil {
		return nil, err
	}
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("account: certificate HTTP status %d", response.StatusCode)
	}
	plain, err := accountDecryptResponse(key, raw)
	if err != nil {
		return nil, err
	}
	value, err := accountJSON(plain)
	if err != nil {
		return nil, err
	}
	if err := accountCheckCode(value); err != nil {
		return nil, err
	}
	return value, nil
}

// accountValidAPIPath keeps the concatenated IDM URL well formed.
func accountValidAPIPath(path string) bool {
	if !strings.HasPrefix(path, "/appgateway/") {
		return false
	}
	for index := 0; index < len(path); index++ {
		character := path[index]
		if character <= 0x20 || character >= 0x7f || character == '?' || character == '#' {
			return false
		}
	}
	return true
}

// accountDecryptResponse decrypts base64(iv || GCM) responses. A body that is
// not base64, or too short to be an encrypted blob, is returned unchanged so
// that plain JSON responses keep working.
func accountDecryptResponse(key, body []byte) ([]byte, error) {
	trimmed := bytes.TrimSpace(body)
	data, err := base64.StdEncoding.DecodeString(string(trimmed))
	if err != nil || len(data) < 12+16 {
		return body, nil
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, errors.New("account: certificate response failed")
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, errors.New("account: certificate response failed")
	}
	plain, err := gcm.Open(nil, data[:12], data[12:], nil)
	if err != nil {
		return nil, errors.New("account: certificate response authentication failed")
	}
	return plain, nil
}

// accountDeviceCSR builds the PKCS#10 request with a UTF8String CN, empty
// attributes and ecdsa-with-SHA256, matching src/account.rs.
func accountDeviceCSR(identity *accountDeviceIdentity, userID string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(identity.PrivateKey)
	if err != nil || len(raw) != 32 {
		return "", errors.New("account: invalid private signing key")
	}
	key, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), raw)
	if err != nil {
		return "", errors.New("account: invalid private signing key")
	}
	publicKey, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return "", errors.New("account: device key encoding failed")
	}

	// Subject: SEQUENCE { SET { SEQUENCE { id-at-commonName, UTF8String cn } } }
	attribute := append([]byte{0x06, 0x03, 0x55, 0x04, 0x03},
		accountDER(0x0c, []byte(accountDeviceCN(identity.DID, userID)))...)
	subject := accountDER(0x30, accountDER(0x31, accountDER(0x30, attribute)))

	var information []byte
	information = append(information, 0x02, 0x01, 0x00) // version 0
	information = append(information, subject...)
	information = append(information, publicKey...)
	information = append(information, 0xa0, 0x00) // empty attributes
	information = accountDER(0x30, information)

	digest := sha256.Sum256(information)
	signature, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		return "", errors.New("account: device key signing failed")
	}

	request := make([]byte, 0, len(information)+len(accountECDSAWithSHA256)+2+len(signature))
	request = append(request, information...)
	request = append(request, accountECDSAWithSHA256...)
	bitString := make([]byte, 1, 1+len(signature))
	bitString = append(bitString, signature...)
	request = append(request, accountDER(0x03, bitString)...)

	encoded := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE REQUEST",
		Bytes: accountDER(0x30, request),
	})
	if encoded == nil {
		return "", errors.New("account: device certificate request failed")
	}
	return string(encoded), nil
}

// accountDER wraps contents in one DER tag/length header.
func accountDER(tag byte, contents []byte) []byte {
	header := []byte{tag}
	if length := len(contents); length < 128 {
		header = append(header, byte(length))
	} else {
		var encoded [8]byte
		binary.BigEndian.PutUint64(encoded[:], uint64(length))
		start := 0
		for start < 7 && encoded[start] == 0 {
			start++
		}
		header = append(header, 0x80|byte(8-start))
		header = append(header, encoded[start:]...)
	}
	return append(header, contents...)
}
