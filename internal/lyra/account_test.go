package lyra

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
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"image/png"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeAccountTestFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatalf("create fixture directory: %v", err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
}

func testAccountIdentity(t *testing.T) *accountDeviceIdentity {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	raw, err := key.Bytes()
	if err != nil {
		t.Fatalf("encode key: %v", err)
	}
	var did [4]byte
	if _, err := rand.Read(did[:]); err != nil {
		t.Fatalf("generate did: %v", err)
	}
	return &accountDeviceIdentity{
		PrivateKey: base64.StdEncoding.EncodeToString(raw),
		DID:        base64.RawURLEncoding.EncodeToString(did[:]),
	}
}

func testAccountSessionJSON(t *testing.T) []byte {
	t.Helper()
	data, err := json.Marshal(map[string]any{
		"sid":          "miconnect",
		"userId":       "1234567890",
		"cUserId":      "cuser",
		"ssecurity":    base64.StdEncoding.EncodeToString([]byte("0123456789abcdef")),
		"serviceToken": "service-token",
	})
	if err != nil {
		t.Fatalf("marshal session: %v", err)
	}
	return data
}

func TestImportRust(t *testing.T) {
	dir := t.TempDir()
	identity := testAccountIdentity(t)
	identityJSON, err := json.Marshal(identity)
	if err != nil {
		t.Fatalf("marshal identity: %v", err)
	}
	accountCert := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("synthetic-account-certificate")}))
	deviceCert := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("synthetic-device-certificate")}))
	writeAccountTestFile(t, filepath.Join(dir, "session.json"), testAccountSessionJSON(t))
	writeAccountTestFile(t, filepath.Join(dir, "device", "device.json"), identityJSON)
	writeAccountTestFile(t, filepath.Join(dir, "account.pem"), []byte(accountCert))
	writeAccountTestFile(t, filepath.Join(dir, "device", "device-cert.pem"), []byte(deviceCert))

	credentials, err := ImportRust(dir)
	if err != nil {
		t.Fatalf("ImportRust: %v", err)
	}
	if credentials.UserID != "1234567890" || credentials.CUserID != "cuser" {
		t.Errorf("identity %q/%q", credentials.UserID, credentials.CUserID)
	}
	if credentials.ServiceToken != "service-token" {
		t.Error("service token was not preserved")
	}
	if credentials.SSecurity != base64.StdEncoding.EncodeToString([]byte("0123456789abcdef")) {
		t.Error("security was not preserved")
	}
	if credentials.DID != identity.DID || credentials.PrivateKey != identity.PrivateKey {
		t.Error("device identity was not preserved")
	}
	if credentials.AccountCert != accountCert || credentials.DeviceCert != deviceCert {
		t.Errorf("certificates not preserved")
	}
}

func TestImportRustDeviceJSONFallback(t *testing.T) {
	dir := t.TempDir()
	identity := testAccountIdentity(t)
	identityJSON, err := json.Marshal(identity)
	if err != nil {
		t.Fatalf("marshal identity: %v", err)
	}
	deviceCert := "device-certificate-placeholder"
	accountCert := "account-certificate-placeholder"
	writeAccountTestFile(t, filepath.Join(dir, "session.json"), testAccountSessionJSON(t))
	writeAccountTestFile(t, filepath.Join(dir, "device.json"), identityJSON)
	writeAccountTestFile(t, filepath.Join(dir, "account.pem"), []byte(accountCert))
	writeAccountTestFile(t, filepath.Join(dir, "device", "device-cert.pem"), []byte(deviceCert))

	credentials, err := ImportRust(dir)
	if err != nil {
		t.Fatalf("ImportRust with fallback identity: %v", err)
	}
	if credentials.DID != identity.DID || credentials.PrivateKey != identity.PrivateKey {
		t.Errorf("fallback identity did=%q", credentials.DID)
	}
	if credentials.AccountCert != accountCert || credentials.DeviceCert != deviceCert {
		t.Errorf("certificate contents were not preserved")
	}
}

func TestImportRustRejectsInvalid(t *testing.T) {
	t.Run("missing session", func(t *testing.T) {
		if _, err := ImportRust(t.TempDir()); err == nil {
			t.Fatal("ImportRust accepted an empty directory")
		}
	})
	t.Run("cookie injection", func(t *testing.T) {
		dir := t.TempDir()
		data, err := json.Marshal(map[string]any{
			"sid":          "miconnect",
			"userId":       "1234567890",
			"cUserId":      "cuser",
			"ssecurity":    base64.StdEncoding.EncodeToString([]byte("0123456789abcdef")),
			"serviceToken": "token;cUserId=attacker",
		})
		if err != nil {
			t.Fatalf("marshal session: %v", err)
		}
		writeAccountTestFile(t, filepath.Join(dir, "session.json"), data)
		if _, err := ImportRust(dir); err == nil {
			t.Fatal("ImportRust accepted a service token with a semicolon")
		}
	})
	t.Run("empty certificate", func(t *testing.T) {
		dir := t.TempDir()
		identity := testAccountIdentity(t)
		identityJSON, err := json.Marshal(identity)
		if err != nil {
			t.Fatalf("marshal identity: %v", err)
		}
		writeAccountTestFile(t, filepath.Join(dir, "session.json"), testAccountSessionJSON(t))
		writeAccountTestFile(t, filepath.Join(dir, "device.json"), identityJSON)
		writeAccountTestFile(t, filepath.Join(dir, "account.pem"), []byte(" \n"))
		if _, err := ImportRust(dir); err == nil {
			t.Fatal("ImportRust accepted an empty certificate")
		}
	})
}

func TestAccountJSONPrefix(t *testing.T) {
	value, err := accountJSON([]byte("&&&START&&&{\"code\":0,\"nonce\":18446744073709551615}"))
	if err != nil {
		t.Fatalf("accountJSON: %v", err)
	}
	if err := accountCheckCode(value); err != nil {
		t.Fatalf("accountCheckCode: %v", err)
	}
	nonce, err := accountDecimal(value["nonce"])
	if err != nil || nonce != "18446744073709551615" {
		t.Errorf("nonce %q, err %v", nonce, err)
	}
	plain, err := accountJSON([]byte(`{"code":0}`))
	if err != nil {
		t.Fatalf("accountJSON without prefix: %v", err)
	}
	if err := accountCheckCode(plain); err != nil {
		t.Fatalf("accountCheckCode without prefix: %v", err)
	}
	badJSON := [][]byte{
		[]byte("&&&START&&&"),
		[]byte(`{"code":0} trailing`),
		[]byte(`[1,2,3]`),
	}
	for _, data := range badJSON {
		if _, err := accountJSON(data); err == nil {
			t.Errorf("accepted invalid JSON %q", data)
		}
	}
	stringCode, err := accountJSON([]byte(`{"code":"0"}`))
	if err != nil {
		t.Fatalf("accountJSON: %v", err)
	}
	if err := accountCheckCode(stringCode); err == nil {
		t.Error("accepted a string response code")
	}
	for _, data := range [][]byte{[]byte(`{"code":1}`), []byte(`{"code":42}`)} {
		value, err := accountJSON(data)
		if err != nil {
			t.Fatalf("accountJSON: %v", err)
		}
		if err := accountCheckCode(value); err == nil {
			t.Errorf("accepted non-zero code in %q", data)
		}
	}
}

func TestAccountParseGrant(t *testing.T) {
	security := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef"))
	value := map[string]any{
		"code":      json.Number("0"),
		"ssecurity": security,
		"location":  "https://sts-idm.api.io.mi.com/sts?sign=synthetic",
		"nonce":     json.Number("18446744073709551615"),
		"userId":    json.Number("1234567890"),
		"cUserId":   "cuser",
	}
	grant, err := accountParseGrant(value)
	if err != nil {
		t.Fatalf("accountParseGrant: %v", err)
	}
	if grant.SSecurity != security || grant.UserID != "1234567890" || grant.CUserID != "cuser" ||
		grant.Nonce != "18446744073709551615" {
		t.Errorf("grant %+v", grant)
	}
	for name, mutate := range map[string]func(map[string]any){
		"missing cUserId": func(value map[string]any) { delete(value, "cUserId") },
		"bad security":    func(value map[string]any) { value["ssecurity"] = "not base64!" },
		"bad nonce":       func(value map[string]any) { value["nonce"] = json.Number("-1") },
	} {
		copied := make(map[string]any, len(value))
		for key, item := range value {
			copied[key] = item
		}
		mutate(copied)
		if _, err := accountParseGrant(copied); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestAccountDecimal(t *testing.T) {
	good := map[string]any{
		"zero": json.Number("0"),
		"max":  json.Number("18446744073709551615"),
		"text": "1234567890",
	}
	for name, input := range good {
		if _, err := accountDecimal(input); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	bad := map[string]any{
		"negative": json.Number("-1"),
		"float":    json.Number("1.5"),
		"empty":    "",
		"letters":  "12ab",
		"nil":      nil,
	}
	for name, input := range bad {
		if _, err := accountDecimal(input); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestAccountURLValidation(t *testing.T) {
	badAccount := []string{
		"http://account.xiaomi.com/",
		"https://account.xiaomi.com.evil.test/",
		"https://account.xiaomi.com@evil.test/",
		"https://account.xiaomi.com:444/",
		"https://evil.test/",
	}
	for _, raw := range badAccount {
		if _, err := accountURL(raw); err == nil {
			t.Errorf("accepted %q", raw)
		}
	}
	goodAccount := []string{
		"https://account.xiaomi.com/longPolling/loginUrl?sid=miconnect",
		"https://ak.lp.account.xiaomi.com/lp/s?k=synthetic",
		"https://ACCOUNT.XIAOMI.COM:443/x",
	}
	for _, raw := range goodAccount {
		if _, err := accountURL(raw); err != nil {
			t.Errorf("rejected %q: %v", raw, err)
		}
	}
	badSTS := []string{
		"http://sts-idm.api.io.mi.com/sts?x=1",
		"https://sts-idm.api.io.mi.com/sts/extra?x=1",
		"https://sts-idm.api.io.mi.com.evil.test/sts?x=1",
		"https://sts-idm.api.io.mi.com:8443/sts?x=1",
		"https://user@sts-idm.api.io.mi.com/sts?x=1",
		"https://evil.test/sts?x=1",
	}
	for _, raw := range badSTS {
		if _, err := accountSTSURL(raw); err == nil {
			t.Errorf("accepted %q", raw)
		}
	}
	if _, err := accountSTSURL("https://sts-idm.api.io.mi.com/sts?sign=synthetic&passToken=synthetic"); err != nil {
		t.Errorf("rejected valid STS URL: %v", err)
	}
}

func TestAccountPollWindow(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	cases := []struct {
		remaining time.Duration
		want      time.Duration
		expired   bool
	}{
		{10 * time.Minute, 50 * time.Second, false},
		{50 * time.Second, 50 * time.Second, false},
		{5 * time.Second, 5 * time.Second, false},
		{200 * time.Millisecond, time.Second, false},
		{0, 0, true},
		{-time.Second, 0, true},
	}
	for _, testCase := range cases {
		window, err := accountPollWindow(now, now.Add(testCase.remaining))
		if testCase.expired {
			if err == nil {
				t.Errorf("remaining %v: expected expiry", testCase.remaining)
			}
			continue
		}
		if err != nil {
			t.Errorf("remaining %v: %v", testCase.remaining, err)
			continue
		}
		if window != testCase.want {
			t.Errorf("remaining %v: window %v, want %v", testCase.remaining, window, testCase.want)
		}
	}
	if err := accountRetryWait(context.Background(), now.Add(-time.Second)); err == nil {
		t.Error("retry wait did not report expiry")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := accountRetryWait(ctx, time.Now().Add(time.Minute)); err != context.Canceled {
		t.Errorf("retry wait returned %v, want context.Canceled", err)
	}
}

func TestAccountQRDuration(t *testing.T) {
	cases := map[string]struct {
		value any
		want  time.Duration
	}{
		"missing": {nil, 300 * time.Second},
		"normal":  {json.Number("60"), 60 * time.Second},
		"low":     {json.Number("0"), time.Second},
		"high":    {json.Number("1000"), 300 * time.Second},
		"invalid": {json.Number("nope"), 300 * time.Second},
	}
	for name, testCase := range cases {
		if got := accountQRDuration(testCase.value); got != testCase.want {
			t.Errorf("%s: %v, want %v", name, got, testCase.want)
		}
	}
}

func TestAccountEscape(t *testing.T) {
	cases := map[string]string{
		"abcXYZ019-._~": "abcXYZ019-._~",
		"a b":           "a%20b",
		"+/=":           "%2B%2F%3D",
		"é":             "%C3%A9",
	}
	for input, want := range cases {
		if got := accountEscape(input); got != want {
			t.Errorf("accountEscape(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestAccountSignedForm(t *testing.T) {
	const path = "/appgateway/miot/miconnect_server/MiconnectService/common/lv2Cert"
	security := []byte("0123456789abcdef")
	nonce := [12]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11}
	salt := "c2FsdA"
	iv := [12]byte{10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21}
	plaintext := []byte("{}\n")

	body, key, err := accountSignedForm(path, plaintext, security, nonce, salt, iv)
	if err != nil {
		t.Fatalf("accountSignedForm: %v", err)
	}
	wantKey, err := hex.DecodeString("d7afc2793cc2f48a9555b899d351f2fd077caed568e726cba3ea61fd5be1e769")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(key, wantKey) {
		t.Errorf("key %x, want %x", key, wantKey)
	}

	parts := strings.Split(string(body), "&")
	if len(parts) != 4 {
		t.Fatalf("body has %d fields: %q", len(parts), body)
	}
	names := make([]string, len(parts))
	for index, part := range parts {
		name, _, found := strings.Cut(part, "=")
		if !found {
			t.Fatalf("field without equals: %q", part)
		}
		names[index] = name
	}
	wantNames := []string{"_nonce", "data", "rc4_hash__", "signature"}
	for index := range wantNames {
		if names[index] != wantNames[index] {
			t.Fatalf("field order %v, want %v", names, wantNames)
		}
	}
	if strings.ContainsAny(string(body), "+/") {
		t.Errorf("body contains unescaped base64 characters: %q", body)
	}

	values, err := url.ParseQuery(string(body))
	if err != nil {
		t.Fatalf("parse body: %v", err)
	}
	if got, want := values.Get("_nonce"), base64.StdEncoding.EncodeToString(nonce[:]); got != want {
		t.Errorf("_nonce %q, want %q", got, want)
	}
	if values.Get("rc4_hash__") != salt {
		t.Errorf("salt %q", values.Get("rc4_hash__"))
	}
	data := values.Get("data")
	encrypted, err := base64.StdEncoding.DecodeString(data)
	if err != nil {
		t.Fatalf("data is not base64: %v", err)
	}
	if len(encrypted) != 12+len(plaintext)+16 {
		t.Errorf("encrypted length %d", len(encrypted))
	}
	if !bytes.Equal(encrypted[:12], iv[:]) {
		t.Errorf("iv mismatch")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	decrypted, err := gcm.Open(nil, encrypted[:12], encrypted[12:], nil)
	if err != nil || !bytes.Equal(decrypted, plaintext) {
		t.Errorf("decrypted %q, err %v", decrypted, err)
	}

	input := "POST&" + path + "&data=" + data + "&rc4_hash__=" + salt + "&" +
		base64.StdEncoding.EncodeToString(key)
	digest := sha256.Sum256([]byte(input))
	wantSignature := base64.StdEncoding.EncodeToString(digest[:])
	if got := values.Get("signature"); got != wantSignature {
		t.Errorf("signature %q, want %q", got, wantSignature)
	}
	escapedData := strings.NewReplacer("+", "%2B", "/", "%2F", "=", "%3D").Replace(data)
	if !strings.Contains(string(body), "data="+escapedData) {
		t.Errorf("data is not percent-encoded like the Rust client: %q", body)
	}
}

func TestAccountDecryptResponse(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, 32)
	iv := [12]byte{9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 1, 2}
	plaintext := []byte(`{"code":0,"result":{"cert":"synthetic"}}`)
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	sealed := gcm.Seal(nil, iv[:], plaintext, nil)
	blob := append(append([]byte{}, iv[:]...), sealed...)
	encoded := base64.StdEncoding.EncodeToString(blob)

	decrypted, err := accountDecryptResponse(key, []byte(" \n"+encoded+"\n"))
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if !bytes.Equal(decrypted, plaintext) {
		t.Errorf("decrypted %q", decrypted)
	}

	raw := []byte(`{"code":0}`)
	decrypted, err = accountDecryptResponse(key, raw)
	if err != nil {
		t.Fatalf("raw response: %v", err)
	}
	if !bytes.Equal(decrypted, raw) {
		t.Errorf("raw response changed to %q", decrypted)
	}

	corrupted := append([]byte{}, blob...)
	corrupted[len(corrupted)-1] ^= 1
	if _, err := accountDecryptResponse(key, []byte(base64.StdEncoding.EncodeToString(corrupted))); err == nil {
		t.Error("accepted a corrupted ciphertext")
	}
}

func TestAccountDeviceCN(t *testing.T) {
	want := "lyra.tVgWE52K6x9clGAL6OjQWznulEYSI6bTu3WSRg-qiOA.AAAAAA.14"
	if got := accountDeviceCN("AAAAAA", "1234567890"); got != want {
		t.Errorf("CN %q, want %q", got, want)
	}
}

func TestAccountDeviceIdentityPersistence(t *testing.T) {
	dir := t.TempDir()
	first, err := accountLoadIdentity(dir)
	if err != nil {
		t.Fatalf("first load: %v", err)
	}
	second, err := accountLoadIdentity(dir)
	if err != nil {
		t.Fatalf("second load: %v", err)
	}
	if first.PrivateKey != second.PrivateKey || first.DID != second.DID {
		t.Errorf("identity changed between loads")
	}
	info, err := os.Stat(filepath.Join(dir, "device.json"))
	if err != nil {
		t.Fatalf("stat device.json: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("device.json mode %o", info.Mode().Perm())
	}
	data, err := os.ReadFile(filepath.Join(dir, "device.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(data, &fields); err != nil {
		t.Fatalf("device.json: %v", err)
	}
	if len(fields) != 2 || fields["privateKey"] != first.PrivateKey || fields["did"] != first.DID {
		t.Errorf("device.json fields %v", fields)
	}
	if _, err := accountReadIdentityFile(filepath.Join(dir, "device.json")); err != nil {
		t.Errorf("reparse device.json: %v", err)
	}
}

func TestAccountDeviceCSR(t *testing.T) {
	identity := testAccountIdentity(t)
	const userID = "1234567890"
	csrPEM, err := accountDeviceCSR(identity, userID)
	if err != nil {
		t.Fatalf("accountDeviceCSR: %v", err)
	}
	block, rest := pem.Decode([]byte(csrPEM))
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		t.Fatalf("not a certificate request: %q", csrPEM)
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		t.Errorf("trailing data after CSR: %q", rest)
	}
	request, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		t.Fatalf("parse CSR: %v", err)
	}
	if err := request.CheckSignature(); err != nil {
		t.Fatalf("CSR signature: %v", err)
	}
	wantCN := accountDeviceCN(identity.DID, userID)
	if request.Subject.CommonName != wantCN {
		t.Errorf("CN %q, want %q", request.Subject.CommonName, wantCN)
	}
	if request.SignatureAlgorithm != x509.ECDSAWithSHA256 {
		t.Errorf("signature algorithm %v", request.SignatureAlgorithm)
	}
	raw, err := base64.StdEncoding.DecodeString(identity.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), raw)
	if err != nil {
		t.Fatal(err)
	}
	publicKey, ok := request.PublicKey.(*ecdsa.PublicKey)
	if !ok || publicKey.X.Cmp(key.X) != 0 || publicKey.Y.Cmp(key.Y) != 0 {
		t.Error("CSR public key does not match device identity")
	}
}

func TestAccountDeviceCertBody(t *testing.T) {
	identity := testAccountIdentity(t)
	body, err := accountDeviceCertBody(identity, "synthetic-csr")
	if err != nil {
		t.Fatalf("accountDeviceCertBody: %v", err)
	}
	if body[len(body)-1] != '\n' {
		t.Error("body has no trailing newline")
	}
	var value struct {
		DID        string `json:"did"`
		DeviceType int    `json:"deviceType"`
		CSR        string `json:"csr"`
		UniDID     string `json:"uniDid"`
		PreDID     string `json:"preDid"`
		PreUID     int    `json:"preUid"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(body), &value); err != nil {
		t.Fatalf("body JSON: %v", err)
	}
	if value.DID != identity.DID || value.DeviceType != 14 || value.CSR != "synthetic-csr" ||
		value.UniDID != "" || value.PreDID != "" || value.PreUID != 0 {
		t.Errorf("body %+v", value)
	}
	if !strings.HasPrefix(string(body), `{"did":"`+identity.DID+`","deviceType":14,"csr":`) {
		t.Errorf("unexpected field order: %q", body)
	}
}

func TestAccountQRPNG(t *testing.T) {
	data, err := accountQRPNG("https://account.xiaomi.com/longPolling/login?sid=miconnect&synthetic=true")
	if err != nil {
		t.Fatalf("accountQRPNG: %v", err)
	}
	config, err := png.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("decode PNG: %v", err)
	}
	if config.Width != config.Height || config.Width <= 0 || config.Width%8 != 0 {
		t.Errorf("PNG size %dx%d", config.Width, config.Height)
	}
}

func TestLoginRequiresDirectory(t *testing.T) {
	if _, err := Login(context.Background(), "", nil); err == nil {
		t.Fatal("Login accepted an empty directory")
	}
}
