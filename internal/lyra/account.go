package lyra

// Xiaomi account authorization and certificate enrollment.
//
// This is a pure Go port of the Rust client's src/account.rs. Credentials,
// tokens, ssecurity and private keys are never included in errors or logs.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	qrcode "github.com/skip2/go-qrcode"
)

const (
	accountLoginEndpoint  = "https://account.xiaomi.com/longPolling/loginUrl?sid=miconnect&_json=true"
	accountUserAgent      = "Mozilla/5.0 MiClip"
	accountIDMUserAgent   = "IDM"
	accountIDMBase        = "https://idm.api.io.mi.com/app"
	accountLv2CertPath    = "/appgateway/miot/miconnect_server/MiconnectService/common/lv2Cert"
	accountDeviceCertPath = "/appgateway/miot/miconnect_server/MiconnectService/common/lyra/getCert"
	accountSTSHost        = "sts-idm.api.io.mi.com"
	accountMaxBody        = 1 << 20
	accountPollLimit      = 50 * time.Second
)

var errAccountQRExpired = errors.New("account: QR code expired")

// accountHTTPClient does not follow redirects, matching the Rust client.
var accountHTTPClient = &http.Client{
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

// accountSession is the redeemed miconnect service session. It mirrors the
// Rust client's session.json, but stays in memory.
type accountSession struct {
	UserID       string
	CUserID      string
	SSecurity    string
	ServiceToken string
}

// accountDeviceIdentity is the Rust-compatible device/device.json layout.
type accountDeviceIdentity struct {
	PrivateKey string `json:"privateKey"`
	DID        string `json:"did"`
}

// accountRustSession is the on-disk session.json written by the Rust client.
type accountRustSession struct {
	SID          string `json:"sid"`
	UserID       string `json:"userId"`
	CUserID      string `json:"cUserId"`
	SSecurity    string `json:"ssecurity"`
	ServiceToken string `json:"serviceToken"`
}

// Login runs the QR authorization flow and returns reusable credentials.
// onQR receives the login URL and a PNG of its QR code; it is called once.
//
// Login persists only dir/device.json (the P-256 device key and DID) so that a
// retried login reuses the same device identity. The caller saves the returned
// Credentials.
func Login(ctx context.Context, dir string, onQR func(loginURL string, png []byte)) (*Credentials, error) {
	if dir == "" {
		return nil, errors.New("account: credentials directory is required")
	}
	loginURL, pollURL, expiresAt, err := accountStartLogin(ctx)
	if err != nil {
		return nil, err
	}
	png, err := accountQRPNG(loginURL)
	if err != nil {
		return nil, err
	}
	if onQR != nil {
		onQR(loginURL, png)
	}
	grant, err := accountPollQR(ctx, pollURL, expiresAt)
	if err != nil {
		return nil, err
	}
	session, err := accountRedeemGrant(ctx, grant)
	if err != nil {
		return nil, err
	}
	accountCert, err := accountFetchCertificate(ctx, session, accountLv2CertPath, []byte("{}\n"))
	if err != nil {
		return nil, err
	}
	identity, err := accountLoadIdentity(dir)
	if err != nil {
		return nil, err
	}
	csr, err := accountDeviceCSR(identity, session.UserID)
	if err != nil {
		return nil, err
	}
	body, err := accountDeviceCertBody(identity, csr)
	if err != nil {
		return nil, err
	}
	deviceCert, err := accountFetchCertificate(ctx, session, accountDeviceCertPath, body)
	if err != nil {
		return nil, err
	}
	return &Credentials{
		UserID:       session.UserID,
		CUserID:      session.CUserID,
		SSecurity:    session.SSecurity,
		ServiceToken: session.ServiceToken,
		DID:          identity.DID,
		PrivateKey:   identity.PrivateKey,
		AccountCert:  accountCert,
		DeviceCert:   deviceCert,
	}, nil
}

// ImportRust converts the Rust client's credentials in dir
// (session.json + device/ + account.pem) into Go credentials.
//
// A device.json at dir itself is accepted when device/device.json is absent.
func ImportRust(dir string) (*Credentials, error) {
	if dir == "" {
		return nil, errors.New("account: credentials directory is required")
	}
	session, err := accountReadRustSession(filepath.Join(dir, "session.json"))
	if err != nil {
		return nil, err
	}
	identityPath := filepath.Join(dir, "device", "device.json")
	if _, err := os.Stat(identityPath); err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("account: read device identity: %w", err)
		}
		identityPath = filepath.Join(dir, "device.json")
	}
	identity, err := accountReadIdentityFile(identityPath)
	if err != nil {
		return nil, err
	}
	accountCert, err := accountReadCertificateFile(filepath.Join(dir, "account.pem"))
	if err != nil {
		return nil, err
	}
	deviceCert, err := accountReadCertificateFile(filepath.Join(dir, "device", "device-cert.pem"))
	if err != nil {
		return nil, err
	}
	return &Credentials{
		UserID:       session.UserID,
		CUserID:      session.CUserID,
		SSecurity:    session.SSecurity,
		ServiceToken: session.ServiceToken,
		DID:          identity.DID,
		PrivateKey:   identity.PrivateKey,
		AccountCert:  accountCert,
		DeviceCert:   deviceCert,
	}, nil
}

// accountStartLogin requests a fresh QR login session.
func accountStartLogin(ctx context.Context) (loginURL, pollURL string, expiresAt time.Time, err error) {
	body, resp, err := accountHTTP(ctx, http.MethodGet, accountLoginEndpoint, nil, accountUserAgent, 15*time.Second, nil)
	if err != nil {
		return "", "", time.Time{}, err
	}
	if resp.StatusCode != http.StatusOK {
		return "", "", time.Time{}, fmt.Errorf("account: login HTTP status %d", resp.StatusCode)
	}
	value, err := accountJSON(body)
	if err != nil {
		return "", "", time.Time{}, err
	}
	if err := accountCheckCode(value); err != nil {
		return "", "", time.Time{}, err
	}
	rawLogin, err := accountString(value, "loginUrl")
	if err != nil {
		return "", "", time.Time{}, err
	}
	rawPoll, err := accountString(value, "lp")
	if err != nil {
		return "", "", time.Time{}, err
	}
	login, err := accountURL(rawLogin)
	if err != nil {
		return "", "", time.Time{}, err
	}
	poll, err := accountURL(rawPoll)
	if err != nil {
		return "", "", time.Time{}, err
	}
	return login.String(), poll.String(), time.Now().Add(accountQRDuration(value["timeout"])), nil
}

// accountPollQR long-polls the login URL until the phone confirms the scan.
// Network errors, HTTP errors and unrelated codes are retried until the QR
// lifetime ends or ctx is canceled.
func accountPollQR(ctx context.Context, pollURL string, expiresAt time.Time) (map[string]any, error) {
	for {
		window, err := accountPollWindow(time.Now(), expiresAt)
		if err != nil {
			return nil, err
		}
		if value, ok := accountTryPoll(ctx, pollURL, window); ok {
			return value, nil
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := accountRetryWait(ctx, expiresAt); err != nil {
			return nil, err
		}
	}
}

func accountTryPoll(ctx context.Context, pollURL string, window time.Duration) (map[string]any, bool) {
	body, resp, err := accountHTTP(ctx, http.MethodGet, pollURL, nil, accountUserAgent, window, nil)
	if err != nil || resp.StatusCode != http.StatusOK {
		return nil, false
	}
	value, err := accountJSON(body)
	if err != nil {
		return nil, false
	}
	if err := accountCheckCode(value); err != nil {
		return nil, false
	}
	// The grant is only usable once every redeem field is present.
	if _, err := accountParseGrant(value); err != nil {
		return nil, false
	}
	return value, true
}

// accountPollWindow is the timeout of one long-poll request: the remaining QR
// lifetime, capped at 50s and rounded up to at least one second.
func accountPollWindow(now, expiresAt time.Time) (time.Duration, error) {
	remaining := expiresAt.Sub(now)
	if remaining <= 0 {
		return 0, errAccountQRExpired
	}
	if remaining > accountPollLimit {
		return accountPollLimit, nil
	}
	if remaining < time.Second {
		return time.Second, nil
	}
	return remaining, nil
}

// accountRetryWait sleeps for one second, or until the QR expires.
func accountRetryWait(ctx context.Context, expiresAt time.Time) error {
	wait := time.Second
	if remaining := time.Until(expiresAt); remaining < wait {
		wait = remaining
	}
	if wait <= 0 {
		return errAccountQRExpired
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// accountQRDuration clamps the login timeout reported by the server.
func accountQRDuration(value any) time.Duration {
	seconds := 300.0
	if number, ok := value.(json.Number); ok {
		if parsed, err := number.Float64(); err == nil {
			seconds = parsed
		}
	}
	if !(seconds >= 1) {
		seconds = 1
	}
	if seconds > 300 {
		seconds = 300
	}
	return time.Duration(seconds * float64(time.Second))
}

// accountGrant is the one-time authorization delivered by the long poll.
type accountGrant struct {
	SSecurity string
	Location  string
	Nonce     string
	UserID    string
	CUserID   string
}

func accountParseGrant(value map[string]any) (*accountGrant, error) {
	security, err := accountString(value, "ssecurity")
	if err != nil {
		return nil, err
	}
	location, err := accountString(value, "location")
	if err != nil {
		return nil, err
	}
	nonce, err := accountDecimal(value["nonce"])
	if err != nil {
		return nil, err
	}
	userID, err := accountDecimal(value["userId"])
	if err != nil {
		return nil, err
	}
	cUserID, err := accountString(value, "cUserId")
	if err != nil {
		return nil, err
	}
	if err := accountValidateSecurity(security); err != nil {
		return nil, err
	}
	return &accountGrant{
		SSecurity: security,
		Location:  location,
		Nonce:     nonce,
		UserID:    userID,
		CUserID:   cUserID,
	}, nil
}

// accountRedeemGrant exchanges the one-time grant for a serviceToken.
func accountRedeemGrant(ctx context.Context, value map[string]any) (*accountSession, error) {
	if err := accountCheckCode(value); err != nil {
		return nil, err
	}
	grant, err := accountParseGrant(value)
	if err != nil {
		return nil, err
	}
	sts, err := accountSTSURL(grant.Location)
	if err != nil {
		return nil, err
	}
	digest := sha1.Sum([]byte("nonce=" + grant.Nonce + "&" + grant.SSecurity))
	sign := base64.StdEncoding.EncodeToString(digest[:])
	separator := "&"
	if sts.RawQuery == "" {
		separator = ""
	}
	sts.RawQuery += separator + "clientSign=" + url.QueryEscape(sign)

	_, resp, err := accountHTTP(ctx, http.MethodGet, sts.String(), nil, accountUserAgent, 15*time.Second, nil)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("account: STS HTTP status %d", resp.StatusCode)
	}
	var token string
	for _, cookie := range resp.Cookies() {
		if cookie.Name == "serviceToken" && cookie.Value != "" {
			token = cookie.Value
			break
		}
	}
	if token == "" {
		return nil, errors.New("account: STS grant is expired, consumed, or rejected; no service token issued")
	}
	if err := accountValidateCookieValue(token); err != nil {
		return nil, err
	}
	if err := accountValidateCookieValue(grant.CUserID); err != nil {
		return nil, err
	}
	return &accountSession{
		UserID:       grant.UserID,
		CUserID:      grant.CUserID,
		SSecurity:    grant.SSecurity,
		ServiceToken: token,
	}, nil
}

// accountFetchCertificate performs one encrypted IDM call and returns
// result.cert.
func accountFetchCertificate(ctx context.Context, session *accountSession, path string, plaintext []byte) (string, error) {
	value, err := accountAPI(ctx, session, path, plaintext)
	if err != nil {
		return "", err
	}
	result, ok := value["result"].(map[string]any)
	if !ok {
		return "", errors.New("account: certificate response missing result")
	}
	cert, err := accountString(result, "cert")
	if err != nil {
		return "", err
	}
	return cert, nil
}

// accountLoadIdentity loads dir/device.json, generating and saving a P-256 key
// and four-byte DID when it does not exist yet.
func accountLoadIdentity(dir string) (*accountDeviceIdentity, error) {
	path := filepath.Join(dir, "device.json")
	data, err := os.ReadFile(path)
	if err == nil {
		return accountParseIdentity(data)
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("account: read device identity: %w", err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, errors.New("account: device key generation failed")
	}
	raw, err := key.Bytes()
	if err != nil {
		return nil, errors.New("account: device key generation failed")
	}
	var did [4]byte
	if _, err := io.ReadFull(rand.Reader, did[:]); err != nil {
		return nil, errors.New("account: device id generation failed")
	}
	identity := &accountDeviceIdentity{
		PrivateKey: base64.StdEncoding.EncodeToString(raw),
		DID:        base64.RawURLEncoding.EncodeToString(did[:]),
	}
	encoded, err := json.Marshal(identity)
	if err != nil {
		return nil, errors.New("account: device identity encoding failed")
	}
	if err := accountWritePrivate(path, encoded); err != nil {
		return nil, err
	}
	return identity, nil
}

func accountReadIdentityFile(path string) (*accountDeviceIdentity, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("account: read device identity: %w", err)
	}
	return accountParseIdentity(data)
}

func accountParseIdentity(data []byte) (*accountDeviceIdentity, error) {
	var identity accountDeviceIdentity
	if err := json.Unmarshal(data, &identity); err != nil {
		return nil, errors.New("account: invalid device identity")
	}
	raw, err := base64.StdEncoding.DecodeString(identity.PrivateKey)
	if err != nil || len(raw) != 32 {
		return nil, errors.New("account: invalid device key")
	}
	if _, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), raw); err != nil {
		return nil, errors.New("account: invalid device key")
	}
	did, err := base64.RawURLEncoding.DecodeString(identity.DID)
	if err != nil || len(did) != 4 {
		return nil, errors.New("account: invalid device id")
	}
	return &identity, nil
}

// accountWritePrivate writes a private file atomically with mode 0600.
func accountWritePrivate(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("account: create directory: %w", err)
	}
	temp, err := os.CreateTemp(dir, ".account-*")
	if err != nil {
		return fmt.Errorf("account: write private file: %w", err)
	}
	name := temp.Name()
	fail := func(wrapped error) error {
		temp.Close()
		os.Remove(name)
		return fmt.Errorf("account: write private file: %w", wrapped)
	}
	if err := temp.Chmod(0o600); err != nil {
		return fail(err)
	}
	if _, err := temp.Write(data); err != nil {
		return fail(err)
	}
	if err := temp.Sync(); err != nil {
		return fail(err)
	}
	if err := temp.Close(); err != nil {
		os.Remove(name)
		return fmt.Errorf("account: write private file: %w", err)
	}
	if err := os.Rename(name, path); err != nil {
		os.Remove(name)
		return fmt.Errorf("account: write private file: %w", err)
	}
	return nil
}

func accountReadRustSession(path string) (*accountRustSession, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("account: read session: %w", err)
	}
	var session accountRustSession
	if err := json.Unmarshal(data, &session); err != nil {
		return nil, errors.New("account: invalid private service session")
	}
	if session.SID != "" && session.SID != "miconnect" {
		return nil, errors.New("account: unexpected service identity")
	}
	if session.UserID == "" {
		return nil, errors.New("account: unexpected service identity")
	}
	if err := accountValidateSecurity(session.SSecurity); err != nil {
		return nil, err
	}
	if err := accountValidateCookieValue(session.ServiceToken); err != nil {
		return nil, err
	}
	if err := accountValidateCookieValue(session.CUserID); err != nil {
		return nil, err
	}
	return &session, nil
}

// accountReadCertificateFile reads a PEM certificate. Its contents are
// validated when the handshake uses it; the Rust client likewise only stores
// the bytes here.
func accountReadCertificateFile(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("account: read certificate: %w", err)
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return "", errors.New("account: invalid certificate file")
	}
	return string(data), nil
}

// accountValidateSecurity checks that ssecurity is standard base64.
func accountValidateSecurity(value string) error {
	if value == "" {
		return errors.New("account: invalid private security encoding")
	}
	if _, err := base64.StdEncoding.DecodeString(value); err != nil {
		return errors.New("account: invalid private security encoding")
	}
	return nil
}

// accountValidateCookieValue accepts only ASCII graphic characters, which
// keeps tokens from injecting extra cookie pairs or headers.
func accountValidateCookieValue(value string) error {
	if value == "" {
		return errors.New("account: invalid private cookie value")
	}
	for i := 0; i < len(value); i++ {
		if value[i] < 0x21 || value[i] > 0x7e || value[i] == ';' {
			return errors.New("account: invalid private cookie value")
		}
	}
	return nil
}

// accountURL validates a URL returned by the account service.
func accountURL(raw string) (*url.URL, error) {
	parsed, err := url.Parse(raw)
	if err != nil {
		return nil, errors.New("account: invalid account URL")
	}
	host := strings.ToLower(parsed.Hostname())
	if parsed.Scheme != "https" ||
		parsed.User != nil ||
		(host != "account.xiaomi.com" && !strings.HasSuffix(host, ".account.xiaomi.com")) ||
		!accountDefaultPort(parsed) {
		return nil, errors.New("account: unexpected account URL")
	}
	return parsed, nil
}

// accountSTSURL validates the one-time STS location from the grant.
func accountSTSURL(raw string) (*url.URL, error) {
	parsed, err := url.Parse(raw)
	if err != nil {
		return nil, errors.New("account: invalid STS URL")
	}
	if parsed.Scheme != "https" ||
		parsed.User != nil ||
		strings.ToLower(parsed.Hostname()) != accountSTSHost ||
		parsed.Path != "/sts" ||
		!accountDefaultPort(parsed) {
		return nil, errors.New("account: unexpected STS URL")
	}
	return parsed, nil
}

func accountDefaultPort(parsed *url.URL) bool {
	port := parsed.Port()
	return port == "" || port == "443"
}

// accountJSON parses a response body, stripping the optional &&&START&&&
// prefix the account service emits. Integers are kept as json.Number so
// 64-bit user ids survive.
func accountJSON(data []byte) (map[string]any, error) {
	data = bytes.TrimPrefix(data, []byte("&&&START&&&"))
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var value map[string]any
	if err := decoder.Decode(&value); err != nil {
		return nil, errors.New("account: invalid JSON response")
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return nil, errors.New("account: invalid JSON response")
	}
	return value, nil
}

func accountCheckCode(value map[string]any) error {
	number, ok := value["code"].(json.Number)
	if !ok {
		return errors.New("account: response has no code")
	}
	code, err := number.Int64()
	if err != nil {
		return errors.New("account: response has no code")
	}
	if code != 0 {
		return fmt.Errorf("account: service response code %d; details omitted", code)
	}
	return nil
}

func accountString(value map[string]any, key string) (string, error) {
	text, ok := value[key].(string)
	if !ok || text == "" {
		return "", errors.New("account: response missing required field")
	}
	return text, nil
}

// accountDecimal accepts a JSON integer or an all-digit string, mirroring the
// Rust client's handling of nonce and user ids.
func accountDecimal(value any) (string, error) {
	switch typed := value.(type) {
	case json.Number:
		text := typed.String()
		if text != "" && accountDigits(text) {
			return text, nil
		}
	case string:
		if typed != "" && accountDigits(typed) {
			return typed, nil
		}
	}
	return "", errors.New("account: invalid account integer")
}

func accountDigits(value string) bool {
	for i := 0; i < len(value); i++ {
		if value[i] < '0' || value[i] > '9' {
			return false
		}
	}
	return true
}

// accountHTTP performs one request with a bounded body and no redirects.
// Errors never include the URL, because URLs can carry one-time tokens.
func accountHTTP(ctx context.Context, method, rawURL string, body []byte, userAgent string, timeout time.Duration, headers map[string]string) ([]byte, *http.Response, error) {
	if timeout < time.Second {
		timeout = time.Second
	}
	if timeout > 60*time.Second {
		timeout = 60 * time.Second
	}
	requestContext, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	request, err := http.NewRequestWithContext(requestContext, method, rawURL, reader)
	if err != nil {
		return nil, nil, errors.New("account: invalid HTTP request")
	}
	request.Header.Set("User-Agent", userAgent)
	for name, value := range headers {
		request.Header.Set(name, value)
	}
	response, err := accountHTTPClient.Do(request)
	if err != nil {
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		return nil, nil, errors.New("account: HTTP request failed")
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, accountMaxBody+1))
	if err != nil {
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		return nil, nil, errors.New("account: HTTP response failed")
	}
	if len(data) > accountMaxBody {
		return nil, nil, errors.New("account: HTTP response too large")
	}
	return data, response, nil
}

// accountQRPNG renders the login URL as an 8px-per-module grayscale PNG with
// the standard four-module quiet zone.
func accountQRPNG(loginURL string) ([]byte, error) {
	code, err := qrcode.New(loginURL, qrcode.Medium)
	if err != nil {
		return nil, errors.New("account: QR code generation failed")
	}
	data, err := code.PNG(-8)
	if err != nil {
		return nil, errors.New("account: QR code encoding failed")
	}
	return data, nil
}

// accountAccountHash is base64url(sha256(did || userId)), without padding.
func accountAccountHash(did, userID string) string {
	digest := sha256.Sum256([]byte(did + userID))
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

// accountDeviceCN is the certificate subject required by lyra/getCert.
func accountDeviceCN(did, userID string) string {
	return "lyra." + accountAccountHash(did, userID) + "." + did + ".14"
}

// accountDeviceCertBody is the encrypted lyra/getCert payload, including the
// trailing newline the service expects.
func accountDeviceCertBody(identity *accountDeviceIdentity, csr string) ([]byte, error) {
	request := struct {
		DID        string `json:"did"`
		DeviceType int    `json:"deviceType"`
		CSR        string `json:"csr"`
		UniDID     string `json:"uniDid"`
		PreDID     string `json:"preDid"`
		PreUID     int    `json:"preUid"`
	}{
		DID:        identity.DID,
		DeviceType: 14,
		CSR:        csr,
		UniDID:     "",
		PreDID:     "",
		PreUID:     0,
	}
	body, err := json.Marshal(request)
	if err != nil {
		return nil, errors.New("account: device certificate request failed")
	}
	return append(body, '\n'), nil
}
