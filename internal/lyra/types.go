// Package lyra implements the Xiaomi HyperConnect (Lyra) clipboard protocol.
//
// The wire format and credential flow are documented in ../../docs/protocol.md.
package lyra

import (
	"encoding/json"
	"os"
	"path/filepath"
)

// Credentials is everything needed to talk to the phone without scanning again.
// It is the Go equivalent of the Rust client's session.json + device/ directory.
type Credentials struct {
	UserID       string `json:"userId"`
	CUserID      string `json:"cUserId"`
	SSecurity    string `json:"ssecurity"`
	ServiceToken string `json:"serviceToken"`

	// DID is the four-byte device id, base64url without padding.
	DID string `json:"did"`
	// PrivateKey is the P-256 device key, base64 (32 bytes).
	PrivateKey string `json:"privateKey"`

	AccountCert string `json:"accountCert"`
	DeviceCert  string `json:"deviceCert"`
}

// CredentialsPath is where the Go client keeps its account state.
func CredentialsPath(dir string) string {
	return filepath.Join(dir, "credentials.json")
}

func LoadCredentials(path string) (*Credentials, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Credentials
	if err := json.Unmarshal(data, &c); err != nil {
		return nil, err
	}
	if c.UserID == "" || c.ServiceToken == "" || c.PrivateKey == "" {
		return nil, os.ErrInvalid
	}
	return &c, nil
}

func SaveCredentials(path string, c *Credentials) error {
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}

// DeviceHealth reports whether an authenticated device session is
// exchanging traffic. A stale session is still connected at the transport
// level but has not produced any packet within the stale threshold.
type DeviceHealth string

const (
	DeviceHealthHealthy DeviceHealth = "healthy"
	DeviceHealthStale   DeviceHealth = "stale"
)

// Device is one phone or tablet discovered on the LAN.
type Device struct {
	ID        string
	Name      string
	Model     string
	Address   string
	Connected bool
	Health    DeviceHealth
	// Online is true while the device has an authenticated, connected
	// session, or while mDNS announcements or session packets were seen
	// within the online TTL. A disconnected device stays online until that
	// TTL expires so brief reconnects do not flicker the UI.
	Online bool
}

// Status is what the UI shows about the sync engine.
type Status struct {
	Devices   []Device
	LastError string
}

// SharePhase is the state of one native Mi Share transfer.
type SharePhase string

const (
	// ShareRequested: an incoming share request was authenticated and the
	// channel is being negotiated.
	ShareRequested SharePhase = "requested"
	// ShareOffer: the phone's manifest was validated; Files lists names.
	ShareOffer SharePhase = "offer"
	// ShareReceiving: file bytes are arriving (Transferred/Total).
	ShareReceiving SharePhase = "receiving"
	// ShareWaiting: an outgoing manifest was sent; the phone must accept.
	ShareWaiting SharePhase = "waiting"
	// ShareSending: outgoing file bytes are being streamed.
	ShareSending SharePhase = "sending"
	// ShareFileDone: the phone confirmed one file was saved.
	ShareFileDone SharePhase = "file_done"
	// ShareCompleted: every file was verified; Files holds final paths.
	ShareCompleted SharePhase = "completed"
	// ShareFailed: the transfer ended with Err.
	ShareFailed SharePhase = "failed"
	// ShareCancelled: the transfer was cancelled by the user or connection.
	ShareCancelled SharePhase = "cancelled"
)

// ShareEvent reports native Mi Share progress. It is delivered on arbitrary
// goroutines, one event per significant transition; callbacks must not block.
type ShareEvent struct {
	TargetID    string
	Direction   string // "in" = phone -> computer, "out" = computer -> phone
	Phase       SharePhase
	File        string
	Files       []string
	FileIndex   int
	FileCount   int
	Transferred uint64
	Total       uint64
	Err         error
}

// Options wires the protocol to the app. Callbacks may run on any goroutine and
// must not block for long.
type Options struct {
	Credentials *Credentials

	// OnText receives text copied on the phone (already decrypted).
	OnText func(text string)
	// OnFiles receives local paths offered by the phone; the client downloads
	// them into ReceiveDir first.
	OnFiles func(paths []string)
	// OnShare receives progress for native Mi Share transfers (both phone ->
	// computer receipts and computer -> phone sends).
	OnShare func(ShareEvent)
	// OnStatus reports discovery and session changes.
	OnStatus func(Status)
	// Logf is optional; it receives one line per connection event.
	Logf func(format string, args ...any)
	// DebugFrames logs every received frame body when set (diagnostics).
	DebugFrames bool
	// ReceiveDir receives files shared by the phone. Defaults to ~/Downloads.
	ReceiveDir string
	// EndpointCachePath is the JSON file that remembers the last LAN
	// endpoints between runs so startup can retry them before mDNS answers.
	// Empty disables the cache.
	EndpointCachePath string
	// CrossSubnetDiscovery enables opt-in unicast mDNS probing of
	// CrossSubnetCIDRs for phones on other subnets.
	CrossSubnetDiscovery bool
	// CrossSubnetCIDRs is the validated CIDR list used by cross-subnet
	// discovery. Empty falls back to each cached IPv4 endpoint's /24.
	CrossSubnetCIDRs []string
}
