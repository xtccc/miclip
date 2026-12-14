package lyra

// Native Mi Share (miLyraShare / miLyraShareTransfer) capability names and
// service advertisement helpers. Mirrors vendor/mi-clip/src/networking.rs.

const (
	shareServiceDiscovery = "miLyraShare"
	shareServiceTransfer  = "miLyraShareTransfer"

	// sharePCService is the service this computer advertises; phone-initiated
	// transfers name it on their logical channel.
	sharePCService    = "com.xiaomi.hyperConnect:miLyraShareTransfer"
	sharePhoneService = "com.miui.mishare.connectivity:miLyraShareTransfer"

	sharePCPackage    = "com.xiaomi.hyperConnect"
	sharePhonePackage = "com.miui.mishare.connectivity"

	shareClipboardServiceMilink = "com.milink.service:universalClipboard"
	shareClipboardServiceHC     = "com.xiaomi.hyperConnect:universalClipboard"

	// shareTrust is the logical channel trust level used by file channels.
	shareTrust = 48
	// shareTimeoutMS is the logical Sync timeout advertised for file channels.
	shareTimeoutMS = 15000
)

// localServices returns every service the networking probe advertises:
// the two native Mi Share services that make this computer visible in the
// phone's share sheet, plus universalClipboard for clipboard sync. The
// clipboard entry is kept last because existing parsers read the last
// repeated service field.
func localServices() []struct {
	name string
	pkg  string
	data []byte
} {
	return []struct {
		name string
		pkg  string
		data []byte
	}{
		{name: shareServiceDiscovery, pkg: sharePCPackage, data: []byte{0, 0, 0, 0, 0, 0, 0, 1}},
		{name: shareServiceTransfer, pkg: sharePCPackage, data: nil},
		{name: "universalClipboard", pkg: "com.milink.service", data: []byte{0}},
	}
}

// isClipboardFileService reports whether a file-channel service name belongs
// to the clipboard file path (path A), which this package does not handle.
func isClipboardFileService(service string) bool {
	return service == shareClipboardServiceMilink || service == shareClipboardServiceHC
}
