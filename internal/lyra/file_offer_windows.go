//go:build windows

package lyra

import "os"

func openPinnedRegularFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY, 0)
}

func fingerprintFileInfo(info os.FileInfo) (fileFingerprint, bool) {
	if info == nil || !info.Mode().IsRegular() {
		return fileFingerprint{}, false
	}
	return fileFingerprint{
		size:      info.Size(),
		mtimeSec:  info.ModTime().Unix(),
		mtimeNsec: int64(info.ModTime().Nanosecond()),
	}, true
}

func pathMatchesFingerprint(info os.FileInfo, fp fileFingerprint) bool {
	current, ok := fingerprintFileInfo(info)
	if !ok {
		return false
	}
	return current.size == fp.size && current.mtimeSec == fp.mtimeSec && current.mtimeNsec == fp.mtimeNsec
}
