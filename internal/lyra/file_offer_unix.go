//go:build !windows

package lyra

import (
	"os"
	"syscall"
)

func openPinnedRegularFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
}

func fingerprintFileInfo(info os.FileInfo) (fileFingerprint, bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fileFingerprint{}, false
	}
	return fileFingerprint{
		dev:       uint64(st.Dev),
		ino:       uint64(st.Ino),
		size:      info.Size(),
		mtimeSec:  int64(st.Mtim.Sec),
		mtimeNsec: int64(st.Mtim.Nsec),
	}, true
}

func pathMatchesFingerprint(info os.FileInfo, fp fileFingerprint) bool {
	current, ok := fingerprintFileInfo(info)
	if !ok {
		return false
	}
	return current.dev == fp.dev && current.ino == fp.ino
}
