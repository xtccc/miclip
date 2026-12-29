//go:build windows

package main

import (
	"fmt"
	"log"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows/registry"
)

const contextMenuKey = `Software\Classes\AllFilesystemObjects\shell\MiClipSend`

// registerContextMenu ensures Explorer's right-click menu has the "send to
// phone" entry for files and folders under the current user. The installer
// registers it too; refreshing on startup repairs the executable path and
// covers installs updated in place without rerunning the installer.
func registerContextMenu() {
	exe, err := os.Executable()
	if err != nil {
		log.Printf("MiClip: context menu: executable path: %v", err)
		return
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	key, _, err := registry.CreateKey(registry.CURRENT_USER, contextMenuKey, registry.SET_VALUE)
	if err != nil {
		log.Printf("MiClip: context menu: create key: %v", err)
		return
	}
	defer key.Close()
	icon := exe + ",0"
	if err := key.SetStringValue("MUIVerb", "发送到手机 (MiClip)"); err != nil {
		log.Printf("MiClip: context menu: label: %v", err)
	}
	if err := key.SetStringValue("Icon", icon); err != nil {
		log.Printf("MiClip: context menu: icon: %v", err)
	}
	cmdKey, _, err := registry.CreateKey(registry.CURRENT_USER, contextMenuKey+`\command`, registry.SET_VALUE)
	if err != nil {
		log.Printf("MiClip: context menu: create command key: %v", err)
		return
	}
	defer cmdKey.Close()
	command := fmt.Sprintf(`"%s" --send-files "%%1"`, exe)
	if err := cmdKey.SetStringValue("", command); err != nil {
		log.Printf("MiClip: context menu: command: %v", err)
	}
}
