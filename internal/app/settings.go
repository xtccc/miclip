package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/xtccc/miclip/internal/lyra"
)

// settings is the app's small persistent preference file in the data dir.
type settings struct {
	CrossSubnetDiscovery bool     `json:"crossSubnetDiscovery"`
	CrossSubnetCIDRs     []string `json:"crossSubnetCIDRs,omitempty"`
}

func settingsPath(dir string) string {
	return filepath.Join(dir, "settings.json")
}

func loadSettings(dir string, logf func(string, ...any)) settings {
	var s settings
	if dir == "" {
		return s
	}
	data, err := os.ReadFile(settingsPath(dir))
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) && logf != nil {
			logf("MiClip: read settings: %v", err)
		}
		return s
	}
	if err := json.Unmarshal(data, &s); err != nil {
		if logf != nil {
			logf("MiClip: parse settings: %v", err)
		}
		return settings{}
	}
	normalized, err := lyra.ParseCrossSubnetCIDRs(joinCIDRs(s.CrossSubnetCIDRs))
	if err != nil {
		if logf != nil {
			logf("MiClip: ignoring invalid saved cross-subnet CIDRs: %v", err)
		}
		s.CrossSubnetCIDRs = nil
	} else {
		s.CrossSubnetCIDRs = normalized
	}
	return s
}

func saveSettings(dir string, s settings, logf func(string, ...any)) error {
	if dir == "" {
		return nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp, err := os.CreateTemp(dir, ".settings-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	remove := func() { _ = os.Remove(name) }
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		remove()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		remove()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		remove()
		return err
	}
	if err := tmp.Close(); err != nil {
		remove()
		return err
	}
	if err := os.Rename(name, settingsPath(dir)); err != nil {
		remove()
		return fmt.Errorf("写入设置失败：%w", err)
	}
	return nil
}

func joinCIDRs(cidrs []string) string {
	return strings.Join(cidrs, ", ")
}
