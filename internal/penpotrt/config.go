package penpotrt

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/fewensa/sicli/internal/authflow"
	"github.com/pelletier/go-toml/v2"
)

const defaultBaseURL = "https://design.penpot.app"
const streamPath = "/mcp/stream"

type config struct {
	BaseURL       string `toml:"base_url,omitempty"`
	Email         string `toml:"email,omitempty"`
	AccessToken   string `toml:"access_token,omitempty"`
	AccessTokenID string `toml:"access_token_id,omitempty"`
	Token         string `toml:"mcp_token,omitempty"`
}

func normalizeBaseURL(raw string) (string, error) {
	base, err := authflow.NormalizeBaseURL(raw)
	if err != nil {
		return "", err
	}
	u, err := url.Parse(base)
	if err != nil || u.Hostname() == "" || u.ForceQuery {
		return "", fmt.Errorf("invalid Penpot base URL")
	}
	if u.Scheme == "http" && u.Hostname() != "localhost" && u.Hostname() != "127.0.0.1" {
		return "", fmt.Errorf("Penpot HTTP requires localhost or 127.0.0.1")
	}
	return base, nil
}

func (c config) baseURL(override string) (string, string, error) {
	raw, source := override, "flag"
	if raw == "" {
		raw, source = strings.TrimSpace(os.Getenv("PENPOT_BASE_URL")), authflow.SourceEnvironment
	}
	if raw == "" {
		raw, source = c.BaseURL, authflow.SourceConfig
	}
	if raw == "" {
		raw, source = defaultBaseURL, authflow.SourceDefault
	}
	base, err := normalizeBaseURL(raw)
	return base, source, err
}

func checkPrivate(info os.FileInfo, dir bool) error {
	validType := info.Mode().IsRegular()
	mode := os.FileMode(0o600)
	if dir {
		validType, mode = info.IsDir(), 0o700
	}
	if !validType {
		return fmt.Errorf("Penpot %s must have mode %04o or stricter and cannot be a symlink", info.Name(), mode)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&^mode != 0 {
		return fmt.Errorf("Penpot %s must have mode %04o or stricter and cannot be a symlink", info.Name(), mode)
	}
	return nil
}

func loadConfig(path string) (config, error) {
	var c config
	info, err := os.Lstat(filepath.Dir(path))
	if errors.Is(err, os.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return c, err
	}
	if err := checkPrivate(info, true); err != nil {
		return c, err
	}
	info, err = os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return c, err
	}
	if err := checkPrivate(info, false); err != nil {
		return c, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	if err := toml.Unmarshal(data, &c); err != nil {
		return config{}, fmt.Errorf("invalid Penpot config TOML")
	}
	if c.BaseURL != "" {
		c.BaseURL, err = normalizeBaseURL(c.BaseURL)
	}
	if err != nil {
		return config{}, fmt.Errorf("invalid Penpot instance in config")
	}
	// Credentials without a saved instance stay unbound when the default changes.
	return c, nil
}

func saveConfig(path string, c config) error {
	data, err := toml.Marshal(c)
	if err != nil {
		return fmt.Errorf("could not encode Penpot config")
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".config-*.toml")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	defer file.Close()
	if _, err := file.Write(data); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Rename(file.Name(), path)
}
