// Package netcuprt binds the Netcup SCP OpenAPI 3.1 spec to Restish with OAuth2 device-code auth.
package netcuprt

import (
	"bytes"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/fewensa/sicli/internal/authflow"
	"github.com/fewensa/sicli/internal/contextflow"
	"github.com/pelletier/go-toml/v2"
)

const (
	DefaultBaseURL     = "https://www.servercontrolpanel.de/scp-core"
	DefaultIssuer      = "https://www.servercontrolpanel.de/realms/scp"
	DefaultClientID    = "scp"
	AuthModeDevice     = "device"
	AuthModeToken      = "token"
	AuthType           = "netcup-oauth"
	securitySchemeName = "netcupOAuth"
)

var contextManager = contextflow.New("netcup", "NETCUP_CONTEXT")

// FileConfig stores per-context Netcup SCP configuration and OAuth2 credentials.
type FileConfig struct {
	BaseURL  string      `toml:"base_url,omitempty"`
	Issuer   string      `toml:"issuer,omitempty"`
	ClientID string      `toml:"client_id,omitempty"`
	Auth     *AuthConfig `toml:"auth,omitempty"`
}

// AuthConfig holds OAuth2 tokens stored at mode 0600.
type AuthConfig struct {
	Mode         string `toml:"mode,omitempty"`
	AccessToken  string `toml:"access_token,omitempty"`
	RefreshToken string `toml:"refresh_token,omitempty"`
	TokenType    string `toml:"token_type,omitempty"`
	ExpiresAt    string `toml:"expires_at,omitempty"`
}

// Credentials captures resolved credentials and their source.
type Credentials struct {
	Mode         string
	AccessToken  string
	RefreshToken string
	TokenType    string
	ExpiresAt    time.Time
	Source       string
}

// Session holds the effective Netcup SCP session for a single CLI invocation.
type Session struct {
	BaseURL          string
	BaseURLSource    string
	Issuer           string
	IssuerSource     string
	ClientID         string
	SpecURL          string
	ConfigPath       string
	Credentials      Credentials
	HasCredentials   bool
	CredentialSource string
}

// ConfigPathFor returns the config.toml path for a selected context.
func ConfigPathFor(selection contextflow.Selection) string {
	if strings.TrimSpace(selection.ConfigDir) == "" {
		return ""
	}
	return filepath.Join(selection.ConfigDir, "config.toml")
}

// LoadFileConfig reads a Netcup config.toml, returning an empty config if absent.
func LoadFileConfig(path string) (FileConfig, error) {
	if strings.TrimSpace(path) == "" {
		return FileConfig{}, nil
	}
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return FileConfig{}, nil
		}
		return FileConfig{}, fmt.Errorf("stat netcup config: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return FileConfig{}, fmt.Errorf("netcup config must not be a symlink: %s", path)
	}
	if !info.Mode().IsRegular() {
		return FileConfig{}, fmt.Errorf("netcup config must be a regular file: %s", path)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return FileConfig{}, fmt.Errorf("netcup config permissions must be 0600 or stricter: %s", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return FileConfig{}, fmt.Errorf("read netcup config: %w", err)
	}
	var cfg FileConfig
	if err := toml.Unmarshal(data, &cfg); err != nil {
		return FileConfig{}, fmt.Errorf("parse netcup config: %w", err)
	}
	return cfg, nil
}

// SaveFileConfig writes config.toml atomically with owner-only permissions.
func SaveFileConfig(path string, cfg FileConfig) error {
	if strings.TrimSpace(path) == "" {
		return errors.New("netcup config path is required")
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create netcup config dir: %w", err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(dir, 0o700); err != nil {
			return fmt.Errorf("chmod netcup config dir: %w", err)
		}
	}
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("netcup config must not be a symlink: %s", path)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("netcup config must be a regular file: %s", path)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("stat netcup config: %w", err)
	}

	var buf bytes.Buffer
	if err := toml.NewEncoder(&buf).Encode(cfg); err != nil {
		return fmt.Errorf("encode netcup config: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".config.toml.*.tmp")
	if err != nil {
		return fmt.Errorf("create temp netcup config: %w", err)
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if runtime.GOOS != "windows" {
		if err := tmp.Chmod(0o600); err != nil {
			_ = tmp.Close()
			return fmt.Errorf("chmod temp netcup config: %w", err)
		}
	}
	if _, err := tmp.Write(buf.Bytes()); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp netcup config: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp netcup config: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("replace netcup config: %w", err)
	}
	return nil
}

// ClearAuthConfig clears stored OAuth tokens while preserving non-secret settings.
func ClearAuthConfig(path string) error {
	cfg, err := LoadFileConfig(path)
	if err != nil {
		return err
	}
	cfg.Auth = nil
	if cfg.BaseURL == "" && cfg.Issuer == "" && cfg.ClientID == "" {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove netcup config: %w", err)
		}
		return nil
	}
	return SaveFileConfig(path, cfg)
}

// NormalizeEndpointURL validates HTTPS (or localhost HTTP) and trims trailing slashes.
func NormalizeEndpointURL(raw string) (string, error) {
	u, err := authflow.NormalizeBaseURL(raw)
	if err != nil {
		return "", err
	}
	return strings.TrimRight(u, "/"), nil
}

func allowedScheme(u *url.URL) bool {
	if u == nil {
		return false
	}
	if strings.EqualFold(u.Scheme, "https") {
		return true
	}
	if !strings.EqualFold(u.Scheme, "http") {
		return false
	}
	host := strings.ToLower(u.Hostname())
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

// EnvironmentAuthPresent reports whether env token overrides are active.
func EnvironmentAuthPresent() bool {
	return strings.TrimSpace(os.Getenv("NETCUP_ACCESS_TOKEN")) != "" ||
		strings.TrimSpace(os.Getenv("NETCUP_REFRESH_TOKEN")) != ""
}

// LoadSession resolves configuration, endpoints, and credentials for selection.
func LoadSession(selection contextflow.Selection, baseOverride string, baseOverrideSet bool) (Session, error) {
	cfgPath := ConfigPathFor(selection)
	file, err := LoadFileConfig(cfgPath)
	if err != nil {
		return Session{}, err
	}

	baseURL := DefaultBaseURL
	baseSource := "default"
	if strings.TrimSpace(file.BaseURL) != "" {
		baseURL = strings.TrimSpace(file.BaseURL)
		baseSource = "config"
	}
	if envBase := strings.TrimSpace(os.Getenv("NETCUP_BASE_URL")); envBase != "" {
		baseURL = envBase
		baseSource = "env"
	}
	if baseOverrideSet {
		baseURL = strings.TrimSpace(baseOverride)
		baseSource = "flag"
	}
	baseURL, err = NormalizeEndpointURL(baseURL)
	if err != nil {
		return Session{}, fmt.Errorf("invalid Netcup Base URL: %w", err)
	}

	issuer := DefaultIssuer
	issuerSource := "default"
	if strings.TrimSpace(file.Issuer) != "" {
		issuer = strings.TrimSpace(file.Issuer)
		issuerSource = "config"
	}
	if envIssuer := strings.TrimSpace(os.Getenv("NETCUP_ISSUER")); envIssuer != "" {
		issuer = envIssuer
		issuerSource = "env"
	}
	issuer, err = NormalizeEndpointURL(issuer)
	if err != nil {
		return Session{}, fmt.Errorf("invalid Netcup OIDC issuer: %w", err)
	}

	clientID := DefaultClientID
	if strings.TrimSpace(file.ClientID) != "" {
		clientID = strings.TrimSpace(file.ClientID)
	}
	if envClient := strings.TrimSpace(os.Getenv("NETCUP_CLIENT_ID")); envClient != "" {
		clientID = envClient
	}

	specURL := strings.TrimSpace(os.Getenv("NETCUP_SPEC_URL"))
	if specURL != "" {
		specURL, err = NormalizeEndpointURL(specURL)
		if err != nil {
			return Session{}, fmt.Errorf("NETCUP_SPEC_URL: %w", err)
		}
	}

	session := Session{
		BaseURL:       baseURL,
		BaseURLSource: baseSource,
		Issuer:        issuer,
		IssuerSource:  issuerSource,
		ClientID:      clientID,
		SpecURL:       specURL,
		ConfigPath:    cfgPath,
	}

	if envAccess := strings.TrimSpace(os.Getenv("NETCUP_ACCESS_TOKEN")); envAccess != "" {
		session.Credentials = Credentials{
			Mode:        AuthModeToken,
			AccessToken: envAccess,
			TokenType:   "Bearer",
			Source:      "env:NETCUP_ACCESS_TOKEN",
		}
		session.HasCredentials = true
		session.CredentialSource = session.Credentials.Source
	} else if envRefresh := strings.TrimSpace(os.Getenv("NETCUP_REFRESH_TOKEN")); envRefresh != "" {
		session.Credentials = Credentials{
			Mode:         AuthModeToken,
			RefreshToken: envRefresh,
			TokenType:    "Bearer",
			Source:       "env:NETCUP_REFRESH_TOKEN",
		}
		session.HasCredentials = true
		session.CredentialSource = session.Credentials.Source
	} else if file.Auth != nil && (strings.TrimSpace(file.Auth.AccessToken) != "" || strings.TrimSpace(file.Auth.RefreshToken) != "") {
		var exp time.Time
		if rawExp := strings.TrimSpace(file.Auth.ExpiresAt); rawExp != "" {
			if parsed, perr := time.Parse(time.RFC3339, rawExp); perr == nil {
				exp = parsed
			}
		}
		mode := strings.TrimSpace(file.Auth.Mode)
		if mode == "" {
			if strings.TrimSpace(file.Auth.RefreshToken) != "" {
				mode = AuthModeDevice
			} else {
				mode = AuthModeToken
			}
		}
		session.Credentials = Credentials{
			Mode:         mode,
			AccessToken:  strings.TrimSpace(file.Auth.AccessToken),
			RefreshToken: strings.TrimSpace(file.Auth.RefreshToken),
			TokenType:    strings.TrimSpace(file.Auth.TokenType),
			ExpiresAt:    exp,
			Source:       "config",
		}
		session.HasCredentials = true
		session.CredentialSource = "config"
	}

	return session, nil
}
