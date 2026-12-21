package netcuprt

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/fewensa/sicli/internal/authflow"
	restishauth "github.com/rest-sh/restish/v2/auth"
)

const expirySkew = 60 * time.Second

// OAuthHandler attaches a fresh Netcup SCP bearer token and enforces NETCUP_WRITE_MODE.
type OAuthHandler struct {
	mu      sync.Mutex
	Session Session
	Client  *http.Client
	Now     func() time.Time
}

func (*OAuthHandler) Parameters() []restishauth.Param { return nil }

func (*OAuthHandler) SupportsForce() {}

func (a *OAuthHandler) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

func (a *OAuthHandler) Authenticate(ctx context.Context, req *http.Request, ac restishauth.AuthContext) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	baseURL := strings.TrimSpace(a.Session.BaseURL)
	if baseURL == "" {
		baseURL = strings.TrimSpace(ac.BaseURL)
	}
	if req != nil {
		if !allowedScheme(req.URL) {
			return fmt.Errorf("netcup requests must use HTTPS (HTTP is allowed for localhost and 127.0.0.1)")
		}
		if err := authflow.RequestUnderBaseURL(req.URL, baseURL); err != nil {
			return fmt.Errorf("refusing to attach Netcup credentials: %w", err)
		}
	}
	if err := enforceWriteMode(req.Method, req.URL.Path, os.Getenv("NETCUP_WRITE_MODE")); err != nil {
		return err
	}
	if ac.Force && isWriteMethod(req.Method) {
		return fmt.Errorf("netcup %s request returned unauthorized; automatic retry is disabled for writes because the outcome is uncertain", strings.ToUpper(req.Method))
	}

	// Allow unauthenticated public endpoints (ping, maintenance, encryption-keys)
	// when no credentials are configured, while still attaching tokens if logged in.
	if !a.Session.HasCredentials {
		if isPublicReadPath(req.Method, req.URL.Path) {
			return nil
		}
		return fmt.Errorf("netcup authentication is not configured; run %q or set NETCUP_REFRESH_TOKEN / NETCUP_ACCESS_TOKEN", "netcup auth login")
	}

	token, err := a.ensureAccessToken(ctx, ac.Force)
	if err != nil {
		return err
	}

	if isWriteMethod(req.Method) {
		req.GetBody = nil
	}
	req.Header.Set("Authorization", "Bearer "+token)
	return nil
}

func (a *OAuthHandler) ensureAccessToken(ctx context.Context, forceRefresh bool) (string, error) {
	creds := a.Session.Credentials
	needsRefresh := forceRefresh || strings.TrimSpace(creds.AccessToken) == ""
	if !needsRefresh && !creds.ExpiresAt.IsZero() && !a.now().Add(expirySkew).Before(creds.ExpiresAt) {
		needsRefresh = true
	}
	if !needsRefresh && creds.ExpiresAt.IsZero() {
		if claims, ok := DecodeJWTClaims(creds.AccessToken); ok && claims.Exp > 0 {
			exp := time.Unix(claims.Exp, 0)
			if !a.now().Add(expirySkew).Before(exp) {
				needsRefresh = true
			}
		}
	}

	if !needsRefresh {
		return strings.TrimSpace(creds.AccessToken), nil
	}
	if strings.TrimSpace(creds.RefreshToken) == "" {
		if strings.TrimSpace(creds.AccessToken) != "" && !forceRefresh {
			return strings.TrimSpace(creds.AccessToken), nil
		}
		return "", fmt.Errorf("netcup access token expired and no refresh token is available; run %q", "netcup auth login")
	}

	tok, err := RefreshAccessToken(ctx, a.Client, a.Session.Issuer, a.Session.ClientID, creds.RefreshToken)
	if err != nil {
		return "", err
	}
	a.Session.Credentials.AccessToken = strings.TrimSpace(tok.AccessToken)
	if strings.TrimSpace(tok.RefreshToken) != "" {
		a.Session.Credentials.RefreshToken = strings.TrimSpace(tok.RefreshToken)
	}
	if strings.TrimSpace(tok.TokenType) != "" {
		a.Session.Credentials.TokenType = strings.TrimSpace(tok.TokenType)
	} else if a.Session.Credentials.TokenType == "" {
		a.Session.Credentials.TokenType = "Bearer"
	}
	if tok.ExpiresIn > 0 {
		a.Session.Credentials.ExpiresAt = a.now().UTC().Add(time.Duration(tok.ExpiresIn) * time.Second)
	} else if claims, ok := DecodeJWTClaims(tok.AccessToken); ok && claims.Exp > 0 {
		a.Session.Credentials.ExpiresAt = time.Unix(claims.Exp, 0).UTC()
	}

	// Persist refreshed tokens when credentials originate from config.toml.
	if a.Session.CredentialSource == "config" && a.Session.ConfigPath != "" {
		if cfg, loadErr := LoadFileConfig(a.Session.ConfigPath); loadErr == nil {
			if cfg.Auth == nil {
				cfg.Auth = &AuthConfig{Mode: a.Session.Credentials.Mode}
			}
			cfg.Auth.AccessToken = a.Session.Credentials.AccessToken
			cfg.Auth.RefreshToken = a.Session.Credentials.RefreshToken
			cfg.Auth.TokenType = a.Session.Credentials.TokenType
			if !a.Session.Credentials.ExpiresAt.IsZero() {
				cfg.Auth.ExpiresAt = a.Session.Credentials.ExpiresAt.UTC().Format(time.RFC3339)
			}
			_ = SaveFileConfig(a.Session.ConfigPath, cfg)
		}
	}
	return a.Session.Credentials.AccessToken, nil
}

func isPublicReadPath(method, path string) bool {
	if strings.ToUpper(strings.TrimSpace(method)) != http.MethodGet {
		return false
	}
	return strings.HasSuffix(path, "/api/ping") ||
		strings.HasSuffix(path, "/api/v1/maintenance") ||
		strings.HasSuffix(path, "/api/v1/encryption-keys")
}

func enforceWriteMode(method, path, rawMode string) error {
	mode := strings.ToLower(strings.TrimSpace(rawMode))
	if mode == "" {
		mode = "readonly"
	}
	method = strings.ToUpper(strings.TrimSpace(method))
	readMethod := method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions
	writeMethod := method == http.MethodPost || method == http.MethodPut || method == http.MethodPatch
	deleteMethod := method == http.MethodDelete || destructivePath(method, path)
	if deleteMethod {
		readMethod = false
		writeMethod = false
	}

	switch mode {
	case "readonly":
		if readMethod {
			return nil
		}
	case "write":
		if readMethod || writeMethod {
			return nil
		}
	case "destructive":
		if readMethod || writeMethod || deleteMethod {
			return nil
		}
	default:
		return fmt.Errorf("invalid NETCUP_WRITE_MODE %q: expected readonly, write, or destructive", rawMode)
	}
	return fmt.Errorf("netcup %s %s request is blocked by NETCUP_WRITE_MODE=%s", method, path, mode)
}

func destructivePath(method, path string) bool {
	if strings.ToUpper(method) == http.MethodGet || strings.ToUpper(method) == http.MethodHead || strings.ToUpper(method) == http.MethodOptions {
		return false
	}
	lower := strings.ToLower(path)
	if strings.HasSuffix(lower, ":format") ||
		strings.HasSuffix(lower, "/image") ||
		strings.HasSuffix(lower, "/user-image") ||
		strings.HasSuffix(lower, "/revert") {
		return true
	}
	for _, part := range strings.Split(lower, "/") {
		switch part {
		case "delete", "purge", "clear", "revoke":
			return true
		}
	}
	return false
}

func isWriteMethod(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}
