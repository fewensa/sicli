package netcuprt

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/fewensa/sicli/internal/authflow"
	"github.com/fewensa/sicli/internal/contextflow"
)

// AuthIO controls interactive prompts and output for auth commands.
type AuthIO = authflow.IO

func defaultAuthIO() AuthIO {
	return authflow.DefaultIO()
}

// MaybeRunAuthWithContext handles `netcup auth ...` before Restish sees argv.
func MaybeRunAuthWithContext(args []string, selection contextflow.Selection, baseOverride string, baseOverrideSet bool, authIO AuthIO) (handled bool, err error) {
	authArgs, handled, err := authflow.LocalCommandArgs(args, "auth")
	if err != nil || !handled {
		return handled, err
	}
	return true, RunAuthWithContext(authArgs, authIO, selection, baseOverride, baseOverrideSet, nil)
}

// RunAuthWithContext executes auth login/status/whoami/logout.
func RunAuthWithContext(args []string, authIO AuthIO, selection contextflow.Selection, baseOverride string, baseOverrideSet bool, client *http.Client) error {
	authIO = authIO.Normalize()
	if len(args) == 0 || authflow.IsHelpArg(args[0]) {
		fmt.Fprint(authIO.Stdout, authHelpText())
		return nil
	}
	switch args[0] {
	case "login":
		return runAuthLogin(args[1:], authIO, selection, baseOverride, baseOverrideSet, client)
	case "status":
		return runAuthStatus(args[1:], authIO, selection, baseOverride, baseOverrideSet)
	case "whoami":
		return runAuthWhoami(args[1:], authIO, selection, baseOverride, baseOverrideSet, client)
	case "logout":
		return runAuthLogout(args[1:], authIO, selection)
	default:
		return fmt.Errorf("unknown auth command %q\n\n%s", args[0], authHelpText())
	}
}

func authHelpText() string {
	return `Usage:
  netcup auth login [--mode device|token]
  netcup auth status
  netcup auth whoami
  netcup auth logout

Authenticate against Netcup SCP using OAuth2 Device-Code Flow (default) or an interactive token prompt.
Credentials are stored at $XDG_CONFIG_HOME/sicli/netcup/config.toml (mode 0600) and are never accepted on argv.
`
}

func loginHelpText() string {
	return `Usage:
  netcup auth login [--mode device|token]

Modes:
  device   OAuth2 Device-Code Flow via Netcup Keycloak (default; opens browser verification URL)
  token    Enter an existing Netcup SCP offline refresh token interactively (hidden prompt)
`
}

func runAuthLogin(args []string, authIO AuthIO, selection contextflow.Selection, baseOverride string, baseOverrideSet bool, client *http.Client) error {
	mode := AuthModeDevice
	for i := 0; i < len(args); i++ {
		switch {
		case authflow.IsHelpArg(args[i]):
			fmt.Fprint(authIO.Stdout, loginHelpText())
			return nil
		case args[i] == "--mode":
			if i+1 >= len(args) {
				return fmt.Errorf("--mode requires a value")
			}
			mode = strings.TrimSpace(args[i+1])
			i++
		case strings.HasPrefix(args[i], "--mode="):
			mode = strings.TrimSpace(strings.TrimPrefix(args[i], "--mode="))
		case args[i] == "--token" || args[i] == "--refresh-token" || args[i] == "--access-token":
			return fmt.Errorf("%s is not supported; secrets are never accepted on argv", args[i])
		default:
			return fmt.Errorf("unknown login flag %q", args[i])
		}
	}

	session, err := LoadSession(selection, baseOverride, baseOverrideSet)
	if err != nil {
		return err
	}

	switch mode {
	case AuthModeDevice:
		return loginDevice(authIO, selection, session, client)
	case AuthModeToken:
		return loginToken(authIO, selection, session, client)
	default:
		return fmt.Errorf("unsupported login mode %q: expected device or token", mode)
	}
}

func loginDevice(authIO AuthIO, selection contextflow.Selection, session Session, client *http.Client) error {
	ctx := context.Background()
	dev, err := StartDeviceAuth(ctx, client, session.Issuer, session.ClientID)
	if err != nil {
		return err
	}

	fmt.Fprintln(authIO.Stdout, "To authorize netcup CLI, open this URL in your browser and approve access:")
	if strings.TrimSpace(dev.VerificationURIComplete) != "" {
		fmt.Fprintf(authIO.Stdout, "\n  %s\n\n", dev.VerificationURIComplete)
	} else {
		fmt.Fprintf(authIO.Stdout, "\n  URL:  %s\n  Code: %s\n\n", dev.VerificationURI, dev.UserCode)
	}
	if strings.TrimSpace(dev.UserCode) != "" && strings.TrimSpace(dev.VerificationURIComplete) != "" {
		fmt.Fprintf(authIO.Stdout, "Verification code: %s\n", dev.UserCode)
	}
	fmt.Fprintln(authIO.Stdout, "Waiting for authorization...")

	tok, err := PollDeviceToken(ctx, client, session.Issuer, session.ClientID, dev)
	if err != nil {
		return err
	}

	cfg, err := LoadFileConfig(ConfigPathFor(selection))
	if err != nil {
		return err
	}
	if session.BaseURL != DefaultBaseURL {
		cfg.BaseURL = session.BaseURL
	}
	if session.Issuer != DefaultIssuer {
		cfg.Issuer = session.Issuer
	}
	if session.ClientID != DefaultClientID {
		cfg.ClientID = session.ClientID
	}
	expiresAt := ""
	if tok.ExpiresIn > 0 {
		expiresAt = time.Now().UTC().Add(time.Duration(tok.ExpiresIn) * time.Second).Format(time.RFC3339)
	} else if claims, ok := DecodeJWTClaims(tok.AccessToken); ok && claims.Exp > 0 {
		expiresAt = time.Unix(claims.Exp, 0).UTC().Format(time.RFC3339)
	}
	tokenType := strings.TrimSpace(tok.TokenType)
	if tokenType == "" {
		tokenType = "Bearer"
	}
	cfg.Auth = &AuthConfig{
		Mode:         AuthModeDevice,
		AccessToken:  strings.TrimSpace(tok.AccessToken),
		RefreshToken: strings.TrimSpace(tok.RefreshToken),
		TokenType:    tokenType,
		ExpiresAt:    expiresAt,
	}
	if err := SaveFileConfig(ConfigPathFor(selection), cfg); err != nil {
		return err
	}

	claims, ok := DecodeJWTClaims(tok.AccessToken)
	if ok && (claims.Subject != "" || claims.PreferredUsername != "") {
		fmt.Fprintf(authIO.Stdout, "Authorized and saved credentials (user_id=%s, username=%s).\n", claims.Subject, claims.PreferredUsername)
	} else {
		fmt.Fprintln(authIO.Stdout, "Authorized and saved credentials.")
	}
	return nil
}

func loginToken(authIO AuthIO, selection contextflow.Selection, session Session, client *http.Client) error {
	refreshToken, err := authflow.PromptSecret(authIO, "Netcup SCP Refresh Token: ")
	if err != nil {
		return err
	}
	refreshToken = strings.TrimSpace(refreshToken)
	if refreshToken == "" {
		return fmt.Errorf("refresh token is required")
	}

	tok, err := RefreshAccessToken(context.Background(), client, session.Issuer, session.ClientID, refreshToken)
	if err != nil {
		return err
	}
	effectiveRefresh := refreshToken
	if strings.TrimSpace(tok.RefreshToken) != "" {
		effectiveRefresh = strings.TrimSpace(tok.RefreshToken)
	}
	expiresAt := ""
	if tok.ExpiresIn > 0 {
		expiresAt = time.Now().UTC().Add(time.Duration(tok.ExpiresIn) * time.Second).Format(time.RFC3339)
	} else if claims, ok := DecodeJWTClaims(tok.AccessToken); ok && claims.Exp > 0 {
		expiresAt = time.Unix(claims.Exp, 0).UTC().Format(time.RFC3339)
	}
	tokenType := strings.TrimSpace(tok.TokenType)
	if tokenType == "" {
		tokenType = "Bearer"
	}

	cfg, err := LoadFileConfig(ConfigPathFor(selection))
	if err != nil {
		return err
	}
	if session.BaseURL != DefaultBaseURL {
		cfg.BaseURL = session.BaseURL
	}
	if session.Issuer != DefaultIssuer {
		cfg.Issuer = session.Issuer
	}
	if session.ClientID != DefaultClientID {
		cfg.ClientID = session.ClientID
	}
	cfg.Auth = &AuthConfig{
		Mode:         AuthModeToken,
		AccessToken:  strings.TrimSpace(tok.AccessToken),
		RefreshToken: effectiveRefresh,
		TokenType:    tokenType,
		ExpiresAt:    expiresAt,
	}
	if err := SaveFileConfig(ConfigPathFor(selection), cfg); err != nil {
		return err
	}
	fmt.Fprintln(authIO.Stdout, "Credentials verified and saved.")
	return nil
}

type statusOutput struct {
	Configured       bool   `json:"configured"`
	Context          string `json:"context"`
	ContextSource    string `json:"context_source,omitempty"`
	ConfigPath       string `json:"config_path,omitempty"`
	BaseURL          string `json:"base_url,omitempty"`
	BaseURLSource    string `json:"base_url_source,omitempty"`
	Issuer           string `json:"issuer,omitempty"`
	Mode             string `json:"mode,omitempty"`
	CredentialSource string `json:"credential_source,omitempty"`
	HasRefreshToken  bool   `json:"has_refresh_token"`
	TokenExpiresAt   string `json:"token_expires_at,omitempty"`
	UserID           string `json:"user_id,omitempty"`
	Username         string `json:"username,omitempty"`
}

func runAuthStatus(args []string, authIO AuthIO, selection contextflow.Selection, baseOverride string, baseOverrideSet bool) error {
	if len(args) != 0 {
		return fmt.Errorf("auth status does not accept arguments")
	}
	session, err := LoadSession(selection, baseOverride, baseOverrideSet)
	if err != nil {
		return err
	}
	out := statusOutput{
		Configured:       session.HasCredentials,
		Context:          selection.Name,
		ContextSource:    selection.Source,
		ConfigPath:       session.ConfigPath,
		BaseURL:          session.BaseURL,
		BaseURLSource:    session.BaseURLSource,
		Issuer:           session.Issuer,
		HasRefreshToken:  strings.TrimSpace(session.Credentials.RefreshToken) != "",
		CredentialSource: session.CredentialSource,
	}
	if session.HasCredentials {
		out.Mode = session.Credentials.Mode
		if !session.Credentials.ExpiresAt.IsZero() {
			out.TokenExpiresAt = session.Credentials.ExpiresAt.UTC().Format(time.RFC3339)
		}
		if claims, ok := DecodeJWTClaims(session.Credentials.AccessToken); ok {
			out.UserID = claims.Subject
			out.Username = claims.PreferredUsername
			if out.TokenExpiresAt == "" && claims.Exp > 0 {
				out.TokenExpiresAt = time.Unix(claims.Exp, 0).UTC().Format(time.RFC3339)
			}
		}
	}
	enc := json.NewEncoder(authIO.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}

type whoamiOutput struct {
	UserID         string `json:"user_id,omitempty"`
	Username       string `json:"username,omitempty"`
	Email          string `json:"email,omitempty"`
	TokenExpiresAt string `json:"token_expires_at,omitempty"`
	BaseURL        string `json:"base_url"`
	Context        string `json:"context"`
}

func runAuthWhoami(args []string, authIO AuthIO, selection contextflow.Selection, baseOverride string, baseOverrideSet bool, client *http.Client) error {
	if len(args) != 0 {
		return fmt.Errorf("auth whoami does not accept arguments")
	}
	session, err := LoadSession(selection, baseOverride, baseOverrideSet)
	if err != nil {
		return err
	}
	if !session.HasCredentials {
		return fmt.Errorf("netcup authentication is not configured; run %q", "netcup auth login")
	}
	handler := &OAuthHandler{Session: session, Client: client}
	token, err := handler.ensureAccessToken(context.Background(), false)
	if err != nil {
		return err
	}
	claims, _ := DecodeJWTClaims(token)
	out := whoamiOutput{
		UserID:   claims.Subject,
		Username: claims.PreferredUsername,
		Email:    claims.Email,
		BaseURL:  session.BaseURL,
		Context:  selection.Name,
	}
	if !handler.Session.Credentials.ExpiresAt.IsZero() {
		out.TokenExpiresAt = handler.Session.Credentials.ExpiresAt.UTC().Format(time.RFC3339)
	} else if claims.Exp > 0 {
		out.TokenExpiresAt = time.Unix(claims.Exp, 0).UTC().Format(time.RFC3339)
	}
	enc := json.NewEncoder(authIO.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}

func runAuthLogout(args []string, authIO AuthIO, selection contextflow.Selection) error {
	if len(args) != 0 {
		return fmt.Errorf("auth logout does not accept arguments")
	}
	if err := ClearAuthConfig(ConfigPathFor(selection)); err != nil {
		return err
	}
	fmt.Fprintln(authIO.Stdout, "Credentials removed.")
	if EnvironmentAuthPresent() {
		fmt.Fprintln(authIO.Stderr, "warning: NETCUP_ACCESS_TOKEN or NETCUP_REFRESH_TOKEN is still set in the environment")
	}
	return nil
}
