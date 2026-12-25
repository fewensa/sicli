package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/fewensa/sicli/internal/mcpnative"
)

const nativeTokenFile = "oauth_token.json"

type nativeOAuthToken struct {
	Endpoint      string    `json:"endpoint"`
	AccessToken   string    `json:"access_token"`
	RefreshToken  string    `json:"refresh_token,omitempty"`
	TokenEndpoint string    `json:"token_endpoint,omitempty"`
	ClientID      string    `json:"client_id,omitempty"`
	ExpiresAt     time.Time `json:"expires_at,omitempty"`
	UpdatedAt     time.Time `json:"updated_at"`
}

type oauthProtectedResource struct {
	AuthorizationServers []string `json:"authorization_servers"`
	ScopesSupported      []string `json:"scopes_supported"`
}

type oauthAuthServerMetadata struct {
	AuthorizationEndpoint string   `json:"authorization_endpoint"`
	TokenEndpoint         string   `json:"token_endpoint"`
	RegistrationEndpoint  string   `json:"registration_endpoint"`
	ScopesSupported       []string `json:"scopes_supported"`
}

func runNativeOpenPencil(ctx context.Context, serverURL, stateDir string, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || (len(args) == 1 && (args[0] == "-h" || args[0] == "--help" || args[0] == "help")) {
		printNativeOpenPencilHelp(stdout)
		return 0
	}
	if len(args) == 1 && (args[0] == "--version" || args[0] == "-V" || args[0] == "version") {
		fmt.Fprintf(stdout, "openpencil %s (%s)\n", version, commit)
		return 0
	}
	if args[0] == "auth" {
		if err := runNativeAuth(ctx, serverURL, stateDir, args[1:], stdout, stderr); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		return 0
	}

	tok, err := loadAndRefreshToken(ctx, serverURL, stateDir)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if tok.AccessToken == "" {
		fmt.Fprintln(stderr, "OpenPencil is not logged in; run 'openpencil auth login [--endpoint URL]'")
		return 1
	}
	code, err := mcpnative.Run(ctx, mcpnative.Config{
		Endpoint:    serverURL,
		BearerToken: tok.AccessToken,
		Name:        "openpencil",
		About:       "OpenPencil Cloud MCP CLI",
		Version:     version + " (" + commit + ")",
		Redact: func(s string) string {
			if tok.AccessToken != "" {
				s = strings.ReplaceAll(s, tok.AccessToken, "***")
			}
			if tok.RefreshToken != "" {
				s = strings.ReplaceAll(s, tok.RefreshToken, "***")
			}
			return s
		},
	}, args, stdout, stderr)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return code
}

func printNativeOpenPencilHelp(out io.Writer) {
	fmt.Fprint(out, `OpenPencil Cloud MCP CLI

Use '--context NAME' (or 'openpencil context use NAME') to isolate workspaces and servers.
Run 'openpencil auth login [--endpoint URL]', then 'openpencil tool list --json' to discover tools and their input schemas.

Usage: openpencil [OPTIONS] <COMMAND>

Commands:
  auth login|status|logout         Authenticate with OpenPencil Cloud via OAuth
  context list|current|use         Select a saved context
  ls                               List available MCP tools
  inspect TOOL                     Inspect a tool's input schema
  tool list --json                 List tools and their input schemas as JSON
  tool call TOOL --args-json JSON  Call a tool with JSON input (or use --args-file)
  TOOL [OPTIONS]                   Call a tool directly
  --version                        Print the version
`)
}

func runNativeAuth(ctx context.Context, serverURL, stateDir string, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 || hasHelpFlag(args) {
		fmt.Fprintln(stdout, "Usage:\n  openpencil auth login [--endpoint URL]\n  openpencil auth status\n  openpencil auth logout")
		return nil
	}
	switch args[0] {
	case "status":
		tok, err := loadNativeToken(stateDir)
		if err != nil {
			return err
		}
		if tok.AccessToken == "" || (tok.Endpoint != "" && tok.Endpoint != serverURL) {
			fmt.Fprintf(stdout, "state: logged_out\nendpoint: %s\n", serverURL)
			return nil
		}
		fmt.Fprintf(stdout, "state: logged_in\nendpoint: %s\n", serverURL)
		if !tok.ExpiresAt.IsZero() {
			fmt.Fprintf(stdout, "expires: %s\n", tok.ExpiresAt.UTC().Format(time.RFC3339))
		}
		return nil

	case "logout":
		err := os.Remove(filepath.Join(stateDir, nativeTokenFile))
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		fmt.Fprintln(stdout, "Logged out of OpenPencil.")
		return nil

	case "login":
		return runNativeOAuthLogin(ctx, serverURL, stateDir, stdout, stderr)

	default:
		return fmt.Errorf("unknown auth subcommand: %s", args[0])
	}
}

func runNativeOAuthLogin(ctx context.Context, serverURL, stateDir string, stdout, stderr io.Writer) error {
	httpClient := &http.Client{Timeout: 30 * time.Second}
	meta, scopes, err := discoverOAuthMetadata(ctx, httpClient, serverURL)
	if err != nil {
		return err
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("could not start local OAuth callback listener: %w", err)
	}
	defer listener.Close()
	redirectURI := fmt.Sprintf("http://%s/callback", listener.Addr().String())

	clientID, err := registerOAuthClient(ctx, httpClient, meta.RegistrationEndpoint, redirectURI)
	if err != nil {
		return err
	}

	verifier := randomBase64URL(32)
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	state := randomBase64URL(24)

	authURL, err := url.Parse(meta.AuthorizationEndpoint)
	if err != nil {
		return fmt.Errorf("invalid authorization endpoint: %w", err)
	}
	q := authURL.Query()
	q.Set("response_type", "code")
	q.Set("client_id", clientID)
	q.Set("redirect_uri", redirectURI)
	q.Set("state", state)
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")
	if len(scopes) > 0 {
		q.Set("scope", strings.Join(scopes, " "))
	}
	authURL.RawQuery = q.Encode()

	codeCh := make(chan string, 1)
	errCh := make(chan error, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("/callback", func(w http.ResponseWriter, r *http.Request) {
		if errParam := r.URL.Query().Get("error"); errParam != "" {
			errDesc := r.URL.Query().Get("error_description")
			http.Error(w, "Authentication failed: "+errParam, http.StatusBadRequest)
			select {
			case errCh <- fmt.Errorf("OAuth error: %s %s", errParam, errDesc):
			default:
			}
			return
		}
		if r.URL.Query().Get("state") != state {
			http.Error(w, "Invalid OAuth state", http.StatusBadRequest)
			return
		}
		code := r.URL.Query().Get("code")
		if code == "" {
			http.Error(w, "Missing authorization code", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, "<html><body><h3>OpenPencil authentication complete.</h3><p>You may close this tab and return to the terminal.</p></body></html>")
		select {
		case codeCh <- code:
		default:
		}
	})
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(listener) }()
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	fmt.Fprintf(stderr, "Open this URL in your browser to authenticate:\n  %s\n", authURL.String())
	_ = openBrowser(authURL.String())

	loginCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	var authCode string
	select {
	case authCode = <-codeCh:
	case err := <-errCh:
		return err
	case <-loginCtx.Done():
		return fmt.Errorf("OAuth login timed out waiting for browser callback")
	}

	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {authCode},
		"redirect_uri":  {redirectURI},
		"client_id":     {clientID},
		"code_verifier": {verifier},
	}
	tok, err := exchangeOAuthToken(ctx, httpClient, meta.TokenEndpoint, form)
	if err != nil {
		return err
	}
	tok.Endpoint = serverURL
	tok.TokenEndpoint = meta.TokenEndpoint
	tok.ClientID = clientID
	tok.UpdatedAt = time.Now().UTC()
	if err := saveNativeToken(stateDir, tok); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Logged in to OpenPencil (%s).\n", serverURL)
	return nil
}

func discoverOAuthMetadata(ctx context.Context, client *http.Client, serverURL string) (oauthAuthServerMetadata, []string, error) {
	u, err := url.Parse(serverURL)
	if err != nil {
		return oauthAuthServerMetadata{}, nil, err
	}
	origin := u.Scheme + "://" + u.Host
	var pr oauthProtectedResource
	_ = fetchJSON(ctx, client, origin+"/.well-known/oauth-protected-resource", &pr)

	var meta oauthAuthServerMetadata
	candidates := []string{origin + "/.well-known/oauth-authorization-server"}
	for _, as := range pr.AuthorizationServers {
		as = strings.TrimRight(as, "/")
		candidates = append(candidates, as+"/.well-known/oauth-authorization-server", as+"/.well-known/openid-configuration")
	}
	var lastErr error
	for _, cand := range candidates {
		if err := fetchJSON(ctx, client, cand, &meta); err == nil && meta.AuthorizationEndpoint != "" && meta.TokenEndpoint != "" {
			scopes := pr.ScopesSupported
			if len(scopes) == 0 {
				scopes = meta.ScopesSupported
			}
			return meta, scopes, nil
		} else if err != nil {
			lastErr = err
		}
	}
	return oauthAuthServerMetadata{}, nil, fmt.Errorf("could not discover OpenPencil OAuth metadata: %v", lastErr)
}

func registerOAuthClient(ctx context.Context, client *http.Client, regEndpoint, redirectURI string) (string, error) {
	if regEndpoint == "" {
		return "", fmt.Errorf("OAuth server does not advertise a registration_endpoint")
	}
	body, _ := json.Marshal(map[string]any{
		"client_name":                "openpencil-cli",
		"redirect_uris":              []string{redirectURI},
		"grant_types":                []string{"authorization_code", "refresh_token"},
		"response_types":             []string{"code"},
		"token_endpoint_auth_method": "none",
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, regEndpoint, strings.NewReader(string(body)))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("OAuth dynamic client registration failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("OAuth client registration returned HTTP %d", resp.StatusCode)
	}
	var res struct {
		ClientID string `json:"client_id"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&res); err != nil || res.ClientID == "" {
		return "", fmt.Errorf("OAuth client registration returned no client_id")
	}
	return res.ClientID, nil
}

func exchangeOAuthToken(ctx context.Context, client *http.Client, tokenEndpoint string, form url.Values) (nativeOAuthToken, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nativeOAuthToken{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nativeOAuthToken{}, fmt.Errorf("OAuth token request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nativeOAuthToken{}, fmt.Errorf("OAuth token endpoint returned HTTP %d", resp.StatusCode)
	}
	var raw struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		ExpiresIn    int64  `json:"expires_in"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&raw); err != nil || raw.AccessToken == "" {
		return nativeOAuthToken{}, fmt.Errorf("OAuth token endpoint returned no access_token")
	}
	tok := nativeOAuthToken{
		AccessToken:  raw.AccessToken,
		RefreshToken: raw.RefreshToken,
	}
	if raw.ExpiresIn > 0 {
		tok.ExpiresAt = time.Now().UTC().Add(time.Duration(raw.ExpiresIn) * time.Second)
	}
	return tok, nil
}

func loadAndRefreshToken(ctx context.Context, serverURL, stateDir string) (nativeOAuthToken, error) {
	tok, err := loadNativeToken(stateDir)
	if err != nil || tok.AccessToken == "" {
		return tok, err
	}
	if tok.Endpoint != "" && tok.Endpoint != serverURL {
		return nativeOAuthToken{}, nil
	}
	if !tok.ExpiresAt.IsZero() && time.Now().UTC().Add(30*time.Second).After(tok.ExpiresAt) && tok.RefreshToken != "" && tok.TokenEndpoint != "" {
		form := url.Values{
			"grant_type":    {"refresh_token"},
			"refresh_token": {tok.RefreshToken},
			"client_id":     {tok.ClientID},
		}
		refreshed, err := exchangeOAuthToken(ctx, &http.Client{Timeout: 30 * time.Second}, tok.TokenEndpoint, form)
		if err == nil {
			refreshed.Endpoint = serverURL
			refreshed.TokenEndpoint = tok.TokenEndpoint
			refreshed.ClientID = tok.ClientID
			if refreshed.RefreshToken == "" {
				refreshed.RefreshToken = tok.RefreshToken
			}
			refreshed.UpdatedAt = time.Now().UTC()
			_ = saveNativeToken(stateDir, refreshed)
			return refreshed, nil
		}
	}
	return tok, nil
}

func loadNativeToken(stateDir string) (nativeOAuthToken, error) {
	data, err := os.ReadFile(filepath.Join(stateDir, nativeTokenFile))
	if err != nil {
		if os.IsNotExist(err) {
			return nativeOAuthToken{}, nil
		}
		return nativeOAuthToken{}, err
	}
	var tok nativeOAuthToken
	if err := json.Unmarshal(data, &tok); err != nil {
		return nativeOAuthToken{}, err
	}
	return tok, nil
}

func saveNativeToken(stateDir string, tok nativeOAuthToken) error {
	if err := ensureStateDir(stateDir); err != nil {
		return err
	}
	data, err := json.MarshalIndent(tok, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return os.WriteFile(filepath.Join(stateDir, nativeTokenFile), data, 0o600)
}

func fetchJSON(ctx context.Context, client *http.Client, targetURL string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d from %s", resp.StatusCode, targetURL)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 256<<10)).Decode(out)
}

func randomBase64URL(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func openBrowser(targetURL string) error {
	switch runtime.GOOS {
	case "windows":
		return exec.Command("rundll32", "url.dll,FileProtocolHandler", targetURL).Start()
	case "darwin":
		return exec.Command("open", targetURL).Start()
	default:
		return exec.Command("xdg-open", targetURL).Start()
	}
}
