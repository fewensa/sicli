package mcpoauth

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
	"slices"
	"strings"
	"time"
)

const nativeTokenFile = "oauth_token.json"

type Token struct {
	Resource      string    `json:"resource"`
	Endpoint      string    `json:"endpoint"`
	AccessToken   string    `json:"access_token"`
	RefreshToken  string    `json:"refresh_token,omitempty"`
	TokenEndpoint string    `json:"token_endpoint,omitempty"`
	ClientID      string    `json:"client_id,omitempty"`
	ExpiresAt     time.Time `json:"expires_at,omitempty"`
	UpdatedAt     time.Time `json:"updated_at"`
}

type oauthProtectedResource struct {
	Resource             string   `json:"resource"`
	AuthorizationServers []string `json:"authorization_servers"`
	ScopesSupported      []string `json:"scopes_supported"`
}

type oauthAuthServerMetadata struct {
	Issuer                string   `json:"issuer"`
	Resource              string   `json:"-"`
	AuthorizationEndpoint string   `json:"authorization_endpoint"`
	TokenEndpoint         string   `json:"token_endpoint"`
	RegistrationEndpoint  string   `json:"registration_endpoint"`
	ScopesSupported       []string `json:"scopes_supported"`
}

func (client *Client) Login(ctx context.Context, openBrowser func(string) error, stderr io.Writer) error {
	serverURL := client.Endpoint
	httpClient := oauthHTTP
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

	clientID, err := registerOAuthClient(ctx, httpClient, meta.RegistrationEndpoint, redirectURI, client.Name)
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
	q.Set("resource", meta.Resource)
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
		if r.URL.Query().Get("state") != state {
			http.Error(w, "Invalid OAuth state", http.StatusBadRequest)
			return
		}
		if issuer := r.URL.Query().Get("iss"); issuer != "" && meta.Issuer != "" && issuer != meta.Issuer {
			http.Error(w, "Invalid OAuth issuer", http.StatusBadRequest)
			return
		}
		if errParam := r.URL.Query().Get("error"); errParam != "" {
			http.Error(w, "Authentication failed", http.StatusBadRequest)
			select {
			case errCh <- fmt.Errorf("OAuth authorization denied"):
			default:
			}
			return
		}
		code := r.URL.Query().Get("code")
		if code == "" {
			http.Error(w, "Missing authorization code", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, "<html><body><h3>Authentication complete.</h3><p>You may close this tab and return to the terminal.</p></body></html>")
		select {
		case codeCh <- code:
		default:
		}
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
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
		"resource":      {meta.Resource},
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
	tok.Resource = meta.Resource
	return client.Save(tok)
}

func validURL(raw string) bool {
	target, err := url.Parse(raw)
	if err != nil || target.Hostname() == "" || target.User != nil || target.Fragment != "" {
		return false
	}
	return target.Scheme == "https" || target.Scheme == "http" && (target.Hostname() == "localhost" || net.ParseIP(target.Hostname()).IsLoopback())
}

func discoverOAuthMetadata(ctx context.Context, client *http.Client, serverURL string) (oauthAuthServerMetadata, []string, error) {
	if !validURL(serverURL) {
		return oauthAuthServerMetadata{}, nil, fmt.Errorf("invalid MCP endpoint")
	}
	endpoint, _ := url.Parse(serverURL)
	origin := endpoint.Scheme + "://" + endpoint.Host
	root := origin + "/.well-known/oauth-protected-resource"
	var resource oauthProtectedResource
	for _, candidate := range slices.Compact([]string{root + strings.TrimSuffix(endpoint.EscapedPath(), "/"), root}) {
		var found oauthProtectedResource
		if fetchJSON(ctx, client, candidate, &found) == nil && (found.Resource != "" || len(found.AuthorizationServers) > 0) {
			resource = found
			break
		}
	}
	if resource.Resource == "" {
		resource.Resource = serverURL
	}
	if !validURL(resource.Resource) {
		return oauthAuthServerMetadata{}, nil, fmt.Errorf("invalid OAuth resource")
	}
	for _, issuer := range append(resource.AuthorizationServers, origin) {
		if !validURL(issuer) {
			continue
		}
		parsed, _ := url.Parse(issuer)
		base := parsed.Scheme + "://" + parsed.Host
		path := strings.TrimSuffix(parsed.EscapedPath(), "/")
		candidates := []string{
			base + "/.well-known/oauth-authorization-server" + path,
			base + "/.well-known/openid-configuration" + path,
			base + path + "/.well-known/openid-configuration",
		}
		for _, candidate := range slices.Compact(candidates) {
			var meta oauthAuthServerMetadata
			if fetchJSON(ctx, client, candidate, &meta) != nil || (meta.Issuer != "" && meta.Issuer != issuer) {
				continue
			}
			if !validURL(meta.AuthorizationEndpoint) || !validURL(meta.TokenEndpoint) || !validURL(meta.RegistrationEndpoint) {
				continue
			}
			scopes := resource.ScopesSupported
			if len(scopes) == 0 {
				scopes = meta.ScopesSupported
			}
			if slices.Contains(meta.ScopesSupported, "offline_access") && !slices.Contains(scopes, "offline_access") {
				scopes = append(scopes, "offline_access")
			}
			meta.Resource = resource.Resource
			return meta, scopes, nil
		}
	}
	return oauthAuthServerMetadata{}, nil, fmt.Errorf("could not discover OAuth server metadata with dynamic registration")
}

func registerOAuthClient(ctx context.Context, client *http.Client, regEndpoint, redirectURI, name string) (string, error) {
	if regEndpoint == "" {
		return "", fmt.Errorf("OAuth server does not advertise a registration_endpoint")
	}
	body, _ := json.Marshal(map[string]any{
		"client_name":                name,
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

func exchangeOAuthToken(ctx context.Context, client *http.Client, tokenEndpoint string, form url.Values) (Token, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return Token{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return Token{}, fmt.Errorf("OAuth token request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return Token{}, fmt.Errorf("OAuth token endpoint returned HTTP %d", resp.StatusCode)
	}
	var raw struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		ExpiresIn    int64  `json:"expires_in"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&raw); err != nil || raw.AccessToken == "" {
		return Token{}, fmt.Errorf("OAuth token endpoint returned no access_token")
	}
	tok := Token{
		AccessToken:  raw.AccessToken,
		RefreshToken: raw.RefreshToken,
	}
	if raw.ExpiresIn > 0 {
		tok.ExpiresAt = time.Now().UTC().Add(time.Duration(raw.ExpiresIn) * time.Second)
	}
	return tok, nil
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
