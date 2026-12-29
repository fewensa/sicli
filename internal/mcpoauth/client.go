package mcpoauth

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

var oauthHTTP = &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

type Client struct {
	Name, Endpoint, StateDir string
	mu                       sync.Mutex
	secrets                  map[string]bool
}

func (client *Client) Redact(text string) string {
	client.mu.Lock()
	defer client.mu.Unlock()
	for secret := range client.secrets {
		text = strings.ReplaceAll(text, secret, "***")
	}
	return text
}

func (client *Client) remember(token Token) {
	client.mu.Lock()
	defer client.mu.Unlock()
	if client.secrets == nil {
		client.secrets = make(map[string]bool)
	}
	for _, secret := range []string{token.AccessToken, token.RefreshToken} {
		if secret != "" {
			client.secrets[secret] = true
		}
	}
}

func (client *Client) Load() (Token, error) {
	data, err := os.ReadFile(filepath.Join(client.StateDir, nativeTokenFile))
	if os.IsNotExist(err) {
		for _, legacy := range []string{"tokens.json", filepath.Join("apps", client.Name, "instances", client.Name, "tokens.json")} {
			if _, err := os.Stat(filepath.Join(client.StateDir, legacy)); err == nil {
				return Token{}, fmt.Errorf("legacy OAuth tokens found; run %s auth login", client.Name)
			}
		}
		return Token{}, nil
	}
	if err != nil {
		return Token{}, err
	}
	var token Token
	if json.Unmarshal(data, &token) != nil {
		return Token{}, fmt.Errorf("invalid OAuth token file; run %s auth login", client.Name)
	}
	if token.Endpoint != client.Endpoint {
		return Token{}, nil
	}
	return token, nil
}

func (client *Client) locked(action func() error) error {
	if err := os.MkdirAll(client.StateDir, 0700); err != nil {
		return err
	}
	file, err := os.OpenFile(filepath.Join(client.StateDir, nativeTokenFile+".lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer file.Close()
	if err := lock(file); err != nil {
		return err
	}
	return action()
}

func (client *Client) Logout() error {
	return client.locked(func() error {
		err := os.Remove(filepath.Join(client.StateDir, nativeTokenFile))
		if os.IsNotExist(err) {
			return nil
		}
		return err
	})
}

func (client *Client) Save(token Token) error {
	return client.locked(func() error { return client.write(token) })
}

func (client *Client) write(token Token) error {
	file, err := os.CreateTemp(client.StateDir, ".oauth-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	err = json.NewEncoder(file).Encode(token)
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(file.Name(), filepath.Join(client.StateDir, nativeTokenFile))
}

func (client *Client) access(ctx context.Context, rejected string) (Token, error) {
	token, err := client.Load()
	if err != nil {
		return Token{}, err
	}
	if token.AccessToken == "" {
		return Token{}, fmt.Errorf("not logged in; run %s auth login", client.Name)
	}
	fresh := token.ExpiresAt.IsZero() || time.Until(token.ExpiresAt) > 30*time.Second
	if (rejected == "" && fresh) || (rejected != "" && token.AccessToken != rejected) {
		return token, nil
	}
	err = client.locked(func() error {
		current, err := client.Load()
		if err != nil {
			return err
		}
		if current.AccessToken == "" {
			return fmt.Errorf("missing access token")
		}
		if current != token {
			token = current
			return nil
		}
		if current.RefreshToken == "" || current.ClientID == "" || !validURL(current.TokenEndpoint) {
			return fmt.Errorf("missing refresh credentials")
		}
		if current.Resource == "" {
			current.Resource = client.Endpoint
		}
		form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {current.RefreshToken}, "client_id": {current.ClientID}, "resource": {current.Resource}}
		next, err := exchangeOAuthToken(ctx, oauthHTTP, current.TokenEndpoint, form)
		if err != nil {
			return err
		}
		current.AccessToken = next.AccessToken
		current.ExpiresAt = next.ExpiresAt
		current.UpdatedAt = time.Now().UTC()
		if next.RefreshToken != "" {
			current.RefreshToken = next.RefreshToken
		}
		token = current
		return client.write(current)
	})
	if err != nil {
		return Token{}, fmt.Errorf("OAuth refresh failed: %w; run %s auth login", err, client.Name)
	}
	return token, nil
}

func (client *Client) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.String() != client.Endpoint {
		if req.Body != nil {
			req.Body.Close()
		}
		return nil, fmt.Errorf("refusing to send credentials to another endpoint")
	}
	token, err := client.access(req.Context(), "")
	if err != nil {
		if req.Body != nil {
			req.Body.Close()
		}
		return nil, err
	}
	for attempt := 0; ; attempt++ {
		clone := req.Clone(req.Context())
		if attempt > 0 && req.Body != nil && req.Body != http.NoBody {
			if req.GetBody == nil {
				return nil, fmt.Errorf("cannot replay request body")
			}
			clone.Body, err = req.GetBody()
			if err != nil {
				return nil, err
			}
		}
		client.remember(token)
		clone.Header.Set("Authorization", "Bearer "+token.AccessToken)
		resp, err := http.DefaultTransport.RoundTrip(clone)
		if err != nil || resp.StatusCode != http.StatusUnauthorized {
			return resp, err
		}
		resp.Body.Close()
		if attempt > 0 {
			return nil, fmt.Errorf("OAuth authorization rejected; run %s auth login", client.Name)
		}
		token, err = client.access(req.Context(), token.AccessToken)
		if err != nil {
			return nil, err
		}
	}
}
