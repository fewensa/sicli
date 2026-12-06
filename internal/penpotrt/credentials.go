package penpotrt

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

type accessToken struct {
	ID             string     `json:"id"`
	Type           string     `json:"type"`
	Token          string     `json:"token"`
	ExpiresAt      *time.Time `json:"expiresAt"`
	ExpiresAtKebab *time.Time `json:"expires-at"`
}

var errInvalidPAT = errors.New("Penpot did not authenticate the Personal Access Token")

func (c rpcClient) profileEmail(ctx context.Context) (string, error) {
	var profile struct {
		ID    string `json:"id"`
		Email string `json:"email"`
	}
	if err := c.call(ctx, "get-profile", struct{}{}, &profile); err != nil {
		var status rpcStatusError
		if errors.As(err, &status) && (status.status == http.StatusUnauthorized || status.status == http.StatusForbidden) {
			return "", errInvalidPAT
		}
		return "", err
	}
	// get-profile also succeeds for anonymous requests.
	if profile.ID == "00000000-0000-0000-0000-000000000000" || (profile.ID == "" && profile.Email == "") {
		return "", errInvalidPAT
	}
	return profile.Email, nil
}

func (c rpcClient) configureMCP(ctx context.Context) (string, error) {
	var tokens []accessToken
	if err := c.call(ctx, "get-access-tokens", struct{}{}, &tokens); err != nil {
		return "", err
	}
	now := time.Now()
	var token string
	for _, entry := range tokens {
		expires := entry.ExpiresAt
		if expires == nil {
			expires = entry.ExpiresAtKebab
		}
		if entry.Type == "mcp" && strings.TrimSpace(entry.Token) != "" && (expires == nil || expires.After(now)) {
			token = entry.Token
			break
		}
	}
	if token == "" {
		var created accessToken
		if err := c.call(ctx, "create-access-token", map[string]string{"name": "MCP", "type": "mcp"}, &created); err != nil {
			return "", err
		}
		token = created.Token
		if strings.TrimSpace(token) == "" {
			return "", fmt.Errorf("Penpot returned an empty MCP token")
		}
	}
	err := c.call(ctx, "update-profile-props", map[string]any{
		"props": map[string]bool{"mcpEnabled": true},
	}, nil)
	return token, err
}

func passwordLogin(ctx context.Context, base, email, password string, current config) (config, error) {
	client := newRPCClient(base, "")
	defer client.http.CloseIdleConnections()
	resp, err := client.request(ctx, "login-with-password", map[string]string{"email": email, "password": password})
	if err != nil {
		return config{}, err
	}
	for _, cookie := range resp.Cookies() {
		if cookie.Name == "auth-token" && cookie.Value != "" && cookie.MaxAge >= 0 {
			client.session = cookie
			break
		}
	}
	resp.Body.Close()
	if client.session == nil {
		return config{}, fmt.Errorf("Penpot login returned no auth-token session cookie")
	}

	next := config{BaseURL: base, Email: email}
	if current.BaseURL == base && current.AccessToken != "" {
		pat := client
		pat.token, pat.session = current.AccessToken, nil
		address, err := pat.profileEmail(ctx)
		if err != nil && !errors.Is(err, errInvalidPAT) {
			return config{}, err
		}
		if err == nil && (address == "" || strings.EqualFold(email, address)) {
			next.AccessToken, next.AccessTokenID = current.AccessToken, current.AccessTokenID
		}
	}
	if next.AccessToken == "" {
		var created accessToken
		if err := client.call(ctx, "create-access-token", map[string]string{"name": "sicli-penpot"}, &created); err != nil {
			return config{}, err
		}
		if strings.TrimSpace(created.Token) == "" {
			return config{}, fmt.Errorf("Penpot returned an empty Personal Access Token")
		}
		next.AccessToken, next.AccessTokenID = created.Token, created.ID
	}
	next.Token, err = client.configureMCP(ctx)
	return next, err
}

func tokenLogin(ctx context.Context, base, token string, current config) (config, error) {
	client := newRPCClient(base, token)
	defer client.http.CloseIdleConnections()
	email, err := client.profileEmail(ctx)
	if err != nil {
		return config{}, err
	}
	next := config{BaseURL: base, Email: email, AccessToken: token}
	if base == current.BaseURL && token == current.AccessToken {
		next.AccessTokenID = current.AccessTokenID
	}
	next.Token, err = client.configureMCP(ctx)
	return next, err
}
