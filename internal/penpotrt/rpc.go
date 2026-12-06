package penpotrt

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

type accessToken struct {
	Type      string     `json:"type"`
	Token     string     `json:"token"`
	ExpiresAt *time.Time `json:"expiresAt"`
}

func passwordLogin(ctx context.Context, base, email, password string) (string, error) {
	client := &http.Client{Timeout: 30 * time.Second, CheckRedirect: rejectRedirect}
	defer client.CloseIdleConnections()
	session, err := rpc(ctx, client, base, "login-with-password", map[string]string{
		"email": email, "password": password,
	}, nil, nil)
	if err != nil {
		return "", err
	}
	if session == nil {
		return "", fmt.Errorf("Penpot login returned no auth-token session cookie")
	}

	var tokens []accessToken
	if _, err := rpc(ctx, client, base, "get-access-tokens", struct{}{}, session, &tokens); err != nil {
		return "", err
	}
	now := time.Now()
	var token string
	for _, entry := range tokens {
		if entry.Type == "mcp" && strings.TrimSpace(entry.Token) != "" && (entry.ExpiresAt == nil || entry.ExpiresAt.After(now)) {
			token = entry.Token
			break
		}
	}
	if token == "" {
		var created accessToken
		if _, err := rpc(ctx, client, base, "create-access-token", map[string]string{
			"name": "MCP", "type": "mcp",
		}, session, &created); err != nil {
			return "", err
		}
		token = created.Token
		if strings.TrimSpace(token) == "" {
			return "", fmt.Errorf("Penpot returned an empty MCP token")
		}
	}
	_, err = rpc(ctx, client, base, "update-profile-props", map[string]any{
		"props": map[string]bool{"mcpEnabled": true},
	}, session, nil)
	return token, err
}

func rejectRedirect(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

func rpc(ctx context.Context, client *http.Client, base, command string, payload any, session *http.Cookie, result any) (*http.Cookie, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("could not encode Penpot %s request", command)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/api/rpc/command/"+command, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("could not build Penpot %s request", command)
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if session != nil {
		req.AddCookie(session)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("Penpot %s request failed", command)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("Penpot %s returned HTTP %d", command, resp.StatusCode)
	}
	if result != nil {
		if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(result); err != nil {
			return nil, fmt.Errorf("Penpot %s returned invalid JSON", command)
		}
	} else {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<20))
	}
	for _, cookie := range resp.Cookies() {
		if cookie.Name == "auth-token" && cookie.Value != "" && cookie.MaxAge >= 0 {
			return cookie, nil
		}
	}
	return nil, nil
}
