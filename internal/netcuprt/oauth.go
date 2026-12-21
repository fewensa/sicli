package netcuprt

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	deviceAuthPath = "/protocol/openid-connect/auth/device"
	tokenPath      = "/protocol/openid-connect/token"
	deviceScope    = "offline_access openid"
)

// DeviceAuthResponse is returned by Keycloak's OAuth2 device authorization endpoint.
type DeviceAuthResponse struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	ExpiresIn               int    `json:"expires_in"`
	Interval                int    `json:"interval"`
}

// TokenResponse is returned by the OAuth2 token endpoint.
type TokenResponse struct {
	AccessToken      string `json:"access_token"`
	RefreshToken     string `json:"refresh_token"`
	TokenType        string `json:"token_type"`
	ExpiresIn        int    `json:"expires_in"`
	RefreshExpiresIn int    `json:"refresh_expires_in"`
	Scope            string `json:"scope"`
}

// JWTClaims holds non-secret identity metadata extracted from a JWT payload.
type JWTClaims struct {
	Subject           string `json:"sub,omitempty"`
	PreferredUsername string `json:"preferred_username,omitempty"`
	Email             string `json:"email,omitempty"`
	Exp               int64  `json:"exp,omitempty"`
}

type oauthErrorResponse struct {
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description"`
}

func oauthHTTPClient() *http.Client {
	return &http.Client{Timeout: 30 * time.Second}
}

// StartDeviceAuth initiates the OAuth2 Device Authorization Grant (RFC 8628).
func StartDeviceAuth(ctx context.Context, client *http.Client, issuer, clientID string) (DeviceAuthResponse, error) {
	if client == nil {
		client = oauthHTTPClient()
	}
	endpoint := strings.TrimRight(issuer, "/") + deviceAuthPath
	form := url.Values{}
	form.Set("client_id", clientID)
	form.Set("scope", deviceScope)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return DeviceAuthResponse{}, fmt.Errorf("build device auth request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return DeviceAuthResponse{}, fmt.Errorf("request device authorization: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return DeviceAuthResponse{}, fmt.Errorf("read device authorization response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return DeviceAuthResponse{}, formatOAuthHTTPError("device authorization", resp.StatusCode, body)
	}
	var out DeviceAuthResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return DeviceAuthResponse{}, fmt.Errorf("parse device authorization response: %w", err)
	}
	if strings.TrimSpace(out.DeviceCode) == "" || (strings.TrimSpace(out.VerificationURIComplete) == "" && strings.TrimSpace(out.VerificationURI) == "") {
		return DeviceAuthResponse{}, errors.New("incomplete device authorization response from Netcup OIDC server")
	}
	return out, nil
}

// PollDeviceToken polls the OAuth2 token endpoint until approval, denial, or expiry.
func PollDeviceToken(ctx context.Context, client *http.Client, issuer, clientID string, dev DeviceAuthResponse) (TokenResponse, error) {
	if client == nil {
		client = oauthHTTPClient()
	}
	interval := time.Duration(dev.Interval) * time.Second
	if interval <= 0 {
		interval = 5 * time.Second
	}
	expiresIn := time.Duration(dev.ExpiresIn) * time.Second
	if expiresIn <= 0 {
		expiresIn = 10 * time.Minute
	}
	deadline := time.Now().Add(expiresIn)
	endpoint := strings.TrimRight(issuer, "/") + tokenPath

	for {
		if time.Now().After(deadline) {
			return TokenResponse{}, errors.New("Netcup device authorization expired before completion")
		}
		select {
		case <-ctx.Done():
			return TokenResponse{}, ctx.Err()
		case <-time.After(interval):
		}

		form := url.Values{}
		form.Set("grant_type", "urn:ietf:params:oauth:grant-type:device_code")
		form.Set("client_id", clientID)
		form.Set("device_code", dev.DeviceCode)

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
		if err != nil {
			return TokenResponse{}, fmt.Errorf("build token poll request: %w", err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Accept", "application/json")

		resp, err := client.Do(req)
		if err != nil {
			return TokenResponse{}, fmt.Errorf("poll device token: %w", err)
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		if readErr != nil {
			return TokenResponse{}, fmt.Errorf("read device token response: %w", readErr)
		}

		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			var tok TokenResponse
			if err := json.Unmarshal(body, &tok); err != nil {
				return TokenResponse{}, fmt.Errorf("parse token response: %w", err)
			}
			if strings.TrimSpace(tok.AccessToken) == "" {
				return TokenResponse{}, errors.New("token response missing access_token")
			}
			return tok, nil
		}

		var oauthErr oauthErrorResponse
		if json.Unmarshal(body, &oauthErr) == nil {
			switch oauthErr.Error {
			case "authorization_pending":
				continue
			case "slow_down":
				interval += 5 * time.Second
				continue
			case "expired_token":
				return TokenResponse{}, errors.New("Netcup device authorization expired; run `netcup auth login` again")
			case "access_denied":
				return TokenResponse{}, errors.New("Netcup device authorization was denied")
			}
		}
		return TokenResponse{}, formatOAuthHTTPError("device token exchange", resp.StatusCode, body, dev.DeviceCode)
	}
}

// RefreshAccessToken exchanges a refresh token for a fresh access token.
func RefreshAccessToken(ctx context.Context, client *http.Client, issuer, clientID, refreshToken string) (TokenResponse, error) {
	if strings.TrimSpace(refreshToken) == "" {
		return TokenResponse{}, errors.New("refresh token is required")
	}
	if client == nil {
		client = oauthHTTPClient()
	}
	endpoint := strings.TrimRight(issuer, "/") + tokenPath
	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("client_id", clientID)
	form.Set("refresh_token", strings.TrimSpace(refreshToken))

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return TokenResponse{}, fmt.Errorf("build token refresh request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return TokenResponse{}, fmt.Errorf("refresh Netcup access token: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return TokenResponse{}, fmt.Errorf("read token refresh response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return TokenResponse{}, formatOAuthHTTPError("token refresh", resp.StatusCode, body, refreshToken)
	}
	var tok TokenResponse
	if err := json.Unmarshal(body, &tok); err != nil {
		return TokenResponse{}, fmt.Errorf("parse token refresh response: %w", err)
	}
	if strings.TrimSpace(tok.AccessToken) == "" {
		return TokenResponse{}, errors.New("token refresh response missing access_token")
	}
	return tok, nil
}

// DecodeJWTClaims extracts display claims from a JWT access token without verifying signature.
func DecodeJWTClaims(token string) (JWTClaims, bool) {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) < 2 {
		return JWTClaims{}, false
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return JWTClaims{}, false
	}
	var claims JWTClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return JWTClaims{}, false
	}
	return claims, true
}

func formatOAuthHTTPError(op string, status int, body []byte, secrets ...string) error {
	var oe oauthErrorResponse
	if json.Unmarshal(body, &oe) == nil && oe.Error != "" {
		msg := oe.Error
		if oe.ErrorDescription != "" {
			msg += ": " + oe.ErrorDescription
		}
		return fmt.Errorf("Netcup %s failed (HTTP %d): %s", op, status, redactSecrets(msg, secrets...))
	}
	snippet := strings.TrimSpace(string(body))
	if len(snippet) > 200 {
		snippet = snippet[:200]
	}
	if snippet == "" {
		return fmt.Errorf("Netcup %s failed (HTTP %d)", op, status)
	}
	return fmt.Errorf("Netcup %s failed (HTTP %d): %s", op, status, redactSecrets(snippet, secrets...))
}
