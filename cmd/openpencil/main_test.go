package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fewensa/sicli/internal/contextflow"
	"github.com/fewensa/sicli/internal/mcpoauth"
)

func TestNormalizeEndpoint(t *testing.T) {
	cases := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{in: "", want: endpoint},
		{in: "pen.example.com", want: "https://pen.example.com/mcp"},
		{in: "https://pen.example.com", want: "https://pen.example.com/mcp"},
		{in: "https://pen.example.com/", want: "https://pen.example.com/mcp"},
		{in: "https://pen.example.com/mcp/", want: "https://pen.example.com/mcp"},
		{in: "http://127.0.0.1:8787", want: "http://127.0.0.1:8787/mcp"},
		{in: "http://pen.example.com", wantErr: true},
		{in: "ftp://pen.example.com", wantErr: true},
	}
	for _, tc := range cases {
		got, err := normalizeEndpoint(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("normalizeEndpoint(%q) = %q, want error", tc.in, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("normalizeEndpoint(%q) unexpected error: %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("normalizeEndpoint(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestResolveInvocationAuthLoginAndPersistence(t *testing.T) {
	t.Setenv(endpointEnvVar, "")
	stateDir := filepath.Join(t.TempDir(), "state")

	// Default before login is official endpoint.
	got, fwd, err := resolveInvocation([]string{"tool", "list"}, stateDir, strings.NewReader(""), &strings.Builder{}, false)
	if err != nil || got != endpoint || len(fwd) != 2 {
		t.Fatalf("default resolve = (%q, %v, %v), want %q", got, fwd, err, endpoint)
	}

	// Interactive login with blank input defaults to official endpoint.
	var prompt strings.Builder
	got, fwd, err = resolveInvocation([]string{"auth", "login"}, stateDir, strings.NewReader("\n"), &prompt, true)
	if err != nil || got != endpoint || !strings.Contains(prompt.String(), endpoint) {
		t.Fatalf("blank interactive login = (%q, %v, %v, prompt=%q)", got, fwd, err, prompt.String())
	}

	// Login with --endpoint flag persists custom endpoint and strips the flag.
	got, fwd, err = resolveInvocation([]string{"auth", "login", "--endpoint", "https://pen.example.com", "--json"}, stateDir, strings.NewReader(""), &strings.Builder{}, false)
	if err != nil || got != "https://pen.example.com/mcp" || strings.Join(fwd, " ") != "auth login --json" {
		t.Fatalf("flag login = (%q, %v, %v)", got, fwd, err)
	}
	assertPrivateMode(t, filepath.Join(stateDir, endpointConfigFile), 0o600)

	// Subsequent command automatically uses persisted custom endpoint.
	got, _, err = resolveInvocation([]string{"tool", "list"}, stateDir, strings.NewReader(""), &strings.Builder{}, false)
	if err != nil || got != "https://pen.example.com/mcp" {
		t.Fatalf("persisted resolve = (%q, %v), want custom endpoint", got, err)
	}

	// Environment variable overrides persisted endpoint.
	t.Setenv(endpointEnvVar, "https://cloud.openpencil.dev")
	got, _, err = resolveInvocation([]string{"tool", "list"}, stateDir, strings.NewReader(""), &strings.Builder{}, false)
	if err != nil || got != endpoint {
		t.Fatalf("env override = (%q, %v), want %q", got, err, endpoint)
	}
}

func TestContextIsolationForEndpoints(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	t.Setenv(endpointEnvVar, "")
	t.Setenv(contextEnvVar, "")

	manager := contextflow.New("openpencil", contextEnvVar)
	selA, argvA, err := manager.ResolveArgs([]string{"openpencil", "--context", "team-a", "auth", "login", "--endpoint", "https://pen.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if selA.Name != "team-a" {
		t.Fatalf("context = %q, want team-a", selA.Name)
	}
	if err := manager.Prepare(selA); err != nil {
		t.Fatal(err)
	}
	urlA, fwdA, err := resolveInvocation(argvA[1:], selA.ConfigDir, strings.NewReader(""), &strings.Builder{}, false)
	if err != nil || urlA != "https://pen.example.com/mcp" || strings.Join(fwdA, " ") != "auth login" {
		t.Fatalf("team-a login = (%q, %v, %v)", urlA, fwdA, err)
	}

	// Default context remains isolated on the official endpoint.
	selDef, argvDef, err := manager.ResolveArgs([]string{"openpencil", "tool", "list"})
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.Prepare(selDef); err != nil {
		t.Fatal(err)
	}
	urlDef, _, err := resolveInvocation(argvDef[1:], selDef.ConfigDir, strings.NewReader(""), &strings.Builder{}, false)
	if err != nil || urlDef != endpoint {
		t.Fatalf("default context endpoint = (%q, %v), want %q", urlDef, err, endpoint)
	}

	// Named context retains its own saved endpoint.
	urlA2, _, err := resolveInvocation([]string{"tool", "list"}, selA.ConfigDir, strings.NewReader(""), &strings.Builder{}, false)
	if err != nil || urlA2 != "https://pen.example.com/mcp" {
		t.Fatalf("team-a persisted endpoint = (%q, %v), want custom endpoint", urlA2, err)
	}
}

func TestSDKOAuthAndTools(t *testing.T) {
	mock := &openPencilMock{t: t}
	server := httptest.NewServer(mock)
	defer server.Close()
	stateDir := filepath.Join(t.TempDir(), "state")
	run := func(want string, args ...string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		var buf bytes.Buffer
		code := runNativeOpenPencil(ctx, server.URL+"/mcp", stateDir, args, &buf, &buf)
		output := buf.String()
		if strings.Contains(output, mockToken) || strings.Contains(output, "rotated-access") {
			t.Fatal("command printed the access token")
		}
		if code != 0 || !strings.Contains(output, want) {
			t.Fatalf("openpencil %v: want %q, got %s (%v)", args, want, output, code)
		}
	}

	run("Usage: openpencil", "--help")
	run("state: logged_out", "auth", "status")
	if mock.requests.Load() != 0 {
		t.Fatal("offline help or auth status contacted the server")
	}
	client := &mcpoauth.Client{Name: "openpencil", Endpoint: server.URL + "/mcp", StateDir: stateDir}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := client.Login(ctx, func(target string) error {
		resp, err := http.Get(target)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatal(resp.Status)
		}
		return nil
	}, io.Discard); err != nil {
		t.Fatal(err)
	}
	run("state: logged_in", "auth", "status")
	assertPrivateMode(t, filepath.Join(stateDir, "oauth_token.json"), 0600)
	token, err := client.Load()
	if err != nil || token.Resource != server.URL+"/resource" || token.ClientID != "test-client" || token.RefreshToken != "refresh-value" || token.TokenEndpoint != server.URL+"/api/auth/token" || token.ExpiresAt.IsZero() {
		t.Fatal("login did not persist refresh metadata", err)
	}
	run("\"inputSchema\"", "tool", "list", "--json")
	run("mock_read", "ls", "--tools")
	run("--document-id", "mock_read", "--help")
	run("mock document contents", "tool", "call", "mock_read", "--args-json", `{"document_id":"doc-1"}`, "--json")
	if mock.toolCalls.Load() != 2 || mock.refreshes.Load() != 1 {
		t.Fatal("expected one rejected call, one refresh and one retry")
	}
	token, err = client.Load()
	if err != nil || token.RefreshToken != "rotated-refresh" || token.AccessToken != "rotated-access" {
		t.Fatal("rotated credentials not saved", err)
	}
	run("Logged out", "auth", "logout")
	run("state: logged_out", "auth", "status")
}

func assertPrivateMode(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != mode {
		t.Fatalf("%s mode = %o, want %o", filepath.Base(path), info.Mode().Perm(), mode)
	}
}

const mockToken = "test-openpencil-access-token"

type openPencilMock struct {
	t         *testing.T
	requests  atomic.Int32
	toolCalls atomic.Int32
	refreshes atomic.Int32
	challenge atomic.Value
}

func (m *openPencilMock) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	m.requests.Add(1)
	w.Header().Set("Content-Type", "application/json")
	origin := "http://" + r.Host
	issuer, resource := origin+"/api/auth", origin+"/resource"
	switch r.URL.Path {
	case "/.well-known/oauth-protected-resource/mcp":
		fmt.Fprintf(w, `{"resource":%q,"authorization_servers":[%q],"scopes_supported":["documents:read"]}`, resource, issuer)
	case "/.well-known/oauth-authorization-server/api/auth":
		fmt.Fprintf(w, `{"scopes_supported":["offline_access"],"issuer":%q,"authorization_endpoint":%q,"token_endpoint":%q,"registration_endpoint":%q,"code_challenge_methods_supported":["S256"]}`,
			issuer, issuer+"/authorize", issuer+"/token", issuer+"/register")
	case "/api/auth/register":
		var registration struct {
			ClientName string   `json:"client_name"`
			Grants     []string `json:"grant_types"`
			Method     string   `json:"token_endpoint_auth_method"`
			Redirects  []string `json:"redirect_uris"`
		}
		if r.Method != http.MethodPost || json.NewDecoder(r.Body).Decode(&registration) != nil ||
			strings.Join(registration.Grants, ",") != "authorization_code,refresh_token" || registration.ClientName != "openpencil" || registration.Method != "none" || len(registration.Redirects) != 1 ||
			!strings.HasPrefix(registration.Redirects[0], "http://127.0.0.1:") {
			m.reject(w, "unexpected OAuth registration")
			return
		}
		fmt.Fprint(w, `{"client_id":"test-client"}`)
	case "/api/auth/authorize":
		q := r.URL.Query()
		if q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" || q.Get("resource") != resource ||
			q.Get("scope") != "documents:read offline_access" || q.Get("client_id") != "test-client" || q.Get("state") == "" {
			m.reject(w, "unexpected OAuth authorization query")
			return
		}
		m.challenge.Store(q.Get("code_challenge"))
		callback := url.Values{"code": {"mock-code"}, "state": {q.Get("state")}, "iss": {issuer}}
		http.Redirect(w, r, q.Get("redirect_uri")+"?"+callback.Encode(), http.StatusFound)
	case "/api/auth/token":
		if r.FormValue("grant_type") == "refresh_token" {
			if m.refreshes.Add(1) != 1 || r.FormValue("resource") != resource || r.FormValue("refresh_token") != "refresh-value" || r.FormValue("client_id") != "test-client" {
				m.reject(w, "unexpected refresh")
				return
			}
			fmt.Fprint(w, `{"access_token":"rotated-access","refresh_token":"rotated-refresh","expires_in":3600}`)
			return
		}
		verifier := sha256.Sum256([]byte(r.FormValue("code_verifier")))
		if r.Method != http.MethodPost || m.challenge.Load() != base64.RawURLEncoding.EncodeToString(verifier[:]) ||
			r.FormValue("code") != "mock-code" || r.FormValue("resource") != resource ||
			r.FormValue("grant_type") != "authorization_code" || r.FormValue("client_id") != "test-client" {
			m.reject(w, "unexpected OAuth token exchange")
			return
		}
		fmt.Fprintf(w, `{"access_token":%q,"refresh_token":"refresh-value","token_type":"Bearer","expires_in":3600}`, mockToken)
	case "/mcp":
		if r.Method == http.MethodGet && r.Header.Get("Authorization") == "" {
			w.Header().Set("WWW-Authenticate", fmt.Sprintf("Bearer resource_metadata=%q", origin+"/.well-known/oauth-protected-resource/mcp"))
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		m.serveMCP(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (m *openPencilMock) serveMCP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodDelete {
		w.WriteHeader(204)
		return
	}
	want := mockToken
	if m.refreshes.Load() > 0 {
		want = "rotated-access"
	}
	if r.Header.Get("Authorization") != "Bearer "+want {
		m.reject(w, "missing OAuth Bearer authorization")
		return
	}
	if r.Method != http.MethodPost || !strings.Contains(r.Header.Get("Accept"), "text/event-stream") ||
		!strings.Contains(r.Header.Get("Content-Type"), "application/json") {
		m.reject(w, "expected Streamable HTTP POST")
		return
	}
	var request struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
		Params struct {
			Name      string            `json:"name"`
			Arguments map[string]string `json:"arguments"`
		} `json:"params"`
	}
	if json.NewDecoder(r.Body).Decode(&request) != nil {
		m.reject(w, "invalid JSON-RPC request")
		return
	}
	if request.Method != "server/discover" && request.Method != "initialize" &&
		(r.Header.Get("Mcp-Session-Id") != "mock-session" || r.Header.Get("Mcp-Protocol-Version") != "2025-11-25") {
		m.reject(w, "missing negotiated MCP session or protocol header")
		return
	}
	var result string
	switch request.Method {
	case "server/discover":
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"error":{"code":-32601,"message":"method not found"}}`, request.ID)
		return
	case "initialize":
		w.Header().Set("Mcp-Session-Id", "mock-session")
		result = `{"protocolVersion":"2025-11-25","capabilities":{"tools":{}},"serverInfo":{"name":"Mock OpenPencil","version":"1"}}`
	case "notifications/initialized":
		w.WriteHeader(http.StatusAccepted)
		return
	case "tools/list":
		result = `{"tools":[{"name":"mock_read","description":"Read a mock document","inputSchema":{"type":"object","properties":{"document_id":{"type":"string"}},"required":["document_id"]}}]}`
	case "tools/call":
		if request.Params.Name != "mock_read" || request.Params.Arguments["document_id"] != "doc-1" {
			m.reject(w, "unexpected tool call arguments")
			return
		}
		if m.toolCalls.Add(1) == 1 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprintf(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"mock document contents\"}]}}\n\n", request.ID)
		return
	default:
		m.reject(w, "unexpected MCP method: "+request.Method)
		return
	}
	fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":%s}`, request.ID, result)
}

func (m *openPencilMock) reject(w http.ResponseWriter, message string) {
	m.t.Error(message)
	http.Error(w, message, http.StatusBadRequest)
}
