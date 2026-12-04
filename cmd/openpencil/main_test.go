package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestRuntimeCommandIsolation(t *testing.T) {
	t.Setenv("MCP2CLI_CONFIG", "/other/config")
	t.Setenv("MCP2CLI_DATA_DIR", "/other/state")
	t.Setenv("MCP2CLI_SERVER__ENDPOINT", "https://other.invalid/mcp")
	t.Setenv("MCP2CLI_TELEMETRY", "on")
	dir := filepath.Join(t.TempDir(), "state")
	cmd, cleanup, err := runtimeCommand(t.Context(), "/unused/runtime", endpoint, dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	env := strings.Join(cmd.Env, "\n")
	if strings.Contains(env, "/other/") || strings.Contains(env, "MCP2CLI_SERVER__ENDPOINT=") ||
		!strings.Contains(env, "MCP2CLI_TELEMETRY=off") || !strings.Contains(env, "MCP2CLI_INVOKED_AS=openpencil") {
		t.Fatal("inherited mcp2cli configuration was not isolated")
	}
	if len(cmd.Args) != 2 || cmd.Args[1] != "--help" {
		t.Fatalf("no-argument command = %v", cmd.Args)
	}
	var configPath string
	for _, entry := range cmd.Env {
		if value, ok := strings.CutPrefix(entry, "MCP2CLI_CONFIG="); ok {
			configPath = value
		}
	}
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"endpoint: \"" + endpoint + "\"", "transport: streamable_http", "enabled: false"} {
		if !strings.Contains(string(data), value) {
			t.Errorf("missing config setting %s", value)
		}
	}
	assertPrivateMode(t, dir, 0o700)
	assertPrivateMode(t, configPath, 0o600)
	cleanup()
	if _, err := os.Stat(configPath); !os.IsNotExist(err) {
		t.Fatal("temporary config was not removed")
	}
}

func TestPackagedRuntimeOAuthAndTools(t *testing.T) {
	runtimePath := os.Getenv("OPENPENCIL_TEST_MCP2CLI")
	if runtimePath == "" {
		t.Skip("run just test-openpencil to exercise the packaged runtime")
	}
	mock := &openPencilMock{t: t}
	server := httptest.NewServer(mock)
	defer server.Close()
	browserDir := t.TempDir()
	for _, name := range []string{"xdg-open", "open"} {
		if err := os.WriteFile(filepath.Join(browserDir, name), []byte("#!/bin/sh\nexec curl -fsSL --max-time 5 \"$1\"\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", browserDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	stateDir := filepath.Join(t.TempDir(), "state")
	run := func(want string, args ...string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		cmd, cleanup, err := runtimeCommand(ctx, runtimePath, server.URL+"/mcp", stateDir, args)
		if err != nil {
			t.Fatal(err)
		}
		defer cleanup()
		output, err := cmd.CombinedOutput()
		if strings.Contains(string(output), mockToken) {
			t.Fatal("command printed the access token")
		}
		if err != nil || !strings.Contains(string(output), want) {
			t.Fatalf("openpencil %v: want %q, got %s (%v)", args, want, output, err)
		}
	}

	run("Usage: openpencil", "--help")
	run("state: logged_out", "auth", "status")
	if mock.requests.Load() != 0 {
		t.Fatal("offline help or auth status contacted the server")
	}
	run("status: authenticated", "auth", "login")
	run("state: authenticated", "auth", "status")
	assertPrivateMode(t, filepath.Join(stateDir, "apps", "openpencil", "instances", "openpencil", "tokens.json"), 0o600)
	run("\"inputSchema\"", "tool", "list", "--json")
	run("mock_read", "ls", "--tools")
	run("--document-id", "mock_read", "--help")
	run("mock document contents", "tool", "call", "mock_read", "--args-json", `{"document_id":"doc-1"}`, "--json")
	if mock.toolCalls.Load() != 1 {
		t.Fatal("the runtime did not send exactly one tools/call request")
	}
	run("status: logged_out", "auth", "logout")
	run("state: logged_out", "auth", "status")
}

func assertPrivateMode(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != mode {
		t.Fatalf("%s mode = %o, want %o", filepath.Base(path), info.Mode().Perm(), mode)
	}
}

const mockToken = "test-openpencil-access-token"

type openPencilMock struct {
	t         *testing.T
	requests  atomic.Int32
	toolCalls atomic.Int32
	challenge atomic.Value
}

func (m *openPencilMock) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	m.requests.Add(1)
	w.Header().Set("Content-Type", "application/json")
	origin := "http://" + r.Host
	issuer, resource := origin+"/api/auth", origin+"/mcp"
	switch r.URL.Path {
	case "/.well-known/oauth-protected-resource/mcp":
		fmt.Fprintf(w, `{"resource":%q,"authorization_servers":[%q],"scopes_supported":["documents:read"]}`, resource, issuer)
	case "/.well-known/oauth-authorization-server/api/auth":
		fmt.Fprintf(w, `{"issuer":%q,"authorization_endpoint":%q,"token_endpoint":%q,"registration_endpoint":%q,"code_challenge_methods_supported":["S256"]}`,
			issuer, issuer+"/authorize", issuer+"/token", issuer+"/register")
	case "/api/auth/register":
		var registration struct {
			ClientName string   `json:"client_name"`
			Method     string   `json:"token_endpoint_auth_method"`
			Redirects  []string `json:"redirect_uris"`
		}
		if r.Method != http.MethodPost || json.NewDecoder(r.Body).Decode(&registration) != nil ||
			registration.ClientName != "openpencil" || registration.Method != "none" || len(registration.Redirects) != 1 ||
			!strings.HasPrefix(registration.Redirects[0], "http://127.0.0.1:") {
			m.reject(w, "unexpected OAuth registration")
			return
		}
		fmt.Fprint(w, `{"client_id":"test-client"}`)
	case "/api/auth/authorize":
		q := r.URL.Query()
		if q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" || q.Get("resource") != resource ||
			q.Get("scope") != "documents:read" || q.Get("client_id") != "test-client" || q.Get("state") == "" {
			m.reject(w, "unexpected OAuth authorization query")
			return
		}
		m.challenge.Store(q.Get("code_challenge"))
		callback := url.Values{"code": {"mock-code"}, "state": {q.Get("state")}, "iss": {issuer}}
		http.Redirect(w, r, q.Get("redirect_uri")+"?"+callback.Encode(), http.StatusFound)
	case "/api/auth/token":
		verifier := sha256.Sum256([]byte(r.FormValue("code_verifier")))
		if r.Method != http.MethodPost || m.challenge.Load() != base64.RawURLEncoding.EncodeToString(verifier[:]) ||
			r.FormValue("code") != "mock-code" || r.FormValue("resource") != resource ||
			r.FormValue("grant_type") != "authorization_code" || r.FormValue("client_id") != "test-client" {
			m.reject(w, "unexpected OAuth token exchange")
			return
		}
		fmt.Fprintf(w, `{"access_token":%q,"token_type":"Bearer","expires_in":3600}`, mockToken)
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
	if r.Header.Get("Authorization") != "Bearer "+mockToken {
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
		m.toolCalls.Add(1)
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
