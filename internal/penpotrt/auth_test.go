package penpotrt

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/fewensa/sicli/internal/authflow"
)

func setupState(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(root, "config"))
	t.Setenv("XDG_CACHE_HOME", filepath.Join(root, "cache"))
	t.Setenv("PENPOT_CONTEXT", "")
	t.Setenv("PENPOT_BASE_URL", "")
	return filepath.Join(root, "config", "sicli", "penpot")
}

func runCLI(t *testing.T, stdin string, code int, args ...string) string {
	t.Helper()
	var output bytes.Buffer
	got := Run(t.Context(), append([]string{"penpot"}, args...), "test", "mock", authflow.IO{
		Stdin: strings.NewReader(stdin), Stdout: &output, Stderr: &output,
	})
	if got != code {
		t.Fatalf("penpot %v exited %d, want %d: %s", args, got, code, &output)
	}
	return output.String()
}

func assertMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != want {
		t.Fatalf("%s mode = %04o, want %04o", filepath.Base(path), info.Mode().Perm(), want)
	}
}

func TestPasswordLogin(t *testing.T) {
	const email = "mock@example.test"
	const password = " fake-password "
	const session = "fake-session-cookie"
	const oldPAT = "existing-fake-pat"
	const newPAT = "created-fake-pat"
	const oldKey = "existing-fake-mcp-key"
	const newKey = "created-fake-mcp-key"
	for _, tc := range []struct {
		name     string
		savedPAT bool
		validPAT bool
		reuseMCP bool
	}{
		{name: "mint both"},
		{name: "reuse both", savedPAT: true, validPAT: true, reuseMCP: true},
		{name: "replace invalid PAT", savedPAT: true, reuseMCP: true},
		{name: "reuse PAT and mint MCP", savedPAT: true, validPAT: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			configDir := setupState(t)
			var calls []string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				command, body := readRPCRequest(t, r)
				calls = append(calls, command)
				if command == "get-profile" {
					checkPAT(t, r, oldPAT)
				} else if command != "login-with-password" {
					cookie, err := r.Cookie("auth-token")
					if err != nil || cookie.Value != session || r.Header.Get("Authorization") != "" {
						t.Error("expected only the temporary session cookie")
					}
				}
				switch command {
				case "login-with-password":
					checkBody(t, body, map[string]any{"email": email, "password": password})
					http.SetCookie(w, &http.Cookie{Name: "other-cookie", Value: "ignore"})
					http.SetCookie(w, &http.Cookie{Name: "auth-token", Value: session, HttpOnly: true})
					fmt.Fprint(w, "{}")
				case "get-profile":
					checkBody(t, body, map[string]any{})
					if tc.validPAT {
						fmt.Fprintf(w, `{"email":%q,"id":"profile"}`, email)
					} else {
						fmt.Fprint(w, `{"id":"00000000-0000-0000-0000-000000000000"}`)
					}
				case "get-access-tokens":
					checkBody(t, body, map[string]any{})
					writeMockTokens(w, tc.reuseMCP, oldKey)
				case "create-access-token":
					if body["type"] == "mcp" {
						checkBody(t, body, map[string]any{"name": "MCP", "type": "mcp"})
						fmt.Fprintf(w, `{"type":"mcp","token":%q}`, newKey)
					} else {
						checkBody(t, body, map[string]any{"name": "sicli-penpot"})
						fmt.Fprintf(w, `{"id":"new-pat-id","token":%q}`, newPAT)
					}
				case "update-profile-props":
					checkBody(t, body, map[string]any{"props": map[string]any{"mcpEnabled": true}})
					w.WriteHeader(http.StatusNoContent)
				default:
					t.Errorf("unexpected RPC command %q", command)
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			path := filepath.Join(configDir, "config.toml")
			if tc.savedPAT {
				writeTestConfig(t, configDir, config{BaseURL: server.URL, AccessToken: oldPAT, AccessTokenID: "old-pat-id"})
			}
			output := runCLI(t, password+"\r\n", 0, "auth", "login", "--base-url", server.URL, "--email", email, "--password-stdin")
			wantCalls := []string{"login-with-password"}
			if tc.savedPAT {
				wantCalls = append(wantCalls, "get-profile")
			}
			want := config{BaseURL: server.URL, Email: email, AccessToken: oldPAT, AccessTokenID: "old-pat-id", Token: oldKey}
			if !tc.validPAT {
				wantCalls = append(wantCalls, "create-access-token")
				want.AccessToken, want.AccessTokenID = newPAT, "new-pat-id"
			}
			wantCalls = append(wantCalls, "get-access-tokens")
			if !tc.reuseMCP {
				wantCalls = append(wantCalls, "create-access-token")
				want.Token = newKey
			}
			wantCalls = append(wantCalls, "update-profile-props")
			server.Close()
			if !reflect.DeepEqual(calls, wantCalls) {
				t.Fatalf("RPC calls = %v, want %v", calls, wantCalls)
			}
			c, err := loadConfig(path)
			if err != nil || c != want {
				t.Fatal("password login did not save both credentials and their metadata")
			}
			assertMode(t, configDir, 0o700)
			assertMode(t, path, 0o600)
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			output += runCLI(t, "", 0, "auth", "status")
			if strings.Contains(string(data)+output, strings.TrimSpace(password)) || strings.Contains(string(data)+output, session) ||
				strings.Contains(output, want.Token) || strings.Contains(output, want.AccessToken) {
				t.Fatal("password, session cookie, or token leaked")
			}
		})
	}
}

func TestTokenLogin(t *testing.T) {
	const pat = "mock-single-pat"
	const key = "mock-derived-mcp-key"
	const email = "token@example.test"
	for _, reuse := range []bool{false, true} {
		t.Run(fmt.Sprintf("reuse=%v", reuse), func(t *testing.T) {
			dir := setupState(t)
			var calls []string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				command, body := readRPCRequest(t, r)
				checkPAT(t, r, pat)
				calls = append(calls, command)
				switch command {
				case "get-profile":
					checkBody(t, body, map[string]any{})
					fmt.Fprintf(w, `{"email":%q,"id":"profile"}`, email)
				case "get-access-tokens":
					checkBody(t, body, map[string]any{})
					writeMockTokens(w, reuse, key)
				case "create-access-token":
					checkBody(t, body, map[string]any{"name": "MCP", "type": "mcp"})
					fmt.Fprintf(w, `{"type":"mcp","token":%q}`, key)
				case "update-profile-props":
					checkBody(t, body, map[string]any{"props": map[string]any{"mcpEnabled": true}})
					w.WriteHeader(http.StatusNoContent)
				default:
					t.Errorf("unexpected RPC command %q", command)
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			out := runCLI(t, pat+"\n", 0, "auth", "login", "--base-url", server.URL, "--mode", "token", "--non-interactive")
			server.Close()
			wantCalls := []string{"get-profile", "get-access-tokens"}
			if !reuse {
				wantCalls = append(wantCalls, "create-access-token")
			}
			wantCalls = append(wantCalls, "update-profile-props")
			if !reflect.DeepEqual(calls, wantCalls) {
				t.Fatalf("RPC calls = %v, want %v", calls, wantCalls)
			}
			path := filepath.Join(dir, "config.toml")
			c, err := loadConfig(path)
			if err != nil || c != (config{BaseURL: server.URL, Email: email, AccessToken: pat, Token: key}) {
				t.Fatal("token login did not save both credentials")
			}
			assertMode(t, path, 0o600)
			out += runCLI(t, "", 0, "auth", "status", "--json")
			for _, value := range []string{`"state": "authenticated"`, `"mcp_ready": true`, `"rpc_ready": true`, email, server.URL} {
				if !strings.Contains(out, value) {
					t.Fatalf("missing status field %s", value)
				}
			}
			if strings.Contains(out, pat) || strings.Contains(out, key) {
				t.Fatal("credentials leaked")
			}
			runCLI(t, "", 0, "auth", "logout")
			cleared, err := loadConfig(path)
			if err != nil || cleared != (config{BaseURL: server.URL}) {
				t.Fatal("logout did not remove both credentials")
			}
		})
	}
}

func TestTokenLoginRejectsAnonymousProfile(t *testing.T) {
	dir := setupState(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		command, _ := readRPCRequest(t, r)
		if command != "get-profile" {
			t.Error("anonymous token login continued after get-profile")
		}
		fmt.Fprint(w, `{"id":"00000000-0000-0000-0000-000000000000","email":"fake-rejected-pat"}`)
	}))
	defer server.Close()
	out := runCLI(t, "fake-rejected-pat", 1, "auth", "login", "--mode", "token", "--non-interactive", "--base-url", server.URL)
	if strings.Contains(out, "fake-rejected-pat") || !strings.Contains(out, "did not authenticate") {
		t.Fatal("expected a safe PAT rejection diagnostic")
	}
	if _, err := os.Stat(filepath.Join(dir, "config.toml")); !os.IsNotExist(err) {
		t.Fatal("an unsuccessful login saved credentials")
	}
}

func writeMockTokens(w http.ResponseWriter, reuse bool, key string) {
	past := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	fmt.Fprintf(w, `[{"type":"personal","token":"other"},{"type":"mcp","token":""},{"type":"mcp","token":"expired","expires-at":%q}`, past)
	if reuse {
		future := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
		fmt.Fprintf(w, `,{"type":"mcp","token":%q,"expiresAt":%q}`, key, future)
	}
	fmt.Fprint(w, "]")
}

func writeTestConfig(t *testing.T, dir string, config config) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := saveConfig(filepath.Join(dir, "config.toml"), config); err != nil {
		t.Fatal(err)
	}
}

func readRPCRequest(t *testing.T, r *http.Request) (string, map[string]any) {
	t.Helper()
	command, ok := strings.CutPrefix(r.URL.Path, "/api/rpc/command/")
	if !ok || r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Accept") != "application/json" {
		t.Error("unexpected RPC route, method, or headers")
	}
	var body map[string]any
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		t.Error("invalid RPC request JSON")
	}
	return command, body
}

func checkPAT(t *testing.T, r *http.Request, pat string) {
	t.Helper()
	if r.Header.Get("Authorization") != "Token "+pat || r.Header.Get("Cookie") != "" || r.URL.RawQuery != "" {
		t.Error("expected only Authorization: Token on the RPC request")
	}
}

func checkBody(t *testing.T, got, want map[string]any) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Error("unexpected RPC request parameters")
	}
}

func TestPasswordLoginFailureKeepsConfig(t *testing.T) {
	dir := setupState(t)
	runCLI(t, "previous-key", 0, "auth", "login", "--non-interactive")
	second := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("credential RPC followed a redirect")
	}))
	defer second.Close()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, second.URL+"/echo-mock-password", http.StatusTemporaryRedirect)
	}))
	defer server.Close()
	out := runCLI(t, "echo-mock-password", 1, "--base-url", server.URL, "auth", "login", "--email", "mock@example.test", "--password-stdin")
	if strings.Contains(out, "echo-mock-password") || !strings.Contains(out, "HTTP 307") {
		t.Fatal("password error should report the status and omit the secret")
	}
	c, err := loadConfig(filepath.Join(dir, "config.toml"))
	if err != nil || c.Token != "previous-key" {
		t.Fatal("failed login replaced the saved login")
	}
}

func TestKeyLoginAndContexts(t *testing.T) {
	dir := setupState(t)
	status := runCLI(t, "", 0, "auth", "status")
	if !strings.Contains(status, "state: logged_out") || !strings.Contains(status, defaultBaseURL) {
		t.Fatalf("unexpected default status: %s", status)
	}
	t.Setenv("PENPOT_BASE_URL", "https://env.example.test")
	runCLI(t, "bare-mock-token\n", 0, "--base-url=https://design.example.test/", "auth", "login", "--mode", "key")
	defaultPath := filepath.Join(dir, "config.toml")
	c, err := loadConfig(defaultPath)
	if err != nil || c != (config{BaseURL: "https://design.example.test", Token: "bare-mock-token"}) {
		t.Fatal("bare key login did not persist the flag-selected instance")
	}
	mismatch := runCLI(t, "", 0, "auth", "status", "--json")
	if !strings.Contains(mismatch, `"configured": false`) || !strings.Contains(mismatch, "https://env.example.test") {
		t.Fatalf("token should stay bound to the saved instance: %s", mismatch)
	}
	t.Setenv("PENPOT_BASE_URL", "")
	runCLI(t, "", 0, "context", "use", "cloud")
	input := "https://design.penpot.app/subpath/mcp/stream?userToken=" + url.QueryEscape("mock+a/b&c=%")
	runCLI(t, input+"\n", 0, "auth", "login", "--non-interactive")
	namedDir := filepath.Join(dir, "contexts", "cloud")
	namedPath := filepath.Join(namedDir, "config.toml")
	c, err = loadConfig(namedPath)
	if err != nil || c != (config{BaseURL: "https://design.penpot.app/subpath", Token: "mock+a/b&c=%"}) {
		t.Fatal("pasted MCP URL did not yield the instance and decoded token")
	}
	assertMode(t, dir, 0o700)
	assertMode(t, namedDir, 0o700)
	assertMode(t, namedPath, 0o600)
	status = runCLI(t, "", 0, "auth", "status")
	if !strings.Contains(status, "context: cloud") || !strings.Contains(status, "state: authenticated") || strings.Contains(status, c.Token) {
		t.Fatalf("unexpected named context status: %s", status)
	}
	out := runCLI(t, "", 0, "--context", "default", "auth", "status")
	if !strings.Contains(out, "https://design.example.test") || !strings.Contains(out, "state: authenticated") {
		t.Fatalf("default context was modified: %s", out)
	}
	if got := runCLI(t, "", 0, "context", "current"); got != "cloud\n" {
		t.Fatalf("context current = %q", got)
	}
	t.Setenv("PENPOT_CONTEXT", "default")
	if got := runCLI(t, "", 0, "context", "current"); got != "default\n" {
		t.Fatalf("environment context = %q", got)
	}
	t.Setenv("PENPOT_CONTEXT", "")
	runCLI(t, "", 0, "auth", "logout")
	c, err = loadConfig(namedPath)
	if err != nil || c.Token != "" || c.BaseURL != "https://design.penpot.app/subpath" {
		t.Fatal("logout did not remove the key and retain the instance")
	}
	if err := os.Chmod(defaultPath, 0o644); err != nil {
		t.Fatal(err)
	}
	out = runCLI(t, "", 1, "--context", "default", "auth", "status")
	if !strings.Contains(out, "0600") || strings.Contains(out, "bare-mock-token") {
		t.Fatalf("unexpected insecure config diagnostic: %s", out)
	}
}

func TestInvalidKeyURLs(t *testing.T) {
	setupState(t)
	for _, raw := range []string{
		"http://remote.example.test/mcp/stream?userToken=secret-sentinel",
		"https://design.example.test/mcp/stream?userToken=%ZZsecret-sentinel",
		"https://design.example.test/mcp?userToken=secret-sentinel",
		"https://design.example.test/mcp/stream?userToken=secret-sentinel&userToken=second",
		"https://user:secret-sentinel@design.example.test/mcp/stream?userToken=token",
	} {
		if got := runCLI(t, raw, 1, "auth", "login", "--non-interactive"); strings.Contains(got, "secret-sentinel") {
			t.Fatal("invalid key URL leaked")
		}
	}
}

func TestLegacyCredentialsWithoutBaseURLStayUnbound(t *testing.T) {
	dir := setupState(t)
	current := config{AccessToken: "legacy-mock-pat", Token: "legacy-mock-key"}
	writeTestConfig(t, dir, current)
	path := filepath.Join(dir, "config.toml")

	out := runCLI(t, "", 0, "auth", "status", "--json")
	if !strings.Contains(out, `"state": "logged_out"`) ||
		!strings.Contains(out, `"base_url": "https://design.penpot.app"`) ||
		!strings.Contains(out, `"rpc_ready": false`) ||
		!strings.Contains(out, `"mcp_ready": false`) {
		t.Fatalf("unexpected status for unbound credentials: %s", out)
	}

	// Only the local fixture could receive an RPC, even if credentials were incorrectly enabled.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("unbound credentials reached an RPC endpoint")
		http.Error(w, "unexpected request", http.StatusBadRequest)
	}))
	defer server.Close()
	if out := runCLI(t, "", 1, "--base-url", server.URL, "team", "list"); !strings.Contains(out, rpcLoginHint) {
		t.Fatalf("team list should require login: %s", out)
	}
	if out := runCLI(t, "", 1, "ls"); !strings.Contains(out, "run penpot auth login") {
		t.Fatalf("tool discovery should require login: %s", out)
	}
	if got, err := loadConfig(path); err != nil || got != current {
		t.Fatal("read-only commands did not preserve the saved credentials")
	}
}
