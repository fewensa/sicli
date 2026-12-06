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
	const oldToken = "existing-fake-mcp-key"
	const newToken = "created-fake-mcp-key"
	for _, reuse := range []bool{true, false} {
		t.Run(fmt.Sprintf("reuse=%v", reuse), func(t *testing.T) {
			configDir := setupState(t)
			token := newToken
			if reuse {
				token = oldToken
			}
			var calls []string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				command, ok := strings.CutPrefix(r.URL.Path, "/api/rpc/command/")
				if !ok || r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Accept") != "application/json" {
					t.Error("unexpected RPC route, method, or headers")
				}
				calls = append(calls, command)
				if command != "login-with-password" {
					cookie, err := r.Cookie("auth-token")
					if err != nil || cookie.Value != session {
						t.Error("missing auth-token cookie")
					}
				}
				var body map[string]any
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					t.Error(err)
					http.Error(w, "invalid JSON", http.StatusBadRequest)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				switch command {
				case "login-with-password":
					if !reflect.DeepEqual(body, map[string]any{"email": email, "password": password}) {
						t.Error("incorrect password login body")
					}
					http.SetCookie(w, &http.Cookie{Name: "other-cookie", Value: "ignore"})
					http.SetCookie(w, &http.Cookie{Name: "auth-token", Value: session, HttpOnly: true})
					fmt.Fprint(w, "{}")
				case "get-access-tokens":
					if len(body) != 0 {
						t.Error("get-access-tokens body must be empty")
					}
					past := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
					fmt.Fprintf(w, `[{"type":"personal","token":"other"},{"type":"mcp","token":""},{"type":"mcp","token":"expired","expiresAt":%q}`, past)
					if reuse {
						future := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
						fmt.Fprintf(w, `,{"type":"mcp","token":%q,"expiresAt":%q}`, oldToken, future)
					}
					fmt.Fprint(w, "]")
				case "create-access-token":
					if !reflect.DeepEqual(body, map[string]any{"name": "MCP", "type": "mcp"}) {
						t.Error("incorrect token creation body")
					}
					fmt.Fprintf(w, `{"type":"mcp","token":%q}`, newToken)
				case "update-profile-props":
					if !reflect.DeepEqual(body, map[string]any{"props": map[string]any{"mcpEnabled": true}}) {
						t.Error("incorrect MCP enable body")
					}
					w.WriteHeader(http.StatusNoContent)
				default:
					t.Errorf("unexpected RPC command %q", command)
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			output := runCLI(t, password+"\r\n", 0, "auth", "login", "--base-url", server.URL, "--email", email, "--password-stdin")
			wantCalls := []string{"login-with-password", "get-access-tokens"}
			if !reuse {
				wantCalls = append(wantCalls, "create-access-token")
			}
			wantCalls = append(wantCalls, "update-profile-props")
			server.Close()
			if !reflect.DeepEqual(calls, wantCalls) {
				t.Fatalf("RPC calls = %v, want %v", calls, wantCalls)
			}
			path := filepath.Join(configDir, "config.toml")
			c, err := loadConfig(path)
			if err != nil || c != (config{BaseURL: server.URL, Email: email, Token: token}) {
				t.Fatal("password login did not save the selected instance, email and MCP token")
			}
			assertMode(t, configDir, 0o700)
			assertMode(t, path, 0o600)
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			output += runCLI(t, "", 0, "auth", "status")
			if strings.Contains(string(data)+output, strings.TrimSpace(password)) || strings.Contains(string(data)+output, session) || strings.Contains(output, token) {
				t.Fatal("password, session cookie, or MCP token leaked")
			}
		})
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
		"http://remote.test/mcp/stream?userToken=secret-sentinel",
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
