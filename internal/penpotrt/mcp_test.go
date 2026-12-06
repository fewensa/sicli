package penpotrt

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fewensa/sicli/internal/authflow"
)

const mockKey = "fixture+mcp/key=abc&def"
const mixedEncoding = "%66ixture%2bmcp%2fkey%3dabc%26%64ef"

func TestProxySessionAndStreaming(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	streamRead := make(chan struct{})
	var seen atomic.Int32
	headers := http.Header{
		"Content-Type":         {"application/json"},
		"Accept":               {"application/json", "text/event-stream"},
		"Mcp-Protocol-Version": {"2025-11-25"},
		"Mcp-Session-Id":       {"session-id"},
		"Last-Event-Id":        {"last-event"},
		"Mcp-Method":           {"tools/call"},
		"Mcp-Name":             {"execute_code"},
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.Add(1)
		if r.URL.Path != "/prefix/mcp/stream" || r.URL.RawQuery != "userToken="+url.QueryEscape(mockKey) {
			t.Error("proxy did not forward encoded query authentication to the MCP endpoint")
		}
		if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
			t.Error("proxy forwarded unexpected credential headers")
		}
		for name := range headers {
			if strings.Join(r.Header.Values(name), "|") != strings.Join(headers.Values(name), "|") {
				t.Errorf("missing or changed request header %s", name)
			}
		}
		w.Header().Set("Mcp-Session-Id", "next-session")
		w.Header().Set("Mcp-Protocol-Version", "2025-11-25")
		w.Header().Set("Location", "https://redirect.example.test/?userToken="+mockKey)
		switch r.Method {
		case http.MethodPost:
			body, _ := io.ReadAll(r.Body)
			if string(body) != `{"method":"tools/call"}` {
				t.Error("proxy changed the request body")
			}
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"ok":true}`)
		case http.MethodGet:
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprint(w, "event: message\ndata: first\n\n")
			w.(http.Flusher).Flush()
			select {
			case <-streamRead:
				fmt.Fprint(w, "event: message\ndata: second\n\n")
			case <-r.Context().Done():
			}
		case http.MethodDelete:
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Error("unexpected request forwarded")
		}
	}))
	defer upstream.Close()
	endpoint, stop, err := startProxy(ctx, upstream.URL+"/prefix", mockKey)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()

	do := func(method, target string, body io.Reader, status int) *http.Response {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, target, body)
		if err != nil {
			t.Fatal(err)
		}
		req.Header = headers.Clone()
		req.Header.Set("Authorization", "untrusted")
		req.Header.Set("Cookie", "untrusted=cookie")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != status {
			resp.Body.Close()
			t.Fatalf("%s status %d, want %d", method, resp.StatusCode, status)
		}
		return resp
	}
	do(http.MethodGet, endpoint+"/wrong-path", nil, http.StatusNotFound).Body.Close()
	do(http.MethodGet, endpoint+"?unexpected=query", nil, http.StatusNotFound).Body.Close()
	do(http.MethodPut, endpoint, nil, http.StatusMethodNotAllowed).Body.Close()

	resp := do(http.MethodPost, endpoint, strings.NewReader(`{"method":"tools/call"}`), http.StatusOK)
	if resp.Header.Get("Location") != "" || resp.Header.Get("Mcp-Session-Id") != "next-session" ||
		resp.Header.Get("Mcp-Protocol-Version") != "2025-11-25" || resp.Header.Get("Content-Type") != "application/json" {
		t.Error("unexpected MCP response headers")
	}
	result, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || string(result) != `{"ok":true}` {
		t.Fatalf("unexpected JSON response: %s (%v)", result, err)
	}

	resp = do(http.MethodGet, endpoint, nil, http.StatusOK)
	defer resp.Body.Close()
	reader := bufio.NewReader(resp.Body)
	first, err := reader.ReadString('\n')
	close(streamRead)
	if err != nil || first != "event: message\n" || resp.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatalf("first SSE event did not arrive while the stream was open: %q (%v)", first, err)
	}
	rest, err := io.ReadAll(reader)
	if err != nil || !strings.Contains(string(rest), "data: second") {
		t.Fatalf("second SSE event missing: %s (%v)", rest, err)
	}
	do(http.MethodDelete, endpoint, nil, http.StatusNoContent).Body.Close()
	if got := seen.Load(); got != 3 {
		t.Fatalf("upstream requests = %d, want 3", got)
	}
}

func TestRuntimeConfigAndOutputRedaction(t *testing.T) {
	t.Setenv("MCP2CLI_CONFIG", "/other/config")
	t.Setenv("MCP2CLI_SERVER__ENDPOINT", "https://other.example.test/mcp")
	t.Setenv("HTTPS_PROXY", "http://other.example.test")
	pat := "test-pat+" + mockKey + "/suffix"
	cache := t.TempDir()
	runtime := filepath.Join(t.TempDir(), "mock-runtime")
	script := fmt.Sprintf(`#!/bin/sh
set -eu
[ -z "${MCP2CLI_SERVER__ENDPOINT:-}${HTTPS_PROXY:-}" ]
[ "$(stat -c %%a "$MCP2CLI_CONFIG" 2>/dev/null)" = 600 ] || [ "$(stat -f %%Lp "$MCP2CLI_CONFIG")" = 600 ]
grep -q 'endpoint: "http://127.0.0.1:' "$MCP2CLI_CONFIG"
grep -q 'transport: streamable_http' "$MCP2CLI_CONFIG"
grep -q 'protocol_version: auto' "$MCP2CLI_CONFIG"
if grep -Fq '%s' "$MCP2CLI_CONFIG"; then exit 2; fi
printf 'result: %%s %%s\n' '%s' '%s'
printf 'error: %%s %%s %%s\n' '%s' '%s' '%s' >&2
exit 3
`, mockKey, mockKey, pat, url.QueryEscape(mockKey), mixedEncoding, url.QueryEscape(pat))
	if err := os.WriteFile(runtime, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	var out, diagnostics bytes.Buffer
	streams := authflow.IO{Stdout: &out, Stderr: &diagnostics}
	code, err := runMCP(t.Context(), runtime, cache, "https://design.example.test", mockKey, pat, "test", []string{"ls"}, streams)
	if code != 3 || err != nil || out.String() != "result: *** ***\n" || diagnostics.String() != "error: *** *** ***\n" {
		t.Fatal("expected runtime config isolation, preserved exit code and redaction in both output streams")
	}
	entries, err := os.ReadDir(cache)
	if len(entries) != 0 || err != nil {
		t.Fatal("temporary MCP state was not removed")
	}
	_, err = runMCP(t.Context(), filepath.Join(cache, mixedEncoding), cache, "https://design.example.test", mockKey, pat, "test", nil, streams)
	if err == nil || !strings.Contains(err.Error(), "***") || strings.Contains(err.Error(), mixedEncoding) {
		t.Fatal("expected a redacted command error")
	}
}

func TestRuntimeRedactsEscapedSecretsInMixedStderr(t *testing.T) {
	const pat = "test-pat+secret/encoded"
	const key = "test-mcp+secret/encoded"
	script := `#!/bin/sh
printf '%s\n' 'warning: extra "' 'context " message {"authorization":"Token \u0074est-pat+secret\/encoded","url":"https://loopback.example.test/mcp/stream?userToken=\u0074est-mcp%2bsecret%2fencoded"}' >&2
`
	runtime := filepath.Join(t.TempDir(), "mock-runtime")
	if err := os.WriteFile(runtime, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	var diagnostics bytes.Buffer
	streams := authflow.IO{Stdout: io.Discard, Stderr: &diagnostics}
	code, err := runMCP(t.Context(), runtime, t.TempDir(), "https://design.example.test", key, pat, "test", nil, streams)
	const want = `warning: extra "
context " message {"authorization":"Token ***","url":"https://loopback.example.test/mcp/stream?userToken=***"}
`
	if code != 0 || err != nil || diagnostics.String() != want {
		t.Fatal("mixed stderr did not redact both escaped credentials")
	}
}

func TestPackagedPenpotMCP(t *testing.T) {
	binary := os.Getenv("PENPOT_TEST_BINARY")
	if binary == "" {
		t.Skip("run just test-penpot to exercise the packaged runtime")
	}
	t.Run("with session", func(t *testing.T) { testPackagedPenpotMCP(t, binary, "mock-session") })
	t.Run("stateless", func(t *testing.T) { testPackagedPenpotMCP(t, binary, "") })
}

func testPackagedPenpotMCP(t *testing.T, binary, sessionID string) {
	t.Helper()
	setupState(t)
	var calls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/mcp/stream" || r.URL.Query().Get("userToken") != mockKey || r.Header.Get("Authorization") != "" {
			t.Error("unexpected MCP route or authentication")
			http.Error(w, "unexpected authentication", http.StatusBadRequest)
			return
		}
		if r.Method == http.MethodGet || r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if r.Method != http.MethodPost || !strings.Contains(r.Header.Get("Accept"), "text/event-stream") ||
			!strings.Contains(r.Header.Get("Content-Type"), "application/json") {
			t.Error("expected Streamable HTTP POST")
		}
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params struct {
				Name      string            `json:"name"`
				Arguments map[string]string `json:"arguments"`
			} `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
			http.Error(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		if req.Method != "initialize" && req.Method != "server/discover" &&
			(r.Header.Get("Mcp-Session-Id") != sessionID || r.Header.Get("Mcp-Protocol-Version") != "2025-11-25") {
			t.Errorf("%s missing negotiated session or protocol header", req.Method)
		}
		w.Header().Set("Content-Type", "application/json")
		var result string
		switch req.Method {
		case "server/discover":
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"error":{"code":-32601,"message":"method not found"}}`, req.ID)
			return
		case "initialize":
			if sessionID != "" {
				w.Header().Set("Mcp-Session-Id", sessionID)
			}
			result = `{"protocolVersion":"2025-11-25","capabilities":{"tools":{}},"serverInfo":{"name":"Mock Penpot","version":"2.19.5"}}`
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
			return
		case "tools/list":
			result = `{"tools":[{"name":"execute_code","description":"Edit the design","inputSchema":{"type":"object","properties":{"code":{"type":"string"}},"required":["code"]}},{"name":"high_level_overview","inputSchema":{"type":"object"}},{"name":"penpot_api_info","inputSchema":{"type":"object"}},{"name":"export_shape","inputSchema":{"type":"object"}},{"name":"import_image","inputSchema":{"type":"object"}}]}`
		case "resources/list":
			result = `{"resources":[]}`
		case "prompts/list":
			result = `{"prompts":[]}`
		case "tools/call":
			if req.Params.Name != "execute_code" || req.Params.Arguments["code"] != "mock design change" {
				t.Error("unexpected tool call or arguments")
			}
			calls.Add(1)
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprintf(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"content\":[{\"type\":\"text\",\"text\":%q}]}}\n\n", req.ID, "mock changed "+mockKey+" "+mixedEncoding)
			w.(http.Flusher).Flush()
			return
		default:
			t.Errorf("unexpected MCP method %s", req.Method)
			http.Error(w, "unexpected MCP method", http.StatusBadRequest)
			return
		}
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":%s}`, req.ID, result)
	}))
	defer upstream.Close()

	run := func(stdin, want string, args ...string) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, binary, args...)
		cmd.Stdin = strings.NewReader(stdin)
		raw, err := cmd.CombinedOutput()
		out := string(raw)
		if strings.Contains(out, mockKey) || strings.Contains(out, url.QueryEscape(mockKey)) || strings.Contains(out, mixedEncoding) {
			t.Fatal("packaged command leaked the MCP token")
		}
		if err != nil || !strings.Contains(out, want) {
			t.Fatalf("penpot %v: want %q, got %s (%v)", args, want, out, err)
		}
		return out
	}
	run(upstream.URL+"/mcp/stream?userToken="+url.QueryEscape(mockKey), "status: authenticated", "auth", "login", "--non-interactive")
	out := run("", `"inputSchema"`, "tool", "list", "--json")
	for _, tool := range []string{"execute_code", "high_level_overview", "penpot_api_info", "export_shape", "import_image"} {
		if !strings.Contains(out, tool) {
			t.Errorf("tool list omitted %s", tool)
		}
	}
	run("", "execute_code", "ls")
	run("", "code", "inspect", "execute_code")
	run("", "mock changed *** ***", "execute_code", "--code", "mock design change", "--json")
	payload := `{"code":"mock design change"}`
	run("", "mock changed *** ***", "tool", "call", "execute_code", "--args-json", payload, "--json")
	argsFile := filepath.Join(t.TempDir(), "args.json")
	if err := os.WriteFile(argsFile, []byte(payload), 0o600); err != nil {
		t.Fatal(err)
	}
	run("", "mock changed *** ***", "tool", "call", "execute_code", "--args-file", argsFile, "--json")
	if calls.Load() != 3 {
		t.Fatalf("expected one mock write per invocation, got %d calls", calls.Load())
	}
}
