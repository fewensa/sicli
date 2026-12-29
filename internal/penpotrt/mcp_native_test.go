package penpotrt

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fewensa/sicli/internal/authflow"
)

func newMockPenpotMCPServer(t *testing.T, expectedToken string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != streamPath {
			http.NotFound(w, r)
			return
		}
		if r.URL.Query().Get("userToken") != expectedToken {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		var req struct {
			JSONRPC string          `json:"jsonrpc"`
			ID      int             `json:"id"`
			Method  string          `json:"method"`
			Params  json.RawMessage `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		switch req.Method {
		case "initialize":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Mcp-Session-Id", "sess-win-1")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result":  map[string]any{"protocolVersion": mcpProtocol},
			})
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		case "tools/list":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result": map[string]any{
					"tools": []map[string]any{
						{
							"name":        "execute_code",
							"description": "Execute JavaScript in Penpot",
							"inputSchema": map[string]any{
								"type":     "object",
								"required": []string{"code"},
								"properties": map[string]any{
									"code":    map[string]any{"type": "string", "description": "JS code"},
									"dry_run": map[string]any{"type": "boolean", "description": "Dry run mode"},
									"limit":   map[string]any{"type": "integer", "description": "Max items"},
								},
							},
						},
					},
				},
			})
		case "tools/call":
			var params struct {
				Name      string         `json:"name"`
				Arguments map[string]any `json:"arguments"`
			}
			_ = json.Unmarshal(req.Params, &params)
			w.Header().Set("Content-Type", "text/event-stream")
			payload, _ := json.Marshal(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result": map[string]any{
					"content": []map[string]any{
						{"type": "text", "text": "called " + params.Name + " code=" + params.Arguments["code"].(string)},
					},
				},
			})
			_, _ = w.Write([]byte("event: message\ndata: " + string(payload) + "\n\n"))
		default:
			http.Error(w, "unknown method", http.StatusBadRequest)
		}
	}))
}

func TestNativeMCPCommands(t *testing.T) {
	const token = "secret-mcp-token-123"
	srv := newMockPenpotMCPServer(t, token)
	defer srv.Close()

	run := func(args ...string) (int, string, string, error) {
		var stdout, stderr bytes.Buffer
		code, err := runMCP(context.Background(), srv.URL, token, "secret-access-token", "test", args, authflow.IO{
			Stdout: &stdout,
			Stderr: &stderr,
		})
		return code, stdout.String(), stderr.String(), err
	}

	if code, out, _, err := run("ls"); err != nil || code != 0 || !strings.Contains(out, "execute_code") {
		t.Fatalf("ls failed: code=%d err=%v out=%q", code, err, out)
	}
	if code, out, _, err := run("inspect", "execute_code"); err != nil || code != 0 || !strings.Contains(out, "--dry-run") {
		t.Fatalf("inspect failed: code=%d err=%v out=%q", code, err, out)
	}
	if code, out, _, err := run("tool", "list", "--json"); err != nil || code != 0 || !strings.Contains(out, `"execute_code"`) {
		t.Fatalf("tool list --json failed: code=%d err=%v out=%q", code, err, out)
	}
	if code, out, _, err := run("tool", "call", "execute_code", "--args-json", `{"code":"return 1"}`); err != nil || code != 0 || !strings.Contains(out, "called execute_code code=return 1") {
		t.Fatalf("tool call --args-json failed: code=%d err=%v out=%q", code, err, out)
	}
	argsFile := filepath.Join(t.TempDir(), "args.json")
	if err := os.WriteFile(argsFile, []byte(`{"code":"from-file"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out, _, err := run("tool", "call", "execute_code", "--args-file", argsFile); err != nil || code != 0 || !strings.Contains(out, "called execute_code code=from-file") {
		t.Fatalf("tool call --args-file failed: code=%d err=%v out=%q", code, err, out)
	}
	if code, out, _, err := run("execute_code", "--code", "direct-flag", "--dry-run", "--limit", "5"); err != nil || code != 0 || !strings.Contains(out, "called execute_code code=direct-flag") {
		t.Fatalf("direct tool call failed: code=%d err=%v out=%q", code, err, out)
	}
}
