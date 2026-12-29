package mcpnative

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

func TestRunCommands(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		var req struct {
			ID     int             `json:"id"`
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		switch req.Method {
		case "initialize":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Mcp-Session-Id", "sess-1")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0", "id": req.ID,
				"result": map[string]any{"protocolVersion": "2025-03-26"},
			})
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		case "ping":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{}})
		case "resources/list", "prompts/list":
			kind, _, _ := strings.Cut(req.Method, "/")
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0", "id": req.ID,
				"result": map[string]any{kind: []map[string]string{{"name": kind + "-item", "uri": "file:///sample"}}},
			})
		case "tools/list":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0", "id": req.ID,
				"result": map[string]any{
					"tools": []map[string]any{
						{
							"name":        "get_models",
							"description": "List models",
							"inputSchema": map[string]any{
								"type":       "object",
								"properties": map[string]any{"limit": map[string]any{"type": "integer", "description": "Max count"}},
							},
						},
					},
				},
			})
		case "tools/call":
			var p struct {
				Name      string         `json:"name"`
				Arguments map[string]any `json:"arguments"`
			}
			_ = json.Unmarshal(req.Params, &p)
			if p.Name == "example" && (p.Arguments["limit"] != float64(3) || p.Arguments["name"] != "test=value" || p.Arguments["enabled"] != true) {
				t.Errorf("unexpected arguments %v", p.Arguments)
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0", "id": req.ID,
				"result": map[string]any{
					"content": []map[string]any{{"type": "text", "text": "ok " + p.Name + " test-token"}},
				},
			})
		}
	}))
	defer srv.Close()

	cfg := Config{Endpoint: srv.URL, BearerToken: "test-token", Name: "demo", Version: "1.0.0"}
	cfg.Redact = func(text string) string { return strings.ReplaceAll(text, "test-token", "***") }
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"ping"}, "ok"},
		{[]string{"ping", "--json"}, `"ok": true`},
		{[]string{"--ndjson", "ping"}, `{"ok":true}`},
		{[]string{"ls", "--json"}, `"get_models"`},
		{[]string{"--json", "ls", "--resources"}, `"resources-item"`},
		{[]string{"ls", "--prompts", "--ndjson"}, `"prompts-item"`},
		{[]string{"--ndjson", "ls", "--tools", "--prompts"}, "}\n{"},
		{[]string{"tool", "call", "example", "--arg", "name=test=value", "--arg=limit=3", "--args-json", `{"enabled":true}`, "--json"}, "ok example ***"},
		{[]string{"ls"}, "get_models"},
		{[]string{"inspect", "get_models"}, "--limit"},
		{[]string{"tool", "list", "--json"}, `"get_models"`},
		{[]string{"get_models", "--limit", "3"}, "ok get_models"},
	} {
		var out, errBuf bytes.Buffer
		code, err := Run(context.Background(), cfg, tc.args, &out, &errBuf)
		if strings.Contains(out.String()+errBuf.String(), "test-token") {
			t.Fatal("token leaked")
		}
		if slices.Contains(tc.args, "--json") && !json.Valid(out.Bytes()) {
			t.Errorf("invalid JSON: %s", out.String())
		}
		if slices.Contains(tc.args, "--ndjson") {
			for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
				if !json.Valid([]byte(line)) {
					t.Errorf("invalid NDJSON: %s", line)
				}
			}
		}
		if err != nil || code != 0 || !strings.Contains(out.String(), tc.want) {
			t.Fatalf("args=%v: code=%d err=%v out=%q want=%q", tc.args, code, err, out.String(), tc.want)
		}
	}
}
