package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fewensa/sicli/internal/mcpoauth"
)

func TestNativeOpenPencilAuthStatusAndMCP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/mcp" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Authorization") != "Bearer tok-123" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		var req struct {
			ID     int    `json:"id"`
			Method string `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		switch req.Method {
		case "initialize":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0", "id": req.ID,
				"result": map[string]any{"protocolVersion": "2025-03-26"},
			})
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		case "tools/list":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0", "id": req.ID,
				"result": map[string]any{
					"tools": []map[string]any{{"name": "list_documents", "description": "List docs"}},
				},
			})
		}
	}))
	defer srv.Close()

	stateDir := filepath.Join(t.TempDir(), "state")
	serverURL := srv.URL + "/mcp"

	var out, errBuf bytes.Buffer
	if code := runNativeOpenPencil(context.Background(), serverURL, stateDir, []string{"auth", "status"}, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "state: logged_out") {
		t.Fatalf("logged_out status failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	client := &mcpoauth.Client{StateDir: stateDir, Endpoint: serverURL}
	if err := client.Save(mcpoauth.Token{
		Endpoint:    serverURL,
		AccessToken: "tok-123",
		ExpiresAt:   time.Now().UTC().Add(time.Hour),
		UpdatedAt:   time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	out.Reset()
	errBuf.Reset()
	if code := runNativeOpenPencil(context.Background(), serverURL, stateDir, []string{"auth", "status"}, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "state: logged_in") {
		t.Fatalf("logged_in status failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := runNativeOpenPencil(context.Background(), serverURL, stateDir, []string{"ls"}, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "list_documents") {
		t.Fatalf("native ls failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := runNativeOpenPencil(context.Background(), serverURL, stateDir, []string{"auth", "logout"}, &out, &errBuf); code != 0 {
		t.Fatalf("logout failed: code=%d err=%q", code, errBuf.String())
	}
}
