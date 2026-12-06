//go:build linux || darwin

package penpotrt

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestBridgeLifecycle(t *testing.T) {
	binary := os.Getenv("PENPOT_TEST_BINARY")
	if binary == "" {
		t.Skip("run just test-penpot to exercise the packaged daemon")
	}
	dir := setupState(t)
	scratch := t.TempDir()
	t.Setenv("TMPDIR", scratch)
	var redirected atomic.Int32
	crossOrigin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/destination" || r.Header.Get("Authorization") != "" {
			t.Error("cross-origin redirect received credentials or the wrong path")
		}
		redirected.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(crossOrigin.Close)
	redirectURL := crossOrigin.URL + "/api/destination"
	base := startMockCanvas(t, redirectURL)
	writeTestConfig(t, dir, config{BaseURL: base.URL, AccessToken: rpcTestPAT, Token: rpcTestKey})
	browser := filepath.Join(scratch, "chrome-headless-shell")
	testBinary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	quoted := "'" + strings.ReplaceAll(testBinary, "'", "'\"'\"'") + "'"
	source := "#!/bin/sh\nexec " + quoted + " -test.run '^TestFakeChromium$' -- \"$@\"\n"
	if err := os.WriteFile(browser, []byte(source), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PENPOT_BROWSER_BIN", browser)
	t.Setenv("PENPOT_FAKE_BASE", base.URL)
	t.Setenv("PENPOT_FAKE_REDIRECT", redirectURL)
	marker := filepath.Join(scratch, "renderer")
	t.Setenv("PENPOT_FAKE_MARKER", marker)

	stateDir := filepath.Join(os.Getenv("XDG_CACHE_HOME"), "sicli", "penpot", "bridge")
	statePath := filepath.Join(stateDir, "state.json")
	run := func(code int, args ...string) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, binary, args...)
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err := cmd.Run()
		if (code == 0 && err != nil) || (code != 0 && (cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != code)) {
			t.Fatalf("penpot %v: %v: %s", args, err, &stderr)
		}
		if strings.Contains(stdout.String()+stderr.String(), rpcTestPAT) || strings.Contains(stdout.String()+stderr.String(), rpcTestKey) {
			t.Fatal("bridge leaked credentials")
		}
		return stdout.String() + stderr.String()
	}
	defer run(0, "bridge", "stop")
	readReport := func(output string) bridgeReport {
		t.Helper()
		var report bridgeReport
		if err := json.Unmarshal([]byte(output), &report); err != nil {
			t.Fatalf("invalid bridge report %q: %v", output, err)
		}
		return report
	}
	renderer := func() (int, string) {
		t.Helper()
		data, err := os.ReadFile(marker)
		if err != nil {
			t.Fatal(err)
		}
		pidText, profile, _ := strings.Cut(string(data), "\n")
		pid, err := strconv.Atoi(pidText)
		if err != nil || pid <= 1 || profile == "" {
			t.Fatal("malformed renderer marker")
		}
		return pid, profile
	}
	assertGone := func(pid int, profile string) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for {
			rendererGone := errors.Is(syscall.Kill(pid, 0), syscall.ESRCH)
			_, err := os.Stat(profile)
			profileGone := os.IsNotExist(err)
			if rendererGone && profileGone {
				return
			}
			if time.Now().After(deadline) {
				if !rendererGone {
					t.Errorf("renderer %d survived bridge shutdown", pid)
				}
				if !profileGone {
					t.Error("Chromium profile was not removed")
				}
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
	}
	if got := readReport(run(0, "bridge", "status", "--json")); got.State != "stopped" {
		t.Fatal("expected stopped before startup")
	}
	first := readReport(run(0, "bridge", "start", "--file-id", "file", "--wait-timeout", "6s", "--json"))
	if first.State != "running" || first.PID <= 1 || first.StartedAt == nil || first.FileID != "file" || first.PageID != "page" ||
		first.WorkspaceURL != workspaceURL(base.URL, "team", "project", "file", "page") {
		t.Fatalf("unexpected bridge start report: %+v", first)
	}
	if redirected.Load() == 0 {
		t.Fatal("mock Chromium did not visit the cross-origin redirect destination")
	}
	assertMode(t, stateDir, 0o700)
	assertMode(t, statePath, 0o600)
	pid, profile := renderer()
	if got := readReport(run(0, "bridge", "status", "--json")); got.State != "running" || got.PID != first.PID {
		t.Fatalf("unexpected bridge status: %+v", got)
	}
	second := readReport(run(0, "bridge", "start", "--file-id", "another", "--page-id", "explicit", "--wait-timeout", "6s", "--json"))
	if second.State != "running" || second.PID == first.PID || second.FileID != "another" || second.PageID != "explicit" {
		t.Fatalf("replacement bridge did not switch target: %+v", second)
	}
	assertGone(pid, profile)
	pid, profile = renderer()
	if got := readReport(run(0, "bridge", "stop", "--json")); got.State != "stopped" {
		t.Fatal("stop did not report stopped")
	}
	assertGone(pid, profile)
	if _, err := os.Stat(statePath); !os.IsNotExist(err) {
		t.Fatal("stop did not remove bridge state")
	}

	out := run(1, "bridge", "start", "--file-id", "mismatch", "--page-id", "expected", "--wait-timeout", "2s", "--json")
	if !strings.Contains(out, "requested canvas") && !strings.Contains(out, "requested target") {
		t.Fatalf("expected a readiness timeout: %s", out)
	}
	pid, profile = renderer()
	assertGone(pid, profile)
	if got := readReport(run(0, "bridge", "status", "--json")); got.State != "stopped" {
		t.Fatal("failed bridge start left a running daemon")
	}
	observed := readReport(run(0, "bridge", "start", "--file-id", "mismatch", "--wait-timeout", "6s", "--json"))
	if observed.State != "running" || observed.PageID != "unrelated-page" {
		t.Fatal("without --page-id the requested file should be enough for readiness")
	}
	pid, profile = renderer()
	state, err := readBridgeState(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Kill(state.BrowserPID, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	assertGone(pid, profile)
	if got := readReport(run(0, "bridge", "status", "--json")); got.State != "stopped" {
		t.Fatal("status reported running after Chromium exited")
	}
	crash := readReport(run(0, "bridge", "start", "--file-id", "file", "--wait-timeout", "6s", "--json"))
	pid, profile = renderer()
	if err := syscall.Kill(crash.PID, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	if got := readReport(run(0, "bridge", "stop", "--json")); got.State != "stopped" {
		t.Fatal("stop did not recover from the daemon crash")
	}
	assertGone(pid, profile)
	if _, err := os.Stat(statePath); !os.IsNotExist(err) {
		t.Fatal("daemon crash left stale bridge state")
	}
}

func startMockCanvas(t *testing.T, redirectURL string) *httptest.Server {
	t.Helper()
	var target atomic.Pointer[workspace]
	var count atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/redirect":
			checkPAT(t, r, rpcTestPAT)
			http.Redirect(w, r, redirectURL, http.StatusFound)
			return
		case "/navigated":
			fileID, pageID := r.URL.Query().Get("file-id"), r.URL.Query().Get("page-id")
			target.Store(&workspace{FileID: fileID, PageID: pageID})
			count.Store(0)
			return
		case streamPath:
			serveMockMCP(t, w, r, target.Load(), &count)
			return
		}
		command, body := readRPCRequest(t, r)
		checkPAT(t, r, rpcTestPAT)
		switch command {
		case "get-file":
			fmt.Fprintf(w, `{"id":%q,"projectId":"project","data":{"pages":["page"]}}`, body["id"])
		case "get-teams":
			fmt.Fprint(w, `[{"id":"team","isDefault":true}]`)
		case "get-projects":
			fmt.Fprint(w, `[{"id":"project"}]`)
		default:
			t.Error("unexpected bridge RPC command")
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	return server
}

func serveMockMCP(t *testing.T, w http.ResponseWriter, r *http.Request, canvas *workspace, count *atomic.Int32) {
	t.Helper()
	if r.URL.Query().Get("userToken") != rpcTestKey || r.Header.Get("Authorization") != "" {
		t.Error("bridge MCP request has wrong credentials")
	}
	if r.Method == http.MethodDelete {
		if r.Header.Get("Mcp-Session-Id") != "mock-session" {
			t.Error("missing MCP session on close")
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	var req struct {
		ID     int    `json:"id"`
		Method string `json:"method"`
		Params struct {
			Name string            `json:"name"`
			Args map[string]string `json:"arguments"`
		} `json:"params"`
	}
	if r.Method != http.MethodPost || json.NewDecoder(r.Body).Decode(&req) != nil {
		t.Error("invalid MCP request")
		return
	}
	if req.Method != "initialize" && (r.Header.Get("Mcp-Session-Id") != "mock-session" || r.Header.Get("MCP-Protocol-Version") != mcpProtocol) {
		t.Error("missing MCP session or protocol")
	}
	switch req.Method {
	case "initialize":
		w.Header().Set("Mcp-Session-Id", "mock-session")
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"protocolVersion":%q}}`, req.ID, mcpProtocol)
	case "notifications/initialized":
		w.WriteHeader(http.StatusAccepted)
	case "tools/call":
		if req.Params.Name != "execute_code" || req.Params.Args["code"] != workspaceProbe {
			t.Error("unexpected bridge readiness probe")
		}
		fileID, pageID := "other-file", "other-page"
		if canvas != nil && count.Add(1) > 1 {
			fileID, pageID = canvas.FileID, canvas.PageID
			if fileID == "mismatch" {
				pageID = "unrelated-page"
			}
		}
		text := fmt.Sprintf(`{"result":{"fileId":%q,"pageId":%q},"log":""}`, fileID, pageID)
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprintf(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":%d,\"result\":{\"content\":[{\"type\":\"text\",\"text\":%q}]}}\n\n", req.ID, text)
	default:
		t.Error("unknown MCP method")
		http.NotFound(w, r)
	}
}
