//go:build linux || darwin

package penpotrt

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
)

func TestFakeChromium(t *testing.T) {
	base := os.Getenv("PENPOT_FAKE_BASE")
	if base == "" {
		t.Skip("only used as a subprocess")
	}
	var profile string
	for _, arg := range os.Args {
		if value, ok := strings.CutPrefix(arg, "--user-data-dir="); ok {
			profile = value
		}
	}
	var lock, inherited syscall.Stat_t
	lockPath := filepath.Join(os.Getenv("XDG_CACHE_HOME"), "sicli", "penpot", "bridge", "daemon.lock")
	if err := syscall.Stat(lockPath, &lock); err != nil {
		t.Fatal(err)
	}
	if syscall.Fstat(3, &inherited) == nil && inherited.Dev == lock.Dev && inherited.Ino == lock.Ino {
		t.Fatal("Chromium inherited the bridge daemon lock")
	}
	assertMode(t, profile, 0o700)
	renderer := exec.Command("sh", "-c", `trap '' TERM; exec sleep 600`)
	if err := renderer.Start(); err != nil {
		t.Fatal(err)
	}
	defer renderer.Process.Kill()
	if err := os.WriteFile(os.Getenv("PENPOT_FAKE_MARKER"), []byte(fmt.Sprintf("%d\n%s", renderer.Process.Pid, profile)), 0o600); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	port := listener.Addr().(*net.TCPAddr).Port
	if err := os.WriteFile(filepath.Join(profile, "DevToolsActivePort"), []byte(fmt.Sprintf("%d\n/devtools/browser/mock", port)), 0o600); err != nil {
		t.Fatal(err)
	}
	debugger := "ws://" + listener.Addr().String() + "/devtools/page/mock"
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/json/list":
			fmt.Fprintf(w, `[{"type":"page","url":"about:blank","webSocketDebuggerUrl":%q}]`, debugger)
		case "/devtools/page/mock":
			handleFakeDevTools(t, w, r, base)
		default:
			http.NotFound(w, r)
		}
	})}
	if err := server.Serve(listener); err != nil {
		t.Fatal(err)
	}
}

func handleFakeDevTools(t *testing.T, w http.ResponseWriter, r *http.Request, base string) {
	t.Helper()
	conn, err := websocket.Accept(w, r, nil)
	if err != nil {
		t.Error(err)
		return
	}
	defer conn.CloseNow()
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	read := func() (cdpMessage, bool) {
		var message cdpMessage
		err := wsjson.Read(ctx, conn, &message)
		return message, err == nil
	}
	reply := func(id int) bool {
		return wsjson.Write(ctx, conn, map[string]any{"id": id, "result": struct{}{}}) == nil
	}
	enable, ok := read()
	if !ok || enable.Method != "Fetch.enable" || !strings.Contains(string(enable.Params), base+"/*") || !reply(enable.ID) {
		t.Error("missing Fetch.enable pattern")
		return
	}
	navigate, ok := read()
	var params map[string]string
	if !ok || navigate.Method != "Page.navigate" || json.Unmarshal(navigate.Params, &params) != nil {
		t.Error("missing Page.navigate command")
		return
	}
	redirect := os.Getenv("PENPOT_FAKE_REDIRECT")
	routes := []struct {
		url  string
		auth bool
	}{
		{base + "/api/rpc/command/get-profile", true},
		{base + "/assets/image", true},
		{base + "/workspace", false},
		{"https://fonts.googleapis.com/api/font", false},
		{base + ".invalid/api/foo", false},
		{base + "/api/redirect", true},
		{redirect, false},
	}
	for i, route := range routes {
		id := strconv.Itoa(i + 1)
		if err := wsjson.Write(ctx, conn, map[string]any{
			"method": "Fetch.requestPaused",
			"params": map[string]any{
				"requestId": id,
				"request":   map[string]any{"url": route.url, "headers": map[string]string{"Accept": "*/*", "authorization": "old"}},
			},
		}); err != nil {
			return
		}
		continued, ok := read()
		var params continueRequest
		if !ok || continued.Method != "Fetch.continueRequest" || json.Unmarshal(continued.Params, &params) != nil || params.RequestID != id {
			t.Error("paused request was not continued")
			return
		}
		if route.auth {
			if len(params.Headers) != 2 || params.Headers[0] != (cdpHeader{"Accept", "*/*"}) ||
				params.Headers[1] != (cdpHeader{"Authorization", "Token " + rpcTestPAT}) {
				t.Error("expected original headers plus a single replacement Authorization header")
				return
			}
		} else if len(params.Headers) != 0 {
			t.Error("interceptor changed headers for an out-of-scope request")
			return
		}
		if route.url == redirect || route.url == base+"/api/redirect" {
			checkMockRedirect(t, route.url, redirect, params.Headers)
		}
		if !reply(continued.ID) {
			return
		}
	}
	_, fragment, ok := strings.Cut(params["url"], "#/workspace?")
	if !ok || !strings.HasPrefix(params["url"], base+"/#/workspace?team-id=team&project-id=project&") {
		t.Error("incorrect workspace URL")
		return
	}
	resp, err := http.Get(base + "/navigated?" + fragment)
	if err != nil {
		t.Error(err)
		return
	}
	resp.Body.Close()
	if reply(navigate.ID) {
		_, _ = read()
	}
}

func checkMockRedirect(t *testing.T, target, redirect string, headers []cdpHeader) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		t.Error(err)
		return
	}
	for _, header := range headers {
		req.Header.Add(header.Name, header.Value)
	}
	// The mock emits a separate paused request for each hop. CDP header
	// overrides apply to the individual request, without following a redirect.
	client := &http.Client{Timeout: time.Second, CheckRedirect: rejectRedirect}
	defer client.CloseIdleConnections()
	resp, err := client.Do(req)
	if err != nil {
		t.Error(err)
		return
	}
	defer resp.Body.Close()
	if target == redirect {
		if resp.StatusCode != http.StatusNoContent {
			t.Error("mock redirect destination did not respond")
		}
	} else if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != redirect {
		t.Error("mock same-origin request did not return the redirect")
	}
}
