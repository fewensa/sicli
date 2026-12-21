package netcuprt

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fewensa/sicli/internal/contextflow"
	"github.com/fewensa/sicli/services/netcup"
	restish "github.com/rest-sh/restish/v2"
)

func makeTestJWT(sub, username, email string, exp time.Time) string {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	payloadBytes, _ := json.Marshal(map[string]any{
		"sub":                sub,
		"preferred_username": username,
		"email":              email,
		"exp":                exp.Unix(),
	})
	payload := base64.RawURLEncoding.EncodeToString(payloadBytes)
	return header + "." + payload + ".sig"
}

func setupIsolatedEnv(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("HOME", filepath.Join(dir, "home"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(dir, "config"))
	t.Setenv("XDG_CACHE_HOME", filepath.Join(dir, "cache"))
	t.Setenv("NETCUP_BASE_URL", "")
	t.Setenv("NETCUP_ISSUER", "")
	t.Setenv("NETCUP_CLIENT_ID", "")
	t.Setenv("NETCUP_SPEC_URL", "")
	t.Setenv("NETCUP_ACCESS_TOKEN", "")
	t.Setenv("NETCUP_REFRESH_TOKEN", "")
	t.Setenv("NETCUP_CONTEXT", "")
	t.Setenv("NETCUP_WRITE_MODE", "")
	return dir
}

func TestEmbeddedSpecLoadsAllOperations(t *testing.T) {
	spec, err := (SpecLoader{}).LoadWithOptions([]byte(netcup.OpenAPI()), restish.LoadOptions{})
	if err != nil {
		t.Fatalf("LoadWithOptions failed: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(spec.Raw, &doc); err != nil {
		t.Fatalf("unmarshal fixed spec: %v", err)
	}
	if _, hasServers := doc["servers"]; hasServers {
		t.Fatalf("spec servers must be stripped")
	}
	paths, ok := doc["paths"].(map[string]any)
	if !ok {
		t.Fatalf("paths missing")
	}
	if _, exists := paths["/api/v1/openapi"]; exists {
		t.Fatalf("openapi doc endpoint should be excluded")
	}
	seenIDs := make(map[string]bool)
	opCount := 0
	for path, rawItem := range paths {
		item, ok := rawItem.(map[string]any)
		if !ok {
			continue
		}
		for _, m := range []string{"get", "post", "put", "patch", "delete"} {
			rawOp, exists := item[m]
			if !exists {
				continue
			}
			op := rawOp.(map[string]any)
			opCount++
			tags, _ := op["tags"].([]any)
			if len(tags) != 1 {
				t.Fatalf("expected 1 normalized tag on %s %s, got %v", m, path, tags)
			}
			tag, _ := tags[0].(string)
			id, _ := op["operationId"].(string)
			if id == "" {
				t.Fatalf("missing operationId for %s %s", m, path)
			}
			scoped := tag + "/" + id
			if seenIDs[scoped] {
				t.Fatalf("duplicate scoped operationId %q on %s %s", scoped, m, path)
			}
			seenIDs[scoped] = true
			sec, ok := op["security"].([]any)
			if !ok || len(sec) != 1 {
				t.Fatalf("missing security binding on %s %s", m, path)
			}
		}
	}
	if opCount != 86 {
		t.Fatalf("expected 86 operational endpoints, got %d", opCount)
	}
}

func TestHelpListsAllGroups(t *testing.T) {
	setupIsolatedEnv(t)
	var stdout, stderr bytes.Buffer
	if err := Run([]string{"netcup", "--help"}, "0.9.0", "test", &stdout, &stderr); err != nil {
		t.Fatalf("netcup --help failed: %v\nstderr: %s", err, stderr.String())
	}
	out := stdout.String()
	for _, group := range []string{
		"servers", "disks", "firewalls", "iso", "images", "metrics",
		"networking", "snapshots", "tasks", "users", "encryption-keys", "misc",
	} {
		if !strings.Contains(out, group) {
			t.Errorf("help output missing group %q:\n%s", group, out)
		}
	}
}

func TestVersionFlag(t *testing.T) {
	setupIsolatedEnv(t)
	var stdout, stderr bytes.Buffer
	if err := Run([]string{"netcup", "--version"}, "0.9.0", "abc1234", &stdout, &stderr); err != nil {
		t.Fatalf("--version failed: %v", err)
	}
	if got := strings.TrimSpace(stdout.String()); got != "netcup 0.9.0 (abc1234)" {
		t.Fatalf("version = %q, want %q", got, "netcup 0.9.0 (abc1234)")
	}
}

func TestDeviceAuthLoginStatusWhoamiLogout(t *testing.T) {
	setupIsolatedEnv(t)
	var pollCount atomic.Int32
	accessJWT := makeTestJWT("123456", "99999", "ops@example.com", time.Now().Add(15*time.Minute))

	oidcSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		switch r.URL.Path {
		case "/realms/scp/protocol/openid-connect/auth/device":
			if !strings.Contains(string(body), "client_id=scp") {
				t.Errorf("unexpected device auth body: %s", body)
			}
			_ = json.NewEncoder(w).Encode(DeviceAuthResponse{
				DeviceCode:              "dev-code-xyz",
				UserCode:                "ABCD-EFGH",
				VerificationURI:         "https://www.servercontrolpanel.de/device",
				VerificationURIComplete: "https://www.servercontrolpanel.de/device?user_code=ABCD-EFGH",
				ExpiresIn:               300,
				Interval:                1,
			})
		case "/realms/scp/protocol/openid-connect/token":
			n := pollCount.Add(1)
			if n == 1 {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "authorization_pending"})
				return
			}
			_ = json.NewEncoder(w).Encode(TokenResponse{
				AccessToken:  accessJWT,
				RefreshToken: "refresh-token-initial",
				TokenType:    "Bearer",
				ExpiresIn:    900,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer oidcSrv.Close()

	t.Setenv("NETCUP_ISSUER", oidcSrv.URL+"/realms/scp")
	selection := contextManager.DefaultSelection()

	var stdout, stderr bytes.Buffer
	err := RunAuthWithContext([]string{"login", "--mode", "device"}, AuthIO{
		Stdin:  strings.NewReader(""),
		Stdout: &stdout,
		Stderr: &stderr,
	}, selection, "", false, oidcSrv.Client())
	if err != nil {
		t.Fatalf("device login failed: %v", err)
	}
	if !strings.Contains(stdout.String(), "ABCD-EFGH") || !strings.Contains(stdout.String(), "user_id=123456") {
		t.Fatalf("unexpected login output:\n%s", stdout.String())
	}

	// Verify file permissions are 0600.
	info, err := os.Stat(ConfigPathFor(selection))
	if err != nil {
		t.Fatalf("stat config.toml: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("config.toml mode = %o, want 0600", info.Mode().Perm())
	}

	// Verify auth status.
	stdout.Reset()
	if err := RunAuthWithContext([]string{"status"}, AuthIO{Stdout: &stdout, Stderr: &stderr}, selection, "", false, oidcSrv.Client()); err != nil {
		t.Fatalf("auth status failed: %v", err)
	}
	var st statusOutput
	if err := json.Unmarshal(stdout.Bytes(), &st); err != nil {
		t.Fatalf("parse status JSON: %v\n%s", err, stdout.String())
	}
	if !st.Configured || !st.HasRefreshToken || st.UserID != "123456" || st.Username != "99999" {
		t.Fatalf("unexpected status: %+v", st)
	}

	// Verify auth whoami.
	stdout.Reset()
	if err := RunAuthWithContext([]string{"whoami"}, AuthIO{Stdout: &stdout, Stderr: &stderr}, selection, "", false, oidcSrv.Client()); err != nil {
		t.Fatalf("auth whoami failed: %v", err)
	}
	if !strings.Contains(stdout.String(), `"user_id": "123456"`) {
		t.Fatalf("unexpected whoami output:\n%s", stdout.String())
	}

	// Verify auth logout.
	stdout.Reset()
	if err := RunAuthWithContext([]string{"logout"}, AuthIO{Stdout: &stdout, Stderr: &stderr}, selection, "", false, oidcSrv.Client()); err != nil {
		t.Fatalf("auth logout failed: %v", err)
	}
	cfg, err := LoadFileConfig(ConfigPathFor(selection))
	if err != nil || cfg.Auth != nil {
		t.Fatalf("expected cleared auth config, got err=%v auth=%+v", err, cfg.Auth)
	}
}

func TestAutoRefreshAndWriteModeGuards(t *testing.T) {
	setupIsolatedEnv(t)
	var refreshed atomic.Int32
	var gotAuthHeader string
	var gotMethod, gotPath string

	expiredJWT := makeTestJWT("42", "cust1", "a@b.com", time.Now().Add(-5*time.Minute))
	freshJWT := makeTestJWT("42", "cust1", "a@b.com", time.Now().Add(15*time.Minute))

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/realms/scp/protocol/openid-connect/token":
			refreshed.Add(1)
			_ = json.NewEncoder(w).Encode(TokenResponse{
				AccessToken:  freshJWT,
				RefreshToken: "rotated-refresh-token",
				TokenType:    "Bearer",
				ExpiresIn:    900,
			})
		case "/scp-core/api/v1/servers":
			gotAuthHeader = r.Header.Get("Authorization")
			gotMethod = r.Method
			gotPath = r.URL.Path
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`[{"id":1001,"name":"eu2","hostname":"eu2.ncp.example"}]`))
		case "/scp-core/api/v1/servers/1001":
			gotAuthHeader = r.Header.Get("Authorization")
			gotMethod = r.Method
			gotPath = r.URL.Path
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"uuid":"task-1","state":"RUNNING"}`))
		case "/scp-core/api/v1/servers/1001/disks/vda:format":
			gotAuthHeader = r.Header.Get("Authorization")
			gotMethod = r.Method
			gotPath = r.URL.Path
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"uuid":"task-2","state":"RUNNING"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	selection := contextflow.New("netcup", "NETCUP_CONTEXT").DefaultSelection()
	if err := SaveFileConfig(ConfigPathFor(selection), FileConfig{
		BaseURL: srv.URL + "/scp-core",
		Issuer:  srv.URL + "/realms/scp",
		Auth: &AuthConfig{
			Mode:         AuthModeDevice,
			AccessToken:  expiredJWT,
			RefreshToken: "initial-refresh-token",
			TokenType:    "Bearer",
			ExpiresAt:    time.Now().Add(-5 * time.Minute).UTC().Format(time.RFC3339),
		},
	}); err != nil {
		t.Fatalf("seed config: %v", err)
	}

	// 1. Read-only GET succeeds and auto-refreshes expired access token.
	var stdout, stderr bytes.Buffer
	if err := Run([]string{"netcup", "servers", "list", "-o", "json"}, "0.9.0", "test", &stdout, &stderr); err != nil {
		t.Fatalf("servers list failed: %v\nstderr: %s", err, stderr.String())
	}
	if refreshed.Load() != 1 {
		t.Fatalf("expected 1 token refresh, got %d", refreshed.Load())
	}
	if gotAuthHeader != "Bearer "+freshJWT || gotMethod != "GET" || gotPath != "/scp-core/api/v1/servers" {
		t.Fatalf("unexpected request: auth=%q method=%q path=%q", gotAuthHeader, gotMethod, gotPath)
	}
	if !strings.Contains(stdout.String(), "eu2.ncp.example") {
		t.Fatalf("unexpected stdout: %s", stdout.String())
	}
	// Rotated refresh token must be persisted.
	updated, err := LoadFileConfig(ConfigPathFor(selection))
	if err != nil || updated.Auth == nil || updated.Auth.RefreshToken != "rotated-refresh-token" {
		t.Fatalf("expected rotated refresh token persisted, got %+v err=%v", updated.Auth, err)
	}

	// 2. PATCH is blocked in default readonly mode.
	stdout.Reset()
	stderr.Reset()
	err = Run([]string{"netcup", "servers", "update", "1001", "nickname:test"}, "0.9.0", "test", &stdout, &stderr)
	if err == nil || !strings.Contains(err.Error(), "NETCUP_WRITE_MODE=readonly") {
		t.Fatalf("expected readonly block on PATCH, got err=%v", err)
	}

	// 3. PATCH succeeds in NETCUP_WRITE_MODE=write, while :format is still blocked.
	t.Setenv("NETCUP_WRITE_MODE", "write")
	stdout.Reset()
	stderr.Reset()
	if err := Run([]string{"netcup", "servers", "update", "1001", "nickname:test"}, "0.9.0", "test", &stdout, &stderr); err != nil {
		t.Fatalf("expected PATCH allowed in write mode, got err=%v\nstderr:%s", err, stderr.String())
	}
	if gotMethod != "PATCH" || gotPath != "/scp-core/api/v1/servers/1001" {
		t.Fatalf("unexpected PATCH request: %s %s", gotMethod, gotPath)
	}

	stdout.Reset()
	stderr.Reset()
	err = Run([]string{"netcup", "disks", "format", "1001", "vda"}, "0.9.0", "test", &stdout, &stderr)
	if err == nil || !strings.Contains(err.Error(), "NETCUP_WRITE_MODE=write") {
		t.Fatalf("expected :format blocked in write mode, got err=%v", err)
	}

	// 4. :format succeeds in NETCUP_WRITE_MODE=destructive.
	t.Setenv("NETCUP_WRITE_MODE", "destructive")
	stdout.Reset()
	stderr.Reset()
	if err := Run([]string{"netcup", "disks", "format", "1001", "vda"}, "0.9.0", "test", &stdout, &stderr); err != nil {
		t.Fatalf("expected :format allowed in destructive mode, got err=%v\nstderr:%s", err, stderr.String())
	}
	if gotMethod != "POST" || gotPath != "/scp-core/api/v1/servers/1001/disks/vda:format" {
		t.Fatalf("unexpected format request: %s %s", gotMethod, gotPath)
	}
}

func TestLiveSpec(t *testing.T) {
	url := strings.TrimSpace(os.Getenv("NETCUP_SPEC_CHECK_URL"))
	if url == "" {
		t.Skip("set NETCUP_SPEC_CHECK_URL to validate against live Netcup OpenAPI")
	}
	resp, err := http.Get(url)
	if err != nil {
		t.Fatalf("fetch live spec: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read live spec: %v", err)
	}
	if _, err := (SpecLoader{}).LoadWithOptions(body, restish.LoadOptions{SourceURL: url}); err != nil {
		t.Fatalf("live spec failed normalization: %v", err)
	}
}
