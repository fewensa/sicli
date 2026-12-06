package aityprt

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fewensa/sicli/internal/contextflow"
)

func TestContextCommandsAndBaseURLPrecedence(t *testing.T) {
	root := isolateTestEnvironment(t)
	serverFor := func(source string) *httptest.Server {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet || r.URL.Path != "/api/v1/health" {
				t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			}
			writeJSON(w, fmt.Sprintf(`{"status":200,"source":%q}`, source))
		}))
		t.Cleanup(server.Close)
		return server
	}
	defaultServer := serverFor("default config")
	workServer := serverFor("work config")
	envServer := serverFor("environment")
	flagServer := serverFor("flag")

	writeConfig := func(dir, origin string) {
		t.Helper()
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "config.toml"), fmt.Appendf(nil, "base_url = %q\n", origin), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	assertSource := func(source string, args ...string) {
		t.Helper()
		out, stderr, err := runAityp(append(args, "-o", "json")...)
		if err != nil {
			t.Fatalf("run %v: %v\n%s", args, err, stderr)
		}
		assertJSON(t, out, fmt.Sprintf(`{"status":200,"source":%q}`, source))
	}
	assertCurrent := func(name string, args ...string) {
		t.Helper()
		out, _, err := runAityp(append(args, "context", "current")...)
		if err != nil || strings.TrimSpace(out) != name {
			t.Fatalf("current context = %q, err = %v, want %q", out, err, name)
		}
	}

	assertCurrent("default")
	var selection contextflow.Selection
	if got, err := resolveBaseURL(selection, "", false); err != nil || got != defaultBaseURL {
		t.Fatalf("default base URL = %q, err = %v", got, err)
	}
	writeConfig(root, defaultServer.URL)
	assertSource("default config", "health")

	if out, _, err := runAityp("context", "use", "work"); err != nil || !strings.Contains(out, "work") {
		t.Fatalf("context use = %q, err = %v", out, err)
	}
	assertCurrent("work")
	writeConfig(filepath.Join(root, "contexts", "work"), workServer.URL)
	out, _, err := runAityp("context", "list")
	if err != nil {
		t.Fatal(err)
	}
	assertJSON(t, out, `{"current":"work","source":"current","contexts":["default","work"]}`)
	assertSource("work config", "health")
	assertSource("default config", "--context=default", "health")

	t.Setenv("AITYP_CONTEXT", "default")
	assertCurrent("default")
	assertCurrent("work", "--context", "work")
	assertSource("default config", "health")
	assertSource("work config", "--context", "work", "health")
	t.Setenv("AITYP_BASE_URL", envServer.URL)
	assertSource("environment", "--context", "work", "health")
	assertSource("flag", "--base-url", flagServer.URL+"/", "--context", "work", "health")
}

func TestBaseURLValidation(t *testing.T) {
	for _, raw := range []string{
		"https://docker.aityp.com", "https://mirror.example/api", "https://[::1]:8080",
		"http://localhost:9000", "http://127.0.0.1:8080",
	} {
		t.Run(raw, func(t *testing.T) {
			got, err := normalizeBaseURL(raw+"/", "test")
			if err != nil || got != raw {
				t.Fatalf("base URL = %q, err = %v", got, err)
			}
		})
	}
	for _, raw := range []string{
		"", "/relative", "https://", "ftp://localhost", "http://docker.aityp.com", "http://localhost.example",
		"http://127.0.0.2", "http://[::1]", "https://user:pass@docker.aityp.com",
		"https://docker.aityp.com?debug=true", "https://docker.aityp.com?", "https://docker.aityp.com#",
	} {
		t.Run(raw, func(t *testing.T) {
			if _, err := normalizeBaseURL(raw, "test"); err == nil {
				t.Fatalf("accepted invalid base URL %q", raw)
			}
		})
	}

	root := isolateTestEnvironment(t)
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "config.toml")
	if err := os.WriteFile(path, []byte(`base_url = "http://public.example"`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := runAityp("health"); err == nil || !strings.Contains(err.Error(), "config.toml must use HTTPS") {
		t.Fatalf("insecure config error = %v", err)
	}
	t.Setenv("AITYP_BASE_URL", "http://public.example")
	if _, _, err := runAityp("health"); err == nil || !strings.Contains(err.Error(), "AITYP_BASE_URL must use HTTPS") {
		t.Fatalf("insecure env error = %v", err)
	}
	for _, test := range []struct {
		args []string
		want string
	}{
		{[]string{"--base-url", "http://public.example", "health"}, "--base-url must use HTTPS"},
		{[]string{"--base-url=", "health"}, "--base-url must be an absolute URL"},
		{[]string{"health", "--base-url"}, "--base-url requires a value"},
		{[]string{"--base-url=https://docker.aityp.com", "health", "--base-url=https://docker.aityp.com"}, "--base-url may only be specified once"},
	} {
		if _, _, err := runAityp(test.args...); err == nil || !strings.Contains(err.Error(), test.want) {
			t.Errorf("run %v = %v, want %q", test.args, err, test.want)
		}
	}
}
