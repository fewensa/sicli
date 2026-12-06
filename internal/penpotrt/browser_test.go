package penpotrt

import (
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestBrowserDiscovery(t *testing.T) {
	home := t.TempDir()
	path := t.TempDir()
	write := func(name string) string {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte("#!/bin/sh\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		return name
	}
	oldShell := write(filepath.Join(home, ".cache/ms-playwright/chromium_headless_shell-199/chrome-headless-shell-linux64/chrome-headless-shell"))
	newChrome := write(filepath.Join(home, "Library/Caches/ms-playwright/chromium-200/chrome-mac-arm64/chrome"))
	assertBrowser := func(override, goos string, lookup func(string) (string, error), want string) {
		t.Helper()
		if got, err := findBrowser(override, home, goos, lookup); err != nil || got != want {
			t.Fatalf("browser = %q, %v, want %q", got, err, want)
		}
	}
	t.Setenv("PATH", path)
	assertBrowser("", "linux", exec.LookPath, newChrome)
	newShell := write(filepath.Join(home, ".cache/ms-playwright/chromium_headless_shell-200/chrome-headless-shell-linux64/chrome-headless-shell"))
	assertBrowser("", "linux", exec.LookPath, newShell)
	chrome := write(filepath.Join(path, "google-chrome"))
	assertBrowser("", "linux", exec.LookPath, chrome)
	chromium := write(filepath.Join(path, "chromium"))
	assertBrowser("", "linux", exec.LookPath, chromium)
	assertBrowser(oldShell, "linux", exec.LookPath, oldShell)
	if _, err := findBrowser("missing", home, "linux", exec.LookPath); err == nil {
		t.Fatal("invalid override should produce an error")
	}
	macCache := write(filepath.Join(home, "Library/Caches/ms-playwright/chromium-201/chrome-mac-arm64",
		"Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing"))
	t.Setenv("PATH", t.TempDir())
	assertBrowser("", "darwin", exec.LookPath, macCache)
	mac := "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
	assertBrowser("", "darwin", func(name string) (string, error) {
		if name == mac {
			return name, nil
		}
		return "", fmt.Errorf("unavailable")
	}, mac)
}

func TestBrowserFlagsAndLibraryPath(t *testing.T) {
	profile := t.TempDir()
	want := []string{"--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage", "--no-first-run",
		"--no-default-browser-check", "--remote-debugging-port=0", "--user-data-dir=" + profile, "about:blank"}
	if got := browserArgs("/bin/chrome-headless-shell", profile); !slices.Equal(got, want) {
		t.Fatalf("headless shell flags = %v", got)
	}
	if got := browserArgs("/bin/chromium", profile); !slices.Equal(got, append([]string{"--headless=new"}, want...)) {
		t.Fatalf("Chromium flags = %v", got)
	}
	lib := t.TempDir()
	for _, tc := range []struct {
		os   string
		env  []string
		want []string
	}{
		{"linux", []string{"A=1"}, []string{"A=1", "LD_LIBRARY_PATH=" + lib}},
		{"linux", []string{"A=1", "LD_LIBRARY_PATH=/former"}, []string{"A=1", "LD_LIBRARY_PATH=" + lib + string(os.PathListSeparator) + "/former"}},
		{"linux", []string{"LD_LIBRARY_PATH=" + lib}, []string{"LD_LIBRARY_PATH=" + lib}},
		{"darwin", []string{"A=1"}, []string{"A=1"}},
	} {
		if got := browserEnv(tc.env, tc.os, lib); !slices.Equal(got, tc.want) {
			t.Fatalf("browser environment = %v, want %v", got, tc.want)
		}
	}
	if got := browserEnv([]string{"A=1"}, "linux", filepath.Join(lib, "missing")); !slices.Equal(got, []string{"A=1"}) {
		t.Fatal("added an unavailable library path")
	}
}

func TestBrowserAuthURL(t *testing.T) {
	const rawBase = "https://design.example.test:8443/penpot"
	base, _ := url.Parse(rawBase)
	for _, target := range []string{
		rawBase + "/api/rpc/command/get-profile",
		rawBase + "/assets/img?id=asset",
		rawBase + "/api/",
	} {
		if !browserAuthURL(base, target) {
			t.Errorf("missing injection for %s", target)
		}
	}
	for _, target := range []string{
		"https://fonts.googleapis.com/api/font",
		"http://design.example.test:8443/penpot/api/profile",
		"https://design.example.test/penpot/api/profile",
		"https://design.example.test:8443/api/profile",
		"https://design.example.test:8443.evil/penpot/api/profile",
		rawBase + "/api",
		rawBase + "/assets",
		rawBase + "/api-v2/request",
		rawBase + "/assets-backup/image",
		rawBase + "/api/%2e%2e/profile",
		rawBase + "/api/foo%5c..%5c..%5cprofile",
		rawBase + "/workspace?asset=/api/profile",
	} {
		if browserAuthURL(base, target) {
			t.Errorf("unexpected injection for %s", target)
		}
	}
}

func TestRedactsBothTokensWithEquivalentEncodings(t *testing.T) {
	pat := "pat+alpha/secret"
	key := "mcp+bravo/secret"
	redact := tokenRedactor(pat, key, "")
	got := redact(strings.Join([]string{
		"Authorization: Token " + pat,
		"userToken=" + url.QueryEscape(key),
		"access_token=%70at+alpha%2f%73ecret",
		"mcp_token=" + key,
	}, "\n"))
	want := "Authorization: Token ***\nuserToken=***\naccess_token=***\nmcp_token=***"
	if got != want {
		t.Fatal("unexpected credential redaction")
	}
}

func TestBrowserDefaultPort(t *testing.T) {
	for _, raw := range []string{"https://design.example.test:443/penpot", "https://design.example.test/penpot"} {
		base, _ := url.Parse(raw)
		if got := browserFetchPattern(base); got != "https://design.example.test/penpot/*" {
			t.Fatalf("Fetch pattern = %q", got)
		}
		for _, target := range []string{
			"https://design.example.test/penpot/api/profile",
			"https://design.example.test:443/penpot/assets/image",
		} {
			if !browserAuthURL(base, target) {
				t.Fatalf("default port did not match %s", target)
			}
		}
		for _, target := range []string{
			"https://design.example.test:444/penpot/api/profile",
			"https://design.example.test./penpot/api/profile",
		} {
			if browserAuthURL(base, target) {
				t.Fatalf("different origin matched %s", target)
			}
		}
	}
}
