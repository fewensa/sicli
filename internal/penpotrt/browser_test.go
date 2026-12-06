package penpotrt

import (
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestBrowserDiscovery(t *testing.T) {
	path := t.TempDir()
	t.Setenv("PATH", path)
	write := func(name string, mode os.FileMode) string {
		t.Helper()
		binary := filepath.Join(path, name)
		if err := os.WriteFile(binary, []byte("#!/bin/sh\n"), mode); err != nil {
			t.Fatal(err)
		}
		return binary
	}
	chrome := write("google-chrome", 0o700)
	custom := write("custom", 0o700)
	write("chromium", 0o700)
	invalid := write("invalid", 0o600)
	for _, tc := range []struct{ override, want string }{
		{custom, custom}, {"", chrome},
	} {
		if got, err := findBrowser(tc.override, "linux", exec.LookPath); err != nil || got != tc.want {
			t.Fatalf("browser = %q, %v, want %q", got, err, tc.want)
		}
	}
	if _, err := findBrowser(invalid, "linux", exec.LookPath); err == nil {
		t.Fatal("invalid override should produce an error")
	}

	var checked []string
	lookup := func(name string) (string, error) {
		checked = append(checked, name)
		return "", os.ErrNotExist
	}
	wantPATH := []string{"google-chrome", "google-chrome-stable", "chromium", "chromium-browser",
		"microsoft-edge", "microsoft-edge-stable", "brave-browser", "brave", "vivaldi"}
	wantMac := []string{
		"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
		"/Applications/Chromium.app/Contents/MacOS/Chromium",
		"/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
		"/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
	}
	if got, err := findBrowser("", "linux", lookup); got != "" || err != nil || !slices.Equal(checked, wantPATH) {
		t.Fatalf("Linux search = %v, returned %q, %v", checked, got, err)
	}
	checked = nil
	if got, err := findBrowser("", "darwin", lookup); got != "" || err != nil || !slices.Equal(checked, append(wantPATH, wantMac...)) {
		t.Fatalf("macOS search = %v, returned %q, %v", checked, got, err)
	}
}

func TestBrowserFlags(t *testing.T) {
	profile := t.TempDir()
	want := []string{"--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage", "--no-first-run",
		"--no-default-browser-check", "--remote-debugging-port=0", "--user-data-dir=" + profile, "about:blank"}
	if got := browserArgs("/bin/chrome-headless-shell", profile); !slices.Equal(got, want) {
		t.Fatalf("headless shell flags = %v", got)
	}
	if got := browserArgs("/bin/chromium", profile); !slices.Equal(got, append([]string{"--headless=new"}, want...)) {
		t.Fatalf("Chromium flags = %v", got)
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
		"https://fonts.example.test/api/font",
		"http://design.example.test:8443/penpot/api/profile",
		"https://design.example.test/penpot/api/profile",
		"https://design.example.test:8443/api/profile",
		"https://invalid-port.example.test:8443bad/penpot/api/profile",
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
