package penpotrt

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func findBrowser(override, goos string, lookup func(string) (string, error)) (string, error) {
	if override != "" {
		if path, err := lookup(override); err == nil {
			return path, nil
		}
		return "", fmt.Errorf("PENPOT_BROWSER_BIN does not name an executable browser")
	}
	for _, name := range []string{
		"google-chrome", "google-chrome-stable", "chromium", "chromium-browser",
		"microsoft-edge", "microsoft-edge-stable", "brave-browser", "brave", "vivaldi",
	} {
		if path, err := lookup(name); err == nil {
			return path, nil
		}
	}
	if goos == "darwin" {
		for _, name := range []string{
			"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
			"/Applications/Chromium.app/Contents/MacOS/Chromium",
			"/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
			"/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
		} {
			if path, err := lookup(name); err == nil {
				return path, nil
			}
		}
	}
	return "", nil
}

func browserArgs(binary, profile string) []string {
	var args []string
	if filepath.Base(binary) != "chrome-headless-shell" {
		args = append(args, "--headless=new")
	}
	return append(args, "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage", "--no-first-run",
		"--no-default-browser-check", "--remote-debugging-port=0", "--user-data-dir="+profile, "about:blank")
}

func waitDevTools(ctx context.Context, profile string, client *http.Client) (string, error) {
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		data, err := os.ReadFile(filepath.Join(profile, "DevToolsActivePort"))
		if err == nil {
			first, _, _ := strings.Cut(string(data), "\n")
			port, err := strconv.ParseUint(strings.TrimSpace(first), 10, 16)
			if err == nil && port > 0 {
				if endpoint := pageDebugger(ctx, client, strconv.FormatUint(port, 10)); endpoint != "" {
					return endpoint, nil
				}
			}
		}
		select {
		case <-ctx.Done():
			return "", fmt.Errorf("Chromium did not expose a page debugging endpoint")
		case <-ticker.C:
		}
	}
}

func pageDebugger(ctx context.Context, client *http.Client, port string) string {
	host := "127.0.0.1:" + port
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+host+"/json/list", nil)
	if err != nil {
		return ""
	}
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	var targets []struct {
		Type     string `json:"type"`
		URL      string `json:"url"`
		Debugger string `json:"webSocketDebuggerUrl"`
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&targets) != nil {
		return ""
	}
	for _, target := range targets {
		endpoint, err := url.Parse(target.Debugger)
		if target.Type == "page" && target.URL == "about:blank" && err == nil && endpoint.Scheme == "ws" &&
			endpoint.Host == host && endpoint.User == nil && strings.HasPrefix(endpoint.Path, "/devtools/page/") {
			return endpoint.String()
		}
	}
	return ""
}
