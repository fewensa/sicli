package penpotrt

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

const linuxbrewLib = "/home/linuxbrew/.linuxbrew/lib"

func browserBinary() (string, error) {
	home, _ := os.UserHomeDir()
	return findBrowser(os.Getenv("PENPOT_BROWSER_BIN"), home, runtime.GOOS, exec.LookPath)
}

func findBrowser(override, home, goos string, lookup func(string) (string, error)) (string, error) {
	if override != "" {
		if path, err := lookup(override); err == nil {
			return path, nil
		}
		return "", fmt.Errorf("PENPOT_BROWSER_BIN does not name an executable browser")
	}
	for _, name := range []string{"chromium", "chromium-browser", "google-chrome", "google-chrome-stable"} {
		if path, err := lookup(name); err == nil {
			return path, nil
		}
	}
	if goos == "darwin" {
		if path, err := lookup("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"); err == nil {
			return path, nil
		}
	}
	type candidate struct {
		path     string
		revision int
		shell    bool
	}
	var candidates []candidate
	for _, cache := range []string{".cache/ms-playwright", "Library/Caches/ms-playwright"} {
		if home == "" {
			break
		}
		root := escapeGlob(filepath.Join(home, cache))
		revisions, _ := filepath.Glob(filepath.Join(root, "chromium*-*"))
		for _, revisionDir := range revisions {
			family, revision, _ := strings.Cut(filepath.Base(revisionDir), "-")
			version, err := strconv.Atoi(revision)
			if err != nil {
				continue
			}
			var patterns []string
			switch family {
			case "chromium_headless_shell":
				patterns = []string{"chrome-headless-shell-*/chrome-headless-shell"}
			case "chromium":
				patterns = []string{"chrome-*/chrome"}
				if goos == "darwin" {
					patterns = append(patterns,
						"chrome-*/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing",
						"chrome-*/Chromium.app/Contents/MacOS/Chromium")
				}
			}
			for _, pattern := range patterns {
				matches, _ := filepath.Glob(filepath.Join(escapeGlob(revisionDir), pattern))
				for _, path := range matches {
					candidates = append(candidates, candidate{path, version, family == "chromium_headless_shell"})
				}
			}
		}
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		left, right := candidates[i], candidates[j]
		if left.revision != right.revision {
			return left.revision > right.revision
		}
		return left.shell && !right.shell
	})
	for _, browser := range candidates {
		if path, err := lookup(browser.path); err == nil {
			return path, nil
		}
	}
	return "", fmt.Errorf("no Chromium browser found; set PENPOT_BROWSER_BIN or install Chromium")
}

func escapeGlob(path string) string {
	return strings.NewReplacer("[", "[[]", "*", "[*]", "?", "[?]").Replace(path)
}

func browserArgs(binary, profile string) []string {
	var args []string
	if filepath.Base(binary) != "chrome-headless-shell" {
		args = append(args, "--headless=new")
	}
	return append(args, "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage", "--no-first-run",
		"--no-default-browser-check", "--remote-debugging-port=0", "--user-data-dir="+profile, "about:blank")
}

func browserEnv(env []string, goos, lib string) []string {
	if goos != "linux" {
		return env
	}
	info, err := os.Stat(lib)
	if err != nil || !info.IsDir() {
		return env
	}
	const key = "LD_LIBRARY_PATH="
	for i, entry := range env {
		if paths, ok := strings.CutPrefix(entry, key); ok {
			for _, path := range filepath.SplitList(paths) {
				if path == lib {
					return env
				}
			}
			env = append([]string(nil), env...)
			if paths != "" {
				lib += string(os.PathListSeparator) + paths
			}
			env[i] = key + lib
			return env
		}
	}
	return append(append([]string(nil), env...), key+lib)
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
