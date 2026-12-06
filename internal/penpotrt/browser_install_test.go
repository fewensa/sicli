//go:build linux || darwin

package penpotrt

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const mockBrowserDir = "chrome-headless-shell-linux64"

type browserZipEntry struct {
	name string
	body string
	mode os.FileMode
}

func makeBrowserZIP(t *testing.T, extras ...browserZipEntry) []byte {
	t.Helper()
	var data bytes.Buffer
	archive := zip.NewWriter(&data)
	entries := append([]browserZipEntry{
		{mockBrowserDir + "/chrome-headless-shell", "#!/bin/sh\n", 0o644},
		{mockBrowserDir + "/icudtl.dat", "mock ICU data", 0o644},
		{mockBrowserDir + "/lib/libtest.so", "mock shared library", 0o644},
	}, extras...)
	for _, entry := range entries {
		header := &zip.FileHeader{Name: entry.name, Method: zip.Deflate}
		header.SetMode(entry.mode)
		writer, err := archive.CreateHeader(header)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fmt.Fprint(writer, entry.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	return data.Bytes()
}

func noBrowser(string) (string, error) { return "", os.ErrNotExist }

func testBrowserCacheDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "cache")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestMissingBrowserDownloadsAndReusesVerifiedCache(t *testing.T) {
	archive := makeBrowserZIP(t, browserZipEntry{mockBrowserDir + "/lib/current.so", "libtest.so", os.ModeSymlink | 0o777})
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.Write(archive)
	}))
	t.Cleanup(server.Close)

	cacheDir := testBrowserCacheDir(t)
	shell := headlessShell{platform: "linux64", sha256: fmt.Sprintf("%x", sha256.Sum256(archive)), urls: []string{server.URL}}
	installDir := filepath.Join(cacheDir, "browser", "chrome-headless-shell-"+headlessShellVersion+"-linux64")
	want := filepath.Join(installDir, mockBrowserDir, "chrome-headless-shell")

	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			browser, err := resolveBrowser(t.Context(), cacheDir, "", "linux", noBrowser, shell)
			if err != nil || browser != want {
				t.Errorf("browser = %q, %v, want %q", browser, err, want)
			}
		})
	}
	wg.Wait()
	if got := requests.Load(); got != 1 {
		t.Fatalf("concurrent invocations made %d HTTP requests, want one", got)
	}
	assertMode(t, filepath.Join(cacheDir, "browser"), 0o700)
	assertMode(t, installDir, 0o700)
	assertMode(t, filepath.Dir(want), 0o700)
	assertMode(t, want, 0o755)
	for name, expected := range map[string]string{
		"icudtl.dat": "mock ICU data", "lib/libtest.so": "mock shared library", "lib/current.so": "mock shared library",
	} {
		got, err := os.ReadFile(filepath.Join(filepath.Dir(want), name))
		if err != nil || string(got) != expected {
			t.Errorf("archive entry %s = %q, %v, want %q", name, got, err, expected)
		}
	}

	if got, err := resolveBrowser(t.Context(), cacheDir, "", "linux", noBrowser, shell); err != nil || got != want {
		t.Fatalf("cache hit = %q, %v, want %q", got, err, want)
	}
	if got := requests.Load(); got != 1 {
		t.Fatalf("cache hit made an HTTP request")
	}
}

func TestBrowserDownloadFallsBackToMirror(t *testing.T) {
	t.Run("unavailable primary", func(t *testing.T) { testBrowserMirror(t, false) })
	t.Run("stalled primary", func(t *testing.T) { testBrowserMirror(t, true) })
}

func testBrowserMirror(t *testing.T, stall bool) {
	t.Helper()
	archive := makeBrowserZIP(t)
	paths := []string{"/primary", "/mirror"}
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		index := int(requests.Add(1)) - 1
		if index >= len(paths) || r.URL.Path != paths[index] {
			t.Error("download sources were not tried in order")
		}
		switch r.URL.Path {
		case "/primary":
			if stall {
				w.WriteHeader(http.StatusOK)
				w.(http.Flusher).Flush()
				<-r.Context().Done()
				return
			}
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
		case "/mirror":
			w.Write(archive)
		default:
			t.Error("unexpected download path")
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	shell := headlessShell{platform: "linux64", sha256: fmt.Sprintf("%x", sha256.Sum256(archive)),
		urls: []string{server.URL + "/primary", server.URL + "/mirror"}}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	if _, err := resolveBrowser(ctx, testBrowserCacheDir(t), "", "linux", noBrowser, shell); err != nil {
		t.Fatal(err)
	}
	if requests.Load() != 2 {
		t.Fatal("expected one request to each source")
	}
}

func TestInvalidBrowserArchiveDoesNotPoisonCache(t *testing.T) {
	for _, tc := range []struct {
		name      string
		extras    []browserZipEntry
		badDigest bool
		wantError string
	}{
		{name: "checksum", badDigest: true, wantError: "SHA-256"},
		{name: "path traversal", extras: []browserZipEntry{{mockBrowserDir + "/../../../escaped", "bad", 0o644}},
			wantError: "browser ZIP"},
		{name: "escaping symlink", extras: []browserZipEntry{{mockBrowserDir + "/escape", "../../escaped", os.ModeSymlink | 0o777}},
			wantError: "unsafe symlink"},
		{name: "absolute symlink", extras: []browserZipEntry{{mockBrowserDir + "/escape", "/tmp/escaped", os.ModeSymlink | 0o777}},
			wantError: "unsafe symlink"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			archive := makeBrowserZIP(t, tc.extras...)
			good := makeBrowserZIP(t)
			var useGood atomic.Bool
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if useGood.Load() {
					w.Write(good)
				} else {
					w.Write(archive)
				}
			}))
			t.Cleanup(server.Close)
			digest := fmt.Sprintf("%x", sha256.Sum256(archive))
			if tc.badDigest {
				digest = strings.Repeat("0", 64)
			}
			shell := headlessShell{platform: "linux64", sha256: digest, urls: []string{server.URL}}
			cacheDir := testBrowserCacheDir(t)
			if _, err := resolveBrowser(t.Context(), cacheDir, "", "linux", noBrowser, shell); err == nil ||
				!strings.Contains(err.Error(), tc.wantError) {
				t.Fatalf("error = %v, want %q", err, tc.wantError)
			}
			entries, err := os.ReadDir(filepath.Join(cacheDir, "browser"))
			if err != nil || len(entries) != 1 || entries[0].Name() != "download.lock" {
				t.Fatalf("failed download left entries in the cache: %v, %v", entries, err)
			}
			if _, err := os.Lstat(filepath.Join(cacheDir, "escaped")); !os.IsNotExist(err) {
				t.Fatalf("archive wrote outside the staging dir: %v", err)
			}
			useGood.Store(true)
			shell.sha256 = fmt.Sprintf("%x", sha256.Sum256(good))
			if _, err := resolveBrowser(t.Context(), cacheDir, "", "linux", noBrowser, shell); err != nil {
				t.Fatalf("could not retry after failed download: %v", err)
			}
		})
	}
}
