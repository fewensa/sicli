//go:build linux || darwin

package penpotrt

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const headlessShellVersion = "158.0.8127.107"

type headlessShell struct {
	platform string
	sha256   string
	urls     []string
}

func chromeHeadlessShell(goos, goarch string) headlessShell {
	var platform, digest string
	switch goos + "/" + goarch {
	case "linux/amd64":
		platform, digest = "linux64", "a471489f6d63a8bf235009d2a74f4465e9adff3c79eb8620602775a284b999af"
	case "linux/arm64":
		platform, digest = "linux-arm64", "efa5fb5763113b9ef27ca815ec53550e20626c033681a59a7f00bbbde7a59bcd"
	case "darwin/amd64":
		platform, digest = "mac-x64", "342b6f94805bc36cfd19118e34991d8416956d79189cf027c6c1fd74d75b91b7"
	case "darwin/arm64":
		platform, digest = "mac-arm64", "9ab7c86e4bee7ad5d0d6ae4eb7f23ebf82392cb404ed1e92664095bd152265e7"
	default:
		return headlessShell{}
	}
	suffix := headlessShellVersion + "/" + platform + "/chrome-headless-shell-" + platform + ".zip"
	return headlessShell{platform: platform, sha256: digest, urls: []string{
		"https://storage.googleapis.com/chrome-for-testing-public/" + suffix,
		"https://registry.npmmirror.com/-/binary/chrome-for-testing/" + suffix,
	}}
}

func browserBinary(ctx context.Context, cacheDir string) (string, error) {
	return resolveBrowser(ctx, cacheDir, os.Getenv("PENPOT_BROWSER_BIN"), runtime.GOOS, exec.LookPath,
		chromeHeadlessShell(runtime.GOOS, runtime.GOARCH))
}

func resolveBrowser(ctx context.Context, cacheDir, override, goos string, lookup func(string) (string, error), shell headlessShell) (string, error) {
	binary, err := findBrowser(override, goos, lookup)
	if err != nil || binary != "" {
		return binary, err
	}
	if shell.platform == "" {
		return "", fmt.Errorf("no browser found and no Chrome Headless Shell build is available for this platform; set PENPOT_BROWSER_BIN")
	}

	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	binary, err = installHeadlessShell(ctx, filepath.Join(cacheDir, "browser"), shell)
	if err != nil {
		return "", fmt.Errorf("could not cache Chrome Headless Shell %s: %w", headlessShellVersion, err)
	}
	return binary, nil
}

func installHeadlessShell(ctx context.Context, dir string, shell headlessShell) (string, error) {
	if err := bridgeDir(dir, true); err != nil {
		return "", err
	}
	lock, err := lockBridge(ctx, dir, "download.lock")
	if err != nil {
		return "", err
	}
	defer lock.Close()

	archiveDir := "chrome-headless-shell-" + shell.platform
	installDir := filepath.Join(dir, "chrome-headless-shell-"+headlessShellVersion+"-"+shell.platform)
	binaryRel := filepath.Join(archiveDir, "chrome-headless-shell")
	binary := filepath.Join(installDir, binaryRel)
	if info, err := os.Lstat(installDir); err == nil {
		if err := checkPrivate(info, true); err != nil {
			return "", err
		}
		if info, err := os.Lstat(filepath.Join(installDir, archiveDir)); err != nil || checkPrivate(info, true) != nil {
			return "", fmt.Errorf("invalid Chrome Headless Shell directory in the browser cache")
		}
		if info, err := os.Lstat(binary); err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o100 == 0 {
			return "", fmt.Errorf("invalid Chrome Headless Shell executable in the browser cache")
		}
		return binary, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}

	stage, err := os.MkdirTemp(dir, ".download-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(stage)
	archive := filepath.Join(stage, "browser.zip")
	var attempts []error
	for i, source := range shell.urls {
		timeout := 2 * time.Minute
		if deadline, ok := ctx.Deadline(); ok {
			timeout = min(timeout, time.Until(deadline)/time.Duration(len(shell.urls)-i))
		}
		attempt, cancel := context.WithTimeout(ctx, timeout)
		err := downloadBrowserArchive(attempt, source, archive, shell.sha256)
		cancel()
		if err == nil {
			attempts = nil
			break
		}
		attempts = append(attempts, err)
		if ctx.Err() != nil {
			break
		}
	}
	if len(attempts) != 0 {
		return "", errors.Join(attempts...)
	}

	extracted := filepath.Join(stage, "install")
	if err := os.Mkdir(extracted, 0o700); err != nil {
		return "", err
	}
	if err := extractBrowserArchive(ctx, archive, extracted, archiveDir); err != nil {
		return "", err
	}
	executable := filepath.Join(extracted, binaryRel)
	if info, err := os.Lstat(executable); err != nil || !info.Mode().IsRegular() {
		return "", fmt.Errorf("browser archive is missing the Chrome Headless Shell executable")
	}
	if err := os.Chmod(executable, 0o755); err != nil {
		return "", err
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if err := os.Rename(extracted, installDir); err != nil {
		return "", err
	}
	return binary, nil
}

func downloadBrowserArchive(ctx context.Context, source, archive, expectedSHA256 string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, source, nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("browser download from %s returned HTTP %d", req.URL.Host, resp.StatusCode)
	}

	const limit = 256 << 20
	if resp.ContentLength > limit {
		return fmt.Errorf("browser archive exceeds the download size limit")
	}
	file, err := os.Create(archive)
	if err != nil {
		return err
	}
	digest := sha256.New()
	written, copyErr := io.Copy(io.MultiWriter(file, digest), io.LimitReader(resp.Body, limit+1))
	if err := errors.Join(copyErr, file.Close()); err != nil {
		return err
	}
	if written > limit {
		return fmt.Errorf("browser archive exceeds the download size limit")
	}
	if fmt.Sprintf("%x", digest.Sum(nil)) != expectedSHA256 {
		return fmt.Errorf("browser archive from %s failed SHA-256 verification", req.URL.Host)
	}
	return nil
}

func extractBrowserArchive(ctx context.Context, archive, dest, archiveDir string) error {
	reader, err := zip.OpenReader(archive)
	if reader != nil {
		defer reader.Close()
	}
	if err != nil {
		return fmt.Errorf("invalid browser ZIP: %w", err)
	}
	root, err := os.OpenRoot(dest)
	if err != nil {
		return err
	}
	defer root.Close()

	validPath := func(name string) bool {
		return fs.ValidPath(name) && !strings.ContainsAny(name, "\\\x00:") &&
			(name == archiveDir || strings.HasPrefix(name, archiveDir+"/"))
	}
	type symlink struct{ name, target string }
	var links []symlink
	remaining := uint64(1 << 30)
	for _, entry := range reader.File {
		if err := ctx.Err(); err != nil {
			return err
		}
		name := strings.TrimSuffix(entry.Name, "/")
		mode := entry.Mode()
		if !validPath(name) || (name == archiveDir && !mode.IsDir()) {
			return fmt.Errorf("unsafe path in browser ZIP: %q", entry.Name)
		}
		if entry.UncompressedSize64 > remaining {
			return fmt.Errorf("browser ZIP exceeds the extraction size limit")
		}
		remaining -= entry.UncompressedSize64
		switch {
		case mode.IsDir():
			if err := root.MkdirAll(name, 0o700); err != nil {
				return err
			}
		case mode.IsRegular():
			if err := extractBrowserFile(root, entry, name); err != nil {
				return err
			}
		case mode.Type() == os.ModeSymlink:
			file, err := entry.Open()
			if err != nil {
				return err
			}
			targetBytes, readErr := io.ReadAll(io.LimitReader(file, 4097))
			if err := errors.Join(readErr, file.Close()); err != nil {
				return err
			}
			target := string(targetBytes)
			if target == "" || len(targetBytes) > 4096 || path.IsAbs(target) || strings.ContainsAny(target, "\\\x00:") ||
				!validPath(path.Clean(path.Join(path.Dir(name), target))) {
				return fmt.Errorf("unsafe symlink in browser ZIP: %q", entry.Name)
			}
			links = append(links, symlink{name, target})
		default:
			return fmt.Errorf("unsupported file type in browser ZIP: %q", entry.Name)
		}
	}
	// Extract regular entries first so archive paths cannot write through links.
	for _, link := range links {
		if err := root.MkdirAll(path.Dir(link.name), 0o700); err != nil {
			return err
		}
		if err := root.Symlink(link.target, link.name); err != nil {
			return err
		}
	}
	if len(links) == 0 {
		return nil
	}
	archiveRoot, err := os.OpenRoot(filepath.Join(dest, archiveDir))
	if err != nil {
		return err
	}
	defer archiveRoot.Close()
	for _, link := range links {
		if _, err := archiveRoot.Stat(strings.TrimPrefix(link.name, archiveDir+"/")); err != nil {
			return fmt.Errorf("unsafe symlink in browser ZIP: %q: %w", link.name, err)
		}
	}
	return nil
}

func extractBrowserFile(root *os.Root, entry *zip.File, name string) error {
	if err := root.MkdirAll(path.Dir(name), 0o700); err != nil {
		return err
	}
	source, err := entry.Open()
	if err != nil {
		return err
	}
	defer source.Close()
	file, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, entry.Mode().Perm()|0o600)
	if err != nil {
		return err
	}
	_, err = io.Copy(file, source)
	return errors.Join(err, file.Close())
}
