package releasecheck

import (
	"bytes"
	"crypto/sha256"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"testing"
)

func TestTrackedFilesArePortable(t *testing.T) {
	const repo = "../.."
	cmd := exec.CommandContext(t.Context(), "git", "ls-files", "-z")
	cmd.Dir = repo
	tracked, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	if len(tracked) == 0 {
		t.Fatal("no tracked files to check")
	}

	check := func(name string, content []byte) {
		if !isPortable(content) {
			t.Errorf("%s contains a machine-specific or private deployment reference", name)
		}
	}

	for _, entry := range bytes.Split(bytes.TrimSuffix(tracked, []byte{0}), []byte{0}) {
		name := string(entry)
		file := filepath.Join(repo, filepath.FromSlash(name))
		info, err := os.Lstat(file)
		if err != nil {
			t.Fatal(err)
		}
		var content []byte
		if info.Mode()&os.ModeSymlink != 0 {
			target, err := os.Readlink(file)
			if err != nil {
				t.Fatal(err)
			}
			content = []byte(target)
		} else {
			content, err = os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
		}
		check(name, entry)
		check(name, content)
	}
}

var hostnameWords = regexp.MustCompile("[a-z0-9.-]{11,}")

// Fingerprints of the retired deployment domain and former default host.
var retiredHostDigests = []struct {
	length int
	digest [sha256.Size]byte
}{
	{length: 11, digest: [sha256.Size]byte{
		0xb8, 0x59, 0x90, 0xe3, 0x1b, 0x96, 0xeb, 0x48,
		0x2d, 0x60, 0x9d, 0x1f, 0x4b, 0x67, 0x01, 0x46,
		0xda, 0xca, 0xa7, 0x0b, 0xd4, 0xf8, 0xe4, 0xf6,
		0xc8, 0x34, 0x0f, 0xb9, 0xbb, 0xd0, 0x00, 0x27,
	}},
	{length: 18, digest: [sha256.Size]byte{
		0x84, 0x74, 0x77, 0xa1, 0xa7, 0x1f, 0xdd, 0x00,
		0x39, 0x77, 0x67, 0x5a, 0xc5, 0x6c, 0x72, 0x28,
		0x40, 0xb1, 0xcb, 0x00, 0x52, 0xcb, 0xcf, 0xce,
		0xd4, 0x67, 0x4b, 0x85, 0x7b, 0x8d, 0x2d, 0xde,
	}},
}

func isPortable(content []byte) bool {
	content = bytes.ToLower(content)
	for _, marker := range []string{"linux" + "brew", "ms-play" + "wright", "browser" + "env", "{{internal_domain_" + "avjm7d3m}}"} {
		if bytes.Contains(content, []byte(marker)) {
			return false
		}
	}
	for _, word := range hostnameWords.FindAll(content, -1) {
		for _, host := range retiredHostDigests {
			for i := 0; i+host.length <= len(word); i++ {
				if sha256.Sum256(word[i:i+host.length]) == host.digest {
					return false
				}
			}
		}
	}
	return true
}

func TestPortabilityMarkersAreRejected(t *testing.T) {
	for i, marker := range []string{
		"{{INTERNAL_DOMAIN_" + "avjm7d3m}}",
		"/home/linux" + "brew",
		"linux" + "brewLib",
		"browser" + "Env",
		"ms-play" + "wright",
	} {
		if isPortable([]byte("prefix " + marker + " suffix")) {
			t.Errorf("forbidden marker %d passed the portability check", i+1)
		}
	}
}
