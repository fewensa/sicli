package releasecheck

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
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

	// Fingerprint the retired deployment hostname without storing it in the repository.
	const hostLength = 18
	retiredDigest, err := hex.DecodeString("847477a1a71fdd003977675ac56c722840b1cb0052cbcfced4674b857b8d2dde")
	if err != nil {
		t.Fatal(err)
	}
	want := [sha256.Size]byte(retiredDigest)
	hostWords := regexp.MustCompile("[A-Za-z0-9.-]{18,}")
	check := func(name string, content []byte) {
		for _, marker := range []string{"linux" + "brew", "ms-play" + "wright", "{{INTERNAL_DOMAIN_" + "avjm7d3m}}"} {
			if bytes.Contains(content, []byte(marker)) {
				t.Errorf("%s contains a machine-specific or private deployment reference", name)
			}
		}
		for _, word := range hostWords.FindAll(bytes.ToLower(content), -1) {
			for i := 0; i+hostLength <= len(word); i++ {
				if sha256.Sum256(word[i:i+hostLength]) == want {
					t.Errorf("%s contains the retired deployment hostname", name)
					return
				}
			}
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
