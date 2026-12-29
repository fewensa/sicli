package releasecheck

import (
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

type target struct {
	Command string
	GOOS    string `yaml:"goos"`
	GOARCH  string `yaml:"goarch"`
}

func TestReleaseTargetsAndChecksums(t *testing.T) {
	just, err := exec.LookPath("just")
	if err != nil {
		t.Skip("just is required to exercise release recipes")
	}
	runJust := func(args ...string) (string, error) {
		cmd := exec.CommandContext(t.Context(), just, args...)
		cmd.Dir = "../.."
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	targets := workflowTargets(t)
	if len(targets) != 42 {
		t.Fatalf("release targets = %d, want 42", len(targets))
	}
	for _, cmd := range []string{"sicli", "hast", "openpencil", "penpot", "paseo-bridge", "aityp", "netcup"} {
		for _, goos := range []string{"linux", "darwin", "windows"} {
			for _, goarch := range []string{"amd64", "arm64"} {
				key := target{Command: cmd, GOOS: goos, GOARCH: goarch}
				if _, exists := targets[key]; !exists {
					t.Fatalf("release workflow is missing target %+v", key)
				}
			}
		}
	}
	for _, command := range []string{"openpencil", "hast", "penpot"} {
		build, err := runJust("--dry-run", "_build-archive", command, "linux", "amd64")
		if err != nil || !strings.Contains(build, "CGO_ENABLED=0") || strings.Contains(build, "embedded_runtime") || strings.Contains(build, "curl ") {
			t.Fatalf("expected standalone Go build for %s: %v\n%s", command, err, build)
		}
	}
	plan, err := runJust("--dry-run", "release-build")
	if err != nil {
		t.Fatalf("release build plan: %v\n%s", err, plan)
	}
	for _, line := range strings.Split(plan, "\n") {
		if !strings.HasPrefix(line, "just build-archive ") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 5 {
			t.Fatalf("unexpected build-archive command: %s", line)
		}
		key := target{Command: fields[2], GOOS: fields[3], GOARCH: fields[4]}
		inRecipe, exists := targets[key]
		if !exists || inRecipe {
			t.Fatalf("unexpected or repeated release target: %+v", key)
		}
		targets[key] = true
	}

	const version = "0.5.0"
	dir := t.TempDir()
	want := make(map[string]string, len(targets))
	var penpotCount int
	var remove string
	for key, inRecipe := range targets {
		if !inRecipe {
			t.Fatalf("release-build is missing workflow target %+v", key)
		}
		ext := ".tar.gz"
		if key.GOOS == "windows" {
			ext = ".zip"
		}
		name := fmt.Sprintf("%s_%s_%s_%s%s", key.Command, version, key.GOOS, key.GOARCH, ext)
		if key.Command == "penpot" {
			penpotCount++
			if (key.GOOS != "linux" && key.GOOS != "darwin" && key.GOOS != "windows") || (key.GOARCH != "amd64" && key.GOARCH != "arm64") {
				t.Fatalf("unsupported Penpot release target: %+v", key)
			}
			remove = name
		}
		content := []byte(name)
		if err := os.WriteFile(filepath.Join(dir, name), content, 0o600); err != nil {
			t.Fatal(err)
		}
		want["./"+name] = fmt.Sprintf("%x", sha256.Sum256(content))
	}
	if penpotCount != 6 {
		t.Fatalf("Penpot targets = %d, want six", penpotCount)
	}

	checksums := []string{"--set", "out_dir", dir, "--set", "version", version, "release-checksums"}
	if out, err := runJust(checksums...); err != nil {
		t.Fatalf("release-checksums: %v\n%s", err, out)
	}
	path := filepath.Join(dir, "checksums.txt")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 || want[fields[1]] != fields[0] {
			t.Fatalf("incorrect or repeated archive checksum: %q", line)
		}
		delete(want, fields[1])
	}
	if len(want) != 0 {
		t.Fatalf("checksums.txt omitted %d archives", len(want))
	}

	for _, name := range []string{remove, "checksums.txt"} {
		if err := os.Remove(filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	out, err := runJust(checksums...)
	expectedError := fmt.Sprintf("expected %d release archives, found %d", len(targets), len(targets)-1)
	if err == nil || !strings.Contains(out, expectedError) {
		t.Fatalf("release-checksums must reject a missing archive: %v\n%s", err, out)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("release-checksums wrote a manifest for an incomplete release: %v", err)
	}
}

func workflowTargets(t *testing.T) map[target]bool {
	t.Helper()
	data, err := os.ReadFile("../../.github/workflows/released.yml")
	if err != nil {
		t.Fatal(err)
	}
	var workflow struct {
		Jobs map[string]struct {
			Strategy struct {
				Matrix struct {
					Command []string
					GOOS    []string `yaml:"goos"`
					GOARCH  []string `yaml:"goarch"`
					Exclude []target
				}
			}
		}
	}
	if err := yaml.Unmarshal(data, &workflow); err != nil {
		t.Fatal(err)
	}
	matrix := workflow.Jobs["build"].Strategy.Matrix
	targets := make(map[target]bool)
	for _, command := range matrix.Command {
		for _, goos := range matrix.GOOS {
			for _, goarch := range matrix.GOARCH {
				targets[target{Command: command, GOOS: goos, GOARCH: goarch}] = false
			}
		}
	}
	for _, exclude := range matrix.Exclude {
		for key := range targets {
			if (exclude.Command == "" || exclude.Command == key.Command) &&
				(exclude.GOOS == "" || exclude.GOOS == key.GOOS) &&
				(exclude.GOARCH == "" || exclude.GOARCH == key.GOARCH) {
				delete(targets, key)
			}
		}
	}
	return targets
}
