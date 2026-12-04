package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/fewensa/sicli/internal/mcp2clirt"
)

const endpoint = "https://cloud.openpencil.dev/mcp"

// Set by -ldflags at release build time.
var (
	version = "dev"
	commit  = "unknown"
)

func main() {
	if code := run(os.Args[1:]); code != 0 {
		os.Exit(code)
	}
}

func run(args []string) int {
	configDir, err := os.UserConfigDir()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	cacheDir, err := os.UserCacheDir()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	runtimePath, err := mcp2clirt.Path(filepath.Join(cacheDir, "sicli", "openpencil"))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	cmd, cleanup, err := runtimeCommand(context.Background(), runtimePath, endpoint, filepath.Join(configDir, "sicli", "openpencil"), args)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer cleanup()
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		if exit, ok := err.(*exec.ExitError); ok && exit.ExitCode() > 0 {
			return exit.ExitCode()
		}
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}

func runtimeCommand(ctx context.Context, runtimePath, serverURL, stateDir string, args []string) (*exec.Cmd, func(), error) {
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return nil, nil, err
	}
	info, err := os.Lstat(stateDir)
	if err != nil {
		return nil, nil, err
	}
	if !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		return nil, nil, fmt.Errorf("OpenPencil state directory must be a private directory (mode 0700): %s", stateDir)
	}
	configDir, err := os.MkdirTemp(stateDir, "run-")
	if err != nil {
		return nil, nil, err
	}
	cleanup := func() { _ = os.RemoveAll(configDir) }
	configPath := filepath.Join(configDir, "openpencil.yaml")
	config := fmt.Sprintf(`schema_version: 1
app:
  profile: bridge
server:
  display_name: OpenPencil
  transport: streamable_http
  endpoint: %q
  protocol_version: auto
defaults:
  timeout_seconds: 120
branding:
  name: openpencil
  about: |-
    OpenPencil Cloud MCP CLI

    Run 'openpencil auth login', then 'openpencil tool list --json' to discover tools and their input schemas.
  version: %q
  builtin_commands: [auth, ls, inspect, tool]
discovery:
  auto: false
telemetry:
  enabled: false
events:
  enable_stdio_events: false
`, serverURL, version+" ("+commit+")")
	if err := os.WriteFile(configPath, []byte(config), 0o600); err != nil {
		cleanup()
		return nil, nil, err
	}
	if len(args) == 0 {
		args = []string{"--help"}
	}
	cmd := exec.CommandContext(ctx, runtimePath, args...)
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(strings.ToUpper(entry), "MCP2CLI_") {
			cmd.Env = append(cmd.Env, entry)
		}
	}
	cmd.Env = append(cmd.Env, "MCP2CLI_CONFIG="+configPath, "MCP2CLI_DATA_DIR="+stateDir, "MCP2CLI_INVOKED_AS=openpencil", "MCP2CLI_TELEMETRY=off")
	return cmd, cleanup, nil
}
