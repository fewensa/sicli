package penpotrt

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/fewensa/sicli/internal/authflow"
)

func runMCP(ctx context.Context, runtime, cache, base, token, version string, args []string, streams authflow.IO) (int, error) {
	if err := checkRuntimeArgs(args); err != nil {
		return 1, err
	}
	// The runtime's inspect command describes the server. Its generated
	// tool help describes the inputs for one tool.
	if len(args) == 2 && args[0] == "inspect" && !authflow.IsHelpArg(args[1]) && !strings.HasPrefix(args[1], "-") {
		args = []string{args[1], "--help"}
	}
	endpoint, stop, err := startProxy(ctx, base, token)
	if err != nil {
		return 1, err
	}
	defer stop()
	cmd, cleanup, err := runtimeCommand(ctx, runtime, cache, endpoint, version, args)
	if err != nil {
		return 1, err
	}
	defer cleanup()
	cmd.Stdin = streams.Stdin
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	runErr := cmd.Run()

	redact := tokenRedactor(token)
	fmt.Fprint(streams.Stdout, redact.Replace(stdout.String()))
	fmt.Fprint(streams.Stderr, redact.Replace(stderr.String()))
	var exit *exec.ExitError
	if errors.As(runErr, &exit) && exit.ExitCode() > 0 {
		return exit.ExitCode(), nil
	}
	if runErr != nil {
		return 1, errors.New(redact.Replace(runErr.Error()))
	}
	return 0, nil
}

func tokenRedactor(token string) *strings.Replacer {
	escaped, _ := json.Marshal(token)
	return strings.NewReplacer(
		token, "***",
		url.QueryEscape(token), "***",
		url.PathEscape(token), "***",
		string(escaped[1:len(escaped)-1]), "***",
	)
}

func checkRuntimeArgs(args []string) error {
	for _, arg := range args {
		if arg == "--" {
			break
		}
		name, _, _ := strings.Cut(arg, "=")
		switch name {
		case "--url", "--stdio", "--config", "--config-name", "--profile", "--daemon", "--name":
			return fmt.Errorf("%s is unavailable in Penpot; use --base-url or penpot context", name)
		}
	}
	return nil
}

func runtimeCommand(ctx context.Context, runtime, cache, endpoint, version string, args []string) (*exec.Cmd, func(), error) {
	dir, err := os.MkdirTemp(cache, "run-")
	if err != nil {
		return nil, nil, err
	}
	cleanup := func() { _ = os.RemoveAll(dir) }
	path := filepath.Join(dir, "penpot.yaml")
	config := fmt.Sprintf(`schema_version: 1
app:
  profile: bridge
server:
  display_name: Penpot
  transport: streamable_http
  endpoint: %q
  protocol_version: auto
defaults:
  timeout_seconds: 120
branding:
  name: penpot
  about: Penpot MCP CLI
  version: %q
  builtin_commands: [ls, inspect, tool]
discovery:
  auto: true
telemetry:
  enabled: false
events:
  enable_stdio_events: false
`, endpoint, version)
	if err := os.WriteFile(path, []byte(config), 0o600); err != nil {
		cleanup()
		return nil, nil, err
	}
	cmd := exec.CommandContext(ctx, runtime, args...)
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		key = strings.ToUpper(key)
		if strings.HasPrefix(key, "MCP2CLI_") || strings.HasSuffix(key, "_PROXY") {
			continue
		}
		cmd.Env = append(cmd.Env, entry)
	}
	cmd.Env = append(cmd.Env, "MCP2CLI_CONFIG="+path, "MCP2CLI_DATA_DIR="+dir, "MCP2CLI_INVOKED_AS=penpot", "MCP2CLI_TELEMETRY=off")
	return cmd, cleanup, nil
}
