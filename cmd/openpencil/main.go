package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/fewensa/sicli/internal/contextflow"
	"github.com/fewensa/sicli/internal/mcp2clirt"
)

const (
	endpoint           = "https://cloud.openpencil.dev/mcp"
	endpointEnvVar     = "OPENPENCIL_MCP_URL"
	contextEnvVar      = "OPENPENCIL_CONTEXT"
	endpointConfigFile = "endpoint.json"
)

// Set by -ldflags at release build time.
var (
	version = "dev"
	commit  = "unknown"
)

type endpointConfig struct {
	Endpoint string `json:"endpoint"`
}

func main() {
	if code := run(os.Args); code != 0 {
		os.Exit(code)
	}
}

func run(argv []string) int {
	manager := contextflow.New("openpencil", contextEnvVar)
	selection, contextFilteredArgv, err := manager.ResolveArgs(argv)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if handled, err := contextflow.MaybeRun(contextFilteredArgv, manager, selection, os.Stdout, os.Stderr); handled {
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		return 0
	}
	if err := manager.Prepare(selection); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	stateDir := selection.ConfigDir
	if stateDir == "" {
		configDir, err := os.UserConfigDir()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		stateDir = filepath.Join(configDir, "sicli", "openpencil")
		if err := ensureStateDir(stateDir); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
	}
	cacheDir, err := os.UserCacheDir()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	var subArgs []string
	if len(contextFilteredArgv) > 1 {
		subArgs = contextFilteredArgv[1:]
	}
	serverURL, forwardedArgs, err := resolveInvocation(subArgs, stateDir, os.Stdin, os.Stderr, isInteractiveStdin())
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	runtimePath, err := mcp2clirt.Path(filepath.Join(cacheDir, "sicli", "openpencil"))
	if err != nil {
		return runNativeOpenPencil(context.Background(), serverURL, stateDir, forwardedArgs, os.Stdout, os.Stderr)
	}
	cmd, cleanup, err := runtimeCommand(context.Background(), runtimePath, serverURL, stateDir, forwardedArgs)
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

func isInteractiveStdin() bool {
	info, err := os.Stdin.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

func isAuthLogin(args []string) bool {
	return len(args) >= 2 && args[0] == "auth" && args[1] == "login"
}

func hasNonInteractiveFlag(args []string) bool {
	for _, a := range args {
		if a == "--non-interactive" || a == "-h" || a == "--help" {
			return true
		}
	}
	return false
}

func extractEndpointFlag(args []string) (string, bool, []string, error) {
	var raw string
	var provided bool
	out := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--endpoint" || arg == "--url" {
			if i+1 >= len(args) {
				return "", false, nil, fmt.Errorf("%s requires a value", arg)
			}
			raw = args[i+1]
			provided = true
			i++
			continue
		}
		if v, ok := strings.CutPrefix(arg, "--endpoint="); ok {
			raw = v
			provided = true
			continue
		}
		if v, ok := strings.CutPrefix(arg, "--url="); ok {
			raw = v
			provided = true
			continue
		}
		out = append(out, arg)
	}
	return raw, provided, out, nil
}

func normalizeEndpoint(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return endpoint, nil
	}
	if !strings.Contains(trimmed, "://") {
		trimmed = "https://" + trimmed
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("invalid OpenPencil endpoint URL %q: %w", raw, err)
	}
	host := strings.ToLower(parsed.Hostname())
	if host == "" {
		return "", fmt.Errorf("invalid OpenPencil endpoint URL %q: missing host", raw)
	}
	switch strings.ToLower(parsed.Scheme) {
	case "https":
	case "http":
		if host != "localhost" && host != "127.0.0.1" && host != "::1" {
			return "", fmt.Errorf("OpenPencil endpoint must use https (http is only allowed for localhost): %q", raw)
		}
	default:
		return "", fmt.Errorf("unsupported OpenPencil endpoint scheme %q", parsed.Scheme)
	}
	if parsed.Path == "" || parsed.Path == "/" {
		parsed.Path = "/mcp"
	} else {
		parsed.Path = strings.TrimRight(parsed.Path, "/")
	}
	return parsed.String(), nil
}

func loadSavedEndpoint(stateDir string) (string, error) {
	data, err := os.ReadFile(filepath.Join(stateDir, endpointConfigFile))
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", err
	}
	var cfg endpointConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return "", err
	}
	if strings.TrimSpace(cfg.Endpoint) == "" {
		return "", nil
	}
	return normalizeEndpoint(cfg.Endpoint)
}

func saveEndpoint(stateDir, serverURL string) error {
	if err := ensureStateDir(stateDir); err != nil {
		return err
	}
	payload, err := json.MarshalIndent(endpointConfig{Endpoint: serverURL}, "", "  ")
	if err != nil {
		return err
	}
	payload = append(payload, '\n')
	return os.WriteFile(filepath.Join(stateDir, endpointConfigFile), payload, 0o600)
}

func resolveInvocation(args []string, stateDir string, stdin io.Reader, promptOut io.Writer, interactive bool) (string, []string, error) {
	flagURL, flagProvided, forwarded, err := extractEndpointFlag(args)
	if err != nil {
		return "", nil, err
	}
	envURL := strings.TrimSpace(os.Getenv(endpointEnvVar))
	savedURL, err := loadSavedEndpoint(stateDir)
	if err != nil {
		return "", nil, err
	}

	if isAuthLogin(forwarded) && !hasHelpFlag(forwarded) {
		var chosen string
		switch {
		case flagProvided:
			chosen, err = normalizeEndpoint(flagURL)
			if err != nil {
				return "", nil, err
			}
		case envURL != "":
			chosen, err = normalizeEndpoint(envURL)
			if err != nil {
				return "", nil, err
			}
		case interactive && !hasNonInteractiveFlag(forwarded):
			defaultPrompt := endpoint
			if savedURL != "" {
				defaultPrompt = savedURL
			}
			fmt.Fprintf(promptOut, "OpenPencil Cloud URL [%s]: ", defaultPrompt)
			reader := bufio.NewReader(stdin)
			line, readErr := reader.ReadString('\n')
			if readErr != nil && readErr != io.EOF {
				return "", nil, readErr
			}
			input := strings.TrimSpace(line)
			if input == "" {
				chosen = defaultPrompt
			} else {
				chosen, err = normalizeEndpoint(input)
				if err != nil {
					return "", nil, err
				}
			}
		case savedURL != "":
			chosen = savedURL
		default:
			chosen = endpoint
		}
		if err := saveEndpoint(stateDir, chosen); err != nil {
			return "", nil, err
		}
		return chosen, forwarded, nil
	}

	switch {
	case flagProvided:
		u, err := normalizeEndpoint(flagURL)
		return u, forwarded, err
	case envURL != "":
		u, err := normalizeEndpoint(envURL)
		return u, forwarded, err
	case savedURL != "":
		return savedURL, forwarded, nil
	default:
		return endpoint, forwarded, nil
	}
}

func hasHelpFlag(args []string) bool {
	for _, a := range args {
		if a == "-h" || a == "--help" {
			return true
		}
	}
	return false
}

func ensureStateDir(stateDir string) error {
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return err
	}
	info, err := os.Lstat(stateDir)
	if err != nil {
		return err
	}
	if !info.IsDir() || (runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0) {
		return fmt.Errorf("OpenPencil state directory must be a private directory (mode 0700): %s", stateDir)
	}
	return nil
}

func runtimeCommand(ctx context.Context, runtimePath, serverURL, stateDir string, args []string) (*exec.Cmd, func(), error) {
	if err := ensureStateDir(stateDir); err != nil {
		return nil, nil, err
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

    Use '--context NAME' (or 'openpencil context use NAME') to isolate workspaces and servers.
    Run 'openpencil auth login [--endpoint URL]', then 'openpencil tool list --json' to discover tools and their input schemas.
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
