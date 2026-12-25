// Package penpotrt runs the Penpot CLI and its local MCP authentication proxy.
package penpotrt

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/fewensa/sicli/internal/authflow"
	"github.com/fewensa/sicli/internal/contextflow"
	"github.com/fewensa/sicli/internal/mcp2clirt"
)

const help = `Penpot CLI

Usage: penpot [--context NAME] [--base-url URL] <command>

Commands:
  auth login|status|logout         Configure access to a Penpot instance
  context list|current|use         Select a saved context
  team list                        List teams via the Penpot API
  project list|create|rename|delete Manage projects via the Penpot API
  file list|get|create|rename|delete|url Manage files via the Penpot API
  bridge start|status|stop         Manage a local headless canvas
  ls                               List available MCP tools
  inspect TOOL                     Inspect a tool's input schema
  TOOL [OPTIONS]                   Call a tool directly
  tool list --json                 List tools and their input schemas as JSON
  tool call TOOL --args-json JSON  Call a tool with JSON input (or use --args-file)
  --version                        Print the version
`

// Run handles local commands and delegates tool commands to the pinned runtime.
func Run(ctx context.Context, argv []string, version, commit string, streams authflow.IO) int {
	streams = streams.Normalize()
	code, err := run(ctx, argv, version, commit, streams)
	if err != nil {
		fmt.Fprintln(streams.Stderr, err)
		return 1
	}
	return code
}

func run(ctx context.Context, argv []string, version, commit string, streams authflow.IO) (_ int, runErr error) {
	if len(argv) == 0 {
		argv = []string{"penpot"}
	}
	if len(argv) == 2 && argv[1] == bridgeDaemonCommand {
		runBridgeDaemon(ctx, streams.Stdin)
		return 0, nil
	}
	if len(argv) == 4 && argv[1] == bridgeBrowserCommand {
		runBridgeBrowserCommand(ctx, argv[2], argv[3], streams)
		return 0, nil
	}
	override, args, err := extractBaseURL(argv)
	if err != nil {
		return 1, err
	}
	if len(args) == 1 || (len(args) == 2 && authflow.IsHelpArg(args[1])) {
		fmt.Fprint(streams.Stdout, help)
		return 0, nil
	}
	if len(args) == 2 && (args[1] == "--version" || args[1] == "version") {
		fmt.Fprintf(streams.Stdout, "penpot %s (%s)\n", version, commit)
		return 0, nil
	}
	manager := contextflow.New("penpot", "PENPOT_CONTEXT")
	selection, args, err := manager.ResolveArgs(args)
	if err != nil {
		return 1, err
	}
	if handled, err := contextflow.MaybeRun(args, manager, selection, streams.Stdout, streams.Stderr); handled {
		return 0, err
	}
	if len(args) == 1 || (len(args) == 2 && authflow.IsHelpArg(args[1])) {
		fmt.Fprint(streams.Stdout, help)
		return 0, nil
	}
	if selection.ConfigDir == "" || selection.CacheDir == "" {
		return 1, fmt.Errorf("Penpot config or cache directory is unavailable")
	}
	path := filepath.Join(selection.ConfigDir, "config.toml")
	c, err := loadConfig(path)
	if err != nil {
		return 1, err
	}
	redact := tokenRedactor(c.AccessToken, c.Token)
	streams.Stdout = redactingWriter{streams.Stdout, redact}
	streams.Stderr = redactingWriter{streams.Stderr, redact}
	defer func() {
		if runErr != nil {
			runErr = errors.New(redact(runErr.Error()))
		}
	}()
	if authArgs, handled, err := authflow.LocalCommandArgs(args, "auth"); handled || err != nil {
		if err != nil {
			return 1, err
		}
		return 0, runAuth(ctx, authArgs, manager, selection, path, override, c, streams)
	}

	base, _, err := c.baseURL(override)
	if err != nil {
		return 1, err
	}
	token := c.AccessToken
	if base != c.BaseURL {
		token = ""
	}
	for _, group := range []string{"team", "project", "file"} {
		if localArgs, handled, err := authflow.LocalCommandArgs(args, group); handled || err != nil {
			if err != nil {
				return 1, err
			}
			return 0, runRPCCommand(ctx, group, localArgs, base, token, streams.Stdout)
		}
	}
	if bridgeArgs, handled, err := authflow.LocalCommandArgs(args, "bridge"); handled || err != nil {
		if err != nil {
			return 1, err
		}
		return 0, runBridge(ctx, bridgeArgs, manager, base, c, streams.Stdout)
	}
	if c.Token == "" || base != c.BaseURL {
		return 1, fmt.Errorf("run penpot auth login to configure an MCP token for this instance and context")
	}
	if err := manager.Prepare(selection); err != nil {
		return 1, err
	}
	info, err := os.Lstat(selection.CacheDir)
	if err != nil {
		return 1, err
	}
	if err := checkPrivate(info, true); err != nil {
		return 1, err
	}
	runtimePath, err := mcp2clirt.Path(selection.CacheDir)
	if err != nil {
		return runNativeMCP(ctx, base, c.Token, c.AccessToken, args[1:], streams)
	}
	return runMCP(ctx, runtimePath, selection.CacheDir, base, c.Token, c.AccessToken, version+" ("+commit+")", args[1:], streams)
}

func extractBaseURL(argv []string) (string, []string, error) {
	var base string
	filtered := []string{argv[0]}
	for i := 1; i < len(argv); i++ {
		arg := argv[i]
		if arg == "--" {
			filtered = append(filtered, argv[i:]...)
			break
		}
		name, value, hasValue := strings.Cut(arg, "=")
		if name != "--base-url" {
			filtered = append(filtered, arg)
			continue
		}
		if base != "" {
			return "", nil, fmt.Errorf("--base-url may only be specified once")
		}
		if !hasValue && i+1 < len(argv) {
			i++
			value = argv[i]
		}
		if strings.TrimSpace(value) == "" {
			return "", nil, fmt.Errorf("--base-url requires a URL")
		}
		var err error
		base, err = normalizeBaseURL(value)
		if err != nil {
			return "", nil, err
		}
	}
	return base, filtered, nil
}
