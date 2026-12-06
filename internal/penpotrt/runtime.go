// Package penpotrt runs the Penpot CLI and its local MCP authentication proxy.
package penpotrt

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/fewensa/sicli/internal/authflow"
	"github.com/fewensa/sicli/internal/contextflow"
	"github.com/fewensa/sicli/internal/mcp2clirt"
)

const help = `Penpot MCP CLI

Usage: penpot [--context NAME] [--base-url URL] <command>

Commands:
  auth login|status|logout         Configure access to a Penpot instance
  context list|current|use         Select a saved context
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

func run(ctx context.Context, argv []string, version, commit string, streams authflow.IO) (int, error) {
	if len(argv) == 0 {
		argv = []string{"penpot"}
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
	runtime, err := mcp2clirt.Path(selection.CacheDir)
	if err != nil {
		return 1, err
	}
	return runMCP(ctx, runtime, selection.CacheDir, base, c.Token, version+" ("+commit+")", args[1:], streams)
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
