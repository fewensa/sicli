package penpotrt

import (
	"context"
	"fmt"
	"strings"

	"github.com/fewensa/sicli/internal/authflow"
	"github.com/fewensa/sicli/internal/mcpnative"
)

func runMCP(ctx context.Context, base, token, accessToken, version string, args []string, streams authflow.IO) (int, error) {
	if err := checkRuntimeArgs(args); err != nil {
		return 1, err
	}
	endpoint, stop, err := startProxy(ctx, base, token)
	if err != nil {
		return 1, err
	}
	defer stop()
	return mcpnative.Run(ctx, mcpnative.Config{Endpoint: endpoint, Name: "penpot", About: "Penpot MCP CLI", Version: version, Redact: tokenRedactor(accessToken, token)}, args, streams.Stdout, streams.Stderr)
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
