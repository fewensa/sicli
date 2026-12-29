package hastrt

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/fewensa/sicli/internal/contextflow"
	"github.com/fewensa/sicli/internal/mcpnative"
)

// RunMCPWithContext keeps existing auth/context state while exposing MCP commands.
func RunMCPWithContext(args []string, selection contextflow.Selection, version, commit string) error {
	return runMCP(args, selection, version, commit, os.Stdout, os.Stderr)
}

func runMCP(args []string, selection contextflow.Selection, version, commit string, stdout, stderr io.Writer) error {
	if len(args) == 2 && (args[1] == "--version" || args[1] == "version") {
		fmt.Fprintf(stdout, "hast version %s (%s)\n", version, commit)
		return nil
	}
	filtered, output, err := mcpArguments(args)
	if err != nil {
		return err
	}
	cfg := mcpnative.Config{Name: "hast", About: "Hast AIP MCP CLI", Version: version + " (" + commit + ")", Output: output}
	if len(filtered) == 1 && (filtered[0] == "help" || filtered[0] == "--help" || filtered[0] == "-h") {
		_, err := mcpnative.Run(context.Background(), cfg, filtered, stdout, stderr)
		return err
	}
	session, _, err := LoadSessionWithContext(selection)
	if err != nil {
		return err
	}
	if !session.HasCredentials {
		return fmt.Errorf("Hast authentication is not configured; run hast auth login --mode key")
	}
	mode := strings.ToLower(strings.TrimSpace(os.Getenv("HAST_WRITE_MODE")))
	if mode == "" {
		mode = "readonly"
	}
	if mode != "readonly" && mode != "write" && mode != "destructive" {
		return fmt.Errorf("invalid HAST_WRITE_MODE %q: expected readonly, write, or destructive", mode)
	}
	proxy, err := NewMCPProxy(session, mode)
	if err != nil {
		return err
	}
	defer proxy.Close()
	redact := func(s string) string { return strings.ReplaceAll(s, session.Credentials.APIKey, "***") }
	cfg.Endpoint, cfg.Redact = proxy.Endpoint, redact
	code, nativeErr := mcpnative.Run(context.Background(), cfg, filtered, stdout, stderr)
	if proxyErr := proxy.Err(); proxyErr != nil {
		return fmt.Errorf("Hast MCP request failed: %s", redact(proxyErr.Error()))
	}
	if nativeErr != nil {
		return fmt.Errorf("Hast MCP command failed: %w", nativeErr)
	}
	if code != 0 {
		return fmt.Errorf("Hast MCP tool returned an error; inspect the response")
	}
	return nil
}

func mcpArguments(args []string) ([]string, string, error) {
	result := []string{}
	output := "human"
	for i := 1; i < len(args); i++ {
		arg := args[i]
		if arg == "--json" || arg == "--ndjson" {
			output = arg[2:]
			continue
		}
		if arg == "--output" {
			if i+1 >= len(args) {
				return nil, "", fmt.Errorf("--output requires human, json, or ndjson")
			}
			i++
			output = args[i]
			continue
		}
		if strings.HasPrefix(arg, "--output=") {
			output = strings.TrimPrefix(arg, "--output=")
			continue
		}
		for _, flag := range []string{"--url", "--stdio", "--config", "--config-name", "--profile", "--daemon", "--name"} {
			if arg == flag || strings.HasPrefix(arg, flag+"=") {
				return nil, "", fmt.Errorf("%s is not supported; select the Hast endpoint with auth or HAST_BASE_URL", flag)
			}
		}
		result = append(result, arg)
	}
	if output != "human" && output != "json" && output != "ndjson" {
		return nil, "", fmt.Errorf("unsupported output format %q", output)
	}
	if len(result) == 0 {
		result = append(result, "--help")
	}
	return result, output, nil
}

func mcpResultFailed(raw []byte) bool {
	var value interface{}
	if json.Unmarshal(raw, &value) != nil {
		return false
	}
	var failed func(interface{}) bool
	failed = func(v interface{}) bool {
		switch x := v.(type) {
		case map[string]interface{}:
			if x["jsonrpc"] == "2.0" && x["error"] != nil {
				return true
			}
			if x["isError"] == true {
				return true
			}
			// Inspect protocol result/status containers, not arbitrary business fields.
			if status, ok := x["status"].(float64); ok && status >= 400 {
				return true
			}
			for _, key := range []string{"result", "data", "structuredContent"} {
				if failed(x[key]) {
					return true
				}
			}
		}
		return false
	}
	return failed(value)
}
