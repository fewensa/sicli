package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/fewensa/sicli/internal/mcpnative"
	"github.com/fewensa/sicli/internal/mcpoauth"
)

func runNativeOpenPencil(ctx context.Context, serverURL, stateDir string, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || (len(args) == 1 && (args[0] == "-h" || args[0] == "--help" || args[0] == "help")) {
		printNativeOpenPencilHelp(stdout)
		return 0
	}
	if len(args) == 1 && (args[0] == "--version" || args[0] == "-V" || args[0] == "version") {
		fmt.Fprintf(stdout, "openpencil %s (%s)\n", version, commit)
		return 0
	}
	client := &mcpoauth.Client{Name: "openpencil", Endpoint: serverURL, StateDir: stateDir}
	if args[0] == "auth" {
		if err := runNativeAuth(ctx, client, args[1:], stdout, stderr); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		return 0
	}

	code, err := mcpnative.Run(ctx, mcpnative.Config{
		Endpoint:   serverURL,
		HTTPClient: &http.Client{Transport: client, Timeout: 120 * time.Second},
		Name:       "openpencil",
		About:      "OpenPencil Cloud MCP CLI",
		Version:    version + " (" + commit + ")",
		Redact:     client.Redact,
	}, args, stdout, stderr)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return code
}

func printNativeOpenPencilHelp(out io.Writer) {
	fmt.Fprint(out, `OpenPencil Cloud MCP CLI

Use '--context NAME' (or 'openpencil context use NAME') to isolate workspaces and servers.
Run 'openpencil auth login [--endpoint URL]', then 'openpencil tool list --json' to discover tools and their input schemas.

Usage: openpencil [OPTIONS] <COMMAND>

Commands:
  auth login|status|logout         Authenticate with OpenPencil Cloud via OAuth
  context list|current|use         Select a saved context
  ls [--tools --resources --prompts]  List available items
  ping                             Check server connectivity
  --json | --ndjson                Select output format
  inspect TOOL                     Inspect a tool's input schema
  tool list --json                 List tools and their input schemas as JSON
  tool call TOOL --args-json JSON  Call a tool with JSON input (or --args-file, --arg key=value)
  TOOL [OPTIONS]                   Call a tool directly
  --version                        Print the version
`)
}

func runNativeAuth(ctx context.Context, client *mcpoauth.Client, args []string, stdout, stderr io.Writer) error {
	serverURL := client.Endpoint
	if len(args) == 0 || hasHelpFlag(args) {
		fmt.Fprintln(stdout, "Usage:\n  openpencil auth login [--endpoint URL]\n  openpencil auth status\n  openpencil auth logout")
		return nil
	}
	switch args[0] {
	case "status":
		tok, err := client.Load()
		if err != nil {
			return err
		}
		if tok.AccessToken == "" || (tok.Endpoint != "" && tok.Endpoint != serverURL) {
			fmt.Fprintf(stdout, "state: logged_out\nendpoint: %s\n", serverURL)
			return nil
		}
		fmt.Fprintf(stdout, "state: logged_in\nendpoint: %s\n", serverURL)
		if !tok.ExpiresAt.IsZero() {
			fmt.Fprintf(stdout, "expires: %s\n", tok.ExpiresAt.UTC().Format(time.RFC3339))
		}
		return nil

	case "logout":
		if err := client.Logout(); err != nil {
			return err
		}
		fmt.Fprintln(stdout, "Logged out of OpenPencil.")
		return nil

	case "login":
		if slices.Contains(args, "--non-interactive") {
			raw, err := io.ReadAll(io.LimitReader(os.Stdin, 65537))
			access := strings.TrimSpace(string(raw))
			if err != nil || len(raw) > 65536 || access == "" || strings.ContainsAny(access, "\r\n") {
				return fmt.Errorf("provide one access token on stdin")
			}
			if err := client.Save(mcpoauth.Token{Endpoint: serverURL, AccessToken: access, UpdatedAt: time.Now().UTC()}); err != nil {
				return err
			}
		} else if err := client.Login(ctx, openBrowser, stderr); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "Logged in to OpenPencil (%s).\n", serverURL)
		return nil

	default:
		return fmt.Errorf("unknown auth subcommand: %s", args[0])
	}
}

func openBrowser(targetURL string) error {
	switch runtime.GOOS {
	case "windows":
		return exec.Command("rundll32", "url.dll,FileProtocolHandler", targetURL).Start()
	case "darwin":
		return exec.Command("open", targetURL).Start()
	default:
		return exec.Command("xdg-open", targetURL).Start()
	}
}
