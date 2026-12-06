package penpotrt

import (
	"context"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"

	"github.com/fewensa/sicli/internal/authflow"
	"github.com/fewensa/sicli/internal/contextflow"
)

const (
	bridgeDaemonCommand  = "__bridge-daemon"
	bridgeBrowserCommand = "__bridge-browser"
)

const bridgeHelp = `Usage:
  penpot bridge start --file-id ID [--page-id ID] [--wait-timeout 30s] [--json]
  penpot bridge status [--json]
  penpot bridge stop [--json]
`

type bridgeReport struct {
	State string `json:"state"`
	PID   int    `json:"pid,omitempty"`
	workspace
	StartedAt *time.Time `json:"started_at,omitempty"`
}

type bridgeLaunch struct {
	Dir         string
	Browser     string
	BaseURL     string
	AccessToken string
	MCPToken    string
	RequirePage bool
	Target      workspace
	Deadline    time.Time
}

func runBridge(ctx context.Context, args []string, manager contextflow.Manager, base string, c config, out io.Writer) error {
	if len(args) == 0 || authflow.IsHelpArg(args[0]) || (len(args) == 2 && authflow.IsHelpArg(args[1])) {
		_, err := io.WriteString(out, bridgeHelp)
		return err
	}
	subcommand := args[0]
	flags := quietFlags("bridge " + subcommand)
	jsonOutput := flags.Bool("json", false, "")
	var fileID, pageID string
	timeout := 10 * time.Second
	switch subcommand {
	case "start":
		flags.StringVar(&fileID, "file-id", "", "")
		flags.StringVar(&pageID, "page-id", "", "")
		flags.DurationVar(&timeout, "wait-timeout", 30*time.Second, "")
	case "status", "stop":
	default:
		return fmt.Errorf("unknown Penpot bridge command")
	}
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 || timeout <= 0 {
		return fmt.Errorf("invalid Penpot bridge arguments; run penpot bridge --help")
	}
	selection := manager.DefaultSelection()
	dir := filepath.Join(selection.CacheDir, "bridge")
	var report bridgeReport
	var err error
	switch subcommand {
	case "start":
		if strings.TrimSpace(fileID) == "" {
			return fmt.Errorf("penpot bridge start requires --file-id")
		}
		if c.AccessToken == "" || c.BaseURL != base {
			return fmt.Errorf("%s", rpcLoginHint)
		}
		if c.Token == "" {
			return fmt.Errorf("bridge start requires an MCP key; run penpot auth login to configure full access")
		}
		if err := manager.Prepare(selection); err != nil {
			return err
		}
		binary, err := browserBinary(ctx, selection.CacheDir)
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		client := newRPCClient(base, c.AccessToken)
		defer client.http.CloseIdleConnections()
		target, err := client.resolveWorkspace(ctx, fileID, pageID)
		if err != nil {
			return err
		}
		deadline, _ := ctx.Deadline()
		report, err = startBridge(ctx, bridgeLaunch{
			Dir: dir, Browser: binary, BaseURL: base,
			AccessToken: c.AccessToken, MCPToken: c.Token,
			RequirePage: pageID != "", Target: target, Deadline: deadline,
		})
		if err != nil {
			return err
		}
	case "status":
		report, err = bridgeStatus(ctx, dir)
	case "stop":
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		report, err = stopBridge(ctx, dir)
	}
	if err != nil {
		return err
	}
	if *jsonOutput {
		return authflow.WriteJSON(out, report)
	}
	if report.State == "running" {
		_, err := fmt.Fprintf(out, "state: running\npid: %d\nfile_id: %s\npage_id: %s\nworkspace_url: %s\nstarted_at: %s\n",
			report.PID, report.FileID, report.PageID, report.WorkspaceURL, report.StartedAt.Format(time.RFC3339))
		return err
	}
	_, err = fmt.Fprintln(out, "state: stopped")
	return err
}
