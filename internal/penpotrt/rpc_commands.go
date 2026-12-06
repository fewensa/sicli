package penpotrt

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/fewensa/sicli/internal/authflow"
)

const rpcHelp = `Usage:
  penpot team list [--json]
  penpot project list [--team-id ID] [--json]
  penpot project create --name NAME [--team-id ID] [--json]
  penpot project rename --id ID --name NAME [--json]
  penpot project delete --id ID [--json]
  penpot file list --project-id ID [--json]
  penpot file get --id ID [--summary | --raw] [--json]
  penpot file create --project-id ID --name NAME [--json]
  penpot file rename --id ID --name NAME [--json]
  penpot file delete --id ID [--json]
  penpot file url --id ID [--page-id ID] [--json]
`

type rpcCommand struct {
	method   string
	required []string
	optional []string
}

var rpcCommands = map[string]rpcCommand{
	"team list":      {method: "get-teams"},
	"project list":   {method: "get-projects", optional: []string{"team-id"}},
	"project create": {method: "create-project", required: []string{"name"}, optional: []string{"team-id"}},
	"project rename": {method: "rename-project", required: []string{"id", "name"}},
	"project delete": {method: "delete-project", required: []string{"id"}},
	"file list":      {method: "get-project-files", required: []string{"project-id"}},
	"file get":       {method: "get-file", required: []string{"id"}},
	"file create":    {method: "create-file", required: []string{"project-id", "name"}},
	"file rename":    {method: "rename-file", required: []string{"id", "name"}},
	"file delete":    {method: "delete-file", required: []string{"id"}},
	"file url":       {required: []string{"id"}, optional: []string{"page-id"}},
}

func quietFlags(name string) *flag.FlagSet {
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	return flags
}

func runRPCCommand(ctx context.Context, group string, args []string, base, token string, out io.Writer) error {
	if len(args) == 0 || authflow.IsHelpArg(args[0]) || (len(args) == 2 && authflow.IsHelpArg(args[1])) {
		_, err := io.WriteString(out, rpcHelp)
		return err
	}
	name := group + " " + args[0]
	command, ok := rpcCommands[name]
	if !ok {
		return fmt.Errorf("unknown Penpot %s command", group)
	}
	flags := quietFlags(name)
	jsonOutput := flags.Bool("json", false, "")
	values := make(map[string]*string)
	for _, field := range command.required {
		values[field] = flags.String(field, "", "")
	}
	for _, field := range command.optional {
		values[field] = flags.String(field, "", "")
	}
	var raw, summary bool
	if name == "file get" {
		flags.BoolVar(&raw, "raw", false, "")
		flags.BoolVar(&summary, "summary", false, "")
	}
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 || (raw && summary) {
		return fmt.Errorf("invalid Penpot %s arguments; run penpot %s --help", name, name)
	}
	for _, key := range command.required {
		if strings.TrimSpace(*values[key]) == "" {
			return fmt.Errorf("penpot %s requires --%s", name, key)
		}
	}
	if token == "" {
		return fmt.Errorf("%s", rpcLoginHint)
	}
	client := newRPCClient(base, token)
	defer client.http.CloseIdleConnections()
	payload := make(map[string]string, len(values))
	for key, value := range values {
		if *value != "" {
			payload[key] = *value
		}
	}
	if (name == "project list" || name == "project create") && payload["team-id"] == "" {
		team, err := client.defaultTeam(ctx)
		if err != nil {
			return err
		}
		payload["team-id"] = team
	}
	if raw {
		data, err := client.rawFile(ctx, payload["id"])
		if err != nil {
			return err
		}
		_, err = out.Write(data)
		return err
	}
	result, err := rpcCommandResult(ctx, client, name, command.method, payload)
	if err != nil {
		return err
	}
	if target, ok := result.(workspace); ok {
		if !*jsonOutput {
			_, err := fmt.Fprintln(out, target.WorkspaceURL)
			return err
		}
		return authflow.WriteJSON(out, struct {
			URL string `json:"workspace_url"`
		}{target.WorkspaceURL})
	}
	return authflow.WriteJSON(out, result)
}

func rpcCommandResult(ctx context.Context, client rpcClient, name, method string, payload map[string]string) (any, error) {
	switch name {
	case "team list":
		return client.teams(ctx)
	case "file get":
		return client.getFile(ctx, payload["id"])
	case "file create":
		return client.createFile(ctx, payload["project-id"], payload["name"])
	case "file url":
		return client.resolveWorkspace(ctx, payload["id"], payload["page-id"])
	default:
		var result json.RawMessage
		err := client.call(ctx, method, payload, &result)
		return result, err
	}
}
