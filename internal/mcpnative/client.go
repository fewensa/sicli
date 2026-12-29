package mcpnative

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Config configures a native Streamable HTTP MCP CLI invocation.
type Config struct {
	Endpoint    string
	BearerToken string
	Name        string
	About       string
	Version     string
	Output      string // "human", "json", or "ndjson"
	HTTPClient  *http.Client
	Redact      func(string) string
}
type toolSchema struct {
	Type       string                    `json:"type"`
	Properties map[string]schemaProperty `json:"properties"`
	Required   []string                  `json:"required"`
}

type schemaProperty struct {
	Type        any    `json:"type"`
	Description string `json:"description"`
	Default     any    `json:"default"`
}

type bearerTransport struct {
	base  http.RoundTripper
	token string
}

func (transport bearerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	clone.Header.Set("Authorization", "Bearer "+transport.token)
	return transport.base.RoundTrip(clone)
}

func Run(ctx context.Context, cfg Config, args []string, stdout, stderr io.Writer) (int, error) {
	filtered := make([]string, 0, len(args))
	for _, arg := range args {
		switch arg {
		case "--json", "--ndjson":
			cfg.Output = arg[2:]
		default:
			filtered = append(filtered, arg)
		}
	}
	args = filtered
	if len(args) == 0 || isHelpArg(args[0]) {
		printRootHelp(stdout, cfg)
		return 0, nil
	}
	if len(args) == 1 && (args[0] == "--version" || args[0] == "-V" || args[0] == "version") {
		fmt.Fprintf(stdout, "%s %s\n", cfg.Name, cfg.Version)
		return 0, nil
	}

	httpClient := http.Client{Timeout: 120 * time.Second}
	if cfg.HTTPClient != nil {
		httpClient = *cfg.HTTPClient
	}
	if cfg.BearerToken != "" {
		base := httpClient.Transport
		if base == nil {
			base = http.DefaultTransport
		}
		httpClient.Transport = bearerTransport{base, cfg.BearerToken}
	}
	client := mcp.NewClient(&mcp.Implementation{Name: cfg.Name, Version: cfg.Version}, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: cfg.Endpoint, HTTPClient: &httpClient, DisableStandaloneSSE: true}, &mcp.ClientSessionOptions{ProtocolVersion: "2025-11-25"})
	if err == nil {
		defer session.Close()
		if cfg.Redact == nil {
			return dispatch(ctx, session, cfg, args, stdout, stderr)
		}
		var output, diagnostic bytes.Buffer
		var code int
		code, err = dispatch(ctx, session, cfg, args, &output, &diagnostic)
		fmt.Fprint(stdout, cfg.Redact(output.String()))
		fmt.Fprint(stderr, cfg.Redact(diagnostic.String()))
		if err == nil {
			return code, nil
		}
	}
	if cfg.Redact != nil {
		err = errors.New(cfg.Redact(err.Error()))
	}
	return 1, err
}

func list(ctx context.Context, session *mcp.ClientSession, flags []string, out io.Writer, mode string) (int, error) {
	if len(flags) == 0 {
		flags = []string{"--tools"}
	}
	records := []any{}
	machine := mode == "json" || mode == "ndjson"
	add := func(name, description string, item any) {
		records = append(records, item)
		if !machine {
			fmt.Fprintf(out, "  %-28s %s\n", name, description)
		}
	}
	for _, flag := range flags {
		if !machine {
			fmt.Fprintln(out, strings.ToUpper(strings.TrimPrefix(flag, "--"))+":")
		}
		switch flag {
		case "--tools":
			for item, err := range session.Tools(ctx, nil) {
				if err != nil {
					return 1, err
				}
				add(item.Name, item.Description, item)
			}
		case "--resources":
			for item, err := range session.Resources(ctx, nil) {
				if err != nil {
					return 1, err
				}
				add(item.URI, item.Description, item)
			}
		case "--prompts":
			for item, err := range session.Prompts(ctx, nil) {
				if err != nil {
					return 1, err
				}
				add(item.Name, item.Description, item)
			}
		default:
			return 1, fmt.Errorf("unknown ls option: %s", flag)
		}
	}
	if mode == "json" {
		return writeOutputJSON(out, records, mode)
	}
	if mode == "ndjson" {
		for _, item := range records {
			if err := json.NewEncoder(out).Encode(item); err != nil {
				return 1, err
			}
		}
	}
	return 0, nil
}

func dispatch(ctx context.Context, session *mcp.ClientSession, cfg Config, args []string, stdout, stderr io.Writer) (int, error) {
	switch args[0] {
	case "ping":
		if err := session.Ping(ctx, nil); err != nil {
			return 1, err
		}
		if cfg.Output == "json" || cfg.Output == "ndjson" {
			return writeOutputJSON(stdout, map[string]bool{"ok": true}, cfg.Output)
		}
		fmt.Fprintln(stdout, "ok")
		return 0, nil
	case "ls":
		return list(ctx, session, args[1:], stdout, cfg.Output)
	case "tool":
		if len(args) < 2 || isHelpArg(args[1]) {
			printRootHelp(stdout, cfg)
			return 0, nil
		}
		if args[1] == "list" {
			return list(ctx, session, args[2:], stdout, cfg.Output)
		}
		if args[1] != "call" {
			return 1, fmt.Errorf("unknown tool command: %s", args[1])
		}
		if len(args) < 3 || isHelpArg(args[2]) {
			fmt.Fprintf(stdout, "Usage: %s tool call TOOL [--args-json JSON | --args-file PATH | --arg key=value]\n", cfg.Name)
			return 0, nil
		}
		return call(ctx, session, cfg, args[2], args[3:], stdout, stderr)
	}
	inspect := args[0] == "inspect"
	if inspect {
		if len(args) != 2 || isHelpArg(args[1]) {
			fmt.Fprintf(stdout, "Usage: %s inspect TOOL\n", cfg.Name)
			return 0, nil
		}
		args = args[1:]
	}
	for tool, err := range session.Tools(ctx, nil) {
		if err != nil {
			return 1, err
		}
		if tool.Name != args[0] {
			continue
		}
		if inspect && (cfg.Output == "json" || cfg.Output == "ndjson") {
			return writeOutputJSON(stdout, tool, cfg.Output)
		}
		raw, err := json.Marshal(tool.InputSchema)
		if err != nil {
			return 1, err
		}
		var schema toolSchema
		if err := json.Unmarshal(raw, &schema); err != nil {
			return 1, err
		}
		if inspect || len(args) == 2 && isHelpArg(args[1]) {
			return printToolHelp(tool, schema, stdout)
		}
		if len(args) > 1 {
			key, _, _ := strings.Cut(args[1], "=")
			switch key {
			case "--args-json", "--args-file", "--arg":
				return call(ctx, session, cfg, tool.Name, args[1:], stdout, stderr)
			}
		}
		parsed, err := parseToolFlags(tool, schema, args[1:])
		if err != nil {
			return 1, err
		}
		return executeToolCall(ctx, session, cfg, tool.Name, parsed, stdout, stderr)
	}
	return 1, fmt.Errorf("unknown MCP tool: %s", args[0])
}

func call(ctx context.Context, session *mcp.ClientSession, cfg Config, name string, args []string, stdout, stderr io.Writer) (int, error) {
	arguments := map[string]json.RawMessage{}
	overrides := map[string]json.RawMessage{}
	hasBase := false
	for len(args) > 0 {
		flag, value, inline := strings.Cut(args[0], "=")
		args = args[1:]
		if !inline {
			if len(args) == 0 {
				return 1, fmt.Errorf("%s requires a value", flag)
			}
			value, args = args[0], args[1:]
		}
		switch flag {
		case "--arg":
			key, raw, ok := strings.Cut(value, "=")
			if !ok || key == "" {
				return 1, errors.New("--arg requires key=value")
			}
			parsed := json.RawMessage(raw)
			if !json.Valid(parsed) {
				parsed, _ = json.Marshal(raw)
			}
			overrides[key] = parsed
		case "--args-json", "--args-file":
			if hasBase {
				return 1, errors.New("specify only one --args-json or --args-file")
			}
			hasBase = true
			data := []byte(value)
			if flag == "--args-file" {
				var err error
				data, err = os.ReadFile(value)
				if err != nil {
					return 1, err
				}
			}
			if json.Unmarshal(data, &arguments) != nil || arguments == nil {
				return 1, errors.New("tool arguments must be a JSON object")
			}
		default:
			return 1, fmt.Errorf("unknown tool call option: %s", flag)
		}
	}
	for key, value := range overrides {
		arguments[key] = value
	}
	return executeToolCall(ctx, session, cfg, name, arguments, stdout, stderr)
}

func executeToolCall(ctx context.Context, client *mcp.ClientSession, cfg Config, toolName string, arguments any, stdout, stderr io.Writer) (int, error) {
	result, err := client.CallTool(ctx, &mcp.CallToolParams{Name: toolName, Arguments: arguments})
	if err != nil {
		return 1, err
	}
	if cfg.Output == "json" || cfg.Output == "ndjson" {
		code, err := writeOutputJSON(stdout, result, cfg.Output)
		if err != nil {
			return code, err
		}
		if result.IsError {
			return 1, nil
		}
		return 0, nil
	}
	out := stdout
	if result.IsError {
		out = stderr
	}
	wrote := false
	for _, entry := range result.Content {
		if text, ok := entry.(*mcp.TextContent); ok {
			fmt.Fprintln(out, text.Text)
		} else {
			_, _ = writeOutputJSON(out, entry, "json")
		}
		wrote = true
	}
	if !wrote && result.StructuredContent != nil {
		_, _ = writeOutputJSON(out, result.StructuredContent, "json")
	}
	if result.IsError {
		return 1, nil
	}
	return 0, nil
}

func printRootHelp(out io.Writer, cfg Config) {
	fmt.Fprintf(out, `%s

Usage: %s [--json | --ndjson] COMMAND
  ls [--tools] [--resources] [--prompts]
  ping
  inspect TOOL
  tool list
  tool call TOOL [--args-json JSON | --args-file PATH] [--arg key=value]...
  TOOL [OPTIONS]
  --version
`, cfg.About, cfg.Name)
}

func printToolHelp(tool *mcp.Tool, schema toolSchema, out io.Writer) (int, error) {
	fmt.Fprintf(out, "Tool: %s\n", tool.Name)
	if tool.Description != "" {
		fmt.Fprintf(out, "\n%s\n", tool.Description)
	}
	if len(schema.Properties) > 0 {
		required := make(map[string]bool, len(schema.Required))
		for _, r := range schema.Required {
			required[r] = true
		}
		names := make([]string, 0, len(schema.Properties))
		for k := range schema.Properties {
			names = append(names, k)
		}
		sort.Strings(names)
		fmt.Fprintln(out, "\nOptions:")
		for _, name := range names {
			prop := schema.Properties[name]
			flagName := "--" + strings.ReplaceAll(name, "_", "-")
			reqTag := ""
			if required[name] {
				reqTag = " (required)"
			}
			fmt.Fprintf(out, "  %-24s %s%s\n", flagName, prop.Description, reqTag)
		}
	}
	return 0, nil
}

func parseToolFlags(tool *mcp.Tool, schema toolSchema, args []string) (map[string]any, error) {
	byFlag := make(map[string]string, len(schema.Properties)*2)
	for name := range schema.Properties {
		byFlag[name] = name
		byFlag[strings.ReplaceAll(name, "_", "-")] = name
	}
	result := make(map[string]any)
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if !strings.HasPrefix(arg, "--") {
			return nil, fmt.Errorf("unexpected positional argument for %s: %s", tool.Name, arg)
		}
		raw := strings.TrimPrefix(arg, "--")
		key, val, hasVal := strings.Cut(raw, "=")
		propName, ok := byFlag[key]
		if !ok {
			propName = key
		}
		prop := schema.Properties[propName]
		propType := schemaPrimaryType(prop.Type)
		if !hasVal {
			if propType == "boolean" {
				result[propName] = true
				continue
			}
			if i+1 >= len(args) {
				return nil, fmt.Errorf("option --%s requires a value", key)
			}
			i++
			val = args[i]
		}
		parsed, err := coerceSchemaValue(propType, val)
		if err != nil {
			return nil, fmt.Errorf("invalid value for --%s: %w", key, err)
		}
		result[propName] = parsed
	}
	return result, nil
}

func schemaPrimaryType(raw any) string {
	switch v := raw.(type) {
	case string:
		return v
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok && s != "null" {
				return s
			}
		}
	}
	return "string"
}

func coerceSchemaValue(propType, raw string) (any, error) {
	switch propType {
	case "boolean":
		return strconv.ParseBool(raw)
	case "integer":
		return strconv.ParseInt(raw, 10, 64)
	case "number":
		return strconv.ParseFloat(raw, 64)
	case "object", "array":
		if !json.Valid([]byte(raw)) {
			return nil, errors.New("invalid JSON")
		}
		return json.RawMessage(raw), nil
	default:
		return raw, nil
	}
}

func writeOutputJSON(w io.Writer, value any, mode string) (int, error) {
	enc := json.NewEncoder(w)
	if mode != "ndjson" {
		enc.SetIndent("", "  ")
	}
	if err := enc.Encode(value); err != nil {
		return 1, err
	}
	return 0, nil
}

func isHelpArg(arg string) bool {
	return arg == "-h" || arg == "--help" || arg == "help"
}
