// Package mcpnative provides a pure-Go Streamable HTTP MCP CLI client
// used on platforms where the embedded mcp2cli runtime is unavailable.
package mcpnative

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

const ProtocolVersion = "2025-03-26"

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

// Tool describes an MCP tool returned by tools/list.
type Tool struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	InputSchema json.RawMessage `json:"inputSchema,omitempty"`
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

type callResult struct {
	IsError           bool            `json:"isError,omitempty"`
	StructuredContent json.RawMessage `json:"structuredContent,omitempty"`
	Content           []struct {
		Type     string `json:"type"`
		Text     string `json:"text,omitempty"`
		Data     string `json:"data,omitempty"`
		MimeType string `json:"mimeType,omitempty"`
	} `json:"content,omitempty"`
}

type rpcResponse struct {
	ID     int             `json:"id"`
	Result json.RawMessage `json:"result"`
	Error  json.RawMessage `json:"error"`
}

// Client speaks MCP Streamable HTTP (JSON-RPC 2.0 over HTTP POST + SSE/JSON).
type Client struct {
	httpClient  *http.Client
	endpoint    string
	bearerToken string
	clientName  string
	protocol    string
	session     string
	id          int
}

// NewClient constructs a Streamable HTTP MCP client.
func NewClient(endpoint, bearerToken, clientName string, httpClient *http.Client) *Client {
	if httpClient == nil {
		httpClient = &http.Client{
			Timeout: 120 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	if clientName == "" {
		clientName = "sicli-mcp"
	}
	return &Client{
		httpClient:  httpClient,
		endpoint:    endpoint,
		bearerToken: bearerToken,
		clientName:  clientName,
	}
}

// Initialize performs the MCP initialize handshake.
func (c *Client) Initialize(ctx context.Context) error {
	var result struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	if err := c.Call(ctx, "initialize", map[string]any{
		"protocolVersion": ProtocolVersion,
		"capabilities":    struct{}{},
		"clientInfo":      map[string]string{"name": c.clientName, "version": "1"},
	}, &result); err != nil {
		return err
	}
	if result.ProtocolVersion == "" {
		c.protocol = ProtocolVersion
	} else {
		c.protocol = result.ProtocolVersion
	}
	return c.Call(ctx, "notifications/initialized", nil, nil)
}

// Close ends the MCP session if one was established.
func (c *Client) Close() {
	if c.session == "" {
		c.protocol = ""
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if resp, err := c.doRequest(ctx, http.MethodDelete, nil); err == nil {
		_ = resp.Body.Close()
	}
	c.protocol, c.session = "", ""
}

// ListTools lists all tools from the MCP server (handling pagination).
func (c *Client) ListTools(ctx context.Context) ([]Tool, error) {
	var all []Tool
	var cursor string
	for {
		var params any = struct{}{}
		if cursor != "" {
			params = map[string]string{"cursor": cursor}
		}
		var result struct {
			Tools      []Tool `json:"tools"`
			NextCursor string `json:"nextCursor"`
		}
		if err := c.Call(ctx, "tools/list", params, &result); err != nil {
			return nil, err
		}
		all = append(all, result.Tools...)
		if result.NextCursor == "" {
			break
		}
		cursor = result.NextCursor
	}
	return all, nil
}

// Call executes a single JSON-RPC 2.0 method against the MCP endpoint.
func (c *Client) Call(ctx context.Context, method string, params, result any) error {
	c.id++
	msg := struct {
		JSONRPC string `json:"jsonrpc"`
		ID      int    `json:"id,omitempty"`
		Method  string `json:"method"`
		Params  any    `json:"params,omitempty"`
	}{JSONRPC: "2.0", Method: method, Params: params}
	if result != nil {
		msg.ID = c.id
	}
	data, err := json.Marshal(msg)
	if err != nil {
		return fmt.Errorf("could not encode MCP request")
	}
	resp, err := c.doRequest(ctx, http.MethodPost, bytes.NewReader(data))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound && c.session != "" {
		c.protocol, c.session = "", ""
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		msg := strings.TrimSpace(string(body))
		if msg != "" {
			return fmt.Errorf("MCP server returned HTTP %d: %s", resp.StatusCode, msg)
		}
		return fmt.Errorf("MCP server returned HTTP %d", resp.StatusCode)
	}
	if method == "initialize" {
		c.session = resp.Header.Get("Mcp-Session-Id")
	}
	if result == nil {
		return nil
	}
	return readResult(resp, msg.ID, result)
}

func (c *Client) doRequest(ctx context.Context, method string, body io.Reader) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.endpoint, body)
	if err != nil {
		return nil, fmt.Errorf("could not build MCP request")
	}
	req.GetBody = nil
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json, text/event-stream")
	if c.bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.bearerToken)
	}
	if c.protocol != "" {
		req.Header.Set("MCP-Protocol-Version", c.protocol)
	}
	if c.session != "" {
		req.Header.Set("Mcp-Session-Id", c.session)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("MCP request failed: %w", err)
	}
	return resp, nil
}

func readResult(resp *http.Response, id int, result any) error {
	media, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	var envelope rpcResponse
	body := io.LimitReader(resp.Body, 8<<20)
	if media == "text/event-stream" {
		envelope = readSSEEvent(body, id)
	} else if err := json.NewDecoder(body).Decode(&envelope); err != nil {
		return fmt.Errorf("MCP server returned invalid JSON")
	}
	if len(envelope.Error) > 0 && string(bytes.TrimSpace(envelope.Error)) != "null" {
		return fmt.Errorf("MCP error: %s", strings.TrimSpace(string(envelope.Error)))
	}
	if envelope.ID != id {
		return fmt.Errorf("MCP server did not return a matching response")
	}
	if err := json.Unmarshal(envelope.Result, result); err != nil {
		return fmt.Errorf("MCP server returned unexpected result format")
	}
	return nil
}

func readSSEEvent(body io.Reader, id int) rpcResponse {
	scanner := bufio.NewScanner(body)
	scanner.Buffer(make([]byte, 4096), 8<<20)
	var data strings.Builder
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" && data.Len() != 0 {
			var event rpcResponse
			if json.Unmarshal([]byte(data.String()), &event) == nil && event.ID == id {
				return event
			}
			data.Reset()
		}
		if value, ok := strings.CutPrefix(line, "data:"); ok {
			data.WriteString(strings.TrimPrefix(value, " "))
			data.WriteByte('\n')
		}
	}
	if data.Len() != 0 {
		var event rpcResponse
		if json.Unmarshal([]byte(data.String()), &event) == nil && event.ID == id {
			return event
		}
	}
	return rpcResponse{}
}

// Run executes an MCP CLI command (ls, inspect, ping, tool list/call, or direct tool call).
func Run(ctx context.Context, cfg Config, args []string, stdout, stderr io.Writer) (int, error) {
	redact := cfg.Redact
	if redact == nil {
		redact = func(s string) string { return s }
	}
	if len(args) == 0 || isHelpArg(args[0]) {
		printRootHelp(stdout, cfg)
		return 0, nil
	}
	if len(args) == 1 && (args[0] == "--version" || args[0] == "-V" || args[0] == "version") {
		fmt.Fprintf(stdout, "%s %s\n", cfg.Name, cfg.Version)
		return 0, nil
	}

	client := NewClient(cfg.Endpoint, cfg.BearerToken, cfg.Name, cfg.HTTPClient)
	defer client.httpClient.CloseIdleConnections()
	defer client.Close()

	code, err := dispatch(ctx, client, cfg, args, stdout, stderr)
	if err != nil {
		return 1, errors.New(redact(err.Error()))
	}
	return code, nil
}

func dispatch(ctx context.Context, client *Client, cfg Config, args []string, stdout, stderr io.Writer) (int, error) {
	if err := client.Initialize(ctx); err != nil {
		return 1, err
	}
	switch args[0] {
	case "ping":
		var res map[string]any
		if err := client.Call(ctx, "ping", struct{}{}, &res); err != nil {
			return 1, err
		}
		if cfg.Output == "json" || cfg.Output == "ndjson" {
			return writeOutputJSON(stdout, map[string]any{"ok": true}, cfg.Output)
		}
		fmt.Fprintln(stdout, "ok")
		return 0, nil

	case "ls":
		tools, err := client.ListTools(ctx)
		if err != nil {
			return 1, err
		}
		wantJSON := cfg.Output == "json" || cfg.Output == "ndjson"
		for _, a := range args[1:] {
			if a == "--json" {
				wantJSON = true
			}
		}
		if wantJSON {
			return writeOutputJSON(stdout, tools, cfg.Output)
		}
		fmt.Fprintln(stdout, "TOOLS:")
		for _, tool := range tools {
			if tool.Description != "" {
				fmt.Fprintf(stdout, "  %-28s %s\n", tool.Name, tool.Description)
			} else {
				fmt.Fprintf(stdout, "  %s\n", tool.Name)
			}
		}
		return 0, nil

	case "inspect":
		if len(args) != 2 || isHelpArg(args[1]) {
			fmt.Fprintf(stdout, "Usage: %s inspect TOOL\n", cfg.Name)
			return 0, nil
		}
		return printToolHelp(ctx, client, args[1], stdout)

	case "tool":
		return runToolCommand(ctx, client, cfg, args[1:], stdout, stderr)

	default:
		toolName := args[0]
		toolArgs := args[1:]
		if len(toolArgs) == 1 && isHelpArg(toolArgs[0]) {
			return printToolHelp(ctx, client, toolName, stdout)
		}
		tools, err := client.ListTools(ctx)
		if err != nil {
			return 1, err
		}
		tool, ok := findTool(tools, toolName)
		if !ok {
			return 1, fmt.Errorf("unknown %s command or MCP tool: %s", cfg.Name, toolName)
		}
		parsed, err := parseToolFlags(tool, toolArgs)
		if err != nil {
			return 1, err
		}
		return executeToolCall(ctx, client, cfg, tool.Name, parsed, stdout, stderr)
	}
}

func runToolCommand(ctx context.Context, client *Client, cfg Config, args []string, stdout, stderr io.Writer) (int, error) {
	if len(args) == 0 || isHelpArg(args[0]) {
		fmt.Fprintf(stdout, "Usage:\n  %s tool list [--json]\n  %s tool call TOOL [--args-json JSON | --args-file PATH]\n", cfg.Name, cfg.Name)
		return 0, nil
	}
	switch args[0] {
	case "list":
		tools, err := client.ListTools(ctx)
		if err != nil {
			return 1, err
		}
		wantJSON := cfg.Output == "json" || cfg.Output == "ndjson"
		for _, a := range args[1:] {
			if a == "--json" {
				wantJSON = true
			}
		}
		if wantJSON {
			return writeOutputJSON(stdout, tools, cfg.Output)
		}
		for _, tool := range tools {
			fmt.Fprintln(stdout, tool.Name)
		}
		return 0, nil

	case "call":
		if len(args) < 2 || isHelpArg(args[1]) {
			fmt.Fprintf(stdout, "Usage: %s tool call TOOL [--args-json JSON | --args-file PATH]\n", cfg.Name)
			return 0, nil
		}
		toolName := args[1]
		var argsJSON, argsFile string
		for i := 2; i < len(args); i++ {
			a := args[i]
			switch {
			case a == "--args-json" && i+1 < len(args):
				i++
				argsJSON = args[i]
			case strings.HasPrefix(a, "--args-json="):
				argsJSON = strings.TrimPrefix(a, "--args-json=")
			case a == "--args-file" && i+1 < len(args):
				i++
				argsFile = args[i]
			case strings.HasPrefix(a, "--args-file="):
				argsFile = strings.TrimPrefix(a, "--args-file=")
			default:
				return 1, fmt.Errorf("unknown option for %s tool call: %s", cfg.Name, a)
			}
		}
		if argsJSON != "" && argsFile != "" {
			return 1, fmt.Errorf("specify either --args-json or --args-file, not both")
		}
		rawArgs := map[string]any{}
		if argsFile != "" {
			data, err := os.ReadFile(argsFile)
			if err != nil {
				return 1, err
			}
			argsJSON = string(data)
		}
		if strings.TrimSpace(argsJSON) != "" {
			if err := json.Unmarshal([]byte(argsJSON), &rawArgs); err != nil {
				return 1, fmt.Errorf("invalid tool arguments JSON: %w", err)
			}
		}
		return executeToolCall(ctx, client, cfg, toolName, rawArgs, stdout, stderr)

	default:
		return 1, fmt.Errorf("unknown %s tool subcommand: %s", cfg.Name, args[0])
	}
}

func executeToolCall(ctx context.Context, client *Client, cfg Config, toolName string, arguments map[string]any, stdout, stderr io.Writer) (int, error) {
	if arguments == nil {
		arguments = map[string]any{}
	}
	var result callResult
	if err := client.Call(ctx, "tools/call", map[string]any{
		"name":      toolName,
		"arguments": arguments,
	}, &result); err != nil {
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
		if entry.Type == "text" && entry.Text != "" {
			fmt.Fprintln(out, entry.Text)
			wrote = true
		} else if entry.Data != "" {
			_, _ = writeOutputJSON(out, entry, "json")
			wrote = true
		}
	}
	if !wrote && len(result.StructuredContent) > 0 && string(bytes.TrimSpace(result.StructuredContent)) != "null" {
		var pretty bytes.Buffer
		if json.Indent(&pretty, result.StructuredContent, "", "  ") == nil {
			fmt.Fprintln(out, pretty.String())
		} else {
			fmt.Fprintln(out, string(result.StructuredContent))
		}
	}
	if result.IsError {
		return 1, nil
	}
	return 0, nil
}

func findTool(tools []Tool, name string) (Tool, bool) {
	for _, t := range tools {
		if t.Name == name {
			return t, true
		}
	}
	return Tool{}, false
}

func printRootHelp(out io.Writer, cfg Config) {
	if cfg.About != "" {
		fmt.Fprintf(out, "%s\n\n", cfg.About)
	}
	fmt.Fprintf(out, "Usage: %s [OPTIONS] <COMMAND>\n\n", cfg.Name)
	fmt.Fprintln(out, "Commands:")
	fmt.Fprintln(out, "  ls                               List available MCP tools")
	fmt.Fprintln(out, "  inspect TOOL                     Inspect a tool's input schema")
	fmt.Fprintln(out, "  tool list --json                 List tools and their input schemas as JSON")
	fmt.Fprintln(out, "  tool call TOOL --args-json JSON  Call a tool with JSON input (or use --args-file)")
	fmt.Fprintln(out, "  TOOL [OPTIONS]                   Call a tool directly")
	fmt.Fprintln(out, "  --version                        Print the version")
}

func printToolHelp(ctx context.Context, client *Client, toolName string, out io.Writer) (int, error) {
	tools, err := client.ListTools(ctx)
	if err != nil {
		return 1, err
	}
	tool, ok := findTool(tools, toolName)
	if !ok {
		return 1, fmt.Errorf("unknown MCP tool: %s", toolName)
	}
	fmt.Fprintf(out, "Tool: %s\n", tool.Name)
	if tool.Description != "" {
		fmt.Fprintf(out, "\n%s\n", tool.Description)
	}
	var schema toolSchema
	if len(tool.InputSchema) > 0 && json.Unmarshal(tool.InputSchema, &schema) == nil && len(schema.Properties) > 0 {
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

func parseToolFlags(tool Tool, args []string) (map[string]any, error) {
	var schema toolSchema
	if len(tool.InputSchema) > 0 {
		_ = json.Unmarshal(tool.InputSchema, &schema)
	}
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
		var v any
		if err := json.Unmarshal([]byte(raw), &v); err != nil {
			return nil, err
		}
		return v, nil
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
