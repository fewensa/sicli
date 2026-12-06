package penpotrt

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"

	"github.com/fewensa/sicli/internal/authflow"
	"github.com/fewensa/sicli/internal/contextflow"
	"golang.org/x/term"
)

const authHelp = `Usage: penpot auth <login|status|logout>
  login [--mode password] [--email EMAIL --password-stdin]
  login --mode token|key [--non-interactive]
  status [--json]
  logout

Use --base-url URL or PENPOT_BASE_URL to select a Penpot instance.
Otherwise, terminal login prompts for the saved or hosted Base URL first.
Token login accepts a Personal Access Token and configures MCP access.
Key login accepts a bare MCP token or an MCP URL from Penpot Integrations.
`

func runAuth(ctx context.Context, args []string, manager contextflow.Manager, selection contextflow.Selection, path, override string, c config, streams authflow.IO) error {
	if len(args) == 0 || authflow.IsHelpArg(args[0]) || (len(args) == 2 && authflow.IsHelpArg(args[1])) {
		fmt.Fprint(streams.Stdout, authHelp)
		return nil
	}
	switch args[0] {
	case "login":
		if err := manager.Prepare(selection); err != nil {
			return err
		}
		return login(ctx, args[1:], path, override, c, streams, isTerminal(streams.Stdin))
	case "status":
		if len(args) > 2 || (len(args) == 2 && args[1] != "--json") {
			return fmt.Errorf("usage: penpot auth status [--json]")
		}
		base, source, err := c.baseURL(override)
		if err != nil {
			return err
		}
		status := struct {
			authflow.StatusReport
			State    string `json:"state"`
			Instance string `json:"base_url"`
			Email    string `json:"email,omitempty"`
			MCPReady bool   `json:"mcp_ready"`
			RPCReady bool   `json:"rpc_ready"`
		}{
			StatusReport: authflow.StatusReport{
				Context: selection.Name, ContextSource: selection.Source,
				BaseURL: base, BaseURLSource: source, ConfigPath: path,
			},
			State: "logged_out", Instance: base,
		}
		if base == c.BaseURL {
			status.Email = c.Email
			status.MCPReady, status.RPCReady = c.Token != "", c.AccessToken != ""
		}
		status.Configured = status.MCPReady || status.RPCReady
		if status.Configured {
			status.Mode, status.CredentialSource = "mcp", authflow.SourceConfig
			if status.RPCReady {
				status.Mode = "token"
			}
			status.State = "authenticated"
		}
		if len(args) == 2 {
			return authflow.WriteJSON(streams.Stdout, status)
		}
		fmt.Fprintf(streams.Stdout, "state: %s\ncontext: %s\nbase_url: %s\nmcp_ready: %t\nrpc_ready: %t\n",
			status.State, selection.Name, base, status.MCPReady, status.RPCReady)
		if status.Email != "" {
			fmt.Fprintf(streams.Stdout, "email: %s\n", status.Email)
		}
		return nil
	case "logout":
		if len(args) != 1 {
			return fmt.Errorf("usage: penpot auth logout")
		}
		if c.Token != "" || c.AccessToken != "" || c.AccessTokenID != "" || c.Email != "" {
			if err := saveConfig(path, config{BaseURL: c.BaseURL}); err != nil {
				return err
			}
		}
		fmt.Fprintln(streams.Stdout, "status: logged_out")
		return nil
	default:
		return fmt.Errorf("unknown Penpot auth command")
	}
}

func login(ctx context.Context, args []string, path, override string, c config, streams authflow.IO, terminal bool) error {
	flags := flag.NewFlagSet("penpot auth login", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	mode := flags.String("mode", "", "login mode")
	email := flags.String("email", "", "account email")
	passwordStdin := flags.Bool("password-stdin", false, "read password from standard input")
	nonInteractive := flags.Bool("non-interactive", false, "read key from standard input")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return fmt.Errorf("invalid Penpot login arguments; run penpot auth login --help")
	}
	if *mode == "" {
		*mode = "password"
		if *nonInteractive {
			*mode = "key"
		}
	}

	switch *mode {
	case "key", "token":
		if *email != "" || *passwordStdin {
			return fmt.Errorf("email and password-stdin require password mode")
		}
	case "password":
		if *nonInteractive {
			return fmt.Errorf("use --email EMAIL --password-stdin for scripted password login")
		}
	default:
		return fmt.Errorf("Penpot login mode must be password, token, or key")
	}

	interactive := terminal && !*nonInteractive && !*passwordStdin
	base, source, baseErr := c.baseURL(override)
	if interactive && (source == authflow.SourceConfig || source == authflow.SourceDefault) {
		if baseErr != nil {
			return baseErr
		}
		input, err := authflow.PromptLine(streams, fmt.Sprintf("Penpot Base URL [%s]: ", base))
		if err != nil {
			return err
		}
		if input != "" {
			base, err = normalizeBaseURL(input)
			if err != nil {
				return err
			}
		}
	}
	if baseErr != nil && *mode != "key" {
		return baseErr
	}

	var next config
	switch *mode {
	case "key":
		input, err := readSecret(streams, "Penpot MCP key or URL: ", !interactive)
		if err != nil {
			return err
		}
		token, keyBase, err := parseKey(input)
		if err != nil {
			return err
		}
		if keyBase != "" {
			base = keyBase
		} else if baseErr != nil {
			return baseErr
		}
		next = config{BaseURL: base, Token: token}
	case "token":
		input, err := readSecret(streams, "Penpot Personal Access Token: ", !interactive)
		if err != nil {
			return err
		}
		token := strings.TrimSpace(input)
		if token == "" || strings.ContainsAny(token, " \r\n\t") {
			return fmt.Errorf("a Penpot Personal Access Token is required")
		}
		next, err = tokenLogin(ctx, base, token, c)
		if err != nil {
			return err
		}
	case "password":
		address := strings.TrimSpace(*email)
		if address == "" && interactive {
			var err error
			address, err = authflow.PromptLine(streams, "Penpot email: ")
			if err != nil {
				return err
			}
		}
		if address == "" || (!*passwordStdin && !terminal) {
			return fmt.Errorf("password login requires a terminal or --email EMAIL --password-stdin")
		}
		password, err := readSecret(streams, "Penpot password: ", *passwordStdin)
		if err != nil {
			return err
		}
		if password == "" {
			return fmt.Errorf("Penpot password is required")
		}
		next, err = passwordLogin(ctx, base, address, password, c)
		if err != nil {
			return err
		}
	}
	if err := saveConfig(path, next); err != nil {
		return err
	}
	fmt.Fprintln(streams.Stdout, "status: authenticated")
	return nil
}

func isTerminal(reader io.Reader) bool {
	file, ok := reader.(*os.File)
	return ok && term.IsTerminal(int(file.Fd()))
}

func readSecret(streams authflow.IO, prompt string, fromStdin bool) (string, error) {
	if !fromStdin {
		secret, err := authflow.PromptSecret(streams, prompt)
		if err != nil {
			return "", fmt.Errorf("could not read Penpot credential from terminal")
		}
		return secret, nil
	}
	const limit = 64 << 10
	data, err := io.ReadAll(io.LimitReader(streams.Stdin, limit+1))
	if err != nil || len(data) > limit {
		return "", fmt.Errorf("could not read Penpot credential from stdin")
	}
	return strings.TrimSuffix(strings.TrimSuffix(string(data), "\n"), "\r"), nil
}

func parseKey(input string) (token, base string, err error) {
	input = strings.TrimSpace(input)
	if input == "" || strings.ContainsAny(input, "\r\n\t") {
		return "", "", fmt.Errorf("a Penpot MCP key or URL is required")
	}
	if !strings.HasPrefix(strings.ToLower(input), "https://") && !strings.HasPrefix(strings.ToLower(input), "http://") {
		return input, "", nil
	}
	u, err := url.Parse(input)
	if err != nil || u.User != nil || u.Fragment != "" || !strings.HasSuffix(strings.TrimRight(u.EscapedPath(), "/"), streamPath) {
		return "", "", fmt.Errorf("invalid Penpot MCP URL; expected /mcp/stream")
	}
	query, err := url.ParseQuery(u.RawQuery)
	values := query["userToken"]
	if err != nil || len(values) != 1 || strings.TrimSpace(values[0]) == "" {
		return "", "", fmt.Errorf("Penpot MCP URL requires one userToken value")
	}
	rawBase := strings.TrimSuffix(strings.TrimRight(u.EscapedPath(), "/"), streamPath)
	base, err = normalizeBaseURL(u.Scheme + "://" + u.Host + rawBase)
	if err != nil {
		return "", "", err
	}
	return values[0], base, nil
}
