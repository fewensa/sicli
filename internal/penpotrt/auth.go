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
  login [--mode password|key] [--email EMAIL --password-stdin]
  login [--mode key] --non-interactive
  status [--json]
  logout

Use --base-url URL or PENPOT_BASE_URL to select a Penpot instance.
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
		return login(ctx, args[1:], path, override, c, streams)
	case "status":
		if len(args) > 2 || (len(args) == 2 && args[1] != "--json") {
			return fmt.Errorf("usage: penpot auth status [--json]")
		}
		base, source, err := c.baseURL(override)
		if err != nil {
			return err
		}
		status := authflow.StatusReport{
			Configured: c.Token != "" && base == c.BaseURL, Context: selection.Name, ContextSource: selection.Source,
			BaseURL: base, BaseURLSource: source, ConfigPath: path,
		}
		state := "logged_out"
		if status.Configured {
			status.Mode, status.CredentialSource = "mcp", authflow.SourceConfig
			state = "authenticated"
		}
		if len(args) == 2 {
			return authflow.WriteJSON(streams.Stdout, status)
		}
		fmt.Fprintf(streams.Stdout, "state: %s\ncontext: %s\nbase_url: %s\n", state, selection.Name, base)
		if status.Configured && c.Email != "" {
			fmt.Fprintf(streams.Stdout, "email: %s\n", c.Email)
		}
		return nil
	case "logout":
		if len(args) != 1 {
			return fmt.Errorf("usage: penpot auth logout")
		}
		if c.Token != "" || c.Email != "" {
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

func login(ctx context.Context, args []string, path, override string, c config, streams authflow.IO) error {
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
		switch {
		case *nonInteractive:
			*mode = "key"
		case !*passwordStdin && *email == "" && isTerminal(streams.Stdin):
			choice, err := authflow.PromptLine(streams, "Login mode [password/key] (password): ")
			if err != nil {
				return err
			}
			*mode = choice
		}
		if *mode == "" {
			*mode = "password"
		}
	}

	var next config
	switch *mode {
	case "key":
		if *email != "" || *passwordStdin {
			return fmt.Errorf("email and password-stdin require password mode")
		}
		input, err := readSecret(streams, "Penpot MCP key or URL: ", *nonInteractive || !isTerminal(streams.Stdin))
		if err != nil {
			return err
		}
		token, base, err := parseKey(input)
		if err != nil {
			return err
		}
		if base == "" {
			base, _, err = c.baseURL(override)
			if err != nil {
				return err
			}
		}
		next = config{BaseURL: base, Token: token}
	case "password":
		if *nonInteractive {
			return fmt.Errorf("use --email EMAIL --password-stdin for scripted password login")
		}
		base, _, err := c.baseURL(override)
		if err != nil {
			return err
		}
		address := strings.TrimSpace(*email)
		if address == "" && !*passwordStdin && isTerminal(streams.Stdin) {
			address, err = authflow.PromptLine(streams, "Penpot email: ")
			if err != nil {
				return err
			}
		}
		if address == "" || (!*passwordStdin && !isTerminal(streams.Stdin)) {
			return fmt.Errorf("password login requires a terminal or --email EMAIL --password-stdin")
		}
		password, err := readSecret(streams, "Penpot password: ", *passwordStdin)
		if err != nil {
			return err
		}
		if password == "" {
			return fmt.Errorf("Penpot password is required")
		}
		token, err := passwordLogin(ctx, base, address, password)
		if err != nil {
			return err
		}
		next = config{BaseURL: base, Email: address, Token: token}
	default:
		return fmt.Errorf("Penpot login mode must be password or key")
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
		return authflow.PromptSecret(streams, prompt)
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
