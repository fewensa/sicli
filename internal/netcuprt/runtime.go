package netcuprt

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/fewensa/sicli/internal/authflow"
	"github.com/fewensa/sicli/internal/contextflow"
	"github.com/fewensa/sicli/internal/restishengine"
	"github.com/fewensa/sicli/services/netcup"
	restish "github.com/rest-sh/restish/v2"
	restishconfig "github.com/rest-sh/restish/v2/config"
)

// Run selects context, handles local auth/context commands, and dispatches OpenAPI commands.
func Run(args []string, version, commit string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		args = []string{"netcup"}
	}
	baseFlag, baseSet, args, err := extractBaseURL(args)
	if err != nil {
		return err
	}
	selection, args, err := contextManager.ResolveArgs(args)
	if err != nil {
		return err
	}
	args, stripped := restishengine.FilterConfigFlags(args)
	if stripped {
		fmt.Fprintln(stderr, "warning: --rsh-config is ignored; use netcup auth or NETCUP_* variables")
	}
	if handled, err := contextflow.MaybeRun(args, contextManager, selection, stdout, stderr); handled {
		return err
	}
	if handled, err := MaybeRunAuthWithContext(args, selection, baseFlag, baseSet, AuthIO{
		Stdin:  os.Stdin,
		Stdout: stdout,
		Stderr: stderr,
	}); handled {
		return err
	}
	if len(args) == 2 && args[1] == "--version" {
		_, err := fmt.Fprintf(stdout, "netcup %s (%s)\n", version, commit)
		return err
	}

	session, err := LoadSession(selection, baseFlag, baseSet)
	if err != nil {
		return err
	}

	cli := restish.New()
	cli.Stdout, cli.Stderr = stdout, stderr
	cli.SetCommandName("netcup")
	cli.SetCommandDescription("Netcup SCP REST API CLI", `Manage Netcup servers, disks, ISOs, images, firewalls, networking, snapshots, metrics, tasks, and users.
  --base-url URL   Override the SCP API base URL (also NETCUP_BASE_URL).
  --context NAME   Select a context before other arguments (also NETCUP_CONTEXT).
  auth             Manage OAuth2 login, status, whoami, and logout.
  context          Manage contexts with current, list, and use NAME.
  NETCUP_WRITE_MODE: readonly (default), write, destructive.`)
	cli.SetVersion(version + " (" + commit + ")")
	cli.SetCommandSurface(restish.CommandSurface{PromotedAPI: "netcup", SupportCommandNamespace: "cli"})
	cli.AddLoader(SpecLoader{})
	cli.AddAuthHandler(AuthType, &OAuthHandler{Session: session})

	if selection.CacheDir != "" && (selection.Name != contextflow.DefaultName || os.Getenv("RSH_CACHE_DIR") == "") {
		_ = os.Setenv("RSH_CACHE_DIR", selection.CacheDir)
	}
	restore, err := restishengine.Isolate(cli, selection.ConfigDir)
	if err != nil {
		return err
	}
	defer restore()

	base, err := url.Parse(session.BaseURL)
	if err != nil {
		return err
	}
	origin := (&url.URL{Scheme: base.Scheme, Host: base.Host}).String()
	apiCfg := &restish.APIConfig{
		BaseURL:       origin,
		CommandLayout: "tags",
		Profiles: map[string]*restish.ProfileConfig{
			"default": {
				Credentials: map[string]*restishconfig.CredentialConfig{
					securitySchemeName: {
						Auth: &restish.AuthConfig{Type: AuthType},
					},
				},
			},
		},
	}
	if origin != session.BaseURL {
		// Preserve the /scp-core path prefix cleanly while keeping origin isolation.
		apiCfg.URLOverrides = map[string]string{origin: session.BaseURL}
	}
	if session.SpecURL != "" {
		apiCfg.SpecURL = session.SpecURL
	} else {
		specPath := filepath.Join(filepath.Dir(cli.Paths.ConfigFile()), "openapi.json")
		if err := os.WriteFile(specPath, []byte(netcup.OpenAPI()), 0o600); err != nil {
			return fmt.Errorf("write embedded OpenAPI: %w", err)
		}
		apiCfg.SpecFiles = []string{specPath}
	}
	cli.SetDefaultConfig(&restish.Config{APIs: map[string]*restish.APIConfig{"netcup": apiCfg}})

	// Enforce HTTPS (HTTP only for localhost/127.0.0.1/::1) at transport layer.
	originalTransport := http.DefaultTransport
	if baseTransport, ok := originalTransport.(*http.Transport); ok {
		transport := baseTransport.Clone()
		proxy := transport.Proxy
		transport.Proxy = func(req *http.Request) (*url.URL, error) {
			if !allowedScheme(req.URL) {
				return nil, fmt.Errorf("netcup requests must use HTTPS (HTTP is allowed for localhost and 127.0.0.1)")
			}
			if proxy != nil {
				return proxy(req)
			}
			return nil, nil
		}
		http.DefaultTransport = transport
		defer func() { http.DefaultTransport = originalTransport }()
	}

	return cli.Run(restishengine.ForceNoResponseCache(disableUnsafeRetries(args)))
}

func extractBaseURL(args []string) (string, bool, []string, error) {
	if len(args) == 0 {
		return "", false, nil, nil
	}
	filtered := make([]string, 0, len(args))
	filtered = append(filtered, args[0])
	var baseURL string
	var set bool
	for i := 1; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			filtered = append(filtered, args[i:]...)
			break
		}
		switch {
		case arg == "--base-url":
			if i+1 >= len(args) {
				return "", false, nil, fmt.Errorf("--base-url requires a value")
			}
			val := strings.TrimSpace(args[i+1])
			if _, err := authflow.NormalizeBaseURL(val); err != nil {
				return "", false, nil, fmt.Errorf("invalid --base-url: %w", err)
			}
			baseURL = val
			set = true
			i++
		case strings.HasPrefix(arg, "--base-url="):
			val := strings.TrimSpace(strings.TrimPrefix(arg, "--base-url="))
			if _, err := authflow.NormalizeBaseURL(val); err != nil {
				return "", false, nil, fmt.Errorf("invalid --base-url: %w", err)
			}
			baseURL = val
			set = true
		default:
			filtered = append(filtered, arg)
		}
	}
	return baseURL, set, filtered, nil
}

func disableUnsafeRetries(args []string) []string {
	if len(args) == 0 {
		return nil
	}
	result := []string{args[0], "--rsh-retry-unsafe=false"}
	for i, arg := range args[1:] {
		if arg == "--" {
			result = append(result, args[i+1:]...)
			break
		}
		if arg == "--rsh-retry-unsafe" || strings.HasPrefix(arg, "--rsh-retry-unsafe=") {
			continue
		}
		result = append(result, arg)
	}
	return result
}
