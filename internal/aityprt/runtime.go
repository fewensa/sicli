// Package aityprt binds the Dodo Container Mirror OpenAPI to Restish.
package aityprt

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/fewensa/sicli/internal/contextflow"
	"github.com/fewensa/sicli/internal/restishengine"
	"github.com/fewensa/sicli/services/aityp"
	restish "github.com/rest-sh/restish/v2"
)

// Run selects the service context and executes a generated or local command.
func Run(args []string, version, commit string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		args = []string{"aityp"}
	}
	baseFlag, flagSet, args, err := extractBaseURL(args)
	if err != nil {
		return err
	}
	manager := contextflow.New("aityp", "AITYP_CONTEXT")
	selection, args, err := manager.ResolveArgs(args)
	if err != nil {
		return err
	}
	args, stripped := restishengine.FilterConfigFlags(args)
	if stripped {
		fmt.Fprintln(stderr, "warning: --rsh-config is ignored by aityp")
	}
	if handled, err := contextflow.MaybeRun(args, manager, selection, stdout, stderr); handled {
		return err
	}
	if len(args) == 2 && args[1] == "--version" {
		_, err := fmt.Fprintf(stdout, "aityp %s (%s)\n", version, commit)
		return err
	}
	baseURL, err := resolveBaseURL(selection, baseFlag, flagSet)
	if err != nil {
		return err
	}

	cli := restish.New()
	cli.Stdout, cli.Stderr = stdout, stderr
	cli.SetCommandName("aityp")
	cli.SetCommandDescription("Dodo Container Mirror API CLI", `Search and inspect mirrored container images.
  --base-url URL   Override the API base URL (also AITYP_BASE_URL).
  --context NAME   Select a context before other command arguments (also AITYP_CONTEXT).
  context          Manage contexts with current, list, and use NAME.`)
	cli.SetVersion(version + " (" + commit + ")")
	cli.SetCommandSurface(restish.CommandSurface{PromotedAPI: "aityp", HideSupportCommands: true})
	cli.AddLoader(specLoader{})

	restore, err := restishengine.Isolate(cli, "")
	if err != nil {
		return err
	}
	defer restore()

	// Restish's local spec loader skips network discovery when SpecFiles is set.
	specPath := filepath.Join(filepath.Dir(cli.Paths.ConfigFile()), "openapi.json")
	if err := os.WriteFile(specPath, []byte(aityp.OpenAPI()), 0o600); err != nil {
		return fmt.Errorf("write embedded OpenAPI: %w", err)
	}
	// The selected URL supplies the operation prefix even when the spec
	// advertises the public server.
	base, err := url.Parse(baseURL)
	if err != nil {
		return err
	}
	operationBase := base.Path
	if operationBase == "" {
		operationBase = "/"
	}
	cli.SetDefaultConfig(&restish.Config{APIs: map[string]*restish.APIConfig{
		"aityp": {BaseURL: baseURL, OperationBase: operationBase, SpecFiles: []string{specPath}},
	}})

	// Restish takes its base transport from http.DefaultTransport. Isolate
	// serializes branded Restish runs, so restore it before releasing the lock.
	transport := http.DefaultTransport
	http.DefaultTransport = apiTransport{transport}
	defer func() { http.DefaultTransport = transport }()
	return cli.Run(args)
}

type apiTransport struct{ http.RoundTripper }

func (t apiTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if !allowedScheme(req.URL) {
		return nil, fmt.Errorf("aityp requests must use HTTPS (HTTP is allowed for localhost and 127.0.0.1)")
	}
	if strings.HasSuffix(req.URL.Path, imagePath) && req.URL.Query().Get("search") == "" {
		return nil, fmt.Errorf("missing required --search for aityp image")
	}
	return t.RoundTripper.RoundTrip(req)
}
