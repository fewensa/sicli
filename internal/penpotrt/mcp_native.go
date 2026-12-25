package penpotrt

import (
	"context"
	"net/http"
	"net/url"
	"time"

	"github.com/fewensa/sicli/internal/authflow"
	"github.com/fewensa/sicli/internal/mcpnative"
)

func runNativeMCP(ctx context.Context, base, token, accessToken string, args []string, streams authflow.IO) (int, error) {
	if err := checkRuntimeArgs(args); err != nil {
		return 1, err
	}
	return mcpnative.Run(ctx, mcpnative.Config{
		Endpoint:   base + streamPath + "?userToken=" + url.QueryEscape(token),
		Name:       "penpot",
		About:      "Penpot MCP CLI",
		HTTPClient: &http.Client{Timeout: 120 * time.Second, CheckRedirect: rejectRedirect},
		Redact:     tokenRedactor(accessToken, token),
	}, args, streams.Stdout, streams.Stderr)
}
