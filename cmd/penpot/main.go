package main

import (
	"context"
	"os"
	"os/signal"

	"github.com/fewensa/sicli/internal/authflow"
	"github.com/fewensa/sicli/internal/penpotrt"
)

// Set by -ldflags at release build time.
var (
	version = "dev"
	commit  = "unknown"
)

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	if code := penpotrt.Run(ctx, os.Args, version, commit, authflow.DefaultIO()); code != 0 {
		cancel()
		os.Exit(code)
	}
}
