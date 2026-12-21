package main

import (
	"fmt"
	"os"

	"github.com/fewensa/sicli/internal/netcuprt"
)

// Set by -ldflags at release build time.
var (
	version = "dev"
	commit  = "unknown"
)

func main() {
	if err := netcuprt.Run(os.Args, version, commit, os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
