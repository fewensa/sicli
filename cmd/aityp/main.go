package main

import (
	"fmt"
	"os"

	"github.com/fewensa/sicli/internal/aityprt"
)

// Set by -ldflags at release build time.
var (
	version = "dev"
	commit  = "unknown"
)

func main() {
	if err := aityprt.Run(os.Args, version, commit, os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
