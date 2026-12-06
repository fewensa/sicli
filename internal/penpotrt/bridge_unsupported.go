//go:build !linux && !darwin

package penpotrt

import (
	"context"
	"fmt"
	"io"

	"github.com/fewensa/sicli/internal/authflow"
)

func runBridgeDaemon(context.Context, io.Reader) {}

func runBridgeBrowserCommand(context.Context, string, string, authflow.IO) {}

func browserBinary(context.Context, string) (string, error) {
	return "", fmt.Errorf("Penpot bridge is available on Linux and macOS")
}

func startBridge(context.Context, bridgeLaunch) (bridgeReport, error) {
	return bridgeReport{}, fmt.Errorf("Penpot bridge is available on Linux and macOS")
}

func bridgeStatus(context.Context, string) (bridgeReport, error) {
	return bridgeReport{State: "stopped"}, nil
}

func stopBridge(ctx context.Context, dir string) (bridgeReport, error) {
	return bridgeStatus(ctx, dir)
}
