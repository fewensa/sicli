//go:build !linux && !darwin

package penpotrt

import (
	"context"
	"fmt"
	"io"
)

func runBridgeDaemon(context.Context, io.Reader) {}

func startBridge(context.Context, bridgeLaunch) (bridgeReport, error) {
	return bridgeReport{}, fmt.Errorf("Penpot bridge is available on Linux and macOS")
}

func bridgeStatus(context.Context, string) (bridgeReport, error) {
	return bridgeReport{State: "stopped"}, nil
}

func stopBridge(ctx context.Context, dir string) (bridgeReport, error) {
	return bridgeStatus(ctx, dir)
}
