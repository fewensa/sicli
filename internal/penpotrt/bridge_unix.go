//go:build linux || darwin

package penpotrt

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
)

type bridgeState struct {
	bridgeReport
	BrowserPID int    `json:"browser_pid"`
	Control    string `json:"control"`
}

func bridgeDir(dir string, create bool) error {
	parent, err := os.Lstat(filepath.Dir(dir))
	if err != nil {
		return err
	}
	if err := checkPrivate(parent, true); err != nil {
		return err
	}
	if create {
		if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	return checkPrivate(info, true)
}

func lockBridge(ctx context.Context, dir, name string) (*os.File, error) {
	file, err := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		err = syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return file, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EINTR) {
			file.Close()
			return nil, err
		}
		select {
		case <-ctx.Done():
			file.Close()
			return nil, fmt.Errorf("another Penpot bridge operation is still in progress")
		case <-ticker.C:
		}
	}
}

func readBridgeState(dir string) (bridgeState, error) {
	var state bridgeState
	if err := bridgeDir(dir, false); err != nil {
		return state, err
	}
	path := filepath.Join(dir, "state.json")
	info, err := os.Lstat(path)
	if err != nil {
		return state, err
	}
	if err := checkPrivate(info, false); err != nil {
		return state, err
	}
	file, err := os.Open(path)
	if err != nil {
		return state, err
	}
	defer file.Close()
	if err := json.NewDecoder(io.LimitReader(file, 64<<10)).Decode(&state); err != nil ||
		state.PID <= 1 || state.BrowserPID <= 1 || state.Control == "" || state.StartedAt == nil {
		return bridgeState{}, fmt.Errorf("invalid Penpot bridge state")
	}
	return state, nil
}

func saveBridgeState(dir string, state bridgeState) error {
	file, err := os.CreateTemp(dir, ".state-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	defer file.Close()
	if err := json.NewEncoder(file).Encode(state); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Rename(file.Name(), filepath.Join(dir, "state.json"))
}

func startBridge(ctx context.Context, launch bridgeLaunch) (bridgeReport, error) {
	if err := bridgeDir(launch.Dir, true); err != nil {
		return bridgeReport{}, err
	}
	lock, err := lockBridge(ctx, launch.Dir, "operation.lock")
	if err != nil {
		return bridgeReport{}, err
	}
	defer lock.Close()
	if err := stopBridgeLocked(ctx, launch.Dir); err != nil {
		return bridgeReport{}, err
	}
	if err := launchBridge(ctx, launch); err != nil {
		return bridgeReport{}, err
	}
	report, err := bridgeStatus(ctx, launch.Dir)
	if err == nil && report.State != "running" {
		err = fmt.Errorf("Penpot bridge stopped during startup")
	}
	return report, err
}

func launchBridge(ctx context.Context, launch bridgeLaunch) error {
	if ctx.Err() != nil {
		return fmt.Errorf("Penpot bridge start timed out")
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	data, err := json.Marshal(launch)
	if err != nil {
		return fmt.Errorf("could not prepare Penpot bridge startup")
	}
	read, write, err := os.Pipe()
	if err != nil {
		return err
	}
	defer read.Close()
	defer write.Close()
	cmd := exec.Command(self, bridgeDaemonCommand)
	cmd.Stdin = bytes.NewReader(data)
	cmd.ExtraFiles = []*os.File{write}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("could not start Penpot bridge daemon")
	}
	_ = write.Close()
	exited := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(exited)
	}()
	reply := make(chan error, 1)
	go func() {
		var result struct{ Error string }
		if err := json.NewDecoder(io.LimitReader(read, 4096)).Decode(&result); err != nil {
			reply <- fmt.Errorf("Penpot bridge daemon exited during startup")
		} else if result.Error != "" {
			reply <- errors.New(tokenRedactor(launch.AccessToken, launch.MCPToken)(result.Error))
		} else {
			reply <- nil
		}
	}()
	select {
	case err := <-reply:
		return err
	case <-ctx.Done():
		_ = cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-exited:
		case <-time.After(5 * time.Second):
		}
		return fmt.Errorf("Penpot bridge start ended before the requested canvas was ready")
	}
}

const (
	bridgePing = 'p'
	bridgeExit = 's'
)

func bridgeControl(ctx context.Context, socket string, request byte) error {
	dialer := net.Dialer{}
	conn, err := dialer.DialContext(ctx, "unix", socket)
	if err != nil {
		return err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if _, err := conn.Write([]byte{request}); err != nil {
		return err
	}
	var reply [1]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil || reply[0] != 'y' {
		return fmt.Errorf("Penpot bridge daemon did not acknowledge the request")
	}
	return nil
}

func bridgeStatus(ctx context.Context, dir string) (bridgeReport, error) {
	stopped := bridgeReport{State: "stopped"}
	state, err := readBridgeState(dir)
	if errors.Is(err, os.ErrNotExist) {
		return stopped, nil
	}
	if err != nil {
		return stopped, err
	}
	ping, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	if syscall.Kill(state.PID, 0) != nil || syscall.Kill(state.BrowserPID, 0) != nil ||
		bridgeControl(ping, state.Control, bridgePing) != nil {
		return stopped, nil
	}
	return state.bridgeReport, nil
}

func stopBridge(ctx context.Context, dir string) (bridgeReport, error) {
	stopped := bridgeReport{State: "stopped"}
	if err := bridgeDir(dir, false); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return stopped, nil
		}
		return stopped, err
	}
	lock, err := lockBridge(ctx, dir, "operation.lock")
	if err != nil {
		return stopped, err
	}
	defer lock.Close()
	return stopped, stopBridgeLocked(ctx, dir)
}

func stopBridgeLocked(ctx context.Context, dir string) error {
	state, err := readBridgeState(dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err == nil {
		// Prefer the private control socket over signaling a persisted PID,
		// which might now identify an unrelated process.
		_ = bridgeControl(ctx, state.Control, bridgeExit)
	}
	lock, err := lockBridge(ctx, dir, "daemon.lock")
	if err != nil {
		return err
	}
	defer lock.Close()
	err = os.Remove(filepath.Join(dir, "state.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
