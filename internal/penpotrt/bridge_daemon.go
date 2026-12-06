//go:build linux || darwin

package penpotrt

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"
)

func runBridgeDaemon(ctx context.Context, in io.Reader) {
	ready := os.NewFile(3, "bridge startup")
	if ready == nil {
		return
	}
	defer ready.Close()
	ctx, cancel := signal.NotifyContext(ctx, syscall.SIGTERM)
	defer cancel()
	notify := func(err error) {
		message := struct{ Error string }{}
		if err != nil {
			message.Error = err.Error()
		}
		_ = json.NewEncoder(ready).Encode(message)
		_ = ready.Close()
	}
	var launch bridgeLaunch
	if err := json.NewDecoder(io.LimitReader(in, 256<<10)).Decode(&launch); err != nil {
		notify(fmt.Errorf("invalid Penpot bridge startup data"))
		return
	}
	if err := serveBridge(ctx, launch, notify); err != nil {
		notify(err)
	}
}

func serveBridge(ctx context.Context, launch bridgeLaunch, ready func(error)) error {
	startup, cancelStartup := context.WithDeadline(ctx, launch.Deadline)
	defer cancelStartup()
	lock, err := lockBridge(startup, launch.Dir, "daemon.lock")
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := prepareBrowserSupervisor(); err != nil {
		return fmt.Errorf("could not prepare Chromium process supervision")
	}
	temp := os.TempDir()
	if len(temp) > 68 {
		temp = "/tmp"
	}
	profile, err := os.MkdirTemp(temp, "sicli-penpot-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(profile)
	browser, err := startBrowser(launch.Browser, profile)
	if err != nil {
		return err
	}
	defer browser.stop()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		select {
		case <-browser.done:
			cancel()
			cancelStartup()
		case <-ctx.Done():
		}
	}()
	transport := &http.Transport{}
	defer transport.CloseIdleConnections()
	local := &http.Client{Transport: transport, CheckRedirect: rejectRedirect}
	endpoint, err := waitDevTools(startup, profile, local)
	if err != nil {
		return err
	}
	cdp, err := openDevTools(startup, endpoint, launch.BaseURL, launch.AccessToken, local)
	if err != nil {
		return err
	}
	defer cdp.conn.CloseNow()
	if err := cdp.navigate(startup, launch.Target.WorkspaceURL); err != nil {
		return err
	}
	cdpDone := make(chan error, 1)
	go func() {
		cdpDone <- cdp.serve(ctx)
		cancelStartup()
	}()
	reported, err := waitWorkspace(startup, launch)
	if err != nil {
		return err
	}
	if startup.Err() != nil {
		return fmt.Errorf("Penpot canvas closed during startup")
	}

	if reported.PageID != "" {
		launch.Target.PageID = reported.PageID
	}
	control, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(profile, "control"), Net: "unix"})
	if err != nil {
		return err
	}
	defer control.Close()
	started := time.Now().UTC()
	state := bridgeState{
		bridgeReport: bridgeReport{State: "running", PID: os.Getpid(), workspace: launch.Target, StartedAt: &started},
		BrowserPID:   browser.pid,
		Control:      control.Addr().String(),
	}
	if err := saveBridgeState(launch.Dir, state); err != nil {
		return err
	}

	stop := make(chan net.Conn, 1)
	go serveBridgeControl(ctx, control, stop)
	ready(nil)
	var requester net.Conn
	select {
	case <-ctx.Done():
	case <-cdpDone:
	case requester = <-stop:
	}
	cancel()
	_ = control.Close()
	browser.stop()
	_ = os.RemoveAll(profile)
	_ = os.Remove(filepath.Join(launch.Dir, "state.json"))
	if requester != nil {
		_, _ = requester.Write([]byte{'y'})
		_ = requester.Close()
	}
	return nil
}

func serveBridgeControl(ctx context.Context, listener *net.UnixListener, stop chan<- net.Conn) {
	for {
		conn, err := listener.AcceptUnix()
		if err != nil {
			return
		}
		_ = conn.SetDeadline(time.Now().Add(time.Second))
		var request [1]byte
		_, err = io.ReadFull(conn, request[:])
		if err == nil {
			switch request[0] {
			case bridgePing:
				_, _ = conn.Write([]byte{'y'})
			case bridgeExit:
				_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
				select {
				case stop <- conn:
					return
				case <-ctx.Done():
				}
			}
		}
		_ = conn.Close()
	}
}
