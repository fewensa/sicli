//go:build linux || darwin

package penpotrt

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/fewensa/sicli/internal/authflow"
)

type browserReady struct {
	PID     int
	Profile string
	Error   string
}

type browserSupervisor struct {
	browserReady
	lifetime *os.File
	done     chan struct{}
}

func startBrowserSupervisor(ctx context.Context, lock *os.File, dir, binary string) (*browserSupervisor, error) {
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	lifeRead, lifeWrite, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer lifeRead.Close()
	replyRead, replyWrite, err := os.Pipe()
	if err != nil {
		lifeWrite.Close()
		return nil, err
	}
	defer replyRead.Close()
	defer replyWrite.Close()

	cmd := exec.Command(self, bridgeBrowserCommand, dir, binary)
	cmd.Stdin, cmd.Stdout = lifeRead, replyWrite
	// Both processes hold the same lock until the browser and its profile
	// have been cleaned up, including when the daemon dies first.
	cmd.ExtraFiles = []*os.File{lock}
	if err := cmd.Start(); err != nil {
		lifeWrite.Close()
		return nil, fmt.Errorf("could not start Chromium supervisor")
	}
	_ = lifeRead.Close()
	_ = replyWrite.Close()

	supervisor := &browserSupervisor{lifetime: lifeWrite, done: make(chan struct{})}
	go func() {
		_ = cmd.Wait()
		close(supervisor.done)
	}()
	reply := make(chan browserReady, 1)
	go func() {
		var result browserReady
		if err := json.NewDecoder(io.LimitReader(replyRead, 8192)).Decode(&result); err != nil {
			result.Error = "Chromium supervisor exited during startup"
		}
		reply <- result
	}()
	select {
	case <-ctx.Done():
		supervisor.stop()
		return nil, fmt.Errorf("Chromium supervisor did not start before the wait ended")
	case result := <-reply:
		if result.Error != "" {
			supervisor.stop()
			return nil, errors.New(result.Error)
		}
		supervisor.browserReady = result
		return supervisor, nil
	}
}

func (s *browserSupervisor) stop() {
	_ = s.lifetime.Close()
	<-s.done
}

func runBrowserSupervisor(ctx context.Context, dir, binary string, in io.Reader, out io.Writer) error {
	lock := os.NewFile(3, "bridge daemon lock")
	if lock == nil {
		return fmt.Errorf("missing Penpot bridge daemon lock")
	}
	defer lock.Close()
	if _, err := lock.Stat(); err != nil {
		return fmt.Errorf("invalid Penpot bridge daemon lock")
	}
	syscall.CloseOnExec(int(lock.Fd()))
	ctx, cancel := signal.NotifyContext(ctx, syscall.SIGTERM)
	defer cancel()
	if err := prepareBrowserSupervisor(); err != nil {
		return fmt.Errorf("could not prepare Chromium process supervision")
	}

	temp := os.TempDir()
	if len(temp) > 68 {
		temp = "/tmp"
	}
	profile, err := os.MkdirTemp(temp, "sicli-penpot-")
	if err != nil {
		return fmt.Errorf("could not create a temporary Chromium profile")
	}
	defer os.RemoveAll(profile)
	defer os.Remove(filepath.Join(dir, "state.json"))

	browser, err := startBrowser(binary, profile)
	if err != nil {
		return err
	}
	defer browser.stop()
	if err := json.NewEncoder(out).Encode(browserReady{PID: browser.pid, Profile: profile}); err != nil {
		return fmt.Errorf("could not report Chromium startup")
	}
	daemonExited := make(chan struct{})
	go func() {
		_, _ = io.Copy(io.Discard, in)
		close(daemonExited)
	}()
	select {
	case <-ctx.Done():
	case <-daemonExited:
	case <-browser.done:
	}
	return nil
}

func runBridgeBrowserCommand(ctx context.Context, dir, binary string, streams authflow.IO) {
	if err := runBrowserSupervisor(ctx, dir, binary, streams.Stdin, streams.Stdout); err != nil {
		_ = json.NewEncoder(streams.Stdout).Encode(browserReady{Error: err.Error()})
	}
}
