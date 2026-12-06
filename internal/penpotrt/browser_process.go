//go:build linux || darwin

package penpotrt

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"sync"
	"syscall"
	"time"
)

type browserProcess struct {
	pid  int
	done chan struct{}
	once sync.Once
}

func startBrowser(binary, profile string) (*browserProcess, error) {
	cmd := exec.Command(binary, browserArgs(binary, profile)...)
	cmd.Env = browserEnv(os.Environ(), runtime.GOOS, linuxbrewLib)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("could not launch Chromium")
	}
	process := &browserProcess{pid: cmd.Process.Pid, done: make(chan struct{})}
	go func() {
		_ = cmd.Wait()
		close(process.done)
	}()
	return process, nil
}

func (p *browserProcess) stop() {
	p.once.Do(func() {
		_ = syscall.Kill(-p.pid, syscall.SIGTERM)
		if !p.waitGroup(time.Second) {
			_ = syscall.Kill(-p.pid, syscall.SIGKILL)
			p.waitGroup(2 * time.Second)
		}
	})
}

func (p *browserProcess) waitGroup(timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for {
		select {
		case <-p.done:
			for {
				pid, _ := syscall.Wait4(-p.pid, nil, syscall.WNOHANG, nil)
				if pid <= 0 {
					break
				}
			}
			if syscall.Kill(-p.pid, 0) == syscall.ESRCH {
				return true
			}
		default:
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(25 * time.Millisecond)
	}
}
