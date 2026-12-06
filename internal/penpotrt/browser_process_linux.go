package penpotrt

import "golang.org/x/sys/unix"

// Adopt renderer descendants when Chromium exits so the daemon can reap them
// even when the container's PID 1 does not.
func prepareBrowserSupervisor() error {
	return unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0)
}
