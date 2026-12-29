//go:build !windows

package mcpoauth

import (
	"os"

	"golang.org/x/sys/unix"
)

func lock(file *os.File) error { return unix.Flock(int(file.Fd()), unix.LOCK_EX) }
