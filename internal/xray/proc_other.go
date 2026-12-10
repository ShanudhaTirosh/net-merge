//go:build !linux && !windows

package xray

import (
	"os/exec"
	"syscall"
)

// setupProc puts the child in its own process group. macOS has no parent-death signal; Manager.StopAll
// and `net-merge cleanup` reap children instead.
func setupProc(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

func afterStart(cmd *exec.Cmd) {}
