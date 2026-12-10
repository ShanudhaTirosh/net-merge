//go:build linux

package xray

import (
	"os/exec"
	"syscall"
)

// setupProc makes the kernel kill the child if net-merge dies without cleaning up, so a crash cannot
// leave Xray processes (and their credentials) running.
func setupProc(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL, Setpgid: true}
}

func afterStart(cmd *exec.Cmd) {}
