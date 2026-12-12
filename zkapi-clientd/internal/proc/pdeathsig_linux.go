package proc

import (
	"os/exec"
	"syscall"
)

// SetParentDeathSignal makes the kernel terminate the child when its parent
// dies, including SIGKILL or a panic where no user-space cleanup can run.
func SetParentDeathSignal(cmd *exec.Cmd) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Pdeathsig = syscall.SIGTERM
}
