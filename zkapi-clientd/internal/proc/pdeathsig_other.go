//go:build !linux

package proc

import "os/exec"

func SetParentDeathSignal(cmd *exec.Cmd) {}
