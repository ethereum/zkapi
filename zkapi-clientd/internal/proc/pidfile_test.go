package proc

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestWriteAndReap(t *testing.T) {
	sleep, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("sleep not available")
	}
	cmd := exec.Command(sleep, "30")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "child.pid")
	if err := Write(path, cmd.Process.Pid, sleep); err != nil {
		t.Fatal(err)
	}
	if err := Reap(path, sleep); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err == nil {
		t.Fatal("reaped child exited successfully, want signal")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("pidfile survived: %v", err)
	}
}

func TestReapDoesNotKillUnrelatedProcess(t *testing.T) {
	path := filepath.Join(t.TempDir(), "child.pid")
	if err := Write(path, os.Getpid(), "/bin/false"); err != nil {
		t.Fatal(err)
	}
	if err := Reap(path, "/bin/false"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("pidfile survived: %v", err)
	}
}
