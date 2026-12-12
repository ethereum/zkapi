package proc

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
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

func waitArgs(t *testing.T, pid int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if args, ok := processArgs(pid); ok && len(args) > 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("child command line did not appear")
}

func TestReapMatching(t *testing.T) {
	sleep, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("sleep not available")
	}
	cmd := exec.Command(sleep, "41")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	waitArgs(t, cmd.Process.Pid)
	if err := ReapMatching(sleep, "41"); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err == nil {
		t.Fatal("matching child was not terminated")
	}
}

func TestReapMatchingLeavesOtherArgs(t *testing.T) {
	sleep, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("sleep not available")
	}
	cmd := exec.Command(sleep, "42")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	waitArgs(t, cmd.Process.Pid)
	if err := ReapMatching(sleep, "43"); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := identity(cmd.Process.Pid); !ok {
		t.Fatal("non-matching child was terminated")
	}
	_ = cmd.Process.Kill()
	_, _ = cmd.Process.Wait()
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
