// Package proc provides small, Linux-aware helpers for supervising child
// processes: parent-death signals and identity-checked pidfiles.
package proc

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type record struct {
	PID        int    `json:"pid"`
	Host       string `json:"host"`
	Exe        string `json:"exe"`
	StartTicks uint64 `json:"start_ticks"`
}

func identity(pid int) (exe string, startTicks uint64, ok bool) {
	if runtime.GOOS != "linux" || pid <= 0 {
		return "", 0, false
	}
	exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil {
		return "", 0, false
	}
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return "", 0, false
	}
	end := strings.LastIndex(string(raw), ")")
	if end < 0 {
		return "", 0, false
	}
	fields := strings.Fields(string(raw)[end+1:])
	if len(fields) <= 19 {
		return "", 0, false
	}
	ticks, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil {
		return "", 0, false
	}
	return exe, ticks, true
}

func Write(path string, pid int, exe string) error {
	if path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	host, _ := os.Hostname()
	_, ticks, _ := identity(pid)
	data, err := json.Marshal(record{PID: pid, Host: host, Exe: exe, StartTicks: ticks})
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".pid-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

func Remove(path string) {
	if path != "" {
		_ = os.Remove(path)
	}
}

func processArgs(pid int) ([]string, bool) {
	if runtime.GOOS != "linux" || pid <= 0 {
		return nil, false
	}
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil {
		return nil, false
	}
	parts := bytes.Split(raw, []byte{0})
	args := make([]string, 0, len(parts))
	for _, part := range parts {
		if len(part) > 0 {
			args = append(args, string(part))
		}
	}
	return args, true
}

func sameUser(pid int) bool {
	info, err := os.Stat(fmt.Sprintf("/proc/%d", pid))
	if err != nil {
		return false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && int(stat.Uid) == os.Getuid()
}

func hasAllArgs(args, required []string) bool {
	for _, want := range required {
		found := false
		for _, arg := range args {
			if arg == want {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// ReapMatching terminates orphaned children from versions that predate
// pidfiles. It only signals processes owned by this user whose executable and
// full command line match, so an unrelated process is never touched.
func ReapMatching(expectedExe string, requiredArgs ...string) error {
	if runtime.GOOS != "linux" || len(requiredArgs) == 0 {
		return nil
	}
	wantExe := expectedExe
	if resolved, err := filepath.EvalSymlinks(wantExe); err == nil {
		wantExe = resolved
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	var victims []int
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid == os.Getpid() || !sameUser(pid) {
			continue
		}
		exe, _, ok := identity(pid)
		if !ok || exe != wantExe {
			continue
		}
		args, ok := processArgs(pid)
		if !ok || !hasAllArgs(args, requiredArgs) {
			continue
		}
		victims = append(victims, pid)
	}
	for _, pid := range victims {
		_ = syscall.Kill(pid, syscall.SIGTERM)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		alive := false
		for _, pid := range victims {
			if _, _, ok := identity(pid); ok {
				alive = true
				break
			}
		}
		if !alive {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	for _, pid := range victims {
		if _, _, ok := identity(pid); ok {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	}
	return nil
}

// Reap terminates a previously managed child that outlived its parent. It
// never signals a process whose executable and start time do not match the
// record, and never signals another host's process.
func Reap(path, expectedExe string) error {
	if path == "" {
		return nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var rec record
	if json.Unmarshal(raw, &rec) != nil || rec.PID <= 0 || rec.PID == os.Getpid() {
		Remove(path)
		return nil
	}
	host, _ := os.Hostname()
	if rec.Host != "" && rec.Host != host {
		return nil
	}
	exe, ticks, ok := identity(rec.PID)
	if !ok {
		Remove(path)
		return nil
	}
	if rec.StartTicks != 0 && ticks != rec.StartTicks {
		Remove(path)
		return nil
	}
	if expectedExe != "" {
		want := expectedExe
		if resolved, err := filepath.EvalSymlinks(want); err == nil {
			want = resolved
		}
		if exe != want {
			Remove(path)
			return nil
		}
	}
	_ = syscall.Kill(rec.PID, syscall.SIGTERM)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, _, alive := identity(rec.PID); !alive {
			Remove(path)
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	_ = syscall.Kill(rec.PID, syscall.SIGKILL)
	Remove(path)
	return nil
}
