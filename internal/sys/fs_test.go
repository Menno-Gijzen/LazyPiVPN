package sys

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

func TestFS_RootPrefix(t *testing.T) {
	dir := t.TempDir()
	f := FS{Root: dir}
	if err := f.WriteFile("/etc/x", []byte("hi"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "etc/x")); err != nil {
		t.Fatal(err)
	}
	b, err := f.ReadFile("/etc/x")
	if err != nil || string(b) != "hi" {
		t.Fatalf("got %q %v", b, err)
	}
	if err := f.Remove("/etc/x"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Stat("/etc/x"); err == nil {
		t.Fatal("expected not exist")
	}
}

// A failing directory fsync after the rename is best effort: the write landed
// and must not be reported as failed.
func TestFS_WriteFile_DirSyncBestEffort(t *testing.T) {
	old := syncDir
	defer func() { syncDir = old }()
	called := false
	syncDir = func(string) error { called = true; return syscall.EINVAL }
	f := FS{Root: t.TempDir()}
	if err := f.WriteFile("/etc/x", []byte("new"), 0o600); err != nil {
		t.Fatalf("landed write reported as failed: %v", err)
	}
	if b, _ := f.ReadFile("/etc/x"); string(b) != "new" || !called {
		t.Fatalf("got %q, dir sync called %v", b, called)
	}
}

// ExecRunner children get their own process group (terminal signals go to
// the foreground group only).
func TestExecRunner_OwnProcessGroup(t *testing.T) {
	out, err := ExecRunner{}.Run(context.Background(), "sh", "-c", `ps -o pgid= -p $$`)
	if err != nil {
		t.Skipf("ps unavailable: %v", err)
	}
	child, err := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil {
		t.Fatalf("pgid %q: %v", out, err)
	}
	if child == syscall.Getpgrp() {
		t.Fatalf("child runs in our process group %d", child)
	}
}
