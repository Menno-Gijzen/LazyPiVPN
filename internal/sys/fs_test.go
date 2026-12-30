package sys

import (
	"os"
	"path/filepath"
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
