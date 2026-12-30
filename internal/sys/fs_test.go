package sys

import (
	"os"
	"path/filepath"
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
