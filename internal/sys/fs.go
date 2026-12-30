// Package sys holds seams over the filesystem and command execution.
package sys

import (
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// Owner returns the numeric owner and group of a file; ok is false when the
// platform does not expose them.
func Owner(info fs.FileInfo) (uid, gid int, ok bool) {
	st, isStat := info.Sys().(*syscall.Stat_t)
	if !isStat || st == nil {
		return 0, 0, false
	}
	return int(st.Uid), int(st.Gid), true
}

// FS resolves absolute paths under Root (empty Root = the real filesystem).
type FS struct{ Root string }

func (f FS) path(p string) string { return f.Root + p }

func (f FS) ReadFile(p string) ([]byte, error)       { return os.ReadFile(f.path(p)) }
func (f FS) Remove(p string) error                   { return os.Remove(f.path(p)) }
func (f FS) Stat(p string) (fs.FileInfo, error)      { return os.Stat(f.path(p)) }
func (f FS) ReadDir(p string) ([]fs.DirEntry, error) { return os.ReadDir(f.path(p)) }

// MkdirAll creates p (and parents) with perm; existing directories are kept as they are.
func (f FS) MkdirAll(p string, perm fs.FileMode) error { return os.MkdirAll(f.path(p), perm) }

// WriteFile writes atomically (temp file + rename), creating parent dirs.
func (f FS) WriteFile(p string, b []byte, perm fs.FileMode) error {
	full := f.path(p)
	dir := filepath.Dir(full)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".lazypivpn-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	cleanup := func() { os.Remove(name) }
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return err
	}
	if err := os.Rename(name, full); err != nil {
		cleanup()
		return err
	}
	// Make the rename durable (power cut on an SD card). Best effort: the
	// file has landed, so a failing directory sync (EINVAL/ENOTSUP on some
	// filesystems) must not be reported as a failed write, which could make
	// a caller roll back a change that is already in place.
	_ = syncDir(dir)
	return nil
}

// syncDir fsyncs a directory (a variable so tests can make it fail).
var syncDir = func(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
