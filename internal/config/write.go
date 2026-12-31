package config

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"regexp"
	"strings"

	"github.com/Menno-Gijzen/LazyPiVPN/internal/sys"
)

// Update sets one key of the env file. An empty value is written as "KEY=".
type Update struct{ Key, Value string }

// safeValue: values are written unquoted, so only characters that no shell or
// dotenv parser treats specially are allowed (no space, quote, $, `, =, #, \).
var safeValue = regexp.MustCompile(`^[A-Za-z0-9@._:,+/-]*$`)

// DefaultEnvPath is where a new env file goes when none was loaded: the
// system file as root, ./.env otherwise.
func DefaultEnvPath() string {
	if geteuid() == 0 {
		return systemEnvFile
	}
	return localEnvFile
}

// RenderEnv returns old with the updates applied: the KEY= line is replaced in
// place, new keys are appended; comments, blank lines, order and unknown keys stay.
func RenderEnv(old []byte, updates []Update) ([]byte, error) {
	for _, u := range updates {
		k, ok := lookupKey(u.Key)
		if !ok {
			return nil, fmt.Errorf("unknown setting %s", u.Key)
		}
		if k.ReadOnlyReason != "" {
			return nil, fmt.Errorf("%s is read-only: %s", u.Key, k.ReadOnlyReason)
		}
		if v, set := os.LookupEnv(u.Key); set && v != "" {
			return nil, fmt.Errorf("%s is read-only: set by the environment; a file change would have no effect", u.Key)
		}
		if !safeValue.MatchString(u.Value) {
			return nil, fmt.Errorf("%s: value %q has characters that cannot be written safely (allowed: letters, digits and @ . _ : , + / -)", u.Key, u.Value)
		}
	}
	var lines []string
	if len(old) > 0 {
		lines = strings.Split(strings.TrimSuffix(string(old), "\n"), "\n")
	}
	for _, u := range updates {
		re := regexp.MustCompile(`^\s*(?:export\s+)?` + regexp.QuoteMeta(u.Key) + `\s*=`)
		found := false
		for i, l := range lines {
			if re.MatchString(l) {
				lines[i], found = u.Key+"="+u.Value, true
			}
		}
		if !found {
			lines = append(lines, u.Key+"="+u.Value)
		}
	}
	if len(lines) == 0 {
		return nil, nil
	}
	return []byte(strings.Join(lines, "\n") + "\n"), nil
}

// ErrEnvChanged means the env file differs from the content a preview was built from.
var ErrEnvChanged = errors.New("env file changed since the preview — review again")

// restoreFile puts the previous content back (a var so tests can make it fail).
var restoreFile = func(fsys sys.FS, p string, old []byte, mode fs.FileMode, existed bool) error {
	if !existed {
		return fsys.Remove(p)
	}
	return fsys.WriteFile(p, old, mode)
}

// WriteEnv applies updates to the env file at p (a path under fsys.Root):
// atomic write, mode 0600, directory 0700 when it has to be created. The
// result is loaded again exactly as at startup (including the root ownership
// check); if that fails the previous content and mode are restored. It
// returns the reloaded configuration.
func WriteEnv(fsys sys.FS, p string, updates []Update) (Config, Info, error) {
	return writeEnvImpl(fsys, p, updates, nil, false)
}

// WriteEnvChecked is WriteEnv, but fails with ErrEnvChanged (writing nothing)
// when the current file content is not expected.
func WriteEnvChecked(fsys sys.FS, p string, updates []Update, expected []byte) (Config, Info, error) {
	return writeEnvImpl(fsys, p, updates, expected, true)
}

func writeEnvImpl(fsys sys.FS, p string, updates []Update, expected []byte, check bool) (Config, Info, error) {
	old, err := fsys.ReadFile(p)
	existed := err == nil
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return Config{}, Info{}, err
	}
	if check && !bytes.Equal(old, expected) {
		return Config{}, Info{}, ErrEnvChanged
	}
	oldMode := fs.FileMode(0o600)
	if fi, err := fsys.Stat(p); err == nil {
		oldMode = fi.Mode().Perm()
	}
	nw, err := RenderEnv(old, updates)
	if err != nil {
		return Config{}, Info{}, err
	}
	if err := fsys.MkdirAll(path.Dir(p), 0o700); err != nil {
		return Config{}, Info{}, err
	}
	if err := fsys.WriteFile(p, nw, 0o600); err != nil {
		return Config{}, Info{}, err
	}
	c, info, err := LoadInfo(fsys.Root + p)
	if err != nil {
		if rerr := restoreFile(fsys, p, old, oldMode, existed); rerr != nil {
			return Config{}, Info{}, fmt.Errorf("the new settings do not load (%v) and restoring %s failed: %w; the env file may be in a bad state, fix it by hand", err, p, rerr)
		}
		return Config{}, Info{}, fmt.Errorf("the new settings do not load (nothing was changed): %w", err)
	}
	return c, info, nil
}
