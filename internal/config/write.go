package config

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"strings"

	"lazypivpn/internal/sys"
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
		if _, ok := lookupKey(u.Key); !ok {
			return nil, fmt.Errorf("unknown setting %s", u.Key)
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

// WriteEnv applies updates to the env file at p (a path under fsys.Root):
// atomic write, mode 0600, directory 0700 when it has to be created. The
// result is loaded again exactly as at startup (including the root ownership
// check); if that fails the previous content is restored. It returns the
// reloaded configuration.
func WriteEnv(fsys sys.FS, p string, updates []Update) (Config, Info, error) {
	old, err := fsys.ReadFile(p)
	existed := err == nil
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return Config{}, Info{}, err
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
		if existed {
			_ = fsys.WriteFile(p, old, 0o600)
		} else {
			_ = fsys.Remove(p)
		}
		return Config{}, Info{}, fmt.Errorf("the new settings do not load (nothing was changed): %w", err)
	}
	return c, info, nil
}
