package main

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/Menno-Gijzen/LazyPiVPN/internal/config"
)

// demoStart is the moment the demo data describes, just after the last update
// of its OpenVPN status file.
var demoStart = time.Date(2026, 12, 30, 19, 25, 40, 0, time.UTC)

const demoEnv = "LAZYPIVPN_SSH_TARGET=pi@example.com\n"

// demoClock runs at normal speed from demoStart, so connection times and
// certificate expiry in the demo look the same whenever it is started.
func demoClock() func() time.Time {
	started := time.Now()
	return func() time.Time { return demoStart.Add(time.Since(started)).Local() }
}

// demoConfig gives the demo its own settings: an env file in dir, and no
// LAZYPIVPN_* variables or config files of the machine it runs on.
func demoConfig(dir string) (string, error) {
	for _, k := range config.Keys {
		if err := os.Unsetenv(k.Name); err != nil {
			return "", err
		}
	}
	p := filepath.Join(dir, "lazypivpn.env")
	return p, os.WriteFile(p, []byte(demoEnv), 0o600)
}

// copyTree copies the regular files of src into the directory dst.
func copyTree(src fs.FS, dst string) error {
	return fs.WalkDir(src, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		to := filepath.Join(dst, filepath.FromSlash(p))
		if d.IsDir() {
			return os.MkdirAll(to, 0o755)
		}
		if !d.Type().IsRegular() {
			return nil
		}
		data, err := fs.ReadFile(src, p)
		if err != nil {
			return err
		}
		return os.WriteFile(to, data, 0o644)
	})
}

// checkFlags refuses combinations that would silently ignore one of the flags.
func checkFlags(demo bool, fixture, envFile string) error {
	if demo && (fixture != "" || envFile != "") {
		return fmt.Errorf("--demo cannot be combined with --fixture or --env")
	}
	return nil
}
