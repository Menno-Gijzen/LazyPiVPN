// Package config loads lazypivpn settings from a .env file and the environment.
package config

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"syscall"

	"github.com/joho/godotenv"
)

// Config holds all settings. Empty path fields mean "auto-detect later".
type Config struct {
	SSHTarget, Backend, Chain, BackupDir, ChangeLog, SetupVars, ServerConf string
	CCDDir, PKIDir, StatusFile, OvpnDir, Unit                              string
}

// Package vars so tests can override host-dependent behaviour.
var (
	systemEnvFile = "/etc/lazypivpn/.env"
	localEnvFile  = ".env" // never read when running as root
	geteuid       = os.Geteuid
	// fileOwner returns the owner uid and mode of path.
	fileOwner = func(path string) (uint32, fs.FileMode, error) {
		fi, err := os.Stat(path)
		if err != nil {
			return 0, 0, err
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok {
			return 0, 0, fmt.Errorf("cannot determine owner of %s", path)
		}
		return st.Uid, fi.Mode().Perm(), nil
	}
)

var (
	unitRe  = regexp.MustCompile(`^[A-Za-z0-9@._-]+$`)
	sshRe   = regexp.MustCompile(`^[A-Za-z0-9._-]+@[A-Za-z0-9.:_-]+$`)
	chainRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,24}$`)
)

// checkTrusted (root only) requires uid 0 ownership and no group/world write.
func checkTrusted(path string) error {
	uid, mode, err := fileOwner(path)
	if err != nil {
		return fmt.Errorf("stat %s: %w", path, err)
	}
	if uid != 0 {
		return fmt.Errorf("%s must be owned by root (uid 0), found uid %d", path, uid)
	}
	if mode&0o022 != 0 {
		return fmt.Errorf("%s must not be group- or world-writable (mode %o)", path, mode)
	}
	return nil
}

// Load reads envFile (an error if it is set but unreadable), or, when empty,
// /etc/lazypivpn/.env then ./.env if present. Real environment variables win.
func Load(envFile string) (Config, error) {
	vals := map[string]string{}
	root := geteuid() == 0
	merge := func(path string, must bool) error {
		if _, err := os.Stat(path); err != nil && !must && os.IsNotExist(err) {
			return nil
		}
		if root {
			if err := checkTrusted(path); err != nil {
				return err
			}
		}
		m, err := godotenv.Read(path)
		if err != nil {
			return fmt.Errorf("read %s: %w", path, err)
		}
		for k, v := range m {
			vals[k] = v
		}
		return nil
	}
	if envFile != "" {
		if err := merge(envFile, true); err != nil {
			return Config{}, err
		}
	} else {
		files := []string{systemEnvFile, localEnvFile}
		if root {
			files = files[:1]
		}
		for _, p := range files {
			if err := merge(p, false); err != nil {
				return Config{}, err
			}
		}
	}
	get := func(key, def string) string {
		if v, ok := os.LookupEnv(key); ok && v != "" {
			return v
		}
		if v := vals[key]; v != "" {
			return v
		}
		return def
	}
	c := Config{
		SSHTarget:  get("LAZYPIVPN_SSH_TARGET", ""),
		Backend:    get("LAZYPIVPN_BACKEND", "auto"),
		Chain:      get("LAZYPIVPN_CHAIN", "LAZYPIVPN"),
		BackupDir:  get("LAZYPIVPN_BACKUP_DIR", "/var/backups/lazypivpn"),
		ChangeLog:  get("LAZYPIVPN_CHANGE_LOG", "/var/log/lazypivpn.log"),
		SetupVars:  get("LAZYPIVPN_SETUPVARS", "/etc/pivpn/openvpn/setupVars.conf"),
		ServerConf: get("LAZYPIVPN_SERVER_CONF", "/etc/openvpn/server.conf"),
		CCDDir:     get("LAZYPIVPN_CCD_DIR", ""),
		PKIDir:     get("LAZYPIVPN_PKI_DIR", ""),
		StatusFile: get("LAZYPIVPN_STATUS_FILE", ""),
		OvpnDir:    get("LAZYPIVPN_OVPN_DIR", ""),
		Unit:       get("LAZYPIVPN_UNIT", "openvpn@server"),
	}
	return c, c.validate()
}

func (c *Config) validate() error {
	paths := []struct {
		name string
		p    *string
	}{
		{"LAZYPIVPN_SETUPVARS", &c.SetupVars}, {"LAZYPIVPN_SERVER_CONF", &c.ServerConf},
		{"LAZYPIVPN_CCD_DIR", &c.CCDDir}, {"LAZYPIVPN_PKI_DIR", &c.PKIDir},
		{"LAZYPIVPN_STATUS_FILE", &c.StatusFile}, {"LAZYPIVPN_OVPN_DIR", &c.OvpnDir},
		{"LAZYPIVPN_BACKUP_DIR", &c.BackupDir}, {"LAZYPIVPN_CHANGE_LOG", &c.ChangeLog},
	}
	for _, f := range paths {
		if *f.p == "" {
			continue
		}
		if !filepath.IsAbs(*f.p) {
			return fmt.Errorf("%s must be an absolute path, got %q", f.name, *f.p)
		}
		*f.p = filepath.Clean(*f.p)
	}
	if !unitRe.MatchString(c.Unit) {
		return fmt.Errorf("LAZYPIVPN_UNIT %q is invalid", c.Unit)
	}
	if c.SSHTarget != "" && !sshRe.MatchString(c.SSHTarget) {
		return fmt.Errorf("LAZYPIVPN_SSH_TARGET %q must look like user@host", c.SSHTarget)
	}
	if !chainRe.MatchString(c.Chain) {
		return fmt.Errorf("LAZYPIVPN_CHAIN %q must match [A-Za-z0-9_-]{1,24}", c.Chain)
	}
	return nil
}
