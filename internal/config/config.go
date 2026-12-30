// Package config loads lazypivpn settings from a .env file and the environment.
package config

import (
	"fmt"
	"os"

	"github.com/joho/godotenv"
)

// Config holds all settings. Empty path fields mean "auto-detect later".
type Config struct {
	SSHTarget, Backend, Chain, BackupDir, ChangeLog, SetupVars, ServerConf string
	CCDDir, PKIDir, StatusFile, OvpnDir, Unit                              string
}

var implicitFiles = []string{"/etc/lazypivpn/.env", ".env"}

// Load reads envFile (an error if it is set but unreadable), or, when empty,
// /etc/lazypivpn/.env then ./.env if present. Real environment variables win.
func Load(envFile string) (Config, error) {
	vals := map[string]string{}
	merge := func(path string, must bool) error {
		m, err := godotenv.Read(path)
		if err != nil {
			if !must && os.IsNotExist(err) {
				return nil
			}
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
		for _, p := range implicitFiles {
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
	return Config{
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
	}, nil
}
