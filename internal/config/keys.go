package config

import (
	"fmt"
	"os"
	"path/filepath"
)

// Key describes one setting.
type Key struct {
	Name, Default string
	// ReadOnlyReason is non-empty for keys the settings screen must not edit.
	ReadOnlyReason string
}

// Keys lists every setting in display order. (LAZYPIVPN_DEPLOY_TARGET is
// dev-only and not a setting of the program.)
var Keys = []Key{
	{Name: "LAZYPIVPN_SSH_TARGET"},
	{Name: "LAZYPIVPN_BACKEND", Default: "auto"},
	{Name: "LAZYPIVPN_CHAIN", Default: "LAZYPIVPN",
		ReadOnlyReason: "changing it would orphan the live firewall chains; edit the file by hand and migrate"},
	{Name: "LAZYPIVPN_BACKUP_DIR", Default: "/var/backups/lazypivpn"},
	{Name: "LAZYPIVPN_CHANGE_LOG", Default: "/var/log/lazypivpn.log"},
	{Name: "LAZYPIVPN_SETUPVARS", Default: "/etc/pivpn/openvpn/setupVars.conf"},
	{Name: "LAZYPIVPN_SERVER_CONF", Default: "/etc/openvpn/server.conf"},
	{Name: "LAZYPIVPN_CCD_DIR"},
	{Name: "LAZYPIVPN_PKI_DIR"},
	{Name: "LAZYPIVPN_STATUS_FILE"},
	{Name: "LAZYPIVPN_OVPN_DIR"},
	{Name: "LAZYPIVPN_UNIT", Default: "openvpn@server"},
}

func lookupKey(name string) (Key, bool) {
	for _, k := range Keys {
		if k.Name == name {
			return k, true
		}
	}
	return Key{}, false
}

// Info says which env file was read and what it contained.
type Info struct {
	File     string            // the env file read last ("" = none)
	FileVals map[string]string // merged contents of the files read
}

// Source is "environment" (a real env var overrides the file), "file" or "default".
func (i Info) Source(key string) string {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		return "environment"
	}
	if i.FileVals[key] != "" {
		return "file"
	}
	return "default"
}

// Value returns the effective value of a setting by key name.
func (c Config) Value(key string) string {
	switch key {
	case "LAZYPIVPN_SSH_TARGET":
		return c.SSHTarget
	case "LAZYPIVPN_BACKEND":
		return c.Backend
	case "LAZYPIVPN_CHAIN":
		return c.Chain
	case "LAZYPIVPN_BACKUP_DIR":
		return c.BackupDir
	case "LAZYPIVPN_CHANGE_LOG":
		return c.ChangeLog
	case "LAZYPIVPN_SETUPVARS":
		return c.SetupVars
	case "LAZYPIVPN_SERVER_CONF":
		return c.ServerConf
	case "LAZYPIVPN_CCD_DIR":
		return c.CCDDir
	case "LAZYPIVPN_PKI_DIR":
		return c.PKIDir
	case "LAZYPIVPN_STATUS_FILE":
		return c.StatusFile
	case "LAZYPIVPN_OVPN_DIR":
		return c.OvpnDir
	case "LAZYPIVPN_UNIT":
		return c.Unit
	}
	return ""
}

// ValidateValue applies the rules Load applies to one setting. An empty value
// means "default/auto" and is always accepted.
func ValidateValue(key, v string) error {
	if _, ok := lookupKey(key); !ok {
		return fmt.Errorf("unknown setting %s", key)
	}
	if v == "" {
		return nil
	}
	switch key {
	case "LAZYPIVPN_BACKEND":
		switch v {
		case "auto", "pivpn", "openvpn":
		default:
			return fmt.Errorf("%s %q must be auto, pivpn or openvpn", key, v)
		}
	case "LAZYPIVPN_UNIT":
		if !unitRe.MatchString(v) {
			return fmt.Errorf("%s %q is invalid", key, v)
		}
	case "LAZYPIVPN_SSH_TARGET":
		if !sshRe.MatchString(v) {
			return fmt.Errorf("%s %q must look like user@host", key, v)
		}
	case "LAZYPIVPN_CHAIN":
		if !chainRe.MatchString(v) {
			return fmt.Errorf("%s %q must match [A-Za-z0-9_-]{1,24}", key, v)
		}
	default: // the rest are paths
		if !filepath.IsAbs(v) {
			return fmt.Errorf("%s must be an absolute path, got %q", key, v)
		}
	}
	return nil
}
