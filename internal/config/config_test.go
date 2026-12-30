package config

import (
	"os"
	"path/filepath"
	"testing"
)

func clearEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{
		"LAZYPIVPN_SSH_TARGET", "LAZYPIVPN_BACKEND", "LAZYPIVPN_CHAIN", "LAZYPIVPN_BACKUP_DIR",
		"LAZYPIVPN_CHANGE_LOG", "LAZYPIVPN_SETUPVARS", "LAZYPIVPN_SERVER_CONF", "LAZYPIVPN_CCD_DIR",
		"LAZYPIVPN_PKI_DIR", "LAZYPIVPN_STATUS_FILE", "LAZYPIVPN_OVPN_DIR", "LAZYPIVPN_UNIT",
	} {
		t.Setenv(k, "")
		os.Unsetenv(k)
	}
}

func TestLoad_Defaults(t *testing.T) {
	clearEnv(t)
	t.Chdir(t.TempDir())
	c, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	want := Config{
		Backend:    "auto",
		Chain:      "LAZYPIVPN",
		BackupDir:  "/var/backups/lazypivpn",
		ChangeLog:  "/var/log/lazypivpn.log",
		SetupVars:  "/etc/pivpn/openvpn/setupVars.conf",
		ServerConf: "/etc/openvpn/server.conf",
		Unit:       "openvpn@server",
	}
	if c != want {
		t.Fatalf("got %+v want %+v", c, want)
	}
}

func TestLoad_FileThenEnvWins(t *testing.T) {
	clearEnv(t)
	f := filepath.Join(t.TempDir(), ".env")
	os.WriteFile(f, []byte("LAZYPIVPN_CHAIN=FROMFILE\nLAZYPIVPN_SSH_TARGET=pi@192.0.2.10\n"), 0o600)
	t.Setenv("LAZYPIVPN_CHAIN", "FROMENV")
	c, err := Load(f)
	if err != nil {
		t.Fatal(err)
	}
	if c.Chain != "FROMENV" {
		t.Errorf("Chain=%q", c.Chain)
	}
	if c.SSHTarget != "pi@192.0.2.10" {
		t.Errorf("SSHTarget=%q", c.SSHTarget)
	}
}

func TestLoad_MissingExplicitFileErrors(t *testing.T) {
	clearEnv(t)
	if _, err := Load("/nope/.env"); err == nil {
		t.Fatal("expected error")
	}
}
