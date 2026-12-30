package config

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func clearEnv(t *testing.T) {
	t.Helper()
	// Isolate from the host: no real system env file, non-root, trusted files.
	oldSys, oldLocal, oldEuid, oldOwner := systemEnvFile, localEnvFile, geteuid, fileOwner
	systemEnvFile = filepath.Join(t.TempDir(), "absent.env")
	geteuid = func() int { return 1000 }
	t.Cleanup(func() { systemEnvFile, localEnvFile, geteuid, fileOwner = oldSys, oldLocal, oldEuid, oldOwner })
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
	if err := os.WriteFile(f, []byte("LAZYPIVPN_CHAIN=FROMFILE\nLAZYPIVPN_SSH_TARGET=pi@192.0.2.10\n"), 0o600); err != nil {
		t.Fatal(err)
	}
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

func writeEnv(t *testing.T, dir, content string) string {
	t.Helper()
	f := filepath.Join(dir, ".env")
	if err := os.WriteFile(f, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestLoad_RootSkipsCwdEnv(t *testing.T) {
	clearEnv(t)
	dir := t.TempDir()
	t.Chdir(dir)
	writeEnv(t, dir, "LAZYPIVPN_CHAIN=EVIL\n")
	geteuid = func() int { return 0 }
	c, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if c.Chain != "LAZYPIVPN" {
		t.Fatalf("root read ./.env: Chain=%q", c.Chain)
	}
}

func TestLoad_NonRootReadsCwdEnv(t *testing.T) {
	clearEnv(t)
	dir := t.TempDir()
	t.Chdir(dir)
	writeEnv(t, dir, "LAZYPIVPN_CHAIN=LOCAL\n")
	c, err := Load("")
	if err != nil || c.Chain != "LOCAL" {
		t.Fatalf("got %+v %v", c, err)
	}
}

func TestLoad_RootChecksSystemFile(t *testing.T) {
	clearEnv(t)
	geteuid = func() int { return 0 }
	systemEnvFile = writeEnv(t, t.TempDir(), "LAZYPIVPN_CHAIN=SYS\n")
	fileOwner = func(string) (uint32, fs.FileMode, error) { return 0, 0o644, nil }
	if c, err := Load(""); err != nil || c.Chain != "SYS" {
		t.Fatalf("got %+v %v", c, err)
	}
	fileOwner = func(string) (uint32, fs.FileMode, error) { return 1000, 0o644, nil }
	if _, err := Load(""); err == nil {
		t.Fatal("expected error for non-root owner")
	}
}

func TestLoad_RootRejectsUntrustedExplicitFile(t *testing.T) {
	clearEnv(t)
	geteuid = func() int { return 0 }
	f := writeEnv(t, t.TempDir(), "LAZYPIVPN_CHAIN=X\n")
	fileOwner = func(string) (uint32, fs.FileMode, error) { return 0, 0o664, nil }
	_, err := Load(f)
	if err == nil || !strings.Contains(err.Error(), f) {
		t.Fatalf("group-writable must error naming file, got %v", err)
	}
	fileOwner = func(string) (uint32, fs.FileMode, error) { return 0, 0o602, nil }
	if _, err := Load(f); err == nil {
		t.Fatal("world-writable must error")
	}
}

func TestLoad_Validation(t *testing.T) {
	cases := map[string]string{
		"LAZYPIVPN_SETUPVARS":  "relative/x",
		"LAZYPIVPN_CCD_DIR":    "ccd",
		"LAZYPIVPN_UNIT":       "openvpn@server; rm -rf /",
		"LAZYPIVPN_SSH_TARGET": "-oProxyCommand=x",
		"LAZYPIVPN_CHAIN":      "bad chain",
	}
	for k, v := range cases {
		t.Run(k, func(t *testing.T) {
			clearEnv(t)
			t.Setenv(k, v)
			_, err := Load("")
			if err == nil || !strings.Contains(err.Error(), k) {
				t.Fatalf("want error naming %s, got %v", k, err)
			}
		})
	}
	t.Run("chain too long", func(t *testing.T) {
		clearEnv(t)
		t.Setenv("LAZYPIVPN_CHAIN", strings.Repeat("a", 25))
		if _, err := Load(""); err == nil {
			t.Fatal("expected error")
		}
	})
}

func TestLoad_CleansPaths(t *testing.T) {
	clearEnv(t)
	t.Setenv("LAZYPIVPN_CCD_DIR", "/etc//x/")
	c, err := Load("")
	if err != nil || c.CCDDir != "/etc/x" {
		t.Fatalf("got %q %v", c.CCDDir, err)
	}
}
