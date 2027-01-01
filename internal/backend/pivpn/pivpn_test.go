package pivpn

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Menno-Gijzen/LazyPiVPN/internal/config"
	"github.com/Menno-Gijzen/LazyPiVPN/internal/sys"
)

func setup(t *testing.T, mutate func(string) string) sys.FS {
	t.Helper()
	root := t.TempDir()
	put := func(src, dst string, m func(string) string) {
		b, err := os.ReadFile(filepath.Join("../../../testdata", src))
		if err != nil {
			t.Fatal(err)
		}
		s := string(b)
		if m != nil {
			s = m(s)
		}
		p := filepath.Join(root, dst)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	put("setupVars.conf", "/etc/pivpn/openvpn/setupVars.conf", mutate)
	put("server.conf", "/etc/openvpn/server.conf", nil)
	return sys.FS{Root: root}
}

func TestDetect_FromSetupVars(t *testing.T) {
	b, err := Detect(config.Config{}, setup(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	p := b.Paths()
	if p.OvpnDir != "/home/pi/ovpns" || p.InstallUser != "pi" {
		t.Errorf("paths = %+v", p)
	}
	if p.CCDDir != "/etc/openvpn/ccd" || p.StatusFile != "/var/log/openvpn-status.log" {
		t.Errorf("server.conf paths = %+v", p)
	}
	if p.PKIDir != "/etc/openvpn/easy-rsa/pki" || p.Unit != "openvpn@server" {
		t.Errorf("defaults = %+v", p)
	}
	if b.Name() != "pivpn" || b.OvpnPath("alice-phone") != "/home/pi/ovpns/alice-phone.ovpn" {
		t.Errorf("name/ovpn = %s %s", b.Name(), b.OvpnPath("alice-phone"))
	}
}

func TestDetect_ConfigOverrides(t *testing.T) {
	b, err := Detect(config.Config{OvpnDir: "/srv/ovpn", PKIDir: "/srv/pki", Unit: "openvpn@x"}, setup(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	p := b.Paths()
	if p.OvpnDir != "/srv/ovpn" || p.PKIDir != "/srv/pki" || p.Unit != "openvpn@x" {
		t.Errorf("paths = %+v", p)
	}
}

func TestDetect_WireGuardRejected(t *testing.T) {
	_, err := Detect(config.Config{}, setup(t, func(s string) string {
		return strings.Replace(s, "VPN=openvpn", "VPN=wireguard", 1)
	}))
	if err == nil || !strings.Contains(err.Error(), "wireguard") {
		t.Fatalf("err = %v", err)
	}
}

func TestDetect_MissingSetupVars(t *testing.T) {
	if _, err := Detect(config.Config{}, sys.FS{Root: t.TempDir()}); err == nil {
		t.Fatal("expected error")
	}
}

func TestCommands(t *testing.T) {
	b, _ := Detect(config.Config{}, setup(t, nil))
	if got, want := b.AddCommand("alice-phone", 1080, false), []string{"pivpn", "add", "-n", "alice-phone", "nopass", "-d", "1080"}; !reflect.DeepEqual(got, want) {
		t.Errorf("add = %v", got)
	}
	if got, want := b.AddCommand("alice-phone", 1080, true), []string{"pivpn", "add", "-n", "alice-phone", "-d", "1080"}; !reflect.DeepEqual(got, want) {
		t.Errorf("add with password = %v", got)
	}
	if got, want := b.RevokeCommand("alice-phone"), []string{"pivpn", "revoke", "-y", "alice-phone"}; !reflect.DeepEqual(got, want) {
		t.Errorf("revoke = %v", got)
	}
}
