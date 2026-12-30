package openvpn

import (
	"net/netip"
	"os"
	"slices"
	"testing"
)

func TestParseServerConf(t *testing.T) {
	b, err := os.ReadFile("../../testdata/server.conf")
	if err != nil {
		t.Fatal(err)
	}
	c, err := ParseServerConf(b)
	if err != nil {
		t.Fatal(err)
	}
	if c.Dev != "tun" || c.Proto != "udp" || c.Port != 1194 {
		t.Errorf("dev/proto/port = %q %q %d", c.Dev, c.Proto, c.Port)
	}
	if c.Network != netip.MustParsePrefix("10.8.0.0/24") {
		t.Errorf("network = %v", c.Network)
	}
	if c.CCDDir != "/etc/openvpn/ccd" || c.StatusFile != "/var/log/openvpn-status.log" || c.StatusVersion != 3 {
		t.Errorf("ccd/status = %q %q %d", c.CCDDir, c.StatusFile, c.StatusVersion)
	}
	if c.CertPath != "/etc/openvpn/easy-rsa/pki/issued/server_abc.crt" || c.CRLPath != "/etc/openvpn/easy-rsa/pki/crl.pem" {
		t.Errorf("cert/crl = %q %q", c.CertPath, c.CRLPath)
	}
	if !slices.Contains(c.Pushes, "redirect-gateway def1") {
		t.Errorf("pushes = %q", c.Pushes)
	}
}

func TestParseServerConf_BadServer(t *testing.T) {
	if _, err := ParseServerConf([]byte("server 10.8.0.0 255.0.255.0\n")); err == nil {
		t.Error("expected error for non-contiguous mask")
	}
}

func TestParseServerConf_UserGroup(t *testing.T) {
	c, err := ParseServerConf([]byte("user nobody\ngroup nogroup\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.User != "nobody" || c.Group != "nogroup" {
		t.Errorf("user/group = %q %q", c.User, c.Group)
	}
}
