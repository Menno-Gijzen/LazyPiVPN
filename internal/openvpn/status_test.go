package openvpn

import (
	"net/netip"
	"os"
	"testing"

	"github.com/Menno-Gijzen/LazyPiVPN/internal/sys"
)

func TestParseStatusV3(t *testing.T) {
	b, err := os.ReadFile("../../testdata/openvpn-status.log")
	if err != nil {
		t.Fatal(err)
	}
	ss, err := ParseStatusV3(b)
	if err != nil {
		t.Fatal(err)
	}
	if len(ss) != 2 {
		t.Fatalf("got %d sessions, want 2 (ROUTING_TABLE must be ignored)", len(ss))
	}
	a := ss[0]
	if a.Name != "alice-phone" || a.RealAddr != "198.51.100.7:51172" || a.VPNIP != netip.MustParseAddr("10.8.0.2") {
		t.Errorf("alice = %+v", a)
	}
	if a.BytesIn != 123456 || a.BytesOut != 654321 || a.Since.Unix() != 1798653600 {
		t.Errorf("alice counters = %+v", a)
	}
	if ss[1].Name != "bob-laptop" || ss[1].BytesIn != 1000 || ss[1].BytesOut != 2000 {
		t.Errorf("bob = %+v", ss[1])
	}
}

func TestParseStatusV3_NoClients(t *testing.T) {
	ss, err := ParseStatusV3([]byte("TITLE\tx\nHEADER\tCLIENT_LIST\tCommon Name\tReal Address\tVirtual Address\tBytes Received\tBytes Sent\tConnected Since (time_t)\nEND\n"))
	if err != nil || len(ss) != 0 {
		t.Errorf("ss=%v err=%v", ss, err)
	}
}

func TestParseStatus_Missing(t *testing.T) {
	ss, err := ReadStatus(sys.FS{Root: t.TempDir()}, "/var/log/openvpn-status.log")
	if ss != nil || err != nil {
		t.Errorf("got %v, %v; want nil, nil", ss, err)
	}
}
