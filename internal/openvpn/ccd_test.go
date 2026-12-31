package openvpn

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

const splitCCD = `ifconfig-push 10.8.0.6 255.255.255.0
push-remove redirect-gateway
push-remove dhcp-option
push-remove block-outside-dns
push "route 192.0.2.20 255.255.255.255"
# note
`

func TestCCD_RoundTripPreservesOther(t *testing.T) {
	c := ParseCCD([]byte(splitCCD))
	if c.VPNIP != netip.MustParseAddr("10.8.0.6") || c.Mask != "255.255.255.0" {
		t.Errorf("ifconfig = %v %q", c.VPNIP, c.Mask)
	}
	if !c.SplitTunnel {
		t.Error("want SplitTunnel")
	}
	if !reflect.DeepEqual(c.Routes, []netip.Addr{netip.MustParseAddr("192.0.2.20")}) {
		t.Errorf("Routes = %v", c.Routes)
	}
	if !reflect.DeepEqual(c.Other, []string{"# note"}) {
		t.Errorf("Other = %q", c.Other)
	}
	want := "ifconfig-push 10.8.0.6 255.255.255.0\n# note\npush-remove redirect-gateway\npush-remove dhcp-option\npush-remove block-outside-dns\npush \"route 192.0.2.20 255.255.255.255\"\n"
	out := c.Render()
	if string(out) != want {
		t.Errorf("Render =\n%s\nwant\n%s", out, want)
	}
	if c2 := ParseCCD(out); !reflect.DeepEqual(c, c2) {
		t.Errorf("reparse %+v != %+v", c2, c)
	}
}

func TestCCD_FullAccessOnlyIfconfig(t *testing.T) {
	c := ParseCCD([]byte("ifconfig-push 10.8.0.3 255.255.255.0\n"))
	if c.SplitTunnel || len(c.Routes) != 0 || len(c.Other) != 0 {
		t.Errorf("got %+v", c)
	}
	if string(c.Render()) != "ifconfig-push 10.8.0.3 255.255.255.0\n" {
		t.Errorf("Render = %q", c.Render())
	}
}

// "pivpn add -o" appends a second ifconfig-push. OpenVPN uses the last one.
func TestCCD_LastIfconfigPushWins(t *testing.T) {
	c := ParseCCD([]byte(splitCCD + "ifconfig-push 10.8.0.9 255.255.255.0\n"))
	if c.VPNIP != netip.MustParseAddr("10.8.0.9") {
		t.Errorf("VPNIP = %v", c.VPNIP)
	}
	if out := string(c.Render()); strings.Count(out, "ifconfig-push") != 1 || !strings.HasPrefix(out, "ifconfig-push 10.8.0.9 ") {
		t.Errorf("Render =\n%s", out)
	}
}
