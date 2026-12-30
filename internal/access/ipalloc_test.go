package access

import (
	"net/netip"
	"testing"
)

var vpnNet = netip.MustParsePrefix("10.8.0.0/24")

func TestAllocIP_LowestFree(t *testing.T) {
	got, err := AllocIP(vpnNet, nil, netip.Addr{})
	if err != nil || got != ip("10.8.0.2") {
		t.Fatalf("got %v %v", got, err)
	}
	got, err = AllocIP(vpnNet, []netip.Addr{ip("10.8.0.2"), ip("10.8.0.4")}, netip.Addr{})
	if err != nil || got != ip("10.8.0.3") {
		t.Fatalf("got %v %v", got, err)
	}
}

func TestAllocIP_Want(t *testing.T) {
	got, err := AllocIP(vpnNet, nil, ip("10.8.0.50"))
	if err != nil || got != ip("10.8.0.50") {
		t.Fatalf("got %v %v", got, err)
	}
	for _, w := range []string{"10.8.0.1", "10.8.0.0", "10.8.0.255", "10.9.0.5", "2001:db8::1"} {
		if _, err := AllocIP(vpnNet, nil, ip(w)); err == nil {
			t.Errorf("want %s accepted", w)
		}
	}
	if _, err := AllocIP(vpnNet, []netip.Addr{ip("10.8.0.9")}, ip("10.8.0.9")); err == nil {
		t.Error("used want accepted")
	}
}

func TestAllocIP_Full(t *testing.T) {
	n := netip.MustParsePrefix("10.8.0.0/29") // hosts .1-.6; .1 server -> .2-.6
	var used []netip.Addr
	for i := 2; i <= 6; i++ {
		used = append(used, netip.AddrFrom4([4]byte{10, 8, 0, byte(i)}))
	}
	_, err := AllocIP(n, used, netip.Addr{})
	if err == nil || err.Error() != "no free VPN IP" {
		t.Fatalf("err=%v", err)
	}
	got, _ := AllocIP(n, used[:4], netip.Addr{})
	if got != ip("10.8.0.6") {
		t.Fatalf("got %v", got)
	}
}
