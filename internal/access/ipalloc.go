package access

import (
	"errors"
	"fmt"
	"net/netip"
)

// AllocIP picks a fixed VPN IP in network. want zero: the lowest free host
// from .2 up (.1 is the server). want set: it must be usable and unused.
func AllocIP(network netip.Prefix, used []netip.Addr, want netip.Addr) (netip.Addr, error) {
	network = network.Masked()
	if !network.Addr().Is4() {
		return netip.Addr{}, errors.New("VPN network must be IPv4")
	}
	usedSet := map[netip.Addr]bool{}
	for _, u := range used {
		usedSet[u] = true
	}
	base := network.Addr().As4()
	n := uint32(base[0])<<24 | uint32(base[1])<<16 | uint32(base[2])<<8 | uint32(base[3])
	size := uint64(1) << (32 - network.Bits())
	first := uint64(n) + 2       // .0 network, .1 server
	last := uint64(n) + size - 2 // size-1 is broadcast
	at := func(v uint64) netip.Addr {
		return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
	}
	if want.IsValid() {
		if !want.Is4() || !network.Contains(want) {
			return netip.Addr{}, fmt.Errorf("%s is not in %s", want, network)
		}
		w := want.As4()
		v := uint64(w[0])<<24 | uint64(w[1])<<16 | uint64(w[2])<<8 | uint64(w[3])
		if v < first || v > last {
			return netip.Addr{}, fmt.Errorf("%s is reserved (network, server or broadcast address)", want)
		}
		if usedSet[want] {
			return netip.Addr{}, fmt.Errorf("%s is already in use", want)
		}
		return want, nil
	}
	for v := first; v <= last && size >= 4; v++ {
		if a := at(v); !usedSet[a] {
			return a, nil
		}
	}
	return netip.Addr{}, errors.New("no free VPN IP")
}
