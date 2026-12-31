package openvpn

import (
	"net/netip"
	"strings"
)

// splitRemoves are the managed push-remove lines that make up a split tunnel.
var splitRemoves = []string{
	"push-remove redirect-gateway",
	"push-remove dhcp-option",
	"push-remove block-outside-dns",
}

const hostMask = "255.255.255.255"

// CCD is a parsed client-config-dir file. Managed lines (ifconfig-push, the
// split-tunnel push-removes and host routes) are structured; every other line
// is preserved verbatim in Other.
type CCD struct {
	VPNIP       netip.Addr
	Mask        string
	SplitTunnel bool
	Routes      []netip.Addr
	Other       []string
}

// ParseCCD parses a ccd file. SplitTunnel is true only when all three
// push-remove lines are present, and only the last ifconfig-push counts; a partial set is kept in Other untouched.
func ParseCCD(b []byte) CCD {
	var c CCD
	seen := map[string]bool{}
	var removes []string // push-remove lines in encounter order, to restore if incomplete
	for _, raw := range strings.Split(string(b), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		f := strings.Fields(line)
		switch {
		case f[0] == "ifconfig-push" && len(f) == 3:
			// OpenVPN uses the last one; "pivpn add -o" appends another
			if ip, err := netip.ParseAddr(f[1]); err == nil {
				c.VPNIP, c.Mask = ip, f[2]
				continue
			}
			c.Other = append(c.Other, line)
		case isSplitRemove(line):
			if !seen[line] {
				seen[line] = true
				removes = append(removes, line)
			}
		case f[0] == "push":
			// push "route <ip> 255.255.255.255"
			if ip, mask, ok := parsePushRoute(f); ok && mask == hostMask {
				c.Routes = append(c.Routes, ip)
				continue
			}
			c.Other = append(c.Other, line)
		default:
			c.Other = append(c.Other, line)
		}
	}
	if len(seen) == len(splitRemoves) {
		c.SplitTunnel = true
	} else {
		c.Other = append(c.Other, removes...)
	}
	return c
}

func isSplitRemove(line string) bool {
	for _, s := range splitRemoves {
		if line == s {
			return true
		}
	}
	return false
}

// parsePushRoute parses the fields of `push "route <ip> <mask>"`.
func parsePushRoute(f []string) (netip.Addr, string, bool) {
	p := strings.Fields(strings.Trim(strings.Join(f[1:], " "), `"`))
	if len(p) != 3 || p[0] != "route" {
		return netip.Addr{}, "", false
	}
	ip, err := netip.ParseAddr(p[1])
	if err != nil {
		return netip.Addr{}, "", false
	}
	return ip, p[2], true
}

// Render writes the file: ifconfig-push, preserved lines, then managed lines.
func (c CCD) Render() []byte {
	var sb strings.Builder
	if c.VPNIP.IsValid() {
		sb.WriteString("ifconfig-push " + c.VPNIP.String() + " " + c.Mask + "\n")
	}
	for _, l := range c.Other {
		sb.WriteString(l + "\n")
	}
	if c.SplitTunnel {
		for _, l := range splitRemoves {
			sb.WriteString(l + "\n")
		}
	}
	for _, r := range c.Routes {
		sb.WriteString(`push "route ` + r.String() + " " + hostMask + "\"\n")
	}
	return []byte(sb.String())
}
