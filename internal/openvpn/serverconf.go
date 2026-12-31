// Package openvpn parses OpenVPN server state files.
package openvpn

import (
	"bufio"
	"bytes"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// ServerConf holds the directives of server.conf the tool cares about.
type ServerConf struct {
	Dev, Proto                            string
	Port                                  int
	Network                               netip.Prefix
	CCDDir, StatusFile, CertPath, CRLPath string
	StatusVersion                         int
	// User and Group are the privilege-drop directives (empty = run as root).
	User, Group string
	Pushes      []string
	// Management holds the arguments of the management directive
	// (address, port or "unix", optional password file); nil = not set.
	Management []string
}

// ParseServerConf parses an OpenVPN server.conf.
func ParseServerConf(b []byte) (ServerConf, error) {
	var c ServerConf
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		f := splitFields(line)
		key, args := f[0], f[1:]
		switch key {
		case "dev":
			if len(args) > 0 {
				c.Dev = args[0]
			}
		case "proto":
			if len(args) > 0 {
				c.Proto = args[0]
			}
		case "port":
			if len(args) > 0 {
				n, err := strconv.Atoi(args[0])
				if err != nil {
					return c, fmt.Errorf("server.conf: bad port %q", args[0])
				}
				c.Port = n
			}
		case "server":
			if len(args) < 2 {
				return c, fmt.Errorf("server.conf: bad server directive %q", line)
			}
			p, err := netPrefix(args[0], args[1])
			if err != nil {
				return c, fmt.Errorf("server.conf: %w", err)
			}
			c.Network = p
		case "client-config-dir":
			if len(args) > 0 {
				c.CCDDir = args[0]
			}
		case "status":
			if len(args) > 0 {
				c.StatusFile = args[0]
			}
		case "status-version":
			if len(args) > 0 {
				n, err := strconv.Atoi(args[0])
				if err != nil {
					return c, fmt.Errorf("server.conf: bad status-version %q", args[0])
				}
				c.StatusVersion = n
			}
		case "cert":
			if len(args) > 0 {
				c.CertPath = args[0]
			}
		case "crl-verify":
			if len(args) > 0 {
				c.CRLPath = args[0]
			}
		case "user":
			if len(args) > 0 {
				c.User = args[0]
			}
		case "group":
			if len(args) > 0 {
				c.Group = args[0]
			}
		case "management":
			c.Management = args
		case "push":
			if len(args) > 0 {
				c.Pushes = append(c.Pushes, strings.Join(args, " "))
			}
		}
	}
	return c, sc.Err()
}

// splitFields splits on whitespace, honouring double-quoted arguments.
func splitFields(s string) []string {
	var out []string
	var cur strings.Builder
	inQ, has := false, false
	for _, r := range s {
		switch {
		case r == '"':
			inQ = !inQ
			has = true
		case !inQ && (r == ' ' || r == '\t'):
			if has {
				out = append(out, cur.String())
				cur.Reset()
				has = false
			}
		case !inQ && r == '#':
			if has {
				out = append(out, cur.String())
			}
			return out
		default:
			cur.WriteRune(r)
			has = true
		}
	}
	if has {
		out = append(out, cur.String())
	}
	return out
}

func netPrefix(addr, mask string) (netip.Prefix, error) {
	a, err := netip.ParseAddr(addr)
	if err != nil || !a.Is4() {
		return netip.Prefix{}, fmt.Errorf("bad network address %q", addr)
	}
	m, err := netip.ParseAddr(mask)
	if err != nil || !m.Is4() {
		return netip.Prefix{}, fmt.Errorf("bad netmask %q", mask)
	}
	mb := m.As4()
	ones, seen0 := 0, false
	for _, by := range mb {
		for i := 7; i >= 0; i-- {
			if by>>uint(i)&1 == 1 {
				if seen0 {
					return netip.Prefix{}, fmt.Errorf("non-contiguous netmask %q", mask)
				}
				ones++
			} else {
				seen0 = true
			}
		}
	}
	return netip.PrefixFrom(a, ones), nil
}
