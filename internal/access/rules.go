// Package access turns per-client access policies into iptables rules and
// keeps them in a marked block of /etc/iptables/rules.v4.
package access

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"lazypivpn/internal/model"
)

const (
	maxLabelLen = 32
	maxPorts    = 15 // iptables multiport limit
	commentTag  = "lazypivpn:"
)

// Rule is one iptables rule: Spec is the argv after "-A <Chain>". The comment
// value (if any) is stored unquoted; RenderBlock adds the quoting.
type Rule struct {
	Chain string
	Spec  []string
}

func validName(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
			r == '.', r == '_', r == '@', r == '-':
		default:
			return false
		}
	}
	return true
}

func validLabel(s string) bool {
	if len(s) > maxLabelLen {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
			r == ' ', r == '.', r == '_', r == '-':
		default:
			return false
		}
	}
	return true
}

// ValidateTarget checks that t can be rendered as a safe iptables rule.
func ValidateTarget(t model.Target) error {
	if !t.IP.IsValid() || !t.IP.Is4() {
		return errors.New("target IP must be a valid IPv4 address")
	}
	if t.IP.IsUnspecified() || t.IP.IsMulticast() {
		return errors.New("target IP must be a unicast address")
	}
	if !validLabel(t.Label) {
		return fmt.Errorf("label must be at most %d characters of letters, digits, space, '.', '_' or '-'", maxLabelLen)
	}
	if len(t.Ports) == 0 {
		if t.Proto != "" {
			return errors.New("protocol requires at least one port")
		}
		return nil
	}
	if t.Proto != "tcp" && t.Proto != "udp" {
		return errors.New("protocol must be tcp or udp when ports are set")
	}
	if len(t.Ports) > maxPorts {
		return fmt.Errorf("at most %d ports per target", maxPorts)
	}
	seen := map[uint16]bool{}
	for _, p := range t.Ports {
		if p == 0 {
			return errors.New("ports must be 1-65535")
		}
		if seen[p] {
			return fmt.Errorf("duplicate port %d", p)
		}
		seen[p] = true
	}
	return nil
}

func comment(name, label string) string {
	if label == "" {
		return commentTag + name
	}
	return commentTag + name + ":" + label
}

// RulesFor renders the rules limiting client name (at ip) to a.Targets.
// Targets whose IP is in piAddrs go to inChain (traffic to the Pi itself),
// the rest to chain (forwarded). Full-access clients get no rules.
func RulesFor(chain, inChain, name string, ip netip.Addr, a model.Access, piAddrs []netip.Addr) ([]Rule, error) {
	if !a.Limited {
		return nil, nil
	}
	if !validName(name) {
		return nil, fmt.Errorf("invalid client name %q", name)
	}
	if !ip.IsValid() || !ip.Is4() {
		return nil, fmt.Errorf("invalid VPN IP for %s", name)
	}
	for _, t := range a.Targets {
		if err := ValidateTarget(t); err != nil {
			return nil, fmt.Errorf("target %s: %w", t.IP, err)
		}
	}
	src := ip.String() + "/32"
	ct := []string{"-s", src, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"}
	rules := []Rule{
		{Chain: chain, Spec: ct},
		{Chain: inChain, Spec: append([]string(nil), ct...)},
	}
	isPi := map[netip.Addr]bool{}
	for _, p := range piAddrs {
		isPi[p] = true
	}
	for _, t := range a.Targets {
		spec := []string{"-s", src, "-d", t.IP.String() + "/32"}
		if len(t.Ports) > 0 {
			ports := make([]string, len(t.Ports))
			for i, p := range t.Ports {
				ports[i] = strconv.Itoa(int(p))
			}
			spec = append(spec, "-p", t.Proto, "-m", "multiport", "--dports", strings.Join(ports, ","))
		}
		spec = append(spec, "-m", "comment", "--comment", comment(name, t.Label), "-j", "ACCEPT")
		c := chain
		if isPi[t.IP] {
			c = inChain
		}
		rules = append(rules, Rule{Chain: c, Spec: spec})
	}
	drop := []string{"-s", src, "-m", "comment", "--comment", comment(name, ""), "-j", "DROP"}
	rules = append(rules,
		Rule{Chain: chain, Spec: drop},
		Rule{Chain: inChain, Spec: append([]string(nil), drop...)})
	return rules, nil
}
