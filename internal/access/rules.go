// Package access turns per-client access policies into iptables rules and
// keeps them in a marked block of /etc/iptables/rules.v4.
package access

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/Menno-Gijzen/LazyPiVPN/internal/model"
)

const (
	maxLabelLen = 32
	maxNameLen  = 64
	maxIdentLen = 28 // iptables chain name limit
	maxPorts    = 15 // iptables multiport limit
	commentTag  = "lazypivpn:"
)

// Rule is one iptables rule: Spec is the argv after "-A <Chain>". The comment
// value (if any) is stored unquoted; RenderBlock adds the quoting.
type Rule struct {
	Chain string
	Spec  []string
}

// validIdent reports whether s is safe as an iptables chain or interface
// name: it can never be read as an option (no leading '-') and has no
// whitespace, quotes or other punctuation.
func validIdent(s string) bool {
	if s == "" || len(s) > maxIdentLen {
		return false
	}
	for i, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case i > 0 && (r == '_' || r == '.' || r == '@' || r == '-'):
		default:
			return false
		}
	}
	return true
}

func checkChains(chain, inChain string) error {
	if !validIdent(chain) {
		return fmt.Errorf("invalid chain name %q", chain)
	}
	if !validIdent(inChain) {
		return fmt.Errorf("invalid chain name %q", inChain)
	}
	for _, c := range []string{chain, inChain} {
		u := strings.ToUpper(c)
		switch u {
		case "INPUT", "FORWARD", "OUTPUT", "PREROUTING", "POSTROUTING":
			return fmt.Errorf("chain name %q is a built-in chain", c)
		}
		if strings.HasPrefix(u, "DOCKER") {
			return fmt.Errorf("chain name %q would touch Docker's chains", c)
		}
	}
	if chain == inChain {
		return errors.New("forward and input chains must differ")
	}
	return nil
}

func validName(s string) bool {
	if s == "" || len(s) > maxNameLen {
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
	if err := checkChains(chain, inChain); err != nil {
		return nil, err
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
	// Only replies to connections made to the client. What the client itself
	// opened must match a target below on every packet, so connections that
	// were open before a limit was set (or a target removed) stop working.
	ct := []string{"-s", src, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "--ctdir", "REPLY", "-j", "ACCEPT"}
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
		if !isPi[t.IP] {
			rules = append(rules, Rule{Chain: chain, Spec: spec})
			continue
		}
		rules = append(rules, Rule{Chain: inChain, Spec: spec})
		// Docker DNAT: traffic to a published container port of the Pi is
		// forwarded (not delivered locally) and its destination is already
		// rewritten, so match on the original destination in the forward chain.
		cm := []string{"-m", "comment", "--comment", comment(name, t.Label), "-j", "ACCEPT"}
		orig := t.IP.String() + "/32"
		if len(t.Ports) == 0 {
			spec := []string{"-s", src, "-m", "conntrack", "--ctorigdst", orig}
			rules = append(rules, Rule{Chain: chain, Spec: append(spec, cm...)})
			continue
		}
		for _, p := range t.Ports {
			spec := []string{"-s", src, "-p", t.Proto, "-m", "conntrack", "--ctorigdst", orig,
				"--ctorigdstport", strconv.Itoa(int(p))}
			rules = append(rules, Rule{Chain: chain, Spec: append(spec, cm...)})
		}
	}
	drop := []string{"-s", src, "-m", "comment", "--comment", comment(name, ""), "-j", "DROP"}
	rules = append(rules,
		Rule{Chain: chain, Spec: drop},
		Rule{Chain: inChain, Spec: append([]string(nil), drop...)})
	return rules, nil
}
