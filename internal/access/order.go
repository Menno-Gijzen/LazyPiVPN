package access

import (
	"context"
	"fmt"
	"net/netip"
	"strings"

	"github.com/Menno-Gijzen/LazyPiVPN/internal/sys"
)

// CheckHookOrder sets h.ForwardLate and h.InputLate when another rule can
// accept traffic from VPN clients (entering on dev, from an address in
// network) before it reaches the tool's chain. It only reads. Rules that
// cannot match such traffic, or that only drop or log it, are no problem.
func CheckHookOrder(ctx context.Context, r sys.Runner, h *Hooks, chain, inChain, dev string, network netip.Prefix) error {
	if !h.Forward && !h.Input {
		return nil
	}
	out, err := r.Run(ctx, "iptables", "-w", "-S")
	if err != nil {
		return fmt.Errorf("iptables -w -S: %w", err)
	}
	f := filterTable{dev: dev, network: network, rules: map[string][][]string{}, policy: map[string]string{}}
	for _, l := range strings.Split(string(out), "\n") {
		if !strings.HasPrefix(l, "-A ") && !strings.HasPrefix(l, "-P ") {
			continue
		}
		toks, err := tokenize(l)
		if err != nil || len(toks) < 3 {
			return fmt.Errorf("cannot read rule %q", l)
		}
		if toks[0] == "-P" {
			f.policy[toks[1]] = toks[2]
		} else {
			f.rules[toks[1]] = append(f.rules[toks[1]], toks[2:])
		}
	}
	h.ForwardLate = h.Forward && f.walk("FORWARD", chain, map[string]verdict{}) == bypassed
	h.InputLate = h.Input && f.walk("INPUT", inChain, map[string]verdict{}) == bypassed
	return nil
}

// verdict is what a chain does with VPN client traffic, up to the tool's jump.
type verdict int

const (
	passed   verdict = iota // some of it leaves the chain undecided
	filtered                // all of it reached the tool's chain (or was dropped)
	bypassed                // some of it can be accepted without the limits
)

type filterTable struct {
	dev     string
	network netip.Prefix
	rules   map[string][][]string
	policy  map[string]string // built-in chains only
}

func (f filterTable) walk(chain, own string, seen map[string]verdict) verdict {
	if v, ok := seen[chain]; ok {
		return v
	}
	seen[chain] = passed
	v := f.walkRules(chain, own, seen)
	seen[chain] = v
	return v
}

func (f filterTable) walkRules(chain, own string, seen map[string]verdict) verdict {
	policy, builtin := f.policy[chain]
	returned := false // part of the traffic went back to the calling chain
	all := func() verdict {
		if returned {
			return passed
		}
		return filtered
	}
	for _, toks := range f.rules[chain] {
		target, jump, can, always := f.match(toks)
		if !can {
			continue
		}
		switch target {
		case own, "DROP", "REJECT":
			if always {
				return all()
			}
		case "ACCEPT", "QUEUE", "NFQUEUE":
			return bypassed
		case "RETURN":
			if builtin && policy == "ACCEPT" {
				return bypassed
			}
			if always {
				return passed
			}
			returned = true
		default:
			if _, isChain := f.rules[target]; !isChain {
				continue // LOG, MARK, an empty chain, ...
			}
			switch sub := f.walk(target, own, seen); {
			case sub == bypassed:
				return bypassed
			case sub == filtered && always:
				return all()
			case sub == passed && jump == "-g":
				return bypassed // does not come back here: assume the worst
			}
		}
	}
	return passed
}

// match reports whether VPN client traffic can match a rule (can), and whether
// all of it does (always).
func (f filterTable) match(toks []string) (target, jump string, can, always bool) {
	always = true
	neg := false
	for i := 0; i < len(toks); i++ {
		arg := ""
		if i+1 < len(toks) {
			arg = toks[i+1]
		}
		switch toks[i] {
		case "!":
			neg = true
			continue
		case "-j", "-g":
			return arg, toks[i], true, always
		case "-i":
			same := arg == f.dev
			if p, wild := strings.CutSuffix(arg, "+"); wild {
				same = strings.HasPrefix(f.dev, p)
			}
			if same == neg {
				return "", "", false, false
			}
			i++
		case "-s":
			p, err := netip.ParsePrefix(arg)
			switch covers := err == nil && p.Bits() <= f.network.Bits() && p.Contains(f.network.Addr()); {
			case err != nil || !f.network.IsValid():
				always = false
			case covers && neg, !p.Overlaps(f.network) && !neg:
				return "", "", false, false
			case p.Overlaps(f.network) && !covers:
				always = false
			}
			i++
		case "-m":
			if arg != "comment" {
				always = false
			}
			i++
		case "--comment":
			i++
		default:
			always = false
		}
		neg = false
	}
	return "", "", false, false // no target: only counts packets
}
