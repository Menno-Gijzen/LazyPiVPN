package access

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"lazypivpn/internal/model"
)

const (
	beginMarker = "# BEGIN lazypivpn"
	endMarker   = "# END lazypivpn"
)

// RenderBlock renders the marked rules.v4 block (iptables-save syntax).
func RenderBlock(chain, inChain, dev string, rules []Rule) string {
	var b strings.Builder
	b.WriteString(beginMarker + "\n")
	fmt.Fprintf(&b, ":%s - [0:0]\n:%s - [0:0]\n", chain, inChain)
	fmt.Fprintf(&b, "-I FORWARD 1 -i %s -j %s\n", dev, chain)
	fmt.Fprintf(&b, "-I INPUT 1 -i %s -j %s\n", dev, inChain)
	for _, r := range rules {
		b.WriteString("-A " + r.Chain)
		for i, s := range r.Spec {
			b.WriteByte(' ')
			if i > 0 && r.Spec[i-1] == "--comment" {
				b.WriteString(`"` + s + `"`)
			} else {
				b.WriteString(s)
			}
		}
		b.WriteByte('\n')
	}
	b.WriteString(endMarker + "\n")
	return b.String()
}

// tokenize splits an iptables-save line, honouring double quotes.
func tokenize(line string) ([]string, error) {
	var toks []string
	var cur strings.Builder
	inQ, has := false, false
	for _, r := range line {
		switch {
		case r == '"':
			inQ, has = !inQ, true
		case (r == ' ' || r == '\t') && !inQ:
			if has {
				toks = append(toks, cur.String())
				cur.Reset()
				has = false
			}
		default:
			cur.WriteRune(r)
			has = true
		}
	}
	if inQ {
		return nil, errors.New("unterminated quote")
	}
	if has {
		toks = append(toks, cur.String())
	}
	return toks, nil
}

func blockRange(lines []string) (start, end int, err error) {
	start, end = -1, -1
	for i, l := range lines {
		switch strings.TrimSpace(l) {
		case beginMarker:
			if start >= 0 {
				return 0, 0, errors.New("multiple lazypivpn blocks")
			}
			start = i
		case endMarker:
			if start < 0 || end >= 0 {
				return 0, 0, errors.New("misplaced END lazypivpn marker")
			}
			end = i
		}
	}
	if start >= 0 && end < 0 {
		return 0, 0, errors.New("BEGIN lazypivpn without END marker")
	}
	return start, end, nil
}

// ParseBlock rebuilds each client's Access from the block's comments.
// chain is the forward chain; the input chain is chain+"-IN".
func ParseBlock(rulesV4 []byte, chain string) (map[string]model.Access, error) {
	out := map[string]model.Access{}
	lines := strings.Split(string(rulesV4), "\n")
	start, end, err := blockRange(lines)
	if err != nil || start < 0 {
		return out, err
	}
	for _, l := range lines[start+1 : end] {
		toks, err := tokenize(l)
		if err != nil {
			return nil, fmt.Errorf("%q: %w", l, err)
		}
		if len(toks) < 2 || toks[0] != "-A" || (toks[1] != chain && toks[1] != chain+"-IN") {
			continue
		}
		var cm, target string
		var dst netip.Addr
		var proto string
		var ports []uint16
		for i := 2; i < len(toks); i++ {
			next := func() string {
				if i+1 < len(toks) {
					i++
					return toks[i]
				}
				return ""
			}
			switch toks[i] {
			case "--comment":
				cm = next()
			case "-j":
				target = next()
			case "-d":
				p, err := netip.ParsePrefix(next())
				if err != nil || p.Bits() != 32 {
					return nil, fmt.Errorf("bad destination in %q", l)
				}
				dst = p.Addr()
			case "-p":
				proto = next()
			case "--dports":
				for _, s := range strings.Split(next(), ",") {
					n, err := strconv.ParseUint(s, 10, 16)
					if err != nil {
						return nil, fmt.Errorf("bad port in %q", l)
					}
					ports = append(ports, uint16(n))
				}
			}
		}
		if !strings.HasPrefix(cm, commentTag) {
			continue
		}
		name, label, _ := strings.Cut(strings.TrimPrefix(cm, commentTag), ":")
		if !validName(name) {
			return nil, fmt.Errorf("bad client name in %q", l)
		}
		a := out[name]
		switch target {
		case "DROP":
			a.Limited = true
		case "ACCEPT":
			if !dst.IsValid() {
				return nil, fmt.Errorf("ACCEPT without destination in %q", l)
			}
			a.Targets = append(a.Targets, model.Target{IP: dst, Proto: proto, Ports: ports, Label: label})
		}
		out[name] = a
	}
	return out, nil
}

// ReplaceBlock replaces the existing block or inserts block before the
// COMMIT that ends the *filter table. Everything else is left untouched.
func ReplaceBlock(rulesV4 []byte, block string) ([]byte, error) {
	if !strings.HasSuffix(block, "\n") {
		block += "\n"
	}
	lines := strings.SplitAfter(string(rulesV4), "\n")
	plain := make([]string, len(lines))
	for i, l := range lines {
		plain[i] = strings.TrimRight(l, "\r\n")
	}
	start, end, err := blockRange(plain)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if start >= 0 {
		buf.WriteString(strings.Join(lines[:start], ""))
		buf.WriteString(block)
		buf.WriteString(strings.Join(lines[end+1:], ""))
		return buf.Bytes(), nil
	}
	inFilter := false
	for i, l := range plain {
		switch {
		case l == "*filter":
			inFilter = true
		case strings.HasPrefix(l, "*"):
			inFilter = false
		case inFilter && l == "COMMIT":
			buf.WriteString(strings.Join(lines[:i], ""))
			buf.WriteString(block)
			buf.WriteString(strings.Join(lines[i:], ""))
			return buf.Bytes(), nil
		}
	}
	return nil, errors.New("rules.v4 has no *filter table with COMMIT")
}
