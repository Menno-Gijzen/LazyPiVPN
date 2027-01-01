package access

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/Menno-Gijzen/LazyPiVPN/internal/model"
)

const (
	beginMarker = "# BEGIN lazypivpn"
	endMarker   = "# END lazypivpn"
)

// safeToken reports whether s can be written to iptables-restore input as a
// single unquoted token.
func safeToken(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if unicode.IsSpace(r) || unicode.IsControl(r) || r == '"' || r == '\'' || r == '`' || r == '\\' {
			return false
		}
	}
	return true
}

// safeComment reports whether s can be written inside double quotes.
func safeComment(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) || r == '"' || r == '\\' {
			return false
		}
	}
	return true
}

// renderRule renders "-A <chain> <spec...>", quoting the comment value. It
// only accepts rules in the tool's own chains and with safe tokens.
func renderRule(r Rule, chain, inChain string) (string, error) {
	if r.Chain != chain && r.Chain != inChain {
		return "", fmt.Errorf("rule targets chain %q, not an own chain", r.Chain)
	}
	if len(r.Spec) == 0 {
		return "", errors.New("empty rule spec")
	}
	var b strings.Builder
	b.WriteString("-A " + r.Chain)
	for i, tok := range r.Spec {
		b.WriteByte(' ')
		if i > 0 && r.Spec[i-1] == "--comment" {
			if !safeComment(tok) {
				return "", fmt.Errorf("unsafe comment %q", tok)
			}
			b.WriteString(`"` + tok + `"`)
			continue
		}
		if !safeToken(tok) {
			return "", fmt.Errorf("unsafe rule token %q", tok)
		}
		b.WriteString(tok)
	}
	if r.Spec[len(r.Spec)-1] == "--comment" {
		return "", errors.New("--comment without a value")
	}
	return b.String(), nil
}

// DockerUser says what the block does with Docker's DOCKER-USER chain. After a
// reboot dockerd puts its FORWARD jumps above ours, so only a jump in
// DOCKER-USER keeps limited clients away from published container ports.
type DockerUser int

const (
	DockerNone DockerUser = iota // no Docker: no jump
	DockerJump                   // rules.v4 declares the chain: add the jump
	DockerAdd                    // rules.v4 does not: declare it in the block too
)

// DockerUserFor picks the DockerUser for rulesV4; live is whether the running
// firewall has the chain. A chain that the block declared before stays, so
// that the jump survives while Docker is stopped.
func DockerUserFor(rulesV4 []byte, live bool) DockerUser {
	lines := strings.Split(string(rulesV4), "\n")
	outside, ours := lines, false
	if start, end, err := blockRange(lines); err == nil && start >= 0 {
		outside = slices.Concat(lines[:start], lines[end+1:])
		ours = slices.ContainsFunc(lines[start:end], func(l string) bool {
			return strings.HasPrefix(strings.TrimSpace(l), ":DOCKER-USER ")
		})
	}
	switch {
	case HasDockerUser([]byte(strings.Join(outside, "\n"))):
		return DockerJump
	case live || ours:
		return DockerAdd
	}
	return DockerNone
}

// RenderBlock renders the marked rules.v4 block (iptables-save syntax).
// docker comes from DockerUserFor.
func RenderBlock(chain, inChain, dev string, rules []Rule, docker DockerUser) (string, error) {
	if err := checkChains(chain, inChain); err != nil {
		return "", err
	}
	if !validIdent(dev) {
		return "", fmt.Errorf("invalid interface name %q", dev)
	}
	var b strings.Builder
	b.WriteString(beginMarker + "\n")
	fmt.Fprintf(&b, ":%s - [0:0]\n:%s - [0:0]\n", chain, inChain)
	if docker == DockerAdd { // dockerd keeps an existing chain and its rules
		b.WriteString(":DOCKER-USER - [0:0]\n")
	}
	fmt.Fprintf(&b, "-I FORWARD 1 -i %s -j %s\n", dev, chain)
	if docker != DockerNone {
		fmt.Fprintf(&b, "-I DOCKER-USER 1 -i %s -j %s\n", dev, chain)
	}
	fmt.Fprintf(&b, "-I INPUT 1 -i %s -j %s\n", dev, inChain)
	for _, r := range rules {
		line, err := renderRule(r, chain, inChain)
		if err != nil {
			return "", err
		}
		b.WriteString(line + "\n")
	}
	b.WriteString(endMarker + "\n")
	return b.String(), nil
}

// HasDockerUser reports whether rules.v4 declares a DOCKER-USER chain in its
// *filter table.
func HasDockerUser(rulesV4 []byte) bool {
	inFilter := false
	for _, l := range strings.Split(string(rulesV4), "\n") {
		l = strings.TrimSpace(l)
		switch {
		case strings.HasPrefix(l, "*"):
			inFilter = l == "*filter"
		case inFilter && strings.HasPrefix(l, ":DOCKER-USER "):
			return true
		}
	}
	return false
}

func sortTargets(ts []model.Target) {
	sort.SliceStable(ts, func(i, j int) bool {
		a, b := ts[i], ts[j]
		if c := a.IP.Compare(b.IP); c != 0 {
			return c < 0
		}
		if a.Proto != b.Proto {
			return a.Proto < b.Proto
		}
		for k := 0; k < len(a.Ports) && k < len(b.Ports); k++ {
			if a.Ports[k] != b.Ports[k] {
				return a.Ports[k] < b.Ports[k]
			}
		}
		return len(a.Ports) < len(b.Ports)
	})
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

// ParseBlock rebuilds each client's Access from the block's comments. Targets
// come from the ACCEPT rules with a destination (-d); the forward-chain
// --ctorigdst rules RulesFor derives from Pi targets are skipped. Targets are
// returned in canonical order (IP, proto, ports) and validated.
func ParseBlock(rulesV4 []byte, chain, inChain string) (map[string]model.Access, error) {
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
		if len(toks) < 2 || toks[0] != "-A" || (toks[1] != chain && toks[1] != inChain) {
			continue
		}
		var cm, target string
		var dst netip.Addr
		var proto string
		var derived bool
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
			case "--ctorigdst":
				derived = true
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
		if !strings.HasPrefix(cm, commentTag) || derived {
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
	for name, a := range out {
		sortTargets(a.Targets)
		for _, t := range a.Targets {
			if err := ValidateTarget(t); err != nil {
				return nil, fmt.Errorf("client %s: target %s: %w", name, t.IP, err)
			}
		}
		if len(a.Targets) > 0 && !a.Limited {
			return nil, fmt.Errorf("client %s has targets but no DROP rule", name)
		}
		out[name] = a
	}
	return out, nil
}

// Block returns the marked block of rulesV4, markers included ("" if none).
func Block(rulesV4 []byte) (string, error) {
	lines := strings.Split(string(rulesV4), "\n")
	start, end, err := blockRange(lines)
	if err != nil || start < 0 {
		return "", err
	}
	return strings.Join(lines[start:end+1], "\n") + "\n", nil
}

// BlockDev returns the interface the block's jump from FORWARD matches ("" if
// there is none).
func BlockDev(rulesV4 []byte, chain string) string {
	block, err := Block(rulesV4)
	if err != nil {
		return ""
	}
	for _, l := range strings.Split(block, "\n") {
		f := strings.Fields(l)
		if len(f) == 7 && f[0] == "-I" && f[1] == "FORWARD" && f[3] == "-i" && f[6] == chain && validIdent(f[4]) {
			return f[4]
		}
	}
	return ""
}

// BlockSources returns, per client named in the block's rule comments, the
// distinct source addresses its rules match, in numeric order.
func BlockSources(rulesV4 []byte, chain, inChain string) (map[string][]netip.Addr, error) {
	block, err := Block(rulesV4)
	if err != nil {
		return nil, err
	}
	out := map[string][]netip.Addr{}
	for _, l := range strings.Split(block, "\n") {
		toks, err := tokenize(l)
		if err != nil {
			return nil, fmt.Errorf("%q: %w", l, err)
		}
		if len(toks) < 2 || toks[0] != "-A" || (toks[1] != chain && toks[1] != inChain) {
			continue
		}
		var src netip.Addr
		name := ""
		for i := 2; i+1 < len(toks); i++ {
			switch toks[i] {
			case "-s":
				src = parseHostAddr(toks[i+1])
			case "--comment":
				if c, ok := strings.CutPrefix(toks[i+1], commentTag); ok {
					name, _, _ = strings.Cut(c, ":")
				}
			}
		}
		if name != "" && !slices.Contains(out[name], src) {
			out[name] = append(out[name], src)
		}
	}
	for _, as := range out {
		slices.SortFunc(as, netip.Addr.Compare)
	}
	return out, nil
}

// ErrOutsideBlock marks a rules.v4 that holds lazypivpn rules outside the
// marked block, typically after "netfilter-persistent save" wrote the live
// chains without the markers. The block is then not the whole truth.
var ErrOutsideBlock = errors.New("rules.v4 contains lazypivpn rules outside its block (netfilter-persistent save?) — fix by hand")

// CheckOutsideBlock returns an error wrapping ErrOutsideBlock when a line
// outside the marked block declares chain or inChain (":<chain>"), adds or
// inserts into them (-A/-I/-N <chain>) or jumps to them (-j/-g <chain>).
func CheckOutsideBlock(rulesV4 []byte, chain, inChain string) error {
	lines := strings.Split(string(rulesV4), "\n")
	start, end, err := blockRange(lines)
	if err != nil {
		return err
	}
	own := func(c string) bool { return c == chain || c == inChain }
	for i, l := range lines {
		if start >= 0 && i >= start && i <= end {
			continue
		}
		t := strings.TrimSpace(l)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		toks, err := tokenize(t)
		if err != nil {
			toks = strings.Fields(t)
		}
		hit := strings.HasPrefix(toks[0], ":") && own(strings.TrimPrefix(toks[0], ":"))
		for j := 0; j+1 < len(toks) && !hit; j++ {
			switch toks[j] {
			case "-A", "-I", "-N", "--append", "--insert", "--new-chain", "-j", "--jump", "-g", "--goto":
				hit = own(toks[j+1])
			}
		}
		if hit {
			return fmt.Errorf("%w (line %d)", ErrOutsideBlock, i+1)
		}
	}
	return nil
}

// ReplaceBlock replaces the existing block or inserts block before the
// COMMIT that ends the *filter table. A file without that table, such as the
// one a fresh PiVPN saves (*nat only), gets one at the end. Everything else is
// left untouched.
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
		if tableAt(plain, start) != "*filter" || tableAt(plain, end) != "*filter" {
			return nil, errors.New("lazypivpn block markers are outside the *filter table")
		}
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
	if hasFilterTable(rulesV4) {
		return nil, errors.New("rules.v4 has a *filter table without COMMIT, or one that is not written as usual")
	}
	buf.Write(rulesV4)
	if len(rulesV4) > 0 && !bytes.HasSuffix(rulesV4, []byte("\n")) {
		buf.WriteByte('\n')
	}
	// no ":INPUT ACCEPT" and so on: the policies are not ours to set
	buf.WriteString("*filter\n" + block + "COMMIT\n")
	return buf.Bytes(), nil
}

// hasFilterTable also finds a *filter line that is indented or followed by
// something: a second *filter table would wipe the first one at boot.
func hasFilterTable(rulesV4 []byte) bool {
	for _, l := range strings.Split(string(rulesV4), "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "*filter") {
			return true
		}
	}
	return false
}

// tableAt returns the "*table" line in effect at line i ("" before any).
func tableAt(lines []string, i int) string {
	t := ""
	for _, l := range lines[:i] {
		if strings.HasPrefix(l, "*") {
			t = l
		}
	}
	return t
}
