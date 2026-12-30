package access

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"lazypivpn/internal/model"
	"lazypivpn/internal/openvpn"
	"lazypivpn/internal/sys"
)

// RuleLine is one rules.v4 line together with the table section it is in.
type RuleLine struct {
	Table string // "raw", "mangle" or "filter"
	Line  string // the exact line as in rules.v4 (without line ending)
}

// Candidate is a client whose access is limited by hand-written rules that
// the tool can take over.
type Candidate struct {
	Name   string
	VPNIP  netip.Addr
	Access model.Access
	// Lines are the exact rules.v4 lines to remove. Empty when the client
	// has any Unconvertible line: then nothing is removed for it.
	Lines         []RuleLine
	Unconvertible []RuleLine
}

// takeoverTables / takeoverChains are scanned for hand-written client rules
// (nat is ignored, so is every other chain).
var (
	takeoverTables = map[string]bool{"raw": true, "mangle": true, "filter": true}
	takeoverChains = map[string]bool{"PREROUTING": true, "FORWARD": true, "INPUT": true}
)

// scanned is a "-A <chain> ..." line outside the lazypivpn block.
type scanned struct {
	table, line string
	toks        []string // nil if the line does not tokenize
}

// scanRules walks rules.v4 and yields every -A line (outside the lazypivpn
// block) with its table.
func scanRules(rulesV4 []byte, visit func(s scanned)) {
	table := ""
	inBlock := false
	for _, raw := range strings.Split(string(rulesV4), "\n") {
		l := strings.TrimRight(raw, "\r")
		switch t := strings.TrimSpace(l); {
		case t == beginMarker:
			inBlock = true
		case t == endMarker:
			inBlock = false
		case inBlock:
		case strings.HasPrefix(l, "*"):
			table = strings.TrimPrefix(l, "*")
		case l == "COMMIT":
			table = ""
		case strings.HasPrefix(l, "-A "):
			toks, err := tokenize(l)
			if err != nil {
				toks = nil
			}
			visit(scanned{table: table, line: l, toks: toks})
		}
	}
}

// Detect finds hand-written rules for the given clients (name -> VPN IP) in
// the raw, mangle and filter tables (chains PREROUTING, FORWARD, INPUT),
// outside the lazypivpn block and the tool's own chains. Candidates are
// sorted by name.
func Detect(rulesV4 []byte, chain string, clients map[string]netip.Addr) []Candidate {
	names := make([]string, 0, len(clients))
	for n := range clients {
		names = append(names, n)
	}
	sort.Strings(names)
	byIP := map[netip.Addr]string{}
	for _, n := range names {
		if _, dup := byIP[clients[n]]; !dup {
			byIP[clients[n]] = n
		}
	}
	type acc struct {
		c         Candidate
		lines     []RuleLine
		ignored   []RuleLine // conntrack lines: removed with the rest
		hasPolicy bool       // a target or terminal line was seen
		terminal  bool
	}
	accs := map[string]*acc{}
	scanRules(rulesV4, func(s scanned) {
		toks := s.toks
		broken := toks == nil // does not tokenize: attribute via plain fields
		if broken {
			toks = strings.Fields(s.line)
		}
		if !takeoverTables[s.table] || len(toks) < 2 {
			return
		}
		ch := toks[1]
		if !takeoverChains[ch] || ch == chain || ch == chain+"-IN" {
			return
		}
		var ip netip.Addr
		for i := 2; i+1 < len(toks); i++ {
			if toks[i] == "-s" {
				ip = parseHostAddr(toks[i+1])
				break
			}
		}
		name, ok := byIP[ip]
		if !ip.IsValid() || !ok {
			return
		}
		a := accs[name]
		if a == nil {
			a = &acc{c: Candidate{Name: name, VPNIP: ip}}
			accs[name] = a
		}
		rl := RuleLine{Table: s.table, Line: s.line}
		kind, tg, err := classify(toks, ip)
		if broken {
			err = errors.New("unparsable line")
		}
		switch {
		case err != nil:
			a.c.Unconvertible = append(a.c.Unconvertible, rl)
			a.hasPolicy = true
		case kind == kindConntrack:
			a.ignored = append(a.ignored, rl)
			a.lines = append(a.lines, rl)
		case kind == kindTerminal:
			a.terminal, a.hasPolicy = true, true
			a.lines = append(a.lines, rl)
		default:
			a.c.Access.Targets = append(a.c.Access.Targets, tg)
			a.hasPolicy = true
			a.lines = append(a.lines, rl)
		}
	})
	var out []Candidate
	for _, n := range names {
		a := accs[n]
		if a == nil || !a.hasPolicy {
			continue // only conntrack lines: nothing to take over
		}
		c := a.c
		c.Access.Limited = a.terminal
		sortTargets(c.Access.Targets)
		if len(c.Access.Targets) > 0 && !a.terminal {
			// Allow rules without a drop do not limit anything; converting
			// them would change the client's reach. Leave them alone.
			for _, l := range a.lines {
				if !isIn(a.ignored, l) {
					c.Unconvertible = append(c.Unconvertible, l)
				}
			}
			c.Access = model.Access{}
		}
		if len(c.Unconvertible) == 0 {
			c.Lines = a.lines
		}
		out = append(out, c)
	}
	return out
}

func isIn(ls []RuleLine, l RuleLine) bool {
	for _, x := range ls {
		if x == l {
			return true
		}
	}
	return false
}

// parseHostAddr accepts "a.b.c.d" or "a.b.c.d/32".
func parseHostAddr(s string) netip.Addr {
	if p, err := netip.ParsePrefix(s); err == nil {
		if p.Bits() == 32 && p.Addr().Is4() {
			return p.Addr()
		}
		return netip.Addr{}
	}
	if a, err := netip.ParseAddr(s); err == nil && a.Is4() {
		return a
	}
	return netip.Addr{}
}

type ruleKind int

const (
	kindTarget ruleKind = iota
	kindTerminal
	kindConntrack
)

// classify decides whether the tokenized line (for the client at ip) is one
// of the convertible shapes.
func classify(toks []string, ip netip.Addr) (ruleKind, model.Target, error) {
	var (
		dst         netip.Addr
		proto, jump string
		ports       []uint16
		seenSrc     bool
		mTCP, mUDP  bool
		multiport   bool
		haveDport   bool
		ctMod, ctOK bool
	)
	bad := func(f string, a ...any) (ruleKind, model.Target, error) {
		return 0, model.Target{}, fmt.Errorf(f, a...)
	}
	for i := 2; i < len(toks); i++ {
		next := func() (string, bool) {
			if i+1 < len(toks) {
				i++
				return toks[i], true
			}
			return "", false
		}
		switch tok := toks[i]; tok {
		case "-s":
			v, ok := next()
			if !ok || seenSrc || parseHostAddr(v) != ip {
				return bad("unsupported -s")
			}
			seenSrc = true
		case "-d":
			v, ok := next()
			if !ok || dst.IsValid() {
				return bad("unsupported -d")
			}
			if dst = parseHostAddr(v); !dst.IsValid() {
				return bad("destination %q is not a single host", v)
			}
		case "-i":
			if v, ok := next(); !ok || !validIdent(v) {
				return bad("unsupported -i")
			}
		case "-p":
			v, ok := next()
			if !ok || proto != "" || (v != "tcp" && v != "udp") {
				return bad("unsupported protocol")
			}
			proto = v
		case "-m":
			v, ok := next()
			if !ok {
				return bad("dangling -m")
			}
			switch v {
			case "tcp":
				mTCP = true
			case "udp":
				mUDP = true
			case "multiport":
				multiport = true
			case "comment":
			case "conntrack", "state":
				ctMod = true
			default:
				return bad("unsupported match module %q", v)
			}
		case "--dport":
			v, ok := next()
			n, err := strconv.ParseUint(v, 10, 16)
			if !ok || err != nil || haveDport {
				return bad("unsupported --dport")
			}
			haveDport = true
			ports = []uint16{uint16(n)}
		case "--dports":
			v, ok := next()
			if !ok || !multiport || haveDport {
				return bad("unsupported --dports")
			}
			haveDport = true
			for _, s := range strings.Split(v, ",") {
				n, err := strconv.ParseUint(s, 10, 16)
				if err != nil {
					return bad("unsupported port %q", s)
				}
				ports = append(ports, uint16(n))
			}
		case "--comment":
			if v, ok := next(); !ok || !safeComment(v) {
				return bad("unsupported comment")
			}
		case "--ctstate", "--state":
			v, ok := next()
			if !ok || !ctMod || ctOK {
				return bad("unsupported %s", tok)
			}
			set := strings.Split(v, ",")
			sort.Strings(set)
			if strings.Join(set, ",") != "ESTABLISHED,RELATED" {
				return bad("unsupported conntrack state %q", v)
			}
			ctOK = true
		case "-j":
			v, ok := next()
			if !ok || jump != "" {
				return bad("unsupported -j")
			}
			jump = v
		case "--reject-with":
			if _, ok := next(); !ok || jump != "REJECT" {
				return bad("unsupported --reject-with")
			}
		default:
			return bad("unsupported option %q", tok)
		}
	}
	if !seenSrc {
		return bad("no -s")
	}
	if (mTCP && proto != "tcp") || (mUDP && proto != "udp") || (haveDport && proto == "") {
		return bad("protocol modules do not match -p")
	}
	if multiport && !haveDport {
		return bad("multiport without --dports")
	}
	if ctMod && !ctOK {
		return bad("conntrack module without state")
	}
	switch jump {
	case "ACCEPT":
		if ctOK {
			if dst.IsValid() || proto != "" {
				return bad("conntrack rule with destination")
			}
			return kindConntrack, model.Target{}, nil
		}
		if !dst.IsValid() {
			return bad("ACCEPT without destination")
		}
		t := model.Target{IP: dst, Proto: proto, Ports: ports}
		if err := ValidateTarget(t); err != nil {
			return 0, model.Target{}, err
		}
		return kindTarget, t, nil
	case "DROP", "REJECT":
		if ctOK || proto != "" {
			return bad("narrow %s rule", jump)
		}
		return kindTerminal, model.Target{}, nil
	}
	return bad("unsupported target %q", jump)
}

// checkTakeoverLine validates a RuleLine for use in `iptables -t ... -D` argv
// and returns the table, chain and spec (tokens after "-A <chain>").
func checkTakeoverLine(rl RuleLine) (table, chain string, spec []string, err error) {
	if !takeoverTables[rl.Table] {
		return "", "", nil, fmt.Errorf("table %q is not raw, mangle or filter", rl.Table)
	}
	toks, err := tokenize(rl.Line)
	if err != nil {
		return "", "", nil, fmt.Errorf("%q: %w", rl.Line, err)
	}
	if len(toks) < 3 || toks[0] != "-A" {
		return "", "", nil, fmt.Errorf("%q is not an -A rule", rl.Line)
	}
	if !validIdent(toks[1]) {
		return "", "", nil, fmt.Errorf("unsafe chain %q", toks[1])
	}
	spec = toks[2:]
	for i, tok := range spec {
		// A comment value may contain spaces: argv is passed to exec
		// directly, so it stays one token. Everything else must be plain.
		if i > 0 && spec[i-1] == "--comment" {
			if !safeComment(tok) || tok == "" {
				return "", "", nil, fmt.Errorf("unsafe comment in %q", rl.Line)
			}
			continue
		}
		if !safeToken(tok) {
			return "", "", nil, fmt.Errorf("unsafe token %q in %q", tok, rl.Line)
		}
	}
	return rl.Table, toks[1], spec, nil
}

// TakeoverPlan plans the conversion of a candidate's hand-written rules:
//
//  1. a backup of the client's ccd file (skipped when there is none),
//  2. `iptables -w -t <table> -D <chain> <spec>` per line (TolerateExit1: a
//     rule that is already gone is fine),
//  3. the ccd file re-rendered as split tunnel with Routes = target IPs
//     (unmanaged lines kept).
//
// newRulesV4 is oldRulesV4 with exactly the candidate's lines removed; each
// must occur exactly once in its table section. The caller (core.PlanTakeover)
// appends the live, hook and persist changes built from newRulesV4.
func TakeoverPlan(c Candidate, fsys sys.FS, ccdDir, backupDir string, oldRulesV4 []byte, now time.Time) ([]model.Change, []byte, error) {
	if !validName(c.Name) || c.Name == "." || c.Name == ".." {
		return nil, nil, fmt.Errorf("invalid client name %q", c.Name)
	}
	if len(c.Unconvertible) > 0 {
		return nil, nil, errors.New("client has rules that cannot be converted; nothing to take over")
	}
	if len(c.Lines) == 0 {
		return nil, nil, errors.New("no rules to take over")
	}
	for _, t := range c.Access.Targets {
		if err := ValidateTarget(t); err != nil {
			return nil, nil, fmt.Errorf("target %s: %w", t.IP, err)
		}
	}
	var cmds []model.Change
	for _, rl := range c.Lines {
		table, chain, spec, err := checkTakeoverLine(rl)
		if err != nil {
			return nil, nil, err
		}
		args := append([]string{"iptables", "-w", "-t", table, "-D", chain}, spec...)
		cmds = append(cmds, model.Change{
			Kind: "command", Args: args, TolerateExit1: true,
			Summary: fmt.Sprintf("Remove hand-written rule from %s/%s: %s", table, chain, strings.Join(spec, " ")),
		})
	}
	newRules, err := removeLines(oldRulesV4, c.Lines)
	if err != nil {
		return nil, nil, err
	}

	ccdPath := path.Join(ccdDir, c.Name)
	var out []model.Change
	var cc openvpn.CCD
	old, err := fsys.ReadFile(ccdPath)
	switch {
	case err == nil:
		out = append(out, model.Change{
			Kind: "write", Path: path.Join(backupDir, "ccd-"+c.Name+"."+now.Format("20060102-150405")),
			Content: string(old), Perm: fs.FileMode(0o600), Summary: "Back up " + ccdPath,
		})
		cc = openvpn.ParseCCD(old)
	case errors.Is(err, fs.ErrNotExist):
	default:
		return nil, nil, fmt.Errorf("read %s: %w", ccdPath, err)
	}
	if !cc.VPNIP.IsValid() {
		cc.VPNIP, cc.Mask = c.VPNIP, "255.255.255.0"
	}
	cc.SplitTunnel = true
	cc.Routes = targetIPs(c.Access.Targets)
	out = append(out, cmds...)
	out = append(out, model.Change{
		Kind: "write", Path: ccdPath, Content: string(cc.Render()), Perm: fs.FileMode(0o644),
		Summary: "Set split tunnel with routes to the allowed targets in " + ccdPath,
	})
	return out, newRules, nil
}

func targetIPs(ts []model.Target) []netip.Addr {
	seen := map[netip.Addr]bool{}
	var ips []netip.Addr
	for _, t := range ts {
		if !seen[t.IP] {
			seen[t.IP] = true
			ips = append(ips, t.IP)
		}
	}
	sort.Slice(ips, func(i, j int) bool { return ips[i].Less(ips[j]) })
	return ips
}

// removeLines drops each wanted line from its table section outside the
// lazypivpn block; every line must occur exactly once.
func removeLines(rulesV4 []byte, want []RuleLine) ([]byte, error) {
	need := map[RuleLine]int{}
	for _, w := range want {
		need[w]++
		if need[w] > 1 {
			return nil, fmt.Errorf("rule listed twice: %s", w.Line)
		}
	}
	lines := strings.SplitAfter(string(rulesV4), "\n")
	drop := make([]bool, len(lines))
	found := map[RuleLine]int{}
	table, inBlock := "", false
	for i, raw := range lines {
		l := strings.TrimRight(raw, "\r\n")
		switch t := strings.TrimSpace(l); {
		case t == beginMarker:
			inBlock = true
		case t == endMarker:
			inBlock = false
		case inBlock:
		case strings.HasPrefix(l, "*"):
			table = strings.TrimPrefix(l, "*")
		case l == "COMMIT":
			table = ""
		default:
			rl := RuleLine{table, l}
			if need[rl] > 0 {
				found[rl]++
				drop[i] = true
			}
		}
	}
	for _, w := range want {
		if found[w] != 1 {
			return nil, fmt.Errorf("rule found %d times in %s table of rules.v4 (need exactly 1): %s", found[w], w.Table, w.Line)
		}
	}
	var buf bytes.Buffer
	for i, l := range lines {
		if !drop[i] {
			buf.WriteString(l)
		}
	}
	return buf.Bytes(), nil
}
