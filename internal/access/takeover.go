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

	"github.com/Menno-Gijzen/LazyPiVPN/internal/model"
	"github.com/Menno-Gijzen/LazyPiVPN/internal/openvpn"
	"github.com/Menno-Gijzen/LazyPiVPN/internal/sys"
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
// outside the lazypivpn block and the tool's own chains. dev is the VPN
// device (server.conf "dev"): "-i" is only convertible when it equals dev.
// Candidates are sorted by name.
//
// A client converts only when its ACCEPT-to-target lines and exactly one
// blanket DROP/REJECT sit in the same (table, chain), every ACCEPT before the
// DROP (a conntrack ESTABLISHED,RELATED ACCEPT in that chain is ignored but
// still removed). Otherwise all of its lines are Unconvertible, so a
// conversion can never widen what the client may reach. Lines saved with
// counters ("[p:b] -A ...", iptables-save -c) are not scanned.
func Detect(rulesV4 []byte, chain, dev string, clients map[string]netip.Addr) []Candidate {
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
	type item struct {
		rl    RuleLine
		chain string
		kind  ruleKind
		tg    model.Target
	}
	type acc struct {
		items []item
		bad   []RuleLine // lines that did not classify
		vpnIP netip.Addr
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
		if !takeoverChains[ch] {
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
			a = &acc{vpnIP: ip}
			accs[name] = a
		}
		rl := RuleLine{Table: s.table, Line: s.line}
		kind, tg, err := classify(toks, ip, dev)
		if err == nil && kind == kindTerminal && !blanketChain(s.table, ch) {
			err = errors.New("blanket drop outside PREROUTING/FORWARD")
		}
		if broken {
			err = errors.New("unparsable line")
		}
		if err != nil {
			a.bad = append(a.bad, rl)
			return
		}
		a.items = append(a.items, item{rl, ch, kind, tg})
	})
	var out []Candidate
	for _, n := range names {
		a := accs[n]
		if a == nil {
			continue
		}
		c := Candidate{Name: n, VPNIP: a.vpnIP}
		var targets []model.Target
		terminals, policy := 0, 0
		for _, it := range a.items {
			switch it.kind {
			case kindTerminal:
				terminals++
				policy++
			case kindTarget:
				policy++
			}
		}
		if policy == 0 && len(a.bad) == 0 {
			continue // only conntrack lines: nothing to take over
		}
		ordered := terminals == 1
		var key string
		termAt := -1
		for i, it := range a.items {
			k := it.rl.Table + "/" + it.chain
			if key == "" {
				key = k
			} else if key != k {
				ordered = false
			}
			if it.kind == kindTerminal {
				termAt = i
			}
		}
		for i, it := range a.items {
			if it.kind == kindTarget {
				targets = append(targets, it.tg)
				if i > termAt {
					ordered = false
				}
			}
		}
		switch {
		case len(a.bad) > 0:
			c.Unconvertible = a.bad
		case !ordered:
			for _, it := range a.items {
				c.Unconvertible = append(c.Unconvertible, it.rl)
			}
		default:
			c.Access = model.Access{Limited: true, Targets: targets}
			sortTargets(c.Access.Targets)
			for _, it := range a.items {
				c.Lines = append(c.Lines, it.rl)
			}
		}
		out = append(out, c)
	}
	return out
}

// blanketChain: where a per-client blanket DROP/REJECT is a per-client limit.
func blanketChain(table, chain string) bool {
	return (chain == "PREROUTING" && (table == "raw" || table == "mangle")) ||
		(chain == "FORWARD" && table == "filter")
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
func classify(toks []string, ip netip.Addr, dev string) (ruleKind, model.Target, error) {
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
			if v, ok := next(); !ok || v != dev || !validIdent(v) {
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
		if ctOK || proto != "" || dst.IsValid() {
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

// Takeover is the plan for converting one candidate, in separately usable
// parts so the caller controls the order.
type Takeover struct {
	Backup     *model.Change  // ccd backup (0600); nil when there is no ccd file
	Removals   []model.Change // `iptables -w -t <table> -D <chain> <spec>`, TolerateExit1
	CCD        model.Change   // ccd re-rendered as split tunnel, Routes = target IPs
	NewRulesV4 []byte         // oldRulesV4 minus exactly the candidate's lines
}

// TakeoverPlan plans the conversion of a candidate's hand-written rules.
// NewRulesV4 is oldRulesV4 with exactly the candidate's lines removed; each
// must occur exactly once in its table section. Nothing is changed.
//
// core.PlanTakeover composes the apply order: Backup, PersistPlan's backup
// and --test (of NewRulesV4 with the regenerated block), LivePlan, HookPlan
// (the new limits are live first), Removals, CCD, PersistPlan's write. Without a ccd file the client is pinned to c.VPNIP
// with mask 255.255.255.0: the caller must pass an IP that is fixed (ccd or
// ipalloc), not a dynamic-pool address.
func TakeoverPlan(c Candidate, fsys sys.FS, ccdDir, backupDir string, oldRulesV4 []byte, now time.Time) (Takeover, error) {
	var t Takeover
	if !validName(c.Name) || c.Name == "." || c.Name == ".." {
		return t, fmt.Errorf("invalid client name %q", c.Name)
	}
	if len(c.Unconvertible) > 0 {
		return t, errors.New("client has rules that cannot be converted; nothing to take over")
	}
	if len(c.Lines) == 0 {
		return t, errors.New("no rules to take over")
	}
	for _, tg := range c.Access.Targets {
		if err := ValidateTarget(tg); err != nil {
			return t, fmt.Errorf("target %s: %w", tg.IP, err)
		}
	}
	for _, rl := range c.Lines {
		table, chain, spec, err := checkTakeoverLine(rl)
		if err != nil {
			return t, err
		}
		args := append([]string{"iptables", "-w", "-t", table, "-D", chain}, spec...)
		t.Removals = append(t.Removals, model.Change{
			Kind: "command", Args: args, TolerateExit1: true,
			Summary: fmt.Sprintf("Remove hand-written rule from %s/%s: %s", table, chain, strings.Join(spec, " ")),
		})
	}
	var err error
	if t.NewRulesV4, err = removeLines(oldRulesV4, c.Lines); err != nil {
		return Takeover{}, err
	}

	ccdPath := path.Join(ccdDir, c.Name)
	var cc openvpn.CCD
	old, err := fsys.ReadFile(ccdPath)
	switch {
	case err == nil:
		t.Backup = &model.Change{
			Kind: "write", Path: path.Join(backupDir, "ccd-"+c.Name+"."+now.Format("20060102-150405")),
			Content: string(old), Perm: fs.FileMode(0o600), Summary: "Back up " + ccdPath,
		}
		cc = openvpn.ParseCCD(old)
	case errors.Is(err, fs.ErrNotExist):
	default:
		return Takeover{}, fmt.Errorf("read %s: %w", ccdPath, err)
	}
	if !cc.VPNIP.IsValid() {
		cc.VPNIP, cc.Mask = c.VPNIP, "255.255.255.0"
	}
	cc.SplitTunnel = true
	cc.Routes = targetIPs(c.Access.Targets)
	t.CCD = model.Change{
		Kind: "write", Path: ccdPath, Content: string(cc.Render()), Perm: fs.FileMode(0o644),
		Summary: "Set split tunnel with routes to the allowed targets in " + ccdPath,
	}
	return t, nil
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
