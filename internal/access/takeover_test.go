package access

import (
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Menno-Gijzen/LazyPiVPN/internal/model"
	"github.com/Menno-Gijzen/LazyPiVPN/internal/openvpn"
	"github.com/Menno-Gijzen/LazyPiVPN/internal/sys"
)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("../../testdata/takeover/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

var tkClients = map[string]netip.Addr{
	"alice-phone":  netip.MustParseAddr("10.8.0.3"),
	"bob-laptop":   netip.MustParseAddr("10.8.0.2"),
	"guest-tablet": netip.MustParseAddr("10.8.0.6"),
}

func byName(cs []Candidate, name string) *Candidate {
	for i := range cs {
		if cs[i].Name == name {
			return &cs[i]
		}
	}
	return nil
}

func TestDetect_ConvertsAllowAndDrop(t *testing.T) {
	cs := Detect(fixture(t, "rules.v4"), "LAZYPIVPN", "tun0", tkClients)
	c := byName(cs, "guest-tablet")
	if c == nil {
		t.Fatalf("no guest-tablet candidate: %+v", cs)
	}
	if !c.Access.Limited || len(c.Access.Targets) != 1 || c.Access.Targets[0].IP != netip.MustParseAddr("192.0.2.20") {
		t.Fatalf("access = %+v", c.Access)
	}
	if len(c.Lines) != 3 || len(c.Unconvertible) != 0 {
		t.Fatalf("lines=%v unconv=%v", c.Lines, c.Unconvertible)
	}
	for _, l := range c.Lines {
		if l.Table != "filter" {
			t.Errorf("table = %q", l.Table)
		}
	}
}

func TestDetect_MangleShape(t *testing.T) { // R1 + R2: real-world shape
	cs := Detect(fixture(t, "rules.v4"), "LAZYPIVPN", "tun0", tkClients)
	c := byName(cs, "bob-laptop")
	if c == nil {
		t.Fatalf("no bob-laptop candidate: %+v", cs)
	}
	if !c.Access.Limited || len(c.Access.Targets) != 1 {
		t.Fatalf("access = %+v", c.Access)
	}
	tg := c.Access.Targets[0]
	if tg.IP != netip.MustParseAddr("192.0.2.20") || tg.Proto != "tcp" || len(tg.Ports) != 1 || tg.Ports[0] != 8443 || tg.Label != "" {
		t.Fatalf("target = %+v", tg)
	}
	if len(c.Lines) != 2 || len(c.Unconvertible) != 0 {
		t.Fatalf("lines=%v unconv=%v", c.Lines, c.Unconvertible)
	}
	for _, l := range c.Lines {
		if l.Table != "mangle" {
			t.Errorf("table = %q", l.Table)
		}
	}
}

func detectOne(t *testing.T, rules string) *Candidate {
	t.Helper()
	src := "*filter\n:FORWARD DROP [0:0]\n" + rules + "COMMIT\n"
	cs := Detect([]byte(src), "LAZYPIVPN", "tun0", tkClients)
	if len(cs) != 1 {
		t.Fatalf("candidates = %+v", cs)
	}
	return &cs[0]
}

func TestDetect_PortsAndMultiport(t *testing.T) {
	c := detectOne(t, `-A FORWARD -s 10.8.0.6/32 -d 192.0.2.20/32 -p tcp --dport 443 -j ACCEPT
-A FORWARD -s 10.8.0.6 -d 192.0.2.21 -p tcp -m multiport --dports 80,443 -j ACCEPT
-A FORWARD -s 10.8.0.6/32 -j DROP
`)
	if len(c.Unconvertible) != 0 || len(c.Access.Targets) != 2 {
		t.Fatalf("%+v", c)
	}
	a, b := c.Access.Targets[0], c.Access.Targets[1]
	if a.Proto != "tcp" || len(a.Ports) != 1 || a.Ports[0] != 443 {
		t.Errorf("a = %+v", a)
	}
	if b.Proto != "tcp" || len(b.Ports) != 2 || b.Ports[0] != 80 || b.Ports[1] != 443 {
		t.Errorf("b = %+v", b)
	}
}

func TestDetect_ShapeOptions(t *testing.T) { // R2
	c := detectOne(t, `-A FORWARD -i tun0 -s 10.8.0.6/32 -d 192.0.2.20 -p udp -m udp --dport 53 -m comment --comment "dns only" -j ACCEPT
-A FORWARD -s 10.8.0.6/32 -m comment --comment x -j REJECT --reject-with icmp-port-unreachable
`)
	if len(c.Unconvertible) != 0 || len(c.Lines) != 2 || !c.Access.Limited {
		t.Fatalf("%+v", c)
	}
	if tg := c.Access.Targets[0]; tg.Proto != "udp" || tg.Ports[0] != 53 || tg.Label != "" {
		t.Errorf("target = %+v", tg)
	}
}

func TestDetect_UnconvertibleLeftAlone(t *testing.T) {
	cs := Detect(fixture(t, "rules-unconvertible.v4"), "LAZYPIVPN", "tun0", tkClients)
	if len(cs) != 2 {
		t.Fatalf("candidates = %+v", cs)
	}
	if cs[0].Name != "bob-laptop" || cs[1].Name != "guest-tablet" { // R7 deterministic
		t.Fatalf("order = %s, %s", cs[0].Name, cs[1].Name)
	}
	g := cs[1]
	if len(g.Lines) != 0 || len(g.Unconvertible) != 1 || !strings.Contains(g.Unconvertible[0].Line, "iprange") || g.Unconvertible[0].Table != "filter" {
		t.Fatalf("guest = %+v", g)
	}
	b := cs[0] // non-/32 destination
	if len(b.Lines) != 0 || len(b.Unconvertible) != 1 {
		t.Fatalf("bob = %+v", b)
	}
}

func TestDetect_UnconvertibleVariants(t *testing.T) {
	for _, l := range []string{
		"-A FORWARD -s 10.8.0.6/32 -j ACCEPT",                                          // allow-all
		"-A FORWARD -s 10.8.0.6/32 -d 192.0.2.20/32 -o eth0 -j ACCEPT",                 // -o
		"-A FORWARD -s 10.8.0.6/32 ! -d 192.0.2.20/32 -j ACCEPT",                       // negation
		"-A FORWARD -s 10.8.0.6/32 -d 192.0.2.20/32 -p tcp --dport 1:5 -j ACCEPT",      // range
		"-A FORWARD -s 10.8.0.6/32 -p tcp --dport 22 -j DROP",                          // narrow drop
		"-A FORWARD -s 10.8.0.6/32 -d 192.0.2.20/32 -j LOG",                            // other target
		"-A FORWARD -s 10.8.0.6/32 -d 192.0.2.20/32 -p icmp -j ACCEPT",                 // icmp
		`-A FORWARD -s 10.8.0.6/32 -d 192.0.2.20/32 -m comment --comment "x -j ACCEPT`, // bad quote
	} {
		cs := Detect([]byte("*filter\n"+l+"\nCOMMIT\n"), "LAZYPIVPN", "tun0", tkClients)
		if len(cs) != 1 || len(cs[0].Unconvertible) != 1 || len(cs[0].Lines) != 0 {
			t.Errorf("%q: %+v", l, cs)
		}
	}
}

func TestDetect_TargetWithoutDropIsUnconvertible(t *testing.T) {
	c := detectOne(t, "-A FORWARD -s 10.8.0.6/32 -d 192.0.2.20/32 -j ACCEPT\n")
	if len(c.Lines) != 0 || len(c.Unconvertible) != 1 {
		t.Fatalf("%+v", c)
	}
}

func TestDetect_IgnoresOwnBlockAndOtherClients(t *testing.T) {
	cs := Detect(fixture(t, "rules.v4"), "LAZYPIVPN", "tun0", tkClients)
	if byName(cs, "alice-phone") != nil {
		t.Errorf("own block picked up: %+v", cs)
	}
	for _, c := range cs {
		for _, l := range c.Lines {
			if strings.Contains(l.Line, "10.8.0.99") || strings.Contains(l.Line, "REDIRECT") {
				t.Errorf("unexpected line %v", l)
			}
		}
	}
	if len(cs) != 2 {
		t.Errorf("candidates = %d, want 2 (bob-laptop, guest-tablet)", len(cs))
	}
}

func TestDetect_ConntrackOnlyIsNotACandidate(t *testing.T) {
	cs := Detect([]byte("*filter\n-A FORWARD -s 10.8.0.6/32 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\nCOMMIT\n"), "LAZYPIVPN", "tun0", tkClients)
	if len(cs) != 0 {
		t.Fatalf("%+v", cs)
	}
}

// ---- TakeoverPlan ----

var tkNow = time.Date(2026, 12, 30, 10, 11, 12, 0, time.UTC)

func tkFS(t *testing.T, ccd string) (sys.FS, string) {
	t.Helper()
	root := t.TempDir()
	fsys := sys.FS{Root: root}
	if ccd != "" {
		if err := fsys.WriteFile("/etc/openvpn/ccd/guest-tablet", []byte(ccd), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return fsys, "/etc/openvpn/ccd"
}

func guestCandidate(t *testing.T) (Candidate, []byte) {
	rules := fixture(t, "rules.v4")
	c := byName(Detect(rules, "LAZYPIVPN", "tun0", tkClients), "guest-tablet")
	if c == nil {
		t.Fatal("no candidate")
	}
	return *c, rules
}

func TestTakeoverPlan_Order(t *testing.T) {
	c, rules := guestCandidate(t)
	fsys, ccdDir := tkFS(t, "ifconfig-push 10.8.0.6 255.255.255.0\nkeepalive 10 60\n")
	tk, err := TakeoverPlan(c, fsys, ccdDir, "/var/backups/lazypivpn", rules, tkNow)
	if err != nil {
		t.Fatal(err)
	}
	newRules := tk.NewRulesV4
	if tk.Backup == nil || len(tk.Removals) != 3 {
		t.Fatalf("plan = %+v", tk)
	}
	if bk := *tk.Backup; bk.Kind != "write" || bk.Path != "/var/backups/lazypivpn/ccd-guest-tablet.20261230-101112" ||
		bk.Perm != 0o600 || !strings.Contains(bk.Content, "keepalive 10 60") {
		t.Errorf("backup = %+v", bk)
	}
	want := []string{
		"iptables -w -t filter -D FORWARD -s 10.8.0.6/32 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
		"iptables -w -t filter -D FORWARD -s 10.8.0.6/32 -d 192.0.2.20/32 -j ACCEPT",
		"iptables -w -t filter -D FORWARD -s 10.8.0.6/32 -j DROP",
	}
	for i, w := range want {
		g := tk.Removals[i]
		if g.Kind != "command" || strings.Join(g.Args, " ") != w || !g.TolerateExit1 {
			t.Errorf("removal %d = %+v", i, g)
		}
	}
	cc := tk.CCD
	if cc.Kind != "write" || cc.Path != "/etc/openvpn/ccd/guest-tablet" {
		t.Fatalf("ccd write = %+v", cc)
	}
	parsed := openvpn.ParseCCD([]byte(cc.Content))
	if !parsed.SplitTunnel || len(parsed.Routes) != 1 || parsed.Routes[0] != netip.MustParseAddr("192.0.2.20") ||
		parsed.VPNIP != netip.MustParseAddr("10.8.0.6") || len(parsed.Other) != 1 || parsed.Other[0] != "keepalive 10 60" {
		t.Errorf("ccd = %+v", parsed)
	}
	// newRulesV4: exactly the 3 lines gone, everything else intact.
	for _, l := range c.Lines {
		if strings.Contains(string(newRules), l.Line) {
			t.Errorf("line not removed: %s", l.Line)
		}
	}
	if len(newRules) >= len(rules) || strings.Count(string(rules), "\n")-strings.Count(string(newRules), "\n") != 3 {
		t.Errorf("removed != 3 lines")
	}
	for _, keep := range []string{"10.8.0.99/32 -j DROP", "lazypivpn:alice-phone", "bob-media-only", "REDIRECT"} {
		if !strings.Contains(string(newRules), keep) {
			t.Errorf("lost %q", keep)
		}
	}
}

func TestTakeoverPlan_MangleTableInArgv(t *testing.T) {
	rules := fixture(t, "rules.v4")
	c := *byName(Detect(rules, "LAZYPIVPN", "tun0", tkClients), "bob-laptop")
	fsys := sys.FS{Root: t.TempDir()}
	tk, err := TakeoverPlan(c, fsys, "/etc/openvpn/ccd", "/b", rules, tkNow)
	if err != nil {
		t.Fatal(err)
	}
	newRules := tk.NewRulesV4
	if tk.Backup != nil || len(tk.Removals) != 2 { // no ccd file: no backup
		t.Fatalf("plan = %+v", tk)
	}
	got := strings.Join(tk.Removals[0].Args, " ")
	if got != "iptables -w -t mangle -D PREROUTING -s 10.8.0.2/32 -d 192.0.2.20/32 -i tun0 -p tcp -m tcp --dport 8443 -m comment --comment bob-media-only -j ACCEPT" {
		t.Errorf("argv = %s", got)
	}
	if strings.Contains(string(newRules), "bob-media-only") || !strings.Contains(string(newRules), "*mangle\n:PREROUTING ACCEPT [0:0]\nCOMMIT") {
		t.Errorf("mangle section wrong:\n%s", newRules)
	}
	parsed := openvpn.ParseCCD([]byte(tk.CCD.Content))
	if parsed.VPNIP != c.VPNIP || !parsed.SplitTunnel {
		t.Errorf("new ccd = %+v", parsed)
	}
}

func TestTakeoverPlan_Errors(t *testing.T) {
	c, rules := guestCandidate(t)
	fsys, ccdDir := tkFS(t, "")
	call := func(c Candidate, rules []byte) error {
		_, err := TakeoverPlan(c, fsys, ccdDir, "/b", rules, tkNow)
		return err
	}
	bad := c
	bad.Name = "../etc/passwd"
	if call(bad, rules) == nil {
		t.Error("path traversal name accepted")
	}
	bad = c
	bad.Lines = nil
	if call(bad, rules) == nil {
		t.Error("empty Lines accepted")
	}
	bad = c
	bad.Unconvertible = []RuleLine{{"filter", "-A FORWARD -s 10.8.0.6/32 -j LOG"}}
	if call(bad, rules) == nil {
		t.Error("unconvertible accepted")
	}
	// line missing from rules.v4
	if call(c, []byte("*filter\nCOMMIT\n")) == nil {
		t.Error("missing line accepted")
	}
	// line present twice
	dup := strings.Replace(string(rules), "-A FORWARD -s 10.8.0.6/32 -j DROP\n", "-A FORWARD -s 10.8.0.6/32 -j DROP\n-A FORWARD -s 10.8.0.6/32 -j DROP\n", 1)
	if call(c, []byte(dup)) == nil {
		t.Error("duplicated line accepted")
	}
	// line only present in another table
	other := RuleLine{"mangle", c.Lines[2].Line}
	bad = c
	bad.Lines = []RuleLine{c.Lines[0], c.Lines[1], other}
	if call(bad, rules) == nil {
		t.Error("wrong-table line accepted")
	}
}

func TestTakeoverPlan_UnsafeTokens(t *testing.T) { // R6
	_, rules := guestCandidate(t)
	fsys, ccdDir := tkFS(t, "")
	base := Candidate{Name: "guest-tablet", VPNIP: netip.MustParseAddr("10.8.0.6"),
		Access: model.Access{Limited: true}}
	for name, rl := range map[string]RuleLine{
		"nat table":      {"nat", "-A PREROUTING -s 10.8.0.6/32 -j DROP"},
		"dash chain":     {"filter", "-A -FORWARD -s 10.8.0.6/32 -j DROP"},
		"quote in token": {"filter", `-A FORWARD -s 10.8.0.6/32 -j DR'OP`},
		"newline":        {"filter", "-A FORWARD -s 10.8.0.6/32 -j DROP\n-A FORWARD -j ACCEPT"},
		"not -A":         {"filter", "-I FORWARD -s 10.8.0.6/32 -j DROP"},
		"bad table":      {"-t", "-A FORWARD -s 10.8.0.6/32 -j DROP"},
	} {
		c := base
		c.Lines = []RuleLine{rl}
		if _, err := TakeoverPlan(c, fsys, ccdDir, "/b", rules, tkNow); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestDetect_OrderAndPlacement(t *testing.T) { // I1
	acc := "-A FORWARD -s 10.8.0.6/32 -d 192.0.2.20/32 -j ACCEPT\n"
	drop := "-A FORWARD -s 10.8.0.6/32 -j DROP\n"
	ct := "-A FORWARD -s 10.8.0.6/32 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\n"
	for name, src := range map[string]string{
		"drop before accept":    "*filter\n" + drop + acc + "COMMIT\n",
		"two terminals":         "*filter\n" + acc + drop + drop + "COMMIT\n",
		"accept without drop":   "*filter\n" + acc + "COMMIT\n",
		"different tables":      "*filter\n" + acc + "COMMIT\n*mangle\n-A PREROUTING -s 10.8.0.6/32 -j DROP\nCOMMIT\n",
		"different chains":      "*filter\n" + acc + "COMMIT\n*raw\n-A PREROUTING -s 10.8.0.6/32 -j DROP\nCOMMIT\n",
		"conntrack other chain": "*filter\n" + acc + "-A INPUT -s 10.8.0.6/32 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\n" + drop + "COMMIT\n",
	} {
		cs := Detect([]byte(src), "LAZYPIVPN", "tun0", tkClients)
		if len(cs) != 1 || len(cs[0].Lines) != 0 || len(cs[0].Unconvertible) == 0 || cs[0].Access.Limited || len(cs[0].Access.Targets) != 0 {
			t.Errorf("%s: %+v", name, cs)
		}
	}
	// conntrack anywhere in the chain, before or after, is fine
	for _, src := range []string{
		"*filter\n" + ct + acc + drop + "COMMIT\n",
		"*filter\n" + acc + drop + ct + "COMMIT\n",
	} {
		cs := Detect([]byte(src), "LAZYPIVPN", "tun0", tkClients)
		if len(cs) != 1 || len(cs[0].Lines) != 3 || len(cs[0].Unconvertible) != 0 || !cs[0].Access.Limited {
			t.Errorf("%+v", cs)
		}
	}
}

func TestDetect_VPNDeviceOnly(t *testing.T) { // I2
	src := "*mangle\n-A PREROUTING -s 10.8.0.6/32 -i tun0 -j DROP\nCOMMIT\n"
	if cs := Detect([]byte(src), "LAZYPIVPN", "tun0", tkClients); len(cs) != 1 || len(cs[0].Lines) != 1 {
		t.Errorf("tun0: %+v", cs)
	}
	if cs := Detect([]byte(src), "LAZYPIVPN", "tun1", tkClients); len(cs) != 1 || len(cs[0].Lines) != 0 || len(cs[0].Unconvertible) != 1 {
		t.Errorf("dev mismatch: %+v", cs)
	}
}
