package access

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/Menno-Gijzen/LazyPiVPN/internal/model"
)

func buildBlock(t *testing.T) (string, map[string]model.Access) {
	t.Helper()
	pi := []netip.Addr{ip("192.0.2.10")}
	want := map[string]model.Access{
		"guest-tablet": {Limited: true, Targets: []model.Target{
			{IP: ip("192.0.2.20")},
			{IP: ip("192.0.2.30"), Proto: "tcp", Ports: []uint16{80, 443}, Label: "Home Assistant"},
			{IP: ip("192.0.2.10"), Proto: "udp", Ports: []uint16{53}},
		}},
		"bob-laptop": {Limited: true},
	}
	var all []Rule
	for _, n := range []string{"guest-tablet", "bob-laptop"} {
		a := want[n]
		addr := ip("10.8.0.6")
		if n == "bob-laptop" {
			addr = ip("10.8.0.7")
		}
		r, err := RulesFor("LAZYPIVPN", "LAZYPIVPN-IN", n, addr, a, pi)
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, r...)
	}
	blk, err := RenderBlock("LAZYPIVPN", "LAZYPIVPN-IN", "tun0", all, DockerNone)
	if err != nil {
		t.Fatal(err)
	}
	return blk, canon(want)
}

// canon returns want with every client's targets in canonical order.
func canon(m map[string]model.Access) map[string]model.Access {
	out := map[string]model.Access{}
	for n, a := range m {
		a.Targets = append([]model.Target(nil), a.Targets...)
		sortTargets(a.Targets)
		out[n] = a
	}
	return out
}

func TestRenderBlock_Shape(t *testing.T) {
	b, _ := buildBlock(t)
	lines := strings.Split(strings.TrimSuffix(b, "\n"), "\n")
	if lines[0] != "# BEGIN lazypivpn" || lines[len(lines)-1] != "# END lazypivpn" {
		t.Fatalf("markers: %q", b)
	}
	for i, w := range []string{":LAZYPIVPN - [0:0]", ":LAZYPIVPN-IN - [0:0]", "-I FORWARD 1 -i tun0 -j LAZYPIVPN", "-I INPUT 1 -i tun0 -j LAZYPIVPN-IN"} {
		if lines[i+1] != w {
			t.Errorf("line %d = %q want %q", i+1, lines[i+1], w)
		}
	}
	if !strings.Contains(b, `-A LAZYPIVPN -s 10.8.0.6/32 -d 192.0.2.30/32 -p tcp -m multiport --dports 80,443 -m comment --comment "lazypivpn:guest-tablet:Home Assistant" -j ACCEPT`) {
		t.Errorf("block:\n%s", b)
	}
}

func TestBlock_RoundTrip(t *testing.T) {
	orig, err := os.ReadFile("../../testdata/rules.v4")
	if err != nil {
		t.Fatal(err)
	}
	block, want := buildBlock(t)
	out, err := ReplaceBlock(orig, block)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseBlock(out, "LAZYPIVPN", "LAZYPIVPN-IN")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
	// block sits inside *filter, before its COMMIT, not *raw's
	s := string(out)
	fi := strings.Index(s, "*filter")
	bi := strings.Index(s, "# BEGIN lazypivpn")
	ei := strings.Index(s, "# END lazypivpn")
	ci := strings.Index(s[fi:], "\nCOMMIT\n") + fi
	if !(fi < bi && bi < ei && ei < ci) {
		t.Errorf("block misplaced: filter=%d begin=%d end=%d commit=%d", fi, bi, ei, ci)
	}
	if strings.Index(s, "COMMIT") > fi {
		t.Error("expected *raw COMMIT before *filter")
	}
	// idempotent
	out2, err := ReplaceBlock(out, block)
	if err != nil || !bytes.Equal(out, out2) {
		t.Errorf("not idempotent err=%v", err)
	}
	if strings.Count(string(out2), "# BEGIN lazypivpn") != 1 {
		t.Error("multiple blocks")
	}
	// outside bytes unchanged: removing the block restores the original
	rm := string(out)[:bi] + string(out)[ei+len("# END lazypivpn\n"):]
	if rm != string(orig) {
		t.Errorf("outside bytes changed")
	}
	// replacing with a different block keeps one block and the outside bytes
	empty, err := RenderBlock("LAZYPIVPN", "LAZYPIVPN-IN", "tun0", nil, DockerNone)
	if err != nil {
		t.Fatal(err)
	}
	out3, err := ReplaceBlock(out, empty)
	if err != nil {
		t.Fatal(err)
	}
	m, _ := ParseBlock(out3, "LAZYPIVPN", "LAZYPIVPN-IN")
	if len(m) != 0 || strings.Count(string(out3), "# BEGIN lazypivpn") != 1 {
		t.Errorf("replace: %v", m)
	}
}

func TestReplaceBlock_Errors(t *testing.T) {
	if _, err := ReplaceBlock([]byte("*nat\nCOMMIT\n*filter \nCOMMIT\n"), "# BEGIN lazypivpn\n# END lazypivpn\n"); err == nil {
		t.Error("odd *filter line accepted")
	}
	if _, err := ReplaceBlock([]byte("*filter\n:INPUT ACCEPT [0:0]\n"), "x\n"); err == nil {
		t.Error("no COMMIT accepted")
	}
	if _, err := ReplaceBlock([]byte("*filter\n# BEGIN lazypivpn\nCOMMIT\n"), "x\n"); err == nil {
		t.Error("unterminated block accepted")
	}
}

func TestParseBlock_NoBlockAndQuoting(t *testing.T) {
	orig, _ := os.ReadFile("../../testdata/rules.v4")
	m, err := ParseBlock(orig, "LAZYPIVPN", "LAZYPIVPN-IN")
	if err != nil || len(m) != 0 {
		t.Fatalf("m=%v err=%v", m, err)
	}
	bad := "*filter\n# BEGIN lazypivpn\n-A LAZYPIVPN -s 10.8.0.6/32 -m comment --comment \"lazypivpn:x -j DROP\n# END lazypivpn\nCOMMIT\n"
	if _, err := ParseBlock([]byte(bad), "LAZYPIVPN", "LAZYPIVPN-IN"); err == nil {
		t.Error("unterminated quote accepted")
	}
}

func TestRenderBlock_DockerUser(t *testing.T) {
	without, _ := RenderBlock("LAZYPIVPN", "LAZYPIVPN-IN", "tun0", nil, DockerNone)
	if strings.Contains(without, "DOCKER-USER") {
		t.Errorf("unexpected DOCKER-USER:\n%s", without)
	}
	with, err := RenderBlock("LAZYPIVPN", "LAZYPIVPN-IN", "tun0", nil, DockerJump)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(with, "\n-I DOCKER-USER 1 -i tun0 -j LAZYPIVPN\n") {
		t.Errorf("missing DOCKER-USER jump:\n%s", with)
	}
}

func TestHasDockerUser(t *testing.T) {
	orig, _ := os.ReadFile("../../testdata/rules.v4")
	if !HasDockerUser(orig) {
		t.Error("fixture declares :DOCKER-USER in *filter")
	}
	if HasDockerUser([]byte("*filter\n:INPUT DROP [0:0]\nCOMMIT\n")) {
		t.Error("false positive")
	}
	if HasDockerUser([]byte("*nat\n:DOCKER-USER - [0:0]\nCOMMIT\n*filter\nCOMMIT\n")) {
		t.Error("only *filter counts")
	}
}

func TestRenderBlock_RejectsUnsafeTokens(t *testing.T) {
	bad := []Rule{
		{Chain: "LAZYPIVPN", Spec: []string{"-s", "10.8.0.2/32 -j ACCEPT", "-j", "DROP"}},
		{Chain: "LAZYPIVPN", Spec: []string{"-s", "10.8.0.2/32\n-A INPUT", "-j", "DROP"}},
		{Chain: "LAZYPIVPN", Spec: []string{"-s", `"x`, "-j", "DROP"}},
		{Chain: "LAZYPIVPN", Spec: []string{"-m", "comment", "--comment", "a\"b", "-j", "DROP"}},
		{Chain: "LAZYPIVPN", Spec: []string{"-m", "comment", "--comment", "a\nb", "-j", "DROP"}},
		{Chain: "LAZYPIVPN", Spec: []string{"-m", "comment", "--comment"}},
		{Chain: "INPUT", Spec: []string{"-j", "DROP"}}, // not an own chain
		{Chain: "LAZYPIVPN", Spec: nil},
	}
	for i, r := range bad {
		if _, err := RenderBlock("LAZYPIVPN", "LAZYPIVPN-IN", "tun0", []Rule{r}, DockerNone); err == nil {
			t.Errorf("case %d accepted by RenderBlock", i)
		}
		if _, err := LivePlan("LAZYPIVPN", "LAZYPIVPN-IN", []Rule{r}); err == nil {
			t.Errorf("case %d accepted by LivePlan", i)
		}
	}
	ok := Rule{Chain: "LAZYPIVPN", Spec: []string{"-m", "comment", "--comment", "lazypivpn:x:two words", "-j", "DROP"}}
	if _, err := RenderBlock("LAZYPIVPN", "LAZYPIVPN-IN", "tun0", []Rule{ok}, DockerNone); err != nil {
		t.Errorf("spaces in comment rejected: %v", err)
	}
}

func TestRenderBlock_RejectsUnsafeNames(t *testing.T) {
	for _, c := range [][3]string{
		{"-X", "LAZYPIVPN-IN", "tun0"},
		{"LAZYPIVPN", "-F", "tun0"},
		{"LAZYPIVPN", "LAZYPIVPN-IN", "-o"},
		{"LAZYPIVPN", "LAZYPIVPN-IN", "tun0 -j ACCEPT"},
		{"LAZYPIVPN", "LAZYPIVPN-IN", ""},
		{"", "LAZYPIVPN-IN", "tun0"},
	} {
		if _, err := RenderBlock(c[0], c[1], c[2], nil, DockerNone); err == nil {
			t.Errorf("%v accepted", c)
		}
	}
}

func TestParseBlock_CanonicalOrder(t *testing.T) {
	blk := "*filter\n# BEGIN lazypivpn\n" +
		"-A C -s 10.8.0.6/32 -d 192.0.2.30/32 -p udp -m multiport --dports 53 -m comment --comment lazypivpn:x -j ACCEPT\n" +
		"-A C -s 10.8.0.6/32 -d 192.0.2.30/32 -p tcp -m multiport --dports 443 -m comment --comment lazypivpn:x -j ACCEPT\n" +
		"-A C -s 10.8.0.6/32 -d 192.0.2.30/32 -p tcp -m multiport --dports 80 -m comment --comment lazypivpn:x -j ACCEPT\n" +
		"-A C -s 10.8.0.6/32 -d 192.0.2.20/32 -m comment --comment lazypivpn:x -j ACCEPT\n" +
		"-A C -s 10.8.0.6/32 -m comment --comment lazypivpn:x -j DROP\n" +
		"# END lazypivpn\nCOMMIT\n"
	m, err := ParseBlock([]byte(blk), "C", "C-IN")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, tg := range m["x"].Targets {
		got = append(got, tg.IP.String()+"/"+tg.Proto+"/"+strings.Trim(strings.Join(strings.Fields(strings.Trim(fmt.Sprint(tg.Ports), "[]")), ","), ","))
	}
	want := "192.0.2.20//,192.0.2.30/tcp/80,192.0.2.30/tcp/443,192.0.2.30/udp/53"
	if strings.Join(got, ",") != want {
		t.Errorf("order %v", got)
	}
}

func TestParseBlock_CustomInChain(t *testing.T) {
	blk := "*filter\n# BEGIN lazypivpn\n" +
		"-A FW -s 10.8.0.6/32 -m comment --comment lazypivpn:x -j DROP\n" +
		"-A MYIN -s 10.8.0.6/32 -d 192.0.2.10/32 -m comment --comment lazypivpn:x -j ACCEPT\n" +
		"-A MYIN -s 10.8.0.6/32 -m comment --comment lazypivpn:x -j DROP\n" +
		"# END lazypivpn\nCOMMIT\n"
	m, err := ParseBlock([]byte(blk), "FW", "MYIN")
	if err != nil {
		t.Fatal(err)
	}
	if len(m["x"].Targets) != 1 || !m["x"].Limited {
		t.Errorf("got %+v", m)
	}
}

func TestParseBlock_Validates(t *testing.T) {
	wrap := func(lines ...string) []byte {
		return []byte("*filter\n# BEGIN lazypivpn\n" + strings.Join(lines, "\n") + "\n# END lazypivpn\nCOMMIT\n")
	}
	drop := "-A C -s 10.8.0.6/32 -m comment --comment lazypivpn:x -j DROP"
	cases := map[string][]byte{
		"targets but no DROP": wrap("-A C -s 10.8.0.6/32 -d 192.0.2.20/32 -m comment --comment lazypivpn:x -j ACCEPT"),
		"proto without ports": wrap("-A C -s 10.8.0.6/32 -d 192.0.2.20/32 -p tcp -m comment --comment lazypivpn:x -j ACCEPT", drop),
		"multicast target":    wrap("-A C -s 10.8.0.6/32 -d 224.0.0.1/32 -m comment --comment lazypivpn:x -j ACCEPT", drop),
		"bad label":           wrap("-A C -s 10.8.0.6/32 -d 192.0.2.20/32 -m comment --comment lazypivpn:x:a;b -j ACCEPT", drop),
		"zero port":           wrap("-A C -s 10.8.0.6/32 -d 192.0.2.20/32 -p tcp -m multiport --dports 0 -m comment --comment lazypivpn:x -j ACCEPT", drop),
	}
	for n, b := range cases {
		if _, err := ParseBlock(b, "C", "C-IN"); err == nil {
			t.Errorf("%s accepted", n)
		}
	}
	// a DROP-only (no targets) client is fine
	if _, err := ParseBlock(wrap(drop), "C", "C-IN"); err != nil {
		t.Error(err)
	}
}

func TestReplaceBlock_MarkersOutsideFilter(t *testing.T) {
	in := "*nat\n# BEGIN lazypivpn\n# END lazypivpn\nCOMMIT\n*filter\nCOMMIT\n"
	if _, err := ReplaceBlock([]byte(in), "# BEGIN lazypivpn\n# END lazypivpn\n"); err == nil {
		t.Error("block in *nat accepted")
	}
}

// savedRules is what "netfilter-persistent save" (iptables-save) writes while
// the tool's chains are live: no "#" markers, the chains and jumps as plain
// lines, the jumps first in their parent chains.
const savedRules = `# Generated by iptables-save v1.8.9 on Tue Dec 29 10:00:00 2026
*filter
:INPUT DROP [0:0]
:FORWARD DROP [0:0]
:OUTPUT ACCEPT [0:0]
:DOCKER-USER - [0:0]
:LAZYPIVPN - [0:0]
:LAZYPIVPN-IN - [0:0]
-A INPUT -i tun0 -j LAZYPIVPN-IN
-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT
-A FORWARD -i tun0 -j LAZYPIVPN
-A FORWARD -j DOCKER-USER
-A DOCKER-USER -i tun0 -j LAZYPIVPN
-A DOCKER-USER -j RETURN
-A LAZYPIVPN -s 10.8.0.6/32 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A LAZYPIVPN -s 10.8.0.6/32 -d 192.0.2.20/32 -p tcp -m multiport --dports 80,443 -m comment --comment "lazypivpn:guest-tablet:nas" -j ACCEPT
-A LAZYPIVPN -s 10.8.0.6/32 -m comment --comment lazypivpn:guest-tablet -j DROP
-A LAZYPIVPN-IN -s 10.8.0.6/32 -m comment --comment lazypivpn:guest-tablet -j DROP
COMMIT
# Completed on Tue Dec 29 10:00:00 2026
`

func TestCheckOutsideBlock(t *testing.T) {
	// a save of the live chains: no block at all, own lines everywhere
	if err := CheckOutsideBlock([]byte(savedRules), "LAZYPIVPN", "LAZYPIVPN-IN"); !errors.Is(err, ErrOutsideBlock) {
		t.Fatalf("saved live chains: %v", err)
	}
	// ... and the same with a (stale) block added back by a later plan
	blk, _ := RenderBlock("LAZYPIVPN", "LAZYPIVPN-IN", "tun0", nil, DockerJump)
	withBlock, err := ReplaceBlock([]byte(savedRules), blk)
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckOutsideBlock(withBlock, "LAZYPIVPN", "LAZYPIVPN-IN"); !errors.Is(err, ErrOutsideBlock) {
		t.Fatalf("saved lines next to a block: %v", err)
	}
	// each shape alone is caught
	base := "*filter\n:INPUT DROP [0:0]\n%s\n" + blk + "COMMIT\n"
	for _, l := range []string{
		":LAZYPIVPN - [0:0]", ":LAZYPIVPN-IN - [0:0]",
		"-A LAZYPIVPN -s 10.8.0.9/32 -j DROP", "-I LAZYPIVPN-IN 1 -s 10.8.0.9/32 -j DROP",
		"-A FORWARD -i tun0 -j LAZYPIVPN", "-A INPUT -i tun0 -j LAZYPIVPN-IN", "-A DOCKER-USER -i tun0 -g LAZYPIVPN",
	} {
		if err := CheckOutsideBlock([]byte(fmt.Sprintf(base, l)), "LAZYPIVPN", "LAZYPIVPN-IN"); !errors.Is(err, ErrOutsideBlock) {
			t.Errorf("%q not caught: %v", l, err)
		}
	}
	// clean files: only the block, or no block; similar names are not ours
	for _, l := range []string{
		"-A FORWARD -j LAZYPIVPN2", ":LAZYPIVPNX - [0:0]", `-A FORWARD -m comment --comment "-j LAZYPIVPN" -j ACCEPT`,
		"# -A FORWARD -j LAZYPIVPN (comment)",
	} {
		if err := CheckOutsideBlock([]byte(fmt.Sprintf(base, l)), "LAZYPIVPN", "LAZYPIVPN-IN"); err != nil {
			t.Errorf("%q flagged: %v", l, err)
		}
	}
	if err := CheckOutsideBlock([]byte("*filter\n:INPUT DROP [0:0]\nCOMMIT\n"), "LAZYPIVPN", "LAZYPIVPN-IN"); err != nil {
		t.Error(err)
	}
}

func TestBlockSources(t *testing.T) {
	in := "*filter\n-A LAZYPIVPN -s 10.8.0.99/32 -m comment --comment \"lazypivpn:outside\" -j DROP\n" +
		"# BEGIN lazypivpn\n:LAZYPIVPN - [0:0]\n" +
		"-A LAZYPIVPN -s 10.8.0.6/32 -m conntrack --ctstate ESTABLISHED,RELATED --ctdir REPLY -j ACCEPT\n" +
		"-A LAZYPIVPN -s 10.8.0.6/32 -d 192.0.2.20/32 -m comment --comment \"lazypivpn:guest-tablet:my nas\" -j ACCEPT\n" +
		"-A LAZYPIVPN -s 10.8.0.6/32 -m comment --comment \"lazypivpn:guest-tablet\" -j DROP\n" +
		"-A LAZYPIVPN-IN -s 10.8.0.5/32 -m comment --comment \"lazypivpn:guest-tablet\" -j DROP\n" +
		"# END lazypivpn\nCOMMIT\n"
	got, err := BlockSources([]byte(in), "LAZYPIVPN", "LAZYPIVPN-IN")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || len(got["guest-tablet"]) != 2 || got["guest-tablet"][0] != ip("10.8.0.5") || got["guest-tablet"][1] != ip("10.8.0.6") {
		t.Fatalf("%v", got)
	}
	if got, err := BlockSources([]byte("*filter\nCOMMIT\n"), "LAZYPIVPN", "LAZYPIVPN-IN"); err != nil || len(got) != 0 {
		t.Fatalf("no block: %v %v", got, err)
	}
}

// A fresh PiVPN saves only its *nat rule.
func TestReplaceBlock_AddsMissingFilterTable(t *testing.T) {
	const blk = "# BEGIN lazypivpn\n:C - [0:0]\n# END lazypivpn\n"
	for _, old := range []string{"*nat\n-A POSTROUTING -j MASQUERADE\nCOMMIT\n", "*nat\n-A POSTROUTING -j MASQUERADE\nCOMMIT"} {
		got, err := ReplaceBlock([]byte(old), blk)
		want := "*nat\n-A POSTROUTING -j MASQUERADE\nCOMMIT\n*filter\n" + blk + "COMMIT\n"
		if err != nil || string(got) != want {
			t.Fatalf("%v\n%s", err, got)
		}
		// the next change finds the block there
		again, err := ReplaceBlock(got, blk)
		if err != nil || string(again) != want {
			t.Errorf("second time: %v\n%s", err, again)
		}
	}
	// A second *filter table would wipe the first one at boot, so anything that
	// looks like one is refused.
	for _, old := range []string{"*filter\n:INPUT DROP [0:0]\n", "*filter \n:INPUT DROP [0:0]\nCOMMIT\n", " *filter\nCOMMIT\n"} {
		if got, err := ReplaceBlock([]byte(old), blk); err == nil {
			t.Errorf("%q accepted:\n%s", old, got)
		}
	}
}

// Docker runs, but rules.v4 was saved without its chain: the block must bring
// the chain, or the limits are gone for published ports after a reboot.
func TestRenderBlock_KeepsDockerJump(t *testing.T) {
	const noDocker = "*nat\nCOMMIT\n"
	if d := DockerUserFor([]byte(noDocker), false); d != DockerNone {
		t.Errorf("without Docker: %v", d)
	}
	blk, err := RenderBlock("C", "C-IN", "tun0", nil, DockerUserFor([]byte(noDocker), true))
	if err != nil {
		t.Fatal(err)
	}
	decl, jump := strings.Index(blk, "\n:DOCKER-USER - [0:0]\n"), strings.Index(blk, "\n-I DOCKER-USER 1 -i tun0 -j C\n")
	if decl < 0 || jump < decl {
		t.Fatalf("block:\n%s", blk)
	}
	file, err := ReplaceBlock([]byte(noDocker), blk)
	if err != nil {
		t.Fatal(err)
	}
	for _, live := range []bool{true, false} { // also while Docker is stopped
		if again, _ := RenderBlock("C", "C-IN", "tun0", nil, DockerUserFor(file, live)); again != blk {
			t.Errorf("live=%v changes the block:\n%s", live, again)
		}
	}
	// declared by the file itself: never twice
	declared := strings.Replace(string(file), "*filter\n", "*filter\n:DOCKER-USER - [0:0]\n", 1)
	if d := DockerUserFor([]byte(declared), true); d != DockerJump {
		t.Errorf("declared outside the block: %v", d)
	}
}
