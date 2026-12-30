package access

import (
	"bytes"
	"net/netip"
	"os"
	"reflect"
	"strings"
	"testing"

	"lazypivpn/internal/model"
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
	return RenderBlock("LAZYPIVPN", "LAZYPIVPN-IN", "tun0", all), want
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
	got, err := ParseBlock(out, "LAZYPIVPN")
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
	out3, err := ReplaceBlock(out, RenderBlock("LAZYPIVPN", "LAZYPIVPN-IN", "tun0", nil))
	if err != nil {
		t.Fatal(err)
	}
	m, _ := ParseBlock(out3, "LAZYPIVPN")
	if len(m) != 0 || strings.Count(string(out3), "# BEGIN lazypivpn") != 1 {
		t.Errorf("replace: %v", m)
	}
}

func TestReplaceBlock_Errors(t *testing.T) {
	if _, err := ReplaceBlock([]byte("*nat\nCOMMIT\n"), "# BEGIN lazypivpn\n# END lazypivpn\n"); err == nil {
		t.Error("no *filter accepted")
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
	m, err := ParseBlock(orig, "LAZYPIVPN")
	if err != nil || len(m) != 0 {
		t.Fatalf("m=%v err=%v", m, err)
	}
	bad := "*filter\n# BEGIN lazypivpn\n-A LAZYPIVPN -s 10.8.0.6/32 -m comment --comment \"lazypivpn:x -j DROP\n# END lazypivpn\nCOMMIT\n"
	if _, err := ParseBlock([]byte(bad), "LAZYPIVPN"); err == nil {
		t.Error("unterminated quote accepted")
	}
}
