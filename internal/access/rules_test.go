package access

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/Menno-Gijzen/LazyPiVPN/internal/model"
)

func ip(s string) netip.Addr { return netip.MustParseAddr(s) }

func TestValidateTarget(t *testing.T) {
	long := strings.Repeat("a", 33)
	many := make([]uint16, 16)
	for i := range many {
		many[i] = uint16(i + 1)
	}
	cases := []struct {
		name string
		t    model.Target
		ok   bool
	}{
		{"no ports", model.Target{IP: ip("192.0.2.20")}, true},
		{"tcp 443", model.Target{IP: ip("192.0.2.20"), Proto: "tcp", Ports: []uint16{443}}, true},
		{"label ok", model.Target{IP: ip("192.0.2.20"), Label: "Home Assistant_1.x-y"}, true},
		{"proto missing", model.Target{IP: ip("192.0.2.20"), Ports: []uint16{443}}, false},
		{"port zero", model.Target{IP: ip("192.0.2.20"), Proto: "tcp", Ports: []uint16{0}}, false},
		{"icmp", model.Target{IP: ip("192.0.2.20"), Proto: "icmp", Ports: []uint16{1}}, false},
		{"proto without ports", model.Target{IP: ip("192.0.2.20"), Proto: "tcp"}, false},
		{"invalid ip", model.Target{}, false},
		{"ipv6", model.Target{IP: ip("2001:db8::1")}, false},
		{"unspecified", model.Target{IP: ip("0.0.0.0")}, false},
		{"multicast", model.Target{IP: ip("224.0.0.1")}, false},
		{"too many ports", model.Target{IP: ip("192.0.2.20"), Proto: "tcp", Ports: many}, false},
		{"15 ports", model.Target{IP: ip("192.0.2.20"), Proto: "tcp", Ports: many[:15]}, true},
		{"dup ports", model.Target{IP: ip("192.0.2.20"), Proto: "tcp", Ports: []uint16{80, 80}}, false},
		{"label quote", model.Target{IP: ip("192.0.2.20"), Label: `a"b`}, false},
		{"label dash arg", model.Target{IP: ip("192.0.2.20"), Label: "x\" -j ACCEPT"}, false},
		{"label colon", model.Target{IP: ip("192.0.2.20"), Label: "a:b"}, false},
		{"label newline", model.Target{IP: ip("192.0.2.20"), Label: "a\nb"}, false},
		{"label too long", model.Target{IP: ip("192.0.2.20"), Label: long}, false},
	}
	for _, c := range cases {
		err := ValidateTarget(c.t)
		if (err == nil) != c.ok {
			t.Errorf("%s: err=%v want ok=%v", c.name, err, c.ok)
		}
	}
}

func limitedAccess() model.Access {
	return model.Access{Limited: true, Targets: []model.Target{
		{IP: ip("192.0.2.20")},
		{IP: ip("192.0.2.30"), Proto: "tcp", Ports: []uint16{443}, Label: "ha"},
	}}
}

func join(r Rule) string { return r.Chain + " " + strings.Join(r.Spec, " ") }

func TestRulesFor_Limited(t *testing.T) {
	pi := []netip.Addr{ip("192.0.2.10")}
	rules, err := RulesFor("LAZYPIVPN", "LAZYPIVPN-IN", "guest-tablet", ip("10.8.0.6"), limitedAccess(), pi)
	if err != nil {
		t.Fatal(err)
	}
	var fwd, in []string
	for _, r := range rules {
		switch r.Chain {
		case "LAZYPIVPN":
			fwd = append(fwd, join(r))
		case "LAZYPIVPN-IN":
			in = append(in, join(r))
		default:
			t.Fatalf("unexpected chain %q", r.Chain)
		}
	}
	wantFwd := []string{
		"LAZYPIVPN -s 10.8.0.6/32 -m conntrack --ctstate ESTABLISHED,RELATED --ctdir REPLY -j ACCEPT",
		"LAZYPIVPN -s 10.8.0.6/32 -d 192.0.2.20/32 -m comment --comment lazypivpn:guest-tablet -j ACCEPT",
		"LAZYPIVPN -s 10.8.0.6/32 -d 192.0.2.30/32 -p tcp -m multiport --dports 443 -m comment --comment lazypivpn:guest-tablet:ha -j ACCEPT",
		"LAZYPIVPN -s 10.8.0.6/32 -m comment --comment lazypivpn:guest-tablet -j DROP",
	}
	wantIn := []string{
		"LAZYPIVPN-IN -s 10.8.0.6/32 -m conntrack --ctstate ESTABLISHED,RELATED --ctdir REPLY -j ACCEPT",
		"LAZYPIVPN-IN -s 10.8.0.6/32 -m comment --comment lazypivpn:guest-tablet -j DROP",
	}
	if strings.Join(fwd, "\n") != strings.Join(wantFwd, "\n") {
		t.Errorf("fwd:\n%s\nwant:\n%s", strings.Join(fwd, "\n"), strings.Join(wantFwd, "\n"))
	}
	if strings.Join(in, "\n") != strings.Join(wantIn, "\n") {
		t.Errorf("in:\n%s\nwant:\n%s", strings.Join(in, "\n"), strings.Join(wantIn, "\n"))
	}
}

func TestRulesFor_PiTargetGoesToInput(t *testing.T) {
	a := model.Access{Limited: true, Targets: []model.Target{{IP: ip("192.0.2.10"), Proto: "udp", Ports: []uint16{53, 123}}}}
	rules, err := RulesFor("C", "C-IN", "alice-phone", ip("10.8.0.2"), a, []netip.Addr{ip("192.0.2.10")})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range rules {
		if strings.Contains(join(r), "-d 192.0.2.10/32") {
			found = true
			if r.Chain != "C-IN" {
				t.Errorf("pi target in chain %q", r.Chain)
			}
			if !strings.Contains(join(r), "--dports 53,123") {
				t.Errorf("ports: %s", join(r))
			}
		}
	}
	if !found {
		t.Fatal("no pi rule")
	}
}

func TestRulesFor_FullAccessNone(t *testing.T) {
	rules, err := RulesFor("C", "C-IN", "alice-phone", ip("10.8.0.2"), model.Access{}, nil)
	if err != nil || len(rules) != 0 {
		t.Fatalf("rules=%v err=%v", rules, err)
	}
}

func TestRulesFor_RejectsBadInput(t *testing.T) {
	bad := []string{"", "a b", `a"b`, "a;b", "a:b", "a\nb"}
	for _, n := range bad {
		if _, err := RulesFor("C", "C-IN", n, ip("10.8.0.2"), limitedAccess(), nil); err == nil {
			t.Errorf("name %q accepted", n)
		}
	}
	if _, err := RulesFor("C", "C-IN", "ok", ip("10.8.0.2"),
		model.Access{Limited: true, Targets: []model.Target{{IP: ip("192.0.2.1"), Label: `x" -j ACCEPT`}}}, nil); err == nil {
		t.Error("bad label accepted")
	}
	if _, err := RulesFor("C", "C-IN", "ok", netip.Addr{}, limitedAccess(), nil); err == nil {
		t.Error("invalid client ip accepted")
	}
}

func TestRulesFor_PiTargetAlsoAcceptsDockerDNAT(t *testing.T) {
	pi := []netip.Addr{ip("192.0.2.10")}
	a := model.Access{Limited: true, Targets: []model.Target{
		{IP: ip("192.0.2.10"), Proto: "tcp", Ports: []uint16{80, 443}, Label: "web"},
		{IP: ip("192.0.2.10")},
	}}
	rules, err := RulesFor("C", "C-IN", "alice-phone", ip("10.8.0.2"), a, pi)
	if err != nil {
		t.Fatal(err)
	}
	var fwd []string
	for _, r := range rules {
		if r.Chain == "C" {
			fwd = append(fwd, join(r))
		}
	}
	want := []string{
		"C -s 10.8.0.2/32 -m conntrack --ctstate ESTABLISHED,RELATED --ctdir REPLY -j ACCEPT",
		"C -s 10.8.0.2/32 -p tcp -m conntrack --ctorigdst 192.0.2.10/32 --ctorigdstport 80 -m comment --comment lazypivpn:alice-phone:web -j ACCEPT",
		"C -s 10.8.0.2/32 -p tcp -m conntrack --ctorigdst 192.0.2.10/32 --ctorigdstport 443 -m comment --comment lazypivpn:alice-phone:web -j ACCEPT",
		"C -s 10.8.0.2/32 -m conntrack --ctorigdst 192.0.2.10/32 -m comment --comment lazypivpn:alice-phone -j ACCEPT",
		"C -s 10.8.0.2/32 -m comment --comment lazypivpn:alice-phone -j DROP",
	}
	if strings.Join(fwd, "\n") != strings.Join(want, "\n") {
		t.Errorf("fwd:\n%s\nwant:\n%s", strings.Join(fwd, "\n"), strings.Join(want, "\n"))
	}
	// non-Pi targets get no ctorigdst rules
	rules, _ = RulesFor("C", "C-IN", "alice-phone", ip("10.8.0.2"), limitedAccess(), pi)
	for _, r := range rules {
		if strings.Contains(join(r), "ctorigdst") {
			t.Errorf("unexpected: %s", join(r))
		}
	}
}

func TestRulesFor_NameLengthAndChains(t *testing.T) {
	if _, err := RulesFor("C", "C-IN", strings.Repeat("a", 64), ip("10.8.0.2"), limitedAccess(), nil); err != nil {
		t.Errorf("64 chars rejected: %v", err)
	}
	if _, err := RulesFor("C", "C-IN", strings.Repeat("a", 65), ip("10.8.0.2"), limitedAccess(), nil); err == nil {
		t.Error("65 chars accepted")
	}
	for _, c := range [][2]string{{"-F", "C-IN"}, {"C", "-X"}, {"", "C-IN"}, {"a b", "C-IN"}} {
		if _, err := RulesFor(c[0], c[1], "ok", ip("10.8.0.2"), limitedAccess(), nil); err == nil {
			t.Errorf("chains %v accepted", c)
		}
	}
}
