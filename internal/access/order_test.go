package access

import (
	"context"
	"net/netip"
	"testing"

	"github.com/Menno-Gijzen/LazyPiVPN/internal/sys"
)

func TestCheckHookOrder(t *testing.T) {
	const fwd, in = "-A FORWARD -i tun0 -j LAZYPIVPN\n", "-A INPUT -i tun0 -j LAZYPIVPN-IN\n"
	const docker = "-A DOCKER-FORWARD -o docker0 -j ACCEPT\n"
	cases := []struct {
		name, rules     string
		fwdLate, inLate bool
	}{
		{"first", fwd + in + "-A FORWARD -j ACCEPT\n-A INPUT -j ACCEPT\n", false, false},
		{"plain accept before", "-A FORWARD -j ACCEPT\n" + fwd + in, true, false},
		{"accept on the VPN interface", "-A FORWARD -i tun0 -j ACCEPT\n" + fwd + in, true, false},
		{"wildcard interface", "-A FORWARD -i tun+ -j ACCEPT\n" + fwd + in, true, false},
		{"other interface", "-A FORWARD -i eth0 -o tun0 -j ACCEPT\n-A INPUT -i lo -j ACCEPT\n" + fwd + in, false, false},
		{"not the VPN interface", "-A INPUT ! -i tun0 -j ACCEPT\n" + fwd + in, false, false},
		{"not another interface", "-A INPUT ! -i eth0 -j ACCEPT\n" + fwd + in, false, true},
		{"VPN source", "-A FORWARD -s 10.8.0.0/24 -o eth0 -j ACCEPT\n" + fwd + in, true, false},
		{"one client", "-A FORWARD -s 10.8.0.6/32 -j ACCEPT\n" + fwd + in, true, false},
		{"other source", "-A INPUT -s 192.0.2.0/24 -p tcp -m tcp --dport 22 -j ACCEPT\n" + fwd + in, false, false},
		{"open port", "-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT\n" + fwd + in, false, true},
		{"fail2ban", "-A INPUT -p tcp -m multiport --dports 22 -j f2b-sshd\n-A f2b-sshd -s 198.51.100.7/32 -j REJECT --reject-with icmp-port-unreachable\n-A f2b-sshd -j RETURN\n" + fwd + in, false, false},
		{"drop and log", "-A FORWARD -m set --match-set bad src -j DROP\n-A FORWARD -j LOG --log-prefix \"a -j ACCEPT \"\n" + fwd + in, false, false},
		{"quoted comment", "-A FORWARD -i eth0 -m comment --comment \"-j ACCEPT all\" -j ACCEPT\n" + fwd + in, false, false},
		// dockerd puts its jumps on top, but DOCKER-USER already has our hook
		{"docker, hooked", "-A FORWARD -j DOCKER-USER\n-A FORWARD -j DOCKER-FORWARD\n" + fwd + in + docker + "-A DOCKER-USER -i tun0 -j LAZYPIVPN\n-A DOCKER-USER -j RETURN\n", false, false},
		{"docker, not hooked", "-A FORWARD -j DOCKER-USER\n-A FORWARD -j DOCKER-FORWARD\n" + fwd + in + docker + "-A DOCKER-USER -j RETURN\n", true, false},
		{"docker, return before our hook", "-A FORWARD -j DOCKER-USER\n-A FORWARD -j DOCKER-FORWARD\n" + fwd + in + docker + "-A DOCKER-USER -p tcp -j RETURN\n-A DOCKER-USER -i tun0 -j LAZYPIVPN\n", true, false},
		{"accept in a sub-chain", "-A FORWARD -j a\n-A a -j b\n-A b -p tcp -j ACCEPT\n" + fwd + in, true, false},
	}
	for _, c := range cases {
		f := &sys.FakeRunner{Responses: map[string]sys.FakeResp{"iptables -w -S": {Out: []byte("-P INPUT ACCEPT\n-P FORWARD DROP\n-N a\n" + c.rules)}}}
		h := Hooks{Forward: true, Input: true}
		if err := CheckHookOrder(context.Background(), f, &h, "LAZYPIVPN", "LAZYPIVPN-IN", "tun0", netip.MustParsePrefix("10.8.0.0/24")); err != nil {
			t.Fatal(err)
		}
		if h.ForwardLate != c.fwdLate || h.InputLate != c.inLate {
			t.Errorf("%s: forward late %v, input late %v", c.name, h.ForwardLate, h.InputLate)
		}
	}
}
