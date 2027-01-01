package core

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/Menno-Gijzen/LazyPiVPN/internal/model"
	"github.com/Menno-Gijzen/LazyPiVPN/internal/sys"
)

const testPw = "s3cret: $wo\\rd"

func TestValidatePassword(t *testing.T) {
	for _, pw := range []string{"", "abcd", "with space", "pässwörd", "$(id) `x` \"'\\", strings.Repeat("x", 1024)} {
		if err := ValidatePassword(pw); err != nil {
			t.Errorf("%q refused: %v", pw, err)
		}
	}
	for _, pw := range []string{"abc", "    ", " abcd", "abcd ", "ab\ncd", "ab\tcd", "abcd\r", "abc\x00d", "ab\xffcd", strings.Repeat("x", 1025)} {
		err := ValidatePassword(pw)
		if err == nil {
			t.Errorf("%q accepted", pw)
		} else if strings.Contains(err.Error(), pw) && strings.TrimSpace(pw) != "" {
			t.Errorf("error shows the password: %v", err)
		}
	}
}

// The password reaches pivpn's prompt (twice) and nothing else: not the
// command, the plan as text, or the change log.
func TestPassword_OnlyOnStdin(t *testing.T) {
	for _, limited := range []bool{false, true} {
		e := newEnv(t, nil)
		e.snapshot(t)
		p, err := e.svc.PlanAdd("guest-2", 30, testPw)
		if limited {
			p, err = e.svc.PlanAddLimited("guest-2", 30, testPw, netip.Addr{}, []model.Target{tgt("192.0.2.30", "")})
		}
		if err != nil {
			t.Fatal(err)
		}
		allowCommands(e, p)
		if _, err := e.svc.Apply(context.Background(), p); err != nil {
			t.Fatal(err)
		}
		sent := 0
		for i, c := range e.fake.Calls {
			if strings.Contains(strings.Join(c, " "), "s3cret") {
				t.Errorf("password in a command: %q", c)
			}
			if strings.Contains(e.fake.Stdins[i], "s3cret") {
				sent++
				if got := strings.Join(c, " "); got != "pivpn add -n guest-2 -d 30" || e.fake.Stdins[i] != testPw+"\n"+testPw+"\n" {
					t.Errorf("%q got stdin %q", got, e.fake.Stdins[i])
				}
			}
		}
		if sent != 1 {
			t.Errorf("password sent %d times", sent)
		}
		for what, s := range map[string]string{
			"plan": fmt.Sprintf("%v %+v %#v", p, p, p), "log": e.read(t, "/var/log/lazypivpn.log"),
		} {
			if strings.Contains(s, "s3cret") {
				t.Errorf("password in the %s:\n%s", what, s)
			}
		}
	}
}

func TestPassword_NotInErrors(t *testing.T) {
	for out, want := range map[string]string{
		"easyrsa --passout=pass:" + testPw + " failed": "output left out",
		"This name is already in use":                  "This name is already in use",
	} {
		e := newEnv(t, nil)
		e.snapshot(t)
		p, err := e.svc.PlanAdd("guest-2", 30, testPw)
		if err != nil {
			t.Fatal(err)
		}
		e.fake.Responses["pivpn add -n guest-2 -d 30"] = sys.FakeResp{Out: []byte(out), Err: &sys.ExitError{Code: 1}}
		_, err = e.svc.Apply(context.Background(), p)
		if err == nil || strings.Contains(err.Error(), "s3cret") || !strings.Contains(err.Error(), want) {
			t.Errorf("err = %v", err)
		}
	}
}

func TestPlanAdd_RefusesBadPassword(t *testing.T) {
	e := newEnv(t, nil)
	e.snapshot(t)
	if _, err := e.svc.PlanAdd("guest-2", 30, "abc"); err == nil {
		t.Error("PlanAdd accepted a short password")
	}
	if _, err := e.svc.PlanAddLimited("guest-2", 30, "abc", netip.Addr{}, []model.Target{tgt("192.0.2.30", "")}); err == nil {
		t.Error("PlanAddLimited accepted a short password")
	}
}
