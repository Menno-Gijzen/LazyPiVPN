package openvpn

import (
	"regexp"
	"strings"
	"time"

	"github.com/Menno-Gijzen/LazyPiVPN/internal/model"
)

var (
	reConnect    = regexp.MustCompile(`\[(?P<name>[^\]]+)\] Peer Connection Initiated with`)
	reDisconnect = regexp.MustCompile(`(?P<name>[^/\s]+)/\S+ SIGTERM\[soft,[^\]]*\] received, client-instance exiting`)
	reTimeout    = regexp.MustCompile(`\[(?P<name>[^\]]+)\] Inactivity timeout`)
)

// ParseJournal extracts connect/disconnect/timeout events from
// `journalctl -u <unit> -o short-iso --no-pager` output. Unmatched lines and
// lines with an unparseable timestamp are skipped.
func ParseJournal(b []byte) []model.LogEvent {
	var out []model.LogEvent
	for _, line := range strings.Split(string(b), "\n") {
		ts, rest, ok := strings.Cut(line, " ")
		if !ok {
			continue
		}
		t, err := time.Parse(time.RFC3339, ts)
		if err != nil {
			continue
		}
		for _, p := range []struct {
			re   *regexp.Regexp
			kind model.EventKind
		}{{reConnect, "connect"}, {reDisconnect, "disconnect"}, {reTimeout, "timeout"}} {
			if m := p.re.FindStringSubmatch(rest); m != nil {
				out = append(out, model.LogEvent{Time: t, Name: m[1], Kind: p.kind})
				break
			}
		}
	}
	return out
}

// LastSeen returns the latest event time for name; known is false if the
// journal holds no event for it.
func LastSeen(events []model.LogEvent, name string) (t time.Time, known bool) {
	for _, e := range events {
		if e.Name == name && (!known || e.Time.After(t)) {
			t, known = e.Time, true
		}
	}
	return t, known
}

// OldestEvent returns the earliest event time (zero if there are none), i.e.
// how far back the journal reaches.
func OldestEvent(events []model.LogEvent) time.Time {
	var oldest time.Time
	for i, e := range events {
		if i == 0 || e.Time.Before(oldest) {
			oldest = e.Time
		}
	}
	return oldest
}
