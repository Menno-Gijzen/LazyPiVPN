package openvpn

import (
	"os"
	"testing"
	"time"

	"github.com/Menno-Gijzen/LazyPiVPN/internal/model"
)

func TestParseJournal(t *testing.T) {
	b, err := os.ReadFile("../../testdata/journal.txt")
	if err != nil {
		t.Fatal(err)
	}
	ev := ParseJournal(b)
	want := []struct {
		name string
		kind model.EventKind
	}{{"alice-phone", "connect"}, {"bob-laptop", "disconnect"}, {"bob-laptop", "timeout"}}
	if len(ev) != len(want) {
		t.Fatalf("got %d events %+v, want 3", len(ev), ev)
	}
	for i, w := range want {
		if ev[i].Name != w.name || ev[i].Kind != w.kind {
			t.Errorf("event %d = %+v, want %v", i, ev[i], w)
		}
	}
	if !ev[0].Time.Equal(time.Date(2026, 12, 28, 8, 33, 54, 0, time.UTC)) {
		t.Errorf("time = %v", ev[0].Time)
	}
}

func TestLastSeen_Unknown(t *testing.T) {
	ev := ParseJournal(mustRead(t))
	if _, known := LastSeen(ev, "guest-tablet"); known {
		t.Error("guest-tablet should be unknown")
	}
	got, known := LastSeen(ev, "bob-laptop")
	if !known || !got.Equal(ev[2].Time) {
		t.Errorf("bob last seen = %v %v", got, known)
	}
	if !OldestEvent(ev).Equal(ev[0].Time) {
		t.Errorf("oldest = %v", OldestEvent(ev))
	}
	if !OldestEvent(nil).IsZero() {
		t.Error("oldest of none should be zero")
	}
}

func mustRead(t *testing.T) []byte {
	b, err := os.ReadFile("../../testdata/journal.txt")
	if err != nil {
		t.Fatal(err)
	}
	return b
}
