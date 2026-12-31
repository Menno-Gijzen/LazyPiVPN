package openvpn

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

const mgmtStatus = "TITLE\tOpenVPN 2.6.14\n" +
	"HEADER\tCLIENT_LIST\tCommon Name\tReal Address\tVirtual Address\tClient ID\tPeer ID\n" +
	"CLIENT_LIST\talice-phone\t198.51.100.7:51172\t10.8.0.2\t4\t0\n" +
	">CLIENT:NOTICE in between\n" +
	"CLIENT_LIST\talice-phone-2\t198.51.100.8:51172\t10.8.0.3\t5\t1\n" +
	"CLIENT_LIST\talice-phone\t198.51.100.9:51172\t10.8.0.4\t7\t2\n" +
	"HEADER\tROUTING_TABLE\tVirtual Address\tCommon Name\n" +
	"ROUTING_TABLE\t10.8.0.2\talice-phone\nEND\n"

// fakeMgmt serves one management client; the received commands are sent on
// the channel once the client hangs up.
func fakeMgmt(t *testing.T, status, killReply string) (string, chan []string) {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "m.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	got := make(chan []string, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		fmt.Fprint(c, ">INFO:OpenVPN Management Interface Version 5\r\n")
		var cmds []string
		sc := bufio.NewScanner(c)
		for sc.Scan() {
			cmds = append(cmds, sc.Text())
			if sc.Text() == "status 3" {
				fmt.Fprint(c, strings.ReplaceAll(status, "\n", "\r\n"))
			} else {
				fmt.Fprint(c, killReply+"\r\n")
			}
		}
		got <- cmds
	}()
	return sock, got
}

func TestDisconnect_KillsOnlyThatClientsSessions(t *testing.T) {
	sock, got := fakeMgmt(t, mgmtStatus, "SUCCESS: client-kill command succeeded")
	if err := Disconnect(context.Background(), sock, "alice-phone"); err != nil {
		t.Fatal(err)
	}
	if cmds := <-got; !slices.Equal(cmds, []string{"status 3", "client-kill 4", "client-kill 7"}) {
		t.Errorf("commands = %q", cmds)
	}
}

func TestDisconnect_Errors(t *testing.T) {
	for _, tc := range []struct{ name, status, reply, client, want string }{
		{"gone", mgmtStatus, "", "bob", "not connected any more"},
		{"refused", mgmtStatus, "ERROR: client-kill command failed", "alice-phone", "client-kill command failed"},
		{"status error", "ERROR: nope\n", "", "alice-phone", "nope"},
		{"no ids", "HEADER\tCLIENT_LIST\tCommon Name\nCLIENT_LIST\talice-phone\nEND\n", "", "alice-phone", "no client IDs"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sock, _ := fakeMgmt(t, tc.status, tc.reply)
			err := Disconnect(context.Background(), sock, tc.client)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestDisconnect_NoSocket(t *testing.T) {
	err := Disconnect(context.Background(), filepath.Join(t.TempDir(), "none"), "alice-phone")
	if err == nil || !strings.Contains(err.Error(), "management socket") {
		t.Errorf("err = %v", err)
	}
}

func TestDisconnect_BusySocketTimesOut(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "m.sock")
	l, err := net.Listen("unix", sock) // never accepts: OpenVPN serves someone else
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := Disconnect(ctx, sock, "alice-phone"); err == nil || !strings.Contains(err.Error(), "did not answer") {
		t.Errorf("err = %v", err)
	}
}
