package openvpn

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// managementTimeout bounds one whole conversation. OpenVPN serves a single
// management client at a time, so a second one connects but gets no answer.
const managementTimeout = 10 * time.Second

// Disconnect drops every open connection of the client with common name name,
// through the OpenVPN management socket at path. OpenVPN tells the device to
// reconnect; nothing stops it from doing so.
func Disconnect(ctx context.Context, path, name string) error {
	ctx, cancel := context.WithTimeout(ctx, managementTimeout)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", path)
	if err != nil {
		return fmt.Errorf("cannot reach OpenVPN's management socket (was OpenVPN restarted after the management line was added?): %w", err)
	}
	defer conn.Close()
	if t, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(t); err != nil {
			return err
		}
	}
	m := mgmt{conn: conn, sc: bufio.NewScanner(conn)}

	status, err := m.status()
	if err != nil {
		return err
	}
	ids, err := clientIDs(status, name)
	if err != nil {
		return err
	}
	if len(ids) == 0 {
		return fmt.Errorf("%s is not connected any more", name)
	}
	// By client ID, not "kill <name>": that drops the session without telling
	// the device, which then hangs until its keepalive runs out.
	for _, id := range ids {
		if err := m.command("client-kill " + id); err != nil {
			return fmt.Errorf("disconnect %s: %w", name, err)
		}
	}
	return nil
}

type mgmt struct {
	conn net.Conn
	sc   *bufio.Scanner
}

func (m mgmt) send(cmd string) error {
	_, err := m.conn.Write([]byte(cmd + "\n"))
	return m.explain(err)
}

// line returns the next reply line, skipping real-time notices (">INFO:...").
func (m mgmt) line() (string, error) {
	for m.sc.Scan() {
		if l := strings.TrimRight(m.sc.Text(), "\r"); !strings.HasPrefix(l, ">") {
			return l, nil
		}
	}
	if err := m.sc.Err(); err != nil {
		return "", m.explain(err)
	}
	return "", errors.New("OpenVPN closed the management connection (is this user allowed by management-client-user?)")
}

func (m mgmt) explain(err error) error {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return errors.New("OpenVPN did not answer on its management socket; another program may be using it")
	}
	return err
}

func (m mgmt) status() ([]string, error) {
	if err := m.send("status 3"); err != nil {
		return nil, err
	}
	var out []string
	for {
		l, err := m.line()
		switch {
		case err != nil:
			return nil, err
		case l == "END":
			return out, nil
		case strings.HasPrefix(l, "ERROR:"):
			return nil, errors.New(l)
		}
		out = append(out, l)
	}
}

func (m mgmt) command(cmd string) error {
	if err := m.send(cmd); err != nil {
		return err
	}
	l, err := m.line()
	if err != nil {
		return err
	}
	if !strings.HasPrefix(l, "SUCCESS:") {
		return errors.New(l)
	}
	return nil
}

// clientIDs returns the client IDs of name's sessions in a version 3 status.
func clientIDs(status []string, name string) ([]string, error) {
	cn, id := -1, -1
	var out []string
	for _, l := range status {
		f := strings.Split(l, "\t")
		switch {
		case f[0] == "HEADER" && len(f) > 1 && f[1] == "CLIENT_LIST":
			for i, h := range f[1:] { // a row lacks the HEADER tag
				switch h {
				case "Common Name":
					cn = i
				case "Client ID":
					id = i
				}
			}
		case f[0] == "CLIENT_LIST":
			if cn < 0 || id < 0 || len(f) <= max(cn, id) {
				return nil, errors.New("OpenVPN's status has no client IDs (OpenVPN 2.4 or newer is needed)")
			}
			if f[cn] == name {
				out = append(out, f[id])
			}
		}
	}
	return out, nil
}
