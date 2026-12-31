package openvpn

import (
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/Menno-Gijzen/LazyPiVPN/internal/model"
	"github.com/Menno-Gijzen/LazyPiVPN/internal/sys"
)

// ParseStatusV3 parses an OpenVPN status-version 3 (tab-separated) file and
// returns one Session per CLIENT_LIST row. Column positions come from the
// HEADER CLIENT_LIST line; other sections (ROUTING_TABLE, ...) are ignored.
func ParseStatusV3(b []byte) ([]model.Session, error) {
	var cols map[string]int
	var out []model.Session
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimRight(line, "\r")
		f := strings.Split(line, "\t")
		switch f[0] {
		case "HEADER":
			if len(f) > 1 && f[1] == "CLIENT_LIST" {
				cols = map[string]int{}
				for i, h := range f[2:] {
					cols[h] = i // index into the row after the "CLIENT_LIST" tag
				}
			}
		case "CLIENT_LIST":
			if cols == nil {
				return nil, errors.New("status: CLIENT_LIST row before its HEADER")
			}
			row := f[1:]
			get := func(name string) (string, error) {
				i, ok := cols[name]
				if !ok || i >= len(row) {
					return "", fmt.Errorf("status: missing column %q", name)
				}
				return row[i], nil
			}
			var s model.Session
			var err error
			var v string
			if s.Name, err = get("Common Name"); err != nil {
				return nil, err
			}
			if s.RealAddr, err = get("Real Address"); err != nil {
				return nil, err
			}
			if v, err = get("Virtual Address"); err != nil {
				return nil, err
			}
			if v != "" {
				if s.VPNIP, err = netip.ParseAddr(v); err != nil {
					return nil, fmt.Errorf("status: bad virtual address %q", v)
				}
			}
			if v, err = get("Bytes Received"); err != nil {
				return nil, err
			}
			if s.BytesIn, err = strconv.ParseUint(v, 10, 64); err != nil {
				return nil, fmt.Errorf("status: bad bytes received %q", v)
			}
			if v, err = get("Bytes Sent"); err != nil {
				return nil, err
			}
			if s.BytesOut, err = strconv.ParseUint(v, 10, 64); err != nil {
				return nil, fmt.Errorf("status: bad bytes sent %q", v)
			}
			if v, err = get("Connected Since (time_t)"); err != nil {
				return nil, err
			}
			ts, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				return nil, fmt.Errorf("status: bad connected-since %q", v)
			}
			s.Since = time.Unix(ts, 0).UTC()
			out = append(out, s)
		}
	}
	return out, nil
}

// ReadStatus reads and parses the status file; a missing file yields nil, nil.
func ReadStatus(fsys sys.FS, p string) ([]model.Session, error) {
	b, err := fsys.ReadFile(p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return ParseStatusV3(b)
}
