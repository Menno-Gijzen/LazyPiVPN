package core

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"

	"github.com/Menno-Gijzen/LazyPiVPN/internal/model"
	"github.com/Menno-Gijzen/LazyPiVPN/internal/openvpn"
)

// PlanRestoreOvpn puts the .ovpn file of an active profile back. The copy that
// PiVPN keeps is used when it still fits the server; otherwise pivpn makes the
// file again. The VPN IP, and so the limits, stay the same either way.
func (s *Service) PlanRestoreOvpn(name string) (model.Plan, error) {
	st, err := s.snapshotState()
	if err != nil {
		return model.Plan{}, err
	}
	p, err := st.activeProfile(name)
	if err != nil {
		return model.Plan{}, err
	}
	if p.OvpnPath != "" {
		return model.Plan{}, fmt.Errorf("%s already has an .ovpn file: %s", name, p.OvpnPath)
	}
	if !p.Expires.IsZero() && !s.now().Before(p.Expires) {
		return model.Plan{}, fmt.Errorf("the certificate of %s expired on %s, so its .ovpn file would not work; add a new profile", name, p.Expires.Format("2006-01-02"))
	}
	title, dst := "Restore .ovpn of "+name, s.b.OvpnPath(name)
	usable, why, err := s.keptOvpn(name)
	if err != nil {
		return model.Plan{}, err
	}
	if usable {
		// a command, not a write: the file holds the private key, and the
		// preview shows what a write contains
		return model.Plan{Title: title, Changes: []model.Change{{Kind: "command", Args: s.b.RestoreOvpnCommand(name),
			Summary: "Copy the .ovpn file that PiVPN kept to " + dst}}}, nil
	}

	// pivpn exits 0 without making a file when one of these is missing
	for _, f := range s.b.KeyFiles(name) {
		if _, err := s.fsys.Stat(f); err != nil {
			return model.Plan{}, fmt.Errorf("cannot make the .ovpn file of %s again: %w", name, err)
		}
	}
	// "pivpn add -o" appends a new VPN IP to the ccd file, and OpenVPN uses the
	// last one: put the file back right away, or the limits miss the device.
	ccd := model.Change{Path: s.ccdPath(name), Always: true}
	raw, err := s.fsys.ReadFile(ccd.Path)
	switch {
	case err == nil:
		ccd.Kind, ccd.Content, ccd.Perm = "write", string(raw), 0o644
		ccd.Summary = "Keep the VPN IP of " + name + " (pivpn adds a new one to " + ccd.Path + ")"
	case errors.Is(err, fs.ErrNotExist):
		ccd.Kind = "delete"
		ccd.Summary = "Remove the fixed VPN IP that pivpn adds in " + ccd.Path + " (" + name + " had none)"
	default:
		return model.Plan{}, fmt.Errorf("read ccd for %s: %w", name, err)
	}
	// ... and it adds that IP to Pi-hole's client names
	names, err := s.nameChanges(name, openvpn.ParseCCD(raw).VPNIP, true)
	if err != nil {
		return model.Plan{}, err
	}
	return s.newPlan(st, title, append([]model.Change{
		{Kind: "command", Args: s.b.RemakeOvpnCommand(name), Summary: "Make the .ovpn file again with pivpn, with the same certificate (" + why + ")"},
		ccd,
		{Kind: "command", Args: []string{"test", "-s", dst}, Summary: "Check that " + dst + " was made"},
	}, names...), false)
}

// keptOvpn reports whether PiVPN's own copy of the .ovpn file can be used, and
// if not, why. The copy starts with the client template of the time it was
// made, so a changed template (server address, port) makes it outdated.
func (s *Service) keptOvpn(name string) (usable bool, why string, err error) {
	kept, err := s.fsys.ReadFile(s.b.KeptOvpnPath(name))
	if errors.Is(err, fs.ErrNotExist) || (err == nil && len(kept) == 0) {
		return false, "PiVPN's own copy is missing", nil
	}
	if err != nil {
		return false, "", fmt.Errorf("read PiVPN's copy of the .ovpn file: %w", err)
	}
	tmpl, err := s.fsys.ReadFile(s.b.ClientTemplatePath())
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, "", fmt.Errorf("read the client template: %w", err)
	}
	if !bytes.HasPrefix(kept, tmpl) {
		return false, "the server settings for clients changed since PiVPN's own copy was made", nil
	}
	return true, "", nil
}
