package core

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"sort"
	"strings"

	"github.com/Menno-Gijzen/LazyPiVPN/internal/model"
	"github.com/Menno-Gijzen/LazyPiVPN/internal/sys"
)

const keepBackups = 20

// Apply runs the plan's changes in order and stops at the first error. It
// returns how many changes succeeded (an Always change that runs after a
// failure is not counted); each is appended to the change log. A
// rules.v4 backup in the plan carries the file the plan was built from: if
// rules.v4 differs when that change is reached, the plan is stale and Apply
// aborts before anything touches rules.v4. The same content is checked again
// just before the rules.v4 write, so a file edited while the plan ran is
// never overwritten.
func (s *Service) Apply(ctx context.Context, p model.Plan) (done int, err error) {
	if err := s.checkGuards(p.Guards); err != nil {
		return 0, err
	}
	defer func() {
		if err != nil && p.AddsLimited != "" && done < len(p.Changes) {
			err = s.explainHalfAdd(p, done, err)
		}
	}()
	var logErr error
	var base *string // rules.v4 as the plan's backup saw it
	for i, c := range p.Changes {
		if err := ctx.Err(); err != nil && (i == 0 || !c.Always) {
			return i, err
		}
		if s.isRulesBackup(c) {
			base = &c.Content
		}
		if c.Kind == "write" && c.Path == rulesV4Path && base != nil {
			cur, err := s.fsys.ReadFile(rulesV4Path)
			if err != nil {
				return i, fmt.Errorf("%s: read %s: %w", c.Summary, rulesV4Path, err)
			}
			if string(cur) != *base {
				return i, fmt.Errorf("%s: %s was changed by someone else while the plan ran; it was not written (the live firewall already has the new rules): refresh and check", c.Summary, rulesV4Path)
			}
		}
		if err := s.applyOne(ctx, c); err != nil {
			err = fmt.Errorf("%s: %w", c.Summary, err)
			if i+1 < len(p.Changes) && p.Changes[i+1].Always {
				next := p.Changes[i+1]
				if nerr := s.applyOne(context.WithoutCancel(ctx), next); nerr != nil {
					return i, fmt.Errorf("%w. This failed too, so limits may not apply: %s: %w", err, next.Summary, nerr)
				}
				s.logChange(p.Title, next) // best effort: err matters more
			}
			return i, err
		}
		done = i + 1
		// a failing log must not leave the plan half applied: finish, then report
		if err := s.logChange(p.Title, c); err != nil && logErr == nil {
			logErr = fmt.Errorf("plan applied but writing the change log failed (first at %q): %w", c.Summary, err)
		}
	}
	s.pruneBackups()
	return done, logErr
}

// explainHalfAdd adds to err what a limited profile can reach when the plan
// that adds it stopped after pivpn had created it.
func (s *Service) explainHalfAdd(p model.Plan, done int, err error) error {
	created, fixedIP, saved := false, false, false
	for _, c := range p.Changes[:done] {
		created = created || c.Kind == "command" && slices.Equal(c.Args[:min(2, len(c.Args))], s.b.AddCommand(p.AddsLimited, 1, false)[:2])
		fixedIP = fixedIP || c.Kind == "write" && c.Path == s.ccdPath(p.AddsLimited)
		saved = saved || c.Kind == "write" && c.Path == rulesV4Path
	}
	switch {
	case !created, saved: // saved: only Pi-hole's client names were left
		return err
	case fixedIP:
		return fmt.Errorf("%w. The profile %s was created and is limited now, but the limits were not saved and are lost at the next reboot", err, p.AddsLimited)
	}
	return fmt.Errorf("%w. The profile %s was already created and has full access: its limits do not apply", err, p.AddsLimited)
}

// checkGuards verifies, before anything runs, that the files the plan was
// built from are unchanged.
func (s *Service) checkGuards(gs []model.FileGuard) error {
	for _, g := range gs {
		b, err := s.fsys.ReadFile(g.Path)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			if !g.Absent {
				return fmt.Errorf("%s changed since the plan was made (it is gone); nothing was run, refresh and plan again", g.Path)
			}
		case err != nil:
			return fmt.Errorf("check %s: %w", g.Path, err)
		case g.Absent || sum(b) != g.SHA256:
			return fmt.Errorf("%s changed since the plan was made; nothing was run, refresh and plan again", g.Path)
		}
	}
	return nil
}

func (s *Service) isRulesBackup(c model.Change) bool {
	return c.Kind == "write" && path.Dir(c.Path) == s.cfg.BackupDir && strings.HasPrefix(path.Base(c.Path), "rules.v4.")
}

func (s *Service) applyOne(ctx context.Context, c model.Change) error {
	switch c.Kind {
	case "write":
		if s.isRulesBackup(c) {
			cur, err := s.fsys.ReadFile(rulesV4Path)
			if err != nil {
				return fmt.Errorf("read %s: %w", rulesV4Path, err)
			}
			if string(cur) != c.Content {
				return errors.New(rulesV4Path + " changed since the plan was made; nothing was written, refresh and plan again")
			}
		}
		perm := c.Perm
		if perm == 0 {
			perm = 0o644
		}
		return s.fsys.WriteFile(c.Path, []byte(c.Content), perm)
	case "delete":
		if err := s.fsys.Remove(c.Path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	case "verify":
		if len(c.Args) != 1 {
			return errors.New("verify needs a profile name")
		}
		return s.verifyRevoked(c.Args[0], c.Path)
	case "disconnect":
		if len(c.Args) != 1 {
			return errors.New("disconnect needs a profile name")
		}
		return s.disconnect(ctx, c.Path, c.Args[0])
	case "command":
		if len(c.Args) == 0 {
			return errors.New("empty command")
		}
		var out []byte
		var err error
		if c.Password != "" {
			pw := string(c.Password)
			out, err = s.r.RunStdin(ctx, pw+"\n"+pw+"\n", c.Args[0], c.Args[1:]...)
			// never show it, not even filtered: a script can print the password
			// escaped or cut in pieces
			out = []byte("(the output is left out, because it may contain the password)")
		} else if c.Content != "" {
			out, err = s.r.RunStdin(ctx, c.Content, c.Args[0], c.Args[1:]...)
		} else {
			out, err = s.r.Run(ctx, c.Args[0], c.Args[1:]...)
		}
		if err != nil && c.TolerateExit1 {
			// iptables -D of a rule that is already gone, or killall without such a
			// process: exit 1 with these messages
			if code, ok := sys.ExitCode(err); ok && code == 1 &&
				(bytes.Contains(out, []byte("does not exist")) || bytes.Contains(out, []byte("Bad rule")) || bytes.Contains(out, []byte("no process found"))) {
				return nil
			}
		}
		if err != nil && len(bytes.TrimSpace(out)) > 0 {
			return fmt.Errorf("%w: %s", err, oneLine(strings.TrimSpace(string(out))))
		}
		return err
	}
	return fmt.Errorf("unknown change kind %q", c.Kind)
}

func oneLine(s string) string {
	return strings.NewReplacer("\r", " ", "\n", " ").Replace(s)
}

// logChange appends "<RFC3339 time> <plan title> | <change summary>" to the
// change log (config LAZYPIVPN_CHANGE_LOG).
func (s *Service) logChange(title string, c model.Change) error {
	line := fmt.Sprintf("%s %s | %s\n", s.now().UTC().Format("2006-01-02T15:04:05Z07:00"), oneLine(title), oneLine(c.Summary))
	return s.appendLog(line)
}

// LogNote appends a free-form line ("<time> note | <msg>") to the change log,
// for changes that are not plans (e.g. edits of lazypivpn's own settings).
func (s *Service) LogNote(msg string) error {
	return s.appendLog(fmt.Sprintf("%s note | %s\n", s.now().UTC().Format("2006-01-02T15:04:05Z07:00"), oneLine(msg)))
}

func (s *Service) appendLog(line string) error {
	old, err := s.fsys.ReadFile(s.cfg.ChangeLog)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return s.fsys.WriteFile(s.cfg.ChangeLog, append(old, line...), 0o640)
}

// pruneBackups keeps the newest keepBackups of each kind of file this tool creates in
// the backup dir (rules.v4.* and ccd-*). Foreign files are never touched,
// whatever directory the user configured. Best effort: the plan succeeded.
func (s *Service) pruneBackups() {
	ents, err := s.fsys.ReadDir(s.cfg.BackupDir)
	if err != nil {
		return
	}
	type bf struct {
		name string
		mt   int64
	}
	byKind := map[string][]bf{}
	for _, e := range ents {
		n := e.Name()
		kind := ""
		switch {
		case strings.HasPrefix(n, "rules.v4."):
			kind = "rules"
		case strings.HasPrefix(n, "ccd-"):
			kind = "ccd"
		}
		if e.IsDir() || kind == "" {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		byKind[kind] = append(byKind[kind], bf{n, info.ModTime().UnixNano()})
	}
	for _, files := range byKind {
		sort.Slice(files, func(i, j int) bool {
			if files[i].mt != files[j].mt {
				return files[i].mt > files[j].mt
			}
			return files[i].name > files[j].name
		})
		for _, f := range files[min(keepBackups, len(files)):] {
			s.fsys.Remove(path.Join(s.cfg.BackupDir, f.name))
		}
	}
}
