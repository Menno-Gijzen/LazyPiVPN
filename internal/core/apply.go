package core

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strings"

	"lazypivpn/internal/model"
	"lazypivpn/internal/sys"
)

const keepBackups = 20

// Apply runs the plan's changes in order and stops at the first error. It
// returns how many changes succeeded; each is appended to the change log. A
// rules.v4 backup in the plan carries the file the plan was built from: if
// rules.v4 differs when that change is reached, the plan is stale and Apply
// aborts before anything touches rules.v4.
func (s *Service) Apply(ctx context.Context, p model.Plan) (done int, err error) {
	for i, c := range p.Changes {
		if err := ctx.Err(); err != nil {
			return i, err
		}
		if err := s.applyOne(ctx, c); err != nil {
			return i, fmt.Errorf("%s: %w", c.Summary, err)
		}
		done = i + 1
		if err := s.logChange(p.Title, c); err != nil {
			return done, fmt.Errorf("applied %q but writing the change log failed: %w", c.Summary, err)
		}
	}
	s.pruneBackups()
	return done, nil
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
	case "command":
		if len(c.Args) == 0 {
			return errors.New("empty command")
		}
		var err error
		if c.Content != "" {
			_, err = s.r.RunStdin(ctx, c.Content, c.Args[0], c.Args[1:]...)
		} else {
			_, err = s.r.Run(ctx, c.Args[0], c.Args[1:]...)
		}
		if err != nil && c.TolerateExit1 {
			if code, ok := sys.ExitCode(err); ok && code == 1 {
				return nil
			}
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
	old, err := s.fsys.ReadFile(s.cfg.ChangeLog)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return s.fsys.WriteFile(s.cfg.ChangeLog, append(old, line...), 0o640)
}

// pruneBackups keeps the newest keepBackups of the files this tool creates in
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
	var files []bf
	for _, e := range ents {
		n := e.Name()
		if e.IsDir() || !(strings.HasPrefix(n, "rules.v4.") || strings.HasPrefix(n, "ccd-")) {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		files = append(files, bf{n, info.ModTime().UnixNano()})
	}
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
