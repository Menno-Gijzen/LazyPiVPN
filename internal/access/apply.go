package access

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"strings"
	"time"

	"github.com/Menno-Gijzen/LazyPiVPN/internal/model"
	"github.com/Menno-Gijzen/LazyPiVPN/internal/sys"
)

// LivePlan applies rules to the running firewall with one atomic
// "iptables-restore --noflush". The chain declarations create the chains if
// missing and flush just those two (and nothing else); every other chain and
// table is untouched.
func LivePlan(chain, inChain string, rules []Rule) ([]model.Change, error) {
	if err := checkChains(chain, inChain); err != nil {
		return nil, err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "*filter\n:%s - [0:0]\n:%s - [0:0]\n", chain, inChain)
	for _, r := range rules {
		line, err := renderRule(r, chain, inChain)
		if err != nil {
			return nil, err
		}
		b.WriteString(line + "\n")
	}
	b.WriteString("COMMIT\n")
	return []model.Change{{
		Kind:    "command",
		Args:    []string{"iptables-restore", "--noflush"},
		Content: b.String(),
		Summary: fmt.Sprintf("Load rules into %s and %s (live, other chains untouched)", chain, inChain),
	}}, nil
}

// Hooks says which jump rules into the tool's chains are present.
type Hooks struct {
	Forward, DockerUser, Input bool
	DockerUserExists           bool
	// The jump exists, but another rule accepts VPN traffic before it.
	ForwardLate, InputLate bool
}

func checkHookArgs(chain, inChain, dev string) error {
	if err := checkChains(chain, inChain); err != nil {
		return err
	}
	if !validIdent(dev) {
		return fmt.Errorf("invalid interface name %q", dev)
	}
	return nil
}

// present runs an iptables check/list command: exit 0 = true, exit 1 = false
// (absent), anything else (other exit codes such as 4 = lock contention,
// signals, iptables missing, cancelled context) = error. -w waits for the
// xtables lock.
func present(ctx context.Context, r sys.Runner, args ...string) (bool, error) {
	_, err := r.Run(ctx, "iptables", append([]string{"-w"}, args...)...)
	if err == nil {
		return true, nil
	}
	if code, ok := sys.ExitCode(err); ok && code == 1 {
		return false, nil
	}
	return false, fmt.Errorf("iptables -w %s: %w", strings.Join(args, " "), err)
}

// HookState checks which jumps into chain/inChain exist. It only reads. A jump
// into a chain that does not exist yet is absent (no -C is attempted).
func HookState(ctx context.Context, r sys.Runner, chain, inChain, dev string) (Hooks, error) {
	var h Hooks
	if err := checkHookArgs(chain, inChain, dev); err != nil {
		return h, err
	}
	chainOK, err := present(ctx, r, "-S", chain)
	if err != nil {
		return h, err
	}
	inOK, err := present(ctx, r, "-S", inChain)
	if err != nil {
		return h, err
	}
	if h.DockerUserExists, err = present(ctx, r, "-S", "DOCKER-USER"); err != nil {
		return h, err
	}
	if chainOK {
		if h.Forward, err = present(ctx, r, "-C", "FORWARD", "-i", dev, "-j", chain); err != nil {
			return h, err
		}
		if h.DockerUserExists {
			if h.DockerUser, err = present(ctx, r, "-C", "DOCKER-USER", "-i", dev, "-j", chain); err != nil {
				return h, err
			}
		}
	}
	if inOK {
		if h.Input, err = present(ctx, r, "-C", "INPUT", "-i", dev, "-j", inChain); err != nil {
			return h, err
		}
	}
	return h, nil
}

// HookPlan inserts the missing jumps at position 1 and moves late ones there. The chains themselves are
// created by the LivePlan restore, so apply that first.
func HookPlan(h Hooks, chain, inChain, dev string) ([]model.Change, error) {
	if err := checkHookArgs(chain, inChain, dev); err != nil {
		return nil, err
	}
	var out []model.Change
	add := func(parent, target string) {
		out = append(out, model.Change{
			Kind:    "command",
			Args:    []string{"iptables", "-w", "-I", parent, "1", "-i", dev, "-j", target},
			Summary: fmt.Sprintf("Insert jump %s -> %s for %s", parent, target, dev),
		})
	}
	// one iptables-restore transaction, so the jump is never absent
	move := func(parent, target string) {
		rule := fmt.Sprintf("-i %s -j %s", dev, target)
		out = append(out, model.Change{
			Kind:    "command",
			Args:    []string{"iptables-restore", "--noflush"},
			Content: fmt.Sprintf("*filter\n-D %s %s\n-I %s 1 %s\nCOMMIT\n", parent, rule, parent, rule),
			Summary: fmt.Sprintf("Move jump %s -> %s for %s back to the top", parent, target, dev),
		})
	}
	switch {
	case !h.Forward:
		add("FORWARD", chain)
	case h.ForwardLate:
		move("FORWARD", chain)
	}
	if h.DockerUserExists && !h.DockerUser {
		add("DOCKER-USER", chain)
	}
	switch {
	case !h.Input:
		add("INPUT", inChain)
	case h.InputLate:
		move("INPUT", inChain)
	}
	return out, nil
}

// Persist is the reboot-persistence update of rules.v4, split so plans can
// run the side-effect-free part first: Backup (copy of the current file) and
// Test (iptables-restore --test of the new full content) go before any live
// change; Write goes last.
type Persist struct {
	Backup, Test, Write model.Change
}

// Prep is the part of the update that changes nothing outside the backup
// dir: the backup and the dry-run validation.
func (p Persist) Prep() []model.Change { return []model.Change{p.Backup, p.Test} }

// SetContent replaces the new rules.v4 content (validated and written).
func (p *Persist) SetContent(c string) { p.Test.Content, p.Write.Content = c, c }

// PersistPlan plans the reboot-persistence update of rules.v4: backup of the
// current file, an iptables-restore --test of the new full content, and the
// write. Nothing is changed by planning. block comes from RenderBlock.
func PersistPlan(fsys sys.FS, rulesV4Path, block, backupDir string, now time.Time) (Persist, error) {
	old, err := fsys.ReadFile(rulesV4Path)
	if err != nil {
		return Persist{}, fmt.Errorf("read %s: %w", rulesV4Path, err)
	}
	if len(old) == 0 {
		return Persist{}, errors.New(rulesV4Path + " is empty")
	}
	updated, err := ReplaceBlock(old, block)
	if err != nil {
		return Persist{}, err
	}
	if HasDockerUser(old) && !hasDockerUserJump(block) {
		return Persist{}, errors.New("rules.v4 declares DOCKER-USER but the block has no DOCKER-USER jump: render it with dockerUser=true")
	}
	write := "Write lazypivpn block to " + rulesV4Path
	if !hasFilterTable(old) {
		write += ", in a new *filter table (it has none yet)"
	}
	backup := path.Join(backupDir, "rules.v4."+now.Format("20060102-150405"))
	return Persist{
		Backup: model.Change{Kind: "write", Path: backup, Content: string(old), Perm: fs.FileMode(0o600),
			Summary: "Back up " + rulesV4Path},
		Test: model.Change{Kind: "command", Args: []string{"iptables-restore", "--test"}, Content: string(updated),
			Summary: "Validate the new " + rulesV4Path + " (dry run, nothing loaded)"},
		Write: model.Change{Kind: "write", Path: rulesV4Path, Content: string(updated), Perm: fs.FileMode(0o640),
			Summary: write},
	}, nil
}

func hasDockerUserJump(block string) bool {
	for _, l := range strings.Split(block, "\n") {
		if strings.HasPrefix(l, "-I DOCKER-USER 1 -i ") {
			return true
		}
	}
	return false
}
