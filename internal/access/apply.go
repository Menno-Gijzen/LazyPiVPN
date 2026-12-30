package access

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"strings"
	"time"

	"lazypivpn/internal/model"
	"lazypivpn/internal/sys"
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

// present runs an iptables check/list command: exit 0 = true, non-zero exit =
// false, anything else (iptables missing, cancelled) = error.
func present(ctx context.Context, r sys.Runner, args ...string) (bool, error) {
	_, err := r.Run(ctx, "iptables", args...)
	if err == nil {
		return true, nil
	}
	if sys.IsExit(err) {
		return false, nil
	}
	return false, fmt.Errorf("iptables %s: %w", strings.Join(args, " "), err)
}

// HookState checks which jumps into chain/inChain exist. It only reads.
func HookState(ctx context.Context, r sys.Runner, chain, inChain, dev string) (Hooks, error) {
	var h Hooks
	if err := checkHookArgs(chain, inChain, dev); err != nil {
		return h, err
	}
	var err error
	if h.Forward, err = present(ctx, r, "-C", "FORWARD", "-i", dev, "-j", chain); err != nil {
		return h, err
	}
	if h.DockerUserExists, err = present(ctx, r, "-S", "DOCKER-USER"); err != nil {
		return h, err
	}
	if h.DockerUserExists {
		if h.DockerUser, err = present(ctx, r, "-C", "DOCKER-USER", "-i", dev, "-j", chain); err != nil {
			return h, err
		}
	}
	if h.Input, err = present(ctx, r, "-C", "INPUT", "-i", dev, "-j", inChain); err != nil {
		return h, err
	}
	return h, nil
}

// HookPlan inserts the missing jumps at position 1. The chains themselves are
// created by the LivePlan restore, so apply that first.
func HookPlan(h Hooks, chain, inChain, dev string) ([]model.Change, error) {
	if err := checkHookArgs(chain, inChain, dev); err != nil {
		return nil, err
	}
	var out []model.Change
	add := func(parent, target string) {
		out = append(out, model.Change{
			Kind:    "command",
			Args:    []string{"iptables", "-I", parent, "1", "-i", dev, "-j", target},
			Summary: fmt.Sprintf("Insert jump %s -> %s for %s", parent, target, dev),
		})
	}
	if !h.Forward {
		add("FORWARD", chain)
	}
	if h.DockerUserExists && !h.DockerUser {
		add("DOCKER-USER", chain)
	}
	if !h.Input {
		add("INPUT", inChain)
	}
	return out, nil
}

// PersistPlan plans the reboot-persistence update of rules.v4: backup of the
// current file, an iptables-restore --test of the new full content, then the
// write. Nothing is changed by planning. block comes from RenderBlock.
func PersistPlan(fsys sys.FS, rulesV4Path, block, backupDir string, now time.Time) ([]model.Change, error) {
	old, err := fsys.ReadFile(rulesV4Path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", rulesV4Path, err)
	}
	if len(old) == 0 {
		return nil, errors.New(rulesV4Path + " is empty")
	}
	updated, err := ReplaceBlock(old, block)
	if err != nil {
		return nil, err
	}
	backup := path.Join(backupDir, "rules.v4."+now.Format("20060102-150405"))
	return []model.Change{
		{Kind: "write", Path: backup, Content: string(old), Perm: fs.FileMode(0o600),
			Summary: "Back up " + rulesV4Path},
		{Kind: "command", Args: []string{"iptables-restore", "--test"}, Content: string(updated),
			Summary: "Validate the new " + rulesV4Path + " (dry run, nothing loaded)"},
		{Kind: "write", Path: rulesV4Path, Content: string(updated), Perm: fs.FileMode(0o640),
			Summary: "Write lazypivpn block to " + rulesV4Path},
	}, nil
}
