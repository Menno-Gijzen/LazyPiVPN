package core

import (
	"fmt"
	"net/netip"
	"path"
	"time"

	"lazypivpn/internal/access"
	"lazypivpn/internal/model"
	"lazypivpn/internal/sys"
)

// This file is the ONLY place core touches access.Detect / access.TakeoverPlan.
// The target interface (being finalised in the access package) is:
//
//	Detect(rulesV4, chain, dev, clients) []Candidate
//	TakeoverPlan(c, fsys, ccdDir, backupDir, oldRulesV4, now) (Takeover, error)
//
// until it lands, the shim below adapts the current signatures. On rebase,
// replace the bodies with direct calls and delete the splitting logic.

// takeover mirrors the target access.Takeover.
type takeover struct {
	Backup     *model.Change // nil if there was no ccd file
	Removals   []model.Change
	CCD        model.Change
	NewRulesV4 []byte
}

func detectCandidates(rulesV4 []byte, chain, dev string, clients map[string]netip.Addr) []access.Candidate {
	return access.Detect(rulesV4, chain, clients)
}

func takeoverPlan(c access.Candidate, fsys sys.FS, ccdDir, backupDir string, oldRulesV4 []byte, now time.Time) (takeover, error) {
	changes, newRules, err := access.TakeoverPlan(c, fsys, ccdDir, backupDir, oldRulesV4, now)
	if err != nil {
		return takeover{}, err
	}
	if len(changes) < 1 {
		return takeover{}, fmt.Errorf("takeover plan is empty")
	}
	t := takeover{NewRulesV4: newRules}
	ccdPath := path.Join(ccdDir, c.Name)
	if changes[0].Kind == "write" && changes[0].Path != ccdPath {
		b := changes[0]
		t.Backup = &b
		changes = changes[1:]
	}
	last := changes[len(changes)-1]
	if last.Kind != "write" || last.Path != ccdPath {
		return takeover{}, fmt.Errorf("takeover plan: unexpected shape")
	}
	t.CCD = last
	t.Removals = changes[:len(changes)-1]
	return t, nil
}
