package secfile

import (
	"errors"
	"testing"
)

const (
	sidMe     = "S-1-5-21-1-2-3-1001"
	sidOther  = "S-1-5-21-1-2-3-4242"
	sidSystem = "S-1-5-18"
	sidAdmins = "S-1-5-32-544"
)

func TestOwnerAcceptable(t *testing.T) {
	for _, c := range []struct {
		name    string
		owner   string
		service bool
		want    bool
	}{
		{"me, ordinary layout", sidMe, false, true},
		{"me, service layout: SYSTEM refuses it", sidMe, true, false},
		{"SYSTEM", sidSystem, false, true},
		{"SYSTEM, service layout", sidSystem, true, true},
		{"Administrators", sidAdmins, false, true},
		{"Administrators, service layout", sidAdmins, true, true},
		{"another user", sidOther, false, false},
		{"another user, service layout", sidOther, true, false},
		{"unreadable owner", "", false, false},
		{"unreadable owner, service layout", "", true, false},
	} {
		if got := ownerAcceptable(c.owner, c.service, sidMe, sidSystem, sidAdmins); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

// LOW-2: a NULL DACL must not hide the owner.
func TestBuildFactsKeepsTheOwnerWhateverTheDACL(t *testing.T) {
	trusted := func() bool { return true }
	for name, f := range map[string]aclFacts{
		"NULL DACL":       buildFacts(sidOther, nil, false, nil, false, trusted),
		"unreadable DACL": buildFacts(sidOther, nil, true, errors.New("denied"), true, trusted),
		"good DACL":       buildFacts(sidOther, nil, true, nil, true, trusted),
	} {
		if f.Owner != sidOther {
			t.Errorf("%s: owner %q lost", name, f.Owner)
		}
	}
	if f := buildFacts(sidOther, errors.New("no owner"), true, nil, true, trusted); f.Owner != "" {
		t.Errorf("an unreadable owner was kept: %q", f.Owner)
	}
	if f := buildFacts(sidMe, nil, false, nil, true, func() bool { t.Fatal("entries were evaluated for a NULL DACL"); return true }); f.HasDACL || f.EntriesTrusted {
		t.Errorf("NULL DACL taken for a DACL: %+v", f)
	}
	if f := buildFacts(sidMe, nil, true, nil, false, trusted); f.Protected || !f.HasDACL || !f.EntriesTrusted {
		t.Errorf("unprotected DACL: %+v", f)
	}
}

func TestPlanTighten(t *testing.T) {
	good := aclFacts{Owner: sidMe, HasDACL: true, Protected: true, EntriesTrusted: true}
	plan := func(f aclFacts, force, service bool) tightenPlan {
		return planTighten(f, force, service, sidMe, sidSystem, sidAdmins)
	}
	if p := plan(good, false, false); p != (tightenPlan{}) {
		t.Errorf("a good file was touched: %+v", p)
	}
	if p := plan(good, true, false); !p.Rewrite || p.SetOwner || p.OwnerBad {
		t.Errorf("force: %+v", p)
	}
	for name, f := range map[string]aclFacts{
		"unprotected":   {Owner: sidMe, HasDACL: true, EntriesTrusted: true},
		"loose entries": {Owner: sidMe, HasDACL: true, Protected: true},
		"NULL DACL":     {Owner: sidMe},
	} {
		if p := plan(f, false, false); !p.Rewrite || p.OwnerBad || p.SetOwner {
			t.Errorf("%s: %+v", name, p)
		}
	}
	// Foreign owner, ordinary layout: the ACL is rewritten and the owner reported.
	foreign := aclFacts{Owner: sidOther, HasDACL: true, Protected: true, EntriesTrusted: true}
	if p := plan(foreign, false, false); !p.Rewrite || !p.OwnerBad || p.SetOwner {
		t.Errorf("foreign owner: %+v", p)
	}
	// ...also with a NULL DACL (LOW-2): the owner check does not depend on the DACL.
	if p := plan(aclFacts{Owner: sidOther}, false, false); !p.OwnerBad {
		t.Errorf("foreign owner with a NULL DACL passed: %+v", p)
	}
	// Service layout (LOW-1): the current user owning the file is not enough, Administrators must take it.
	mine := aclFacts{Owner: sidMe, HasDACL: true, Protected: true, EntriesTrusted: true}
	if p := plan(mine, true, true); !p.Rewrite || !p.SetOwner || p.OwnerBad {
		t.Errorf("service layout, my file: %+v", p)
	}
	if p := plan(aclFacts{Owner: sidOther}, true, true); !p.SetOwner {
		t.Errorf("service layout, foreign owner, NULL DACL: %+v", p)
	}
	if p := plan(aclFacts{Owner: sidAdmins, HasDACL: true, Protected: true, EntriesTrusted: true}, true, true); p.SetOwner || p.OwnerBad {
		t.Errorf("service layout, Administrators already own it: %+v", p)
	}
	// An unreadable owner is never fine, and cannot be replaced blind.
	if p := plan(aclFacts{HasDACL: true, Protected: true, EntriesTrusted: true}, false, true); !p.OwnerBad || p.SetOwner {
		t.Errorf("unreadable owner: %+v", p)
	}
}
