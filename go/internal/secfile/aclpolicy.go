package secfile

import "errors"

// The decisions of TightenFile, TightenDir and RepairACL that do not need the
// Windows API, kept apart (with SIDs as strings) so that they are tested on
// every platform.

// ownerAcceptable: SYSTEM and BUILTIN\Administrators may own the file; the
// current user may too, except for a file that a service running as SYSTEM
// will read (forSystemService), which SYSTEM refuses when anyone else owns it
// (RGT-551 review). An unreadable owner ("") is never acceptable.
func ownerAcceptable(owner string, forSystemService bool, me, system, admins string) bool {
	switch {
	case owner == "":
		return false
	case owner == system || owner == admins:
		return true
	case forSystemService:
		return false
	default:
		return owner == me
	}
}

// aclFacts is what was read from the file's security descriptor.
type aclFacts struct {
	Owner          string // "" if it could not be read
	HasDACL        bool   // false: NULL or unreadable DACL
	Protected      bool
	EntriesTrusted bool // every entry is an allow entry for a trusted account, none inherited
}

// buildFacts assembles the facts. The owner is recorded whatever the DACL
// looks like: a file with a NULL DACL that another user owns must still be
// reported as owned by that user (RGT-551 review LOW-2).
func buildFacts(owner string, ownerErr error, hasDACL bool, daclErr error, protected bool, entriesTrusted func() bool) aclFacts {
	var f aclFacts
	if ownerErr == nil {
		f.Owner = owner
	}
	if !hasDACL || daclErr != nil {
		return f
	}
	f.HasDACL = true
	f.Protected = protected
	f.EntriesTrusted = entriesTrusted != nil && entriesTrusted()
	return f
}

// tightenPlan says what to do with a file whose facts are f.
type tightenPlan struct {
	Rewrite  bool // replace the DACL
	SetOwner bool // also make Administrators the owner (service layout only)
	OwnerBad bool // the owner is unacceptable and will stay so: an error, after any rewrite
}

func planTighten(f aclFacts, force, forSystemService bool, me, system, admins string) tightenPlan {
	ownerOK := ownerAcceptable(f.Owner, forSystemService, me, system, admins)
	p := tightenPlan{Rewrite: force || !f.HasDACL || !f.Protected || !f.EntriesTrusted || !ownerOK}
	if !ownerOK {
		if forSystemService && f.Owner != "" {
			p.SetOwner = true
		} else {
			p.OwnerBad = true
		}
	}
	return p
}

var errNeedElevation = errors.New("run it from an elevated prompt (Administrators must be able to take ownership)")
