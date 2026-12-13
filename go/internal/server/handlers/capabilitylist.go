package handlers

import (
	"strings"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/policy"
)

// leaseAllowed reports whether the ABAC policy lets agent lease a secret for
// purpose, as GET /v1/capabilities/list needs to know (RGT-537). The lease
// itself evaluates action "read".
//
// With a named namespace it asks the policy exactly as the lease does. With
// namespace "*" ("any") there is no single namespace to ask about, so each
// allow rule that matches agent, purpose and action is tried:
//   - an allow rule for one literal namespace counts when the policy, asked
//     about that namespace, allows it (so a deny for that namespace removes
//     it);
//   - an allow rule with a glob namespace ("*", "team-*") names no single
//     namespace, so it counts unless a matching deny rule has the same
//     namespace pattern or covers every namespace. A narrower deny inside the
//     glob does not remove it: some namespace is still possible.
//
// The lease itself always has the last word on each secret.
func leaseAllowed(engine *policy.Engine, agent, namespace, purpose string) bool {
	if namespace != "*" {
		return engine.Evaluate(agent, namespace, purpose, "read").Allowed
	}
	var allows []string // namespace patterns of the matching allow rules
	var denies []string // namespace patterns of the matching deny rules
	for _, r := range engine.Rules() {
		if !ruleAttrMatches(r, "agent", agent) || !ruleAttrMatches(r, "purpose", purpose) || !ruleAttrMatches(r, "action", "read") {
			continue
		}
		ns := "*"
		if v, has := r.Get("namespace"); has {
			ns = asString(v)
		}
		effect, _ := r.Get("effect")
		switch strings.ToLower(asString(effect)) {
		case "allow":
			allows = append(allows, ns)
		case "deny":
			denies = append(denies, ns)
		}
	}
	for _, ns := range allows {
		if !strings.ContainsAny(ns, "*?[") {
			if engine.Evaluate(agent, ns, purpose, "read").Allowed {
				return true
			}
			continue
		}
		covered := false
		for _, d := range denies {
			if d == "*" || d == ns {
				covered = true
				break
			}
		}
		if !covered {
			return true
		}
	}
	return false
}

// ruleAttrMatches is the policy's own matching for one attribute of a rule: an
// absent attribute is "*".
func ruleAttrMatches(r policy.Rule, key, value string) bool {
	v, has := r.Get(key)
	if !has {
		return true
	}
	ok, err := policy.Match(value, asString(v))
	return err == nil && ok
}

func asString(v any) string {
	s, _ := v.(string)
	return s
}
