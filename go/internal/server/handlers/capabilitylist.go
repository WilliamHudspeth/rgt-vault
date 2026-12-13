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
// namespace "*" ("any") there is no single namespace to ask about, so the
// answer is: some allow rule matches agent, purpose and action (whatever its
// namespace), and no deny rule that covers every namespace matches them. A
// deny rule for one namespace does not hide a capability the agent can still
// use elsewhere; the lease itself always has the last word.
func leaseAllowed(engine *policy.Engine, agent, namespace, purpose string) bool {
	if namespace != "*" {
		return engine.Evaluate(agent, namespace, purpose, "read").Allowed
	}
	allowed := false
	for _, r := range engine.Rules() {
		if !ruleAttrMatches(r, "agent", agent) || !ruleAttrMatches(r, "purpose", purpose) || !ruleAttrMatches(r, "action", "read") {
			continue
		}
		effect, _ := r.Get("effect")
		switch strings.ToLower(asString(effect)) {
		case "deny":
			if ns, has := r.Get("namespace"); !has || asString(ns) == "*" {
				return false
			}
		case "allow":
			allowed = true
		}
	}
	return allowed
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
