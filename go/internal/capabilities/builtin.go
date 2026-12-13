package capabilities

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"

	actionspkg "github.com/WilliamHudspeth/rgt-vault/go/internal/actions"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/hooks/pyfmt"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/vault"
)

// Built-in capability names.
const (
	EchoCapability = "secrets.echo"
	UseCapability  = "secrets.use"
)

var (
	// ErrActionNotFound is Python's ActionNotFoundError (HTTP 404).
	ErrActionNotFound = errors.New("capabilities: action not found")
	// ErrActionExecution is Python's ActionExecutionError (HTTP 500).
	ErrActionExecution = errors.New("capabilities: action execution failed")
)

// Action is one outbound action secrets.use can run against a leased
// secret (python server/actions.py ActionSpec). The real actions are
// provided by batch G8b; this package only defines the seam.
type Action interface {
	// ValidateParams checks the action parameters before any secret is
	// leased.
	ValidateParams(params map[string]any) error
	// Run performs the action. secret is wiped when Run returns: it must
	// not be retained, and the result must not contain it.
	Run(ctx context.Context, secret []byte, params map[string]any) (any, error)
}

// ActionRegistry resolves action names for secrets.use.
type ActionRegistry interface {
	// Action returns the named action or an error matching
	// ErrActionNotFound.
	Action(name string) (Action, error)
}

// ActionNotFound returns Python's ActionNotFoundError for name, given the
// registered names (for ActionRegistry implementations).
func ActionNotFound(name string, registered []string) error {
	return newError("ActionNotFoundError", nil, []error{ErrActionNotFound},
		"Unknown action '%s'. Registered: %s", name, pyfmt.SortedStringsRepr(registered))
}

// badPayloadErr is Python's ActionExecutionError for a missing or mistyped
// payload field of secrets.use: same class, text and ErrActionExecution kind
// as before (audit rows and parity unchanged), and also a validation error, so
// the HTTP layer answers 400 with this fixed text (RGT-537).
func badPayloadErr(format string, a ...any) error {
	return newError("ActionExecutionError", nil, []error{ErrActionExecution, vault.ErrValidation}, format, a...)
}

func actionErr(cause error, format string, a ...any) error {
	return newError("ActionExecutionError", cause, []error{ErrActionExecution}, format, a...)
}

// RegisterBuiltins registers secrets.echo and secrets.use (python
// register_builtin_capabilities). Calling it twice on one registry fails
// (names cannot be re-registered).
func RegisterBuiltins(r *Registry, actions ActionRegistry) error {
	if err := r.Register(Spec{
		Name:        EchoCapability,
		Description: "Diagnostic capability. Returns a fixed shape; never includes secrets.",
		Versions:    []int{1},
		Schema:      ParamList{"message"},
		Handler:     echo,
	}); err != nil {
		return err
	}
	return r.Register(Spec{
		Name: UseCapability,
		Description: "Lease a stored secret and run a registered v0.2 action against it. " +
			"Bridges legacy server-side actions into the capability model.",
		Versions:      []int{1},
		Schema:        ParamList{"secret_name", "namespace", "action", "params"},
		Handler:       useHandler(actions),
		LeasesSecrets: true,
	})
}

// echo proves the path end to end; it never includes secrets.
func echo(_ context.Context, payload map[string]any, c vault.CapabilityContext) (any, error) {
	msg := ""
	if m, ok := payload["message"]; ok {
		msg = pyfmt.Str(m)
	}
	return map[string]any{
		"ok":         true,
		"capability": c.Capability,
		"agent_id":   c.AgentID,
		"token_id":   c.TokenID,
		"message":    msg,
	}, nil
}

// useHandler leases a secret and runs an action against it; the secret
// never leaves the vault process.
func useHandler(actions ActionRegistry) Handler {
	return func(ctx context.Context, payload map[string]any, c vault.CapabilityContext) (any, error) {
		secretName, _ := payload["secret_name"].(string)
		if secretName == "" {
			return nil, badPayloadErr("'secret_name' is required")
		}
		actionName, _ := payload["action"].(string)
		if actionName == "" {
			return nil, badPayloadErr("'action' is required")
		}
		params := map[string]any{}
		if p, ok := payload["params"]; ok && pyTruthy(p) {
			m, isMap := p.(map[string]any)
			if !isMap {
				return nil, badPayloadErr("'params' must be a dict")
			}
			params = m
		}
		if actions == nil {
			return nil, ActionNotFound(actionName, nil)
		}
		act, err := actions.Action(actionName)
		if err != nil {
			return nil, err
		}
		if err := act.ValidateParams(params); err != nil {
			return nil, err
		}
		// Python validates the namespace only inside vault.execute, after the
		// action lookup and parameter check.
		namespace := vault.DefaultNamespace
		if ns, ok := payload["namespace"]; ok {
			s, isStr := ns.(string)
			if !isStr {
				return nil, payloadErr("'namespace' must be a string. Got %s.", pyTypeName(ns))
			}
			namespace = s
		}
		if c.Vault == nil {
			return nil, actionErr(nil, "secrets.use requires a vault")
		}
		var result any
		err = c.Vault.Lease(ctx, vault.LeaseRequest{
			Name:      secretName,
			Namespace: namespace,
			Agent:     c.AgentID,
			Purpose:   CapabilityPurpose(c.Capability),
			// RGT-543: shown to the operator before approval.
			UseAction: actionName, Destination: destinationOf(act, params),
		}, func(secret []byte) error {
			// RGT-523: name the secret for the destination check, with
			// exactly the values passed to Lease above.
			actx := actionspkg.WithSecretUse(ctx, actionspkg.SecretUse{
				Agent: c.AgentID, Namespace: namespace, Name: secretName, Purpose: CapabilityPurpose(c.Capability),
			})
			r, rerr := act.Run(actx, secret, params)
			if rerr != nil {
				return actionErr(rerr, "action %s failed; see server logs for details", pyfmt.Repr(actionName))
			}
			result = r
			return nil
		})
		if err != nil {
			return nil, err
		}
		return map[string]any{"ok": true, "action": actionName, "result": result}, nil
	}
}

// destinationReporter is implemented by an Action that sends the secret to a
// host: it returns the validated host:port, "" when it sends nothing.
type destinationReporter interface {
	ApprovalDestination(params map[string]any) string
}

func destinationOf(a Action, params map[string]any) string {
	if d, ok := a.(destinationReporter); ok {
		return d.ApprovalDestination(params)
	}
	return ""
}

// pyTruthy is Python truthiness for a JSON value (`x or {}`).
func pyTruthy(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case string:
		return x != ""
	case map[string]any:
		return len(x) > 0
	case []any:
		return len(x) > 0
	case float64:
		return x != 0
	case float32:
		return x != 0
	case json.Number:
		f, err := strconv.ParseFloat(x.String(), 64)
		return err != nil || f != 0
	case int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64:
		return fmt.Sprint(x) != "0"
	}
	return true
}

func pyTypeName(v any) string {
	switch x := v.(type) {
	case nil:
		return "NoneType"
	case bool:
		return "bool"
	case float32, float64:
		return "float"
	case int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64:
		return "int"
	case json.Number:
		if isPyInt(x) {
			return "int"
		}
		return "float"
	case map[string]any:
		return "dict"
	case []any:
		return "list"
	}
	return "object"
}
