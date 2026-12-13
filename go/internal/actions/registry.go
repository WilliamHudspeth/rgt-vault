package actions

import (
	"context"
	"fmt"
	"log/slog"
	"net/url"
	"sort"
	"sync"
)

// Func is an action body. secret is owned by the caller and must not be
// retained or logged. The returned map must be JSON-serialisable.
type Func func(ctx context.Context, secret []byte, params map[string]any) (map[string]any, error)

// Spec describes one registered action.
type Spec struct {
	Name         string
	Description  string
	ParamsSchema []string // the only param keys the action accepts
	Fn           Func
	// Destination, when set, makes the action an HTTP action: it validates
	// params exactly as Fn does before it sends anything and returns the URL
	// the secret would be sent to. It must be pure (no network, no secret).
	// An error means Fn would refuse the request. nil: the action sends
	// nothing (echo).
	Destination func(params map[string]any) (*url.URL, error)
	// NoDestination states that the action sends the secret nowhere (echo).
	// An action with neither this nor Destination is shown to the operator
	// as destination "<unknown>", so a new action can never silently show
	// nothing (RGT-543 review).
	NoDestination bool
}

// ValidateParams mirrors ActionSpec.validate_params: params must be present
// (nil is treated as empty) and contain no key outside ParamsSchema.
func (s Spec) ValidateParams(params map[string]any) error {
	allowed := make(map[string]struct{}, len(s.ParamsSchema))
	for _, k := range s.ParamsSchema {
		allowed[k] = struct{}{}
	}
	var unknown []string
	for k := range params {
		if _, ok := allowed[k]; !ok {
			unknown = append(unknown, k)
		}
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		schema := append([]string(nil), s.ParamsSchema...)
		sort.Strings(schema)
		return rejectErr("Action '%s' got unknown param(s): %s. Allowed: %s", s.Name, pyList(unknown), pyList(schema))
	}
	return nil
}

func pyList(xs []string) string {
	out := "["
	for i, x := range xs {
		if i > 0 {
			out += ", "
		}
		out += "'" + x + "'"
	}
	return out + "]"
}

// Registry is a name -> Spec map. It is safe for concurrent use.
type Registry struct {
	mu     sync.RWMutex
	order  []string
	byName map[string]Spec
	log    *slog.Logger
	// onExecuted writes the ACTION_EXECUTED audit row (RGT-527); nil = none.
	onExecuted func(ctx context.Context, e Executed) error
}

// SetExecutedHook sets the callback Execute calls once for every HTTP action
// that was sent (not for a refused destination). If the callback returns an
// error the action's result is withheld. Set it before serving requests.
func (r *Registry) SetExecutedHook(fn func(ctx context.Context, e Executed) error) {
	r.mu.Lock()
	r.onExecuted = fn
	r.mu.Unlock()
}

// NewRegistry returns an empty registry. log may be nil (discard).
func NewRegistry(log *slog.Logger) *Registry {
	return &Registry{byName: map[string]Spec{}, log: loggerOrDiscard(log)}
}

// Register adds spec; duplicate or empty names are an error.
func (r *Registry) Register(spec Spec) error {
	if spec.Name == "" {
		return fmt.Errorf("action name must be a non-empty string")
	}
	if spec.Fn == nil {
		return fmt.Errorf("action %q has no function", spec.Name)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, dup := r.byName[spec.Name]; dup {
		return fmt.Errorf("action %q is already registered", spec.Name)
	}
	r.byName[spec.Name] = spec
	r.order = append(r.order, spec.Name)
	return nil
}

// Get returns the spec or an ErrActionNotFound error listing registered names.
func (r *Registry) Get(name string) (Spec, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	s, ok := r.byName[name]
	if !ok {
		names := append([]string(nil), r.order...)
		sort.Strings(names)
		return Spec{}, notFound("Unknown action '%s'. Registered: %s", name, pyList(names))
	}
	return s, nil
}

// List returns the specs in registration order.
func (r *Registry) List() []Spec {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Spec, 0, len(r.order))
	for _, n := range r.order {
		out = append(out, r.byName[n])
	}
	return out
}

// Execute looks the action up, validates params, runs it, and converts any
// non-*Error failure or panic into a fixed message: raw error text can embed
// request headers, so it is never returned to the caller (Python's P0-2 rule).
func (r *Registry) Execute(ctx context.Context, name string, secret []byte, params map[string]any) (out map[string]any, err error) {
	spec, err := r.Get(name)
	if err != nil {
		return nil, err
	}
	if err := spec.ValidateParams(params); err != nil {
		return nil, err
	}
	r.mu.RLock()
	hook := r.onExecuted
	r.mu.RUnlock()
	if hook != nil {
		sent := &execRecord{}
		ctx = withExecRecord(ctx, sent)
		// Registered before the recover below, so it runs after it: a panic
		// after the request was sent still leaves its row.
		defer func() {
			dest, stat, redacted, ok := sent.snapshot()
			if !ok {
				return
			}
			use, _ := SecretUseFrom(ctx)
			actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), execAuditTimeout)
			defer cancel()
			if aerr := hook(actx, Executed{Use: use, Action: name, Destination: dest, Status: stat, Redacted: redacted}); aerr != nil {
				r.log.Error("action audit row could not be written; result withheld", "action", spec.Name)
				out, err = nil, auditAfterSendErr(name)
			}
		}()
	}
	defer func() {
		if rec := recover(); rec != nil {
			// The panic value is deliberately not logged or returned.
			r.log.Error("action panicked; details suppressed", "action", name)
			out, err = nil, execErr("Action '%s' failed; see server logs for details.", name)
		}
	}()
	out, err = spec.Fn(ctx, secret, params)
	if err != nil {
		var ae *Error
		if asError(err, &ae) {
			return nil, ae // not err: a wrapper around it could carry other text
		}
		r.log.Error("action failed; details suppressed", "action", name)
		return nil, execErr("Action '%s' failed; see server logs for details.", name)
	}
	return out, nil
}

// DestinationInvalid is what ApprovalDestination returns for an HTTP action
// whose URL cannot be used: the action will be refused.
const DestinationInvalid = "<invalid>"

// DestinationUnknown is what ApprovalDestination returns for an action that
// neither reports a destination nor says it sends nothing.
const DestinationUnknown = "<unknown>"

// ApprovalDestination returns what an operator is shown before approving a
// use of a secret with action name (RGT-543): the validated host:port the
// secret would be sent to (never the path, the query or the scheme), "" for
// an action that sends nothing or an unknown one, and DestinationInvalid when
// the action is an HTTP action whose params the action itself would refuse.
// It runs the same URL validation as the action, computed from the params the
// caller sent, before anything is leased.
func (r *Registry) ApprovalDestination(name string, params map[string]any) string {
	spec, err := r.Get(name)
	switch {
	case err != nil: // an unknown action is refused before anything is parked
		return ""
	case spec.Destination == nil && spec.NoDestination:
		return ""
	case spec.Destination == nil:
		return DestinationUnknown
	}
	u, err := spec.Destination(params)
	if err != nil || u == nil {
		return DestinationInvalid
	}
	return hostPort(u)
}
