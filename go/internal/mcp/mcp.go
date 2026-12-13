// Package mcp implements a local stdio MCP (Model Context Protocol) server that
// bridges an MCP client to the rgt-vault HTTP backend (Ticket RGT-159).
// It speaks newline-delimited JSON-RPC 2.0 over stdio; bridges to the rgt-vault HTTP backend.
//
// Tools: list_secrets, lease_secret, revoke_secret, execute_secret and, for the
// capability platform (python/server/mcp_server.py), execute_capability and
// list_capabilities. There are no resources: the former vault://policy summary
// was removed (RGT-536) because no backend route tells a caller what its own
// token may do; a refused call now carries the server's reason instead. A v2 capability token is supplied by the caller as a tool argument
// or configured once with LoadCapabilityTokenFile; it is only ever forwarded
// to the backend and is never logged or echoed.
package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/WilliamHudspeth/rgt-vault/go/internal/apierr"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/buildinfo"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/logging"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/netguard"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/transport"
	"github.com/WilliamHudspeth/rgt-vault/go/internal/validation"
)

// DefaultBackendURL is the backend a Server talks to when none is given: the
// vault server's default listen address (cmd/server: 127.0.0.1:8765, D6).
const DefaultBackendURL = "http://127.0.0.1:8765"

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// Server holds the configuration and client for communicating with the vault backend.
type Server struct {
	backendURL    string
	token         string
	httpClient    *http.Client
	serverName    string
	serverVersion string
	// agent is an optional agent label sent with execute_secret,
	// lease_secret and the capability tools. Empty (the default) sends none:
	// the server uses the agent bound to the bearer token (batch H1) and
	// refuses a label that differs. Only a legacy shared-token server needs
	// it set.
	agent string
	// logger receives backend error details; stdout is the protocol channel,
	// so it must never point there. NewServer sets the hardened logger on
	// stderr; SetLogger(nil) disables logging.
	logger *slog.Logger
	// capToken is the default v2 capability token for execute_capability
	// (a tool argument overrides it). It is a credential: never logged,
	// never put in a tool result.
	capToken string
	// approvalWait bounds a call that may wait for a human (lease_secret,
	// execute_secret, execute_capability); other calls use requestTimeout.
	approvalWait time.Duration
}

// NewServer initializes a new Server with trimmed backendURL, default client timeout,
// and preset server info metadata. An empty backendURL means DefaultBackendURL.
func NewServer(backendURL, token string) *Server {
	if strings.TrimSpace(backendURL) == "" {
		backendURL = DefaultBackendURL
	}
	return &Server{
		backendURL:   strings.TrimSuffix(backendURL, "/"),
		token:        token,
		approvalWait: DefaultApprovalWait,
		httpClient: &http.Client{
			// No client-wide Timeout: each call sets its own deadline (do),
			// because a call that waits for approval outlives 10 seconds.
			Transport:     &http.Transport{DialContext: netguard.NewDialer(true).DialContext},
			CheckRedirect: transport.NoRedirect, // never replay the bearer token to a redirect target
		},
		logger:        stderrLogger(),
		serverName:    "rgt-vault-mcp",
		serverVersion: buildinfo.Version(),
	}
}

// SetTransport replaces the HTTP transport used to reach the backend (the
// TLS policy of internal/transport: TLS 1.2+, AEAD suites, --cacert). A nil
// transport keeps the default.
func (s *Server) SetTransport(rt http.RoundTripper) {
	if rt != nil {
		s.httpClient.Transport = rt
	}
}

type flusher interface {
	Flush() error
}

func (s *Server) writeResponse(out io.Writer, resp *rpcResponse) error {
	data, err := json.Marshal(resp)
	if err != nil {
		return err
	}
	if _, err := out.Write(data); err != nil {
		return err
	}
	if _, err := out.Write([]byte("\n")); err != nil {
		return err
	}
	if f, ok := out.(flusher); ok {
		return f.Flush()
	}
	return nil
}

// Limits of the concurrent tools/call handling in Serve.
const (
	// maxInFlightCalls bounds the tools/call requests running at once; one
	// more is refused at once with a tool error, so a flood cannot spawn an
	// unbounded number of goroutines (or backend requests).
	maxInFlightCalls = 8
	// shutdownGrace is how long Serve, after the client closed its end,
	// lets in-flight calls finish (a scripted client may pipe its requests
	// and close stdin straight away) before it cancels what is left (a call
	// parked on an approval).
	shutdownGrace = 1500 * time.Millisecond
)

// session is the state of one Serve: the serialised writer and the in-flight
// tools/call requests (cancellable by id).
type session struct {
	s   *Server
	out io.Writer
	ctx context.Context
	wg  sync.WaitGroup

	wmu    sync.Mutex    // serialises writes to out
	werr   error         // first write error
	failed chan struct{} // closed on the first write error

	mu       sync.Mutex
	inflight map[string]*inflightCall
}

type inflightCall struct {
	cancel    context.CancelFunc
	cancelled bool // cancelled by notifications/cancelled: no response is sent
}

func (ss *session) write(resp *rpcResponse) {
	ss.wmu.Lock()
	defer ss.wmu.Unlock()
	if ss.werr != nil {
		return
	}
	if ss.werr = ss.s.writeResponse(ss.out, resp); ss.werr != nil {
		close(ss.failed)
	}
}

func (ss *session) writeErr() error {
	ss.wmu.Lock()
	defer ss.wmu.Unlock()
	return ss.werr
}

// cancel handles notifications/cancelled: the matching in-flight call (if
// any) has its backend request cancelled and gets no response.
func (ss *session) cancel(params json.RawMessage) {
	var p struct {
		RequestID json.RawMessage `json:"requestId"`
	}
	if json.Unmarshal(params, &p) != nil || len(p.RequestID) == 0 {
		return
	}
	ss.mu.Lock()
	defer ss.mu.Unlock()
	if c, ok := ss.inflight[strings.TrimSpace(string(p.RequestID))]; ok {
		c.cancelled = true
		c.cancel()
	}
}

// startCall runs a tools/call request in its own goroutine so that a call
// parked on a human approval does not block ping, tools/list or other calls.
func (ss *session) startCall(req rpcRequest) {
	key := strings.TrimSpace(string(req.ID))
	ss.mu.Lock()
	if _, dup := ss.inflight[key]; dup {
		ss.mu.Unlock()
		ss.write(&rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32600, Message: "request id already in flight"}})
		return
	}
	if len(ss.inflight) >= maxInFlightCalls {
		ss.mu.Unlock()
		ss.write(callResult(req.ID, "too many tool calls in flight; wait for one to finish", true))
		return
	}
	ctx, cancel := context.WithCancel(ss.ctx)
	c := &inflightCall{cancel: cancel}
	ss.inflight[key] = c
	ss.mu.Unlock()

	ss.wg.Add(1)
	go func() {
		defer ss.wg.Done()
		defer cancel()
		var resp *rpcResponse
		func() {
			// A panic in a handler must neither kill the process nor leak
			// the slot: the caller gets an internal error.
			defer func() {
				if r := recover(); r != nil {
					ss.s.logError("panic in tools/call", key, errors.New(sprintPanic(r)))
					resp = &rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32603, Message: "internal error"}}
				}
			}()
			resp = ss.s.handleCtx(ctx, req)
		}()
		ss.mu.Lock()
		delete(ss.inflight, key)
		skip := c.cancelled || ss.ctx.Err() != nil && ctx.Err() != nil
		ss.mu.Unlock()
		if resp != nil && !skip {
			ss.write(resp)
		}
	}()
}

// Serve handles incoming JSON-RPC messages from the in reader and writes
// responses to the out writer. Requests other than tools/call are answered in
// order as they arrive; each tools/call runs concurrently (at most
// maxInFlightCalls), so a call waiting for an approval never blocks the rest
// of the session. When in ends, in-flight calls get shutdownGrace to finish
// and are then cancelled; Serve returns once they are done.
func (s *Server) Serve(in io.Reader, out io.Writer) error {
	ctx, cancelAll := context.WithCancel(context.Background())
	defer cancelAll()
	ss := &session{s: s, out: out, ctx: ctx, inflight: map[string]*inflightCall{}, failed: make(chan struct{})}

	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	// The reader runs on its own goroutine so that a broken output (the
	// client is gone but stdin is still open) is noticed without waiting for
	// the next input line. It ends when in does.
	lines := make(chan string)
	var scanErr error
	go func() {
		defer close(lines)
		for scanner.Scan() {
			select {
			case lines <- scanner.Text():
			case <-ss.failed:
				return
			}
		}
		scanErr = scanner.Err()
	}()

serve:
	for {
		var line string
		select {
		case l, ok := <-lines:
			if !ok {
				break serve
			}
			line = l
		case <-ss.failed:
			cancelAll()
			break serve
		}
		if strings.TrimSpace(line) == "" {
			continue
		}

		var req rpcRequest
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			ss.write(&rpcResponse{
				JSONRPC: "2.0",
				ID:      json.RawMessage("null"),
				Error:   &rpcError{Code: -32700, Message: err.Error()},
			})
			continue
		}
		if isNotification(req) {
			if req.Method == "notifications/cancelled" {
				ss.cancel(req.Params)
			}
			continue
		}
		if req.Method == "tools/call" && req.JSONRPC == "2.0" && strings.TrimSpace(string(req.ID)) != "null" {
			ss.startCall(req)
			continue
		}
		if resp := s.handle(req); resp != nil {
			ss.write(resp)
		}
	}

	// The client is gone (or the pipe broke): finish what is quick, cancel the rest.
	done := make(chan struct{})
	go func() { ss.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(shutdownGrace):
		cancelAll()
		<-done
	}
	if err := ss.writeErr(); err != nil {
		return err
	}
	select {
	case <-lines: // drained: the reader has finished, scanErr is final
		return scanErr
	default:
		return nil
	}
}

// toolSpec is the single source of truth for a tool: tools/list publishes it
// and callTool enforces its required string arguments, so they cannot drift.
type toolSpec struct {
	Name        string
	Description string
	Properties  map[string]any
	Required    []string // required non-empty string arguments
}

var stringProp = map[string]any{"type": "string"}

var toolSpecs = []toolSpec{
	{
		Name:        "list_secrets",
		Description: "List secret names in a namespace (no plaintext).",
		Properties:  map[string]any{"namespace": stringProp},
		Required:    []string{"namespace"},
	},
	{
		Name:        "lease_secret",
		Description: "Lease a secret: return its plaintext value for use by the agent.",
		Properties:  map[string]any{"namespace": stringProp, "name": stringProp},
		Required:    []string{"namespace", "name"},
	},
	{
		Name:        "revoke_secret",
		Description: "Revoke (soft-delete) a secret.",
		Properties:  map[string]any{"namespace": stringProp, "name": stringProp},
		Required:    []string{"namespace", "name"},
	},
	{
		Name:        "execute_secret",
		Description: "Execute a bounded action using a secret without returning the plaintext.",
		Properties: map[string]any{
			"namespace": stringProp,
			"name":      stringProp,
			"action":    stringProp,
			"purpose": map[string]any{
				"type":        "string",
				"maxLength":   maxPurposeLen,
				"description": "Why the secret is used (audited). Defaults to \"" + defaultPurpose + "\".",
			},
			"params": map[string]any{"type": "object", "additionalProperties": true},
		},
		Required: []string{"namespace", "name", "action"},
	},
	{
		Name: "execute_capability",
		Description: "Execute a registered capability with a v2 capability token (Agent Capability Platform). " +
			"Returns the capability's result, never a secret value.",
		Properties: map[string]any{
			"capability": map[string]any{"type": "string", "description": "Capability name, e.g. secrets.echo."},
			"agent_id": map[string]any{
				"type":        "string",
				"description": "Agent the token is bound to. Defaults to the server's configured agent label.",
			},
			"capability_token": map[string]any{
				"type":        "string",
				"description": "v2 capability token. Omit when the MCP server was started with a capability token file.",
			},
			"version": map[string]any{
				"type":        "integer",
				"minimum":     1,
				"description": "Capability version (default 1).",
			},
			"payload": map[string]any{"type": "object", "additionalProperties": true},
		},
		Required: []string{"capability"},
	},
	{
		Name:        "list_capabilities",
		Description: "List the capabilities an agent may execute (names, versions, parameter names).",
		Properties: map[string]any{
			"agent": map[string]any{
				"type":        "string",
				"description": "Agent to list for. Defaults to the server's configured agent label.",
			},
		},
		Required: []string{},
	},
}

func lookupTool(name string) (toolSpec, bool) {
	for _, t := range toolSpecs {
		if t.Name == name {
			return t, true
		}
	}
	return toolSpec{}, false
}

// approvalNote is appended to the description of every tool that can wait for
// a human; it names the time limit so the model (and its client) know a slow
// call is a pending approval, not a hang.
func (s *Server) approvalNote() string {
	return " May wait up to " + s.approvalWait.Round(time.Second).String() +
		" for a human to approve it; a refusal or a timeout comes back as an error with the reason."
}

// waitsForApproval lists the tools whose backend call may block on the
// approval broker.
var waitsForApproval = map[string]bool{"lease_secret": true, "execute_secret": true, "execute_capability": true}

// toolListing renders toolSpecs as the tools/list result.
func (s *Server) toolListing() []any {
	out := make([]any, 0, len(toolSpecs))
	for _, t := range toolSpecs {
		req := make([]any, len(t.Required))
		for i, r := range t.Required {
			req[i] = r
		}
		desc := t.Description
		if waitsForApproval[t.Name] {
			desc += s.approvalNote()
		}
		out = append(out, map[string]any{
			"name":        t.Name,
			"description": desc,
			"inputSchema": map[string]any{
				"type":       "object",
				"properties": t.Properties,
				"required":   req,
			},
		})
	}
	return out
}

// supportedProtocolVersions lists the MCP protocol revisions this server can
// speak, newest first. The tool surface is identical across all of them, so
// the server echoes the client's requested revision when it is listed and
// otherwise answers with the newest one (per the MCP lifecycle spec).
var supportedProtocolVersions = []string{"2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"}

func negotiateProtocolVersion(raw json.RawMessage) string {
	var p struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	_ = json.Unmarshal(raw, &p)
	for _, v := range supportedProtocolVersions {
		if v == p.ProtocolVersion {
			return v
		}
	}
	return supportedProtocolVersions[0]
}

// isNotification reports whether req is a JSON-RPC notification (no id). A
// server must never reply to a notification.
func isNotification(req rpcRequest) bool {
	id := strings.TrimSpace(string(req.ID))
	return id == ""
}

func (s *Server) handle(req rpcRequest) *rpcResponse {
	return s.handleCtx(context.Background(), req)
}

// callResult is a tools/call result carrying one text item.
func callResult(id json.RawMessage, text string, isError bool) *rpcResponse {
	return &rpcResponse{JSONRPC: "2.0", ID: id, Result: map[string]any{
		"content": []any{map[string]any{"type": "text", "text": text}},
		"isError": isError,
	}}
}

// handleCtx is handle with a context that cancels the backend request of a
// tools/call.
func (s *Server) handleCtx(ctx context.Context, req rpcRequest) *rpcResponse {
	if isNotification(req) {
		return nil
	}
	// MCP: request ids must not be null; JSON-RPC: jsonrpc must be "2.0" and
	// method must be present.
	if strings.TrimSpace(string(req.ID)) == "null" || req.JSONRPC != "2.0" || req.Method == "" {
		id := req.ID
		if strings.TrimSpace(string(id)) == "null" {
			id = json.RawMessage("null")
		}
		return &rpcResponse{JSONRPC: "2.0", ID: id, Error: &rpcError{Code: -32600, Message: "invalid request"}}
	}
	switch req.Method {
	case "ping":
		return &rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}}

	case "initialize":
		result := map[string]any{
			"protocolVersion": negotiateProtocolVersion(req.Params),
			"capabilities": map[string]any{
				"tools": map[string]any{},
			},
			"serverInfo": map[string]any{
				"name":    s.serverName,
				"version": s.serverVersion,
			},
		}
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  result,
		}

	case "tools/list":
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{"tools": s.toolListing()},
		}

	case "tools/call":
		var params struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return &rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error: &rpcError{
					Code:    -32602,
					Message: "invalid params: " + err.Error(),
				},
			}
		}

		text, isError := s.callToolCtx(ctx, params.Name, params.Arguments)
		result := map[string]any{
			"content": []any{
				map[string]any{
					"type": "text",
					"text": text,
				},
			},
			"isError": isError,
		}
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  result,
		}

	default:
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error: &rpcError{
				Code:    -32601,
				Message: "method not found: " + req.Method,
			},
		}
	}
}

func (s *Server) callTool(name string, args map[string]any) (string, bool) {
	return s.callToolCtx(context.Background(), name, args)
}

func (s *Server) callToolCtx(ctx context.Context, name string, args map[string]any) (string, bool) {
	getStr := func(key string) string {
		val, ok := args[key]
		if !ok {
			return ""
		}
		str, ok := val.(string)
		if !ok {
			return ""
		}
		return str
	}

	// Reject missing required args early rather than build "//" paths.
	spec, ok := lookupTool(name)
	if !ok {
		return "unknown tool: " + name, true
	}
	for _, key := range spec.Required {
		if getStr(key) == "" {
			return "missing required string argument: " + key, true
		}
	}

	switch name {
	case "list_secrets":
		ns := getStr("namespace")
		reqURL := s.backendURL + "/v1/secrets?namespace=" + url.QueryEscape(ns)
		resp, body, err := s.do(ctx, name, "GET", reqURL, nil)
		if err != nil {
			return s.unreachable(name, err)
		}
		if resp.StatusCode != http.StatusOK {
			return s.backendError("list_secrets", resp, body)
		}
		// Re-encode with a metadata-only shape: whatever the backend sends
		// (the stub list route still includes "value"), plaintext never
		// leaves through list_secrets.
		var res struct {
			Namespace string `json:"namespace"`
			Secrets   []struct {
				Name      string `json:"name"`
				Namespace string `json:"namespace,omitempty"`
				CreatedAt string `json:"created_at,omitempty"`
			} `json:"secrets"`
		}
		if err := json.Unmarshal(body, &res); err != nil {
			return "backend returned an invalid response", true
		}
		out, err := json.Marshal(res)
		if err != nil {
			return "encode error", true
		}
		return string(out), false

	case "lease_secret":
		ns := getStr("namespace")
		nm := getStr("name")
		// RGT-504: the one plaintext route, POST .../lease. The server leases
		// as the token's agent and needs a token with the agent AND lease
		// scopes; an agent-only token gets 403 here.
		reqURL := s.backendURL + "/v1/secrets/" + url.PathEscape(ns) + "/" + url.PathEscape(nm) + "/lease"
		leaseBody := map[string]any{}
		if s.agent != "" {
			leaseBody["agent"] = s.agent
		}
		lb, err := json.Marshal(leaseBody)
		if err != nil {
			return "encode error", true
		}
		resp, body, err := s.do(ctx, name, "POST", reqURL, lb)
		if err != nil {
			return s.unreachable(name, err)
		}
		if resp.StatusCode == http.StatusNotFound {
			return "secret not found", true
		}
		if resp.StatusCode != http.StatusOK {
			return s.backendError("lease_secret", resp, body)
		}
		var res struct {
			Value *string `json:"value"`
		}
		if err := json.Unmarshal(body, &res); err != nil {
			return "backend returned an invalid response", true
		}
		if res.Value == nil {
			return "backend did not return a secret value", true
		}
		return *res.Value, false

	case "revoke_secret":
		ns := getStr("namespace")
		nm := getStr("name")
		reqURL := s.backendURL + "/v1/secrets/" + url.PathEscape(ns) + "/" + url.PathEscape(nm) + "/revoke"
		resp, body, err := s.do(ctx, name, "POST", reqURL, nil)
		if err != nil {
			return s.unreachable(name, err)
		}
		if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusNoContent {
			return "revoked " + ns + "/" + nm, false
		}
		return s.backendError("revoke_secret", resp, body)

	case "execute_capability":
		return s.executeCapability(ctx, args)

	case "list_capabilities":
		return s.listCapabilities(ctx, args)

	case "execute_secret":
		ns := getStr("namespace")
		nm := getStr("name")
		act := getStr("action")

		var actionParams map[string]any
		if p, ok := args["params"]; ok {
			if pm, ok := p.(map[string]any); ok {
				actionParams = pm
			}
		}

		purpose := defaultPurpose
		if raw, present := args["purpose"]; present {
			p, isStr := raw.(string)
			if !isStr {
				return "invalid purpose: must be a string", true
			}
			// Validate first: blank-looking input can hide control or
			// separator characters (\n, U+2028) or exceed the length cap.
			clean, err := validation.ValidateFreeText(p, maxPurposeLen)
			if err != nil {
				return "invalid purpose: " + err.Error(), true
			}
			if strings.TrimSpace(clean) != "" {
				purpose = clean
			}
		}

		reqURL := s.backendURL + "/v1/secrets/" + url.PathEscape(ns) + "/" + url.PathEscape(nm) + "/use"
		reqBody := map[string]any{
			"action":  act,
			"purpose": purpose,
			"params":  actionParams,
		}
		if s.agent != "" {
			reqBody["agent"] = s.agent
		}
		bodyBytes, err := json.Marshal(reqBody)
		if err != nil {
			return "encode error: " + err.Error(), true
		}

		resp, body, err := s.do(ctx, name, "POST", reqURL, bodyBytes)
		if err != nil {
			return s.unreachable(name, err)
		}
		if resp.StatusCode == http.StatusOK {
			return string(body), false
		}
		return s.backendError("execute_secret", resp, body)

	default:
		return "unknown tool: " + name, true
	}
}

// maxLoggedErrorBody caps how much of a backend error body reaches the log.
const maxLoggedErrorBody = 512

// maxBackendBody bounds how much of any backend response is read.
const maxBackendBody = 4 << 20

// backendError turns a non-success backend response into a tool error. The
// full body is logged (stderr, truncated, credentials redacted). The model
// gets the server's own error envelope (errorText): its detail strings are
// written for callers, so the model can tell "wrong purpose" from "ask the
// human" from "not allowed at all"; stack traces and log-only internals are
// never in the envelope.
func (s *Server) backendError(tool string, resp *http.Response, body []byte, extra ...string) (string, bool) {
	// Redact credentials before truncating so a cut can never leave a token
	// prefix behind.
	logged := s.redact(string(body), extra...)
	if len(logged) > maxLoggedErrorBody {
		logged = logged[:maxLoggedErrorBody]
	}
	if l := s.log(); l != nil {
		l.Error("backend error", slog.String("tool", tool), slog.String("status", resp.Status), slog.String("body", logged))
	}
	return s.errorText(resp, body, extra...), true
}

// isAccessRefusal reports whether a backend answer refuses access to a secret
// name: a 403 PermissionError (the vault's honeytoken refusal; its only other
// source, rate limiting, is a 429, whatever the wording) or a 403 policy
// denial of a read/write.
func isAccessRefusal(status int, b apierr.Body) bool {
	if status != http.StatusForbidden {
		return false
	}
	return b.Error == "PermissionError" ||
		(b.Error == "PolicyDeniedError" && policyDenialDetail.MatchString(b.Detail))
}

// errorText renders the model-facing text of a refused call:
//
//	<error class>: <detail> (HTTP <code>, incident <id>)
//
// Every piece is redacted of credentials, neutralised (control characters,
// bidi overrides, invalid UTF-8 become "?") and capped. A body that is not
// the standard envelope (a proxy page, an empty reason) gives the status
// alone: "backend error: <status>".
func (s *Server) errorText(resp *http.Response, body []byte, extra ...string) string {
	status := apierr.SafeText(strings.TrimSpace(resp.Status), apierr.MaxClassRunes)
	b, ok := apierr.Parse(body)
	if !ok {
		return "backend error: " + status
	}
	clean := func(v string, max int) string {
		return apierr.SafeText(strings.TrimSpace(s.redact(v, extra...)), max)
	}
	class := clean(b.Error, apierr.MaxClassRunes)
	if class == "" {
		class = "error"
	}
	detail := b.Detail
	switch {
	case isAccessRefusal(resp.StatusCode, b):
		// Every refusal of a name looks the same to the model: a policy
		// denial, a denied namespace and a honeytoken (a decoy) must not be
		// told apart, and none may name the secret (the operator's log keeps
		// the real body). A name that does not exist stays "not found": the
		// server's existing behaviour.
		class, detail = "PolicyDeniedError", "access denied"
	case resp.StatusCode == http.StatusForbidden && b.Error == "PolicyDeniedError" && approvalTimeoutDetail.MatchString(detail):
		class = "approval timed out"
		detail = "a human did not approve in time (" + clean(detail, apierr.MaxDetailRunes) + ")"
	default:
		// The registry lists of "unknown capability/action" name things the
		// agent may not be allowed to see.
		detail = registeredList.ReplaceAllString(detail, "")
	}
	detail = clean(detail, apierr.MaxDetailRunes)
	if detail == "" {
		return "backend error: " + status
	}
	meta := "HTTP " + strconv.Itoa(resp.StatusCode)
	if id := clean(b.IncidentID, apierr.MaxIDRunes); id != "" {
		meta += ", incident " + id
	}
	return class + ": " + detail + " (" + meta + ")"
}

var (
	policyDenialDetail    = regexp.MustCompile(`^Agent '.*' denied (read|write) access to `)
	approvalTimeoutDetail = regexp.MustCompile(`approval denied for [^\n]*: approval timed out after \d+s$`)
	registeredList        = regexp.MustCompile(`\.?\s*Registered:.*$`)
)

// DefaultAgent was the agent label sent before H1. It is no longer applied
// automatically: with per-agent tokens the token decides the agent. Pass it
// to SetAgent (or --agent) only for a legacy shared-token server.
const DefaultAgent = "mcp-client"

const (
	defaultPurpose = "execute_secret tool call"
	maxPurposeLen  = 256
)

// SetAgent sets the agent label sent with the secret and capability tools,
// validated with the vault's agent rules (1-128 chars of [A-Za-z0-9_.@-]).
// "" clears it (the token's agent is used).
func (s *Server) SetAgent(agent string) error {
	if agent == "" {
		s.agent = ""
		return nil
	}
	a, err := validation.ValidateAgent(agent)
	if err != nil {
		return err
	}
	s.agent = a
	return nil
}

// SetLogger redirects backend error logging (nil disables it). Never pass a
// logger that writes to the protocol stream (stdout).
//
// Records go through internal/logging, which scrubs credentials and encodes
// control characters; build the logger with logging.New (a plain slog handler
// bypasses that).
func (s *Server) SetLogger(l *slog.Logger) { s.logger = l }

// stderrLogger is the default: the hardened logger writing readable text to
// stderr, never to the process default (which an embedder may point at stdout,
// the JSON-RPC channel).
func stderrLogger() *slog.Logger {
	l, err := logging.New(logging.WithStderr(), logging.WithFormat(logging.FormatText), logging.WithComponent("mcp"))
	if err != nil {
		return nil
	}
	return l
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// unreachable logs the transport error (it names the backend URL) and gives
// the client a fixed message.
func (s *Server) unreachable(tool string, err error) (string, bool) {
	if errors.Is(err, context.DeadlineExceeded) || isTimeout(err) {
		s.logError("backend call timed out", tool, err)
		return "timed out waiting for the vault (the request may still be pending approval)", true
	}
	s.logError("backend unreachable", tool, err)
	return "backend unreachable", true
}

// log returns the logger to use, or nil when logging is disabled.
func (s *Server) log() *slog.Logger { return s.logger }

// logError records a backend failure. The error text can name the backend URL
// and echo request data, so it travels as an attribute and is scrubbed by the
// logger.
func (s *Server) logError(msg, tool string, err error) {
	if l := s.log(); l != nil {
		l.Error(msg, slog.String("tool", tool), slog.String("error", err.Error()))
	}
}

// DefaultRequestTimeout bounds an ordinary backend call; DefaultApprovalWait
// bounds a call that may wait for a human: the server's default
// --approval-timeout (120s) plus a margin so the server's own "approval timed
// out" answer arrives before this side gives up.
const (
	DefaultRequestTimeout = 10 * time.Second
	DefaultApprovalWait   = 130 * time.Second
)

// SetApprovalWait sets how long lease_secret, execute_secret and
// execute_capability wait for the backend (set it to the server's
// --approval-timeout plus a margin). d <= 0 keeps DefaultApprovalWait.
func (s *Server) SetApprovalWait(d time.Duration) {
	if d <= 0 {
		d = DefaultApprovalWait
	}
	s.approvalWait = d
}

// timeoutFor is the deadline of a call to tool.
func (s *Server) timeoutFor(tool string) time.Duration {
	if waitsForApproval[tool] {
		return s.approvalWait
	}
	return DefaultRequestTimeout
}

func (s *Server) do(parent context.Context, tool, method, reqURL string, body []byte) (*http.Response, []byte, error) {
	ctx, cancel := context.WithTimeout(parent, s.timeoutFor(tool))
	defer cancel()
	var bodyReader io.Reader
	if len(body) > 0 {
		bodyReader = bytes.NewReader(body)
	}

	req, err := http.NewRequestWithContext(ctx, method, reqURL, bodyReader)
	if err != nil {
		return nil, nil, err
	}

	if s.token != "" {
		req.Header.Set("Authorization", "Bearer "+s.token)
	}
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxBackendBody))
	if err != nil {
		return nil, nil, err
	}

	return resp, respBody, nil
}

// sprintPanic renders a recovered panic value for the log.
func sprintPanic(r any) string {
	if e, ok := r.(error); ok {
		return e.Error()
	}
	return fmt.Sprint(r)
}
