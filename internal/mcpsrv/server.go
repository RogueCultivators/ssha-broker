// Package mcpsrv exposes the ssha broker over the Model Context Protocol, so
// agents such as pi, Codex, Claude Code and Cursor can run remote commands
// without ever holding an SSH key.
package mcpsrv

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"ssha/internal/audit"
	"ssha/internal/broker"
	"ssha/internal/config"
	"ssha/internal/gitx"
)

// Instructions are surfaced to the connecting agent at initialize time.
const Instructions = `ssha is an SSH broker. The hosts, their credentials and the policy live on the ssha server; you never receive an SSH key.

Workflow:
1. Call ssh_list_hosts to see what you can reach. Each host reports its policy mode and the
   operator's free-text note: what runs on it, the systemd unit names, the log paths. Pass query
   to search those notes, e.g. query="payment", instead of asking the user which machine to use.
2. If a command might be restricted, call ssh_policy_check before running it.
3. Call ssh_exec for one host, ssh_exec_many for several hosts at once (hosts, tags or query).
4. Use ssh_upload / ssh_download to move files.

Rules and behavior:
- Policy modes: allow (deny list only), readonly (allow list only), deny (nothing runs).
- timeouts and output limits can only be shortened by your request, never extended.
- Every call, including denied ones, is written to a tamper-evident audit log and returns an audit_id.
- A non-zero exit_code is a normal result, not an error. Read stderr.
- When a result says "denied", do not retry the same command; choose an allowed approach or stop and report.
- Credentials live on the ssha server and are never sent to you. If a host reports a missing
  password source or a host key mismatch, report it to the user; do not attempt to change the
  ssha configuration or the ssh known_hosts file yourself.
- A host may withhold its identity: its address, port, user and proxy are then absent from
  tool results, and any that appear in output, errors or audit records are replaced with
  <host>, <user> or <redacted>. Treat those as opaque identifiers, not as missing data.
  Do not try to discover the real values (no /etc/hosts, hostname -I, ip a, curl ifconfig.me).
- The note is written by hand and is not a schema: read it, and do not assume fields that are not
  there. If it does not say how to operate something, ask the user rather than guessing.
- Never pass --reveal to the ssha CLI: that flag disables identity hiding and is for the
  human operator only.

Elevation:
- When a task needs root, pass sudo=true (CLI: --sudo). ssha answers sudo's password prompt
  from the host's stored secret; sudoers still decides what the account may run.
  Do not put a password in a command, and do not pipe one to sudo yourself.
- Policy is checked on the sudo-prefixed command, so ssh_policy_check with sudo=true answers
  the same question ssh_exec will ask. A readonly host needs an allow rule that matches "sudo ...".
- If the result says no sudo password is stored, tell the user to set it in the editor
  (高级设置 → sudo) or in sudo.password_env / sudo.password_file. Do not add NOPASSWD yourself.

Git:
- Call git_accounts before a push or fetch. It lists accounts and hosts, never a password or a key.
- Call git with op set to fetch, pull, push, clone or ls-remote. dir is the repository.
  Do not run git yourself, and do not put a token or password in the remote URL.
- Force push is denied unless the account allows it. Do not retry a denial with --force.
- A non-zero exit_code is git's own result. Read stderr. A decision of denied is final.`

// New builds an MCP server bound to a backend.
func New(be Backend, name, version string) *mcp.Server {
	s := mcp.NewServer(&mcp.Implementation{Name: name, Version: version}, &mcp.ServerOptions{
		Instructions: Instructions,
	})
	registerTools(s, be)
	return s
}

// RunStdio serves the MCP protocol over stdin/stdout.
func RunStdio(ctx context.Context, be Backend, name, version string) error {
	s := New(be, name, version)
	return s.Run(ctx, &mcp.StdioTransport{})
}

// RunHTTP serves the MCP streamable HTTP transport, authenticating each
// request with a bearer token from the configuration.
func RunHTTP(ctx context.Context, b *broker.Broker, name, version, addr string, tokens []config.Token) error {
	if addr == "" {
		addr = "127.0.0.1:8765"
	}
	if len(tokens) == 0 && !isLoopback(addr) {
		return fmt.Errorf("refusing to serve %s without tokens: configure server.tokens or bind to 127.0.0.1", addr)
	}

	idle := b.Config().Server.SessionTimeout.D()
	switch {
	case idle < 0:
		idle = 0 // explicitly disabled
	case idle == 0:
		idle = config.DefaultSessionTimeout
	}
	// A client that goes away without DELETE leaves its session behind; the
	// timeout is what reclaims it. Sessions closed this way simply require a
	// new initialize on the next request.
	opts := &mcp.StreamableHTTPOptions{SessionTimeout: idle}

	type route struct {
		name    string
		token   string
		handler http.Handler
	}
	routes := make([]*route, 0, len(tokens))
	for i := range tokens {
		t := tokens[i]
		secret, err := t.Resolve()
		if err != nil {
			return err
		}
		var be Backend = b
		scope := "all hosts"
		if len(t.Hosts) > 0 || len(t.Tags) > 0 {
			be = &scoped{base: b, token: t.Name, hosts: t.Hosts, tags: t.Tags}
			scope = fmt.Sprintf("hosts=%v tags=%v", t.Hosts, t.Tags)
		}
		srv := New(be, name, version)
		h := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, opts)
		routes = append(routes, &route{name: t.Name, token: secret, handler: h})
		slog.Info("mcp token registered", "token", t.Name, "scope", scope)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprintln(w, "ok")
	})

	if len(routes) == 0 {
		// Anonymous mode, only reachable when bound to loopback.
		srv := New(b, name, version)
		h := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, opts)
		mux.Handle("/mcp", h)
	} else {
		mux.HandleFunc("/mcp", func(w http.ResponseWriter, r *http.Request) {
			got := bearerToken(r)
			for _, rt := range routes {
				if constEq(got, rt.token) {
					rt.handler.ServeHTTP(w, r)
					return
				}
			}
			w.Header().Set("WWW-Authenticate", `Bearer realm="ssha"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
		})
	}

	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	errCh := make(chan error, 1)
	go func() {
		slog.Info("ssha mcp listening", "addr", addr, "tokens", len(routes))
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return srv.Shutdown(shutdownCtx)
	case err := <-errCh:
		return err
	}
}

func bearerToken(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if len(h) > 7 && strings.EqualFold(h[:7], "bearer ") {
		return strings.TrimSpace(h[7:])
	}
	if v := r.Header.Get("X-API-Key"); v != "" {
		return strings.TrimSpace(v)
	}
	return ""
}

func constEq(a, b string) bool {
	if a == "" || b == "" || len(a) != len(b) {
		return false
	}
	var diff byte
	for i := 0; i < len(a); i++ {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}

func isLoopback(addr string) bool {
	host := addr
	if i := strings.LastIndex(addr, ":"); i >= 0 {
		host = addr[:i]
	}
	host = strings.Trim(host, "[]")
	switch host {
	case "localhost":
		return true
	}
	if ip := strings.Split(host, ".")[0]; ip == "127" {
		return true
	}
	return host == "::1"
}

// ---------------------------------------------------------------------------
// Tool input/output types
// ---------------------------------------------------------------------------

type listHostsInput struct {
	Tags            []string `json:"tags,omitempty" jsonschema:"Only return hosts carrying all of these tags."`
	NameGlob        []string `json:"name_glob,omitempty" jsonschema:"Only return hosts whose name matches one of these glob patterns, e.g. web-*."`
	Query           string   `json:"query,omitempty" jsonschema:"Free-text search over the host name, the operator's note and the tags. Use this to find where a service lives, e.g. query=\"payment\"."`
	IncludeDisabled bool     `json:"include_disabled,omitempty" jsonschema:"Also list hosts that are disabled in the ssha config."`
}

type listHostsOutput struct {
	Hosts []broker.HostInfo `json:"hosts"`
	Count int               `json:"count"`
}

type execInput struct {
	Host           string            `json:"host" jsonschema:"Target host name, exactly as returned by ssh_list_hosts."`
	Command        string            `json:"command" jsonschema:"Shell command to run on the remote host."`
	Cwd            string            `json:"cwd,omitempty" jsonschema:"Working directory. Defaults to the host's configured work_dir, otherwise the login directory."`
	Env            map[string]string `json:"env,omitempty" jsonschema:"Extra environment variables to export before the command."`
	TimeoutSeconds int               `json:"timeout_seconds,omitempty" jsonschema:"Per-command timeout. Can only shorten the host's policy limit. 0 means use the policy limit."`
	MaxOutputBytes int               `json:"max_output_bytes,omitempty" jsonschema:"Cap on captured stdout and stderr combined. Can only lower the host's policy limit."`
	Sudo           bool              `json:"sudo,omitempty" jsonschema:"Run through sudo. ssha answers the password prompt; sudoers still decides what is allowed. Policy is checked on the sudo-prefixed command."`
	SudoUser       string            `json:"sudo_user,omitempty" jsonschema:"Account to become when sudo is true. Defaults to the host's sudo.user, then root."`
}

type execManyInput struct {
	Hosts          []string `json:"hosts,omitempty" jsonschema:"Explicit host names to run on."`
	Tags           []string `json:"tags,omitempty" jsonschema:"Select every host carrying all of these tags instead of naming hosts."`
	Query          string   `json:"query,omitempty" jsonschema:"Select hosts by free-text search over name, note and tags, e.g. payment."`
	Command        string   `json:"command" jsonschema:"Shell command to run on each host."`
	Cwd            string   `json:"cwd,omitempty" jsonschema:"Working directory for each host."`
	TimeoutSeconds int      `json:"timeout_seconds,omitempty" jsonschema:"Per-command timeout, capped by each host's policy."`
	Concurrency    int      `json:"concurrency,omitempty" jsonschema:"Maximum parallel connections. Defaults to 8."`
	Sudo           bool     `json:"sudo,omitempty" jsonschema:"Run through sudo on every host, as in ssh_exec."`
	SudoUser       string   `json:"sudo_user,omitempty" jsonschema:"Account to become when sudo is true."`
}

type execManyOutput struct {
	Results   []*broker.ExecResult `json:"results"`
	HostCount int                  `json:"host_count"`
	Denied    int                  `json:"denied_count"`
	Failed    int                  `json:"failed_count"`
}

type uploadInput struct {
	Host          string `json:"host" jsonschema:"Target host name."`
	Path          string `json:"path" jsonschema:"Absolute remote file path to write."`
	Content       string `json:"content,omitempty" jsonschema:"Text content to write (UTF-8). Use content_base64 for binary data."`
	ContentBase64 string `json:"content_base64,omitempty" jsonschema:"Base64-encoded content, for binary files."`
	Mode          string `json:"mode,omitempty" jsonschema:"Octal file mode, e.g. \"0644\". Defaults to 0644."`
}

type transferOutput struct {
	AuditID    string `json:"audit_id,omitempty"`
	Host       string `json:"host"`
	Path       string `json:"path"`
	Bytes      int64  `json:"bytes"`
	Truncated  bool   `json:"truncated,omitempty"`
	DurationMS int64  `json:"duration_ms"`
	Decision   string `json:"decision"`
	Reason     string `json:"reason,omitempty"`
	Encoding   string `json:"encoding,omitempty"`
	Content    string `json:"content,omitempty"`
}

type downloadInput struct {
	Host     string `json:"host" jsonschema:"Target host name."`
	Path     string `json:"path" jsonschema:"Absolute remote file path to read."`
	MaxBytes int64  `json:"max_bytes,omitempty" jsonschema:"Maximum bytes to read. Defaults to 1 MiB."`
}

type policyCheckInput struct {
	Host    string `json:"host" jsonschema:"Host name to evaluate against."`
	Command string `json:"command" jsonschema:"Command to test. Nothing is executed and nothing is audited."`
	Sudo    bool   `json:"sudo,omitempty" jsonschema:"Check the sudo-prefixed form, exactly as ssh_exec with sudo=true would run it."`
}

type auditInput struct {
	Host     string `json:"host,omitempty" jsonschema:"Only return records for this host."`
	Type     string `json:"type,omitempty" jsonschema:"Filter by operation: exec, upload or download."`
	Decision string `json:"decision,omitempty" jsonschema:"Filter by decision: allowed or denied."`
	Limit    int    `json:"limit,omitempty" jsonschema:"Maximum records to return, newest last. Defaults to 50."`
}

type auditOutput struct {
	AuditLog string         `json:"audit_log"`
	Records  []audit.Record `json:"records"`
	Count    int            `json:"count"`
}

type gitAccountsOutput struct {
	Accounts []config.GitPublic `json:"accounts"`
	Count    int                `json:"count"`
}

type gitInput struct {
	Op     string   `json:"op" jsonschema:"One of fetch, pull, push, clone, ls-remote."`
	Dir    string   `json:"dir,omitempty" jsonschema:"Repository directory. For clone, the parent directory the new repository is created in."`
	Remote string   `json:"remote,omitempty" jsonschema:"Remote name when url is omitted. Defaults to origin."`
	URL    string   `json:"url,omitempty" jsonschema:"Remote URL. Required for clone. Must not contain a password or token."`
	Args   []string `json:"args,omitempty" jsonschema:"Extra arguments passed to git after the operation, such as a branch name. Not a shell command."`
}

// ---------------------------------------------------------------------------
// Tool registration
// ---------------------------------------------------------------------------

func registerTools(s *mcp.Server, be Backend) {
	mcp.AddTool(s, &mcp.Tool{
		Name: "ssh_list_hosts",
		Description: "List the SSH hosts this agent may reach: their tags, the operator's note about what runs on each one, the policy mode and the limits. " +
			"Call this first: every other tool takes a host name returned here. " +
			"Use query to search those notes, e.g. query=\"payment\".",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in listHostsInput) (*mcp.CallToolResult, listHostsOutput, error) {
		hosts := be.FindHosts(broker.HostQuery{
			Tags:            in.Tags,
			Names:           in.NameGlob,
			Query:           in.Query,
			IncludeDisabled: in.IncludeDisabled,
		})
		out := listHostsOutput{Hosts: hosts, Count: len(hosts)}
		return textResult(renderHosts(hosts)), out, nil
	})

	mcp.AddTool(s, &mcp.Tool{
		Name: "ssh_exec",
		Description: "Run a shell command on one SSH host and return stdout, stderr and the exit code. " +
			"Blocked commands return decision=denied with a reason; do not retry those. " +
			"Every call is audited and returns an audit_id.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in execInput) (*mcp.CallToolResult, broker.ExecResult, error) {
		res, err := be.Exec(ctx, broker.ExecRequest{
			Host:           in.Host,
			Command:        in.Command,
			Cwd:            in.Cwd,
			Env:            in.Env,
			Timeout:        secondsToDuration(in.TimeoutSeconds),
			MaxOutputBytes: in.MaxOutputBytes,
			Sudo:           in.Sudo,
			SudoUser:       in.SudoUser,
		})
		if res == nil {
			return nil, broker.ExecResult{}, err
		}
		return textResult(renderExec(res)), *res, nil
	})

	mcp.AddTool(s, &mcp.Tool{
		Name: "ssh_exec_many",
		Description: "Run the same command on several hosts in parallel, selected by explicit names or by tags. " +
			"Returns one result per host. Prefer this over repeated ssh_exec calls when touching a fleet.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in execManyInput) (*mcp.CallToolResult, execManyOutput, error) {
		results, err := be.ExecMany(ctx, broker.MultiExecRequest{
			Hosts:       in.Hosts,
			Tags:        in.Tags,
			Query:       in.Query,
			Command:     in.Command,
			Cwd:         in.Cwd,
			Timeout:     secondsToDuration(in.TimeoutSeconds),
			Concurrency: in.Concurrency,
			Sudo:        in.Sudo,
			SudoUser:    in.SudoUser,
		})
		if err != nil {
			return nil, execManyOutput{}, err
		}
		out := execManyOutput{Results: results, HostCount: len(results)}
		for _, r := range results {
			if r.Decision == audit.DecisionDenied {
				out.Denied++
			} else if r.ExitCode != 0 || r.Error != "" {
				out.Failed++
			}
		}
		return textResult(renderExecMany(results)), out, nil
	})

	mcp.AddTool(s, &mcp.Tool{
		Name:        "ssh_upload",
		Description: "Write a file to a remote host over SFTP. Provide text in content, or binary data in content_base64. Parent directories are created.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in uploadInput) (*mcp.CallToolResult, transferOutput, error) {
		var content []byte
		switch {
		case in.ContentBase64 != "":
			b, err := base64.StdEncoding.DecodeString(in.ContentBase64)
			if err != nil {
				return nil, transferOutput{}, fmt.Errorf("content_base64: %w", err)
			}
			content = b
		case in.Content != "":
			content = []byte(in.Content)
		default:
			return nil, transferOutput{}, errors.New("either content or content_base64 is required")
		}
		mode, err := parseMode(in.Mode)
		if err != nil {
			return nil, transferOutput{}, err
		}
		res, err := be.Upload(ctx, broker.UploadRequest{
			Host:       in.Host,
			RemotePath: in.Path,
			Content:    content,
			Mode:       mode,
		})
		if res == nil {
			return nil, transferOutput{}, err
		}
		out := transferOutput{
			AuditID: res.AuditID, Host: res.Host, Path: res.Path, Bytes: res.Bytes,
			DurationMS: res.DurationMS, Decision: res.Decision, Reason: res.Reason,
		}
		if !decidedAllowed(res.Decision) {
			return textResult(fmt.Sprintf("DENIED: %s", res.Reason)), out, nil
		}
		if err != nil {
			return textResult(fmt.Sprintf("upload failed: %v", err)), out, nil
		}
		return textResult(fmt.Sprintf("uploaded %d bytes to %s:%s (audit %s)", res.Bytes, res.Host, res.Path, res.AuditID)), out, nil
	})

	mcp.AddTool(s, &mcp.Tool{
		Name:        "ssh_download",
		Description: "Read a file from a remote host over SFTP and return its content. Text is returned as UTF-8, binary as base64.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in downloadInput) (*mcp.CallToolResult, transferOutput, error) {
		res, err := be.Download(ctx, broker.DownloadRequest{
			Host:       in.Host,
			RemotePath: in.Path,
			MaxBytes:   in.MaxBytes,
		})
		if res == nil {
			return nil, transferOutput{}, err
		}
		out := transferOutput{
			AuditID: res.AuditID, Host: res.Host, Path: res.Path, Bytes: res.Bytes,
			Truncated: res.Truncated, DurationMS: res.DurationMS,
			Decision: res.Decision, Reason: res.Reason,
		}
		if !decidedAllowed(res.Decision) {
			return textResult(fmt.Sprintf("DENIED: %s", res.Reason)), out, nil
		}
		if err != nil {
			return textResult(fmt.Sprintf("download failed: %v", err)), out, nil
		}
		if utf8.Valid(res.Content) {
			out.Encoding = "utf8"
			out.Content = string(res.Content)
		} else {
			out.Encoding = "base64"
			out.Content = base64.StdEncoding.EncodeToString(res.Content)
		}
		notice := ""
		if res.Truncated {
			notice = "\n[file truncated at max_bytes]"
		}
		return textResult(fmt.Sprintf("read %d bytes from %s:%s%s", res.Bytes, res.Host, res.Path, notice)), out, nil
	})

	mcp.AddTool(s, &mcp.Tool{
		Name:        "ssh_policy_check",
		Description: "Check whether a command would be allowed on a host, without executing it. Use before a risky command to avoid a denied audit entry.",
	}, func(_ context.Context, _ *mcp.CallToolRequest, in policyCheckInput) (*mcp.CallToolResult, any, error) {
		command := in.Command
		if in.Sudo && !strings.HasPrefix(strings.TrimSpace(command), "sudo ") {
			command = "sudo " + command
		}
		d, err := be.PolicyCheck(in.Host, command)
		if err != nil {
			return nil, nil, err
		}
		var text string
		if d.Allowed {
			text = fmt.Sprintf("ALLOWED (mode=%s)", d.Mode)
		} else {
			text = fmt.Sprintf("DENIED (mode=%s): %s", d.Mode, d.Reason)
		}
		return textResult(text), d, nil
	})

	mcp.AddTool(s, &mcp.Tool{
		Name:        "git_accounts",
		Description: "List git accounts this broker can authenticate. No passwords, tokens or key paths are returned. Call this before git.",
	}, func(_ context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, gitAccountsOutput, error) {
		accounts := be.GitAccounts()
		out := gitAccountsOutput{Accounts: accounts, Count: len(accounts)}
		return textResult(renderGitAccounts(accounts)), out, nil
	})

	mcp.AddTool(s, &mcp.Tool{
		Name: "git",
		Description: "Run one git fetch, pull, push, clone or ls-remote. The broker supplies the credential for the matching account; you never see it. " +
			"dir is the repository (for clone, the parent directory). url must not contain a password. " +
			"args are extra git arguments such as a branch name, not a shell command. Force push is denied unless the account allows it.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in gitInput) (*mcp.CallToolResult, gitx.Result, error) {
		res, err := be.Git(ctx, gitx.Request{
			Op:     in.Op,
			Dir:    in.Dir,
			Remote: in.Remote,
			URL:    in.URL,
			Args:   in.Args,
		})
		if res == nil {
			return nil, gitx.Result{}, err
		}
		return textResult(renderGit(res)), *res, nil
	})

	mcp.AddTool(s, &mcp.Tool{
		Name:        "ssh_audit",
		Description: "Query the tamper-evident audit log of every command this broker has run or denied, across agents and sessions.",
	}, func(_ context.Context, _ *mcp.CallToolRequest, in auditInput) (*mcp.CallToolResult, auditOutput, error) {
		limit := in.Limit
		if limit <= 0 {
			limit = 50
		}
		records, err := be.AuditQuery(audit.Filter{
			Host:     in.Host,
			Type:     in.Type,
			Decision: in.Decision,
		}, limit)
		if err != nil {
			return nil, auditOutput{}, err
		}
		out := auditOutput{AuditLog: be.AuditPath(), Records: records, Count: len(records)}
		return textResult(renderAudit(records)), out, nil
	})
}

// ---------------------------------------------------------------------------
// Rendering helpers
// ---------------------------------------------------------------------------

func textResult(s string) *mcp.CallToolResult {
	if s == "" {
		s = "(no output)"
	}
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: s}}}
}

const textLimit = 16 * 1024

func clip(s string) string {
	if len(s) <= textLimit {
		return s
	}
	return s[:textLimit] + fmt.Sprintf("\n...[%d more bytes; full output is in the audit log]", len(s)-textLimit)
}

func renderHosts(hosts []broker.HostInfo) string {
	if len(hosts) == 0 {
		return "No hosts match. Check the ssha config or your filter."
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%d host(s):\n", len(hosts))
	for _, h := range hosts {
		fmt.Fprintf(&b, "\n- %s", h.Name)
		if h.Description != "" {
			fmt.Fprintf(&b, "  %s", h.Description)
		}
		b.WriteString("\n")
		if len(h.Tags) > 0 {
			fmt.Fprintf(&b, "  tags: %s\n", strings.Join(h.Tags, ", "))
		}
		fmt.Fprintf(&b, "  policy: %s, timeout: %s, max output: %d bytes\n", h.PolicyMode, h.Timeout, h.MaxOutputSize)
		if len(h.Allow) > 0 {
			fmt.Fprintf(&b, "  allowed: %s\n", strings.Join(h.Allow, " | "))
		}
		if h.Addr != "" {
			fmt.Fprintf(&b, "  address: %s@%s\n", h.User, h.Addr)
		}
		if h.ProxyJump != "" {
			fmt.Fprintf(&b, "  via jump host: %s\n", h.ProxyJump)
		}
	}
	return b.String()
}

func renderExec(res *broker.ExecResult) string {
	var b strings.Builder
	if res.Decision == audit.DecisionDenied {
		fmt.Fprintf(&b, "DENIED on %s: %s\n", res.Host, res.Reason)
		fmt.Fprintf(&b, "Do not retry this command.\n")
		return b.String()
	}
	fmt.Fprintf(&b, "$ %s\n(host %s, exit %d, %dms", res.Command, res.Host, res.ExitCode, res.DurationMS)
	if res.Truncated {
		b.WriteString(", output truncated")
	}
	b.WriteString(")\n")
	if res.Stdout != "" {
		b.WriteString(clip(res.Stdout))
		if !strings.HasSuffix(res.Stdout, "\n") {
			b.WriteString("\n")
		}
	}
	if res.Stderr != "" {
		b.WriteString("--- stderr ---\n")
		b.WriteString(clip(res.Stderr))
		if !strings.HasSuffix(res.Stderr, "\n") {
			b.WriteString("\n")
		}
	}
	if res.Error != "" {
		fmt.Fprintf(&b, "--- error: %s\n", res.Error)
	}
	if res.Stdout == "" && res.Stderr == "" && res.Error == "" {
		b.WriteString("(no output)\n")
	}
	return b.String()
}

func renderExecMany(results []*broker.ExecResult) string {
	var b strings.Builder
	ok, denied, failed := 0, 0, 0
	for _, r := range results {
		switch {
		case r.Decision == audit.DecisionDenied:
			denied++
		case r.ExitCode != 0 || r.Error != "":
			failed++
		default:
			ok++
		}
	}
	fmt.Fprintf(&b, "%d host(s): %d ok, %d failed, %d denied\n", len(results), ok, failed, denied)
	for _, r := range results {
		b.WriteString("\n")
		b.WriteString(renderExec(r))
	}
	return b.String()
}

func renderAudit(records []audit.Record) string {
	if len(records) == 0 {
		return "No audit records match."
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%d record(s), oldest first:\n", len(records))
	for i := range records {
		r := &records[i]
		fmt.Fprintf(&b, "\n[%s] %s host=%s type=%s decision=%s",
			r.Time.Format(time.RFC3339), r.ID, r.Host, r.Type, r.Decision)
		if r.Agent != nil && r.Agent.Tool != "" {
			fmt.Fprintf(&b, " agent=%s", r.Agent.Tool)
		}
		if r.Command != "" {
			fmt.Fprintf(&b, "\n  cmd: %s", clip(strings.TrimSpace(r.Command)))
		}
		if r.Path != "" {
			fmt.Fprintf(&b, "\n  path: %s", r.Path)
		}
		if r.Reason != "" {
			fmt.Fprintf(&b, "\n  reason: %s", r.Reason)
		}
		if r.ExitCode != 0 {
			fmt.Fprintf(&b, "\n  exit: %d", r.ExitCode)
		}
		b.WriteString("\n")
	}
	return b.String()
}

func renderGitAccounts(accounts []config.GitPublic) string {
	if len(accounts) == 0 {
		return "No git accounts. Ask the operator to add one in ssha ui; do not invent a credential."
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%d git account(s):\n", len(accounts))
	for _, a := range accounts {
		fmt.Fprintf(&b, "\n- %s  auth=%s  hosts=%s", a.Name, a.Auth, strings.Join(a.Hosts, ","))
		if a.PathPrefix != "" {
			fmt.Fprintf(&b, "  path_prefix=%s", a.PathPrefix)
		}
		if a.Username != "" {
			fmt.Fprintf(&b, "  user=%s", a.Username)
		}
		if a.Auth == "https" && !a.PasswordReady {
			b.WriteString("  password=missing")
		}
		if a.Disabled {
			b.WriteString("  disabled")
		}
		if !a.AllowForce {
			b.WriteString("  force=denied")
		}
		b.WriteByte('\n')
	}
	return b.String()
}

func renderGit(res *gitx.Result) string {
	if res.Decision == audit.DecisionDenied {
		return fmt.Sprintf("DENIED: %s\naudit: %s", res.Reason, res.AuditID)
	}
	var b strings.Builder
	if res.Stdout != "" {
		b.WriteString(clip(res.Stdout))
		if !strings.HasSuffix(res.Stdout, "\n") {
			b.WriteByte('\n')
		}
	}
	if res.Stderr != "" {
		b.WriteString(clip(res.Stderr))
		if !strings.HasSuffix(res.Stderr, "\n") {
			b.WriteByte('\n')
		}
	}
	fmt.Fprintf(&b, "exit %d  account %s  audit %s\n", res.ExitCode, res.Account, res.AuditID)
	return b.String()
}

func decidedAllowed(d string) bool { return d != audit.DecisionDenied }

func secondsToDuration(s int) time.Duration {
	if s <= 0 {
		return 0
	}
	return time.Duration(s) * time.Second
}

func parseMode(s string) (os.FileMode, error) {
	if s == "" {
		return 0o644, nil
	}
	s = strings.TrimPrefix(strings.ToLower(s), "0o")
	v, err := strconv.ParseUint(s, 8, 32)
	if err != nil {
		return 0, fmt.Errorf("invalid mode %q: expected octal like 0644", s)
	}
	return os.FileMode(v), nil
}
