// Package sshx wraps golang.org/x/crypto/ssh into the small set of operations
// ssha needs: run a command, upload and download files, and reuse connections.
package sshx

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"

	"ssha/internal/config"
)

// PromptFunc supplies a secret that is not available from the environment or
// a file. host is the configured host name and what describes the secret
// ("password", "passphrase for ~/.ssh/id_ed25519"). It is nil for the MCP
// server, which must never block on a terminal.
type PromptFunc func(host, what string) (string, error)

// Target is a fully resolved connection target.
type Target struct {
	Name    string
	Addr    string // host:port
	User    string
	Auth    config.Auth
	HostKey config.HostKey
	Timeout time.Duration
	// Proxy, when set, is the jump host used to reach Addr.
	Proxy *Target
	// Prompt, when set, is consulted for secrets missing from the environment
	// and from files.
	Prompt PromptFunc
}

// Client is a pooled SSH connection to one target.
type Client struct {
	Name string

	ssh *ssh.Client
	// proxy keeps the jump-host connection alive for as long as the tunnel.
	proxy   *ssh.Client
	hostKey ssh.PublicKey

	mu       sync.Mutex
	sftp     *sftp.Client
	lastUsed time.Time
}

// HostKeyFingerprint returns the SHA256 fingerprint of the key the server
// presented, or an empty string when no handshake has completed yet.
func (c *Client) HostKeyFingerprint() string {
	if c == nil || c.hostKey == nil {
		return ""
	}
	return ssh.FingerprintSHA256(c.hostKey)
}

// HostKeyType returns the negotiated host key algorithm name.
func (c *Client) HostKeyType() string {
	if c == nil || c.hostKey == nil {
		return ""
	}
	return c.hostKey.Type()
}

// RunResult is the outcome of a remote command.
type RunResult struct {
	Stdout    string        `json:"stdout"`
	Stderr    string        `json:"stderr"`
	ExitCode  int           `json:"exit_code"`
	Truncated bool          `json:"truncated"`
	Bytes     int64         `json:"bytes"`
	Duration  time.Duration `json:"duration"`
}

// Dial establishes a new connection to t.
func Dial(ctx context.Context, t Target) (*Client, error) {
	var hostKey ssh.PublicKey
	cfg, err := clientConfig(t, func(k ssh.PublicKey) { hostKey = k })
	if err != nil {
		return nil, err
	}
	timeout := t.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	dialer := &net.Dialer{Timeout: timeout}

	var (
		conn  net.Conn
		proxy *ssh.Client
	)
	if t.Proxy == nil {
		conn, err = dialer.DialContext(ctx, "tcp", t.Addr)
		if err != nil {
			return nil, fmt.Errorf("dial %s: %w", t.Addr, err)
		}
	} else {
		proxy, err = dialProxy(ctx, *t.Proxy, dialer)
		if err != nil {
			return nil, err
		}
		conn, err = proxy.Dial("tcp", t.Addr)
		if err != nil {
			proxy.Close()
			return nil, fmt.Errorf("dial %s via jump host %s: %w", t.Addr, t.Proxy.Name, err)
		}
	}

	sshConn, chans, reqs, err := ssh.NewClientConn(conn, t.Addr, cfg)
	if err != nil {
		conn.Close()
		if proxy != nil {
			proxy.Close()
		}
		return nil, fmt.Errorf("ssh handshake with %s: %w", t.Addr, authHint(err))
	}
	return &Client{
		Name:     t.Name,
		ssh:      ssh.NewClient(sshConn, chans, reqs),
		proxy:    proxy,
		hostKey:  hostKey,
		lastUsed: time.Now(),
	}, nil
}

func dialProxy(ctx context.Context, t Target, dialer *net.Dialer) (*ssh.Client, error) {
	cfg, err := clientConfig(t, nil)
	if err != nil {
		return nil, fmt.Errorf("jump host %s: %w", t.Name, err)
	}
	conn, err := dialer.DialContext(ctx, "tcp", t.Addr)
	if err != nil {
		return nil, fmt.Errorf("dial jump host %s: %w", t.Addr, err)
	}
	sshConn, chans, reqs, err := ssh.NewClientConn(conn, t.Addr, cfg)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("ssh handshake with jump host %s: %w", t.Addr, err)
	}
	return ssh.NewClient(sshConn, chans, reqs), nil
}

func clientConfig(t Target, onHostKey func(ssh.PublicKey)) (*ssh.ClientConfig, error) {
	methods, err := authMethods(t)
	if err != nil {
		return nil, err
	}
	cb, err := hostKeyCallback(t)
	if err != nil {
		return nil, err
	}
	if onHostKey != nil {
		verified := cb
		cb = func(hostname string, remote net.Addr, key ssh.PublicKey) error {
			if err := verified(hostname, remote, key); err != nil {
				return err
			}
			onHostKey(key)
			return nil
		}
	}
	user := t.User
	if user == "" {
		user = os.Getenv("USER")
	}
	timeout := t.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	return &ssh.ClientConfig{
		User:            user,
		Auth:            methods,
		HostKeyCallback: cb,
		Timeout:         timeout,
	}, nil
}

// resolveSecret reads a secret from an environment variable, then a file, then
// an interactive prompt. A file holds either a sealed secret or, for a
// hand-written file, the secret on its first line.
func resolveSecret(t Target, envVar, file, what string) (string, error) {
	if envVar != "" {
		v := os.Getenv(envVar)
		if v == "" {
			return "", fmt.Errorf("host %s: environment variable %s is empty", t.Name, envVar)
		}
		return v, nil
	}
	if file != "" {
		p := config.ExpandHome(file)
		v, err := config.ReadSecretFile(p)
		if err != nil {
			return "", fmt.Errorf("host %s: read %s: %w", t.Name, p, err)
		}
		if v == "" {
			return "", fmt.Errorf("host %s: %s is empty", t.Name, p)
		}
		return v, nil
	}
	if t.Prompt != nil {
		return t.Prompt(t.Name, what)
	}
	return "", fmt.Errorf("host %s: no %s source configured; set the matching *_env or *_file field under auth", t.Name, what)
}

func authMethods(t Target) ([]ssh.AuthMethod, error) {
	switch t.Auth.Type {
	case "", "key":
		signer, err := keySigner(t)
		if err != nil {
			return nil, err
		}
		return []ssh.AuthMethod{ssh.PublicKeys(signer)}, nil
	case "agent":
		sock := os.Getenv("SSH_AUTH_SOCK")
		if sock == "" {
			return nil, errors.New("auth.type=agent requires SSH_AUTH_SOCK")
		}
		conn, err := net.Dial("unix", sock)
		if err != nil {
			return nil, fmt.Errorf("connect to ssh-agent: %w", err)
		}
		ac := agent.NewClient(conn)
		return []ssh.AuthMethod{ssh.PublicKeysCallback(ac.Signers)}, nil
	case "password":
		pw, err := resolveSecret(t, t.Auth.PasswordEnv, t.Auth.PasswordFile, "password")
		if err != nil {
			return nil, err
		}
		return []ssh.AuthMethod{ssh.Password(pw), ssh.KeyboardInteractive(
			func(_, _ string, questions []string, _ []bool) ([]string, error) {
				answers := make([]string, len(questions))
				for i := range answers {
					answers[i] = pw
				}
				return answers, nil
			})}, nil
	default:
		return nil, fmt.Errorf("unknown auth.type %q", t.Auth.Type)
	}
}

func keySigner(t Target) (ssh.Signer, error) {
	pem, source, err := privateKeyPEM(t)
	if err != nil {
		return nil, err
	}

	// Most keys are unencrypted, so only ask for a passphrase when the key
	// actually demands one.
	signer, err := ssh.ParsePrivateKey(pem)
	if err == nil {
		return signer, nil
	}
	var pm *ssh.PassphraseMissingError
	if !errors.As(err, &pm) {
		return nil, fmt.Errorf("parse private key from %s: %w", source, err)
	}

	pass, err := resolveSecret(t, t.Auth.PassphraseEnv, t.Auth.PassphraseFile, "passphrase for "+source)
	if err != nil {
		return nil, err
	}
	signer, err = ssh.ParsePrivateKeyWithPassphrase(pem, []byte(pass))
	if err != nil {
		return nil, fmt.Errorf("decrypt private key %s: %w", source, err)
	}
	return signer, nil
}

func privateKeyPEM(t Target) (pem []byte, source string, err error) {
	if t.Auth.KeyEnv != "" {
		v := os.Getenv(t.Auth.KeyEnv)
		if v == "" {
			return nil, "", fmt.Errorf("host %s: environment variable %s is empty", t.Name, t.Auth.KeyEnv)
		}
		return []byte(v), "environment variable " + t.Auth.KeyEnv, nil
	}
	p := config.ExpandHome(t.Auth.KeyPath)
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, p, fmt.Errorf("read private key %s: %w", p, err)
	}
	return b, p, nil
}

// authHint adds operator guidance to the terse errors the ssh client returns
// when authentication fails. "unexpected message type 51 (expected 60)", for
// instance, only means that the server refused keyboard-interactive outright.
func authHint(err error) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	var hint string
	switch {
	case strings.Contains(msg, "expected 60"):
		hint = "keyboard-interactive was refused: the password is probably wrong"
	case strings.Contains(msg, "unable to authenticate"), strings.Contains(msg, "no supported methods remain"):
		hint = "the server rejected every credential offered; check the auth block for this host"
	case strings.Contains(msg, "no auth passed"):
		hint = "no credentials were configured; check the auth block for this host"
	default:
		return err
	}
	return fmt.Errorf("%s: %s", msg, hint)
}

func hostKeyCallback(t Target) (ssh.HostKeyCallback, error) {
	if t.HostKey.Insecure {
		return ssh.InsecureIgnoreHostKey(), nil
	}
	if len(t.HostKey.Fingerprints) > 0 {
		want := make(map[string]struct{}, len(t.HostKey.Fingerprints))
		for _, fp := range t.HostKey.Fingerprints {
			want[normalizeFP(fp)] = struct{}{}
		}
		return func(_ string, _ net.Addr, key ssh.PublicKey) error {
			got := normalizeFP(ssh.FingerprintSHA256(key))
			if _, ok := want[got]; ok {
				return nil
			}
			return fmt.Errorf("host key %s is not in the configured fingerprints", got)
		}, nil
	}

	p := t.HostKey.KnownHosts
	if p == "" {
		p = config.DefaultKnownHosts()
	}
	p = config.ExpandHome(p)
	if _, err := os.Stat(p); err != nil {
		if !t.HostKey.AcceptNew {
			return nil, fmt.Errorf("known_hosts file %s not found: set host_key.known_hosts, host_key.fingerprints, or host_key.insecure", p)
		}
		// accept_new is the one setting that has to create the file: there is
		// nothing to append the first key to otherwise.
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			return nil, fmt.Errorf("create known_hosts directory for %s: %w", p, err)
		}
		f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			return nil, fmt.Errorf("create known_hosts file %s: %w", p, err)
		}
		_ = f.Close()
	}
	inner, err := knownhosts.New(p)
	if err != nil {
		return nil, fmt.Errorf("parse known_hosts %s: %w", p, err)
	}
	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		err := inner(hostname, remote, key)
		if err == nil {
			return nil
		}
		var ke *knownhosts.KeyError
		if !errors.As(err, &ke) {
			return err
		}
		// OpenSSH records a port-22 key as the bare host, and any other port as
		// [host]:port, so a host already trusted on 22 looks unknown on 10222.
		// The key identifies the server, not the port: accept this only when the
		// exact key is already on file for port 22. A different key stays unknown,
		// and a mismatch already recorded for this exact port is never papered over.
		if len(ke.Want) == 0 && knownOnDefaultPort(inner, hostname, remote, key) {
			return nil
		}
		got := ssh.FingerprintSHA256(key)
		if len(ke.Want) == 0 {
			if t.HostKey.AcceptNew {
				if err := appendKnownHost(p, hostname, key); err != nil {
					return fmt.Errorf("unknown host key for %s (%s %s); accepting it failed: %w",
						hostname, key.Type(), got, err)
				}
				return nil
			}
			return fmt.Errorf("unknown host key for %s (%s %s); add it to %s or set host_key.fingerprints",
				hostname, key.Type(), got, p)
		}
		want := make([]string, 0, len(ke.Want))
		for _, w := range ke.Want {
			want = append(want, w.Key.Type()+" "+ssh.FingerprintSHA256(w.Key))
		}
		return fmt.Errorf("host key mismatch for %s: server offered %s %s, but %s has %s; verify the server or refresh %s",
			hostname, key.Type(), got, p, strings.Join(want, ", "), p)
	}, nil
}

// knownOnDefaultPort reports whether key is already trusted for this host on
// port 22. knownhosts prefers the address argument when it contains a port, so
// the real remote port is ignored and only the port-22 record is consulted.
func knownOnDefaultPort(cb ssh.HostKeyCallback, hostname string, remote net.Addr, key ssh.PublicKey) bool {
	host, port, ok := callbackHostPort(hostname, remote)
	if !ok || port == "22" || remote == nil {
		return false
	}
	return cb(net.JoinHostPort(host, "22"), remote, key) == nil
}

func callbackHostPort(hostname string, remote net.Addr) (host, port string, ok bool) {
	if h, p, err := net.SplitHostPort(hostname); err == nil && h != "" && p != "" {
		return h, p, true
	}
	if remote == nil {
		return "", "", false
	}
	h, p, err := net.SplitHostPort(remote.String())
	if err != nil || h == "" || p == "" {
		return "", "", false
	}
	if hostname != "" && !strings.Contains(hostname, ":") {
		h = hostname
	}
	return h, p, true
}

func normalizeFP(fp string) string {
	fp = strings.TrimSpace(fp)
	if !strings.HasPrefix(fp, "SHA256:") {
		return "SHA256:" + fp
	}
	return fp
}

// DialContext opens a TCP channel to addr from the SSH server. This is the
// transport behind a local port forward; policy is decided by the caller.
func (c *Client) DialContext(ctx context.Context, addr string) (net.Conn, error) {
	if c == nil || c.ssh == nil {
		return nil, errors.New("sshx: not connected")
	}
	return c.ssh.DialContext(ctx, "tcp", addr)
}

// Listen asks the SSH server to open a listening socket on addr. Incoming
// connections arrive as forwarded channels; this is the transport behind a
// remote port forward. The policy is decided by the caller, and the listener
// must be served or the SSH connection can hang.
func (c *Client) Listen(addr string) (net.Listener, error) {
	if c == nil || c.ssh == nil {
		return nil, errors.New("sshx: not connected")
	}
	return c.ssh.Listen("tcp", addr)
}

// KeepAlive sends an SSH keepalive request. OpenSSH's server ignores the
// unknown request, which is fine: the point is traffic on an idle connection,
// so NAT and firewall state do not expire under a long-lived tunnel.
func (c *Client) KeepAlive() error {
	if c == nil || c.ssh == nil {
		return errors.New("sshx: not connected")
	}
	_, _, err := c.ssh.SendRequest("keepalive@openssh.com", false, nil)
	return err
}

// Close releases the connection.
func (c *Client) Close() error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	if c.sftp != nil {
		_ = c.sftp.Close()
		c.sftp = nil
	}
	c.mu.Unlock()
	if c.ssh != nil {
		_ = c.ssh.Close()
	}
	if c.proxy != nil {
		_ = c.proxy.Close()
	}
	return nil
}

// RunOptions is one remote execution.
type RunOptions struct {
	// Cwd is the remote directory to start in.
	Cwd string
	// Env is exported before the command runs.
	Env map[string]string
	// Timeout caps the wall-clock time; zero means no local limit.
	Timeout time.Duration
	// MaxBytes caps the captured stdout+stderr.
	MaxBytes int
	// Sudo, when set, runs the command through sudo. Nil runs it as the login
	// user.
	Sudo *SudoRun
}

// SudoRun is how a command is elevated.
type SudoRun struct {
	// User is the account to become. Empty means sudo's default (root).
	User string
	// Password answers sudo's prompt, and is written to the session's stdin, not
	// to the command line. Empty means the host is NOPASSWD and ssha must not
	// wait for input, so sudo runs with -n.
	Password string
}

// Run executes command with the given options.
//
// A non-zero remote exit status is reported through RunResult.ExitCode with a
// nil error; a non-nil error means the command could not be run at all.
func (c *Client) Run(ctx context.Context, command string, opts RunOptions) (*RunResult, error) {
	sess, err := c.ssh.NewSession()
	if err != nil {
		return nil, fmt.Errorf("open session: %w", err)
	}
	defer sess.Close()

	timeout, maxBytes := opts.Timeout, opts.MaxBytes
	stdout := newLimitedBuffer(maxBytes)
	stderr := newLimitedBuffer(maxBytes)
	sess.Stdout = stdout
	sess.Stderr = stderr

	script, stdin := buildScript(command, opts)
	if stdin != "" {
		// sudo -S reads exactly one line; the command itself then sees EOF, which
		// is the same as any other non-interactive call.
		sess.Stdin = strings.NewReader(stdin)
	}
	start := time.Now()

	if err := sess.Start(script); err != nil {
		return nil, fmt.Errorf("start command: %w", err)
	}

	done := make(chan error, 1)
	go func() { done <- sess.Wait() }()

	var timer <-chan time.Time
	if timeout > 0 {
		tm := time.NewTimer(timeout)
		defer tm.Stop()
		timer = tm.C
	}

	res := &RunResult{}
	select {
	case err := <-done:
		res.ExitCode = exitCode(err)
		if err != nil && res.ExitCode < 0 {
			return nil, fmt.Errorf("run command: %w", err)
		}
	case <-ctx.Done():
		killSession(sess)
		<-done
		res.ExitCode = -1
		res.Stderr = stderr.String()
		res.Duration = time.Since(start)
		return res, ctx.Err()
	case <-timer:
		killSession(sess)
		<-done
		res.ExitCode = -1
		_, _ = io.WriteString(stderr, fmt.Sprintf("\n[ssha] command exceeded timeout %s and was killed. "+
			"That ceiling comes from this host's policy (or the global default); raise it for this host "+
			"in 高级设置 → 超时, or pass a shorter --timeout. A longer `timeout N` inside the command "+
			"cannot buy more time.\n", timeout))
		res.Stdout = stdout.String()
		res.Stderr = stderr.String()
		res.Bytes = stdout.Bytes() + stderr.Bytes()
		res.Truncated = stdout.Truncated() || stderr.Truncated()
		res.Duration = time.Since(start)
		return res, fmt.Errorf("command exceeded timeout %s", timeout)
	}

	res.Stdout = stdout.String()
	res.Stderr = stderr.String()
	res.Bytes = stdout.Bytes() + stderr.Bytes()
	res.Truncated = stdout.Truncated() || stderr.Truncated()
	res.Duration = time.Since(start)
	return res, nil
}

func killSession(sess *ssh.Session) {
	_ = sess.Signal(ssh.SIGTERM)
	time.Sleep(200 * time.Millisecond)
	_ = sess.Signal(ssh.SIGKILL)
	_ = sess.Close()
}

func exitCode(err error) int {
	if err == nil {
		return 0
	}
	var ee *ssh.ExitError
	if errors.As(err, &ee) {
		return ee.ExitStatus()
	}
	return -1
}

// buildScript composes the shell snippet executed on the remote host, plus the
// stdin it needs.
//
// A sudo password never appears here: it goes to the session's stdin, so it is
// not in the process table, not in the audit record and not in any error the
// agent can read back.
func buildScript(command string, opts RunOptions) (script, stdin string) {
	cwd, env, sudo := opts.Cwd, opts.Env, opts.Sudo
	if cwd == "" && len(env) == 0 && sudo == nil {
		return command, ""
	}
	var b strings.Builder
	b.WriteString("set -e\n")
	if cwd != "" {
		// cd happens before sudo, which keeps the working directory.
		b.WriteString("cd " + shellQuote(cwd) + "\n")
	}
	if sudo == nil {
		writeExports(&b, env)
		b.WriteString("set +e\n")
		b.WriteString(command)
		return b.String(), ""
	}
	// sudo resets the environment, so the exports belong inside the shell it
	// starts; exporting them before would silently drop them.
	inner := command
	if len(env) > 0 {
		var e strings.Builder
		writeExports(&e, env)
		e.WriteString(command)
		inner = e.String()
	}
	// -n for a NOPASSWD host: never wait for input that cannot arrive. -p ''
	// keeps sudo's own prompt out of stderr, which is the first thing an agent
	// would otherwise read.
	flag := "-n"
	if sudo.Password != "" {
		flag = "-S"
		stdin = sudo.Password + "\n"
	}
	line := "sudo " + flag + " -p '' "
	if sudo.User != "" {
		line += "--user " + shellQuote(sudo.User) + " "
	}
	line += "-- sh -c " + shellQuote(inner)
	b.WriteString("set +e\n")
	b.WriteString(line)
	return b.String(), stdin
}

func writeExports(b *strings.Builder, env map[string]string) {
	if len(env) == 0 {
		return
	}
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		b.WriteString("export " + k + "=" + shellQuote(env[k]) + "\n")
	}
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func (c *Client) sftpClient() (*sftp.Client, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sftp != nil {
		return c.sftp, nil
	}
	sc, err := sftp.NewClient(c.ssh)
	if err != nil {
		return nil, fmt.Errorf("start sftp subsystem: %w", err)
	}
	c.sftp = sc
	return sc, nil
}

// Upload writes content to remotePath, creating parent directories.
func (c *Client) Upload(remotePath string, content []byte, mode os.FileMode) error {
	_, err := c.UploadReader(remotePath, bytes.NewReader(content), mode)
	return err
}

// UploadReader streams content to remotePath, creating parent directories, and
// returns the number of bytes written. The call buffers at most a few SFTP
// packets, so a large file does not have to fit in memory.
func (c *Client) UploadReader(remotePath string, content io.Reader, mode os.FileMode) (int64, error) {
	sc, err := c.sftpClient()
	if err != nil {
		return 0, err
	}
	if dir := path.Dir(remotePath); dir != "" && dir != "." && dir != "/" {
		if err := sc.MkdirAll(dir); err != nil {
			return 0, fmt.Errorf("create %s: %w", dir, err)
		}
	}
	f, err := sc.OpenFile(remotePath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
	if err != nil {
		return 0, fmt.Errorf("open %s: %w", remotePath, err)
	}
	n, err := io.Copy(f, content)
	if err != nil {
		f.Close()
		return n, fmt.Errorf("write %s: %w", remotePath, err)
	}
	if err := f.Close(); err != nil {
		return n, fmt.Errorf("close %s: %w", remotePath, err)
	}
	if mode != 0 {
		if err := sc.Chmod(remotePath, mode); err != nil {
			return n, fmt.Errorf("chmod %s: %w", remotePath, err)
		}
	}
	return n, nil
}

// Download reads at most maxBytes from remotePath. The second return value
// reports whether the file was larger than maxBytes.
func (c *Client) Download(remotePath string, maxBytes int64) ([]byte, bool, error) {
	sc, err := c.sftpClient()
	if err != nil {
		return nil, false, err
	}
	f, err := sc.Open(remotePath)
	if err != nil {
		return nil, false, fmt.Errorf("open %s: %w", remotePath, err)
	}
	defer f.Close()

	if maxBytes <= 0 {
		maxBytes = 1 << 20
	}
	var buf bytes.Buffer
	n, err := io.Copy(&buf, io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, false, fmt.Errorf("read %s: %w", remotePath, err)
	}
	if n > maxBytes {
		return buf.Bytes()[:maxBytes], true, nil
	}
	return buf.Bytes(), false, nil
}

// limitedBuffer captures up to limit bytes and counts the rest.
type limitedBuffer struct {
	buf     bytes.Buffer
	limit   int
	dropped int64
}

func newLimitedBuffer(limit int) *limitedBuffer {
	if limit <= 0 {
		limit = config.DefaultMaxOutputBytes
	}
	if limit > config.HardMaxOutputBytes {
		limit = config.HardMaxOutputBytes
	}
	return &limitedBuffer{limit: limit}
}

func (w *limitedBuffer) Write(p []byte) (int, error) {
	n := len(p)
	remain := w.limit - w.buf.Len()
	switch {
	case remain <= 0:
		w.dropped += int64(n)
	case n > remain:
		w.buf.Write(p[:remain])
		w.dropped += int64(n - remain)
	default:
		w.buf.Write(p)
	}
	return n, nil
}

func (w *limitedBuffer) String() string { return w.buf.String() }
func (w *limitedBuffer) Bytes() int64   { return int64(w.buf.Len()) + w.dropped }
func (w *limitedBuffer) Truncated() bool {
	return w.dropped > 0
}

// IsConnError reports whether err suggests the connection is no longer usable.
func IsConnError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
		return true
	}
	var ne net.Error
	if errors.As(err, &ne) {
		return true
	}
	s := err.Error()
	return strings.Contains(s, "use of closed network connection") ||
		strings.Contains(s, "connection reset") ||
		strings.Contains(s, "broken pipe") ||
		strings.Contains(s, "EOF")
}
