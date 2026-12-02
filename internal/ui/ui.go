// Package ui serves a local, single-page editor for the ssha configuration.
//
// It exists because the configuration is the trust boundary: an operator needs
// to see what an agent will be told, and editing YAML by hand is a poor way to
// discover that a host has no host key pinned or no password source.
//
// The server binds to loopback only and requires a per-run token, so a page in
// another tab cannot drive it. A management password is required on top of
// that before any host, audit or settings data is returned. That password does
// not unlock SSH credentials: those are sealed on disk and read back by the
// CLI and MCP without an extra step.
package ui

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"ssha/internal/audit"
	"ssha/internal/broker"
	"ssha/internal/config"
	"ssha/internal/sshconfig"
	"ssha/internal/sshx"

	"golang.org/x/crypto/ssh"
)

//go:embed index.html
var assets embed.FS

// Options configures the editor.
type Options struct {
	ConfigPath string
	Addr       string
	Version    string
	// TokenFile keeps the access token across restarts so a bookmarked URL keeps
	// working. Without it the token is fresh every run. The file is created with
	// mode 0600 if it does not exist.
	TokenFile string
}

// New builds the editor: it loads the configuration, opens the audit log and
// wires the routes. The caller owns the process lifetime, which is what lets the
// desktop shell host the very same handler in a window.
func New(cfgPath, version, tokenFile string) (*Server, error) {
	token, err := loadToken(tokenFile)
	if err != nil {
		return nil, err
	}
	s := &Server{cfgPath: cfgPath, token: token, version: version}
	if err := s.openBroker(); err != nil {
		return nil, err
	}
	s.routes()
	return s, nil
}

// Token is the per-run secret every API request must carry.
func (s *Server) Token() string { return s.token }

// Handler serves the interface and its API.
func (s *Server) Handler() http.Handler { return s.mux }

// URL is the tokenised address of a listener.
func (s *Server) URL(addr string) string {
	return "http://" + addr + "/?token=" + s.token
}

// ConfigPath is the file being edited.
func (s *Server) ConfigPath() string { return s.cfgPath }

// Close releases the configuration and the audit log.
func (s *Server) Close() error {
	s.close()
	return nil
}

func (s *Server) routes() {
	page, err := fs.ReadFile(assets, "index.html")
	if err != nil {
		panic("ui: index.html is not embedded: " + err.Error())
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(page)
	})
	mux.Handle("/api/session", s.tokenOnly(http.HandlerFunc(s.handleSession)))
	mux.Handle("/api/session/lock", s.tokenOnly(http.HandlerFunc(s.handleSessionLock)))
	mux.Handle("/api/session/password", s.auth(http.HandlerFunc(s.handleSessionPassword)))
	mux.Handle("/api/state", s.auth(http.HandlerFunc(s.handleState)))
	mux.Handle("/api/hosts", s.auth(http.HandlerFunc(s.handleHosts)))
	mux.Handle("/api/hosts/", s.auth(http.HandlerFunc(s.handleHost)))
	mux.Handle("/api/git", s.auth(http.HandlerFunc(s.handleGit)))
	mux.Handle("/api/git/", s.auth(http.HandlerFunc(s.handleGitAccount)))
	mux.Handle("/api/secret", s.auth(http.HandlerFunc(s.handleSecret)))
	mux.Handle("/api/test", s.auth(http.HandlerFunc(s.handleTest)))
	mux.Handle("/api/hostkey", s.auth(http.HandlerFunc(s.handleHostKey)))
	mux.Handle("/api/audit", s.auth(http.HandlerFunc(s.handleAudit)))
	mux.Handle("/api/audit/record", s.auth(http.HandlerFunc(s.handleAuditRecord)))
	mux.Handle("/api/audit/summary", s.auth(http.HandlerFunc(s.handleAuditSummary)))
	mux.Handle("/api/audit/verify", s.auth(http.HandlerFunc(s.handleAuditVerify)))
	mux.Handle("/api/settings", s.auth(http.HandlerFunc(s.handleSettings)))
	mux.Handle("/api/reload", s.auth(http.HandlerFunc(s.handleReload)))
	mux.Handle("/api/config/backups", s.auth(http.HandlerFunc(s.handleConfigBackups)))
	mux.Handle("/api/config/restore", s.auth(http.HandlerFunc(s.handleConfigRestore)))
	mux.Handle("/api/skill", s.auth(http.HandlerFunc(s.handleSkill)))
	mux.Handle("/api/skill/download", s.auth(http.HandlerFunc(s.handleSkillDownload)))
	mux.Handle("/api/skill/install", s.auth(http.HandlerFunc(s.handleSkillInstall)))
	mux.Handle("/api/sshconfig", s.auth(http.HandlerFunc(s.handleSSHConfig)))
	mux.Handle("/api/sshconfig/import", s.auth(http.HandlerFunc(s.handleSSHConfigImport)))

	s.mux = mux
}

// Run serves the editor over HTTP until ctx is cancelled, printing the URL. This
// is the headless path: a machine with no display, a test, or an operator who
// wants to reach the editor through an SSH tunnel.
func Run(ctx context.Context, opts Options) error {
	addr := opts.Addr
	if addr == "" {
		addr = "127.0.0.1:8770"
	}
	if err := requireLoopback(addr); err != nil {
		return err
	}
	s, err := New(opts.ConfigPath, opts.Version, opts.TokenFile)
	if err != nil {
		return err
	}
	defer s.Close()

	// Bind before announcing anything: printing a URL for a port we failed to
	// take would send the operator to whatever else is listening there.
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("无法监听 %s：%w", addr, err)
	}
	url := s.URL(ln.Addr().String())
	fmt.Fprintf(os.Stderr,
		"ssha 配置界面（headless）\n"+
			"  配置文件：%s\n"+
			"\n"+
			"  用浏览器打开下面这条地址（token 必须带，每次启动都会变）：\n"+
			"    %s\n\n", s.cfgPath, url)

	return s.serve(ctx, ln)
}

// ServeLoopback binds a free loopback port and returns its tokenised URL. The
// desktop window loads that, so the transport stays on the machine and nobody
// is handed an address to open in a browser.
func (s *Server) ServeLoopback(ctx context.Context) (string, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	go func() { _ = s.serve(ctx, ln) }()
	return s.URL(ln.Addr().String()), nil
}

func (s *Server) serve(ctx context.Context, ln net.Listener) error {
	srv := &http.Server{Handler: s.mux, ReadHeaderTimeout: 10 * time.Second}
	errCh := make(chan error, 1)
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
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

// loadToken returns a stable token when a file is configured, creating it on
// first use, and a fresh one otherwise.
func loadToken(path string) (string, error) {
	if path == "" {
		return newToken()
	}
	path = config.ExpandHome(path)
	if b, err := os.ReadFile(path); err == nil {
		if t := strings.TrimSpace(string(b)); t != "" {
			return t, nil
		}
	}
	token, err := newToken()
	if err != nil {
		return "", err
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return "", err
		}
	}
	if err := os.WriteFile(path, []byte(token+"\n"), 0o600); err != nil {
		return "", fmt.Errorf("write token file: %w", err)
	}
	return token, nil
}

func newToken() (string, error) {
	var b [24]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func requireLoopback(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid listen address %q: %w", addr, err)
	}
	if host == "" || host == "localhost" {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("拒绝把界面绑到 %s：那等于让网络上的任何人改你的 ssha 配置。请用 127.0.0.1，或者走 SSH 端口转发", addr)
	}
	return nil
}

// ---------------------------------------------------------------------------
// server
// ---------------------------------------------------------------------------

type Server struct {
	cfgPath string
	token   string
	version string

	mu  sync.Mutex
	b   *broker.Broker
	mux *http.ServeMux

	sessMu   sync.Mutex
	sessions map[string]time.Time
	guard    loginGuard
	// kdf overrides the Argon2id cost. The zero value is the production cost.
	kdf kdfParams
}

func (s *Server) openBroker() error {
	// The editor is the operator's own console, so it sees real addresses and
	// unredacted output: it is the thing they are configuring.
	b, err := broker.OpenWithOptions(s.cfgPath, broker.Options{Reveal: true})
	if err != nil {
		return err
	}
	s.b = b
	return nil
}

func (s *Server) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.b != nil {
		_ = s.b.Close()
		s.b = nil
	}
}

// reload re-reads the config so the next request sees the edit.
func (s *Server) reload() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, err := broker.OpenWithOptions(s.cfgPath, broker.Options{Reveal: true})
	if err != nil {
		return err
	}
	if s.b != nil {
		_ = s.b.Close()
	}
	s.b = b
	return nil
}

func (s *Server) broker() *broker.Broker {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b
}

// tokenOnly enforces the per-run token. A custom header also means a cross-origin
// page cannot reach the API without a CORS preflight we never approve.
func (s *Server) tokenOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Sec-Fetch-Site") == "cross-site" {
			http.Error(w, "cross-site request refused", http.StatusForbidden)
			return
		}
		got := r.Header.Get("X-SSHA-Token")
		if subtle.ConstantTimeCompare([]byte(got), []byte(s.token)) != 1 {
			http.Error(w, "bad or missing token", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

// auth is the token plus the management-password session. Host, audit and
// settings data stay behind it.
func (s *Server) auth(next http.Handler) http.Handler {
	return s.tokenOnly(s.requireSession(next))
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func writeErr(w http.ResponseWriter, code int, err error) {
	writeJSON(w, code, map[string]string{"error": err.Error()})
}

// ---------------------------------------------------------------------------
// state
// ---------------------------------------------------------------------------

// hostView is a config host plus what the editor needs beyond the file: the
// policy that will actually apply, and the problems worth flagging.
type hostView struct {
	config.Host
	Effective     config.Spec `json:"effective_policy"`
	Warnings      []string    `json:"warnings,omitempty"`
	EffectiveMode string      `json:"effective_mode"`
	// Whether the configured secret file exists and is non-empty. The secret
	// itself is never part of any response. Sealed means the file is ciphertext,
	// which is how files written by this editor are stored.
	PasswordReady    bool `json:"password_ready"`
	PassphraseReady  bool `json:"passphrase_ready"`
	PasswordSealed   bool `json:"password_sealed"`
	PassphraseSealed bool `json:"passphrase_sealed"`
	// SudoReady reports whether `--sudo` has a password to answer with. A
	// password login is enough; a key login needs an explicit one.
	SudoReady bool `json:"sudo_ready"`
}

type statePayload struct {
	ConfigPath string      `json:"config_path"`
	AuditPath  string      `json:"audit_path"`
	SecretsDir string      `json:"secrets_dir"`
	Version    string      `json:"version"`
	Global     config.Spec `json:"global_policy"`
	Defaults   config.Spec `json:"defaults"`
	// Policy is the global policy exactly as the file has it, so the settings
	// form can tell "inherited" from "set to the same value as the default".
	Policy config.Spec       `json:"policy"`
	Audit  auditSettingsView `json:"audit"`
	Hosts  []hostView        `json:"hosts"`
	Git    []gitView         `json:"git"`
}

// auditSettingsView is the audit configuration with its defaults resolved, so
// the form has a real value to show for everything.
type auditSettingsView struct {
	Path          string `json:"path"`
	StoreOutput   bool   `json:"store_output"`
	MaxFieldBytes int    `json:"max_field_bytes"`
}

func (s *Server) handleState(w http.ResponseWriter, r *http.Request) {
	b := s.broker()
	cfg := b.Config()
	out := statePayload{
		ConfigPath: s.cfgPath,
		AuditPath:  b.AuditPath(),
		SecretsDir: config.SecretsDir(s.cfgPath),
		Version:    s.version,
		Global:     cfg.GlobalPolicy(),
		Defaults:   cfg.Defaults,
		Policy:     cfg.Policy,
		Audit: auditSettingsView{
			Path:          b.AuditPath(),
			StoreOutput:   cfg.Audit.StoreOutputEnabled(),
			MaxFieldBytes: maxFieldBytes(cfg),
		},
	}
	out.Git = gitViews(cfg)
	for i := range cfg.Hosts {
		h := cfg.Hosts[i]
		spec := cfg.EffectivePolicy(&h)
		out.Hosts = append(out.Hosts, hostView{
			Host:             h,
			Effective:        spec,
			EffectiveMode:    spec.Mode,
			Warnings:         hostWarnings(&h, spec),
			PasswordReady:    config.HasSecret(h.Auth.PasswordFile),
			PassphraseReady:  config.HasSecret(h.Auth.PassphraseFile),
			PasswordSealed:   config.SecretSealed(h.Auth.PasswordFile),
			PassphraseSealed: config.SecretSealed(h.Auth.PassphraseFile),
			SudoReady: h.AuthType() == "password" || h.Sudo.PasswordEnv != "" ||
				config.HasSecret(h.Sudo.PasswordFile) ||
				config.HasStoredSecret(s.cfgPath, h.Name, config.SecretSudo),
		})
	}
	writeJSON(w, http.StatusOK, out)
}

// hostWarnings flags the mistakes that silently make a host useless: no host
// key pinned, no password source, a host that would block every command.
func hostWarnings(h *config.Host, spec config.Spec) []string {
	var out []string
	if h.Auth.Type == "password" && h.Auth.PasswordEnv == "" && h.Auth.PasswordFile == "" {
		out = append(out, "密码没有来源：命令行会交互式提问，但 agent 走 MCP 时会直接失败。请填密码文件或密码环境变量。")
	}
	if h.Auth.Type == "key" && h.Auth.KeyPath == "" && h.Auth.KeyEnv == "" {
		out = append(out, "认证类型是私钥，但没有填私钥路径，也没有填私钥内容的环境变量。")
	}
	if len(h.HostKey.Fingerprints) == 0 && h.HostKey.KnownHosts == "" && !h.HostKey.Insecure && !h.HostKey.AcceptNew &&
		!sshx.KnownHostsHasHost(config.ExpandHome(config.DefaultKnownHosts()), h.AddrPort()) {
		// The default file already trusts this host: saying it has no host key
		// would be noise, and the editor would ask for a scan that changes
		// nothing.
		out = append(out, "没有钉主机密钥：默认会去读 ~/.ssh/known_hosts，里面没有这台机器就会被拒绝连接（可以用“扫描主机密钥”）。")
	}
	if h.HostKey.AcceptNew {
		out = append(out, "已开启 accept_new：第一次连接会接受并记录服务器密钥，之后密钥变了仍会拒绝。只适合确实无法事先扫描的主机。")
	}
	if h.HostKey.Insecure {
		out = append(out, "已打开 insecure：不校验服务器身份。仅测试用。")
	}
	if spec.Mode == config.ModeReadonly && len(spec.Allow) == 0 {
		out = append(out, "策略是 readonly 但白名单是空的，等于什么都跑不了。")
	}
	if spec.DisableBaseline {
		out = append(out, "已关闭内置危险命令拦截：rm -rf /、mkfs、关机之类只能靠自己的 allow/deny 规则挡住。")
	}
	if spec.RedactOutput && spec.Disclosure == config.DisclosureFull {
		out = append(out, "遮蔽了输出里的地址，但身份可见度还是 full，主机清单里依然能看到地址。")
	}
	return out
}

// ---------------------------------------------------------------------------
// hosts
// ---------------------------------------------------------------------------

func (s *Server) handleHosts(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeErr(w, http.StatusMethodNotAllowed, errors.New("请用 POST"))
		return
	}
	var h config.Host
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&h); err != nil {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("invalid host payload: %w", err))
		return
	}
	if h.Name == "" {
		writeErr(w, http.StatusBadRequest, errors.New("名称不能为空"))
		return
	}
	if err := config.UpsertHost(s.cfgPath, h); err != nil {
		writeErr(w, http.StatusUnprocessableEntity, err)
		return
	}
	if err := s.reload(); err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	slog.Info("config updated", "host", h.Name, "config", s.cfgPath)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "host": h.Name})
}

func (s *Server) handleHost(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(r.URL.Path, "/api/hosts/")
	if name == "" {
		writeErr(w, http.StatusBadRequest, errors.New("需要主机名称"))
		return
	}
	switch r.Method {
	case http.MethodDelete:
		if err := config.DeleteHost(s.cfgPath, name); err != nil {
			writeErr(w, http.StatusUnprocessableEntity, err)
			return
		}
		if err := s.reload(); err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		slog.Info("host removed", "host", name)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	default:
		w.Header().Set("Allow", "DELETE")
		writeErr(w, http.StatusMethodNotAllowed, errors.New("请用 DELETE"))
	}
}

// handleSecret stores or clears the password or passphrase for one host.
//
// Typing a secret in the editor means "use this", so storing one also clears a
// higher-precedence environment variable on that host. Leaving it would make
// the freshly typed secret silently useless, which is the worse surprise; the
// response says what was cleared so the editor can tell the operator.
func (s *Server) handleSecret(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Host  string `json:"host"`
		Kind  string `json:"kind"`
		Value string `json:"value"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("请求格式不对：%w", err))
		return
	}
	kind := config.SecretKind(in.Kind)
	switch kind {
	case config.SecretPassword, config.SecretPassphrase:
	default:
		writeErr(w, http.StatusBadRequest, fmt.Errorf("kind 只能是 password 或 passphrase，收到 %q", in.Kind))
		return
	}
	current, err := s.broker().Config().Host(in.Host)
	if err != nil {
		writeErr(w, http.StatusNotFound, err)
		return
	}
	updated := *current
	cleared := ""

	if in.Value == "" {
		if err := config.DeleteSecret(s.cfgPath, in.Host, kind); err != nil {
			writeErr(w, http.StatusInternalServerError, fmt.Errorf("删除失败：%w", err))
			return
		}
		// Only forget a path that was ours; a hand-written path stays.
		ours := config.SecretPath(s.cfgPath, in.Host, kind)
		switch {
		case kind == config.SecretPassword && updated.Auth.PasswordFile == ours:
			updated.Auth.PasswordFile = ""
		case kind == config.SecretPassphrase && updated.Auth.PassphraseFile == ours:
			updated.Auth.PassphraseFile = ""
		}
	} else {
		path, err := config.WriteSecret(s.cfgPath, in.Host, kind, in.Value)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, fmt.Errorf("保存失败：%w", err))
			return
		}
		switch kind {
		case config.SecretPassword:
			cleared = updated.Auth.PasswordEnv
			updated.Auth.PasswordEnv = ""
			updated.Auth.PasswordFile = path
		default:
			cleared = updated.Auth.PassphraseEnv
			updated.Auth.PassphraseEnv = ""
			updated.Auth.PassphraseFile = path
		}
	}

	if err := config.UpsertHost(s.cfgPath, updated); err != nil {
		writeErr(w, http.StatusUnprocessableEntity, err)
		return
	}
	if err := s.reload(); err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	slog.Info("secret updated", "host", in.Host, "kind", kind, "stored", in.Value != "")
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"stored":      in.Value != "",
		"cleared_env": cleared,
		"path":        config.SecretPath(s.cfgPath, in.Host, kind),
	})
}

func (s *Server) handleTest(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name  string `json:"name"`
		Probe string `json:"probe"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	writeJSON(w, http.StatusOK, s.broker().Test(ctx, in.Name, in.Probe))
}

func (s *Server) handleHostKey(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Addr       string `json:"addr"`
		Port       int    `json:"port"`
		User       string `json:"user"`
		ProxyJump  string `json:"proxy_jump"`
		KnownHosts string `json:"known_hosts"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if in.Addr == "" {
		writeErr(w, http.StatusBadRequest, errors.New("需要填地址"))
		return
	}
	if in.Port == 0 {
		in.Port = 22
	}
	addr := net.JoinHostPort(in.Addr, strconv.Itoa(in.Port))
	// Scan as the account the operator configured, not as an invented name.
	// sshd logs an unknown name as "Invalid user", which fail2ban counts.
	target := sshx.Target{Addr: addr, User: in.User}
	// A host behind a bastion cannot be reached directly. The form names the
	// jump host by its configured host name, the same way proxy_jump does.
	if in.ProxyJump != "" {
		jump, err := s.broker().Config().Host(in.ProxyJump)
		if err != nil {
			writeErr(w, http.StatusBadRequest, fmt.Errorf("跳板机 %q：%w", in.ProxyJump, err))
			return
		}
		target.Proxy = &sshx.Target{
			Name:    jump.Name,
			Addr:    jump.AddrPort(),
			User:    jump.User,
			Auth:    jump.Auth,
			HostKey: jump.HostKey,
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	keys, err := sshx.ScanHostKeys(ctx, target, 10*time.Second)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err)
		return
	}
	type keyInfo struct {
		Type        string `json:"type"`
		Fingerprint string `json:"fingerprint"`
		Line        string `json:"line"`
	}
	out := make([]keyInfo, 0, len(keys))
	for _, k := range keys {
		line := sshx.KnownHostsLine(addr, k)
		out = append(out, keyInfo{
			Type:        k.Type(),
			Fingerprint: ssh.FingerprintSHA256(k),
			Line:        line,
		})
	}
	// A known_hosts file that already pins a different key is a conflict the
	// form cannot see. Filling the scanned value in would silently replace the
	// trust anchor, so the answer carries it and the page refuses to fill.
	khPath := in.KnownHosts
	if khPath == "" {
		khPath = config.DefaultKnownHosts()
	}
	warnings := sshx.KnownHostsKeyMismatches(config.ExpandHome(khPath), addr, keys)
	writeJSON(w, http.StatusOK, map[string]any{"keys": out, "warnings": warnings})
}

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 {
		limit = 50
	}
	if limit > 5000 {
		limit = 5000
	}
	filter := audit.Filter{
		Host:     q.Get("host"),
		Type:     q.Get("type"),
		Decision: q.Get("decision"),
		Query:    q.Get("q"),
		Failed:   q.Get("failed") == "1",
	}
	if since := q.Get("since"); since != "" {
		t, err := parseSince(since)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		filter.Since = t
	}

	records, err := s.broker().AuditQuery(filter, limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	if records == nil {
		records = []audit.Record{} // an empty log is [], not null
	}
	// The list is metadata only. A record can carry 64 KiB of stdout plus
	// 64 KiB of stderr, and the page may show 5000 rows; the detail endpoint
	// fetches the one record whose output is actually displayed.
	for i := range records {
		records[i].Stdout = ""
		records[i].Stderr = ""
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"audit_log": s.broker().AuditPath(),
		"records":   records,
		"count":     len(records),
		// A full page means there may be older records; the page says so rather
		// than pretending this is everything.
		"maybe_more": len(records) == limit,
		"limit":      limit,
	})
}

// handleAuditRecord returns one full record, including its output, for the
// detail pane.
func (s *Server) handleAuditRecord(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	if id == "" {
		writeErr(w, http.StatusBadRequest, errors.New("missing id"))
		return
	}
	rec, err := s.broker().AuditRecord(id)
	if err != nil {
		if errors.Is(err, audit.ErrRecordNotFound) {
			writeErr(w, http.StatusNotFound, err)
			return
		}
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	if rec == nil {
		writeErr(w, http.StatusNotFound, audit.ErrRecordNotFound)
		return
	}
	writeJSON(w, http.StatusOK, rec)
}

// parseSince accepts what an operator would type into a filter: a window like
// 24h, a day count like 7d, or an exact time.
func parseSince(v string) (time.Time, error) {
	v = strings.TrimSpace(v)
	if strings.HasSuffix(v, "d") {
		if days, err := strconv.Atoi(strings.TrimSuffix(v, "d")); err == nil {
			return time.Now().AddDate(0, 0, -days), nil
		}
	}
	if d, err := time.ParseDuration(v); err == nil {
		return time.Now().Add(-d), nil
	}
	if t, err := time.Parse(time.RFC3339, v); err == nil {
		return t, nil
	}
	return time.Time{}, fmt.Errorf("无法理解的时间 %q：可用 24h、7d 或 RFC3339", v)
}

// handleAuditSummary counts the log by result, type, host and time so the
// audit page can classify it without loading every command body.
func (s *Server) handleAuditSummary(w http.ResponseWriter, r *http.Request) {
	var today time.Time
	if v := strings.TrimSpace(r.URL.Query().Get("today")); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			writeErr(w, http.StatusBadRequest, fmt.Errorf("无法理解的时间 %q：需要 RFC3339", v))
			return
		}
		today = t
	}
	sum, err := audit.Summarize(s.broker().AuditPath(), time.Now(), today)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"audit_log": s.broker().AuditPath(),
		"total":     sum.Total,
		"decision":  sum.Decision,
		"type":      sum.Type,
		"host":      sum.Host,
		"failed":    sum.Failed,
		"timeouts":  sum.Timeouts,
		"today":     sum.Today,
		"last_24h":  sum.Last24h,
		"last_7d":   sum.Last7d,
		"last_30d":  sum.Last30d,
	})
}

// handleAuditVerify walks the hash chain and reports the first break, if any.
func (s *Server) handleAuditVerify(w http.ResponseWriter, r *http.Request) {
	n, err := s.broker().AuditVerify()
	if err != nil {
		writeErr(w, http.StatusUnprocessableEntity, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"records": n, "ok": true})
}

// handleSettings saves the global policy and the audit settings.
func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeErr(w, http.StatusMethodNotAllowed, errors.New("请用 POST"))
		return
	}
	var payload struct {
		Policy config.Spec        `json:"policy"`
		Audit  config.AuditConfig `json:"audit"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&payload); err != nil {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("invalid settings payload: %w", err))
		return
	}
	if err := config.SetGlobals(s.cfgPath, payload.Policy, payload.Audit); err != nil {
		writeErr(w, http.StatusUnprocessableEntity, err)
		return
	}
	if err := s.reload(); err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// handleReload re-reads the config file after the operator edited it outside
// the window. Until this existed, the editor kept its startup copy until the
// next save through the editor, and an external edit looked like it vanished.
func (s *Server) handleReload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeErr(w, http.StatusMethodNotAllowed, errors.New("请用 POST"))
		return
	}
	if err := s.reload(); err != nil {
		writeErr(w, http.StatusUnprocessableEntity, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleConfigBackups(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		writeErr(w, http.StatusMethodNotAllowed, errors.New("请用 GET"))
		return
	}
	list, err := config.Backups(s.cfgPath)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	if len(list) > 20 {
		list = list[:20]
	}
	writeJSON(w, http.StatusOK, map[string]any{"config": s.cfgPath, "backups": list})
}

func (s *Server) handleConfigRestore(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeErr(w, http.StatusMethodNotAllowed, errors.New("请用 POST"))
		return
	}
	var in struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	saved, err := config.RestoreBackup(s.cfgPath, in.Name)
	if err != nil {
		writeErr(w, http.StatusUnprocessableEntity, err)
		return
	}
	if err := s.reload(); err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	slog.Info("config restored", "backup", in.Name, "config", s.cfgPath)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "previous_saved_as": saved})
}

// maxFieldBytes is the configured truncation of stored output, with the default
// applied, so the form does not show 0 bytes for a field that is not set.
func maxFieldBytes(cfg *config.Config) int {
	if cfg.Audit.MaxFieldBytes > 0 {
		return cfg.Audit.MaxFieldBytes
	}
	return broker.DefaultMaxFieldBytes
}

// ---------------------------------------------------------------------------
// importing ~/.ssh/config
// ---------------------------------------------------------------------------

// importCandidate is one Host block from the ssh config, ready to be checked.
type importCandidate struct {
	Alias     string   `json:"alias"`
	Addr      string   `json:"addr"`
	User      string   `json:"user,omitempty"`
	Port      int      `json:"port,omitempty"`
	Auth      string   `json:"auth"`
	ProxyJump string   `json:"proxy_jump,omitempty"`
	Source    string   `json:"source"`
	Exists    bool     `json:"exists"`
	Warnings  []string `json:"warnings,omitempty"`
}

func (s *Server) importCandidates(file string) ([]importCandidate, []string, error) {
	if file == "" {
		file = sshconfig.DefaultPath()
	}
	file = config.ExpandHome(file)
	if file == "" {
		return nil, nil, errors.New("cannot locate ~/.ssh/config")
	}
	res, err := sshconfig.Parse(file)
	if err != nil {
		return nil, nil, err
	}
	converted := sshconfig.Convert(res.Hosts, sshconfig.ConvertOptions{PolicyMode: config.ModeDeny})
	cfg := s.broker().Config()

	out := make([]importCandidate, 0, len(converted))
	for _, c := range converted {
		h := c.Host
		_, existsErr := cfg.Host(h.Name)
		out = append(out, importCandidate{
			Alias:     h.Name,
			Addr:      h.Addr,
			User:      h.User,
			Port:      h.Port,
			Auth:      h.Auth.Type,
			ProxyJump: h.ProxyJump,
			Source:    c.Source,
			Exists:    existsErr == nil,
			Warnings:  c.Warnings,
		})
	}
	return out, res.Warnings, nil
}

func (s *Server) handleSSHConfig(w http.ResponseWriter, r *http.Request) {
	candidates, warnings, err := s.importCandidates(r.URL.Query().Get("file"))
	if err != nil {
		writeErr(w, http.StatusBadGateway, err)
		return
	}
	file := r.URL.Query().Get("file")
	if file == "" {
		file = sshconfig.DefaultPath()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"file":     config.ExpandHome(file),
		"hosts":    candidates,
		"warnings": warnings,
	})
}

func (s *Server) handleSSHConfigImport(w http.ResponseWriter, r *http.Request) {
	var in struct {
		File       string   `json:"file"`
		Aliases    []string `json:"aliases"`
		PolicyMode string   `json:"policy_mode"`
		Overwrite  bool     `json:"overwrite"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if in.PolicyMode == "" {
		in.PolicyMode = config.ModeDeny
	}
	switch in.PolicyMode {
	case config.ModeDeny, config.ModeReadonly, config.ModeAllow:
	default:
		writeErr(w, http.StatusBadRequest, fmt.Errorf("policy_mode 只能是 deny、readonly 或 allow，收到 %q", in.PolicyMode))
		return
	}

	if in.File == "" {
		in.File = sshconfig.DefaultPath()
	}
	in.File = config.ExpandHome(in.File)
	res, err := sshconfig.Parse(in.File)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err)
		return
	}

	wanted := make(map[string]bool, len(in.Aliases))
	for _, a := range in.Aliases {
		wanted[a] = true
	}
	entries := res.Hosts[:0]
	for _, e := range res.Hosts {
		if wanted[e.Alias] {
			entries = append(entries, e)
		}
	}
	if len(entries) == 0 {
		writeErr(w, http.StatusBadRequest, errors.New("没有选中任何主机"))
		return
	}

	converted := sshconfig.Convert(entries, sshconfig.ConvertOptions{PolicyMode: in.PolicyMode})
	cfg := s.broker().Config()
	var toWrite []config.Host
	skipped := []string{}
	warnings := []string{}
	for _, c := range converted {
		warnings = append(warnings, c.Warnings...)
		if _, err := cfg.Host(c.Host.Name); err == nil && !in.Overwrite {
			skipped = append(skipped, c.Host.Name)
			continue
		}
		toWrite = append(toWrite, c.Host)
	}
	if err := config.UpsertHosts(s.cfgPath, toWrite); err != nil {
		writeErr(w, http.StatusUnprocessableEntity, err)
		return
	}
	if err := s.reload(); err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}

	written := make([]string, 0, len(toWrite))
	for _, h := range toWrite {
		written = append(written, h.Name)
	}
	slog.Info("imported from ssh config", "file", in.File, "hosts", len(written), "mode", in.PolicyMode)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"imported": written,
		"skipped":  skipped,
		"warnings": warnings,
	})
}
