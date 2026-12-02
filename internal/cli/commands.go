package cli

import (
	"context"
	_ "embed"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"text/tabwriter"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/term"

	"ssha/internal/audit"
	"ssha/internal/broker"
	"ssha/internal/config"
	"ssha/internal/desktop"
	"ssha/internal/mcpsrv"
	"ssha/internal/sshconfig"
	"ssha/internal/sshx"
	"ssha/internal/ui"
	"ssha/skills"
)

//go:embed template.yaml
var templateYAML string

// multiFlag collects a repeatable string flag.
type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, ",") }

func (m *multiFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}

// promptFunc returns a secret prompt, or nil when prompting is disabled or
// stdin is not a terminal. The MCP server never installs one, so a headless
// agent can never block waiting for a password.
func (a *App) promptFunc() sshx.PromptFunc {
	if a.NoPrompt || !term.IsTerminal(int(os.Stdin.Fd())) {
		return nil
	}
	return func(host, what string) (string, error) {
		fmt.Fprintf(a.Stderr, "ssha: %s for %s: ", what, host)
		b, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(a.Stderr)
		if err != nil {
			return "", fmt.Errorf("read %s: %w", what, err)
		}
		if len(b) == 0 {
			return "", fmt.Errorf("no %s entered", what)
		}
		return string(b), nil
	}
}

// ---------------------------------------------------------------------------
// init
// ---------------------------------------------------------------------------

func (a *App) cmdInit(args []string) int {
	fs := a.newFlagSet("init")
	force := fs.Bool("force", false, "overwrite an existing config")
	out := fs.String("out", "ssha.yaml", "path to write")
	if code, ok := a.parse(fs, args); !ok {
		return code
	}
	path := *out
	if !*force {
		if _, err := os.Stat(path); err == nil {
			fmt.Fprintf(a.Stderr, "ssha: %s already exists (use --force to overwrite)\n", path)
			return ExitFail
		}
	}
	if err := os.WriteFile(path, []byte(templateYAML), 0o600); err != nil {
		return a.fail(err)
	}
	fmt.Fprintf(a.Stdout, "wrote %s\n\nNext:\n  1. edit the hosts section\n  2. ssha hosts list\n  3. ssha skill install\n", path)
	return ExitOK
}

// ---------------------------------------------------------------------------
// config backups
// ---------------------------------------------------------------------------

const configGroup = `Subcommands:
  config backups [--limit N]   list timestamped copies of the config
  config restore <name>        restore one (the current file is backed up first)

Every save that changes the config writes one timestamped copy and keeps the
newest ten. Restoring is itself undoable: the file being replaced is copied to
the same rotation before it is overwritten.`

func (a *App) cmdConfig(args []string) int {
	if a.groupHelp("config", configGroup, args) {
		return ExitOK
	}
	if len(args) == 0 {
		return a.usageErr("usage: ssha config <backups|restore>")
	}
	switch args[0] {
	case "backups", "ls", "list":
		return a.cmdConfigBackups(args[1:])
	case "restore":
		return a.cmdConfigRestore(args[1:])
	default:
		return a.usageErr(fmt.Sprintf("unknown config subcommand %q", args[0]))
	}
}

func (a *App) configPath() (string, error) {
	if a.ConfigPath != "" {
		return config.ExpandHome(a.ConfigPath), nil
	}
	p, err := config.Discover()
	if err != nil {
		return "", err
	}
	return config.ExpandHome(p), nil
}

func (a *App) cmdConfigBackups(args []string) int {
	fs := a.newFlagSet("config backups")
	limit := fs.Int("limit", 20, "maximum backups to list")
	if code, ok := a.parse(fs, args); !ok {
		return code
	}
	path, err := a.configPath()
	if err != nil {
		return a.fail(err)
	}
	list, err := config.Backups(path)
	if err != nil {
		return a.fail(err)
	}
	all := len(list)
	if *limit > 0 && len(list) > *limit {
		list = list[:*limit]
	}
	a.emit(map[string]any{"config": path, "backups": list, "count": all}, func() string {
		if all == 0 {
			return fmt.Sprintf("no backups for %s yet\n(one is written whenever a save changes the file)\n", path)
		}
		var sb strings.Builder
		tw := tabwriter.NewWriter(&sb, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "TIME\tSIZE\tNAME")
		for _, b := range list {
			fmt.Fprintf(tw, "%s\t%d\t%s\n", b.ModTime.Local().Format("2006-01-02 15:04:05"), b.Size, b.Name)
		}
		tw.Flush()
		fmt.Fprintf(&sb, "\nrestore one with:  ssha config restore <name>\n")
		return sb.String()
	})
	return ExitOK
}

func (a *App) cmdConfigRestore(args []string) int {
	fs := a.newFlagSet("config restore")
	rest, code, ok := a.positionals(fs, args, 1)
	if !ok {
		return code
	}
	if len(rest) != 1 {
		return a.usageErr("usage: ssha config restore <backup name>")
	}
	path, err := a.configPath()
	if err != nil {
		return a.fail(err)
	}
	saved, err := config.RestoreBackup(path, rest[0])
	if err != nil {
		return a.fail(err)
	}
	a.emit(map[string]any{"config": path, "restored": rest[0], "previous_saved_as": saved}, func() string {
		s := fmt.Sprintf("restored %s from %s\n", path, rest[0])
		if saved != "" {
			s += fmt.Sprintf("the file it replaced is kept as %s\n", saved)
		}
		return s
	})
	return ExitOK
}

// ---------------------------------------------------------------------------
// hosts
// ---------------------------------------------------------------------------

// hostGroup is the help for `ssha hosts --help`.
const hostGroup = `Subcommands:
  hosts [list]             list configured hosts (the default)
  hosts find <words...>    find a host by its note, e.g. hosts find payment
  hosts show <name>        show one host's details, including its note
  hosts test <name>...     verify host key, credentials and command execution
  hosts import [file]      read hosts from an ssh_config file

Flags are per subcommand: try 'ssha hosts test --help'.`

func (a *App) cmdHosts(args []string) int {
	if a.groupHelp("hosts", hostGroup, args) {
		return ExitOK
	}
	sub := "list"
	if len(args) > 0 && (args[0] == "list" || args[0] == "show" || args[0] == "test" || args[0] == "find" || args[0] == "import") {
		sub = args[0]
		args = args[1:]
	}

	fs := a.newFlagSet("hosts")
	var tags, names multiFlag
	all := fs.Bool("all", false, "include disabled hosts, or test every enabled host")
	probe := fs.String("probe", "", "command used by `hosts test` (default: true)")
	var query string
	fs.StringVar(&query, "query", "", "free-text search over name, note and tags")
	fs.StringVar(&query, "q", "", "shorthand for --query")
	fs.Var(&tags, "tag", "filter by tag (repeatable)")
	fs.Var(&names, "name", "filter by name glob (repeatable)")
	importFile := fs.String("file", "", "ssh config file to import (default ~/.ssh/config)")
	policyMode := fs.String("policy-mode", config.ModeDeny, "policy for imported hosts: deny | readonly | allow")
	dryRun := fs.Bool("dry-run", false, "show what would be imported without writing")
	overwrite := fs.Bool("overwrite", false, "also refresh hosts that already exist in the config")
	var only multiFlag
	fs.Var(&only, "only", "only import aliases matching this glob (repeatable)")
	rest, code, ok := a.positionals(fs, args, 0)
	if !ok {
		return code
	}

	b, err := a.open()
	if err != nil {
		return a.fail(err)
	}
	defer b.Close()

	switch sub {
	case "show":
		if len(rest) != 1 {
			return a.usageErr("usage: ssha hosts show <name>")
		}
		info, err := b.DescribeHost(rest[0])
		if err != nil {
			return a.fail(err)
		}
		a.emit(info, func() string { return renderHostDetail(info) })
		return ExitOK
	case "test":
		return a.runHostTests(b, rest, tags, names, *all, *probe)
	case "find":
		if len(rest) == 0 {
			return a.usageErr("usage: ssha hosts find <words...>")
		}
		return a.listHosts(b, tags, names, strings.Join(rest, " "), *all)
	case "import":
		return a.runHostImport(b, *importFile, *policyMode, tags, only, *dryRun, *overwrite)
	default:
		return a.listHosts(b, tags, names, query, *all)
	}
}

func (a *App) listHosts(b *broker.Broker, tags, names []string, query string, includeDisabled bool) int {
	hosts := b.FindHosts(broker.HostQuery{
		Tags:            tags,
		Names:           names,
		Query:           query,
		IncludeDisabled: includeDisabled,
	})
	result := map[string]any{"hosts": hosts, "count": len(hosts)}
	if query != "" {
		result["query"] = query
	}
	a.emit(result, func() string {
		if len(hosts) == 0 && query != "" {
			return fmt.Sprintf("no host matches %q\n", query)
		}
		return renderHostTable(hosts)
	})
	return ExitOK
}

func (a *App) runHostTests(b *broker.Broker, positional, tags, globs []string, all bool, probe string) int {
	var targets []string
	switch {
	case len(positional) > 0:
		targets = positional
	case all || len(tags) > 0 || len(globs) > 0:
		for _, h := range b.Hosts(tags, globs, false) {
			targets = append(targets, h.Name)
		}
	default:
		return a.usageErr("usage: ssha hosts test <name>... | --tag T | --all")
	}
	if len(targets) == 0 {
		return a.fail(errors.New("no hosts matched"))
	}

	ctx := context.Background()
	results := make([]*broker.HostTest, 0, len(targets))
	failed := 0
	for _, name := range targets {
		res := b.Test(ctx, name, probe)
		if !res.OK {
			failed++
		}
		results = append(results, res)
	}

	a.emit(map[string]any{"results": results, "count": len(results), "failed": failed}, func() string {
		return renderHostTests(results)
	})
	if failed > 0 {
		return ExitFail
	}
	return ExitOK
}

func renderHostTests(results []*broker.HostTest) string {
	var sb strings.Builder
	tw := tabwriter.NewWriter(&sb, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "HOST\tRESULT\tAUTH\tVIA\tHOST KEY\tLATENCY\tDETAIL")
	for _, r := range results {
		result := "ok"
		if !r.OK {
			result = "FAIL"
		}
		hostKey := "-"
		if r.HostKeyFingerprint != "" {
			hostKey = fmt.Sprintf("%s (%s)", r.HostKeyFingerprint, r.HostKeyType)
		}
		via := r.Via
		if via == "" {
			via = "-"
		}
		detail := r.Error
		if r.OK {
			detail = "-"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%dms\t%s\n",
			r.Host, result, r.Auth, via, hostKey, r.LatencyMS, detail)
	}
	tw.Flush()
	return sb.String()
}

// oneLine collapses a multi-line note into one line for a table cell, clipped
// by runes so a Chinese note does not end up half a character.
func oneLine(s string) string {
	flat := strings.Join(strings.Fields(strings.ReplaceAll(s, "\n", " ")), " ")
	const limit = 60
	runes := []rune(flat)
	if len(runes) <= limit {
		return flat
	}
	return string(runes[:limit-1]) + "…"
}

func renderHostTable(hosts []broker.HostInfo) string {
	if len(hosts) == 0 {
		return "no hosts match\n"
	}
	var sb strings.Builder
	tw := tabwriter.NewWriter(&sb, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tUSER\tADDR\tPOLICY\tTAGS\tNOTE")
	for _, h := range hosts {
		name := h.Name
		if h.Disabled {
			name += " (disabled)"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n",
			name, h.User, h.Addr, h.PolicyMode, strings.Join(h.Tags, ","), oneLine(h.Description))
	}
	tw.Flush()
	return sb.String()
}

func renderHostDetail(h broker.HostInfo) string {
	var sb strings.Builder
	tw := tabwriter.NewWriter(&sb, 0, 4, 2, ' ', 0)
	row := func(k, v string) {
		if v != "" {
			// A multi-line note should line up under the value column.
			fmt.Fprintf(tw, "%s:\t%s\n", k, strings.ReplaceAll(strings.TrimRight(v, "\n"), "\n", "\n\t"))
		}
	}
	row("name", h.Name)
	row("note", h.Description)
	if h.Addr == "" {
		row("address", "withheld by policy (use --reveal to see it)")
	} else {
		row("address", fmt.Sprintf("%s@%s", h.User, h.Addr))
	}
	row("tags", strings.Join(h.Tags, ", "))
	row("auth", h.Auth)
	row("via jump host", h.ProxyJump)
	row("work dir", h.WorkDir)
	row("sudo password", h.SudoPassword)
	row("policy mode", h.PolicyMode)
	row("timeout", h.Timeout)
	row("max output", fmt.Sprintf("%d bytes", h.MaxOutputSize))
	row("allowed (allowlist)", strings.Join(h.Allow, "\n  "))
	row("denied (denylist)", strings.Join(h.Deny, "\n  "))
	if h.Disabled {
		row("disabled", "true")
	}
	tw.Flush()
	return sb.String()
}

// ---------------------------------------------------------------------------
// host-key
// ---------------------------------------------------------------------------

// hostKeyInfo is one scanned public host key.
type hostKeyInfo struct {
	Type        string `json:"type"`
	Fingerprint string `json:"fingerprint"`
	Line        string `json:"known_hosts_line"`
}

// cmdHostKey fetches a server's public host keys so the first connection can be
// pinned instead of trusted blindly.
func (a *App) cmdHostKey(args []string) int {
	fs := a.newFlagSet("host-key")
	port := fs.Int("port", 0, "SSH port, when the argument is not a configured host name")
	write := fs.Bool("write", false, "append the keys to the known_hosts file")
	pin := fs.Bool("pin", false, "write the scanned fingerprints into this host's config (needs a configured host name)")
	knownHosts := fs.String("known-hosts", "", "known_hosts file to consider (default: from the host config, else ~/.ssh/known_hosts)")
	timeout := fs.Duration("timeout", 10*time.Second, "connection timeout")
	rest, code, ok := a.positionals(fs, args, 1)
	if !ok {
		return code
	}
	if len(rest) != 1 {
		return a.usageErr("usage: ssha host-key <name|addr>[:port] [--write] [--pin] [--known-hosts PATH]")
	}
	spec := rest[0]

	// A configured host name supplies the address, the user, the credentials,
	// the jump host and the known_hosts location. Scanning as that account is
	// what keeps sshd from logging an invented username, which fail2ban treats
	// as an attack; the jump host is what makes a host behind a bastion
	// reachable at all.
	addr := ""
	khPath := ""
	cfgPath := ""
	var cfgHost *config.Host
	target := sshx.Target{}
	if b, err := a.open(); err == nil {
		if h, err := b.Config().Host(spec); err == nil {
			addr = h.AddrPort()
			khPath = h.HostKey.KnownHosts
			cp := b.Config().Path()
			copyHost := *h
			cfgHost, cfgPath = &copyHost, cp
			var rerr error
			target, rerr = b.ResolveTarget(h)
			if rerr != nil {
				b.Close()
				return a.fail(rerr)
			}
		}
		b.Close()
	}
	if *pin && cfgHost == nil {
		return a.usageErr("--pin needs a configured host name, not an address")
	}
	if addr == "" {
		defaultPort := *port
		if defaultPort == 0 {
			defaultPort = 22
		}
		host, p, err := parseHostPort(spec, defaultPort)
		if err != nil {
			return a.usageErr(err.Error())
		}
		addr = net.JoinHostPort(host, strconv.Itoa(p))
	}
	target.Addr = addr
	if *knownHosts != "" {
		khPath = *knownHosts
	}
	if khPath == "" {
		khPath = config.DefaultKnownHosts()
	}
	khPath = config.ExpandHome(khPath)

	ctx, cancel := context.WithTimeout(context.Background(), *timeout+2*time.Second)
	defer cancel()
	keys, err := sshx.ScanHostKeys(ctx, target, *timeout)
	if err != nil {
		return a.fail(fmt.Errorf("scan %s: %w", addr, err))
	}

	infos := make([]hostKeyInfo, 0, len(keys))
	lines := make([]string, 0, len(keys))
	for _, k := range keys {
		line := sshx.KnownHostsLine(addr, k)
		infos = append(infos, hostKeyInfo{Type: k.Type(), Fingerprint: ssh.FingerprintSHA256(k), Line: line})
		lines = append(lines, line)
	}

	result := map[string]any{
		"address":     addr,
		"known_hosts": khPath,
		"keys":        infos,
		"written":     false,
	}
	text := renderHostKeys(addr, khPath, infos, false, 0)

	if *write {
		added, conflicts, err := appendKnownHosts(khPath, lines)
		if err != nil {
			return a.fail(err)
		}
		result["written"] = true
		result["added"] = added
		result["conflicts"] = conflicts
		text = renderHostKeys(addr, khPath, infos, true, added)
		if len(conflicts) > 0 {
			fmt.Fprintf(a.Stderr, "ssha: WARNING: %s already pins a different key for: %s\n", khPath, strings.Join(conflicts, ", "))
			fmt.Fprintln(a.Stderr, "ssha: refusing to change it - verify the server out of band before editing known_hosts by hand")
		}
	}
	if *pin {
		fps := make([]string, 0, len(infos))
		for _, info := range infos {
			fps = append(fps, info.Fingerprint)
		}
		// The scan took a few seconds, which is enough for the editor to save
		// this host. Re-read it so the write does not put stale fields back.
		latest := cfgHost
		if cfg, err := config.Load(cfgPath); err == nil {
			if h, err := cfg.Host(cfgHost.Name); err == nil {
				copyHost := *h
				latest = &copyHost
			}
		}
		if err := pinFingerprints(latest, fps); err != nil {
			return a.fail(err)
		}
		if err := config.UpsertHost(cfgPath, *latest); err != nil {
			return a.fail(err)
		}
		result["pinned"] = true
		result["config"] = cfgPath
		text += fmt.Sprintf("\npinned %d fingerprint(s) to %s (the previous file is kept as a backup)\n", len(fps), cfgPath)
	}
	a.emit(result, func() string { return text })
	return ExitOK
}

// pinFingerprints applies the same rule as `host-key --write`: a key already
// pinned for this host is evidence, and a scan that contradicts all of it is
// not allowed to replace it silently. Overlap means the server still has a key
// the operator trusted, so refreshing the set (new algorithm, retired one) is
// safe. The caller writes the config afterwards.
func pinFingerprints(h *config.Host, scanned []string) error {
	if len(scanned) == 0 {
		return fmt.Errorf("the scan returned no fingerprints")
	}
	if h.HostKey.Insecure {
		return fmt.Errorf("host_key.insecure is on for %s; turn it off before pinning, or the pins would be ignored", h.Name)
	}
	if len(h.HostKey.Fingerprints) > 0 {
		// Mirror the verifier: a bare base64 value means SHA256, and whitespace
		// around a fingerprint in the file should not look like a conflict.
		norm := func(fp string) string {
			fp = strings.TrimSpace(fp)
			if !strings.HasPrefix(fp, "SHA256:") {
				fp = "SHA256:" + fp
			}
			return fp
		}
		found := map[string]bool{}
		for _, fp := range scanned {
			found[norm(fp)] = true
		}
		for _, fp := range h.HostKey.Fingerprints {
			if found[norm(fp)] {
				h.HostKey.Fingerprints = scanned
				return nil
			}
		}
		return fmt.Errorf("refusing to replace host_key.fingerprints for %s: none of the pinned keys matches what the server offered\n"+
			"  pinned:  %s\n  scanned: %s\n"+
			"verify the server out of band; if it really was rebuilt, edit the config by hand",
			h.Name, strings.Join(h.HostKey.Fingerprints, ", "), strings.Join(scanned, ", "))
	}
	h.HostKey.Fingerprints = scanned
	return nil
}

func renderHostKeys(addr, khPath string, keys []hostKeyInfo, written bool, added int) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "host keys for %s:\n\n", addr)
	for _, k := range keys {
		fmt.Fprintf(&sb, "  %-24s %s\n", k.Type, k.Fingerprint)
	}
	sb.WriteString("\nknown_hosts lines:\n\n")
	for _, k := range keys {
		sb.WriteString("  " + k.Line + "\n")
	}
	if written {
		fmt.Fprintf(&sb, "\nadded %d line(s) to %s\n", added, khPath)
	} else {
		fmt.Fprintf(&sb, "\nadd them with:  ssha host-key %s --write\n(target file: %s)\n", addr, khPath)
	}
	return sb.String()
}

// appendKnownHosts adds lines that are not already present. It returns the
// number of lines written and any host+key type pairs that are already pinned
// to a different key, which it refuses to overwrite.
func appendKnownHosts(path string, lines []string) (int, []string, error) {
	type pair struct{ host, keyType string }
	existing := map[pair]string{}
	raw, err := os.ReadFile(path)
	switch {
	case err == nil:
		for _, l := range strings.Split(string(raw), "\n") {
			fields := strings.Fields(l)
			if len(fields) < 3 || strings.HasPrefix(l, "#") {
				continue
			}
			existing[pair{fields[0], fields[1]}] = fields[2]
		}
	case !os.IsNotExist(err):
		return 0, nil, err
	}

	var (
		toWrite   []string
		conflicts []string
	)
	for _, l := range lines {
		fields := strings.Fields(l)
		if len(fields) < 3 {
			continue
		}
		p := pair{fields[0], fields[1]}
		if have, ok := existing[p]; ok {
			if have != fields[2] {
				conflicts = append(conflicts, fields[0]+" "+fields[1])
			}
			continue
		}
		existing[p] = fields[2]
		toWrite = append(toWrite, l)
	}
	if len(toWrite) == 0 {
		return 0, conflicts, nil
	}
	if dir := filepath.Dir(path); dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return 0, conflicts, err
		}
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return 0, conflicts, err
	}
	defer f.Close()
	prefix := ""
	if len(raw) > 0 && !strings.HasSuffix(string(raw), "\n") {
		prefix = "\n"
	}
	if _, err := f.WriteString(prefix + strings.Join(toWrite, "\n") + "\n"); err != nil {
		return 0, conflicts, err
	}
	return len(toWrite), conflicts, nil
}

// parseHostPort splits "[user@]host[:port]" and "[v6addr]:port".
func parseHostPort(spec string, defaultPort int) (string, int, error) {
	spec = strings.TrimSpace(spec)
	if i := strings.LastIndex(spec, "@"); i >= 0 {
		spec = spec[i+1:]
	}
	if spec == "" {
		return "", 0, errors.New("empty host")
	}
	if strings.HasPrefix(spec, "[") {
		end := strings.Index(spec, "]")
		if end < 0 {
			return "", 0, fmt.Errorf("invalid address %q: missing closing bracket", spec)
		}
		host := spec[1:end]
		rest := spec[end+1:]
		if rest == "" {
			return host, defaultPort, nil
		}
		if !strings.HasPrefix(rest, ":") {
			return "", 0, fmt.Errorf("invalid address %q", spec)
		}
		p, err := strconv.Atoi(rest[1:])
		if err != nil || p < 1 || p > 65535 {
			return "", 0, fmt.Errorf("invalid port in %q", spec)
		}
		return host, p, nil
	}
	// A single colon separates host from port; several colons mean a bare IPv6
	// literal, which has no port.
	if strings.Count(spec, ":") == 1 {
		host, portStr, _ := strings.Cut(spec, ":")
		p, err := strconv.Atoi(portStr)
		if err != nil || p < 1 || p > 65535 {
			return "", 0, fmt.Errorf("invalid port in %q", spec)
		}
		return host, p, nil
	}
	return spec, defaultPort, nil
}

// ---------------------------------------------------------------------------
// hosts import
// ---------------------------------------------------------------------------

// runHostImport turns ~/.ssh/config into ssha hosts. Everything it cannot
// represent (Match blocks, ProxyCommand) is reported rather than dropped
// silently, and nothing is granted by default: imported hosts start denied so
// the operator decides what an agent may do on each one.
func (a *App) runHostImport(b *broker.Broker, file, mode string, tags, only []string, dryRun, overwrite bool) int {
	switch mode {
	case config.ModeDeny, config.ModeReadonly, config.ModeAllow:
	default:
		return a.usageErr(fmt.Sprintf("--policy-mode must be deny, readonly or allow, got %q", mode))
	}
	if file == "" {
		file = sshconfig.DefaultPath()
	}
	file = config.ExpandHome(file)
	if file == "" {
		return a.fail(errors.New("cannot locate ~/.ssh/config; pass --file"))
	}

	res, err := sshconfig.Parse(file)
	if err != nil {
		return a.fail(err)
	}
	entries := res.Hosts
	if len(only) > 0 {
		kept := entries[:0]
		for _, e := range entries {
			for _, pattern := range only {
				if ok, _ := filepath.Match(pattern, e.Alias); ok {
					kept = append(kept, e)
					break
				}
			}
		}
		entries = kept
	}
	if len(entries) == 0 {
		fmt.Fprintf(a.Stdout, "nothing to import from %s\n", file)
		return ExitOK
	}

	converted := sshconfig.Convert(entries, sshconfig.ConvertOptions{PolicyMode: mode, Tags: tags})
	hosts := make([]config.Host, 0, len(converted))
	var perHost []string
	for _, c := range converted {
		hosts = append(hosts, c.Host)
		perHost = append(perHost, c.Warnings...)
	}

	cfg := b.Config()
	var add, refresh, skip []config.Host
	for _, h := range hosts {
		if _, err := cfg.Host(h.Name); err == nil {
			if overwrite {
				refresh = append(refresh, h)
			} else {
				skip = append(skip, h)
			}
			continue
		}
		add = append(add, h)
	}

	write := func(list []config.Host) error {
		if dryRun || len(list) == 0 {
			return nil
		}
		return config.UpsertHosts(cfg.Path(), list)
	}
	if err := write(add); err != nil {
		return a.fail(err)
	}
	if err := write(refresh); err != nil {
		return a.fail(err)
	}

	verb := "imported"
	if dryRun {
		verb = "would import"
	}
	result := map[string]any{
		"file":        file,
		"would_write": dryRun,
		"added":       names(add),
		"updated":     names(refresh),
		"skipped":     names(skip),
		"warnings":    append(append([]string{}, res.Warnings...), perHost...),
	}
	a.emit(result, func() string {
		var sb strings.Builder
		fmt.Fprintf(&sb, "%s %d host(s) from %s with policy mode %s\n\n", verb, len(add), file, mode)
		if len(add)+len(refresh) > 0 {
			tw := tabwriter.NewWriter(&sb, 0, 4, 2, ' ', 0)
			fmt.Fprintln(tw, "HOST\tADDR\tUSER\tAUTH\tVIA")
			for _, h := range append(append([]config.Host{}, add...), refresh...) {
				via := h.ProxyJump
				if via == "" {
					via = "-"
				}
				addr := h.Addr
				if h.Port != 0 && h.Port != 22 {
					addr = fmt.Sprintf("%s:%d", h.Addr, h.Port)
				}
				user := h.User
				if user == "" {
					user = "-"
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", h.Name, addr, user, h.Auth.Type, via)
			}
			tw.Flush()
		}
		if len(skip) > 0 {
			fmt.Fprintf(&sb, "\nskipped %d already-configured host(s): %s\n", len(skip), strings.Join(names(skip), ", "))
			sb.WriteString("pass --overwrite to refresh them\n")
		}
		if len(add) > 0 && !dryRun {
			fmt.Fprintf(&sb, "\nthey are mode %s, so an agent can reach them but run nothing.\n", mode)
			sb.WriteString("set what each may do with `ssha ui`, or per host in the config.\n")
		}
		if all := append(append([]string{}, res.Warnings...), perHost...); len(all) > 0 {
			sb.WriteString("\nthings to look at:\n")
			for _, w := range all {
				fmt.Fprintf(&sb, "  - %s\n", w)
			}
		}
		return sb.String()
	})
	return ExitOK
}

func names(hs []config.Host) []string {
	out := make([]string, 0, len(hs))
	for _, h := range hs {
		out = append(out, h.Name)
	}
	sort.Strings(out)
	return out
}

// ---------------------------------------------------------------------------
// run
// ---------------------------------------------------------------------------

type runFlags struct {
	cwd      string
	cmd      string
	timeout  time.Duration
	maxOut   int
	dryRun   bool
	sudo     bool
	sudoUser string
	env      kvFlag
	fs       *flag.FlagSet
}

func (a *App) addRunFlags(name string) *runFlags {
	r := &runFlags{fs: a.newFlagSet(name)}
	r.fs.StringVar(&r.cwd, "cwd", "", "remote working directory")
	r.fs.StringVar(&r.cmd, "cmd", "", "command as a single string (alternative to trailing args)")
	r.fs.DurationVar(&r.timeout, "timeout", 0, "per-command timeout; can only shorten the policy limit")
	r.fs.IntVar(&r.maxOut, "max-output", 0, "max captured output bytes; can only lower the policy limit")
	r.fs.Var(&r.env, "e", "extra environment variable KEY=VALUE (repeatable)")
	r.fs.BoolVar(&r.sudo, "sudo", false, "run through sudo, answering its password from the host's stored sudo secret")
	r.fs.StringVar(&r.sudoUser, "sudo-user", "", "account to become (default: the host's sudo.user, then root)")
	return r
}

func (a *App) cmdRun(args []string) int {
	r := a.addRunFlags("run")
	r.fs.BoolVar(&r.dryRun, "dry-run", false, "evaluate policy without executing")
	if code, ok := a.parse(r.fs, args); !ok {
		return code
	}
	host, tail, perr := splitHost(r.fs, args)
	if code, ok := a.parseErr(r.fs, perr); !ok {
		return code
	}
	if host == "" {
		return a.usageErr("usage: ssha run <host> [flags] [--] <command>")
	}
	command := r.cmd
	if command == "" {
		command = commandFrom(tail)
	}
	if command == "" {
		return a.usageErr("no command given (use `ssha run <host> -- <command>`)")
	}

	b, err := a.open()
	if err != nil {
		return a.fail(err)
	}
	defer b.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	res, err := b.Exec(ctx, broker.ExecRequest{
		Host:           host,
		Command:        command,
		Cwd:            r.cwd,
		Env:            r.env,
		Timeout:        r.timeout,
		MaxOutputBytes: r.maxOut,
		Sudo:           r.sudo,
		SudoUser:       r.sudoUser,
		DryRun:         r.dryRun,
	})
	if res == nil {
		return a.fail(err)
	}
	if err != nil && res.Decision != audit.DecisionDenied && res.Error == "" {
		res.Error = err.Error()
	}

	a.emit(res, func() string { return renderRunText(res) })

	if res.Decision == audit.DecisionDenied {
		return ExitDenied
	}
	if res.ExitCode != 0 {
		return normalizeExit(res.ExitCode)
	}
	if res.Error != "" {
		return ExitFail
	}
	return ExitOK
}

func renderRunText(res *broker.ExecResult) string {
	if res.Decision == audit.DecisionDenied {
		var sb strings.Builder
		fmt.Fprintf(&sb, "DENIED: %s\n", res.Reason)
		if res.AuditID != "" {
			fmt.Fprintf(&sb, "audit: %s\n", res.AuditID)
		}
		return sb.String()
	}
	if res.DryRun {
		return fmt.Sprintf("allowed: %s\n", res.Reason)
	}
	var sb strings.Builder
	sb.WriteString(res.Stdout)
	if res.Stderr != "" {
		if sb.Len() > 0 && !strings.HasSuffix(sb.String(), "\n") {
			sb.WriteString("\n")
		}
		sb.WriteString(res.Stderr)
	}
	// A connection failure is reported through both Error and Stderr; printing
	// the same sentence twice (and glued together) reads like a crash.
	if res.Error != "" && res.Error != strings.TrimSpace(res.Stderr) {
		if sb.Len() > 0 && !strings.HasSuffix(sb.String(), "\n") {
			sb.WriteString("\n")
		}
		fmt.Fprintf(&sb, "ssha: %s\n", res.Error)
	}
	if res.Truncated {
		fmt.Fprintf(&sb, "ssha: output truncated; full output in audit log %s\n", res.AuditID)
	}
	// A failed command ends here, and a message without a trailing newline runs
	// into whatever the shell prints next.
	if sb.Len() > 0 && !strings.HasSuffix(sb.String(), "\n") {
		sb.WriteString("\n")
	}
	return sb.String()
}

// normalizeExit clamps a remote exit status into a usable process code.
func normalizeExit(code int) int {
	if code <= 0 {
		return ExitFail
	}
	if code > 125 {
		return ExitFail
	}
	return code
}

// ---------------------------------------------------------------------------
// multi
// ---------------------------------------------------------------------------

func (a *App) cmdMulti(args []string) int {
	r := a.addRunFlags("multi")
	var hosts, tags multiFlag
	r.fs.Var(&hosts, "host", "host name (repeatable)")
	r.fs.Var(&tags, "tag", "host tag (repeatable)")
	concurrency := r.fs.Int("concurrency", 0, "maximum parallel connections")
	multiQuery := r.fs.String("query", "", "select hosts by free-text search over name, note and tags")
	r.fs.StringVar(multiQuery, "q", "", "shorthand for --query")
	rest, ec, ok := a.positionals(r.fs, args, 0)
	if !ok {
		return ec
	}
	command := r.cmd
	if command == "" {
		command = commandFrom(rest)
	}
	if command == "" {
		return a.usageErr("usage: ssha multi [--host H]... [--tag T]... [--] <command>")
	}
	if len(hosts) == 0 && len(tags) == 0 && *multiQuery == "" {
		return a.usageErr("select hosts with --host, --tag or --query")
	}

	b, err := a.open()
	if err != nil {
		return a.fail(err)
	}
	defer b.Close()

	results, err := b.ExecMany(context.Background(), broker.MultiExecRequest{
		Hosts:          hosts,
		Tags:           tags,
		Query:          *multiQuery,
		Command:        command,
		Cwd:            r.cwd,
		Timeout:        r.timeout,
		MaxOutputBytes: r.maxOut,
		Concurrency:    *concurrency,
		Sudo:           r.sudo,
		SudoUser:       r.sudoUser,
	})
	if err != nil {
		return a.fail(err)
	}

	a.emit(map[string]any{"results": results, "count": len(results)}, func() string {
		return renderMultiText(results)
	})

	code := ExitOK
	for _, res := range results {
		switch {
		case res.Decision == audit.DecisionDenied:
			return ExitDenied
		case res.ExitCode != 0 || res.Error != "":
			code = ExitFail
		}
	}
	return code
}

func renderMultiText(results []*broker.ExecResult) string {
	var sb strings.Builder
	for _, res := range results {
		status := "ok"
		switch {
		case res.Decision == audit.DecisionDenied:
			status = "DENIED"
		case res.ExitCode != 0 || res.Error != "":
			status = fmt.Sprintf("exit %d", res.ExitCode)
		}
		fmt.Fprintf(&sb, "=== %s [%s] ===\n", res.Host, status)
		if res.Decision == audit.DecisionDenied {
			fmt.Fprintf(&sb, "denied: %s\n\n", res.Reason)
			continue
		}
		sb.WriteString(res.Stdout)
		if res.Stderr != "" {
			sb.WriteString(res.Stderr)
		}
		if res.Error != "" {
			fmt.Fprintf(&sb, "ssha: %s\n", res.Error)
		}
		sb.WriteString("\n")
	}
	return sb.String()
}

// ---------------------------------------------------------------------------
// upload / download
// ---------------------------------------------------------------------------

func (a *App) cmdUpload(args []string) int {
	fs := a.newFlagSet("upload")
	mode := fs.String("mode", "", "octal file mode, e.g. 0644")
	pos, code, ok := a.positionals(fs, args, 3)
	if !ok {
		return code
	}
	if len(pos) != 3 {
		return a.usageErr("usage: ssha upload <host> <local|-> <remote> [--mode 0644]")
	}
	host, src, dst := pos[0], pos[1], pos[2]

	// Open the source instead of reading it: a large file must not sit in
	// memory for the whole transfer.
	var body io.Reader
	if src == "-" {
		body = os.Stdin
	} else {
		f, err := os.Open(localPath(src))
		if err != nil {
			return a.fail(err)
		}
		defer f.Close()
		body = f
	}
	var fm os.FileMode
	if *mode != "" {
		v, err := parseOctalMode(*mode)
		if err != nil {
			return a.usageErr(err.Error())
		}
		fm = v
	}

	b, err := a.open()
	if err != nil {
		return a.fail(err)
	}
	defer b.Close()

	res, err := b.Upload(context.Background(), broker.UploadRequest{
		Host:       host,
		RemotePath: dst,
		Reader:     body,
		Mode:       fm,
	})
	if res == nil {
		return a.fail(err)
	}
	a.emit(res, func() string {
		if res.Decision == audit.DecisionDenied {
			return fmt.Sprintf("DENIED: %s\n", res.Reason)
		}
		if err != nil {
			return fmt.Sprintf("upload failed: %v\n", err)
		}
		return fmt.Sprintf("uploaded %d bytes to %s:%s (audit %s)\n", res.Bytes, res.Host, res.Path, res.AuditID)
	})
	if res.Decision == audit.DecisionDenied {
		return ExitDenied
	}
	if err != nil {
		return ExitFail
	}
	return ExitOK
}

func (a *App) cmdDownload(args []string) int {
	fs := a.newFlagSet("download")
	maxBytes := fs.Int64("max-bytes", 0, "maximum bytes to read (default 1 MiB)")
	pos, code, ok := a.positionals(fs, args, 3)
	if !ok {
		return code
	}
	if len(pos) != 3 {
		return a.usageErr("usage: ssha download <host> <remote> <local|-> [--max-bytes N]")
	}
	host, remote, dst := pos[0], pos[1], pos[2]

	b, err := a.open()
	if err != nil {
		return a.fail(err)
	}
	defer b.Close()

	res, err := b.Download(context.Background(), broker.DownloadRequest{
		Host:       host,
		RemotePath: remote,
		MaxBytes:   *maxBytes,
	})
	if res == nil {
		return a.fail(err)
	}
	if res.Decision == audit.DecisionDenied {
		a.emit(res, func() string { return fmt.Sprintf("DENIED: %s\n", res.Reason) })
		return ExitDenied
	}
	if err != nil {
		return a.fail(err)
	}
	if dst == "-" {
		if _, err := a.Stdout.Write(res.Content); err != nil {
			return a.fail(err)
		}
		return ExitOK
	}
	dst = localPath(dst)
	if err := os.WriteFile(dst, res.Content, 0o644); err != nil {
		// The remote read already succeeded, so say which side failed: a bare
		// "open x: no such file" next to a remote path is easy to misread.
		abs, absErr := filepath.Abs(dst)
		if absErr != nil {
			abs = dst
		}
		return a.fail(fmt.Errorf("writing the local file %s: %w", abs, err))
	}
	fmt.Fprintf(a.Stderr, "wrote %d bytes from %s:%s to %s (audit %s)\n", res.Bytes, res.Host, res.Path, dst, res.AuditID)
	return ExitOK
}

// localPath expands a path the user typed for this machine. Every other path
// in ssha goes through config.ExpandHome, and this one has to as well: a shell
// on Windows does not expand ~, so "~\Downloads\x" would otherwise be taken
// literally and fail with "the system cannot find the path specified".
func localPath(p string) string {
	if p == "-" {
		return p
	}
	return config.ExpandHome(p)
}

func parseOctalMode(s string) (os.FileMode, error) {
	var v uint64
	if _, err := fmt.Sscanf(strings.TrimPrefix(s, "0o"), "%o", &v); err != nil {
		return 0, fmt.Errorf("invalid mode %q: expected octal like 0644", s)
	}
	return os.FileMode(v), nil
}

// ---------------------------------------------------------------------------
// policy
// ---------------------------------------------------------------------------

func (a *App) cmdForward(args []string) int {
	fs := a.newFlagSet("forward")
	listen := fs.String("listen", "127.0.0.1:0", "loopback `address` to listen on (with --remote: on the SSH host); port 0 picks a free one")
	to := fs.String("to", "", "destination `host:port` as seen from the SSH host (with --remote: local to this machine)")
	remote := fs.Bool("remote", false, "listen on the SSH host and forward back to this machine")
	pos, code, ok := a.positionals(fs, args, 1)
	if !ok {
		return code
	}
	if len(pos) != 1 {
		return a.usageErr("usage: ssha forward <host> [--remote] [--listen 127.0.0.1:0] --to host:port")
	}
	if *to == "" {
		return a.usageErr("missing --to host:port")
	}

	b, err := a.open()
	if err != nil {
		return a.fail(err)
	}
	defer b.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	started := time.Now()

	// A forward can serve several connections concurrently. Serialise their
	// output so both writers and a test's strings.Builder see whole lines.
	var eventMu sync.Mutex
	onEvent := func(ev broker.ForwardEvent) {
		eventMu.Lock()
		defer eventMu.Unlock()
		if a.JSON {
			out := map[string]any{
				"event":       "connection",
				"peer":        ev.Peer,
				"bytes_up":    ev.BytesUp,
				"bytes_down":  ev.BytesDown,
				"duration_ms": ev.Duration.Milliseconds(),
			}
			if ev.Err != nil {
				out["error"] = ev.Err.Error()
			}
			if ev.Hint != "" {
				out["hint"] = ev.Hint
			}
			a.emitJSONLine(out)
			return
		}
		if ev.Err != nil {
			fmt.Fprintf(a.Stderr, "ssha: forwarded connection from %s failed: %v\n", ev.Peer, ev.Err)
			if ev.Hint != "" {
				fmt.Fprintf(a.Stderr, "ssha: %s\n", ev.Hint)
			}
		}
	}

	var res *broker.ForwardResult
	var session *broker.ForwardSession
	if *remote {
		res, session, err = b.OpenRemoteForward(ctx, broker.RemoteForwardRequest{
			Host:        pos[0],
			Listen:      *listen,
			Destination: *to,
			OnEvent:     onEvent,
		})
	} else {
		res, session, err = b.OpenForward(ctx, broker.ForwardRequest{
			Host:        pos[0],
			Listen:      *listen,
			Destination: *to,
			OnEvent:     onEvent,
		})
	}
	if res == nil {
		return a.fail(err)
	}
	if res.Decision == audit.DecisionDenied {
		a.emit(res, func() string {
			var sb strings.Builder
			fmt.Fprintf(&sb, "DENIED: %s\n", res.Reason)
			if res.AuditID != "" {
				fmt.Fprintf(&sb, "audit: %s\n", res.AuditID)
			}
			return sb.String()
		})
		return ExitDenied
	}
	if err != nil {
		return a.fail(err)
	}
	defer session.Close()

	if a.JSON {
		out := map[string]any{
			"event":       "open",
			"host":        res.Host,
			"direction":   res.Direction,
			"listen":      res.Listen,
			"destination": res.Destination,
		}
		if res.Via != "" {
			out["via"] = res.Via
		}
		if res.AuditID != "" {
			out["audit_id"] = res.AuditID
		}
		a.emitJSONLine(out)
	} else {
		if res.Direction == audit.ForwardDirectionRemote {
			fmt.Fprintf(a.Stdout, "forwarding %s:%s -> local %s%s\n", res.Host, res.Listen, res.Destination, viaSuffix(res.Via, res.Host, res.Direction))
		} else {
			fmt.Fprintf(a.Stdout, "forwarding %s -> %s via %s%s\n", res.Listen, res.Destination, res.Host, viaSuffix(res.Via, res.Host, res.Direction))
		}
		if res.AuditID != "" {
			fmt.Fprintf(a.Stdout, "audit: %s\n", res.AuditID)
		}
		fmt.Fprintln(a.Stdout, "Ctrl-C stops the forward.")
	}

	serveErr := session.Serve(ctx)
	closeErr := session.Close()
	conns, bytesUp, bytesDown := session.Stats()
	duration := time.Since(started)

	if a.JSON {
		out := map[string]any{
			"event":       "close",
			"host":        res.Host,
			"direction":   res.Direction,
			"listen":      res.Listen,
			"destination": res.Destination,
			"connections": conns,
			"bytes_up":    bytesUp,
			"bytes_down":  bytesDown,
			"duration_ms": duration.Milliseconds(),
		}
		if res.Via != "" {
			out["via"] = res.Via
		}
		if session.RemoteLost() {
			out["error"] = "ssh connection lost"
		} else if serveErr != nil {
			out["error"] = serveErr.Error()
		}
		a.emitJSONLine(out)
	} else if !session.RemoteLost() && serveErr == nil {
		fmt.Fprintf(a.Stdout, "closed: %d connection(s), %s up, %s down after %s\n",
			conns, humanBytes(bytesUp), humanBytes(bytesDown), duration.Round(time.Second))
	}

	if session.RemoteLost() {
		fmt.Fprintln(a.Stderr, "ssha: forward closed: the SSH connection was lost")
		return ExitFail
	}
	if serveErr != nil {
		return a.fail(serveErr)
	}
	if closeErr != nil {
		return a.fail(closeErr)
	}
	return ExitOK
}

func (a *App) cmdPolicy(args []string) int {
	if a.groupHelp("policy", "Subcommands:\n  policy check <host> [--] <command>   evaluate policy without executing", args) {
		return ExitOK
	}
	fs := a.newFlagSet("policy")
	sudo := fs.Bool("sudo", false, "check the elevation form, as --sudo would run it")
	if len(args) == 0 || args[0] != "check" {
		return a.usageErr("usage: ssha policy check <host> [--] <command>")
	}
	host, tail, perr := splitHost(fs, args[1:])
	if code, ok := a.parseErr(fs, perr); !ok {
		return code
	}
	if host == "" || len(tail) == 0 {
		return a.usageErr("usage: ssha policy check <host> [--] <command>")
	}
	command := commandFrom(tail)
	if *sudo && !strings.HasPrefix(strings.TrimSpace(command), "sudo ") {
		// Exec evaluates the prefixed form, so the check must too or it would
		// answer a different question than the one that gets asked.
		command = "sudo " + command
	}

	b, err := a.open()
	if err != nil {
		return a.fail(err)
	}
	defer b.Close()

	decision, err := b.PolicyCheck(host, command)
	if err != nil {
		return a.fail(err)
	}
	a.emit(decision, func() string {
		if decision.Allowed {
			return fmt.Sprintf("ALLOWED (mode=%s)\n", decision.Mode)
		}
		return fmt.Sprintf("DENIED (mode=%s): %s\n", decision.Mode, decision.Reason)
	})
	if !decision.Allowed {
		return ExitDenied
	}
	return ExitOK
}

// ---------------------------------------------------------------------------
// audit
// ---------------------------------------------------------------------------

// auditGroup is the help for `ssha audit --help`.
const auditGroup = `Subcommands:
  audit ls [flags]     list recent audit records
  audit stats          summarize failures and denials
  audit show <id>      show one audit record
  audit verify         verify the audit hash chain

Flags are per subcommand: try 'ssha audit ls --help'.`

func (a *App) cmdAudit(args []string) int {
	if a.groupHelp("audit", auditGroup, args) {
		return ExitOK
	}
	if len(args) == 0 {
		return a.usageErr("usage: ssha audit <ls|stats|show|verify>")
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "ls", "list":
		return a.cmdAuditLs(rest)
	case "stats", "summary":
		return a.cmdAuditStats(rest)
	case "show":
		return a.cmdAuditShow(rest)
	case "verify":
		return a.cmdAuditVerify(rest)
	default:
		return a.usageErr(fmt.Sprintf("unknown audit subcommand %q", sub))
	}
}

// sinceDuration is a --since value that also accepts days, which is how an
// operator says "the last week": 7d. The backquoted word in the flag usage
// keeps the help column reading "duration".
type sinceDuration struct{ d time.Duration }

func (s *sinceDuration) String() string {
	if s == nil || s.d == 0 {
		return "0s"
	}
	return s.d.String()
}
func (s *sinceDuration) Get() any { return s.d }
func (s *sinceDuration) Set(v string) error {
	v = strings.TrimSpace(v)
	if strings.HasSuffix(v, "d") {
		days, err := strconv.Atoi(strings.TrimSuffix(v, "d"))
		if err != nil {
			return fmt.Errorf("bad day count %q", v)
		}
		s.d = time.Duration(days) * 24 * time.Hour
		return nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return err
	}
	s.d = d
	return nil
}

// humanDuration renders 720h as 30d, the way the flag was probably written.
func humanDuration(d time.Duration) string {
	if d > 0 && d%(24*time.Hour) == 0 {
		return fmt.Sprintf("%dd", int(d/(24*time.Hour)))
	}
	return d.String()
}

// viaSuffix names the jump host without implying that it dials the
// destination: that is the final host's job.
func viaSuffix(jump, host, direction string) string {
	if jump == "" {
		return ""
	}
	if direction == audit.ForwardDirectionRemote {
		return fmt.Sprintf(" (through %s; the listener is on %s)", jump, host)
	}
	return fmt.Sprintf(" (through %s; the destination is dialled from %s)", jump, host)
}

func humanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

func (a *App) cmdAuditLs(args []string) int {
	fs := a.newFlagSet("audit ls")
	var host, typ, decision string
	limit := fs.Int("limit", 50, "maximum records")
	var since sinceDuration
	fs.Var(&since, "since", "only records newer than `duration` ago (1h, 7d)")
	fs.StringVar(&host, "host", "", "filter by host")
	fs.StringVar(&typ, "type", "", "filter by type: exec, upload, download, git, forward")
	fs.StringVar(&decision, "decision", "", "filter by decision: allowed, denied")
	query := fs.String("query", "", "search command, path, reason, host and type")
	failed := fs.Bool("failed", false, "only commands with a non-zero exit code")
	exitCode := fs.Int("exit", 0, "only records with this exit code")
	if code, ok := a.parse(fs, args); !ok {
		return code
	}
	b, err := a.open()
	if err != nil {
		return a.fail(err)
	}
	defer b.Close()

	filter := audit.Filter{Host: host, Type: typ, Decision: decision, Query: *query, Failed: *failed}
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "exit" {
			v := *exitCode
			filter.ExitCode = &v
		}
	})
	if since.d > 0 {
		filter.Since = time.Now().Add(-since.d)
	}
	records, err := b.AuditQuery(filter, *limit)
	if err != nil {
		return a.fail(err)
	}
	a.emit(map[string]any{"audit_log": b.AuditPath(), "records": records, "count": len(records)}, func() string {
		return renderAuditTable(records)
	})
	return ExitOK
}

func renderAuditTable(records []audit.Record) string {
	if len(records) == 0 {
		return "no audit records match\n"
	}
	var sb strings.Builder
	tw := tabwriter.NewWriter(&sb, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "TIME\tID\tHOST\tTYPE\tDECISION\tEXIT\tCOMMAND")
	for i := range records {
		r := &records[i]
		cmd := strings.ReplaceAll(strings.TrimSpace(r.Command), "\n", " ")
		if r.Path != "" {
			cmd = r.Path
		}
		if r.Forward != nil {
			dir := r.Forward.Direction
			if dir == "" {
				dir = audit.ForwardDirectionLocal
			}
			if dir == audit.ForwardDirectionRemote {
				cmd = fmt.Sprintf("remote %s %s -> local %s", r.Forward.Kind, r.Forward.Listen, r.Forward.Destination)
			} else {
				cmd = fmt.Sprintf("local %s %s -> %s", r.Forward.Kind, r.Forward.Listen, r.Forward.Destination)
			}
		}
		if len(cmd) > 60 {
			cmd = cmd[:57] + "..."
		}
		agent := ""
		if r.Agent != nil && r.Agent.Tool != "" {
			agent = r.Agent.Tool
		}
		_ = agent
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%d\t%s\n",
			r.Time.Local().Format("2006-01-02 15:04:05"), r.ID, r.Host, r.Type, r.Decision, r.ExitCode, cmd)
	}
	tw.Flush()
	return sb.String()
}

func (a *App) cmdAuditStats(args []string) int {
	fs := a.newFlagSet("audit stats")
	var host, typ string
	var since sinceDuration
	fs.Var(&since, "since", "only records newer than `duration` ago (1h, 7d; default: all)")
	fs.StringVar(&host, "host", "", "filter by host")
	fs.StringVar(&typ, "type", "", "filter by type: exec, upload, download, git, forward")
	if code, ok := a.parse(fs, args); !ok {
		return code
	}
	b, err := a.open()
	if err != nil {
		return a.fail(err)
	}
	defer b.Close()

	filter := audit.Filter{Host: host, Type: typ}
	if since.d > 0 {
		filter.Since = time.Now().Add(-since.d)
	}
	records, err := b.AuditQuery(filter, 0)
	if err != nil {
		return a.fail(err)
	}
	stats := audit.ComputeStats(records)
	window := "all recorded time"
	if since.d > 0 {
		window = "last " + humanDuration(since.d)
	}
	a.emit(map[string]any{"audit_log": b.AuditPath(), "window": window, "stats": stats},
		func() string { return renderAuditStats(stats, window) })
	return ExitOK
}

func renderAuditStats(s audit.Stats, window string) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "window: %s\n", window)
	fmt.Fprintf(&sb, "records: %d (allowed %d, denied %d)\n", s.Total, s.Allowed, s.Denied)
	if s.Allowed == 0 {
		sb.WriteString("no allowed commands in this window\n")
		return sb.String()
	}
	pct := float64(s.Failed) * 100 / float64(s.Allowed)
	fmt.Fprintf(&sb, "failed: %d of %d allowed (%.1f%%)", s.Failed, s.Allowed, pct)
	if s.Timeouts > 0 {
		fmt.Fprintf(&sb, ", timeouts %d", s.Timeouts)
	}
	sb.WriteString("\n")
	if s.Failed == 0 {
		return sb.String()
	}

	section := func(title string, counts map[string]int) {
		rows := audit.TopFailures(counts, 10)
		if len(rows) == 0 {
			return
		}
		sb.WriteString("\n" + title + ":\n")
		tw := tabwriter.NewWriter(&sb, 0, 4, 2, ' ', 0)
		for _, r := range rows {
			fmt.Fprintf(tw, "  %d\t%s\n", r.Count, r.Key)
		}
		tw.Flush()
	}
	section("by exit code", s.ExitCodes)
	section("hosts with failures", s.FailedByHost)
	section("top failing commands", s.FailedCommands)
	return sb.String()
}

func (a *App) cmdAuditShow(args []string) int {
	fs := a.newFlagSet("audit show")
	rest, code, ok := a.positionals(fs, args, 1)
	if !ok {
		return code
	}
	if len(rest) != 1 {
		return a.usageErr("usage: ssha audit show <id>")
	}
	path, err := a.auditPath()
	if err != nil {
		return a.fail(err)
	}
	rec, err := audit.Get(path, rest[0])
	if err != nil {
		return a.fail(err)
	}
	a.emit(rec, func() string { return renderAuditDetail(rec) })
	return ExitOK
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func renderAuditDetail(r *audit.Record) string {
	var sb strings.Builder
	tw := tabwriter.NewWriter(&sb, 0, 4, 2, ' ', 0)
	row := func(k, v string) {
		if v != "" {
			fmt.Fprintf(tw, "%s:\t%s\n", k, v)
		}
	}
	row("id", r.ID)
	row("time", r.Time.Local().Format(time.RFC3339))
	row("session", r.SessionID)
	row("actor", r.Actor)
	row("machine", r.Machine)
	if r.Agent != nil {
		row("agent tool", r.Agent.Tool)
		row("agent model", r.Agent.Model)
		row("agent session", r.Agent.SessionID)
	}
	row("type", r.Type)
	row("host", r.Host)
	row("command", r.Command)
	row("path", r.Path)
	row("cwd", r.Cwd)
	if r.Forward != nil {
		row("forward", r.Forward.Kind)
		row("direction", firstNonEmptyStr(r.Forward.Direction, audit.ForwardDirectionLocal))
		row("listen", r.Forward.Listen)
		row("destination", r.Forward.Destination)
		row("peer", r.Forward.Peer)
		if r.Forward.BytesUp != 0 {
			row("bytes up", fmt.Sprint(r.Forward.BytesUp))
		}
		if r.Forward.BytesDown != 0 {
			row("bytes down", fmt.Sprint(r.Forward.BytesDown))
		}
	}
	if r.Sudo {
		// Elevation is the difference between "ran a status check" and "ran it as
		// root", so it belongs in the human-readable view too.
		row("sudo", "yes (as "+firstNonEmptyStr(r.SudoUser, "root")+")")
	}
	row("decision", r.Decision)
	row("reason", r.Reason)
	if r.ExitCode != 0 {
		row("exit code", fmt.Sprint(r.ExitCode))
	}
	if r.DurationMS != 0 {
		row("duration", fmt.Sprintf("%dms", r.DurationMS))
	}
	if r.Bytes != 0 {
		row("bytes", fmt.Sprint(r.Bytes))
	}
	if r.Truncated {
		row("truncated", "true")
	}
	// Old records may predate the audit log's UTF-8 repair. Printing raw bytes
	// would garble the terminal, so show the replacement character instead.
	row("stdout", strings.ToValidUTF8(r.Stdout, "�"))
	row("stderr", strings.ToValidUTF8(r.Stderr, "�"))
	row("prev hash", r.PrevHash)
	row("hash", r.Hash)
	tw.Flush()
	return sb.String()
}

func (a *App) cmdAuditVerify(args []string) int {
	fs := a.newFlagSet("audit verify")
	if code, ok := a.parse(fs, args); !ok {
		return code
	}
	path, err := a.auditPath()
	if err != nil {
		return a.fail(err)
	}
	n, err := audit.Verify(path)
	if err != nil {
		fmt.Fprintf(a.Stderr, "ssha: audit verification FAILED after %d record(s): %v\n", n, err)
		return ExitFail
	}
	result := map[string]any{"ok": true, "records": n, "audit_log": path}
	a.emit(result, func() string {
		return fmt.Sprintf("ok: %d record(s) verified, chain intact (%s)\n", n, path)
	})
	return ExitOK
}

func (a *App) auditPath() (string, error) {
	b, err := a.open()
	if err != nil {
		return "", err
	}
	defer b.Close()
	return b.AuditPath(), nil
}

// ---------------------------------------------------------------------------
// mcp
// ---------------------------------------------------------------------------

func (a *App) cmdMCP(args []string) int {
	fs := a.newFlagSet("mcp")
	httpAddr := fs.String("http", "", "serve streamable HTTP on this address instead of stdio")
	verbose := fs.Bool("verbose", false, "enable debug logging on stderr")
	if code, ok := a.parse(fs, args); !ok {
		return code
	}

	level := slog.LevelError
	if *verbose {
		level = slog.LevelDebug
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(a.Stderr, &slog.HandlerOptions{Level: level})))

	// The MCP transport is agent-facing: never install an interactive prompt and
	// never reveal host identity, whatever flags the operator passed.
	b, err := broker.OpenDefaultWithOptions(a.ConfigPath, broker.Options{})
	if err != nil {
		return a.fail(err)
	}
	defer b.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if *httpAddr != "" {
		err = mcpsrv.RunHTTP(ctx, b, "ssha", a.Version, *httpAddr, b.Config().Server.Tokens)
	} else {
		err = mcpsrv.RunStdio(ctx, b, "ssha", a.Version)
	}
	if err != nil && !errors.Is(err, context.Canceled) {
		return a.fail(err)
	}
	return ExitOK
}

// ---------------------------------------------------------------------------
// ui
// ---------------------------------------------------------------------------

func (a *App) cmdUI(args []string) int {
	fs := a.newFlagSet("ui")
	headless := fs.Bool("headless", false, "serve the editor on a local port instead of opening a window")
	addr := fs.String("addr", "127.0.0.1:8770", "loopback address to listen on in headless mode")
	tokenFile := fs.String("token-file", "", "keep the access token in this file instead of a fresh one per run")
	if code, ok := a.parse(fs, args); !ok {
		return code
	}

	path := a.ConfigPath
	if path == "" {
		if p, err := config.Discover(); err == nil {
			path = p
		} else {
			path = "ssha.yaml"
			if _, err := os.Stat(path); os.IsNotExist(err) {
				if err := os.WriteFile(path, []byte(templateYAML), 0o600); err != nil {
					return a.fail(err)
				}
				fmt.Fprintf(a.Stdout, "created %s from the template\n", path)
			}
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if *headless {
		err := ui.Run(ctx, ui.Options{
			ConfigPath: path,
			Addr:       *addr,
			Version:    a.Version,
			TokenFile:  *tokenFile,
		})
		if err != nil && !errors.Is(err, context.Canceled) {
			return a.fail(err)
		}
		return ExitOK
	}

	srv, err := ui.New(path, a.Version, *tokenFile)
	if err != nil {
		return a.fail(err)
	}
	defer srv.Close()

	if err := desktop.Run(ctx, srv, a.Version); err != nil && !errors.Is(err, context.Canceled) {
		return a.fail(err)
	}
	return ExitOK
}

// ---------------------------------------------------------------------------
// skill
// ---------------------------------------------------------------------------

func (a *App) cmdSkill(args []string) int {
	if a.groupHelp("skill", "Subcommands:\n  skill install [dir]   install the agent skill, refreshing an older copy\n  skill print           print the agent skill to stdout", args) {
		return ExitOK
	}
	if len(args) == 0 {
		return a.usageErr("usage: ssha skill <install|print>")
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "print":
		fmt.Fprint(a.Stdout, skills.Content)
		return ExitOK
	case "install":
		fs := a.newFlagSet("skill install")
		dir := fs.String("dir", defaultSkillDir(), "skills directory")
		if code, ok := a.parse(fs, rest); !ok {
			return code
		}
		path := filepath.Join(*dir, skills.Name, "SKILL.md")
		// The skill ships inside the binary, so install refreshes it: a copy left
		// over from an older ssha silently disagrees with what `ssha skill print`
		// and the editor show. `ssha init` is the opposite case - a hand-written
		// config - and still refuses to overwrite.
		previous, readErr := os.ReadFile(path)
		existed := readErr == nil
		if existed && string(previous) == skills.Content {
			fmt.Fprintf(a.Stdout, "skill %s is up to date at %s\n", skills.Name, path)
			return ExitOK
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return a.fail(err)
		}
		if err := os.WriteFile(path, []byte(skills.Content), 0o644); err != nil {
			return a.fail(err)
		}
		verb := "installed"
		if existed {
			verb = "updated"
		}
		fmt.Fprintf(a.Stdout, "%s skill %s to %s\n", verb, skills.Name, path)
		return ExitOK
	default:
		return a.usageErr(fmt.Sprintf("unknown skill subcommand %q", sub))
	}
}

func defaultSkillDir() string {
	if dir, err := os.UserHomeDir(); err == nil {
		return filepath.Join(dir, ".agents", "skills")
	}
	return ".agents/skills"
}
