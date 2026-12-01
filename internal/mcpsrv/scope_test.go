package mcpsrv

import (
	"os"
	"path/filepath"
	"testing"

	"ssha/internal/audit"
	"ssha/internal/broker"
)

func TestScopedAuditQueryLimitsVisibleRecords(t *testing.T) {
	dir := t.TempDir()
	cfg := `
hosts:
  - name: a
    addr: 10.0.0.1
    user: u
    auth: {type: key, key_path: /tmp/key}
    policy: {mode: allow}
  - name: b
    addr: 10.0.0.2
    user: u
    auth: {type: key, key_path: /tmp/key}
    policy: {mode: allow}
`
	cfgPath := filepath.Join(dir, "ssha.yaml")
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	auditPath := filepath.Join(dir, "audit.jsonl")
	b, err := broker.OpenWithOptions(cfgPath, broker.Options{AuditPath: auditPath})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })

	logger, err := audit.Open(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"a", "b"} {
		r := &audit.Record{Type: audit.TypeExec, Host: host, Decision: audit.DecisionAllowed}
		if err := logger.Append(r); err != nil {
			t.Fatal(err)
		}
	}
	if err := logger.Close(); err != nil {
		t.Fatal(err)
	}

	s := &scoped{base: b, token: "tok", hosts: []string{"a"}}

	// The newest record belongs to b. Limit 1 must still return a's record,
	// not apply the limit before the scope filter.
	got, err := s.AuditQuery(audit.Filter{}, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Host != "a" {
		t.Fatalf("limit 1 returned %+v, want only host a", got)
	}

	all, err := s.AuditQuery(audit.Filter{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 1 || all[0].Host != "a" {
		t.Fatalf("unlimited query returned %+v, want only host a", all)
	}

	other, err := s.AuditQuery(audit.Filter{Host: "b"}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(other) != 0 {
		t.Fatalf("host b is out of scope, got %+v", other)
	}
}
