package fleet

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode"

	"ubuntu-sys-audit/internal/model"
)

var now = time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)

// scan builds a report the way a host would have written it an hour ago.
func scan(host string, findings ...model.Finding) *model.Report {
	r := &model.Report{
		Tool: model.ToolName, Version: "v0.1.19", SchemaVersion: model.SchemaVersion,
		ScannedAt: now.Add(-time.Hour),
		Host:      model.Host{Hostname: host, OSVersion: "24.04", Codename: "noble", IsRoot: true},
		Findings:  findings,
		Checks:    []model.CheckResult{{ID: "ssh.keys"}, {ID: "network.listeners"}, {ID: "cve.usn"}, {ID: "filesystem.walk"}},
	}
	r.Finalize()
	return r
}

func finding(id string, sev model.Severity, title string, evidence ...string) model.Finding {
	f := model.Finding{ID: id, Severity: sev, Title: title, Evidence: evidence, Category: model.Category(strings.SplitN(id, ".", 2)[0])}
	if sev < model.OK {
		f.Keys = model.SortedSet(evidence)
	}
	return f
}

func write(t *testing.T, dir, name string, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return writeRaw(t, dir, name, b)
}

func writeRaw(t *testing.T, dir, name string, b []byte) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func run(t *testing.T, opts Options) *Result {
	t.Helper()
	opts.Now = now
	if opts.MaxAgeDays == 0 {
		opts.MaxAgeDays = 7
	}
	res, err := Run(opts)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func text(res *Result, o TextOptions) string {
	var b bytes.Buffer
	Text(&b, res, o)
	return b.String()
}

func groupOf(res *Result, id string) *Group {
	for i := range res.Findings {
		if res.Findings[i].ID == id {
			return &res.Findings[i]
		}
	}
	return nil
}

func hasNote(res *Result, part string) bool {
	for _, n := range res.Notes {
		if strings.Contains(n, part) {
			return true
		}
	}
	return false
}

func TestRollUpGroupsHostsByFinding(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "a.json", scan("web-01",
		finding("ssh.root_login", model.High, "Root can log in over SSH with a password"),
		finding("system.sysctl", model.Info, "Weak kernel security parameters (1)", "kernel.kptr_restrict = 0")))
	write(t, dir, "b.json", scan("web-02",
		finding("ssh.root_login", model.High, "Root can log in over SSH with a password"),
		finding("accounts.uid0", model.Critical, "UID 0 accounts other than root (1)", "backdoor  shell=/bin/bash")))
	write(t, dir, "c.json", scan("db-01", finding("ssh.keys", model.OK, "No authorized keys")))

	res := run(t, Options{Paths: []string{dir}})
	if res.Summary.Hosts != 3 || res.Summary.Critical != 1 || res.Summary.High != 2 || res.Summary.Info != 1 {
		t.Errorf("summary = %+v", res.Summary)
	}
	if got := res.ExitCode(); got != 2 {
		t.Errorf("exit %d, want 2 for a critical finding", got)
	}
	if res.Hosts[0].Hostname != "web-02" {
		t.Errorf("the host with the critical finding should lead, got %s", res.Hosts[0].Hostname)
	}
	if res.Findings[0].ID != "accounts.uid0" {
		t.Errorf("findings should start with the most severe, got %s", res.Findings[0].ID)
	}
	g := groupOf(res, "ssh.root_login")
	if g == nil || g.HostCount != 2 {
		t.Fatalf("ssh.root_login should list both hosts: %+v", g)
	}
	out := text(res, TextOptions{MinSeverity: model.Medium})
	if !strings.Contains(out, "Root can log in over SSH with a password: web-01, web-02") {
		t.Errorf("hosts sharing a finding should share a line:\n%s", out)
	}
	if strings.Contains(out, "system.sysctl") {
		t.Errorf("info findings should be hidden at the default level:\n%s", out)
	}
	if !strings.Contains(out, "1 finding below medium not listed") {
		t.Errorf("hidden findings should be counted:\n%s", out)
	}
}

func TestCleanSetExitsZero(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "a.json", scan("web-01", finding("ssh.keys", model.OK, "No authorized keys")))
	res := run(t, Options{Paths: []string{dir}})
	if got := res.ExitCode(); got != 0 {
		t.Errorf("exit %d, want 0", got)
	}
	if out := text(res, TextOptions{MinSeverity: model.Medium}); !strings.Contains(out, "No findings.") {
		t.Errorf("a clean set should say so:\n%s", out)
	}
}

// A compromised host writes its own report, so the roll-up must not trust the
// report's counts or print its text as it stands.
func TestReportIsNotTrusted(t *testing.T) {
	dir := t.TempDir()
	raw := `{"tool":"ubuntu-sys-audit","version":"v0.1.19\u001b[2J","schema_version":1,"scanned_at":"2026-12-15T08:00:00Z",
	 "host":{"hostname":"web\u001b]0;pwn\u0007-01","os_version":"24.04\u001b[31m","is_root":true},
	 "summary":{"critical":0,"high":0,"medium":0,"info":0,"ok":99,"skipped":0},"incomplete":false,
	 "findings":[{"id":"accounts.uid0\u001b[0m","category":"accounts","severity":"critical","title":"UID 0\u001b[2J\nsecond line",
	   "evidence":["evil\u001b[31m  password=hunter2"],"keys":["k\u202e"],"cves":["CVE-2026-0001\u0007"]}],
	 "checks":[]}`
	writeRaw(t, dir, "evil.json", []byte(raw))
	res := run(t, Options{Paths: []string{dir}})
	if res.Summary.Critical != 1 || res.ExitCode() != 2 {
		t.Errorf("the report's own summary must not hide its critical finding: %+v exit %d", res.Summary, res.ExitCode())
	}
	var js bytes.Buffer
	if err := JSON(&js, res); err != nil {
		t.Fatal(err)
	}
	var decoded any
	if err := json.Unmarshal(js.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	for _, out := range []string{text(res, TextOptions{MinSeverity: model.Info, Detail: true}), stringsIn(decoded)} {
		for _, r := range out {
			if r != '\n' && (unicode.IsControl(r) || r == 0x202e) {
				t.Fatalf("%U from the report reached the output:\n%q", r, out)
			}
		}
		if strings.Contains(out, "hunter2") {
			t.Errorf("a secret in a report should be masked again:\n%s", out)
		}
	}
}

// stringsIn joins every string value of decoded JSON, so escapes the encoder
// adds do not hide what a reader of the JSON would get.
func stringsIn(v any) string {
	switch x := v.(type) {
	case string:
		return x + "\n"
	case []any:
		var b strings.Builder
		for _, e := range x {
			b.WriteString(stringsIn(e))
		}
		return b.String()
	case map[string]any:
		var b strings.Builder
		for _, e := range x {
			b.WriteString(stringsIn(e))
		}
		return b.String()
	}
	return ""
}

func TestUnreadableReportsAreListedAndMakeTheResultIncomplete(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "good.json", scan("web-01", finding("ssh.keys", model.OK, "No authorized keys")))
	writeRaw(t, dir, "garbage.json", []byte("{not json"))
	writeRaw(t, dir, "other.json", []byte(`{"tool":"something-else","findings":[]}`))
	writeRaw(t, dir, "future.json", []byte(`{"tool":"ubuntu-sys-audit","schema_version":99,"findings":[]}`))
	writeRaw(t, dir, "level.json", []byte(`{"tool":"ubuntu-sys-audit","schema_version":1,"findings":[{"id":"x","severity":"catastrophic"}]}`))
	writeRaw(t, dir, "notes.txt", []byte("not a report, and not picked up from a directory"))

	res := run(t, Options{Paths: []string{dir, filepath.Join(dir, "missing.json")}})
	if res.Summary.Hosts != 1 {
		t.Errorf("hosts = %d, want the one good report", res.Summary.Hosts)
	}
	why := map[string]string{}
	for _, u := range res.Unreadable {
		why[filepath.Base(u.File)] = u.Error
	}
	for name, part := range map[string]string{
		"garbage.json": "not a report",
		"other.json":   "not an ubuntu-sys-audit report",
		"future.json":  "use a newer ubuntu-sys-audit",
		"level.json":   "unknown severity",
		"missing.json": "no such file",
	} {
		if !strings.Contains(why[name], part) {
			t.Errorf("%s: got %q, want it to mention %q", name, why[name], part)
		}
	}
	if _, listed := why["notes.txt"]; listed {
		t.Error("a directory stands for its .json files only")
	}
	if got := res.ExitCode(); got != 3 {
		t.Errorf("exit %d, want 3: a host whose report was not read is not a clean host", got)
	}

	// Its own output fed back in is a mistake worth naming.
	var js bytes.Buffer
	if err := JSON(&js, res); err != nil {
		t.Fatal(err)
	}
	again := writeRaw(t, t.TempDir(), "rollup.json", js.Bytes())
	res = run(t, Options{Paths: []string{again}})
	if len(res.Unreadable) != 1 || !strings.Contains(res.Unreadable[0].Error, "output of the fleet subcommand") {
		t.Errorf("a roll-up is not a host report: %+v", res.Unreadable)
	}
	if got := res.ExitCode(); got != 3 {
		t.Errorf("exit %d, want 3 when nothing could be read", got)
	}
}

// A report names its own host. Two reports claiming one name must both stay
// visible, or a host could replace another's row by borrowing its name.
func TestSameHostNameIsNotMerged(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "one.json", scan("web-01", finding("ssh.root_login", model.High, "Root can log in over SSH with a password")))
	write(t, dir, "two.json", scan("web-01", finding("ssh.keys", model.OK, "No authorized keys")))
	res := run(t, Options{Paths: []string{dir}})
	if len(res.Hosts) != 2 {
		t.Fatalf("hosts = %d, want both reports listed", len(res.Hosts))
	}
	out := text(res, TextOptions{MinSeverity: model.Medium})
	for _, want := range []string{"web-01 (one.json)", "web-01 (two.json)", "2 reports name the host web-01"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
}

func TestNotesPointOutStaleAndMixedReports(t *testing.T) {
	dir := t.TempDir()
	old := scan("web-01")
	old.ScannedAt = now.Add(-12 * 24 * time.Hour)
	write(t, dir, "a.json", old)
	other := scan("web-02")
	other.Version = "v0.1.18"
	other.SchemaVersion = 0
	other.Host.IsRoot = false
	write(t, dir, "b.json", other)
	res := run(t, Options{Paths: []string{dir}})
	for _, want := range []string{
		"web-01: scanned 12 days ago",
		"web-02: scanned without root",
		"web-02: written by v0.1.18, before reports carried CVE IDs and keys",
		"reports come from different versions",
	} {
		if !hasNote(res, want) {
			t.Errorf("missing note %q in %q", want, res.Notes)
		}
	}
}

func TestIncompleteHostGivesExitThree(t *testing.T) {
	dir := t.TempDir()
	skipped := model.Finding{ID: "cve.usn", Category: model.CatCVE, Severity: model.Skipped, Title: "CVE check", Detail: "Cannot get OVAL data"}
	write(t, dir, "a.json", scan("web-01", skipped, finding("system.userns", model.Medium, "User namespaces", "user.max_user_namespaces = 1")))
	res := run(t, Options{Paths: []string{dir}})
	if got := res.ExitCode(); got != 3 {
		t.Errorf("exit %d, want 3: incomplete outranks medium", got)
	}
	out := text(res, TextOptions{MinSeverity: model.Critical})
	if !strings.Contains(out, "[Not checked] cve.usn") {
		t.Errorf("unchecked items are listed at every level:\n%s", out)
	}

	// A check the operator turned off is not a failed check.
	requested := skipped
	requested.Requested = true
	dir = t.TempDir()
	write(t, dir, "a.json", scan("web-01", requested))
	if got := run(t, Options{Paths: []string{dir}}).ExitCode(); got != 0 {
		t.Errorf("exit %d, want 0 for a check skipped on request", got)
	}
}

func TestCVEQuestionNamesAffectedAndUnansweredHosts(t *testing.T) {
	dir := t.TempDir()
	tar := finding("cve.pkg.tar", model.Medium, "tar: 1 security notice missing, 2 CVEs", "USN-9755-1")
	tar.CVEs = []string{"CVE-2026-18477", "CVE-2026-18508"}
	tar.Keys = nil
	write(t, dir, "affected.json", scan("web-01", tar, finding("ssh.root_login", model.High, "Root can log in over SSH with a password")))
	write(t, dir, "patched.json", scan("web-02", finding("cve.usn", model.OK, "Checked 3000 USNs, no fixes missing")))
	old := scan("web-03", tar)
	old.SchemaVersion = 0
	old.Version = "v0.1.18"
	old.Findings[0].CVEs = nil
	write(t, dir, "old.json", old)
	write(t, dir, "failed.json", scan("web-04", model.Finding{ID: "cve.usn", Category: model.CatCVE, Severity: model.Skipped, Title: "CVE check"}))

	res := run(t, Options{Paths: []string{dir}, CVEs: []string{"CVE-2026-18477"}})
	g := groupOf(res, "cve.pkg.tar")
	if g == nil || g.HostCount != 1 || g.Entries[0].Hostname != "web-01" {
		t.Fatalf("only web-01 is known to lack the fix: %+v", g)
	}
	if groupOf(res, "ssh.root_login") != nil {
		t.Error("findings without the CVE must be left out")
	}
	if res.Summary.High != 0 || res.Summary.Medium != 1 {
		t.Errorf("counts follow the filter: %+v", res.Summary)
	}
	for _, want := range []string{"web-03: its report records no CVE IDs", "web-04: its CVE check did not finish", "may still be affected by a CVE that has no fix yet"} {
		if !hasNote(res, want) {
			t.Errorf("missing note %q in %q", want, res.Notes)
		}
	}
	if got := res.ExitCode(); got != 3 {
		t.Errorf("exit %d, want 3: two hosts could not answer", got)
	}

	if _, err := Run(Options{Paths: []string{dir}, CVEs: []string{"CVE-2026-18477"}, Baseline: []string{dir}, Now: now}); err == nil {
		t.Error("--cve with --baseline should be refused")
	}
}

func TestCVEQuestionOverLookupReports(t *testing.T) {
	lookup := func(host string, findings ...model.Finding) *model.Report {
		r := scan(host, findings...)
		r.Checks = []model.CheckResult{{ID: "cve.lookup"}}
		return r
	}
	answer := func(id string, sev model.Severity, title string) model.Finding {
		f := model.Finding{ID: "cve.lookup." + id, Category: model.CatCVE, Severity: sev, Title: id + title, CVEs: []string{id}}
		return f
	}
	dir := t.TempDir()
	write(t, dir, "a.json", lookup("web-01", answer("CVE-2026-98432", model.High, ": affected, no fix released yet")))
	write(t, dir, "b.json", lookup("web-02", answer("CVE-2026-98432", model.OK, ": not affected, no affected package is installed")))
	write(t, dir, "c.json", lookup("web-03", answer("CVE-2024-6387", model.OK, ": fixed in the installed versions")))

	res := run(t, Options{Paths: []string{dir}, CVEs: []string{"CVE-2026-98432"}})
	g := groupOf(res, "cve.lookup.CVE-2026-98432")
	if g == nil || g.HostCount != 1 || g.Entries[0].Hostname != "web-01" {
		t.Fatalf("web-01 is affected, web-02 answered not affected: %+v", res.Findings)
	}
	if !hasNote(res, "web-03: its report is a --cve lookup that did not ask about CVE-2026-98432") {
		t.Errorf("a lookup of another CVE does not answer this one: %q", res.Notes)
	}
	if hasNote(res, "web-02") {
		t.Errorf("web-02 answered, so nothing should be noted about it: %q", res.Notes)
	}
	if hasNote(res, "no fix yet") {
		t.Errorf("lookups cover unfixed CVEs, so the caveat about scans does not apply: %q", res.Notes)
	}
	if got := res.ExitCode(); got != 2 {
		t.Errorf("exit %d, want 2 for a host affected at high", got)
	}

	// One lookup often asks about several CVEs. An answer that could not be
	// given for one of them says nothing about the others.
	dir = t.TempDir()
	write(t, dir, "a.json", lookup("web-01",
		answer("CVE-2024-6387", model.OK, ": fixed in the installed versions"),
		answer("CVE-2026-98432", model.Skipped, ": kernel not checked")))
	if res := run(t, Options{Paths: []string{dir}, CVEs: []string{"CVE-2024-6387"}}); res.ExitCode() != 0 || len(res.Notes) != 0 {
		t.Errorf("the openssh CVE was answered: exit %d, notes %q", res.ExitCode(), res.Notes)
	}
	res = run(t, Options{Paths: []string{dir}, CVEs: []string{"CVE-2026-98432"}})
	if res.ExitCode() != 3 || !hasNote(res, "web-01: its CVE check did not finish (cve.lookup.CVE-2026-98432)") {
		t.Errorf("the kernel CVE was not answered: exit %d, notes %q", res.ExitCode(), res.Notes)
	}
}

// A host whose kernel can never be checked would make every CVE question
// incomplete. Accepting that gap once settles it.
func TestAcceptedGapDoesNotLeaveACVEQuestionOpen(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "a.json", scan("web-01", model.Finding{ID: "cve.kernel", Category: model.CatCVE, Severity: model.Skipped, Title: "Kernel CVEs for 6.8.0-custom"}))
	if res := run(t, Options{Paths: []string{dir}, CVEs: []string{"CVE-2026-18477"}}); res.ExitCode() != 3 {
		t.Fatalf("exit %d, want 3 while the kernel gap stands", res.ExitCode())
	}
	rules := writeRaw(t, t.TempDir(), "accept.json", []byte(`{"accept":[{"id":"cve.kernel","severity":"skipped","reason":"vendor kernel"}]}`))
	res := run(t, Options{Paths: []string{dir}, CVEs: []string{"CVE-2026-18477"}, AcceptFile: rules})
	if res.ExitCode() != 0 || hasNote(res, "did not finish") {
		t.Errorf("exit %d, notes %q: the accepted gap should not count", res.ExitCode(), res.Notes)
	}
}

func TestIDFilter(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "a.json", scan("web-01",
		finding("stack.eol", model.High, "PostgreSQL 11 is past end of life", "PostgreSQL 11.22"),
		finding("stack.eol", model.Medium, "Node.js 14 is past end of life", "Node.js 14.21"),
		finding("ssh.root_login", model.High, "Root can log in over SSH with a password")))
	res := run(t, Options{Paths: []string{dir}, ID: "stack.*"})
	if len(res.Findings) != 2 || res.Summary.High != 1 || res.Summary.Medium != 1 {
		t.Errorf("only stack findings should remain: %+v %+v", res.Summary, res.Findings)
	}
}

func TestNoReports(t *testing.T) {
	if _, err := Run(Options{Now: now}); err == nil {
		t.Error("running without reports is a usage error")
	}
}
