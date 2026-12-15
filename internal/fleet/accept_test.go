package fleet

import (
	"strings"
	"testing"

	"ubuntu-sys-audit/internal/model"
)

const caddyLine = "/usr/bin/caddy  (package caddy)  now holds Caddy 2.11.7 built with go1.26.4"

func acceptFile(t *testing.T, body string) string {
	t.Helper()
	return writeRaw(t, t.TempDir(), "accept.json", []byte(body))
}

func TestAcceptedFindingStopsCounting(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "a.json", scan("web-03", finding("integrity.binaries_other", model.High, "System files do not match package hashes (1)", caddyLine)))
	rules := acceptFile(t, `{"accept":[{"id":"integrity.binaries_other","severity":"high","hosts":["web-*"],
		"evidence":["/usr/bin/caddy (package caddy)"],"reason":"xcaddy build, tracked in OPS-12","until":"2027-03-31"}]}`)

	res := run(t, Options{Paths: []string{dir}, AcceptFile: rules})
	if res.Summary.High != 0 || res.Summary.Accepted != 1 || len(res.Findings) != 0 {
		t.Fatalf("the finding should be accepted: %+v", res.Summary)
	}
	if got := res.ExitCode(); got != 0 {
		t.Errorf("exit %d, want 0 once the only finding is accepted", got)
	}
	out := text(res, TextOptions{MinSeverity: model.Medium})
	for _, want := range []string{"Accepted, not counted above", "[High] integrity.binaries_other on web-03: xcaddy build, tracked in OPS-12 (until 2027-03-31)"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
}

// The point of accepting by evidence line: a second replaced binary must not
// ride on the acceptance of the first.
func TestNewEvidenceLineBringsAnAcceptedFindingBack(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "a.json", scan("web-03", finding("integrity.binaries_other", model.High, "System files do not match package hashes (2)",
		caddyLine, "/usr/sbin/sshd  (package openssh-server)")))
	rules := acceptFile(t, `{"accept":[{"id":"integrity.binaries_other","severity":"high","evidence":["/usr/bin/caddy"],"reason":"xcaddy build"}]}`)

	res := run(t, Options{Paths: []string{dir}, AcceptFile: rules})
	if res.Summary.High != 1 || res.Summary.Accepted != 0 {
		t.Fatalf("the finding must stay listed: %+v", res.Summary)
	}
	g := groupOf(res, "integrity.binaries_other")
	if g == nil || len(g.Entries[0].Uncovered) != 1 || !strings.Contains(g.Entries[0].Uncovered[0], "/usr/sbin/sshd") {
		t.Fatalf("the uncovered line should be named: %+v", g)
	}
	if !hasNote(res, "1 of its 2 evidence lines are not covered by the accept list, the first being: /usr/sbin/sshd") {
		t.Errorf("notes = %q", res.Notes)
	}
	if got := res.ExitCode(); got != 2 {
		t.Errorf("exit %d, want 2", got)
	}
}

func TestAcceptRuleIsNarrow(t *testing.T) {
	high := finding("stack.eol", model.High, "PostgreSQL 11 is past end of life", "PostgreSQL 11.22  listens on 0.0.0.0:5432")
	cases := []struct {
		name     string
		rule     string
		host     string
		finding  model.Finding
		accepted bool
	}{
		{"matches", `{"id":"stack.eol","severity":"high","evidence":["PostgreSQL 11"],"reason":"r"}`, "db-01", high, true},
		{"another severity", `{"id":"stack.eol","severity":"medium","evidence":["PostgreSQL 11"],"reason":"r"}`, "db-01", high, false},
		{"a worse severity than the finding has", `{"id":"stack.eol","severity":"critical","evidence":["PostgreSQL 11"],"reason":"r"}`, "db-01", high, false},
		{"another host", `{"id":"stack.eol","severity":"high","hosts":["web-*"],"evidence":["PostgreSQL 11"],"reason":"r"}`, "db-01", high, false},
		{"host pattern", `{"id":"stack.eol","severity":"high","hosts":["web-*","db-0?","db-*"],"evidence":["PostgreSQL 11"],"reason":"r"}`, "db-01", high, true},
		{"other evidence", `{"id":"stack.eol","severity":"high","evidence":["PostgreSQL 12"],"reason":"r"}`, "db-01", high, false},
		{"evidence with a gap", `{"id":"stack.eol","severity":"high","evidence":["PostgreSQL 11*0.0.0.0:5432"],"reason":"r"}`, "db-01", high, true},
		{"any evidence, said outright", `{"id":"stack.eol","severity":"high","evidence":["*"],"reason":"r"}`, "db-01", high, true},
		{"no evidence named for a finding that lists some", `{"id":"stack.eol","severity":"high","reason":"r"}`, "db-01", high, false},
		{"ID pattern", `{"id":"stack.*","severity":"high","evidence":["*"],"reason":"r"}`, "db-01", high, true},
		{"ID is not a prefix match", `{"id":"stack","severity":"high","evidence":["*"],"reason":"r"}`, "db-01", high, false},
		{"expired", `{"id":"stack.eol","severity":"high","evidence":["*"],"reason":"r","until":"2026-12-14"}`, "db-01", high, false},
		{"last day", `{"id":"stack.eol","severity":"high","evidence":["*"],"reason":"r","until":"2026-12-15"}`, "db-01", high, true},
		{"finding without evidence", `{"id":"ssh.password_auth","severity":"medium","reason":"r"}`, "db-01",
			finding("ssh.password_auth", model.Medium, "SSH allows password login"), true},
		{"evidence named for a finding that has none", `{"id":"ssh.password_auth","severity":"medium","evidence":["x"],"reason":"r"}`, "db-01",
			finding("ssh.password_auth", model.Medium, "SSH allows password login"), false},
	}
	for _, c := range cases {
		rules, err := parseAccept([]byte(`{"accept":[`+c.rule+`]}`), now)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got := judge(rules, c.host, &c.finding).accepted; got != c.accepted {
			t.Errorf("%s: accepted = %v, want %v", c.name, got, c.accepted)
		}
	}
}

func TestSeveralRulesCanCoverOneFinding(t *testing.T) {
	f := finding("network.listener_unmanaged", model.Medium, "Non-loopback ports held by programs outside package management",
		"tcp  0.0.0.0:6390   pid=517 uid=0 redis-server exe=/opt/redis/bin/redis-server",
		"tcp6 [::]:8088      pid=459 uid=0 caddy exe=/opt/caddy/caddy")
	rules, err := parseAccept([]byte(`{"accept":[
		{"id":"network.listener_unmanaged","severity":"medium","evidence":["exe=/opt/redis/bin/redis-server"],"reason":"our redis build"},
		{"id":"network.listener_unmanaged","severity":"medium","evidence":["tcp6 [::]:8088 * exe=/opt/caddy/caddy"],"reason":"caddy from xcaddy"}]}`), now)
	if err != nil {
		t.Fatal(err)
	}
	v := judge(rules, "web-01", &f)
	if !v.accepted || len(v.rules) != 2 {
		t.Fatalf("both rules together cover the finding: %+v", v)
	}
	if got := reasons(v.rules); got != "our redis build; caddy from xcaddy" {
		t.Errorf("reasons = %q", got)
	}
}

func TestAcceptingAnUncheckedItemClearsIncomplete(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "a.json", scan("web-01", model.Finding{ID: "cve.kernel", Category: model.CatCVE, Severity: model.Skipped, Title: "Kernel CVEs for 6.8.0-custom"}))
	if got := run(t, Options{Paths: []string{dir}}).ExitCode(); got != 3 {
		t.Fatalf("exit %d, want 3 before the rule", got)
	}
	rules := acceptFile(t, `{"accept":[{"id":"cve.kernel","severity":"skipped","hosts":["web-01"],"reason":"custom kernel, patched by the vendor"}]}`)
	res := run(t, Options{Paths: []string{dir}, AcceptFile: rules})
	if got := res.ExitCode(); got != 0 || res.Hosts[0].Incomplete {
		t.Errorf("exit %d incomplete=%v, want 0 once the gap is accepted", got, res.Hosts[0].Incomplete)
	}
}

func TestExpiredAndUnusedRulesAreNoted(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "a.json", scan("web-01", finding("ssh.password_auth", model.Medium, "SSH allows password login")))
	rules := acceptFile(t, `{"accept":[
		{"id":"ssh.password_auth","severity":"medium","reason":"bastion only","until":"2026-12-01"},
		{"id":"network.mptcp","severity":"medium","reason":"needed by the load balancer"}]}`)
	res := run(t, Options{Paths: []string{dir}, AcceptFile: rules})
	if res.Summary.Medium != 1 {
		t.Errorf("an expired rule accepts nothing: %+v", res.Summary)
	}
	for _, want := range []string{"accept rule 1 (ssh.password_auth) expired on 2026-12-01", "accept rules that matched nothing in these reports: 2 (network.mptcp)"} {
		if !hasNote(res, want) {
			t.Errorf("missing note %q in %q", want, res.Notes)
		}
	}
	// Under a filter, rules for other findings have nothing to match.
	res = run(t, Options{Paths: []string{dir}, AcceptFile: rules, ID: "ssh.*"})
	if hasNote(res, "matched nothing") {
		t.Errorf("unused rules should not be noted under a filter: %q", res.Notes)
	}
}

// A mistake in the list must stop the run. Skipping what is not understood
// could widen a rule: an ignored "host" key would make it apply everywhere.
func TestAcceptListMistakesAreErrors(t *testing.T) {
	cases := map[string]string{
		`{"accept":[{"id":"x","severity":"high","reason":"r","host":["web-01"]}]}`:    "unknown field",
		`{"accept":[{"id":"x","severity":"high"}]}`:                                   `needs a "reason"`,
		`{"accept":[{"id":"x","reason":"r"}]}`:                                        `needs a "severity"`,
		`{"accept":[{"severity":"high","reason":"r"}]}`:                               `needs an "id"`,
		`{"accept":[{"id":"x","severity":"ok","reason":"r"}]}`:                        "use critical, high, medium, info or skipped",
		`{"accept":[{"id":"x","severity":"urgent","reason":"r"}]}`:                    "use critical, high, medium, info or skipped",
		`{"accept":[{"id":"x","severity":"high","reason":"r","until":"next month"}]}`: "not a date like 2027-03-31",
		`{"accept":[{"id":"x","severity":"high","reason":"r","evidence":[""]}]}`:      "empty pattern",
		`{"accept":[{"id":"x","severity":"high","reason":"r","hosts":[""]}]}`:         "empty pattern",
		`{"accept":[null]}`:      "is null",
		`{"rules":[]}`:           "unknown field",
		`{}`:                     `no "accept" list`,
		`{"accept":[]} trailing`: "text after the end",
		`[{"id":"x","severity":"high","reason":"r"}]`:                                    "cannot unmarshal",
		`{"accept":[{"id":"x","severity":"high","reason":"r","evidence":"/usr/bin/x"}]}`: "cannot unmarshal",
	}
	for body, want := range cases {
		_, err := parseAccept([]byte(body), now)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s\n  got %v, want an error mentioning %q", body, err, want)
		}
	}
	if _, err := Run(Options{Paths: []string{t.TempDir()}, AcceptFile: "/nonexistent/accept.json", Now: now}); err == nil {
		t.Error("a missing accept list must stop the run, not be skipped")
	}
}

func TestMatchGlob(t *testing.T) {
	cases := []struct {
		pattern, s string
		want       bool
	}{
		{"web-01", "web-01", true},
		{"web-01", "web-011", false},
		{"web-*", "web-01", true},
		{"web-*", "db-01", false},
		{"*", "", true},
		{"*", "anything", true},
		{"cve.pkg.*", "cve.pkg.", true},
		{"*.example.com", "a.example.com", true},
		{"*.example.com", "example.com", false},
		{"a*b*c", "aXbYbZc", true},
		{"a*bc", "abcbc", true},
		{"ab*b", "ab", false},
		{"ab*b", "abb", true},
		{"a**b", "ab", true},
		{"a?b", "a?b", true},
		{"a?b", "axb", false},
		{"[a]", "a", false},
		{"", "", true},
		{"", "x", false},
	}
	for _, c := range cases {
		if got := matchGlob(c.pattern, c.s); got != c.want {
			t.Errorf("matchGlob(%q, %q) = %v, want %v", c.pattern, c.s, got, c.want)
		}
	}
}
