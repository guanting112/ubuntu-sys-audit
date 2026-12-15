package fleet

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"ubuntu-sys-audit/internal/model"
)

// printable fails when s could still drive a terminal.
func printable(t *testing.T, s string) {
	t.Helper()
	if !utf8.ValidString(s) {
		t.Fatalf("not valid UTF-8: %q", s)
	}
	for _, r := range s {
		if r == '\n' || r == '\t' {
			continue
		}
		if unicode.IsControl(r) || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) || r == 0x200e || r == 0x200f || r == 0x061c {
			t.Fatalf("%U left in %q", r, s)
		}
	}
}

// FuzzParseReport feeds the loader what a hostile host may put in its report
// file. Whatever it accepts must roll up without a panic and without letting
// a control character through, in text or in JSON, and its own counts must
// not decide the result.
func FuzzParseReport(f *testing.F) {
	good, _ := json.Marshal(scan("web-01",
		finding("accounts.uid0", model.Critical, "UID 0 accounts other than root (1)", "backdoor  shell=/bin/bash"),
		model.Finding{ID: "cve.usn", Category: model.CatCVE, Severity: model.Skipped, Title: "CVE check"}))
	f.Add(good)
	f.Add([]byte(`{"tool":"ubuntu-sys-audit","schema_version":1,"host":{"hostname":"a\u001b[2J"},"findings":[{"id":"x","severity":"high","title":"t\u0007","evidence":["e‮"],"keys":["k\u009b"]}]}`))
	f.Add([]byte(`{"tool":"ubuntu-sys-audit","kind":"fleet"}`))
	f.Add([]byte(`{"tool":"ubuntu-sys-audit","schema_version":2}`))
	f.Add([]byte(`{"tool":"ubuntu-sys-audit","findings":[{"severity":"nope"}]}`))
	f.Add([]byte(`{"tool":"ubuntu-sys-audit","findings":null,"checks":null,"stack":[{"listen":["\u0000"]}],"scanned_at":"0001-01-01T00:00:00Z"}`))
	f.Add([]byte(`[]`))
	f.Fuzz(func(t *testing.T, b []byte) {
		r, err := parseReport(b)
		if err != nil {
			printable(t, err.Error())
			return
		}
		critical := 0
		for _, fd := range r.Findings {
			if fd.Severity == model.Critical {
				critical++
			}
		}
		if r.Summary.Critical != critical {
			t.Fatalf("summary says %d critical, the findings hold %d", r.Summary.Critical, critical)
		}
		src := &source{file: "fuzz.json", label: hostName(r), report: r}
		old := &source{file: "old.json", label: hostName(r), report: &model.Report{Host: r.Host, ScannedAt: r.ScannedAt.Add(-1)}}
		hc := compare(src, []*source{old})
		res := &Result{Hosts: []Host{{label: src.label, Summary: r.Summary}}, Changes: []HostChanges{hc}, compared: true}
		for i := range r.Findings {
			fd := &r.Findings[i]
			res.Findings = append(res.Findings, Group{ID: fd.ID, Category: fd.Category, Severity: fd.Severity, HostCount: 1,
				Entries: []Entry{{label: src.label, Title: fd.Title, Detail: fd.Detail, Evidence: fd.Evidence, Remediation: fd.Remediation}}})
		}
		var out bytes.Buffer
		Text(&out, res, TextOptions{MinSeverity: model.Info, Detail: true})
		printable(t, out.String())
	})
}

// FuzzParseAccept checks that an accept list is either refused or usable: a
// rule that parsed has a known severity and a reason, and judging with it
// does not panic.
func FuzzParseAccept(f *testing.F) {
	f.Add([]byte(`{"accept":[{"id":"integrity.binaries_other","severity":"high","hosts":["web-*"],"evidence":["/usr/bin/caddy"],"reason":"xcaddy","until":"2027-03-31"}]}`))
	f.Add([]byte(`{"accept":[{"id":"*","severity":"skipped","reason":"r"}]}`))
	f.Add([]byte(`{"accept":[{"id":"x","severity":"high","reason":"r","host":["a"]}]}`))
	f.Add([]byte(`{"accept":[null]}`))
	f.Add([]byte(`{}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		rules, err := parseAccept(b, now)
		if err != nil {
			printable(t, err.Error())
			return
		}
		fd := finding("integrity.binaries_other", model.High, "t", "/usr/bin/caddy  (package caddy)", "/usr/sbin/sshd")
		for _, r := range rules {
			if r.severity >= model.OK && r.severity != model.Skipped {
				t.Fatalf("a rule was accepted with severity %v", r.severity)
			}
			if strings.TrimSpace(r.Reason) == "" || strings.TrimSpace(r.ID) == "" {
				t.Fatalf("a rule without a reason or an ID was accepted: %+v", r)
			}
			printable(t, r.Reason)
		}
		v := judge(rules, "web-01", &fd)
		if v.accepted && len(v.rules) == 0 {
			t.Fatal("accepted with no rule to show for it")
		}
	})
}

// FuzzMatchGlob compares the matcher with the regular expression that states
// what a pattern means: * is any run of characters, the rest is literal.
func FuzzMatchGlob(f *testing.F) {
	for _, c := range [][2]string{{"web-*", "web-01"}, {"a*b*c", "aXbYbZc"}, {"*", ""}, {"ab*b", "ab"}, {"a**b", "ab"}, {"[a].+?", "[a].+?"}, {"*\n*", "a\nb"}} {
		f.Add(c[0], c[1])
	}
	f.Fuzz(func(t *testing.T, pattern, s string) {
		parts := strings.Split(pattern, "*")
		for i, p := range parts {
			parts[i] = regexp.QuoteMeta(p)
		}
		re, err := regexp.Compile(`(?s)\A` + strings.Join(parts, `.*`) + `\z`)
		if err != nil {
			t.Skip()
		}
		// The regular expression works on runes and the matcher on bytes,
		// which only differ on text that is not valid UTF-8.
		if !utf8.ValidString(pattern) || !utf8.ValidString(s) {
			t.Skip()
		}
		if got, want := matchGlob(pattern, s), re.MatchString(s); got != want {
			t.Fatalf("matchGlob(%q, %q) = %v, the pattern means %v", pattern, s, got, want)
		}
	})
}
