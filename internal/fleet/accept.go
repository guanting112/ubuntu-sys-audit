package fleet

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"ubuntu-sys-audit/internal/model"
)

// An accept list names findings the operator has looked at and decided to live
// with, so they stop counting toward the exit code and leave the list of
// things to act on. It is applied here, on the operator's machine. A host
// never reads it, so someone who takes over a host cannot add to it, and the
// host's own report stays complete.
//
// A rule is deliberately narrow. It accepts a finding at one severity, so a
// finding that gets worse comes back. And it accepts evidence line by line:
// when a finding that lists things gains a line no rule covers, the whole
// finding comes back with that line pointed out.

// Rule is one entry of an accept list.
type Rule struct {
	// ID is the finding ID. A * stands for any run of characters.
	ID string `json:"id"`
	// Severity is the level the finding has now. The rule does not match the
	// same finding at another level.
	Severity string `json:"severity"`
	// Hosts lists host name patterns. Empty means every host.
	Hosts []string `json:"hosts,omitempty"`
	// Evidence lists text an evidence line must contain to be covered. A
	// finding is accepted when rules cover all its lines. A rule without
	// Evidence accepts only a finding that has no evidence lines.
	Evidence []string `json:"evidence,omitempty"`
	// Reason says why this is acceptable. Required.
	Reason string `json:"reason"`
	// Until is the last day the rule applies, as YYYY-MM-DD. Empty means it
	// does not expire.
	Until string `json:"until,omitempty"`

	severity model.Severity
	until    time.Time
	expired  bool
	used     bool
}

const maxAcceptBytes = 4 << 20

func loadAccept(path string, now time.Time) ([]*Rule, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxAcceptBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxAcceptBytes {
		return nil, fmt.Errorf("%s is larger than %d MB", path, maxAcceptBytes>>20)
	}
	rules, err := parseAccept(b, now)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return rules, nil
}

// parseAccept reads an accept list. Anything it does not understand is an
// error instead of being skipped: a misspelled "hosts" that was ignored would
// turn a rule for one host into a rule for all of them.
func parseAccept(b []byte, now time.Time) ([]*Rule, error) {
	var doc struct {
		Accept []*Rule `json:"accept"`
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return nil, errors.New(model.CleanLine(err.Error()))
	}
	if dec.More() {
		return nil, errors.New("text after the end of the list")
	}
	if doc.Accept == nil {
		return nil, errors.New(`no "accept" list`)
	}
	// In the time zone of now, which is the operator's own outside tests.
	today := now.Format("2006-01-02")
	for i, r := range doc.Accept {
		fail := func(format string, args ...any) error {
			return fmt.Errorf("rule %d: %s", i+1, model.CleanLine(fmt.Sprintf(format, args...)))
		}
		if r == nil {
			return nil, fail("is null")
		}
		if strings.TrimSpace(r.ID) == "" {
			return nil, fail(`needs an "id", the finding ID it accepts`)
		}
		sev, ok := model.ParseSeverity(r.Severity)
		switch {
		case r.Severity == "":
			return nil, fail(`(%s) needs a "severity", the level the finding has now`, r.ID)
		case !ok || sev == model.OK:
			return nil, fail("(%s) has severity %q: use critical, high, medium, info or skipped", r.ID, r.Severity)
		}
		r.severity = sev
		if strings.TrimSpace(r.Reason) == "" {
			return nil, fail(`(%s) needs a "reason"`, r.ID)
		}
		for _, list := range [][]string{r.Hosts, r.Evidence} {
			for _, p := range list {
				if p == "" {
					return nil, fail("(%s) has an empty pattern, which would match everything by accident: write \"*\" to mean that", r.ID)
				}
			}
		}
		if r.Until != "" {
			until, err := time.Parse("2006-01-02", r.Until)
			if err != nil {
				return nil, fail(`(%s) has "until": %q, which is not a date like 2027-03-31`, r.ID, r.Until)
			}
			r.until = until
			// The rule holds through its last day. Parsing above made the
			// date canonical, so the text compares as the dates do.
			r.expired = today > r.Until
		}
		r.Reason = model.CleanLine(r.Reason)
	}
	return doc.Accept, nil
}

// matchGlob reports whether s matches pattern as a whole, where * stands for
// any run of characters and everything else for itself.
func matchGlob(pattern, s string) bool {
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return pattern == s
	}
	if !strings.HasPrefix(s, parts[0]) {
		return false
	}
	s = s[len(parts[0]):]
	for _, part := range parts[1 : len(parts)-1] {
		i := strings.Index(s, part)
		if i < 0 {
			return false
		}
		s = s[i+len(part):]
	}
	return strings.HasSuffix(s, parts[len(parts)-1])
}

// squash makes text comparable however its columns are padded.
func squash(s string) string { return strings.Join(strings.Fields(s), " ") }

// covers reports whether the rule's evidence patterns cover a line: the line
// contains one of them, compared without regard to runs of spaces.
func (r *Rule) covers(line string) bool {
	line = squash(line)
	for _, p := range r.Evidence {
		if matchGlob("*"+squash(p)+"*", line) {
			return true
		}
	}
	return false
}

// applies reports whether the rule is about this finding on this host at all,
// before evidence is looked at.
func (r *Rule) applies(host string, f *model.Finding) bool {
	if r.expired || r.severity != f.Severity || !matchGlob(r.ID, f.ID) {
		return false
	}
	if len(r.Hosts) == 0 {
		return true
	}
	for _, h := range r.Hosts {
		if matchGlob(h, host) {
			return true
		}
	}
	return false
}

// verdict is what the accept list says about one finding.
type verdict struct {
	accepted bool
	// rules that accepted the finding, in file order.
	rules []*Rule
	// uncovered holds the evidence lines no rule covers when some rule is
	// about the finding but the list does not accept it. Empty when the
	// finding has no evidence and the rules asked for some.
	uncovered []string
	// partial is set when a rule is about the finding but it stays listed.
	partial bool
}

// judge applies the rules to one finding. The host name comes from the
// report, so a rule is only as narrow as that name can be trusted.
func judge(rules []*Rule, host string, f *model.Finding) verdict {
	var about []*Rule
	for _, r := range rules {
		if r.applies(host, f) {
			about = append(about, r)
		}
	}
	if len(about) == 0 {
		return verdict{}
	}
	if len(f.Evidence) == 0 {
		for _, r := range about {
			if len(r.Evidence) == 0 {
				r.used = true
				return verdict{accepted: true, rules: []*Rule{r}}
			}
		}
		return verdict{partial: true}
	}
	var v verdict
	used := map[*Rule]bool{}
	for _, line := range f.Evidence {
		covered := false
		for _, r := range about {
			if r.covers(line) {
				covered = true
				if !used[r] {
					used[r] = true
					v.rules = append(v.rules, r)
				}
				break
			}
		}
		if !covered {
			v.uncovered = append(v.uncovered, line)
		}
	}
	if len(v.uncovered) > 0 {
		v.partial, v.rules = true, nil
		return v
	}
	for _, r := range v.rules {
		r.used = true
	}
	v.accepted = true
	return v
}
