package fleet

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"ubuntu-sys-audit/internal/model"
)

// Options says what to roll up and how.
type Options struct {
	// Paths are report files, or directories holding them.
	Paths []string
	// Baseline holds earlier reports, as files or directories, to compare
	// each host with.
	Baseline []string
	// AcceptFile is the accept list to apply. Empty means none.
	AcceptFile string
	// CVEs limits the roll-up to findings that cover one of these CVE IDs.
	CVEs []string
	// ID limits the roll-up to findings whose ID matches this pattern, where
	// * stands for any run of characters.
	ID string
	// MaxAgeDays is how old a report may be before it is pointed out.
	MaxAgeDays int
	// Version is this binary's version, for the output's header.
	Version string
	// Now is the time to judge ages and expiry dates by.
	Now time.Time
}

// Result is the roll-up. It is also what --json writes.
type Result struct {
	Tool          string    `json:"tool"`
	Kind          string    `json:"kind"`
	Version       string    `json:"version"`
	SchemaVersion int       `json:"schema_version"`
	GeneratedAt   time.Time `json:"generated_at"`
	// Filter says what the findings were limited to, when they were.
	Filter     string        `json:"filter,omitempty"`
	Summary    Summary       `json:"summary"`
	Hosts      []Host        `json:"hosts"`
	Findings   []Group       `json:"findings"`
	Accepted   []Accepted    `json:"accepted,omitempty"`
	Changes    []HostChanges `json:"changes,omitempty"`
	Unreadable []Unreadable  `json:"unreadable,omitempty"`
	Notes      []string      `json:"notes,omitempty"`

	// unanswered is set when a --cve question could not be answered for some
	// host, which makes the roll-up incomplete.
	unanswered bool
	compared   bool
}

// Summary counts across all hosts, after the accept list and any filter.
type Summary struct {
	Hosts      int `json:"hosts"`
	Critical   int `json:"critical"`
	High       int `json:"high"`
	Medium     int `json:"medium"`
	Info       int `json:"info"`
	Skipped    int `json:"skipped"`
	Accepted   int `json:"accepted"`
	Unreadable int `json:"unreadable"`
}

// Host is one report's row.
type Host struct {
	Hostname            string    `json:"hostname"`
	File                string    `json:"file"`
	OSVersion           string    `json:"os_version"`
	Codename            string    `json:"codename"`
	Kernel              string    `json:"kernel"`
	Arch                string    `json:"arch"`
	ToolVersion         string    `json:"tool_version"`
	ReportSchemaVersion int       `json:"report_schema_version"`
	ScannedAt           time.Time `json:"scanned_at"`
	// Summary counts this host's findings after the accept list and filter.
	Summary  model.Summary `json:"summary"`
	Accepted int           `json:"accepted"`
	// Incomplete is set when something on the host could not be checked and
	// no rule accepts that.
	Incomplete bool `json:"incomplete"`

	label string
}

// Group is one finding ID at one severity, with every host that has it.
type Group struct {
	ID        string         `json:"id"`
	Category  model.Category `json:"category"`
	Severity  model.Severity `json:"severity"`
	HostCount int            `json:"host_count"`
	Entries   []Entry        `json:"entries"`
}

// Entry is one finding on one host.
type Entry struct {
	Hostname    string   `json:"hostname"`
	File        string   `json:"file"`
	Title       string   `json:"title"`
	Detail      string   `json:"detail,omitempty"`
	Evidence    []string `json:"evidence,omitempty"`
	Remediation string   `json:"remediation,omitempty"`
	CVEs        []string `json:"cves,omitempty"`
	// Uncovered lists the evidence lines that keep the finding listed
	// although an accept rule is about it.
	Uncovered []string `json:"uncovered,omitempty"`
	// Since is "new" when the earlier report did not have this finding, and
	// "changed" when it did but some of what it lists is new.
	Since string `json:"since,omitempty"`

	label string
}

// Accepted is a finding an accept rule took off the list.
type Accepted struct {
	ID       string         `json:"id"`
	Severity model.Severity `json:"severity"`
	Hostname string         `json:"hostname"`
	File     string         `json:"file"`
	Title    string         `json:"title"`
	Reason   string         `json:"reason"`
	Until    string         `json:"until,omitempty"`

	label string
}

// Run reads the reports and builds the roll-up. An error means the request
// itself is wrong, such as an accept list that cannot be read. A report that
// cannot be read is not an error: it is listed, and makes the result
// incomplete.
func Run(opts Options) (*Result, error) {
	if len(opts.Paths) == 0 {
		return nil, fmt.Errorf("no reports given")
	}
	if len(opts.CVEs) > 0 && len(opts.Baseline) > 0 {
		return nil, fmt.Errorf("--baseline cannot be used with --cve, which only asks which hosts a CVE reaches")
	}
	if opts.Now.IsZero() {
		opts.Now = time.Now()
	}
	var rules []*Rule
	if opts.AcceptFile != "" {
		var err error
		if rules, err = loadAccept(opts.AcceptFile, opts.Now); err != nil {
			return nil, fmt.Errorf("accept list: %w", err)
		}
	}
	current, bad := load(opts.Paths)
	res := &Result{
		Tool: model.ToolName, Kind: "fleet", Version: opts.Version, SchemaVersion: model.SchemaVersion,
		GeneratedAt: opts.Now.UTC(), Unreadable: bad,
		Hosts: []Host{}, Findings: []Group{},
	}
	res.Filter = filterText(opts)

	var earlier []*source
	if len(opts.Baseline) > 0 {
		var badEarlier []Unreadable
		earlier, badEarlier = load(opts.Baseline)
		// An earlier report that cannot be read costs a comparison, which the
		// host's row then says. It does not make today's reports incomplete.
		for _, b := range badEarlier {
			res.Notes = append(res.Notes, fmt.Sprintf("earlier report %s was not used: %s", b.File, b.Error))
		}
		res.compared = true
	}

	groups := map[groupKey]*Group{}
	for _, src := range current {
		host := Host{
			Hostname: src.report.Host.Hostname, File: src.file, label: src.label,
			OSVersion: src.report.Host.OSVersion, Codename: src.report.Host.Codename,
			Kernel: src.report.Host.Kernel, Arch: src.report.Host.Arch,
			ToolVersion: src.report.Version, ReportSchemaVersion: src.report.SchemaVersion,
			ScannedAt: src.report.ScannedAt,
		}
		var hc *HostChanges
		var before map[fact]factInfo
		if res.compared {
			c := compare(src, earlier)
			hc = &c
			if old := earlierFor(src, earlier); old != nil && c.Note == "" {
				before = factsOf(old.report, c.Coarse)
			}
		}
		for i := range src.report.Findings {
			f := &src.report.Findings[i]
			if f.Severity == model.OK || !wanted(opts, f) {
				continue
			}
			v := judge(rules, src.report.Host.Hostname, f)
			if v.accepted {
				host.Accepted++
				res.Accepted = append(res.Accepted, Accepted{
					ID: f.ID, Severity: f.Severity, Hostname: host.Hostname, File: src.file, label: src.label,
					Title: f.Title, Reason: reasons(v.rules), Until: firstUntil(v.rules),
				})
				continue
			}
			count(&host.Summary, f.Severity)
			if f.Severity == model.Skipped && !f.Requested {
				host.Incomplete = true
			}
			e := Entry{
				Hostname: host.Hostname, File: src.file, label: src.label,
				Title: f.Title, Detail: f.Detail, Evidence: f.Evidence, Remediation: f.Remediation, CVEs: f.CVEs,
			}
			if v.partial {
				e.Uncovered = v.uncovered
				res.Notes = append(res.Notes, uncoveredNote(src.label, f, v))
			}
			if before != nil {
				e.Since = since(f, before, hc.Coarse)
			}
			k := groupKey{f.Severity, f.ID}
			g := groups[k]
			if g == nil {
				g = &Group{ID: f.ID, Category: f.Category, Severity: f.Severity}
				groups[k] = g
			}
			g.Entries = append(g.Entries, e)
		}
		if len(opts.CVEs) > 0 {
			if why := unanswered(src, opts.CVEs, rules); why != "" {
				host.Incomplete = true
				res.unanswered = true
				res.Notes = append(res.Notes, src.label+": "+why)
			}
		}
		res.Hosts = append(res.Hosts, host)
		if hc != nil && (opts.ID == "" || hc.Note != "") {
			res.Changes = append(res.Changes, *hc)
		} else if hc != nil {
			res.Changes = append(res.Changes, filterChanges(*hc, opts.ID))
		}
	}

	for _, g := range groups {
		seen := map[string]bool{}
		for _, e := range g.Entries {
			seen[e.label] = true
		}
		g.HostCount = len(seen)
		sort.SliceStable(g.Entries, func(i, j int) bool {
			if g.Entries[i].Title != g.Entries[j].Title {
				return g.Entries[i].Title < g.Entries[j].Title
			}
			return g.Entries[i].label < g.Entries[j].label
		})
		res.Findings = append(res.Findings, *g)
	}
	sortGroups(res.Findings)
	sort.SliceStable(res.Hosts, func(i, j int) bool {
		a, b := res.Hosts[i], res.Hosts[j]
		for _, sev := range []model.Severity{model.Critical, model.High, model.Medium} {
			if a.Summary.Count(sev) != b.Summary.Count(sev) {
				return a.Summary.Count(sev) > b.Summary.Count(sev)
			}
		}
		return a.label < b.label
	})
	sort.SliceStable(res.Changes, func(i, j int) bool { return res.Changes[i].label < res.Changes[j].label })
	sort.SliceStable(res.Accepted, func(i, j int) bool {
		a, b := res.Accepted[i], res.Accepted[j]
		if a.Severity != b.Severity {
			return a.Severity < b.Severity
		}
		if a.ID != b.ID {
			return a.ID < b.ID
		}
		return a.label < b.label
	})

	res.Summary.Hosts = len(res.Hosts)
	res.Summary.Unreadable = len(res.Unreadable)
	res.Summary.Accepted = len(res.Accepted)
	for _, h := range res.Hosts {
		res.Summary.Critical += h.Summary.Critical
		res.Summary.High += h.Summary.High
		res.Summary.Medium += h.Summary.Medium
		res.Summary.Info += h.Summary.Info
		res.Summary.Skipped += h.Summary.Skipped
	}
	if len(opts.CVEs) > 0 {
		for _, src := range current {
			if !src.lookup() {
				res.Notes = append(res.Notes, "a scan lists a CVE only once Ubuntu has released a fix the host lacks. A host not listed here may still be affected by a CVE that has no fix yet: run --cve on the hosts and roll up those reports to ask about that")
				break
			}
		}
	}
	res.Notes = append(res.Notes, hostNotes(opts, current, earlier)...)
	res.Notes = append(res.Notes, ruleNotes(opts, rules)...)
	return res, nil
}

type groupKey struct {
	severity model.Severity
	id       string
}

func count(s *model.Summary, sev model.Severity) {
	switch sev {
	case model.Critical:
		s.Critical++
	case model.High:
		s.High++
	case model.Medium:
		s.Medium++
	case model.Info:
		s.Info++
	case model.Skipped:
		s.Skipped++
	}
}

// wanted applies --cve and --id.
func wanted(opts Options, f *model.Finding) bool {
	if opts.ID != "" && !matchGlob(opts.ID, f.ID) {
		return false
	}
	if len(opts.CVEs) == 0 {
		return true
	}
	for _, want := range opts.CVEs {
		for _, have := range f.CVEs {
			if want == have {
				return true
			}
		}
	}
	return false
}

func filterText(opts Options) string {
	var parts []string
	if len(opts.CVEs) > 0 {
		parts = append(parts, strings.Join(opts.CVEs, ", "))
	}
	if opts.ID != "" {
		parts = append(parts, "ID "+model.CleanLine(opts.ID))
	}
	return strings.Join(parts, " and ")
}

// unanswered says why a report cannot answer a --cve question, or returns "".
// Silence must not read as "not affected": a report without CVE IDs, or one
// whose CVE check did not run, simply does not know.
func unanswered(src *source, cves []string, rules []*Rule) string {
	if src.report.SchemaVersion < 1 {
		return "its report records no CVE IDs (written by " + versionText(src.report.Version) + "), so it cannot answer. Scan the host again with a current version"
	}
	want := map[string]bool{}
	for _, id := range cves {
		want[id] = true
	}
	asked := map[string]bool{}
	for i := range src.report.Findings {
		f := &src.report.Findings[i]
		about := len(f.CVEs) == 0
		for _, id := range f.CVEs {
			asked[id] = true
			about = about || want[id]
		}
		// An unchecked item that names other CVEs, as a lookup's answers do,
		// leaves this question alone. One the accept list covers is a gap
		// the operator has already decided to live with.
		if f.Category == model.CatCVE && f.Severity == model.Skipped && about && !f.Requested &&
			!judge(rules, src.report.Host.Hostname, f).accepted {
			return "its CVE check did not finish (" + f.ID + "), so the answer is incomplete"
		}
	}
	// A --cve lookup answers only the CVEs it was run with, each with a
	// finding of its own, also when the answer is "not affected".
	if src.lookup() {
		var missing []string
		for _, id := range cves {
			if !asked[id] {
				missing = append(missing, id)
			}
		}
		if len(missing) > 0 {
			return "its report is a --cve lookup that did not ask about " + strings.Join(missing, ", ")
		}
	}
	return ""
}

func versionText(v string) string {
	if v == "" {
		return "an unknown version"
	}
	return v
}

// since tells whether a finding is new or changed against the earlier facts.
func since(f *model.Finding, before map[fact]factInfo, whole bool) string {
	if f.Severity == model.Skipped || whole || len(f.Keys) == 0 {
		if _, was := before[fact{f.ID, f.Severity, ""}]; !was {
			return "new"
		}
		return ""
	}
	had, fresh := false, false
	for _, k := range f.Keys {
		if _, was := before[fact{f.ID, f.Severity, k}]; was {
			had = true
		} else {
			fresh = true
		}
	}
	switch {
	case !had:
		return "new"
	case fresh:
		return "changed"
	}
	return ""
}

func filterChanges(hc HostChanges, pattern string) HostChanges {
	keep := func(cs []Change) []Change {
		var out []Change
		for _, c := range cs {
			if matchGlob(pattern, c.ID) {
				out = append(out, c)
			}
		}
		return out
	}
	hc.Added, hc.Removed = keep(hc.Added), keep(hc.Removed)
	return hc
}

func sortGroups(gs []Group) {
	order := map[model.Category]int{}
	for i, c := range model.Categories {
		order[c] = i
	}
	sort.SliceStable(gs, func(i, j int) bool {
		a, b := gs[i], gs[j]
		if a.Severity != b.Severity {
			return a.Severity < b.Severity
		}
		if a.HostCount != b.HostCount {
			return a.HostCount > b.HostCount
		}
		if order[a.Category] != order[b.Category] {
			return order[a.Category] < order[b.Category]
		}
		return a.ID < b.ID
	})
}

func reasons(rules []*Rule) string {
	var out []string
	seen := map[string]bool{}
	for _, r := range rules {
		if !seen[r.Reason] {
			seen[r.Reason] = true
			out = append(out, r.Reason)
		}
	}
	return strings.Join(out, "; ")
}

// firstUntil is the day the acceptance ends: the earliest expiry among the
// rules it rests on.
func firstUntil(rules []*Rule) string {
	first := ""
	for _, r := range rules {
		if r.Until != "" && (first == "" || r.Until < first) {
			first = r.Until
		}
	}
	return first
}

func uncoveredNote(label string, f *model.Finding, v verdict) string {
	if len(v.uncovered) == 0 {
		return fmt.Sprintf("%s: %s stays listed. The accept rules for it name evidence, and the finding has none", label, f.ID)
	}
	return fmt.Sprintf("%s: %s stays listed. %d of its %d evidence lines are not covered by the accept list, the first being: %s",
		label, f.ID, len(v.uncovered), len(f.Evidence), v.uncovered[0])
}

// hostNotes points out what makes the set of reports less than it seems:
// stale or partial scans, mixed versions, and hosts that share a name or went
// missing.
func hostNotes(opts Options, current, earlier []*source) []string {
	var notes []string
	byName := map[string][]string{}
	versions := map[string][]string{}
	var order []string
	for _, s := range current {
		r := s.report
		byName[r.Host.Hostname] = append(byName[r.Host.Hostname], s.file)
		v := versionText(r.Version)
		if versions[v] == nil {
			order = append(order, v)
		}
		versions[v] = append(versions[v], s.label)

		switch age := opts.Now.Sub(r.ScannedAt); {
		case r.ScannedAt.IsZero():
			notes = append(notes, s.label+": the report has no scan time")
		case age < -24*time.Hour:
			notes = append(notes, fmt.Sprintf("%s: the report is dated %s, which is in the future", s.label, r.ScannedAt.Local().Format("2006-01-02")))
		case opts.MaxAgeDays > 0 && age > time.Duration(opts.MaxAgeDays)*24*time.Hour:
			notes = append(notes, fmt.Sprintf("%s: scanned %d days ago, so this is not its current state", s.label, int(age.Hours()/24)))
		}
		if !r.Host.IsRoot {
			notes = append(notes, s.label+": scanned without root, so much of the host was not checked")
		}
		if r.SchemaVersion < 1 && len(opts.CVEs) == 0 {
			notes = append(notes, fmt.Sprintf("%s: written by %s, before reports carried CVE IDs and keys. --cve cannot be answered from it and comparisons are coarse", s.label, v))
		}
	}
	var names []string
	for name, files := range byName {
		if len(files) > 1 {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	for _, name := range names {
		shown := name
		if shown == "" {
			shown = "(no host name)"
		}
		notes = append(notes, fmt.Sprintf("%d reports name the host %s: %s. Each is listed on its own. A report names its own host, so make sure these are the same machine",
			len(byName[name]), shown, strings.Join(byName[name], ", ")))
	}
	if len(order) > 1 {
		var parts []string
		for _, v := range order {
			parts = append(parts, fmt.Sprintf("%s on %s", v, hostList(versions[v], 6)))
		}
		notes = append(notes, "reports come from different versions, which do not run the same checks: "+strings.Join(parts, "; "))
	}
	if len(earlier) > 0 {
		have := map[string]bool{}
		for _, s := range current {
			have[s.report.Host.Hostname] = true
		}
		gone := map[string]bool{}
		for _, s := range earlier {
			if !have[s.report.Host.Hostname] {
				gone[hostName(s.report)] = true
			}
		}
		var list []string
		for name := range gone {
			list = append(list, name)
		}
		sort.Strings(list)
		if len(list) > 0 {
			notes = append(notes, "in the earlier reports but not in this set: "+hostList(list, 20))
		}
	}
	return notes
}

func ruleNotes(opts Options, rules []*Rule) []string {
	var notes, unused []string
	for i, r := range rules {
		switch {
		case r.expired:
			notes = append(notes, fmt.Sprintf("accept rule %d (%s) expired on %s and no longer applies", i+1, model.CleanLine(r.ID), r.Until))
		case !r.used:
			unused = append(unused, fmt.Sprintf("%d (%s)", i+1, model.CleanLine(r.ID)))
		}
	}
	// With a filter most rules have nothing to match, which says nothing
	// about whether they are still needed.
	if len(unused) > 0 && opts.ID == "" && len(opts.CVEs) == 0 {
		notes = append(notes, "accept rules that matched nothing in these reports: "+hostList(unused, 20))
	}
	return notes
}

// hostList joins names, cutting a long list short.
func hostList(names []string, max int) string {
	if len(names) <= max {
		return strings.Join(names, ", ")
	}
	return strings.Join(names[:max], ", ") + fmt.Sprintf(" and %d more", len(names)-max)
}

// ExitCode follows the scan's codes, over every host: 2 for critical or high
// findings that no rule accepts, 3 when a report could not be read or a host
// was not fully checked, 1 for medium findings and 0 otherwise.
func (r *Result) ExitCode() int {
	incomplete := len(r.Unreadable) > 0 || r.unanswered
	for _, h := range r.Hosts {
		incomplete = incomplete || h.Incomplete
	}
	switch {
	case r.Summary.Critical > 0 || r.Summary.High > 0:
		return 2
	case incomplete:
		return 3
	case r.Summary.Medium > 0:
		return 1
	}
	return 0
}
