package fleet

import (
	"path/filepath"
	"sort"
	"time"

	"ubuntu-sys-audit/internal/model"
)

// Two reports of one host are compared by facts. A finding with keys states
// one fact per key, such as one listening port. A finding without keys states
// one fact: that it is there at this severity. Passed items state none, so
// something that goes from passed to a problem shows up as new.

type fact struct {
	id       string
	severity model.Severity
	key      string
}

type factInfo struct {
	title    string
	check    string
	category model.Category
}

// factsOf lists a report's facts. With whole set, keys are ignored and every
// finding is one fact, which is all a report without keys allows.
func factsOf(r *model.Report, whole bool) map[fact]factInfo {
	out := map[fact]factInfo{}
	for i := range r.Findings {
		f := &r.Findings[i]
		if f.Severity == model.OK || notFacts[f.ID] {
			continue
		}
		info := factInfo{title: f.Title, check: f.Check, category: f.Category}
		if whole || f.Severity == model.Skipped || len(f.Keys) == 0 {
			out[fact{f.ID, f.Severity, ""}] = info
			continue
		}
		for _, k := range f.Keys {
			out[fact{f.ID, f.Severity, k}] = info
		}
	}
	return out
}

// Change is one fact that appeared or went away between two reports.
type Change struct {
	ID       string         `json:"id"`
	Severity model.Severity `json:"severity"`
	// Key is the thing that changed. Empty when the finding is compared as a
	// whole, and then Title says what it is.
	Key   string `json:"key,omitempty"`
	Title string `json:"title,omitempty"`
}

// HostChanges is what changed on one host since its earlier report.
type HostChanges struct {
	Hostname string `json:"hostname"`
	File     string `json:"file"`
	// EarlierFile is empty when there was no earlier report to compare with.
	EarlierFile      string     `json:"earlier_file,omitempty"`
	EarlierScannedAt *time.Time `json:"earlier_scanned_at,omitempty"`
	Added            []Change   `json:"added,omitempty"`
	Removed          []Change   `json:"removed,omitempty"`
	// Uncompared counts earlier facts that are missing now only because
	// their check did not finish this time, so nothing says they are gone.
	Uncompared int `json:"uncompared,omitempty"`
	// Coarse is set when one of the two reports predates keys, so findings
	// were compared as a whole and a new line inside one does not show.
	Coarse bool `json:"coarse,omitempty"`
	// Note says why there is no comparison.
	Note string `json:"note,omitempty"`

	label string
}

// notFacts are findings about the scan and not about the host, so they are
// left out of a comparison. The kernel loads af_packet_diag for the first scan
// after a boot and has it already for the next.
var notFacts = map[string]bool{"network.packet_diag": true}

// sameHost reports whether an earlier report is of the host cur is of. The
// name a report gives is all there is to go by. When several reports of the
// current set give the same name, as hosts left at "localhost" do, the name
// tells nothing, and the file name has to match as well: a report kept as
// web-01.json in both sets is taken as the same machine.
func sameHost(cur, b *source) bool {
	if b.report.Host.Hostname != cur.report.Host.Hostname {
		return false
	}
	return !cur.shared || filepath.Base(b.file) == filepath.Base(cur.file)
}

// earlierFor picks the report to compare cur with: the newest one of the same
// host that was scanned before it.
func earlierFor(cur *source, baseline []*source) *source {
	var best *source
	for _, b := range baseline {
		if !sameHost(cur, b) || !b.report.ScannedAt.Before(cur.report.ScannedAt) {
			continue
		}
		if best == nil || b.report.ScannedAt.After(best.report.ScannedAt) {
			best = b
		}
	}
	return best
}

func compare(cur *source, baseline []*source) HostChanges {
	hc := HostChanges{Hostname: cur.report.Host.Hostname, File: cur.file, label: cur.label}
	old := earlierFor(cur, baseline)
	if old == nil {
		hc.Note = "no earlier report"
		for _, b := range baseline {
			if sameHost(cur, b) {
				hc.Note = "the earlier reports of this host are not older than this one"
				break
			}
			if b.report.Host.Hostname == cur.report.Host.Hostname {
				hc.Note = "not compared: several reports name this host, and no earlier report has this one's file name to tell which is its own"
			}
		}
		return hc
	}
	hc.EarlierFile = old.file
	at := old.report.ScannedAt
	hc.EarlierScannedAt = &at
	if old.lookup() != cur.lookup() {
		hc.Note = "one report is a --cve lookup and the other a scan, so they cannot be compared"
		return hc
	}
	hc.Coarse = old.report.SchemaVersion < 1 || cur.report.SchemaVersion < 1
	before, now := factsOf(old.report, hc.Coarse), factsOf(cur.report, hc.Coarse)

	// A check that did not finish this time takes its findings with it. What
	// it reported earlier is then not gone, only not looked at.
	unfinished := map[string]bool{}
	unfinishedCat := map[model.Category]bool{}
	ran := map[string]bool{}
	for _, c := range cur.report.Checks {
		ran[c.ID] = true
		if c.Error != "" {
			unfinished[c.ID] = true
		}
	}
	for f, info := range now {
		if f.severity != model.Skipped {
			continue
		}
		if _, was := before[f]; was {
			continue
		}
		unfinishedCat[info.category] = true
		if info.check != "" {
			unfinished[info.check] = true
		}
	}

	for f, info := range now {
		if _, was := before[f]; !was {
			hc.Added = append(hc.Added, change(f, info))
		}
	}
	for f, info := range before {
		if _, still := now[f]; still {
			continue
		}
		switch {
		case info.check != "" && (unfinished[info.check] || (len(ran) > 0 && !ran[info.check])):
			hc.Uncompared++
		case info.check == "" && unfinishedCat[info.category]:
			hc.Uncompared++
		default:
			hc.Removed = append(hc.Removed, change(f, info))
		}
	}
	sortChanges(hc.Added)
	sortChanges(hc.Removed)
	return hc
}

func change(f fact, info factInfo) Change {
	c := Change{ID: f.id, Severity: f.severity, Key: f.key}
	if f.key == "" {
		c.Title = info.title
	}
	return c
}

func sortChanges(cs []Change) {
	sort.Slice(cs, func(i, j int) bool {
		a, b := cs[i], cs[j]
		if a.Severity != b.Severity {
			return a.Severity < b.Severity
		}
		if a.ID != b.ID {
			return a.ID < b.ID
		}
		return a.Key < b.Key
	})
}
