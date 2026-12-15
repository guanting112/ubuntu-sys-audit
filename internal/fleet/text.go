package fleet

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/mattn/go-runewidth"

	"ubuntu-sys-audit/internal/model"
)

// JSON writes the roll-up as indented JSON.
func JSON(w io.Writer, r *Result) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(r)
}

// TextOptions says how much the text roll-up shows.
type TextOptions struct {
	// MinSeverity hides findings below it. Unchecked items are always shown.
	MinSeverity model.Severity
	// Detail lists each host's evidence and remediation under a finding.
	Detail bool
}

const (
	textWidth = 100
	// maxChangeLines bounds what one finding may add to a host's changes, so
	// a list that was replaced wholesale does not bury the rest.
	maxChangeLines = 12
)

// Text writes the roll-up for reading. Every string from a report was
// cleaned when the report was loaded, so nothing here can drive the terminal.
func Text(w io.Writer, r *Result, o TextOptions) {
	s := r.Summary
	fmt.Fprintf(w, "ubuntu-sys-audit %s fleet roll-up  %s\n", r.Version, r.GeneratedAt.Local().Format("2006-01-02 15:04"))
	fmt.Fprintf(w, "%s: critical %d, high %d, medium %d, info %d, not checked %d", plural(s.Hosts, "host"), s.Critical, s.High, s.Medium, s.Info, s.Skipped)
	if s.Accepted > 0 {
		fmt.Fprintf(w, ", accepted %d", s.Accepted)
	}
	fmt.Fprintln(w)
	if r.Filter != "" {
		fmt.Fprintf(w, "Only findings for %s are counted and listed.\n", r.Filter)
	}

	if len(r.Hosts) > 0 {
		fmt.Fprintln(w)
		hostTable(w, r.Hosts)
	}
	if len(r.Unreadable) > 0 {
		fmt.Fprintln(w, "\nNot read, so these hosts are missing above")
		for _, u := range r.Unreadable {
			bullet(w, u.File+": "+u.Error)
		}
	}
	if len(r.Notes) > 0 {
		fmt.Fprintln(w, "\nNotes")
		for _, n := range r.Notes {
			bullet(w, n)
		}
	}

	shown, hidden := 0, 0
	for _, g := range r.Findings {
		if g.Severity > o.MinSeverity && g.Severity != model.Skipped {
			hidden += len(g.Entries)
			continue
		}
		if shown == 0 {
			fmt.Fprintf(w, "\nFindings, %s and above\n", o.MinSeverity)
		}
		shown++
		group(w, g, o.Detail)
	}
	switch {
	case shown == 0 && hidden == 0 && len(r.Hosts) > 0:
		fmt.Fprintln(w, "\nNo findings.")
	case shown == 0 && hidden > 0:
		fmt.Fprintf(w, "\nNo findings at %s or above. %s below that: --min-severity info lists them.\n", o.MinSeverity, plural(hidden, "finding"))
	case hidden > 0:
		fmt.Fprintf(w, "\n%s below %s not listed: --min-severity info lists them.\n", plural(hidden, "finding"), o.MinSeverity)
	}

	if r.compared {
		fmt.Fprintln(w, "\nChanges since the earlier reports")
		for _, hc := range r.Changes {
			changes(w, hc)
		}
	}
	if len(r.Accepted) > 0 {
		fmt.Fprintln(w, "\nAccepted, not counted above")
		for _, a := range r.Accepted {
			line := fmt.Sprintf("[%s] %s on %s: %s", a.Severity.Label(), a.ID, a.label, a.Reason)
			if a.Until != "" {
				line += " (until " + a.Until + ")"
			}
			bullet(w, line)
		}
	}
}

func hostTable(w io.Writer, hosts []Host) {
	head := []string{"HOST", "UBUNTU", "CRITICAL", "HIGH", "MEDIUM", "NOT CHECKED", "ACCEPTED", "SCANNED"}
	rows := make([][]string, 0, len(hosts))
	for _, h := range hosts {
		scanned := "-"
		if !h.ScannedAt.IsZero() {
			scanned = h.ScannedAt.Local().Format("2006-01-02 15:04")
		}
		rows = append(rows, []string{
			h.label, dash(h.OSVersion),
			fmt.Sprint(h.Summary.Critical), fmt.Sprint(h.Summary.High), fmt.Sprint(h.Summary.Medium),
			fmt.Sprint(h.Summary.Skipped), fmt.Sprint(h.Accepted), scanned,
		})
	}
	width := make([]int, len(head))
	for i, c := range head {
		width[i] = runewidth.StringWidth(c)
	}
	for _, row := range rows {
		for i, c := range row {
			if n := runewidth.StringWidth(c); n > width[i] {
				width[i] = n
			}
		}
	}
	line := func(cells []string) {
		var b strings.Builder
		for i, c := range cells {
			pad := strings.Repeat(" ", width[i]-runewidth.StringWidth(c))
			// Names read from the left, numbers line up on the right.
			if i >= 2 && i <= 6 {
				b.WriteString(pad + c)
			} else {
				b.WriteString(c + pad)
			}
			if i < len(cells)-1 {
				b.WriteString("  ")
			}
		}
		fmt.Fprintln(w, strings.TrimRight(b.String(), " "))
	}
	line(head)
	for _, row := range rows {
		line(row)
	}
}

func group(w io.Writer, g Group, detail bool) {
	fmt.Fprintf(w, "[%s] %s (%s), %s\n", g.Severity.Label(), g.ID, g.Category.Label(), plural(g.HostCount, "host"))
	if detail {
		for _, e := range g.Entries {
			fmt.Fprintf(w, "    %s: %s\n", tagged(e), e.Title)
			if e.Detail != "" {
				wrap(w, "        ", e.Detail)
			}
			for _, line := range e.Evidence {
				fmt.Fprintf(w, "        - %s\n", line)
			}
			for _, line := range e.Uncovered {
				fmt.Fprintf(w, "        ! not covered by the accept list: %s\n", line)
			}
			if e.Remediation != "" {
				wrap(w, "        Remediation: ", e.Remediation)
			}
		}
		return
	}
	// One line per title: hosts with the same finding usually share it, and
	// where they do not, the title is what tells them apart.
	var titles []string
	hosts := map[string][]string{}
	for _, e := range g.Entries {
		if hosts[e.Title] == nil {
			titles = append(titles, e.Title)
		}
		hosts[e.Title] = append(hosts[e.Title], tagged(e))
	}
	for _, t := range titles {
		wrap(w, "    ", t+": "+strings.Join(hosts[t], ", "))
	}
}

// tagged is the host's label, with what the comparison says about the entry.
func tagged(e Entry) string {
	if e.Since != "" {
		return e.label + " (" + e.Since + ")"
	}
	return e.label
}

func changes(w io.Writer, hc HostChanges) {
	if hc.Note != "" {
		fmt.Fprintf(w, "  %s: %s\n", hc.label, hc.Note)
		return
	}
	against := "against " + localTime(hc.EarlierScannedAt) + " (" + hc.EarlierFile + ")"
	if len(hc.Added) == 0 && len(hc.Removed) == 0 && hc.Uncompared == 0 {
		fmt.Fprintf(w, "  %s: no change, %s\n", hc.label, against)
		return
	}
	fmt.Fprintf(w, "  %s, %s\n", hc.label, against)
	if hc.Coarse {
		fmt.Fprintln(w, "      Compared finding by finding: one of the two reports has no keys, so a new line inside a finding does not show.")
	}
	changeLines(w, "+", hc.Added)
	changeLines(w, "-", hc.Removed)
	if hc.Uncompared > 0 {
		fmt.Fprintf(w, "      %s from the earlier report could not be compared: the check that reports them did not finish this time.\n", plural(hc.Uncompared, "item"))
	}
}

func changeLines(w io.Writer, sign string, cs []Change) {
	perID := map[groupKey]int{}
	total := map[groupKey]int{}
	for _, c := range cs {
		total[groupKey{c.Severity, c.ID}]++
	}
	for _, c := range cs {
		k := groupKey{c.Severity, c.ID}
		perID[k]++
		switch {
		case perID[k] > maxChangeLines+1:
			continue
		case perID[k] == maxChangeLines+1:
			fmt.Fprintf(w, "    %s [%s] %s: and %d more\n", sign, c.Severity.Label(), c.ID, total[k]-maxChangeLines)
			continue
		}
		what := c.Key
		if what == "" {
			what = c.Title
		}
		fmt.Fprintf(w, "    %s [%s] %s: %s\n", sign, c.Severity.Label(), c.ID, what)
	}
}

func localTime(t *time.Time) string {
	if t == nil || t.IsZero() {
		return "an undated report"
	}
	return t.Local().Format("2006-01-02 15:04")
}

func bullet(w io.Writer, s string) { wrap(w, "  - ", s) }

// wrap prints s after prefix, breaking at spaces and indenting what follows
// to line up under the first line's text.
func wrap(w io.Writer, prefix, s string) {
	indent := strings.Repeat(" ", runewidth.StringWidth(prefix))
	line := prefix
	room := textWidth - runewidth.StringWidth(prefix)
	used := 0
	for _, word := range strings.Fields(s) {
		n := runewidth.StringWidth(word)
		if used > 0 && used+1+n > room {
			fmt.Fprintln(w, line)
			line, used = indent, 0
		}
		if used > 0 {
			line += " "
			used++
		}
		line += word
		used += n
	}
	fmt.Fprintln(w, line)
}

func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
