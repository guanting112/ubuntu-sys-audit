package checks

import (
	"regexp"
	"strings"

	"ubuntu-sys-audit/internal/model"
)

// Evidence is written for the operator, so it carries PIDs and notes such as
// "modified in the last 7 days" that differ from one scan to the next. Keys
// are the same lines without those parts. The fleet subcommand compares two
// reports of a host by them, to say which listening port, authorized key or
// startup item is new.
//
// Every finding with evidence gets keys unless it is listed in unkeyed. A new
// check needs no code for this as long as each evidence line names one thing
// and stays the same while the host does. One that cannot promise that sets
// Keys itself, or is added to unkeyed.

// unkeyed lists findings compared as a whole, by ID and severity, because
// their evidence is not a list of things on the host. Advisory lists change
// when the advisory data does, and login history, counters and time windows
// change by themselves. An entry ending in a dot covers every ID under it.
var unkeyed = []string{
	"cve.",
	"web.nginx.upstream", "web.php.upstream", "web.caddy.upstream",
	"packages.pending", "packages.inventory", "packages.last_upgrade", "packages.stale_lists",
	"accounts.ssh_failed", "accounts.ssh_accepted", "accounts.sessions", "accounts.lastlog",
	"accounts.authlog", "accounts.recent_password",
	"web.shell.recent",
	"system.os", "system.kernel", "system.reboot",
	"process.summary", "process.hidden",
	"filesystem.stats",
}

var (
	// "pid=12 ", "running pid 12, ", "(pid 12)" and "pid 12". Docker's
	// "pid=host" has no number and stays.
	pidNote    = regexp.MustCompile(`\(pid \d+\)|\b(?:running )?pid[= ]\d+\b,?`)
	recentNote = regexp.MustCompile(`\(modified in the last \d+ days?\)`)
)

// stableLine removes what changes between two scans of an unchanged host from
// an evidence line. Runs of spaces go too, since columns are padded to the
// longest entry.
func stableLine(line string) string {
	line = pidNote.ReplaceAllString(line, "")
	line = recentNote.ReplaceAllString(line, "")
	return strings.Join(strings.Fields(line), " ")
}

func isUnkeyed(id string) bool {
	for _, u := range unkeyed {
		if id == u || (strings.HasSuffix(u, ".") && strings.HasPrefix(id, u)) {
			return true
		}
	}
	return false
}

// withKeys fills in the keys of a finding that has none. Passed and unchecked
// items state no fact about the host to compare, so they get none.
func withKeys(f model.Finding) model.Finding {
	if f.Keys != nil || len(f.Evidence) == 0 || f.Severity >= model.OK || isUnkeyed(f.ID) {
		return f
	}
	keys := make([]string, 0, len(f.Evidence))
	for _, e := range f.Evidence {
		keys = append(keys, stableLine(e))
	}
	f.Keys = model.SortedSet(keys)
	return f
}
