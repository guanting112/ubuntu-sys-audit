package checks

import (
	"regexp"
	"strconv"
	"strings"

	"ubuntu-sys-audit/internal/fsx"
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
	// A UDP row of the listener list, once its columns are single spaced.
	udpPort = regexp.MustCompile(`^(udp6? \S*:)(\d+)( |$)`)
)

// portRange holds the ports the kernel hands out by itself.
type portRange struct{ lo, hi int }

// The kernel's default, for when the host's setting cannot be read.
var defaultPorts = portRange{32768, 60999}

// localPorts reads the range from the host.
func localPorts() portRange {
	f := strings.Fields(fsx.ProcString("/proc/sys/net/ipv4/ip_local_port_range"))
	if len(f) != 2 {
		return defaultPorts
	}
	lo, err1 := strconv.Atoi(f[0])
	hi, err2 := strconv.Atoi(f[1])
	if err1 != nil || err2 != nil || lo < 1 || hi > 65535 || lo > hi {
		return defaultPorts
	}
	return portRange{lo, hi}
}

// stableLine removes what changes between two scans of an unchanged host from
// an evidence line. Runs of spaces go too, since columns are padded to the
// longest entry.
//
// A UDP port the kernel picked becomes "*". A program that sends without
// connecting, as a time sync client does, holds such a socket under a new
// number each time, and the socket table cannot tell it from a server. The
// program stays in the key, so a new one with such a socket still shows. TCP
// ports stay as they are: a listener asks for its port.
func stableLine(line string, ports portRange) string {
	line = pidNote.ReplaceAllString(line, "")
	line = recentNote.ReplaceAllString(line, "")
	line = strings.Join(strings.Fields(line), " ")
	if m := udpPort.FindStringSubmatch(line); m != nil {
		if port, err := strconv.Atoi(m[2]); err == nil && port >= ports.lo && port <= ports.hi {
			line = m[1] + "*" + m[3] + line[len(m[0]):]
		}
	}
	return line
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
func withKeys(f model.Finding, ports portRange) model.Finding {
	if f.Keys != nil || len(f.Evidence) == 0 || f.Severity >= model.OK || isUnkeyed(f.ID) {
		return f
	}
	keys := make([]string, 0, len(f.Evidence))
	for _, e := range f.Evidence {
		keys = append(keys, stableLine(e, ports))
	}
	f.Keys = model.SortedSet(keys)
	return f
}
