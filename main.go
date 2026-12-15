// ubuntu-sys-audit is a read only security audit for Ubuntu 18.04 to 26.04,
// distributed as one static binary. It is meant to be downloaded and run with
// sudo: it needs no compiler, no packages and leaves nothing on the host.
//
// The scan reads a running Ubuntu host, so it exists only in Linux builds. The
// fleet subcommand reads the reports the scans wrote and builds everywhere, so
// it can run on the machine the reports were collected to.
package main

import (
	"fmt"
	"os"

	"github.com/charmbracelet/x/term"

	"ubuntu-sys-audit/internal/model"
	"ubuntu-sys-audit/internal/output"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

const usage = `ubuntu-sys-audit: read-only security audit for Ubuntu 18.04 to 26.04

Usage:
  sudo ./ubuntu-sys-audit [options]             Scan this host
  ubuntu-sys-audit fleet [options] REPORT...    Roll up the JSON reports of many hosts.
                                                See ubuntu-sys-audit fleet --help

Opens the TUI on a terminal. Without a TTY, for example under
ssh host 'sudo ./ubuntu-sys-audit', it writes JSON instead.

Options:
  --json               Write JSON to stdout without opening the TUI
  --text               Write plain text to stdout without opening the TUI
  --min-severity LV    In text mode, list only this level and above: critical, high, medium, info, ok (default medium).
                       Items that could not be checked are always listed
  -o, --output FILE    Also save the JSON report to a new FILE (mode 0600). An existing file is never overwritten
  --cve LIST           Only look up these CVEs, separated by commas, including ones with no fix
                       released yet. Downloads Canonical's CVE data for this release (5 to 15 MB)
  --offline            Do not use the network. CVEs are not checked unless --oval-file is given
  --oval-file PATH     Use a local OVAL file (.xml or .xml.bz2), for hosts without internet access.
                       With --cve, this is the CVE feed (com.ubuntu.<codename>.cve.oval.xml.bz2)
  --proxy URL          HTTP proxy for downloading advisory data
  --skip-fs            Skip the full filesystem scan (SUID, capabilities, temp directories)
  --fs-timeout TIME    Time limit for the full filesystem scan (default 5m)
  --no-netlink         Do not read BPF filters, which keeps the kernel from loading af_packet_diag
  --version            Show the version

Exit codes: 0 nothing to act on, 1 medium findings, 2 critical or high findings,
3 scan incomplete (some items could not be checked), 130 scan aborted
`

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) > 0 && args[0] == "fleet" {
		return runFleet(args[1:])
	}
	return runScan(args)
}

// saveReport runs after the report has reached stdout, so a bad path cannot cost
// the operator the results.
func saveReport(path string, report *model.Report, code int) int {
	if path == "" {
		return code
	}
	if err := output.SaveJSON(path, report); err != nil {
		fmt.Fprintln(os.Stderr, "Cannot write report:", err)
		return failedOutput(code)
	}
	fmt.Fprintln(os.Stderr, "Report saved to", path)
	return code
}

// failedOutput returns the exit code after an output error. It must not replace
// the code for critical or high findings, which a batch script is watching for.
func failedOutput(code int) int {
	if code == 2 {
		return 2
	}
	return 74
}

func parseSeverity(s string) (model.Severity, bool) {
	return model.ParseSeverity(s)
}

// isTerminal asks the kernel, because a character device check would also
// accept /dev/null, which is what stdin and stdout are under cron and most
// deployment tools.
func isTerminal(f *os.File) bool {
	return term.IsTerminal(f.Fd())
}
