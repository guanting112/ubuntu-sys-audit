package main

import (
	"flag"
	"fmt"
	"os"
	"runtime"

	"ubuntu-sys-audit/internal/fleet"
	"ubuntu-sys-audit/internal/model"
)

const fleetUsage = `ubuntu-sys-audit fleet: roll up the JSON reports of many hosts

Usage:
  ubuntu-sys-audit fleet [options] REPORT...

A REPORT is a JSON report a scan wrote, or a directory of them (its *.json
files). The roll-up runs on the machine the reports were collected to. It
reads only those files and contacts no host and no server.

It lists the hosts by what needs attention, then each finding with the hosts
that have it.

Options:
  --json               Write the roll-up as JSON
  --min-severity LV    List only findings at this level and above: critical, high, medium, info
                       (default medium). Items that could not be checked are always listed
  --detail             Under each finding, list every host's evidence and remediation
  --cve LIST           Only findings that cover these CVEs, separated by commas: which hosts lack
                       the fix. Hosts whose report cannot answer are named
  --id PATTERN         Only findings whose ID matches, such as ssh.root_login or 'cve.pkg.*'
  --accept FILE        Apply an accept list: findings you have decided to live with stop counting
                       and are listed apart. See the README for the file's format
  --baseline PATH      Earlier reports, as a file or directory (may be given more than once).
                       Each host is compared with its newest earlier report, to show what is new
                       and what went away
  --max-age DAYS       Point out reports older than this (default 7, 0 turns it off)

Exit codes, over all hosts: 0 nothing to act on, 1 medium findings, 2 critical or high
findings, 3 a report could not be read or a host was not fully checked
`

func printVersion() {
	fmt.Printf("ubuntu-sys-audit %s (%s/%s, %s)\n", version, runtime.GOOS, runtime.GOARCH, runtime.Version())
}

// pathList collects a flag that may be given more than once.
type pathList []string

func (p *pathList) String() string { return fmt.Sprint([]string(*p)) }

func (p *pathList) Set(v string) error {
	if v == "" {
		return fmt.Errorf("empty path")
	}
	*p = append(*p, v)
	return nil
}

// runFleet rolls up reports. It never scans, so it needs no root and builds
// where the scan does not.
func runFleet(args []string) int {
	var (
		asJSON, detail            bool
		minSev, cveList, id, file string
		baseline                  pathList
		maxAge                    int
	)
	fs := flag.NewFlagSet("ubuntu-sys-audit fleet", flag.ContinueOnError)
	fs.Usage = func() { fmt.Fprint(os.Stderr, fleetUsage) }
	fs.BoolVar(&asJSON, "json", false, "")
	fs.BoolVar(&detail, "detail", false, "")
	fs.StringVar(&minSev, "min-severity", "", "")
	fs.StringVar(&cveList, "cve", "", "")
	fs.StringVar(&id, "id", "", "")
	fs.StringVar(&file, "accept", "", "")
	fs.Var(&baseline, "baseline", "")
	fs.IntVar(&maxAge, "max-age", 7, "")

	// Options may follow the reports, as in "fleet reports/ --detail": the
	// flag package stops at the first report, so parsing resumes after it.
	var paths []string
	for {
		if err := fs.Parse(args); err != nil {
			if err == flag.ErrHelp {
				return 0
			}
			return 64
		}
		args = fs.Args()
		if len(args) == 0 {
			break
		}
		paths = append(paths, args[0])
		args = args[1:]
	}

	opts := fleet.Options{
		Paths: paths, Baseline: baseline, AcceptFile: file, ID: id,
		MaxAgeDays: maxAge, Version: version,
	}
	// A CVE question is about every affected host, whatever the CVE's rank.
	threshold := model.Medium
	if cveList != "" {
		var err error
		if opts.CVEs, err = model.ParseCVEList(cveList); err != nil {
			fmt.Fprintf(os.Stderr, "invalid --cve value: %v\n", err)
			return 64
		}
		threshold = model.Info
	}
	if minSev != "" {
		var ok bool
		if threshold, ok = parseSeverity(minSev); !ok || threshold > model.Info {
			fmt.Fprintf(os.Stderr, "invalid --min-severity value: %s (use critical, high, medium or info)\n", minSev)
			return 64
		}
	}
	if maxAge < 0 {
		fmt.Fprintln(os.Stderr, "invalid --max-age value: it counts days, so it cannot be negative")
		return 64
	}
	if len(paths) == 0 {
		fmt.Fprint(os.Stderr, fleetUsage)
		return 64
	}

	result, err := fleet.Run(opts)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ubuntu-sys-audit fleet:", err)
		return 64
	}
	code := result.ExitCode()
	if asJSON {
		if err := fleet.JSON(os.Stdout, result); err != nil {
			fmt.Fprintln(os.Stderr, "Cannot write JSON:", err)
			return failedOutput(code)
		}
		return code
	}
	fleet.Text(os.Stdout, result, fleet.TextOptions{MinSeverity: threshold, Detail: detail})
	return code
}
