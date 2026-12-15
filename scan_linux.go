package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	"ubuntu-sys-audit/internal/checks"
	"ubuntu-sys-audit/internal/output"
	"ubuntu-sys-audit/internal/tui"
)

// runScan audits the host this binary runs on.
func runScan(args []string) int {
	var (
		asJSON, asText, offline, skipFS, noNetlink, showVersion bool
		outPath, ovalFile, proxy, minSev, cveList               string
		fsTimeout                                               time.Duration
	)
	fs := flag.NewFlagSet("ubuntu-sys-audit", flag.ContinueOnError)
	fs.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	fs.BoolVar(&asJSON, "json", false, "")
	fs.BoolVar(&asText, "text", false, "")
	fs.StringVar(&minSev, "min-severity", "medium", "")
	fs.StringVar(&outPath, "output", "", "")
	fs.StringVar(&outPath, "o", "", "")
	fs.StringVar(&cveList, "cve", "", "")
	fs.BoolVar(&offline, "offline", false, "")
	fs.StringVar(&ovalFile, "oval-file", "", "")
	fs.StringVar(&proxy, "proxy", "", "")
	fs.BoolVar(&skipFS, "skip-fs", false, "")
	fs.DurationVar(&fsTimeout, "fs-timeout", 5*time.Minute, "")
	fs.BoolVar(&noNetlink, "no-netlink", false, "")
	fs.BoolVar(&showVersion, "version", false, "")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 64
	}
	if showVersion {
		printVersion()
		return 0
	}
	threshold, ok := parseSeverity(minSev)
	if !ok {
		fmt.Fprintf(os.Stderr, "invalid --min-severity value: %s\n", minSev)
		return 64
	}
	var cves []string
	if cveList != "" {
		var err error
		if cves, err = checks.ParseCVEList(cveList); err != nil {
			fmt.Fprintf(os.Stderr, "invalid --cve value: %v\n", err)
			return 64
		}
	}

	// Two threads of work is enough, and keeps the scan from competing with
	// production traffic on the host being audited.
	if runtime.NumCPU() > 2 {
		runtime.GOMAXPROCS(2)
	}

	opts := checks.Options{
		Version: version, Offline: offline, OVALFile: ovalFile, Proxy: proxy,
		SkipFS: skipFS, NoNetlink: noNetlink, FSTimeout: fsTimeout, CVEs: cves,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	interactive := !asJSON && !asText && isTerminal(os.Stdin) && isTerminal(os.Stdout)
	if interactive {
		report, err := tui.Run(ctx, opts)
		if err != nil {
			fmt.Fprintln(os.Stderr, "TUI error:", err)
			return 70
		}
		if report == nil {
			fmt.Fprintln(os.Stderr, "Scan aborted.")
			return 130
		}
		fmt.Println(output.Summary(report))
		return saveReport(outPath, report, report.ExitCode())
	}

	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "Warning: not running as root, so some items were not checked. Run with sudo.")
	}
	report := checks.Run(ctx, opts, nil)
	code := report.ExitCode()
	if ctx.Err() != nil {
		code = 130
	}
	if asText {
		output.Text(os.Stdout, report, threshold)
	} else if err := output.JSON(os.Stdout, report); err != nil {
		fmt.Fprintln(os.Stderr, "Cannot write JSON:", err)
		code = failedOutput(code)
	}
	return saveReport(outPath, report, code)
}
