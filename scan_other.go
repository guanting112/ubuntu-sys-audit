//go:build !linux

package main

import (
	"fmt"
	"os"
	"runtime"
)

// runScan stands in for the scan where it cannot exist. The scan reads /proc,
// dpkg and netlink on the host it runs on, so there is nothing for it to do
// on another system. This build is for rolling up reports.
func runScan(args []string) int {
	for _, a := range args {
		switch a {
		case "--version", "-version":
			printVersion()
			return 0
		case "-h", "--help", "-help":
			fmt.Fprint(os.Stderr, usage)
			return 0
		}
	}
	fmt.Fprintf(os.Stderr, "This is the %s build, which only has the fleet subcommand: the scan runs on the Ubuntu host it audits.\n"+
		"Copy a Linux build to the host and run it there, then roll the reports up here with: ubuntu-sys-audit fleet REPORT...\n", runtime.GOOS)
	return 64
}
