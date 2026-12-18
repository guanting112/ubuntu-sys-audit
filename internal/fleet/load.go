// Package fleet reads the JSON reports of many hosts and rolls them up: which
// hosts need attention, which hosts share a finding, what an accept list
// covers and what changed since earlier reports.
//
// It runs on the operator's machine, not on the hosts, and builds on any
// system. Reports are untrusted input: a compromised host writes its own, so
// every string is cleaned again and no count in a report is taken as given.
package fleet

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"ubuntu-sys-audit/internal/model"
)

// maxReportBytes bounds one report. A scan of a host with hundreds of findings
// writes a few hundred kilobytes.
const maxReportBytes = 64 << 20

// source is one report file.
type source struct {
	file   string
	label  string // the host name, with the file name added when hosts share it
	shared bool   // another report of the same set names the same host
	report *model.Report
}

// lookup reports whether the report came from --cve, which runs one check
// instead of the scan and cannot be compared with a full scan.
func (s *source) lookup() bool {
	return len(s.report.Checks) == 1 && s.report.Checks[0].ID == "cve.lookup"
}

// Unreadable is a file that could not be used as a report.
type Unreadable struct {
	File  string `json:"file"`
	Error string `json:"error"`
}

// expand turns the paths given on the command line into report files. A
// directory stands for the .json files directly inside it.
func expand(paths []string) (files []string, bad []Unreadable) {
	seen := map[string]bool{}
	add := func(p string) {
		if !seen[p] {
			seen[p] = true
			files = append(files, p)
		}
	}
	for _, p := range paths {
		st, err := os.Stat(p)
		if err != nil {
			bad = append(bad, Unreadable{p, reason(err)})
			continue
		}
		if !st.IsDir() {
			add(p)
			continue
		}
		entries, err := os.ReadDir(p)
		if err != nil {
			bad = append(bad, Unreadable{p, reason(err)})
			continue
		}
		var names []string
		for _, e := range entries {
			if e.Type().IsRegular() && strings.HasSuffix(e.Name(), ".json") {
				names = append(names, e.Name())
			}
		}
		if len(names) == 0 {
			bad = append(bad, Unreadable{p, "the directory holds no .json files"})
		}
		sort.Strings(names)
		for _, n := range names {
			add(filepath.Join(p, n))
		}
	}
	return files, bad
}

// reason is an error's text without the path, which the caller prints itself.
func reason(err error) string {
	var pe *os.PathError
	if errors.As(err, &pe) {
		return pe.Err.Error()
	}
	return err.Error()
}

func loadFile(path string) (*model.Report, error) {
	// Checked before opening: opening a FIFO would wait for a writer.
	st, err := os.Stat(path)
	if err != nil {
		return nil, errors.New(reason(err))
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New(reason(err))
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxReportBytes+1))
	if err != nil {
		return nil, errors.New(reason(err))
	}
	if len(b) > maxReportBytes {
		return nil, fmt.Errorf("larger than %d MB, which no scan writes", maxReportBytes>>20)
	}
	return parseReport(b)
}

// parseReport reads one report and makes it safe to print. Fields this
// version does not know are ignored, since fields may be added within a
// schema version.
func parseReport(b []byte) (*model.Report, error) {
	var doc struct {
		model.Report
		Kind string `json:"kind"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("not a report: %s", model.CleanLine(err.Error()))
	}
	r := &doc.Report
	switch {
	case doc.Kind == "fleet":
		return nil, errors.New("this is the output of the fleet subcommand, not a host's report")
	case r.Tool != model.ToolName:
		return nil, errors.New("not an ubuntu-sys-audit report")
	case r.SchemaVersion > model.SchemaVersion:
		return nil, fmt.Errorf("written with report schema %d, and this version reads up to %d: use a newer ubuntu-sys-audit here", r.SchemaVersion, model.SchemaVersion)
	case r.SchemaVersion < 0:
		return nil, errors.New("not a report: negative schema version")
	}
	model.CleanReport(r)
	return r, nil
}

// load reads every file. Hosts that share a name keep separate rows, told
// apart by file name: a report names its own host, so two of them claiming
// one name is something to show, not to settle silently.
func load(paths []string) ([]*source, []Unreadable) {
	files, bad := expand(paths)
	var out []*source
	for _, file := range files {
		r, err := loadFile(file)
		if err != nil {
			bad = append(bad, Unreadable{file, err.Error()})
			continue
		}
		// From here on the path is only printed.
		out = append(out, &source{file: model.CleanLine(file), report: r})
	}
	count := map[string]int{}
	for _, s := range out {
		count[s.report.Host.Hostname]++
	}
	for _, s := range out {
		s.label = hostName(s.report)
		if count[s.report.Host.Hostname] > 1 {
			s.shared = true
			s.label += " (" + filepath.Base(s.file) + ")"
		}
	}
	for i := range bad {
		bad[i].File = model.CleanLine(bad[i].File)
		bad[i].Error = model.CleanLine(bad[i].Error)
	}
	return out, bad
}

func hostName(r *model.Report) string {
	if r.Host.Hostname == "" {
		return "(no host name)"
	}
	return r.Host.Hostname
}
