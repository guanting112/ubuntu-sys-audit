package fleet

import (
	"strings"
	"testing"
	"time"

	"ubuntu-sys-audit/internal/model"
)

// earlierScan is scan, dated a week before.
func earlierScan(host string, findings ...model.Finding) *model.Report {
	r := scan(host, findings...)
	r.ScannedAt = now.Add(-7 * 24 * time.Hour)
	return r
}

func checked(f model.Finding, check string) model.Finding {
	f.Check = check
	return f
}

func changesFor(res *Result, host string) *HostChanges {
	for i := range res.Changes {
		if res.Changes[i].Hostname == host {
			return &res.Changes[i]
		}
	}
	return nil
}

func keys(cs []Change) string {
	var out []string
	for _, c := range cs {
		what := c.Key
		if what == "" {
			what = c.Title
		}
		out = append(out, c.Severity.String()+" "+c.ID+" "+what)
	}
	return strings.Join(out, " | ")
}

// The reason for keys: a new listening port on an Info list must show, while
// a restarted service, which only changes PIDs in the evidence, must not.
func TestNewKeyInAListShowsAsAChange(t *testing.T) {
	listeners := func(pidSSH, pidNginx string, extra ...string) model.Finding {
		f := finding("network.listeners", model.Info, "Listening ports")
		f.Evidence = append([]string{
			"tcp  0.0.0.0:22   pid=" + pidSSH + " uid=0 sshd exe=/usr/sbin/sshd",
			"tcp  0.0.0.0:443  pid=" + pidNginx + " uid=0 nginx exe=/usr/sbin/nginx",
		}, extra...)
		f.Keys = []string{"tcp 0.0.0.0:22 uid=0 sshd exe=/usr/sbin/sshd", "tcp 0.0.0.0:443 uid=0 nginx exe=/usr/sbin/nginx"}
		if len(extra) > 0 {
			f.Keys = append(f.Keys, "tcp 0.0.0.0:4444 uid=0 nc exe=/usr/bin/nc.openbsd")
		}
		return f
	}
	old, cur := t.TempDir(), t.TempDir()
	write(t, old, "a.json", earlierScan("web-01", listeners("812", "901")))
	write(t, old, "b.json", earlierScan("web-02", listeners("700", "701")))
	write(t, cur, "a.json", scan("web-01", listeners("4410", "4502", "tcp  0.0.0.0:4444 pid=5000 uid=0 nc exe=/usr/bin/nc.openbsd")))
	write(t, cur, "b.json", scan("web-02", listeners("9000", "9001")))

	res := run(t, Options{Paths: []string{cur}, Baseline: []string{old}})
	a := changesFor(res, "web-01")
	if a == nil || keys(a.Added) != "info network.listeners tcp 0.0.0.0:4444 uid=0 nc exe=/usr/bin/nc.openbsd" || len(a.Removed) != 0 {
		t.Fatalf("web-01 should show exactly the new port: %+v", a)
	}
	if b := changesFor(res, "web-02"); b == nil || len(b.Added)+len(b.Removed) != 0 {
		t.Fatalf("web-02 only restarted its services: %+v", b)
	}
	if g := groupOf(res, "network.listeners"); g == nil || g.Entries[0].Since != "changed" || g.Entries[1].Since != "" {
		t.Errorf("web-01's list changed and web-02's did not: %+v", g)
	}
	out := text(res, TextOptions{MinSeverity: model.Medium})
	for _, want := range []string{
		"Changes since the earlier reports",
		"+ [Info] network.listeners: tcp 0.0.0.0:4444 uid=0 nc exe=/usr/bin/nc.openbsd",
		"web-02: no change, against",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
	// An Info change is drift worth seeing, but it is not a finding to act on.
	if got := res.ExitCode(); got != 0 {
		t.Errorf("exit %d, want 0: changes do not set the exit code", got)
	}
}

func TestSeverityChangeAndResolvedFindingsShow(t *testing.T) {
	old, cur := t.TempDir(), t.TempDir()
	write(t, old, "a.json", earlierScan("web-01",
		finding("ssh.root_login", model.Info, "Root can log in over SSH with keys only"),
		finding("packages.pending", model.High, "Security updates not yet installed (2)"),
		finding("integrity.preload", model.OK, "/etc/ld.so.preload does not exist")))
	write(t, cur, "a.json", scan("web-01",
		finding("ssh.root_login", model.High, "Root can log in over SSH with a password"),
		finding("packages.pending", model.OK, "No pending security updates"),
		finding("integrity.preload", model.Critical, "/etc/ld.so.preload has entries", "/usr/lib/libx.so")))

	res := run(t, Options{Paths: []string{cur}, Baseline: []string{old}})
	hc := changesFor(res, "web-01")
	if got, want := keys(hc.Added), "critical integrity.preload /usr/lib/libx.so | high ssh.root_login Root can log in over SSH with a password"; got != want {
		t.Errorf("added = %s\n want %s", got, want)
	}
	if got, want := keys(hc.Removed), "high packages.pending Security updates not yet installed (2) | info ssh.root_login Root can log in over SSH with keys only"; got != want {
		t.Errorf("removed = %s\n want %s", got, want)
	}
	if g := groupOf(res, "integrity.preload"); g == nil || g.Entries[0].Since != "new" {
		t.Errorf("a finding that went from passed to critical is new: %+v", g)
	}
}

// When a check does not finish, its findings are missing, not resolved.
func TestUnfinishedCheckDoesNotReadAsResolved(t *testing.T) {
	suid := checked(finding("filesystem.suid_critical", model.Critical, "Dangerous SUID/SGID files (1)", "/usr/bin/find"), "filesystem.walk")
	key := checked(finding("ssh.keys", model.Info, "SSH authorized keys (1)", "deploy ssh-ed25519 SHA256:abc"), "ssh.keys")
	timeout := checked(model.Finding{ID: "filesystem.walk.timeout", Category: model.CatFilesystem, Severity: model.Skipped, Title: "SUID: not finished"}, "filesystem.walk")

	old, cur := t.TempDir(), t.TempDir()
	write(t, old, "a.json", earlierScan("web-01", suid, key))
	write(t, cur, "a.json", scan("web-01", timeout))

	hc := changesFor(run(t, Options{Paths: []string{cur}, Baseline: []string{old}}), "web-01")
	if hc.Uncompared != 1 {
		t.Errorf("the SUID file was not looked at again, so it is not gone: %+v", hc)
	}
	if got := keys(hc.Removed); got != "info ssh.keys deploy ssh-ed25519 SHA256:abc" {
		t.Errorf("the key's check ran, so the key is gone: %s", got)
	}
	if got := keys(hc.Added); got != "skipped filesystem.walk.timeout SUID: not finished" {
		t.Errorf("the unfinished check itself is new: %s", got)
	}
	out := text(run(t, Options{Paths: []string{cur}, Baseline: []string{old}}), TextOptions{MinSeverity: model.Medium})
	if !strings.Contains(out, "1 item from the earlier report could not be compared") {
		t.Errorf("the text should say what was not compared:\n%s", out)
	}

	// The same holds when the check reports an error without an unchecked item.
	failed := scan("web-01")
	failed.Checks = []model.CheckResult{{ID: "ssh.keys"}, {ID: "filesystem.walk", Error: "internal error"}}
	cur = t.TempDir()
	write(t, cur, "a.json", failed)
	hc = changesFor(run(t, Options{Paths: []string{cur}, Baseline: []string{old}}), "web-01")
	if hc.Uncompared != 1 || len(hc.Removed) != 1 {
		t.Errorf("an errored check's findings are uncompared: %+v", hc)
	}
}

func TestReportWithoutKeysIsComparedAsAWhole(t *testing.T) {
	before := earlierScan("web-01", finding("ssh.keys", model.Info, "SSH authorized keys (1)", "deploy ssh-ed25519 SHA256:abc"))
	before.SchemaVersion = 0
	before.Findings[0].Keys = nil
	old, cur := t.TempDir(), t.TempDir()
	write(t, old, "a.json", before)
	write(t, cur, "a.json", scan("web-01",
		finding("ssh.keys", model.Info, "SSH authorized keys (2)", "deploy ssh-ed25519 SHA256:abc", "eve ssh-ed25519 SHA256:zzz"),
		finding("ssh.service_keys", model.High, "System accounts have SSH authorized keys", "www-data ssh-ed25519 SHA256:zzz")))

	res := run(t, Options{Paths: []string{cur}, Baseline: []string{old}})
	hc := changesFor(res, "web-01")
	if !hc.Coarse {
		t.Fatal("a comparison with a report that has no keys is coarse")
	}
	if got := keys(hc.Added); got != "high ssh.service_keys System accounts have SSH authorized keys" {
		t.Errorf("only the new finding shows, not every key of the old one: %s", got)
	}
	if out := text(res, TextOptions{MinSeverity: model.Medium}); !strings.Contains(out, "Compared finding by finding") {
		t.Errorf("the text should say the comparison is coarse:\n%s", out)
	}
}

func TestComparisonNeedsAnEarlierReportOfTheSameKind(t *testing.T) {
	old, cur := t.TempDir(), t.TempDir()
	write(t, old, "a.json", earlierScan("web-01"))
	newer := scan("web-02")
	newer.ScannedAt = now
	write(t, old, "b.json", newer)
	lookup := earlierScan("web-03")
	lookup.Checks = []model.CheckResult{{ID: "cve.lookup"}}
	write(t, old, "c.json", lookup)
	write(t, old, "d.json", earlierScan("web-05"))
	write(t, old, "broken.json", "not a report")

	oldest := earlierScan("web-01", finding("ssh.root_login", model.High, "Root can log in over SSH with a password"))
	oldest.ScannedAt = now.Add(-30 * 24 * time.Hour)
	write(t, old, "a-older.json", oldest)

	for _, h := range []string{"web-01", "web-02", "web-03", "web-04"} {
		write(t, cur, h+".json", scan(h))
	}
	res := run(t, Options{Paths: []string{cur}, Baseline: []string{old}})
	want := map[string]string{
		"web-01": "",
		"web-02": "the earlier reports of this host are not older than this one",
		"web-03": "one report is a --cve lookup and the other a scan, so they cannot be compared",
		"web-04": "no earlier report",
	}
	for host, note := range want {
		hc := changesFor(res, host)
		if hc == nil || hc.Note != note {
			t.Errorf("%s: note = %+v, want %q", host, hc, note)
		}
	}
	// web-01 is compared with last week's report, not the one from a month ago.
	if hc := changesFor(res, "web-01"); len(hc.Removed) != 0 || !strings.HasSuffix(hc.EarlierFile, "a.json") {
		t.Errorf("web-01 should be compared with its newest earlier report: %+v", hc)
	}
	for _, note := range []string{"in the earlier reports but not in this set: web-05", "broken.json was not used"} {
		if !hasNote(res, note) {
			t.Errorf("missing note %q in %q", note, res.Notes)
		}
	}
	if got := res.ExitCode(); got != 0 {
		t.Errorf("exit %d, want 0: an unreadable earlier report costs a comparison, not today's result", got)
	}
}

func TestLongListOfChangesIsCutShort(t *testing.T) {
	var lines []string
	for i := 0; i < 40; i++ {
		lines = append(lines, "/etc/cron.d/job-"+strings.Repeat("x", i+1))
	}
	old, cur := t.TempDir(), t.TempDir()
	write(t, old, "a.json", earlierScan("web-01"))
	write(t, cur, "a.json", scan("web-01", finding("persistence.unowned", model.Info, "Scheduled and startup items that belong to no package (40)", lines...)))
	res := run(t, Options{Paths: []string{cur}, Baseline: []string{old}})
	if n := len(changesFor(res, "web-01").Added); n != 40 {
		t.Fatalf("the JSON keeps every change, got %d", n)
	}
	out := text(res, TextOptions{MinSeverity: model.Medium})
	if strings.Count(out, "+ [Info] persistence.unowned") != maxChangeLines+1 || !strings.Contains(out, "persistence.unowned: and 28 more") {
		t.Errorf("the text should stop after %d lines and count the rest:\n%s", maxChangeLines, out)
	}
}

func TestIDFilterAppliesToChanges(t *testing.T) {
	old, cur := t.TempDir(), t.TempDir()
	write(t, old, "a.json", earlierScan("web-01"))
	write(t, cur, "a.json", scan("web-01",
		finding("ssh.keys", model.Info, "SSH authorized keys (1)", "eve ssh-ed25519 SHA256:zzz"),
		finding("network.listeners", model.Info, "Listening ports", "tcp 0.0.0.0:4444")))
	hc := changesFor(run(t, Options{Paths: []string{cur}, Baseline: []string{old}, ID: "ssh.*"}), "web-01")
	if got := keys(hc.Added); got != "info ssh.keys eve ssh-ed25519 SHA256:zzz" {
		t.Errorf("added = %s", got)
	}
}
