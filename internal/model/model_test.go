package model

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestSanitizeNeutralizesTerminalEscapes(t *testing.T) {
	cases := map[string]string{
		"plain name":            "plain name",
		"evil\x1b[2Jname":       `evil\x1b[2Jname`,
		"\x1b]52;c;AAAA\x07":    `\x1b]52;c;AAAA\x07`,
		"a‮b":                   `a\x202eb`,
		"中文路徑":                  "中文路徑",
		"\u009b31m":             `\x9b31m`,
		"\x9b31m":               "\\ufffd31m",
		"keep\ttabs\nand lines": "keep\ttabs\nand lines",
		"bad\xffbyte":           "bad\\ufffdbyte",
	}
	for in, want := range cases {
		if got := Sanitize(in); got != want {
			t.Errorf("Sanitize(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRedactMasksCredentials(t *testing.T) {
	cases := []struct{ in, leak string }{
		{"mysql --password=hunter2 -u root", "hunter2"},
		{"app --token abc123def", "abc123def"},
		{"curl https://bob:s3cret@example.com/x", "s3cret"},
		{"API_KEY=zzzyyy ./run", "zzzyyy"},
		{`password: "two words"`, "two words"},
		{"root:$6$abcdefgh$AAAABBBBCCCCDDDD:19000", "AAAABBBBCCCCDDDD"},
		{"root:$y$j9T$saltsalt$hashhashhash:19000", "hashhashhash"},
		{"0 1 * * * mysqldump -uroot -pS3CRET1 db", "S3CRET1"},
		{"/usr/bin/mysql --user=root -pS3CRET2", "S3CRET2"},
		{"PGPASSWORD=S3CRET3 pg_dump x", "S3CRET3"},
		{"DBPASS=S3CRET4 ./run", "S3CRET4"},
		{"MYSQL_PWD=S3CRET5 mysql", "S3CRET5"},
		{"curl -u admin:S3CRET6 http://h/", "S3CRET6"},
		{"curl --user admin:S3CRET7 http://h/", "S3CRET7"},
		{`curl -H "Authorization: Bearer S3CRET8" http://h/`, "S3CRET8"},
		{"sshpass -p S3CRET9 ssh host", "S3CRET9"},
		{"redis-cli -h db -a S3CRETA ping", "S3CRETA"},
		{`{"password": "S3CRETB"}`, "S3CRETB"},
	}
	for _, c := range cases {
		if got := Redact(c.in); strings.Contains(got, c.leak) {
			t.Errorf("Redact(%q) = %q still contains %q", c.in, got, c.leak)
		}
	}
	for _, benign := range []string{
		"nginx: worker process", "www-data ALL=(ALL) NOPASSWD:ALL", "PasswordAuthentication no",
		"Cannot read /etc/passwd: permission denied", "ssh -p 2222 host", "mkdir -p /var/tmp/x",
		"alice  uid=1000  shell=/bin/bash  password locked", "curl -fsSL https://example.com/a",
		"spec_store_bypass: Vulnerable", "proxy_bypass=localhost", "BYPASS = on",
	} {
		if got := Redact(benign); got != benign {
			t.Errorf("Redact changed benign text: %q -> %q", benign, got)
		}
	}
	if got := Redact("DB_PASSWORD=hunter2 ./app"); strings.Contains(got, "hunter2") {
		t.Errorf("underscore prefixed keyword leaked: %q", got)
	}
}

func TestCleanFindingFlattensSingleLineFields(t *testing.T) {
	f := CleanFinding(Finding{
		Title:    "x\ny\x1b[31m",
		Evidence: []string{"a\nb"},
	})
	if strings.Contains(f.Title, "\n") || strings.Contains(f.Title, "\x1b") {
		t.Errorf("title not flattened: %q", f.Title)
	}
	if strings.Contains(f.Evidence[0], "\n") {
		t.Errorf("evidence not flattened: %q", f.Evidence[0])
	}
}

func TestExitCode(t *testing.T) {
	cases := []struct {
		name     string
		findings []Finding
		want     int
	}{
		{"clean", []Finding{{Severity: Info}, {Severity: OK}}, 0},
		{"skipped because the operator asked", []Finding{{Severity: OK}, {Severity: Skipped, Requested: true}}, 0},
		{"medium", []Finding{{Severity: Medium}}, 1},
		{"medium and a requested skip", []Finding{{Severity: Medium}, {Severity: Skipped, Requested: true}}, 1},
		{"could not check", []Finding{{Severity: OK}, {Severity: Skipped}}, 3},
		{"incomplete outranks medium", []Finding{{Severity: Medium}, {Severity: Skipped}}, 3},
		{"high outranks incomplete", []Finding{{Severity: High}, {Severity: Skipped}}, 2},
		{"critical", []Finding{{Severity: Critical}}, 2},
	}
	for _, c := range cases {
		r := Report{Findings: c.findings}
		r.Finalize()
		if got := r.ExitCode(); got != c.want {
			t.Errorf("%s: exit %d, want %d", c.name, got, c.want)
		}
	}
	r := Report{Findings: []Finding{{Severity: Info}, {Severity: High}}}
	r.Finalize()
	if r.Findings[0].Severity != High {
		t.Errorf("findings not sorted by severity: %+v", r.Findings[0])
	}
}

func TestSeverityReadsBackWhatItWrites(t *testing.T) {
	for _, sev := range AllSeverities {
		b, err := json.Marshal(sev)
		if err != nil {
			t.Fatal(err)
		}
		var got Severity
		if err := json.Unmarshal(b, &got); err != nil || got != sev {
			t.Errorf("%s: read back %v, err %v", b, got, err)
		}
	}
	// A level this version does not know must not be guessed at: read as the
	// zero value it would be critical, and as anything else it could hide one.
	for _, bad := range []string{`"catastrophic"`, `""`, `2`, `null`, `"evil\u001b[2J"`} {
		got := High
		err := json.Unmarshal([]byte(bad), &got)
		if err == nil {
			t.Errorf("%s: read as %v, want an error", bad, got)
		} else if strings.ContainsRune(err.Error(), 0x1b) {
			t.Errorf("%s: the error carries the escape sequence: %q", bad, err)
		}
	}
}

func TestParseCVEList(t *testing.T) {
	got, err := ParseCVEList("cve-2024-6387, CVE-2026-98432 CVE-2024-6387")
	if err != nil || !reflect.DeepEqual(got, []string{"CVE-2024-6387", "CVE-2026-98432"}) {
		t.Errorf("got %v, %v", got, err)
	}
	for _, bad := range []string{"", " , ", "CVE-24-1", "USN-1234-1", "CVE-2024-6387;rm"} {
		if _, err := ParseCVEList(bad); err == nil {
			t.Errorf("%q should be rejected", bad)
		}
	}
}

func TestCVEIDsKeepsOnlyCVEs(t *testing.T) {
	got := CVEIDs([]string{"CVE-2026-0002", "GHSA-xxxx-yyyy-zzzz", "", "cve-2026-0001"}, []string{"CVE-2026-0002", "GO-2026-1"})
	if want := []string{"CVE-2026-0001", "CVE-2026-0002"}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	if got := CVEIDs(nil, []string{"GHSA-1"}); got != nil {
		t.Errorf("no CVE IDs should give no list, so the field is left out: %v", got)
	}
}

func TestSortedSet(t *testing.T) {
	if got, want := SortedSet([]string{"b", "", "a", "b"}), []string{"a", "b"}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	in := []string{"b", "a"}
	SortedSet(in)
	if in[0] != "b" {
		t.Error("the input must not be reordered: evidence stays in the check's order")
	}
}

// A report read back from a file is cleaned again. That is only safe to do
// to every report if cleaning a clean one changes nothing.
func TestCleanReportIsSafeToRepeatAndRecounts(t *testing.T) {
	r := Report{
		Tool: ToolName, Version: "v1\x1b[2J",
		Host: Host{Hostname: "web\x1b]0;x\x07", Kernel: "6.8\n"},
		// What the file claims, which the findings below contradict.
		Summary: Summary{OK: 50},
		Findings: []Finding{
			{ID: "a.b", Check: "a\x1b", Category: "accounts", Severity: Critical, Title: "t\nu",
				Evidence: []string{"password=hunter2 \x1b[31m"}, Keys: []string{"k\x1b"}, CVEs: []string{"CVE-2026-1\x07"}, Refs: []string{"https://x\x1b"}},
			{ID: "c.d", Severity: Skipped},
		},
		Stack:     []StackItem{{Name: "PostgreSQL\x1b", Listen: []string{"0.0.0.0:5432\x1b"}}},
		Inventory: []InventoryItem{{Name: "nginx\x1b"}},
		Checks:    []CheckResult{{ID: "a\x1b", Error: "boom\x1b"}},
	}
	CleanReport(&r)
	if r.Summary.Critical != 1 || r.Summary.OK != 0 || !r.Incomplete || r.ExitCode() != 2 {
		t.Errorf("the summary must be recounted from the findings: %+v incomplete=%v", r.Summary, r.Incomplete)
	}
	once, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if bytes := string(once); strings.Contains(bytes, `\u001b`) || strings.Contains(bytes, `\u0007`) || strings.Contains(bytes, "hunter2") {
		t.Errorf("escape sequences or a secret survived: %s", bytes)
	}
	CleanReport(&r)
	twice, _ := json.Marshal(r)
	if string(once) != string(twice) {
		t.Errorf("cleaning twice changed the report:\n%s\n%s", once, twice)
	}
}
