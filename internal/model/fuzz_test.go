package model

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// assertTerminalSafe fails when out could still drive a terminal: invalid
// UTF-8, or a control character, escape or bidi override left in it.
func assertTerminalSafe(t *testing.T, in, out string) {
	t.Helper()
	if !utf8.ValidString(out) {
		t.Fatalf("output is not valid UTF-8: %q -> %q", in, out)
	}
	if i := strings.IndexFunc(out, unsafeRune); i >= 0 {
		r, _ := utf8.DecodeRuneInString(out[i:])
		t.Fatalf("%U left at byte %d: %q -> %q", r, i, in, out)
	}
}

// FuzzSanitize feeds Sanitize what a hostile file or process name may hold.
// Nothing that reaches the terminal may survive, and sanitizing twice must
// change nothing.
func FuzzSanitize(f *testing.F) {
	for _, s := range []string{
		"plain",
		"\x1b[31mred\x1b[0m",
		"a\x00b\x7f",
		"\xff\xfe\xe2\x80",
		"tab\tnew\nline\rreturn",
		"\xc2\x9b2J",
		string(rune(0x202e)) + "fdp.exe",
		string(rune(0xfffd)),
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		out := Sanitize(s)
		assertTerminalSafe(t, s, out)
		if again := Sanitize(out); again != out {
			t.Fatalf("not idempotent: %q -> %q -> %q", s, out, again)
		}
	})
}

// FuzzClean adds redaction and truncation, which run before and after
// Sanitize, to the same checks.
func FuzzClean(f *testing.F) {
	for _, s := range []string{
		"password=hunter2",
		"https://user:secret@example.com/x",
		"root:$6$salt$hash:19000::::::",
		strings.Repeat("é", maxLineRunes+5),
		strings.Repeat("\x1b", maxLineRunes),
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		out := Clean(s)
		assertTerminalSafe(t, s, out)
		if n := utf8.RuneCountInString(out); n > maxLineRunes+1 {
			t.Fatalf("%d runes, over the limit of %d plus the ellipsis", n, maxLineRunes)
		}
	})
}

// FuzzCleanFinding checks what a report read back from a file relies on:
// cleaning a finding once makes every field safe to print, and cleaning it
// again changes nothing, so reports can be cleaned without knowing whether
// their writer already did.
func FuzzCleanFinding(f *testing.F) {
	f.Add("accounts.uid0", "UID 0 accounts", "backdoor  shell=/bin/bash", "CVE-2026-0001")
	f.Add("a\x1b[2J", "t\nu", "password=hunter2 \x1b]0;x\x07", "k\xff")
	f.Add("x", strings.Repeat("é", maxLineRunes+5), "https://user:secret@example.com/x", "root:$6$salt$hash")
	f.Fuzz(func(t *testing.T, id, title, evidence, key string) {
		once := CleanFinding(Finding{
			ID: id, Check: id, Category: Category(id), Title: title, Detail: title, Remediation: evidence,
			Evidence: []string{evidence}, Refs: []string{key}, CVEs: []string{key}, Keys: []string{key, evidence},
		})
		fields := []string{once.ID, once.Check, string(once.Category), once.Title, once.Detail, once.Remediation,
			once.Evidence[0], once.Refs[0], once.CVEs[0], once.Keys[0], once.Keys[1]}
		for _, s := range fields {
			assertTerminalSafe(t, id+title+evidence+key, s)
		}
		for _, s := range []string{once.ID, once.Title, once.Evidence[0], once.Keys[0]} {
			if strings.Contains(s, "\n") {
				t.Fatalf("a one line field kept a line break: %q", s)
			}
		}
		copyOf := once
		copyOf.Evidence = append([]string(nil), once.Evidence...)
		copyOf.Refs = append([]string(nil), once.Refs...)
		copyOf.CVEs = append([]string(nil), once.CVEs...)
		copyOf.Keys = append([]string(nil), once.Keys...)
		twice := CleanFinding(copyOf)
		again := []string{twice.ID, twice.Check, string(twice.Category), twice.Title, twice.Detail, twice.Remediation,
			twice.Evidence[0], twice.Refs[0], twice.CVEs[0], twice.Keys[0], twice.Keys[1]}
		for i := range fields {
			if fields[i] != again[i] {
				t.Fatalf("cleaning twice changed field %d: %q -> %q", i, fields[i], again[i])
			}
		}
	})
}
