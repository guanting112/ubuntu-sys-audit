package checks

import (
	"reflect"
	"strings"
	"testing"

	"ubuntu-sys-audit/internal/model"
)

func TestParseModuleInstallBlocks(t *testing.T) {
	blocked := map[string]bool{}
	parseModuleInstallBlocks(strings.Join([]string{
		"blacklist tls", // stops a load by alias only
		"# install sctp /bin/false",
		"install rds /bin/false",
		"install tipc /usr/bin/true",
		"install dccp /sbin/modprobe --ignore-install dccp", // still loads it
	}, "\n"), blocked)
	if want := map[string]bool{"rds": true, "tipc": true}; !reflect.DeepEqual(blocked, want) {
		t.Errorf("got %v, want %v", blocked, want)
	}
}

func TestAssessKTLS(t *testing.T) {
	const dep = "kernel/net/ipv4/tcp_bbr.ko.zst:\nkernel/net/tls/tls.ko.zst:\nkernel/drivers/net/bonding/bonding.ko.zst: kernel/net/tls/tls.ko.zst\n"
	const other = "kernel/net/ipv4/tcp_bbr.ko:\nkernel/drivers/net/bonding/bonding.ko: kernel/net/tls/tls.ko\n"
	for _, c := range []struct {
		name                          string
		modules, dep, builtin         string
		blocked, blacklisted, noLoads bool
		want                          ktlsState
		exposed                       bool
	}{
		{name: "on disk", dep: dep, want: ktlsState{OnDisk: true}, exposed: true},
		{name: "loaded and idle", modules: "tls 155648 0 - Live 0x0000000000000000\n", dep: dep, want: ktlsState{Loaded: true, OnDisk: true}, exposed: true},
		{name: "loaded with connections", modules: "tls 155648 3 - Live 0x0\n", dep: dep, want: ktlsState{Loaded: true, UsedBy: "open connections", OnDisk: true}, exposed: true},
		{name: "held by a module", modules: "bonding 1 0 - Live 0x0\ntls 155648 1 bonding, Live 0x0\n", dep: dep, want: ktlsState{Loaded: true, UsedBy: "bonding", OnDisk: true}, exposed: true},
		{name: "install rule", dep: dep, blocked: true, blacklisted: true, want: ktlsState{OnDisk: true, Blocked: true}},
		{name: "blacklist only", dep: dep, blacklisted: true, want: ktlsState{OnDisk: true, Blacklisted: true}, exposed: true},
		{name: "loaded before the rule", modules: "tls 155648 0 - Live 0x0\n", dep: dep, blocked: true, want: ktlsState{Loaded: true, OnDisk: true, Blocked: true}, exposed: true},
		{name: "module loading off", dep: dep, noLoads: true, want: ktlsState{OnDisk: true, Blocked: true}},
		{name: "built in", builtin: "kernel/net/tls/tls.ko\n", blocked: true, want: ktlsState{Builtin: true, Blocked: true}, exposed: true},
		// Another module's dependency list or a longer name is not the module.
		{name: "not shipped", modules: "tls_toe 1 0 - Live 0x0\n", dep: other, want: ktlsState{}},
	} {
		got := assessKTLS(c.modules, c.dep, c.builtin, c.blocked, c.blacklisted, c.noLoads)
		if got != c.want || got.exposed() != c.exposed {
			t.Errorf("%s: got %+v exposed=%v, want %+v exposed=%v", c.name, got, got.exposed(), c.want, c.exposed)
		}
	}
}

func TestKernelSeries(t *testing.T) {
	for release, want := range map[string][2]int{
		"4.15.0-213-generic": {4, 15}, "5.15.0-208-generic": {5, 15}, "7.0.0-48-generic": {7, 0}, "6.8.0-1-orbstack": {6, 8},
	} {
		if major, minor, ok := kernelSeries(release); !ok || major != want[0] || minor != want[1] {
			t.Errorf("%s: got %d.%d ok=%v", release, major, minor, ok)
		}
	}
	for _, release := range []string{"", "generic", "5.x.0-1", "5"} {
		if _, _, ok := kernelSeries(release); ok {
			t.Errorf("%q must not parse", release)
		}
	}
}

func TestKTLSFinding(t *testing.T) {
	const kernel = "5.15.0-208-generic"
	loaded := ktlsState{Loaded: true, OnDisk: true}
	loadable := ktlsState{OnDisk: true}

	// No fix released: urgent whether the module is loaded or only loadable.
	for _, s := range []ktlsState{loaded, loadable} {
		f := ktlsFinding(s, ktlsFixNone, "note.", kernel, true)
		if f.Severity != model.High || !reflect.DeepEqual(f.CVEs, []string{dirtyWrap}) || !strings.Contains(f.Title, "no kernel fix yet") ||
			!strings.Contains(f.Remediation, "install tls /bin/false") || !strings.Contains(f.Detail, "become root. note. Any local user") {
			t.Errorf("no fix, %+v: %+v", s, f)
		}
		if strings.Contains(f.Remediation, "modprobe -r") != s.Loaded {
			t.Errorf("only a loaded module needs unloading: %s", f.Remediation)
		}
	}
	f := ktlsFinding(loaded, ktlsFixMissing, "", kernel, true)
	if f.Severity != model.High || !strings.Contains(f.Title, "lacks the fix") || !strings.Contains(f.Remediation, "reboot") {
		t.Errorf("fix not running: %+v", f)
	}
	// An unknown fix status must not read as fixed. Its explanation is the
	// longest, and the detail must still fit a report line.
	longest := "This kernel matches no flavour in Ubuntu's security notices, as with mainline or custom kernels, so whether it has the fix is unknown."
	f = ktlsFinding(loadable, ktlsFixUnknown, longest, kernel, true)
	if n := len(f.Detail); n > 600 {
		t.Errorf("detail is %d characters and would be cut: %s", n, f.Detail)
	}
	if f.Severity != model.Medium || len(f.CVEs) != 1 || !strings.Contains(f.Remediation, "--cve "+dirtyWrap) {
		t.Errorf("unknown: %+v", f)
	}
	// With the fix, or outside the affected versions, it is a recommendation.
	for _, fix := range []ktlsFix{ktlsFixRunning, ktlsNotAffected} {
		f = ktlsFinding(loaded, fix, "", kernel, true)
		if f.Severity != model.Info || len(f.CVEs) != 0 || !strings.Contains(f.Title, "recommend blocking") || strings.Contains(f.Detail, "become root") {
			t.Errorf("fix %d: %+v", fix, f)
		}
	}

	// Blocked and not loaded passes, whatever the kernel.
	if f = ktlsFinding(ktlsState{OnDisk: true, Blocked: true}, ktlsFixNone, "", kernel, true); f.Severity != model.OK {
		t.Errorf("blocked: %+v", f)
	}
	if f = ktlsFinding(ktlsState{}, ktlsFixNone, "", kernel, true); f.Severity != model.OK || !strings.Contains(f.Title, "not available") {
		t.Errorf("no module: %+v", f)
	}
	// An unknown module list must not read as a pass.
	if f = ktlsFinding(ktlsState{}, ktlsFixNone, "", kernel, false); f.Severity != model.Info || !strings.Contains(f.Detail, "not assessed") {
		t.Errorf("unknown module list: %+v", f)
	}

	// The rule does not unload a module that was loaded before it.
	f = ktlsFinding(ktlsState{Loaded: true, OnDisk: true, Blocked: true}, ktlsFixNone, "", kernel, true)
	if f.Severity != model.High || !strings.Contains(f.Title, "blocked but still loaded") || !strings.Contains(f.Remediation, "modprobe -r tls") || strings.Contains(f.Remediation, "install tls") {
		t.Errorf("loaded before the rule: %+v", f)
	}
	f = ktlsFinding(ktlsState{OnDisk: true, Blacklisted: true}, ktlsFixNone, "", kernel, true)
	if f.Severity != model.High || !strings.Contains(strings.Join(f.Evidence, "\n"), "blacklist tls is set") {
		t.Errorf("blacklist only: %+v", f)
	}
	f = ktlsFinding(ktlsState{Loaded: true, UsedBy: "bonding", OnDisk: true}, ktlsFixNone, "", kernel, true)
	if f.Evidence[0] != "tls module: loaded, in use by bonding" || !strings.Contains(f.Remediation, "find out what needs it first") {
		t.Errorf("in use: %+v", f)
	}
	// A built-in module cannot be blocked, so the advice must not say to.
	f = ktlsFinding(ktlsState{Builtin: true}, ktlsFixNone, "", kernel, true)
	if f.Severity != model.High || strings.Contains(f.Remediation, "install tls") || !strings.Contains(f.Remediation, "cannot be blocked") {
		t.Errorf("built in, no fix: %+v", f)
	}
	if f = ktlsFinding(ktlsState{Builtin: true}, ktlsFixRunning, "", kernel, true); f.Severity != model.Info || f.Remediation != "" || strings.Contains(f.Title, "recommend") {
		t.Errorf("built in, fixed: %+v", f)
	}
}
