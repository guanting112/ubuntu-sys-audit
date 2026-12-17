package checks

import (
	"reflect"
	"strings"
	"testing"

	"ubuntu-sys-audit/internal/model"
	"ubuntu-sys-audit/internal/procinfo"
)

func TestStableLineDropsWhatChangesBetweenScans(t *testing.T) {
	cases := map[string]string{
		// Sockets and processes are labelled by procinfo with their PID.
		"tcp  0.0.0.0:22                   pid=1 uid=0 systemd exe=/usr/lib/systemd/systemd":   "tcp 0.0.0.0:22 uid=0 systemd exe=/usr/lib/systemd/systemd",
		"pid=4410 uid=33 nginx exe=/usr/sbin/nginx (deleted)  command: nginx: worker process":  "uid=33 nginx exe=/usr/sbin/nginx (deleted) command: nginx: worker process",
		"e2etun0 (tun) held by pid=529 uid=0 vpn exe=/var/tmp/vpn":                             "e2etun0 (tun) held by uid=0 vpn exe=/var/tmp/vpn",
		"caddy 2.6.4  [self-compiled]  running pid 459, /opt/caddy/caddy  built with go1.20":   "caddy 2.6.4 [self-compiled] /opt/caddy/caddy built with go1.20",
		"libssl.so.3 (deleted): sshd (pid 812)":                                                "libssl.so.3 (deleted): sshd",
		"[apt hook] /etc/apt/apt.conf.d/02autoremove-postgresql (modified in the last 7 days)": "[apt hook] /etc/apt/apt.conf.d/02autoremove-postgresql",
		"(modified in the last 7 days) /etc/systemd/system/e2e.service -> /bin/true":           "/etc/systemd/system/e2e.service -> /bin/true",
		"(modified in the last 1 day) /etc/systemd/system/e2e.service -> /bin/true":            "/etc/systemd/system/e2e.service -> /bin/true",
		// A UDP port the kernel picked changes each time the program asks.
		"udp  0.0.0.0:36682                pid=77 uid=101 systemd-timesyn exe=/usr/lib/systemd/systemd-timesyncd": "udp 0.0.0.0:* uid=101 systemd-timesyn exe=/usr/lib/systemd/systemd-timesyncd",
		"udp6 [::]:60999                   pid=9 uid=0 avahi-daemon exe=/usr/sbin/avahi-daemon":                   "udp6 [::]:* uid=0 avahi-daemon exe=/usr/sbin/avahi-daemon",
		"udp  0.0.0.0:32768": "udp 0.0.0.0:*",
		// A port someone chose stays, and so does every TCP port.
		"udp  0.0.0.0:5353                 pid=9 uid=0 avahi-daemon exe=/usr/sbin/avahi-daemon": "udp 0.0.0.0:5353 uid=0 avahi-daemon exe=/usr/sbin/avahi-daemon",
		"udp  0.0.0.0:32767                pid=9 uid=0 x exe=/x":                                "udp 0.0.0.0:32767 uid=0 x exe=/x",
		"udp  0.0.0.0:61000                pid=9 uid=0 mosh-server exe=/usr/bin/mosh-server":    "udp 0.0.0.0:61000 uid=0 mosh-server exe=/usr/bin/mosh-server",
		"tcp  127.0.0.1:41233              pid=5 uid=0 containerd exe=/usr/bin/containerd":      "tcp 127.0.0.1:41233 uid=0 containerd exe=/usr/bin/containerd",
		"e2e: udp 0.0.0.0:40000 is open":                                                        "e2e: udp 0.0.0.0:40000 is open",
		// What only looks like a PID stays.
		"web1: pid=host, privileged":                          "web1: pid=host, privileged",
		"/etc/sudoers.d/web: www-data ALL=(ALL) NOPASSWD:ALL": "/etc/sudoers.d/web: www-data ALL=(ALL) NOPASSWD:ALL",
		"/var/run/rapid 99":                                   "/var/run/rapid 99",
		"/etc/anacrontab: 1\t10\te2e.job\t/var/tmp/p/job":     "/etc/anacrontab: 1 10 e2e.job /var/tmp/p/job",
	}
	for in, want := range cases {
		if got := stableLine(in, defaultPorts); got != want {
			t.Errorf("stableLine(%q)\n  got  %q\n  want %q", in, got, want)
		}
	}
}

// The evidence formats with a PID are written elsewhere, so this fails when
// one of them changes shape without stableLine following.
func TestStableLineFollowsTheProcessLabel(t *testing.T) {
	a := &procinfo.Process{PID: 812, UID: 0, Comm: "sshd", Exe: "/usr/sbin/sshd"}
	b := &procinfo.Process{PID: 4410, UID: 0, Comm: "sshd", Exe: "/usr/sbin/sshd"}
	if stableLine(a.Label(), defaultPorts) != stableLine(b.Label(), defaultPorts) {
		t.Errorf("the same program under two PIDs must give one key: %q and %q", stableLine(a.Label(), defaultPorts), stableLine(b.Label(), defaultPorts))
	}
	if key := stableLine(a.Label(), defaultPorts); !strings.Contains(key, "sshd") || !strings.Contains(key, "/usr/sbin/sshd") || strings.Contains(key, "812") {
		t.Errorf("the key should keep the program and lose the PID: %q", key)
	}
}

// The host's own setting decides which ports the kernel hands out.
func TestStableLineUsesTheHostsPortRange(t *testing.T) {
	wide := portRange{1024, 65535}
	if got := stableLine("udp 0.0.0.0:5353 uid=0 x exe=/x", wide); got != "udp 0.0.0.0:* uid=0 x exe=/x" {
		t.Errorf("a port inside the host's range kept its number: %q", got)
	}
	if got := stableLine("udp 0.0.0.0:1023 uid=0 x exe=/x", wide); got != "udp 0.0.0.0:1023 uid=0 x exe=/x" {
		t.Errorf("a port below the host's range lost its number: %q", got)
	}
}

func TestWithKeys(t *testing.T) {
	listed := finding("network.listeners", model.CatNetwork, model.Info, "Listening ports (2)")
	listed.Evidence = []string{
		"tcp  0.0.0.0:443   pid=901 uid=33 nginx exe=/usr/sbin/nginx",
		"tcp  0.0.0.0:22    pid=812 uid=0 sshd exe=/usr/sbin/sshd",
		"tcp  0.0.0.0:443   pid=902 uid=33 nginx exe=/usr/sbin/nginx",
	}
	got := withKeys(listed, defaultPorts)
	want := []string{"tcp 0.0.0.0:22 uid=0 sshd exe=/usr/sbin/sshd", "tcp 0.0.0.0:443 uid=33 nginx exe=/usr/sbin/nginx"}
	if !reflect.DeepEqual(got.Keys, want) {
		t.Errorf("keys = %q\n want %q: sorted, and two workers on one port are one thing", got.Keys, want)
	}
	if got.Evidence[0] != listed.Evidence[0] || len(got.Evidence) != 3 {
		t.Error("evidence must stay as the check wrote it")
	}

	for name, f := range map[string]model.Finding{
		"a passed item":           {ID: "network.dns53.stub", Severity: model.OK, Evidence: []string{"tcp 127.0.0.53:53 pid=1"}},
		"an unchecked item":       {ID: "cve.usn", Severity: model.Skipped, Evidence: []string{"x"}},
		"a finding with no lines": {ID: "ssh.password_auth", Severity: model.Medium},
		"an advisory list":        {ID: "cve.pkg.openssl", Severity: model.High, Evidence: []string{"USN-1-1"}},
		"upstream advisories":     {ID: "web.caddy.upstream", Severity: model.High, Evidence: []string{"GO-2026-1"}},
		"login history":           {ID: "accounts.ssh_failed", Severity: model.Info, Evidence: []string{"203.0.113.9  412 attempts"}},
		"a time window":           {ID: "web.shell.recent", Severity: model.Info, Evidence: []string{"/var/www/a.php  2026-12-15 00:04"}},
		"the host's vital signs":  {ID: "system.os", Severity: model.Info, Evidence: []string{"Uptime: 3d"}},
		"a nested unkeyed ID":     {ID: "system.kernel", Severity: model.Info, Evidence: []string{"Linux version 6.8"}},
	} {
		if keys := withKeys(f, defaultPorts).Keys; keys != nil {
			t.Errorf("%s (%s) should get no keys, got %q", name, f.ID, keys)
		}
	}

	// Only the listed IDs and what is under a dotted prefix are left out.
	for _, id := range []string{"system.kernel.stale", "cvelike.x", "packages.sources", "accounts.summary", "process.temp_exe"} {
		if isUnkeyed(id) {
			t.Errorf("%s should get keys", id)
		}
	}

	own := model.Finding{ID: "stack.eol", Severity: model.High, Evidence: []string{"PostgreSQL 11.22, running"}, Keys: []string{"postgresql 11"}}
	if got := withKeys(own, defaultPorts).Keys; !reflect.DeepEqual(got, []string{"postgresql 11"}) {
		t.Errorf("keys a check sets itself are kept: %q", got)
	}
}
