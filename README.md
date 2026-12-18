# ubuntu-sys-audit

[![build](https://github.com/guanting112/ubuntu-sys-audit/actions/workflows/release.yml/badge.svg?branch=main)](https://github.com/guanting112/ubuntu-sys-audit/actions/workflows/release.yml)
[![release](https://img.shields.io/github/v/release/guanting112/ubuntu-sys-audit?sort=semver)](https://github.com/guanting112/ubuntu-sys-audit/releases/latest)
[![license](https://img.shields.io/github/license/guanting112/ubuntu-sys-audit)](LICENSE)
[![Go version](https://img.shields.io/github/go-mod/go-version/guanting112/ubuntu-sys-audit)](go.mod)
[![build provenance: attested](https://img.shields.io/badge/provenance-attested-brightgreen?logo=github)](https://github.com/guanting112/ubuntu-sys-audit/attestations)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/guanting112/ubuntu-sys-audit/badge)](https://scorecard.dev/viewer/?uri=github.com/guanting112/ubuntu-sys-audit)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/16304/badge)](https://www.bestpractices.dev/projects/16304)
[![Ubuntu 18.04 to 26.04](https://img.shields.io/badge/Ubuntu-18.04%20%7C%2020.04%20%7C%2022.04%20%7C%2024.04%20%7C%2026.04-E95420?logo=ubuntu&logoColor=white)](#quick-start)
[![Linux amd64 and arm64](https://img.shields.io/badge/Linux-amd64%20%7C%20arm64-blue?logo=linux&logoColor=white)](#quick-start)

English | [繁體中文](README.zh-TW.md)

![Animated terminal UI: the opening screen, then a live scan of an Ubuntu host with its list of checks](docs/tui-scan.gif)

**A read-only security audit tool and CVE scanner for Ubuntu servers.**

`ubuntu-sys-audit` checks an Ubuntu 18.04, 20.04, 22.04, 24.04 or 26.04 host for missing CVE fixes, signs of compromise and risky configuration. It ships as a single static Go binary: download it, run it with sudo, and read the results in a terminal UI or as JSON. The host needs no agent, compiler or extra packages.

It helps answer questions like these, on one server or across a fleet:

- Which hosts still lack the fix for a new nginx, PHP or Linux kernel CVE?
- Does this host show signs of a backdoor, such as BPFDoor, a webshell, a reverse shell or a crypto miner?
- Who has root, sudo or SSH key access, and what is set to run at startup?
- Which hosts have pending security updates, need a reboot or run a release past its support date?
- Which databases, language runtimes and servers does each host run, and which are past their end of life?

![Terminal UI listing an Ubuntu host's security findings by severity](docs/tui-results.png)

![Terminal UI showing the tech stack of an Ubuntu host: MariaDB, nginx, Node.js, Python, Ruby, SQLite and Valkey, with where each came from, what it listens on and how long it is supported](docs/tui-stack.png)

## Highlights

- **CVE results that account for backports.** Packages and the running kernel are compared against Canonical's Ubuntu Security Notices (USN) OVAL data, including fixes available only through ESM. A patched `nginx 1.18.0` is not reported just because of its version number.
- **Read-only.** It writes no files unless you ask and never executes a program from the host, so a replaced `ps` or `ss` cannot feed it false output.
- **Nothing to install.** One static binary for amd64 or arm64, with no agent or daemon.
- **Built for fleets.** Collect JSON reports over SSH and act on the exit code. The `fleet` subcommand rolls them up: which hosts need attention, which share a finding, what changed since the last scan, and which lack the fix for a CVE.
- **Works without internet access.** Point it at a local copy of the OVAL file.
- **Gentle on production.** It runs at low CPU and idle I/O priority and uses at most 2 CPUs.
- **Verifiable releases.** GitHub Actions builds the binaries and publishes build provenance attestations.

## Quick start

Each release has two binaries that scan. Run `dpkg --print-architecture` on the host to see which one it needs:

| Output | Host | Binary |
|---|---|---|
| `amd64` | x86-64 | `ubuntu-sys-audit-linux-amd64` |
| `arm64` | 64-bit ARM | `ubuntu-sys-audit-linux-arm64` |

Other architectures, including 32-bit `armhf`, are not supported. The release also has two macOS binaries, which cannot scan: they only [roll up the reports](#roll-up-the-reports-of-many-hosts) you collected.

On amd64:

```sh
curl -fsSLO https://github.com/guanting112/ubuntu-sys-audit/releases/latest/download/ubuntu-sys-audit-linux-amd64
curl -fsSLO https://github.com/guanting112/ubuntu-sys-audit/releases/latest/download/SHA256SUMS
sha256sum --ignore-missing -c SHA256SUMS
chmod +x ubuntu-sys-audit-linux-amd64
sudo ./ubuntu-sys-audit-linux-amd64
```

On arm64:

```sh
curl -fsSLO https://github.com/guanting112/ubuntu-sys-audit/releases/latest/download/ubuntu-sys-audit-linux-arm64
curl -fsSLO https://github.com/guanting112/ubuntu-sys-audit/releases/latest/download/SHA256SUMS
sha256sum --ignore-missing -c SHA256SUMS
chmod +x ubuntu-sys-audit-linux-arm64
sudo ./ubuntu-sys-audit-linux-arm64
```

`SHA256SUMS` only catches a corrupted download, because it sits next to the binaries. To confirm a binary was built by this repository's workflow, for releases after v0.1.3:

```sh
gh attestation verify ubuntu-sys-audit-linux-amd64 -R guanting112/ubuntu-sys-audit   # amd64
gh attestation verify ubuntu-sys-audit-linux-arm64 -R guanting112/ubuntu-sys-audit   # arm64
```

Releases from v0.1.4 on also carry the same attestation as `ubuntu-sys-audit.sigstore.json`, one file for all of a release's binaries. With it, `gh` does not need a GitHub login, so you can verify on the host itself:

```sh
curl -fsSLO https://github.com/guanting112/ubuntu-sys-audit/releases/latest/download/ubuntu-sys-audit.sigstore.json
gh attestation verify ubuntu-sys-audit-linux-amd64 -R guanting112/ubuntu-sys-audit --bundle ubuntu-sys-audit.sigstore.json
```

Other examples in this README use the amd64 name. On ARM hosts, use `ubuntu-sys-audit-linux-arm64` instead.

### Scan multiple Ubuntu servers over SSH

The tool writes JSON automatically when there is no TTY, so you can collect reports over SSH:

```sh
for h in web-01 web-02 db-01; do
  ssh "$h" 'sudo "./ubuntu-sys-audit-linux-$(dpkg --print-architecture)"' > "audit-$h.json"
  echo "$h exit=$?"
done
```

`dpkg --print-architecture` runs on each host, so the loop works across amd64 and arm64 hosts as long as each one has its matching binary.

The loop requires passwordless sudo on the host. If sudo asks for a password, allocate a TTY and save the report to a file, then fetch it. A TTY would otherwise mix the password prompt into stdout:

```sh
ssh -t "$h" 'sudo "./ubuntu-sys-audit-linux-$(dpkg --print-architecture)" --json -o audit.json > /dev/null'
scp "$h:audit.json" "audit-$h.json"
```

The report has mode 0600 and its owner is set back to the user who ran sudo, so scp can fetch it directly. `-o` only creates new files, so remove an old report first. Under sudo, the directory must be one the invoking user can write to.

Use the exit code to decide what to do next:

| Code | Meaning |
| --- | --- |
| 0 | Nothing to act on |
| 1 | Medium findings |
| 2 | Critical or high findings |
| 3 | Scan incomplete: some items could not be checked, so do not treat the host as clean |
| 130 | Scan was aborted |

### Roll up the reports of many hosts

The `fleet` subcommand reads the reports you collected and answers for all hosts at once: which need attention, and which share a finding.

```sh
ubuntu-sys-audit fleet reports/                 # every *.json in the directory
ubuntu-sys-audit fleet audit-*.json --detail    # with each host's evidence
```

It runs on the machine the reports were collected to, needs no root, reads only those files and contacts no host and no server. The Linux binary has it, and each release also has `ubuntu-sys-audit-darwin-arm64` and `ubuntu-sys-audit-darwin-amd64` for a Mac. Those two hold only this subcommand.

The output for four test hosts, shortened here:

```
4 hosts: critical 2, high 35, medium 96, info 108, not checked 4

HOST       UBUNTU  CRITICAL  HIGH  MEDIUM  NOT CHECKED  ACCEPTED  SCANNED
db-01      20.04          1    16      42            1         0  2026-12-17 13:21
legacy-01  18.04          1    13      42            1         0  2026-12-17 13:19
web-02     22.04          0     5       7            1         0  2026-12-17 13:26
web-01     24.04          0     1       5            1         0  2026-12-17 13:26

Findings, medium and above
[Critical] cve.pkg.php7.2 (CVE), 1 host
    php7.2: 14 security notices missing, 40 CVEs: legacy-01
[High] cve.pkg.nodejs (CVE), 3 hosts
    nodejs: 1 security notice missing, 1 CVE: db-01, web-02
    nodejs: 6 security notices missing, 18 CVEs: legacy-01
[High] system.os.eol (System), 2 hosts
    Ubuntu 18.04 is past standard support and ESM is not enabled: legacy-01
    Ubuntu 20.04 is past standard support and ESM is not enabled: db-01
...
[Medium] ssh.password_auth (SSH), 4 hosts
    SSH allows password login: db-01, legacy-01, web-01, web-02
...
108 findings below medium not listed: --min-severity info lists them.
```

The table lists the hosts with the most urgent first. Below it, each finding appears once, with the hosts that have it. Notes point out what could mislead you: a report older than `--max-age`, a scan that did not run as root, two reports with the same hostname, or reports written by different versions.

The exit code covers all hosts together:

| Code | Meaning |
| --- | --- |
| 0 | Nothing to act on |
| 1 | Medium findings |
| 2 | Critical or high findings |
| 3 | A report could not be read, or a host was not fully checked |
| 64 | Wrong usage, or an accept list that could not be read |

`--json` writes the roll-up as JSON, with `"kind": "fleet"` to tell it from a host's report.

#### Accept what you have decided to live with

Some findings are known and intended, such as an account that must have a login shell. An accept list takes them out of the list and the exit code, and keeps them visible in a section of their own with your reason:

```json
{
  "accept": [
    {
      "id": "ssh.password_auth",
      "severity": "medium",
      "hosts": ["web-*"],
      "reason": "The support vendor logs in with a password, from the VPN only",
      "until": "2027-06-30"
    },
    {
      "id": "network.forwarding",
      "severity": "medium",
      "evidence": ["net.ipv4.ip_forward = 1"],
      "reason": "These hosts route for the container network"
    }
  ]
}
```

```sh
ubuntu-sys-audit fleet reports/ --accept accept.json
```

The two rules above took six findings off the list:

```
Accepted, not counted above
  - [Medium] network.forwarding on db-01: These hosts route for the container network
  - [Medium] network.forwarding on legacy-01: These hosts route for the container network
  - [Medium] network.forwarding on web-01: These hosts route for the container network
  - [Medium] network.forwarding on web-02: These hosts route for the container network
  - [Medium] ssh.password_auth on web-01: The support vendor logs in with a password, from the VPN
    only (until 2027-06-30)
  - [Medium] ssh.password_auth on web-02: The support vendor logs in with a password, from the VPN
    only (until 2027-06-30)
```

| Field | Meaning |
| --- | --- |
| `id` | The finding's ID. `*` stands for any text, as in `cve.pkg.*` |
| `severity` | The level the finding has now: `critical`, `high`, `medium`, `info` or `skipped`. The rule does not match the finding at another level |
| `hosts` | Hostname patterns, with `*`. Left out, the rule is for every host |
| `evidence` | Text that an evidence line must contain to be covered. `"*"` covers any line |
| `reason` | Why this is acceptable. Required, and shown in the roll-up |
| `until` | The last day the rule applies, as `YYYY-MM-DD`. Left out, it does not expire |

A rule is narrow on purpose, so that it cannot hide something new:

- A finding is accepted only when rules cover **every** evidence line. When a list such as the listening ports gains a line no rule covers, the whole finding is listed again, a note names the line, and `--detail` marks each such line with `! not covered by the accept list`.
- A rule without `evidence` accepts only a finding that has no evidence lines.
- A finding that gets worse no longer matches its rule's `severity` and comes back.
- An expired rule and, when nothing is filtered, a rule that matched nothing are pointed out in the notes.
- A field the tool does not know is an error, so a misspelled `hosts` cannot turn a rule for one host into a rule for all.

Evidence lines can hold a PID or an age. Write the part that stays the same, such as `tcp 0.0.0.0:8080` instead of the whole line.

The list is applied where you run `fleet` and never on a host. A host's report always lists everything, and someone who takes over a host cannot add to the list.

#### See what changed since the last scan

Keep the earlier reports and pass them with `--baseline`. Each host is compared with its newest earlier report:

```sh
ubuntu-sys-audit fleet reports/2026-12-17/ --baseline reports/2026-12-10/
```

Here `web-01` gained an account and a listening port since the earlier scan:

```
Changes since the earlier reports
  db-01, against 2026-12-10 10:20 (reports/2026-12-10/db-01.json)
    + [Info] network.listeners: udp 0.0.0.0:* uid=101 systemd-timesyn exe=/usr/lib/systemd/systemd-timesyncd
  legacy-01: no change, against 2026-12-10 10:19 (reports/2026-12-10/legacy-01.json)
  web-01, against 2026-12-10 10:26 (reports/2026-12-10/web-01.json)
    + [Info] accounts.summary: deploy2 uid=1001 shell=/bin/bash password locked
    + [Info] network.listeners: tcp 0.0.0.0:8088 uid=0 python3 exe=/usr/bin/python3.12
    + [Info] stack.inventory: Python 3.12.3 Ubuntu package python3.12, running, listening on 0.0.0.0:8088, judged by Ubuntu's security updates, not upstream dates
    - [Info] stack.inventory: Python 3.12.3 Ubuntu package python3.12, running, judged by Ubuntu's security updates, not upstream dates
  web-02: no change, against 2026-12-10 10:26 (reports/2026-12-10/web-02.json)
```

A `+` line is new and a `-` line is gone. The comparison is by evidence line, without the parts that differ from scan to scan, such as PIDs, so a restarted service is not a change, and a new account, authorized key, listening port, SUID file or cron entry is. In the list of findings, `new` and `changed` mark the hosts where a finding appeared or its lines changed.

- Changes do not affect the exit code. A new finding that matters counts by its own severity.
- When several reports name the same host, as with cloud images that all call themselves `localhost`, each is compared with the earlier report of the same file name. Without one it is not compared, and the list says so.
- A finding is not reported as gone when the check behind it did not finish this time. The roll-up says how many items it could not compare.
- Checks whose evidence is a count, a log excerpt or downloaded data, such as failed logins and the CVE checks, are compared only by whether the finding is there and at what level.
- A UDP port the kernel picked is compared without its number, because a program that sends without connecting gets a new one each time. A program that holds such a socket only now and then, as a time sync client does while it waits for an answer, can still show as a change.
- Reports written by v0.1.18 and earlier have no keys to compare by. With one of those, a host is compared finding by finding, and the roll-up says so.
- A host that has an earlier report and none now is named in the notes.

#### Ask every host about a CVE

```sh
ubuntu-sys-audit fleet reports/ --cve CVE-2025-32462
```

Shortened:

```
4 hosts: critical 0, high 2, medium 0, info 0, not checked 0
Only findings for CVE-2025-32462 are counted and listed.

HOST       UBUNTU  CRITICAL  HIGH  MEDIUM  NOT CHECKED  ACCEPTED  SCANNED
db-01      20.04          0     1       0            0         0  2026-12-17 13:21
legacy-01  18.04          0     1       0            0         0  2026-12-17 13:19
web-01     24.04          0     0       0            0         0  2026-12-17 13:26
web-02     22.04          0     0       0            0         0  2026-12-17 13:26
...
Findings, info and above
[High] cve.pkg.sudo (CVE), 2 hosts
    sudo: 2 security notices missing, 2 CVEs: db-01, legacy-01
```

This lists the hosts whose report names the CVE, and the hosts that cannot answer: a report written by v0.1.18 or earlier, which records no CVE IDs, or a scan whose CVE check did not finish. With one of those, the exit code is 3, unless a critical or high finding already makes it 2.

A host whose kernel could not be checked, as in a container or with a kernel Ubuntu does not ship, also counts as unable to answer, since the CVE may be in the kernel. If that is how the host is meant to run, accept `cve.kernel` at severity `skipped` for it.

A scan lists a CVE only once Ubuntu has released a fix, so a host that is not listed either has the fix or is affected by a CVE with no fix yet. For those, run [`--cve` on each host](#check-a-specific-cve) and roll up those reports instead. They answer for exactly the CVEs you asked about, including "not affected".

#### What a report holds for scripts

Reports are JSON. These fields are meant for other tools, so they do not have to read titles:

| Field | Meaning |
| --- | --- |
| `schema_version` | `1`. It rises when a field changes meaning. `fleet` refuses a report with a higher number than it knows. Reports from v0.1.18 and earlier have none |
| `findings[].id` | What was found, such as `ssh.root_login`. An ID can occur more than once in a report |
| `findings[].check` | The check that produced the finding, as listed in `checks` |
| `findings[].cves` | The CVE IDs the finding is about |
| `findings[].keys` | The evidence lines without what differs between two scans of an unchanged host. Left out for findings that are compared as a whole |

### Check a specific CVE

When a CVE is announced, ask each host about it directly:

```sh
sudo ./ubuntu-sys-audit-linux-amd64 --cve CVE-2026-98432,CVE-2024-6387
```

This runs only the lookup. It reads Canonical's CVE data for the release, which also lists CVEs with no fix released yet, and answers each CVE: affected with a fix available, affected with no fix released, fixed in the installed version, or not affected. An affected host gets the CVE's own priority as the severity, so in the SSH loop above, exit code 2 marks the hosts a high or critical CVE reaches.

The normal scan does not list unfixed CVEs, because every host has hundreds of them in the kernel alone. Ubuntu's data does not tell a fix in progress from a CVE still being triaged, so "no fix released" may turn out not to apply. Inside a container, or with a kernel Ubuntu does not ship, the kernel is not checked and the answer says so.

### Options

| Option | Description |
| --- | --- |
| `--json` | Write JSON to stdout without opening the TUI |
| `--text` | Write plain text to stdout without opening the TUI |
| `--min-severity LV` | In text mode, list only this level and above: `critical`, `high`, `medium`, `info`, `ok` (default `medium`). Items that could not be checked are always listed |
| `--cve LIST` | Only look up these CVEs, separated by commas, including ones with no fix released yet. See [Check a specific CVE](#check-a-specific-cve) |
| `-o, --output FILE` | Also save the JSON report to a new FILE (mode 0600). An existing file is never overwritten |
| `--offline` | Do not use the network. CVEs are not checked unless `--oval-file` is given |
| `--oval-file PATH` | Use a local OVAL file (`.xml` or `.xml.bz2`). With `--cve`, this is the CVE feed |
| `--proxy URL` | HTTP proxy for downloading advisory data |
| `--skip-fs` | Skip the full filesystem scan |
| `--fs-timeout TIME` | Time limit for the full filesystem scan (default `5m`) |
| `--no-netlink` | Do not read BPF filters, which keeps the kernel from loading `af_packet_diag` |
| `--version` | Show the version |

Options of `ubuntu-sys-audit fleet`, which may come before or after the reports:

| Option | Description |
| --- | --- |
| `--json` | Write the roll-up as JSON |
| `--detail` | Under each finding, list every host's evidence and remediation |
| `--min-severity LV` | List only findings at this level and above: `critical`, `high`, `medium`, `info` (default `medium`, or `info` with `--cve`). Items that could not be checked are always listed |
| `--cve LIST` | Only findings about these CVEs, separated by commas. Hosts whose report cannot answer are named |
| `--id PATTERN` | Only findings whose ID matches, such as `ssh.root_login` or `'cve.pkg.*'` |
| `--accept FILE` | Apply an [accept list](#accept-what-you-have-decided-to-live-with) |
| `--baseline PATH` | Earlier reports, as a file or a directory, to [compare with](#see-what-changed-since-the-last-scan). May be given more than once |
| `--max-age DAYS` | Point out reports older than this (default `7`, `0` turns it off) |

### TUI keys

`↑↓` or `jk` move · `tab` switch pane · `f` filter by severity · `/` search · `s` save JSON to the current directory · `q` quit

The opening screen disappears on its own after a moment, or on any key. The scan is already running behind it, so it costs no time.

## What it checks

| Category | Coverage |
| --- | --- |
| CVE | Installed packages and the running kernel against Ubuntu Security Notices (USN), including fixes available only through ESM. The LXD snap, which USN does not cover, against Canonical's LXD advisories |
| Web | nginx and PHP versions and origin; non-Ubuntu builds against nginx.org and php.net; Caddy's version, Go toolchain and plugins, read from the binary, with non-Ubuntu builds including xcaddy ones against Go's vulnerability database; common dangerous settings, including Caddy's admin API open to the network and directory listing; the certificate an HTTPS connection without a server name gets, which ties the host's address to its domains; webshell signatures in nginx, Apache and Caddy site roots; PHP files in upload directories |
| Network | Port 53 listeners and their owners, traffic to DNS servers the system is not configured to use, all listening ports, packet and raw sockets, BPFDoor magic values, promiscuous mode, MPTCP enabled (recommends disabling it), a kernel TLS module (kTLS) that is not blocked (High while the running kernel lacks the fix for Dirty Wrap, CVE-2026-145930), rarely used protocols (DCCP, SCTP, RDS, TIPC), ufw's default policy and IPv6 gaps, Docker and container ports that bypass ufw, tunnel interfaces and the programs holding them, unexplained IP forwarding, default routes, `/etc/hosts` overrides of Ubuntu domains, LXD API exposure and privileged LXD containers |
| Processes | Processes posing as kernel threads or system services, execution from temporary directories or memory, reverse shells, shells under web services, crypto miners, LD_PRELOAD, hidden processes, libraries replaced on disk but still in use |
| Integrity | System binaries against dpkg hashes, `ld.so.preload`, hidden kernel modules, unsigned modules, PAM modules and configuration, NSS modules, `core_pattern`, the `modprobe` path |
| Persistence | cron, anacron, at, rc.local, init.d, profile, motd, apt hooks, udev, logrotate scripts, network interface and DHCP hooks, desktop autostart entries, login scripts in home directories, TCP Wrappers commands. For systemd: services and user units, generators and their output, transient units, lingering users, `LD_PRELOAD` and similar variables in units and environment files, drop-ins that replace the `ExecStart` of a package's service |
| Accounts | Account count and list, UID 0 accounts, empty passwords, sudo rules, privileged groups, login history, SSH brute force attempts |
| SSH | Effective `sshd_config` settings, authorized keys with fingerprints, keys on system accounts, host key permissions |
| Filesystem | SUID and SGID files, capabilities, executables in temporary directories, regular files in `/dev`, world-writable system files, system binaries not managed by a package |
| Packages | Pending security updates, stale apt lists, automatic updates, apt holds, third-party sources, versions of key software |
| Stack | Databases (PostgreSQL, MySQL, MariaDB, Redis, Valkey, MongoDB, SQLite), language runtimes (Node.js, Python, Ruby, Java, PHP, Go) and servers (nginx, Apache, HAProxy, Docker, containerd), from packages, version managers such as nvm and pyenv, hand-unpacked installs, containers and running processes; their versions, whether they listen beyond loopback, and whether their release is past its end of life. Ubuntu's own packages are not judged by upstream dates, because Ubuntu backports security fixes into them, which the CVE check covers |
| System | Release support dates and ESM, kernel version, pending reboots, kernel security parameters, unprivileged user namespaces, CPU vulnerability mitigations |

## How it compares

`ubuntu-sys-audit` is a triage tool for Ubuntu hosts. It complements these widely used tools rather than replacing them:

| Tool | Main focus |
| --- | --- |
| `ubuntu-sys-audit` | Ubuntu CVE status, signs of compromise and risky configuration in one read-only run |
| Lynis | System hardening and compliance auditing on Linux and Unix |
| rkhunter, chkrootkit | Rootkit detection |
| Trivy | Vulnerabilities and misconfigurations in container images, filesystems and code repositories |

## Design principles

**Read-only.** The tool writes no files unless you pass `-o` or press `s`. Although it runs as root, it never executes a program from the host. Versions are read from the contents of binaries instead of running `nginx -v`. `test/e2e/run.sh` verifies this with strace.

Known exception: when the tool reads BPF filters, the kernel may automatically load the `af_packet_diag` module, the same effect as running `ss -0`. The report says so when this happens, and `--no-netlink` turns it off.

To see the certificate a scanner such as Censys gets, the tool makes a TLS handshake to the host's own HTTPS ports without a server name. It sends no request, so a TLS port logs nothing for it. Ports that usually carry plain HTTP, such as 80 and 8080, are left out; a plain HTTP site on another port of a web server may log one bad request.

**Outbound traffic only downloads public data.** The tool connects to `security-metadata.canonical.com`, `nginx.org`, `www.php.net`, `vuln.go.dev`, `api.github.com` and `api.snapcraft.io` using plain GET requests that send no information about the host. It contacts nginx.org, php.net and vuln.go.dev only when it finds non-Ubuntu builds of nginx, PHP or Caddy, and the last two only when it finds LXD. End of life dates come from endoflife.date but are built into the binary, so the scan never contacts it.

**CVE checks do not rely on version numbers alone.** Ubuntu backports fixes to older versions, so `nginx 1.18.0` may already be patched. Apt packages are always compared against Canonical's OVAL data. Only self-compiled, upstream repository and PPA builds are compared against upstream advisories.

**Gentle on production.** The tool lowers its threads to low CPU priority and idle I/O, and uses at most 2 CPUs. In testing, most scans finished within 5 to 60 seconds, and the slowest took about 2.5 minutes when the OVAL download was slow. The test containers hold few files, so the full filesystem scan will take longer on hosts with many files (see `--fs-timeout` for the limit).

**Defends against hostile content on the host.** It does not follow symlinks into files users control: a link inside a home directory is reported, not read. FIFOs and devices are refused without being opened. Terminal control characters in host details, process names and file names are escaped. Password hashes from `/etc/passwd` and `/etc/shadow` are discarded on reading, keeping only the account status and algorithm. Common forms of credentials in command lines and configuration are masked, but this cannot catch every form, so treat reports as sensitive.

## Limitations

- **A clean result does not prove a clean host.** If a rootkit controls the kernel, anything a local tool sees may be falsified. The hidden process and hidden module checks catch common techniques, not all of them. If you suspect a compromise, boot from clean media and perform offline forensics.
- **Not checked does not mean passed.** Items that lacked permission, timed out or could not reach the network are shown as "Not checked" (`skipped` in JSON), never count as passed, and make the exit code 3 unless there are critical or high findings. A check that runs out of time keeps what it already found.
- **USN data covers only vulnerabilities Ubuntu has already fixed, and only apt packages.** Unpatched CVEs and packages from snap, pip, npm or container images are out of scope.
- **Hash checks trust the local dpkg database.** An attacker who also modifies the database will not be detected by this check.
- **Webshell detection is signature based.** It catches common samples, not customized or obfuscated ones.
- **Firewall rules are not evaluated.** The tool reads ufw's default policy and IPv6 setting, but does not run `iptables` or `nft` and cannot see cloud security groups, so "bound to a non-loopback address" does not necessarily mean reachable from outside.
- **Livepatch is not taken into account.** Kernel results compare versions, so CVEs already fixed by Livepatch may still be listed.
- **A roll-up knows a host only by its report.** `fleet` takes the hostname, the scan time and every finding from the report file. Someone who controls a host controls its report, so a compromised host can report itself clean or under another name, and an accept rule for certain hosts is only as narrow as those names can be trusted. Two reports with one hostname are kept apart and pointed out, never merged. A host whose report is missing is noticed only when `--baseline` holds an earlier one.
- **Comparing scans shows what the report lists, not everything that changed.** `--baseline` compares evidence lines. Checks whose evidence is a count, a log excerpt or downloaded data are compared only by whether the finding is there and at what level, and a change inside a file the tool only hashes or lists is not seen.
- **Detection is tested with planted samples.** `make e2e` plants fake backdoors in a container for each Ubuntu release. It does not exercise real rootkits.

## Hosts without internet access

On a machine with internet access, download the OVAL file for the host's release, copy it over and point the tool at it:

```sh
# bionic=18.04  focal=20.04  jammy=22.04  noble=24.04  resolute=26.04
curl -fsSLO https://security-metadata.canonical.com/oval/com.ubuntu.jammy.usn.oval.xml.bz2
sudo ./ubuntu-sys-audit-linux-amd64 --offline --oval-file com.ubuntu.jammy.usn.oval.xml.bz2

# --cve reads the CVE feed instead
curl -fsSLO https://security-metadata.canonical.com/oval/com.ubuntu.jammy.cve.oval.xml.bz2
sudo ./ubuntu-sys-audit-linux-amd64 --offline --oval-file com.ubuntu.jammy.cve.oval.xml.bz2 --cve CVE-2026-98432
```

The report warns you when the data is more than 14 days old.

## FAQ

### How do I check an Ubuntu server for missing CVE patches?

Run the binary with sudo, as shown in [Quick start](#quick-start). It compares installed packages and the running kernel against Canonical's USN data, including fixes available only through ESM, and lists the matching notices.

### Is this host affected by a specific CVE?

Run it with `--cve CVE-ID`. The answer covers CVEs Ubuntu has not fixed yet, which the normal scan leaves out. See [Check a specific CVE](#check-a-specific-cve).

### How do I see the results of all my servers at once?

Collect a JSON report from each host, then run `ubuntu-sys-audit fleet` on the directory. It lists the hosts by what needs attention and each finding with the hosts that have it. See [Roll up the reports of many hosts](#roll-up-the-reports-of-many-hosts).

### Which of my servers are affected by a CVE?

For a CVE Ubuntu has fixed, `ubuntu-sys-audit fleet reports/ --cve CVE-ID` answers from the scans you already have. For one with no fix released yet, run `--cve CVE-ID` on each host first and roll up those reports. See [Ask every host about a CVE](#ask-every-host-about-a-cve).

### How do I silence a finding I have already reviewed?

Not on the host: a report always lists everything. Write an accept list and pass it to `fleet --accept`. The finding stops counting, stays listed apart with your reason, and comes back when it gets worse or gains evidence the rule does not cover. See [Accept what you have decided to live with](#accept-what-you-have-decided-to-live-with).

### How do I notice a new account, SSH key or open port on a server?

Keep the previous reports and pass them with `fleet --baseline`. See [See what changed since the last scan](#see-what-changed-since-the-last-scan).

### Does it check Caddy built with xcaddy?

Yes. Go records the Caddy version, the Go toolchain and every plugin module in the binary, and the tool reads that without running it, including a Caddy running in a container. Builds that are not Ubuntu's own package are compared against Go's vulnerability database, so a vulnerable plugin or an old Go toolchain is reported as well as Caddy itself.

A build copied over `/usr/bin/caddy` from the caddy package, or put there by `caddy upgrade` or `caddy add-package`, is not the package's build even though dpkg still lists the file. The tool compares the binary's version and md5sum with the package's, judges a mismatch as its own build, and warns that the next `apt upgrade` puts the stock build back without the plugins. Caddy's guide installs custom builds beside the package with `dpkg-divert` and `update-alternatives` instead.

### Can scanners tie my server's IP to its domains even behind Cloudflare?

Yes, if HTTPS on the IP gives out a real certificate. Censys and Shodan connect to every IPv4 address without a server name and index the certificate they get, which comes from the default server. The tool makes the same handshake at each HTTPS port and address and reports a certificate that names a domain as High. The fix is a default server that refuses such handshakes (nginx `ssl_reject_handshake on`, 1.19.4 and later) or presents a self-signed certificate for localhost.

### How do I check whether nginx or PHP is vulnerable on Ubuntu?

Comparing version numbers is not enough, because Ubuntu backports fixes: `nginx 1.18.0` may already be patched. Apt packages are compared against Canonical's OVAL data. Self-compiled, upstream repository and PPA builds are compared against data from nginx.org and php.net. The tool also reports common dangerous settings, webshell signatures and PHP files in upload directories.

### Can it detect BPFDoor?

It reads the BPF filters on packet sockets, the same data as `ss -0pb`, and reports a filter containing published BPFDoor magic values as critical. A variant with other values will not match that rule, but unpackaged programs that hold packet sockets and unknown processes that filter port 53 are still reported. Processes posing as kernel threads or system services are reported too.

### Is it safe to run on a production server?

The scan is read-only and runs at low CPU and idle I/O priority, using at most 2 CPUs. The kernel may load the `af_packet_diag` module, the same as running `ss -0`, and `--no-netlink` turns that off. The tool also makes TLS handshakes, without a request, to the host's own HTTPS ports. On hosts with many files, limit the filesystem scan with `--fs-timeout` or skip it with `--skip-fs`.

### Does it send information about my host anywhere?

No. It only downloads public advisory data, using plain GET requests that send no information about the host. `--offline` stops it from using the network at all. [Design principles](#design-principles) lists every server it contacts.

### Can it scan a server without internet access?

Yes. Copy Canonical's OVAL file to the host and pass `--offline --oval-file`. See [Hosts without internet access](#hosts-without-internet-access).

### Do I need root?

Run it with sudo for full coverage. Without root it still runs, but items it cannot read are marked "Not checked" and the report warns you.

### Does it work on Debian or other distributions?

It is built and validated only for the Ubuntu releases listed above. On anything else, the report warns that the tool has not been validated there.

### Does a clean result mean the host was not compromised?

No. A rootkit that controls the kernel can falsify anything a local tool sees, and signature checks miss customized samples. If you suspect a compromise, boot from clean media and perform offline forensics. See [Limitations](#limitations).

## Development

Read [CONTRIBUTING.md](CONTRIBUTING.md) before proposing a change. [CHANGELOG.md](CHANGELOG.md) lists what changed in each release.

```sh
make build   # Build into dist/ and generate SHA256SUMS
make test    # Unit tests (requires Docker)
make fuzz    # Fuzz the parsers of host content, all at once, 60s each (FUZZTIME=5m for longer)
make e2e     # Boot a container per Ubuntu release, plant fake backdoors and verify detection
```

The scan only compiles for Linux. When developing on macOS, set `GOOS` to `linux` in your editor and add `GOOS=linux` to `go build` and `go vet`. Without it, Go builds only the `fleet` subcommand.

`test/e2e/plant.sh` creates a UID 0 account and SUID shells. Run it only inside the test container; the script refuses to run anywhere else.

## Releasing

Refresh the built-in end of life dates with `go run ./internal/eol/gen`. Move the entries under `Unreleased` in CHANGELOG.md to a heading for the new version, such as `## [0.1.18] - 2026-11-05`, and commit both. Then push a tag starting with `v`. GitHub Actions builds the Linux and macOS binaries for both architectures and creates a release with that section as its notes. Without a section for the version, the release fails before anything is built:

```sh
git tag v0.1.0 && git push origin v0.1.0
```

## Reporting a vulnerability

Report vulnerabilities in the tool privately, not in a public issue. See [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
