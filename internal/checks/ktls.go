package checks

import (
	"path/filepath"
	"strconv"
	"strings"

	"ubuntu-sys-audit/internal/fsx"
	"ubuntu-sys-audit/internal/model"
	"ubuntu-sys-audit/internal/oval"
)

// dirtyWrap is a local root exploit in the kernel's TLS code, the tls module.
// It affects Linux 4.20 up to the 7.4 release candidates. While the running
// kernel lacks its fix, a tls module that can load is urgent. After that,
// blocking the module is a recommendation, as for other code few servers use.
const (
	dirtyWrap     = "CVE-2026-145930"
	dirtyWrapName = "Dirty Wrap (" + dirtyWrap + ")"
)

// ktlsState is where the tls module stands on this host.
type ktlsState struct {
	Loaded  bool
	UsedBy  string // what holds the loaded module, empty when nothing does
	Builtin bool
	OnDisk  bool // the running kernel ships the module
	// Blocked is true when no load can succeed: an install rule, module_blacklist
	// on the kernel command line, or module loading turned off.
	Blocked bool
	// Blacklisted is true when only a blacklist entry names the module. That
	// stops a load by alias, but not one by name or as a dependency.
	Blacklisted bool
}

// exposed reports whether the kernel's TLS code runs now or can be made to.
func (s ktlsState) exposed() bool {
	return s.Loaded || s.Builtin || (s.OnDisk && !s.Blocked)
}

// parseModuleInstallBlocks adds the modules whose every load a modprobe
// configuration file replaces with a command that does nothing.
func parseModuleInstallBlocks(src string, blocked map[string]bool) {
	for _, line := range strings.Split(src, "\n") {
		f := strings.Fields(line)
		if len(f) >= 3 && f[0] == "install" && (base(f[2]) == "true" || base(f[2]) == "false") {
			blocked[f[1]] = true
		}
	}
}

// assessKTLS reads the module's state. procModules is /proc/modules, while
// modulesDep and modulesBuiltin are the files of the same name for the running
// kernel. blocked and blacklisted say what the modprobe configuration and the
// kernel command line do with the module.
func assessKTLS(procModules, modulesDep, modulesBuiltin string, blocked, blacklisted, loadingDisabled bool) ktlsState {
	const file = "\nkernel/net/tls/tls.ko"
	s := ktlsState{
		Builtin:     strings.Contains("\n"+modulesBuiltin, file),
		OnDisk:      strings.Contains("\n"+modulesDep, file),
		Blocked:     blocked || loadingDisabled,
		Blacklisted: blacklisted && !blocked && !loadingDisabled,
	}
	for _, line := range strings.Split(procModules, "\n") {
		// name size use-count holders state address
		f := strings.Fields(line)
		if len(f) < 4 || f[0] != "tls" {
			continue
		}
		s.Loaded = true
		holders := strings.Split(strings.Trim(f[3], ",-"), ",")
		switch {
		case holders[0] != "":
			s.UsedBy = strings.Join(holders, ", ")
		case f[2] != "0" && f[2] != "-":
			s.UsedBy = "open connections"
		}
	}
	return s
}

// ktlsFix is whether the running kernel has the fix for Dirty Wrap.
type ktlsFix int

const (
	ktlsFixUnknown ktlsFix = iota
	ktlsFixNone            // Ubuntu has released no fix for this kernel
	ktlsFixMissing         // a fix is released and the running kernel is older
	ktlsFixRunning
	ktlsNotAffected // the kernel is outside the affected versions
)

// kernelSeries returns the first two numbers of a kernel release, such as 5 and
// 15 for 5.15.0-91-generic.
func kernelSeries(release string) (major, minor int, ok bool) {
	parts := strings.SplitN(release, ".", 3)
	if len(parts) < 3 {
		return 0, 0, false
	}
	major, err1 := strconv.Atoi(parts[0])
	minor, err2 := strconv.Atoi(parts[1])
	return major, minor, err1 == nil && err2 == nil
}

// dirtyWrapFix works out the fix status from the kernel version and Ubuntu's
// security notices. note explains the answer in a sentence.
func dirtyWrapFix(c *Context) (fix ktlsFix, note string) {
	if major, minor, ok := kernelSeries(c.Host.Kernel); ok {
		switch {
		case major < 4 || (major == 4 && minor < 20):
			return ktlsNotAffected, "The flawed code arrived in Linux 4.20 and this kernel is older, so " + dirtyWrapName + " does not apply unless that code was backported."
		case major > 7 || (major == 7 && minor >= 4):
			return ktlsNotAffected, "This kernel is newer than the versions " + dirtyWrapName + " affects."
		}
	}
	if _, known := releases[c.Host.Codename]; !known && c.Opts.OVALFile == "" {
		return ktlsFixUnknown, "Ubuntu publishes no security notices for this release, so whether the kernel has the fix is unknown."
	}
	if c.Opts.Offline && c.Opts.OVALFile == "" {
		return ktlsFixUnknown, "The scan ran offline without --oval-file, so whether the kernel has the fix is unknown."
	}
	feed, err := c.USNFeed()
	if err != nil || feed.DefinitionCount() == 0 || feed.Release != c.Host.Codename {
		return ktlsFixUnknown, "Ubuntu's security notices could not be read, so whether the kernel has the fix is unknown."
	}
	if !feed.KernelRecognized(c.Host.Kernel) {
		return ktlsFixUnknown, "This kernel matches no flavour in Ubuntu's security notices, as with mainline or custom kernels, so whether it has the fix is unknown."
	}
	switch feed.KernelFix(dirtyWrap, c.Host.Kernel) {
	case oval.KernelFixRunning:
		return ktlsFixRunning, "The running kernel has Ubuntu's fix for " + dirtyWrapName + "."
	case oval.KernelFixMissing:
		return ktlsFixMissing, "Ubuntu has released a kernel with the fix and this host does not run it yet. A fix applied by Livepatch is not detected."
	}
	return ktlsFixNone, "Ubuntu's security notices dated " + feed.Timestamp + " list no fix for this kernel. A fix applied by Livepatch is not detected."
}

// ktlsDetail and the longest note must fit a finding's detail together.
const ktlsDetail = "Any local user can reach the kernel's TLS code once the tls module is loaded, and a program running as root loads it by asking for kernel TLS. Few servers need it: web, database and mail servers encrypt in user space unless kTLS was turned on for them."

// ktlsFinding reports the assessment. moduleListKnown is false when the running
// kernel's modules.dep could not be read.
func ktlsFinding(s ktlsState, fix ktlsFix, note, kernel string, moduleListKnown bool) model.Finding {
	const id, cat = "network.ktls", model.CatNetwork
	if !s.exposed() {
		switch {
		case s.Blocked:
			return finding(id, cat, model.OK, "The kernel TLS module (kTLS) is blocked and not loaded")
		case moduleListKnown:
			return finding(id, cat, model.OK, "Kernel TLS (kTLS) is not available on this kernel")
		}
		f := finding(id, cat, model.Info, "The kernel TLS module (kTLS) is not loaded")
		f.Detail = "The kernel's modules.dep could not be read, so whether the module can be loaded was not assessed."
		return f
	}

	state, evidence := "is not blocked", "tls module: not loaded, can be loaded"
	switch {
	case s.Builtin:
		state, evidence = "is built into this kernel", "tls module: built into the kernel"
	case s.Loaded && s.Blocked:
		state, evidence = "is blocked but still loaded", "tls module: loaded before the rule that blocks it"
	case s.Loaded:
		evidence = "tls module: loaded, not in use"
	}
	if s.Loaded && s.UsedBy != "" {
		evidence = strings.Replace(evidence, ", not in use", "", 1) + ", in use by " + s.UsedBy
	}

	f := finding(id, cat, model.Info, "kTLS "+state+", recommend blocking it if unused")
	f.Detail = strings.TrimSpace(note + " " + ktlsDetail)
	f.Evidence = []string{evidence}
	if s.Blacklisted {
		f.Evidence = append(f.Evidence, "blacklist tls is set, which does not stop a load by name or as a dependency")
	}
	f.Refs = []string{"https://ubuntu.com/security/" + dirtyWrap}

	urgent := true
	switch fix {
	case ktlsFixNone:
		f.Severity = model.High
		f.Title = "kTLS " + state + ", and Ubuntu has no kernel fix yet for " + dirtyWrapName
		f.Evidence = append(f.Evidence, "Running kernel "+kernel+": no fix released")
	case ktlsFixMissing:
		f.Severity = model.High
		f.Title = "kTLS " + state + ", and the running kernel lacks the fix for " + dirtyWrapName
		f.Evidence = append(f.Evidence, "Running kernel "+kernel+": fix released, not running")
	case ktlsFixUnknown:
		f.Severity = model.Medium
		f.Title = "kTLS " + state + ", and the fix for " + dirtyWrapName + " could not be confirmed"
		f.Evidence = append(f.Evidence, "Running kernel "+kernel+": fix status unknown")
	default:
		urgent = false
		if s.Builtin {
			f.Title = "kTLS " + state
		}
	}
	if urgent {
		f.CVEs = []string{dirtyWrap}
		f.Detail = dirtyWrapName + " lets a local user overwrite the cached copy of a file they may only read, through the kernel's TLS code, and so become root. " + f.Detail
	}

	kernelStep := ""
	switch fix {
	case ktlsFixNone:
		kernelStep = " Install the fixed kernel when Ubuntu releases it."
	case ktlsFixMissing:
		kernelStep = " Install the kernel update and reboot."
	case ktlsFixUnknown:
		kernelStep = " Run --cve " + dirtyWrap + " on this host for Ubuntu's status of the running kernel."
	}
	switch {
	case s.Builtin && urgent:
		f.Remediation = "The code is part of this kernel and cannot be blocked." + kernelStep
	case s.Builtin:
	case s.Loaded && s.Blocked:
		f.Remediation = "The rule only stops later loads. Run sudo modprobe -r tls, or reboot." + kernelStep
	default:
		f.Remediation = "If nothing here needs kernel TLS, add the line install tls /bin/false to /etc/modprobe.d/disable-ktls.conf"
		if s.Loaded {
			f.Remediation += " and run sudo modprobe -r tls"
		}
		f.Remediation += ". A blacklist line is not enough. Blocking stops NFS over TLS, NVMe/TCP over TLS and TLS offload to the network card, while web, database and mail servers keep working." + kernelStep
	}
	if s.Loaded && s.UsedBy != "" && !s.Builtin {
		f.Remediation += " Something uses the module now, so find out what needs it first: /proc/net/tls_stat counts the open kTLS connections."
	}
	return f
}

func checkKTLS(c *Context) []model.Finding {
	const id, cat, title = "network.ktls", model.CatNetwork, "Kernel TLS (kTLS)"
	if c.Host.InContainer {
		f := finding(id, cat, model.Info, "Kernel TLS (kTLS) was not assessed inside a container")
		f.Detail = "The tls module belongs to the host's kernel, and its modprobe configuration is not visible here. Run this scan on the host."
		return []model.Finding{f}
	}
	modules, err := fsx.ReadProc("/proc/modules")
	if err != nil {
		return []model.Finding{skipped(id, cat, title, "Cannot read /proc/modules: "+err.Error())}
	}
	blocked, blacklisted := map[string]bool{}, map[string]bool{}
	for _, src := range modprobeConfigs() {
		parseModuleInstallBlocks(src, blocked)
		parseModuleBlocks(src, blacklisted)
	}
	cmdline := fsx.ProcString("/proc/cmdline")
	parseCmdlineBlocks(cmdline, blacklisted)
	for _, arg := range strings.Fields(cmdline) {
		// Unlike modprobe.blacklist, the kernel itself refuses these modules.
		if value, ok := strings.CutPrefix(arg, "module_blacklist="); ok {
			for _, name := range strings.Split(value, ",") {
				blocked[name] = true
			}
		}
	}
	kernelDir := filepath.Join("/lib/modules", c.Host.Kernel)
	dep, depErr := fsx.Read(filepath.Join(kernelDir, "modules.dep"), 32<<20)
	builtin, _ := fsx.Read(filepath.Join(kernelDir, "modules.builtin"), 8<<20)
	state := assessKTLS(string(modules), string(dep), string(builtin), blocked["tls"], blacklisted["tls"],
		fsx.ProcString("/proc/sys/kernel/modules_disabled") == "1")
	if !state.exposed() {
		return []model.Finding{ktlsFinding(state, ktlsFixUnknown, "", c.Host.Kernel, depErr == nil)}
	}
	fix, note := dirtyWrapFix(c)
	return []model.Finding{ktlsFinding(state, fix, note, c.Host.Kernel, depErr == nil)}
}
