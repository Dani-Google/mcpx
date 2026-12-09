package scan

import (
	"fmt"
	"net"
	"net/url"
	"path"
	"regexp"
	"strings"
)

// AnalyzeServer checks how a server is configured, not what it says about
// itself: a package that is fetched fresh on every start (MCPX014) and a
// remote server reached over plain http (MCPX015). It reads only the config
// entry, so it also covers servers that failed to start or were skipped.
// Header and env values never appear in a finding.
func AnalyzeServer(s Server) []Finding {
	var out []Finding
	if f, ok := unpinnedPackage(s); ok {
		out = append(out, f)
	}
	if f, ok := insecureTransport(s); ok {
		out = append(out, f)
	}
	return out
}

var (
	// An exact semantic version: 1.2.3, 1.2.3-rc.1, 1.2.3+build.
	exactSemver = regexp.MustCompile(`^v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$`)
	// An exact PEP 440 pin: name==1.2.3 or name===1.2.3, optionally with extras; no wildcard.
	pythonPin = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*(?:\[[^\]]*\])?\s*===?\s*[0-9][0-9A-Za-z.+!-]*$`)
	// An image digest.
	imageDigest = regexp.MustCompile(`@sha256:[0-9a-f]{64}$`)
	// A bare release number after uvx's name@version form: 0.4 or 1.2.3.
	releaseNumber = regexp.MustCompile(`^\d+(?:\.\d+)*$`)
	// Everything from the first version operator or extras bracket on.
	pythonSpecTail = regexp.MustCompile(`[<>=!~\[ ].*$`)

	// Backstops: a candidate is reported only when it reads as a package or image reference,
	// so the value of a flag missing from the lists below is never echoed into a finding.
	npmSpec    = regexp.MustCompile(`^(?:@[a-z0-9][a-z0-9._~-]*/)?[a-z0-9~][a-z0-9._~-]*(?:@[A-Za-z0-9._~^<>=|*+${} -]+)?$`)
	pythonSpec = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*(?:\[[A-Za-z0-9,._ -]*\])?(?:\s*(?:===?|~=|!=|<=|>=|<|>|@)\s*[A-Za-z0-9.*+!,<>=~${} -]*)?$`)
	imageRef   = regexp.MustCompile(`^(?:[A-Za-z0-9.-]+(?::[0-9]+)?/)?[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*(?::(?:[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}|\$\{[A-Za-z_][A-Za-z0-9_]*(?::?[-=?+][^}]{0,128})?\}|\$[A-Za-z_][A-Za-z0-9_]*))?(?:@sha256:[0-9a-f]{64})?$`)
)

// launcher describes how a package runner takes its package argument.
type launcher struct {
	name       string          // shown in the message, e.g. "npx", "uv tool run"
	style      string          // "npm", "python" or "docker"
	valueFlags map[string]bool // flags that consume the next argument
	pkgFlags   map[string]bool // flags whose value is the package itself (npx -p, uvx --from)
}

// Flags that take a value, per launcher, from each tool's --help. Flags not listed are taken to be
// booleans; if one is missing, the backstop regexps above keep its value out of the report.
var (
	// npx (npm exec) and bunx.
	npxLauncher = launcher{style: "npm",
		valueFlags: set("-c", "--call", "--shell", "--script-shell", "-w", "--workspace", "--prefix", "--loglevel",
			"--registry", "--cache", "--userconfig", "--globalconfig", "--node-options", "--scope", "--include",
			"--omit", "--location", "--tag", "--before", "--otp"),
		pkgFlags: set("-p", "--package")}
	// pnpm dlx and yarn dlx (their -c/--shell-mode is a boolean).
	dlxLauncher = launcher{style: "npm",
		valueFlags: set("--allow-build", "--reporter", "--dir", "-C", "--registry", "--loglevel"),
		pkgFlags:   set("-p", "--package")}
	// uvx / uv tool run and pipx run.
	pythonLauncher = launcher{style: "python",
		valueFlags: set("--with", "-w", "--with-editable", "--with-requirements", "--python", "-p", "--index",
			"--index-url", "-i", "--default-index", "--extra-index-url", "--find-links", "-f", "--index-strategy",
			"--keyring-provider", "--resolution", "--prerelease", "--fork-strategy", "--exclude-newer",
			"--exclude-newer-package", "--constraints", "-c", "--overrides", "--build-constraints", "-b",
			"--no-build-package", "--no-binary-package", "--no-build-isolation-package", "--refresh-package",
			"--reinstall-package", "--upgrade-package", "-P", "--link-mode", "--config-setting", "-C",
			"--python-preference", "--python-platform", "--directory", "--project", "--config-file", "--cache-dir",
			"--color", "--allow-insecure-host", "--env-file", "--torch-backend", "--pip-args", "--backend",
			"--preinstall"),
		pkgFlags: set("--from", "--spec")}
	// docker run / podman run.
	dockerLauncher = launcher{style: "docker",
		valueFlags: set("-a", "--attach", "--add-host", "--annotation", "--blkio-weight", "--blkio-weight-device",
			"--cap-add", "--cap-drop", "--cgroup-parent", "--cgroupns", "--cidfile", "--cpu-period", "--cpu-quota",
			"--cpu-rt-period", "--cpu-rt-runtime", "-c", "--cpu-shares", "--cpus", "--cpuset-cpus", "--cpuset-mems",
			"--detach-keys", "--device", "--device-cgroup-rule", "--device-read-bps", "--device-read-iops",
			"--device-write-bps", "--device-write-iops", "--dns", "--dns-option", "--dns-search", "--domainname",
			"--entrypoint", "-e", "--env", "--env-file", "--expose", "--gpus", "--group-add", "--health-cmd",
			"--health-interval", "--health-retries", "--health-start-interval", "--health-start-period",
			"--health-timeout", "-h", "--hostname", "--ip", "--ip6", "--ipc", "--isolation", "--kernel-memory", "-l",
			"--label", "--label-file", "--link", "--link-local-ip", "--log-driver", "--log-opt", "--mac-address", "-m",
			"--memory", "--memory-reservation", "--memory-swap", "--memory-swappiness", "--mount", "--name",
			"--network", "--net", "--network-alias", "--net-alias", "--oom-score-adj", "--pid", "--pids-limit",
			"--platform", "-p", "--publish", "--pull", "--restart", "--runtime", "--security-opt", "--shm-size",
			"--stop-signal", "--stop-timeout", "--storage-opt", "--sysctl", "--tmpfs", "--ulimit", "-u", "--user",
			"--userns", "--uts", "-v", "--volume", "--volume-driver", "--volumes-from", "-w", "--workdir",
			// podman run
			"--secret", "--pod", "--pod-id-file", "--authfile", "--creds", "--cert-dir", "--decryption-key",
			"--arch", "--os", "--variant", "--cgroup-conf", "--chrootdirs", "--env-merge", "--hosts-file",
			"--preserve-fd", "--sdnotify", "--seccomp-policy", "--subgidname", "--subuidname", "--timezone",
			"--uidmap", "--gidmap", "--umask", "--unsetenv"),
		pkgFlags: set()}
)

func set(items ...string) map[string]bool {
	m := make(map[string]bool, len(items))
	for _, it := range items {
		m[it] = true
	}
	return m
}

// commandWords returns the program name and its arguments, unwrapping
// `cmd /c ...` as written in Windows client configs.
func commandWords(s Server) (string, []string) {
	prog, args := programName(s.Command), s.Args
	if prog == "cmd" && len(args) > 0 && strings.EqualFold(args[0], "/c") {
		if len(args) < 2 {
			return "", nil
		}
		prog, args = programName(args[1]), args[2:]
	}
	return prog, args
}

func programName(cmd string) string {
	base := path.Base(strings.ReplaceAll(cmd, `\`, "/"))
	base = strings.ToLower(base)
	for _, ext := range []string{".cmd", ".exe", ".bat", ".ps1"} {
		base = strings.TrimSuffix(base, ext)
	}
	return base
}

// detectLauncher returns the launcher and the arguments that follow its
// subcommand, or ok=false when the server is not started through one.
func detectLauncher(prog string, args []string) (launcher, []string, bool) {
	sub := func(n int, want ...string) bool {
		if len(args) < n {
			return false
		}
		for i, w := range want {
			if args[i] != w {
				return false
			}
		}
		return true
	}
	switch {
	case prog == "npx" || prog == "bunx":
		l := npxLauncher
		l.name = prog
		return l, args, true
	case (prog == "pnpm" || prog == "yarn") && sub(1, "dlx"):
		l := dlxLauncher
		l.name = prog + " dlx"
		return l, args[1:], true
	case prog == "uvx":
		l := pythonLauncher
		l.name = "uvx"
		return l, args, true
	case prog == "uv" && sub(2, "tool", "run"):
		l := pythonLauncher
		l.name = "uv tool run"
		return l, args[2:], true
	case prog == "pipx" && sub(1, "run"):
		l := pythonLauncher
		l.name = "pipx run"
		return l, args[1:], true
	case (prog == "docker" || prog == "podman") && sub(1, "run"):
		l := dockerLauncher
		l.name = prog + " run"
		return l, args[1:], true
	}
	return launcher{}, nil, false
}

// packageArg finds the package (or image) the launcher will fetch.
func packageArg(l launcher, args []string) string {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			if i+1 < len(args) {
				return args[i+1]
			}
			return ""
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			return a
		}
		if !strings.HasPrefix(a, "--") && len(a) > 2 {
			// A bundle of short flags (-it, -ie VALUE, -itv VALUE) or a value attached to a short
			// flag (-eKEY=v, -pPKG). The first letter that takes a value ends the bundle: the rest of
			// the word is its value, or the next argument is when nothing follows the letter.
			for j := 1; j < len(a); j++ {
				f := "-" + a[j:j+1]
				if l.pkgFlags[f] {
					if j+1 < len(a) {
						return strings.TrimPrefix(a[j+1:], "=")
					}
					if i+1 < len(args) {
						return args[i+1]
					}
					return ""
				}
				if l.valueFlags[f] {
					if j+1 == len(a) {
						i++ // its value is the next argument
					}
					break
				}
			}
			continue
		}
		name, value, hasValue := strings.Cut(a, "=")
		if l.pkgFlags[name] {
			if hasValue {
				return value
			}
			if i+1 < len(args) {
				return args[i+1]
			}
			return ""
		}
		if l.valueFlags[name] && !hasValue {
			i++ // skip the flag's value
		}
	}
	return ""
}

// isLocalPath reports a path or file: reference rather than a registry package.
func isLocalPath(spec string) bool {
	return strings.HasPrefix(spec, ".") || strings.HasPrefix(spec, "/") || strings.HasPrefix(spec, "~") ||
		strings.HasPrefix(spec, `\`) || strings.HasPrefix(strings.ToLower(spec), "file:") ||
		(len(spec) > 2 && spec[1] == ':' && (spec[2] == '\\' || spec[2] == '/'))
}

// isRemoteSpec reports a URL or git/tarball spec, which is out of scope here.
func isRemoteSpec(spec string) bool {
	return strings.Contains(spec, "://") || strings.HasPrefix(spec, "git+") ||
		strings.HasPrefix(spec, "github:") || strings.HasPrefix(spec, "gitlab:") || strings.HasPrefix(spec, "bitbucket:")
}

// looksLikePackage is the backstop: only a candidate shaped like a package or image reference for
// the launcher's ecosystem is reported, and npm's user/repo GitHub shorthand is a git spec.
func looksLikePackage(style, spec string) bool {
	switch style {
	case "npm":
		if !strings.HasPrefix(spec, "@") && strings.Contains(spec, "/") {
			return false // user/repo is npm's GitHub shorthand
		}
		return npmSpec.MatchString(spec)
	case "python":
		return pythonSpec.MatchString(spec)
	case "docker":
		return imageRef.MatchString(spec)
	}
	return false
}

// npmPinned splits name@version (minding a leading @scope/) and checks for an exact version.
func npmPinned(spec string) (name string, pinned bool) {
	at := strings.LastIndex(spec, "@")
	if at <= 0 { // no version, or only the scope's leading @
		return spec, false
	}
	return spec[:at], exactSemver.MatchString(spec[at+1:])
}

func pythonPinned(spec string) (name string, pinned bool) {
	if pythonPin.MatchString(spec) {
		return spec, true
	}
	// uvx also accepts name@version.
	if n, v, ok := strings.Cut(spec, "@"); ok {
		return n, exactSemver.MatchString(v) || releaseNumber.MatchString(v)
	}
	name = pythonSpecTail.ReplaceAllString(spec, "")
	return name, false
}

func dockerPinned(image string) (name string, pinned bool) {
	if imageDigest.MatchString(image) {
		return image, true
	}
	last := image[strings.LastIndex(image, "/")+1:] // a registry port lives before the last slash
	n, tag, ok := strings.Cut(last, ":")
	repo := strings.TrimSuffix(image, last) + n
	// a tag taken from a variable (${TAG}, ${TAG:-latest}, $TAG) cannot be checked
	return repo, ok && tag != "" && tag != "latest" && !strings.Contains(tag, "$")
}

func unpinnedPackage(s Server) (Finding, bool) {
	if s.Command == "" {
		return Finding{}, false
	}
	prog, args := commandWords(s)
	l, rest, ok := detectLauncher(prog, args)
	if !ok {
		return Finding{}, false
	}
	spec := packageArg(l, rest)
	if spec == "" || isLocalPath(spec) || isRemoteSpec(spec) || !looksLikePackage(l.style, spec) {
		return Finding{}, false
	}
	var name, pin string
	var pinned bool
	switch l.style {
	case "npm":
		name, pinned = npmPinned(spec)
		pin = name + "@<version>"
	case "python":
		name, pinned = pythonPinned(spec)
		pin = name + "==<version>"
	case "docker":
		name, pinned = dockerPinned(spec)
		pin = name + ":<version> or " + name + "@sha256:<digest>"
	}
	if pinned {
		return Finding{}, false
	}
	what := "package"
	if l.style == "docker" {
		what = "image"
	}
	msg := fmt.Sprintf("%s runs the latest published %s %q on every start; pin a version: %s", l.name, what, name, pin)
	return newFinding(rule("unpinned-package"), s.Name, "", "config.args", msg, spec), true
}

// isLoopback reports localhost, 127.0.0.0/8 and ::1.
func isLoopback(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(host), ".")
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func insecureTransport(s Server) (Finding, bool) {
	if s.URL == "" {
		return Finding{}, false
	}
	u, err := url.Parse(strings.TrimSpace(s.URL))
	if err != nil || !strings.EqualFold(u.Scheme, "http") || u.Hostname() == "" || isLoopback(u.Hostname()) {
		return Finding{}, false
	}
	// Evidence keeps only scheme and host: a URL can carry credentials in its
	// userinfo, its path (/mcp/<token>/sse, ;token=) or its query string.
	evidence := "http://" + u.Host
	r := rule("insecure-transport")
	msg := fmt.Sprintf("Tool calls and results to %s travel over plain http", u.Hostname())
	f := newFinding(r, s.Name, "", "config.url", msg, evidence)
	if len(s.Headers) > 0 {
		f.Severity = SevHigh
		f.Message = fmt.Sprintf("Credentials in \"headers\" are sent over plain http to %s", u.Hostname())
	}
	return f, true
}
