package gaterecipe

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// The recipe runs only the smoke and reports a Playwright failure to its caller.
func TestConsoleSmokeRecipeSelectsOnlyTheSmoke(t *testing.T) {
	const want = "playwright test e2e/console-smoke.spec.ts e2e/console-truth.spec.mjs e2e/dialog-drafts.spec.ts --project=light-wide --max-failures=1"
	calls := runConsoleE2E(t, "test-console-smoke")
	if got := playwrightRuns(calls); len(got) != 1 || got[0] != want {
		t.Errorf("playwright test runs = %q, want only %q", got, want)
	}
	calls, err := runConsoleE2EWith(t, []string{"STUB_PNPM_FAIL=1"}, "test-console-smoke")
	if got := playwrightRuns(calls); err == nil || len(got) != 1 || got[0] != want {
		t.Errorf("recipe got calls %q and error %v, want the failing smoke to fail the recipe", calls, err)
	}
}

// callsWith returns the stub calls that start with prefix.
func callsWith(calls []string, prefix string) []string {
	var found []string
	for _, call := range calls {
		if strings.HasPrefix(call, prefix) {
			found = append(found, call)
		}
	}
	return found
}

// withDeps is a browser recipe's arguments with --with-deps, its install_flags as hosted CI passes them.
func withDeps(args []string) []string {
	return append(append([]string{}, args...), "--with-deps")
}

// browserRecipes are the recipes that install Chromium, each with the arguments that run it.
var browserRecipes = map[string][]string{
	"test-web":           {"test-web"},
	"test-console-smoke": {"test-console-smoke"},
}

// Hosted CI installs Chromium with --with-deps, which used to run
// "apt-get update" with no time bound: a package mirror that stopped answering held every web and
// browser job until its 20 minute timeout, even on a runner that already had every library. The
// recipes now install the browser without system packages, check its shared libraries with ldd and
// run Playwright's install-deps only for a missing one, with apt bounded. These tests run the real
// recipes against stub tools, where apt-get stalls like that mirror.
func TestBrowserInstallDoesNotDependOnAptWhenTheLibrariesArePresent(t *testing.T) {
	const quick = 30 * time.Second
	hang := []string{"STUB_APT_HANG=1"}

	t.Run("control: Playwright's old install --with-deps blocks on a stalled mirror", func(t *testing.T) {
		timeout, err := exec.LookPath("timeout")
		if err != nil {
			t.Skipf("no timeout command on this host: %v", err)
		}
		stubDir, logPath, _ := newStubDir(t)
		cmd := exec.Command(timeout, "2", filepath.Join(stubDir, "pnpm"), "exec", "playwright", "install", "--with-deps", "chromium") // #nosec G204 -- the system timeout on a stub this test wrote.
		cmd.Env = append(recipeEnv("PATH=", "STUB_"), "PATH="+stubDir+string(os.PathListSeparator)+os.Getenv("PATH"), "STUB_LOG="+logPath, "STUB_APT_HANG=1")
		err = cmd.Run()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 124 {
			t.Fatalf("the old install --with-deps ended with %v, want it still blocked on apt-get when timeout cut it off (status 124): the stubbed hang models nothing", err)
		}
		raw, _ := os.ReadFile(logPath) // #nosec G304 -- a file the stub wrote in a test temp dir.
		if !strings.Contains(string(raw), "apt-get update") {
			t.Errorf("the old install --with-deps never reached apt-get: %q", raw)
		}
	})

	for name, args := range browserRecipes {
		t.Run(name+" skips apt when the libraries are present, even if apt would hang", func(t *testing.T) {
			run := runRecipe(t, hang, withDeps(args)...)
			if run.err != nil {
				t.Fatalf("just %v failed: %v", args, run.err)
			}
			if run.elapsed > quick {
				t.Errorf("just %v took %v: it waited on apt", args, run.elapsed)
			}
			for _, prefix := range []string{"apt-get", "sudo", "playwright install-deps"} {
				if got := callsWith(run.calls, prefix); len(got) != 0 {
					t.Errorf("just %v ran %q although every library was present", args, got)
				}
			}
			if !containsCall(run.calls, "playwright install chromium") || len(callsWith(run.calls, "ldd ")) != 2 {
				t.Errorf("just %v did not install the browser alone and check both binaries: %q", args, run.calls)
			}
			if !strings.Contains(run.output, "not running apt") {
				t.Errorf("just %v did not say that it skipped apt:\n%s", args, run.output)
			}
		})

		t.Run(name+" fails fast naming the libraries when apt stalls", func(t *testing.T) {
			if _, err := exec.LookPath("timeout"); err != nil {
				t.Skipf("no timeout command on this host: %v", err)
			}
			run := runRecipe(t, []string{"STUB_LDD_MISSING=libatk-1.0.so.0 libgbm.so.1", "STUB_APT_HANG=1", "BREWMDM_BROWSER_APT_TIMEOUT=2"}, withDeps(args)...)
			if run.err == nil {
				t.Fatalf("just %v passed although apt stalled and libraries were missing:\n%s", args, run.output)
			}
			if run.elapsed > quick {
				t.Errorf("just %v took %v to give up on a stalled apt, want about the 2s bound", args, run.elapsed)
			}
			if !strings.Contains(run.output, "did not finish in 2s") || !strings.Contains(run.output, "libatk-1.0.so.0 libgbm.so.1") {
				t.Errorf("just %v did not say that apt stalled and which libraries are missing:\n%s", args, run.output)
			}
			if got := playwrightRuns(run.calls); len(got) != 0 {
				t.Errorf("just %v ran the tests on a browser that cannot start: %q", args, got)
			}
		})
	}

	t.Run("a missing library runs the bounded install once, and the recipe then passes", func(t *testing.T) {
		if _, err := exec.LookPath("timeout"); err != nil {
			t.Skipf("no timeout command on this host: %v", err)
		}
		run := runRecipe(t, []string{"STUB_LDD_MISSING=libatk-1.0.so.0 libgbm.so.1"}, "test-console-smoke", "--with-deps")
		if run.err != nil {
			t.Fatalf("recipe failed: %v\n%s", run.err, run.output)
		}
		if got := callsWith(run.calls, "playwright install-deps"); len(got) != 1 || got[0] != "playwright install-deps chromium" {
			t.Errorf("playwright install-deps calls = %q, want one for chromium", got)
		}
		if !containsCall(run.calls, "playwright install chromium") || containsCall(run.calls, "playwright install --with-deps chromium") {
			t.Errorf("the browser must be installed without --with-deps first: %q", run.calls)
		}
		for _, want := range []string{"apt-get update", `apt-config Acquire::http::Timeout "20";`, `apt-config Acquire::https::Timeout "20";`, `apt-config Acquire::Retries "2";`} {
			if !containsCall(run.calls, want) {
				t.Errorf("apt did not run with %q: %q", want, run.calls)
			}
		}
		if got := playwrightRuns(run.calls); len(got) != 1 {
			t.Errorf("playwright test runs = %q, want the smoke to run once the libraries are installed", got)
		}
	})

	t.Run("a failed install names the missing libraries and fails the recipe", func(t *testing.T) {
		if _, err := exec.LookPath("timeout"); err != nil {
			t.Skipf("no timeout command on this host: %v", err)
		}
		run := runRecipe(t, []string{"STUB_LDD_MISSING=libnss3.so", "STUB_APT_FAIL=1"}, "test-web", "--with-deps")
		if run.err == nil || !strings.Contains(run.output, "libnss3.so") || !strings.Contains(run.output, "failed with status 100") {
			t.Errorf("a failing apt install did not fail the recipe naming the library (err %v):\n%s", run.err, run.output)
		}
	})

	t.Run("libraries still missing after the install fail the recipe", func(t *testing.T) {
		if _, err := exec.LookPath("timeout"); err != nil {
			t.Skipf("no timeout command on this host: %v", err)
		}
		run := runRecipe(t, []string{"STUB_LDD_MISSING=libnss3.so", "STUB_APT_FIXES=0"}, "test-web", "--with-deps")
		if run.err == nil || !strings.Contains(run.output, "still missing shared libraries") || !strings.Contains(run.output, "libnss3.so") {
			t.Errorf("a browser that still cannot start did not fail the recipe (err %v):\n%s", run.err, run.output)
		}
		if got := playwrightRuns(run.calls); len(got) != 0 {
			t.Errorf("tests ran on a browser that cannot start: %q", got)
		}
	})

	t.Run("without a browser binary to check it falls back to the bounded install", func(t *testing.T) {
		if _, err := exec.LookPath("timeout"); err != nil {
			t.Skipf("no timeout command on this host: %v", err)
		}
		empty := t.TempDir()
		run := runRecipe(t, []string{"PLAYWRIGHT_BROWSERS_PATH=" + empty}, "test-web", "--with-deps")
		if run.err != nil {
			t.Fatalf("recipe failed: %v\n%s", run.err, run.output)
		}
		if got := callsWith(run.calls, "playwright install-deps"); len(got) != 1 {
			t.Errorf("playwright install-deps calls = %q, want one: nothing could prove the libraries present", got)
		}
	})

	t.Run("a non-root user installs through sudo with the apt bounds set on the far side of it", func(t *testing.T) {
		if _, err := exec.LookPath("timeout"); err != nil {
			t.Skipf("no timeout command on this host: %v", err)
		}
		run := runRecipe(t, []string{"STUB_UID=1000", "STUB_LDD_MISSING=libgbm.so.1"}, "test-web", "--with-deps")
		if run.err != nil {
			t.Fatalf("recipe failed: %v\n%s", run.err, run.output)
		}
		sudo := callsWith(run.calls, "sudo ")
		if len(sudo) != 1 || !strings.HasPrefix(sudo[0], "sudo -n env APT_CONFIG=") || !strings.HasSuffix(sudo[0], "/node_modules/.bin/playwright install-deps chromium") {
			t.Errorf("sudo calls = %q, want one non-interactive sudo env APT_CONFIG=... playwright install-deps chromium", sudo)
		}
		if got := callsWith(run.calls, "playwright install-deps"); len(got) != 0 {
			t.Errorf("pnpm ran install-deps as the unprivileged user: %q", got)
		}
	})

	t.Run("a developer run with no flag never checks libraries or touches apt", func(t *testing.T) {
		run := runRecipe(t, append([]string{"STUB_LDD_MISSING=libgbm.so.1"}, hang...), "test-web")
		if run.err != nil {
			t.Fatalf("recipe failed: %v\n%s", run.err, run.output)
		}
		for _, prefix := range []string{"ldd ", "apt-get", "sudo", "playwright install-deps"} {
			if got := callsWith(run.calls, prefix); len(got) != 0 {
				t.Errorf("a run without --with-deps made %q", got)
			}
		}
		if !containsCall(run.calls, "playwright install chromium") {
			t.Errorf("the browser was not installed: %q", run.calls)
		}
	})

	t.Run("another platform has no system libraries to check", func(t *testing.T) {
		run := runRecipe(t, append([]string{"STUB_UNAME=Darwin", "STUB_LDD_MISSING=libgbm.so.1"}, hang...), "test-web", "--with-deps")
		if run.err != nil {
			t.Fatalf("recipe failed: %v\n%s", run.err, run.output)
		}
		if got := callsWith(run.calls, "ldd "); len(got) != 0 {
			t.Errorf("ldd ran on a platform without it: %q", got)
		}
	})
}

// runConsoleE2E runs one recipe with `--no-deps` and returns the stub commands it ran.
func runConsoleE2E(t *testing.T, args ...string) []string {
	t.Helper()
	calls, err := runConsoleE2EWith(t, nil, args...)
	if err != nil {
		t.Fatalf("just %v failed: %v\n%q", args, err, calls)
	}
	return calls
}

func runConsoleE2EWith(t *testing.T, env []string, args ...string) ([]string, error) {
	t.Helper()
	run := runRecipe(t, env, args...)
	return run.calls, run.err
}

// recipeRun is what one stubbed recipe run did: the stub commands it ran, what it printed, how it
// ended and how long it took.
type recipeRun struct {
	calls   []string
	output  string
	err     error
	elapsed time.Duration
}

// newStubDir writes the stub commands the console recipes reach and returns their directory, the
// log they append to and a browser cache holding a fake Chromium and headless shell. The stubs stand
// in for go and pnpm and for everything the browser install touches: uname, id, ldd, sudo and apt-get.
func newStubDir(t *testing.T) (stubDir, logPath, browsers string) {
	t.Helper()
	stubDir = t.TempDir()
	logPath = filepath.Join(stubDir, "calls.log")
	for name, body := range map[string]string{
		"go": stubTool, "pnpm": stubTool, "uname": stubUname, "id": stubID, "ldd": stubLdd, "sudo": stubSudo, "apt-get": stubApt,
	} {
		if err := os.WriteFile(filepath.Join(stubDir, name), []byte(body), 0o700); err != nil { // #nosec G306 -- an executable stub in a test temp dir.
			t.Fatal(err)
		}
	}
	browsers = filepath.Join(stubDir, "browsers")
	for _, binary := range []string{"chromium-1/chrome-linux64/chrome", "chromium_headless_shell-1/chrome-headless-shell-linux64/chrome-headless-shell"} {
		path := filepath.Join(browsers, binary)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, nil, 0o700); err != nil { // #nosec G306 -- a stand-in browser binary in a test temp dir.
			t.Fatal(err)
		}
	}
	return stubDir, logPath, browsers
}

func runRecipe(t *testing.T, env []string, args ...string) recipeRun {
	t.Helper()
	realJust, err := exec.LookPath("just")
	if err != nil {
		t.Fatalf("just is required to check the gate recipes: %v", err)
	}
	stubDir, logPath, browsers := newStubDir(t)
	cmd := exec.Command(realJust, append([]string{"--no-deps"}, args...)...) // #nosec G204 -- fixed program; test-controlled arguments.
	cmd.Dir = repoRoot
	cmd.Env = append(recipeEnv("PATH=", "STUB_", "BREWMDM_E2E_PORT=", "PLAYWRIGHT_BROWSERS_PATH=", "XDG_CACHE_HOME=", "BREWMDM_BROWSER_APT_TIMEOUT=", "GITHUB_ACTIONS=", "APT_CONFIG="),
		"PATH="+stubDir+string(os.PathListSeparator)+os.Getenv("PATH"), "STUB_LOG="+logPath, "PLAYWRIGHT_BROWSERS_PATH="+browsers)
	cmd.Env = append(cmd.Env, env...)
	started := time.Now()
	out, runErr := cmd.CombinedOutput()
	elapsed := time.Since(started)
	raw, _ := os.ReadFile(logPath) // #nosec G304 -- a file the stub wrote in a test temp dir.
	calls := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if runErr != nil {
		t.Logf("recipe output:\n%s", out)
	}
	return recipeRun{calls: calls, output: string(out), err: runErr, elapsed: elapsed}
}

// playwrightRuns returns the `playwright test` invocations among the stub calls.
func playwrightRuns(calls []string) []string {
	var runs []string
	for _, call := range calls {
		if strings.HasPrefix(call, "playwright test") {
			runs = append(runs, call)
		}
	}
	return runs
}

func containsCall(calls []string, want string) bool {
	for _, call := range calls {
		if call == want {
			return true
		}
	}
	return false
}

// stubTool records its arguments (dropping a leading `exec` from `pnpm exec`). For a
// `playwright test` call it also records BREWMDM_E2E_PORT and fails if STUB_PNPM_FAIL is set.
const stubTool = `#!/usr/bin/env bash
args="$*"
args="${args#exec }"
case "$(basename "$0")" in
    go) args="go $args" ;;
esac
echo "$args" >> "$STUB_LOG"
if [[ "$args" == "playwright test"* ]]; then echo "port ${BREWMDM_E2E_PORT-unset}" >> "$STUB_LOG"; fi
if [ -n "${STUB_PNPM_FAIL:-}" ] && [[ "$args" == "playwright test"* ]]; then exit 1; fi
# Playwright's own system dependency install, which is what contacts apt: install-deps, and the
# old install --with-deps, which ran it first.
if [[ "$args" == "playwright install-deps"* || "$args" == "playwright install --with-deps"* ]]; then
    apt-get update || exit 100
    [ "${STUB_APT_FIXES:-1}" = 0 ] || touch "$(dirname "$STUB_LOG")/deps-installed"
fi
exit 0
`

// The stubs below stand in for the host's tools. STUB_UNAME and STUB_UID choose the platform and the
// user; STUB_LDD_MISSING lists the libraries the fake browser cannot find until an install ran
// (STUB_APT_FIXES=0: even after one); STUB_APT_HANG makes apt-get stall like a mirror that never
// answers and STUB_APT_FAIL makes it fail. apt-get records the APT_CONFIG it was given.
const stubUname = `#!/usr/bin/env bash
echo "${STUB_UNAME:-Linux}"
`

const stubID = `#!/usr/bin/env bash
echo "${STUB_UID:-0}"
`

const stubLdd = `#!/usr/bin/env bash
echo "ldd $(basename "$1")" >> "$STUB_LOG"
printf '\tlibc.so.6 => /lib/libc.so.6 (0x1)\n'
if [ -n "${STUB_LDD_MISSING:-}" ] && [ ! -e "$(dirname "$STUB_LOG")/deps-installed" ]; then
    for lib in $STUB_LDD_MISSING; do printf '\t%s => not found\n' "$lib"; done
fi
exit 0
`

const stubSudo = `#!/usr/bin/env bash
echo "sudo $*" >> "$STUB_LOG"
[ "${STUB_APT_FIXES:-1}" = 0 ] || touch "$(dirname "$STUB_LOG")/deps-installed"
exit "${STUB_SUDO_RC:-0}"
`

const stubApt = `#!/usr/bin/env bash
echo "apt-get $*" >> "$STUB_LOG"
if [ -n "${APT_CONFIG:-}" ] && [ -f "$APT_CONFIG" ]; then sed 's/^/apt-config /' "$APT_CONFIG" >> "$STUB_LOG"; fi
if [ -n "${STUB_APT_HANG:-}" ]; then exec sleep 300; fi
[ -z "${STUB_APT_FAIL:-}" ] || exit 100
exit 0
`

// On the shared own-hardware runner up to eight jobs run at once in one network namespace, so
// a caller sharing the host network can derive its smoke port from `just _ci-e2e-port`.
// The recipe must pass BREWMDM_E2E_PORT to Playwright when set and leave its default alone otherwise.
func TestConsoleE2EPortFollowsTheRunnerSlot(t *testing.T) {
	seen := map[string]string{}
	for slot := 1; slot <= 8; slot++ {
		name := fmt.Sprintf("brewmdm-ci-1-%d-1763650000", slot)
		port, err := runCIE2EPort(t, name)
		if err != nil {
			t.Fatalf("_ci-e2e-port refused runner %q: %v", name, err)
		}
		if want := fmt.Sprintf("473%d", slot); port != want {
			t.Errorf("runner %q got port %q, want %q", name, port, want)
		}
		if other, dup := seen[port]; dup {
			t.Errorf("runners %q and %q share port %s", other, name, port)
		}
		seen[port] = name
	}

	// Any other name fails the step rather than falling back to the shared default port.
	for _, name := range []string{"", "arc-arm64-abcde-runner-fghij", "brewmdm-ci-1-0-1763650000", "brewmdm-ci-1-12-1763650000", "brewmdm-ci-1-3", "brewmdm-ci-1-3-1763650000 x"} {
		if port, err := runCIE2EPort(t, name); err == nil {
			t.Errorf("_ci-e2e-port accepted runner %q and printed %q", name, port)
		}
	}

	t.Run("a set port reaches the smoke", func(t *testing.T) {
		if ports := playwrightPorts(t, []string{"BREWMDM_E2E_PORT=4733"}, "test-console-smoke"); len(ports) != 1 || ports[0] != "4733" {
			t.Errorf("smoke port = %q, want 4733", ports)
		}
	})

	t.Run("unset, the smoke keeps the default port", func(t *testing.T) {
		if ports := playwrightPorts(t, nil, "test-console-smoke"); len(ports) != 1 || ports[0] != "unset" {
			t.Errorf("smoke port = %q, want it unset", ports)
		}
	})
}

// runCIE2EPort runs the real `just _ci-e2e-port` as a runner named name and returns what it printed.
func runCIE2EPort(t *testing.T, name string) (string, error) {
	t.Helper()
	cmd := exec.Command("just", "--justfile", filepath.Join(repoRoot, "justfile"), "--working-directory", repoRoot, "_ci-e2e-port") // #nosec G204 -- fixed program and arguments.
	cmd.Env = append(recipeEnv("RUNNER_NAME=", "BREWMDM_E2E_PORT="), "RUNNER_NAME="+name)
	cmd.Stdin = strings.NewReader("")
	var out, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &stderr
	err := cmd.Run()
	if err != nil {
		return strings.TrimSpace(out.String()), fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return strings.TrimSpace(out.String()), nil
}

// playwrightPorts runs a console recipe with the stubs and returns, for each `playwright test`
// run, the BREWMDM_E2E_PORT the stub saw ("unset" when it had none).
func playwrightPorts(t *testing.T, env []string, args ...string) []string {
	t.Helper()
	calls, err := runConsoleE2EWith(t, env, args...)
	if err != nil {
		t.Fatalf("just %v failed: %v\n%q", args, err, calls)
	}
	var ports []string
	for _, call := range calls {
		if port, ok := strings.CutPrefix(call, "port "); ok {
			ports = append(ports, port)
		}
	}
	return ports
}

// netlinkProbe is what the isolation library has to change about a process: a routing netlink
// socket bound to multicast groups, which is how Chromium subscribes to the host's link and address
// events, is refused, while the plain bind libc's getifaddrs makes and every interface listing still
// work.
const netlinkProbe = `#include <errno.h>
#include <ifaddrs.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>

static const char *bound(int groups) {
  int fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
  if (fd < 0) return "no-socket";
  struct sockaddr_nl addr;
  memset(&addr, 0, sizeof addr);
  addr.nl_family = AF_NETLINK;
  addr.nl_groups = groups;
  return bind(fd, (struct sockaddr *)&addr, sizeof addr) == 0 ? "allowed" : strerror(errno);
}

int main(void) {
  struct ifaddrs *list;
  printf("groups=%s\nplain=%s\ngetifaddrs=%s\n", bound(RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR),
         bound(0), getifaddrs(&list) == 0 ? "ok" : strerror(errno));
  return 0;
}
`

// The console browser tests talk only to 127.0.0.1, but Chromium aborts their requests with
// net::ERR_NETWORK_CHANGED whenever the host's interfaces change, which on a shared host network is
// whenever a container starts or stops beside them. web/e2e/fixtures/browser-network-isolation.ts
// preloads web/e2e/fixtures/no-netlink-membership.c into the browser so that it cannot subscribe to
// those events. This builds the library with the command the fixture uses and proves what it does
// to a process, without a browser. Linux only: another platform has no netlink.
func TestBrowserNetworkIsolationLibraryRefusesTheNetlinkSubscription(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the isolation library is Linux only: another platform has no netlink to subscribe to")
	}
	compiler, err := exec.LookPath("cc")
	if err != nil {
		t.Skipf("no C compiler on this host, so the isolation library cannot be built here (the browser suite then runs without it and warns): %v", err)
	}
	dir := t.TempDir()
	library := filepath.Join(dir, "no-netlink-membership.so")
	source, err := filepath.Abs(filepath.Join(repoRoot, "web/e2e/fixtures/no-netlink-membership.c"))
	if err != nil {
		t.Fatal(err)
	}
	// The flags are the fixture's: a warning that the gate's compiler raises fails the build there too.
	build := exec.Command(compiler, "-shared", "-fPIC", "-O2", "-Wall", "-Werror", "-o", library, source, "-ldl") // #nosec G204 -- the system compiler on a repository file.
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("the isolation library does not build: %v\n%s", err, out)
	}
	probeSource := filepath.Join(dir, "probe.c")
	if err := os.WriteFile(probeSource, []byte(netlinkProbe), 0o600); err != nil {
		t.Fatal(err)
	}
	probe := filepath.Join(dir, "probe")
	if out, err := exec.Command(compiler, "-o", probe, probeSource).CombinedOutput(); err != nil { // #nosec G204 -- the system compiler on a file this test wrote.
		t.Fatalf("the netlink probe does not build: %v\n%s", err, out)
	}
	run := func(preload string) map[string]string {
		cmd := exec.Command(probe) // #nosec G204 -- the binary this test just built.
		cmd.Env = os.Environ()
		if preload != "" {
			cmd.Env = append(cmd.Env, "LD_PRELOAD="+preload)
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("the netlink probe failed: %v\n%s", err, out)
		}
		got := map[string]string{}
		for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			key, value, _ := strings.Cut(line, "=")
			got[key] = value
		}
		return got
	}

	// The control run: without the library the subscription is allowed, so the refusal below is the
	// library's doing and not this host's.
	if got := run(""); got["groups"] != "allowed" || got["plain"] != "allowed" || got["getifaddrs"] != "ok" {
		t.Fatalf("without the library the probe saw %v, want every netlink call allowed: this host cannot show the difference", got)
	}
	got := run(library)
	if got["groups"] != "Operation not permitted" {
		t.Errorf("with the library, a routing netlink bind to multicast groups = %q, want it refused: the browser would still see host network changes", got["groups"])
	}
	if got["plain"] != "allowed" || got["getifaddrs"] != "ok" {
		t.Errorf("with the library, a bind with no groups = %q and getifaddrs = %q, want both to keep working", got["plain"], got["getifaddrs"])
	}
}
