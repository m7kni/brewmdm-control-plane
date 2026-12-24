package gaterecipe

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func TestGateGuardRequirePass(t *testing.T) {
	t.Parallel()
	const passFirst = "--- PASS: TestFirst (0.00s)\n"
	for _, tc := range []struct {
		name, log, missing string
	}{
		{"all passed", passFirst + "--- PASS: TestSecond (0.00s)\n", ""},
		{"missing exact name", passFirst + "--- PASS: TestSecondExtra (0.00s)\n", "TestSecond"},
		{"skipped", passFirst + "--- SKIP: TestSecond (0.00s)\n", "TestSecond"},
		{"empty", "", "TestFirst"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			log := filepath.Join(t.TempDir(), "go test.log")
			if err := os.WriteFile(log, []byte(tc.log), 0o600); err != nil {
				t.Fatal(err)
			}
			cmd := exec.CommandContext(t.Context(), "just", "--no-deps", "_require-pass", log, "TestFirst", "TestSecond") // #nosec G204 -- fixed program, recipe and test names; log is a temp file.
			cmd.Dir = repoRoot
			cmd.Env = recipeEnv()
			out, err := cmd.CombinedOutput()
			if tc.missing == "" {
				if err != nil {
					t.Fatalf("all named tests passed but _require-pass failed: %v\n%s", err, out)
				}
			} else if err == nil || !strings.Contains(string(out), tc.missing+" did not pass") {
				t.Fatalf("want a failure identifying %s, got %v\n%s", tc.missing, err, out)
			}
		})
	}
}

func TestGateGuardSplitGateLegs(t *testing.T) {
	t.Parallel()
	cmd := exec.CommandContext(t.Context(), "just", "--dump", "--dump-format", "json") // #nosec G204 -- fixed program and arguments.
	cmd.Dir = repoRoot
	cmd.Env = recipeEnv()
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("dump justfile: %v\n%s", err, out)
	}
	var dump struct {
		Recipes map[string]struct {
			Dependencies []struct{ Recipe string }
		}
	}
	if err := json.Unmarshal(out, &dump); err != nil {
		t.Fatalf("decode justfile dump: %v", err)
	}
	check, checkOK := dump.Recipes["check"]
	split, splitOK := dump.Recipes["check-without-go"]
	if !checkOK || !splitOK || len(check.Dependencies) == 0 || len(split.Dependencies) == 0 {
		t.Fatal("expected both gate recipes and their dependencies in the dump")
	}
	var want, got []string
	for _, dep := range check.Dependencies {
		if dep.Recipe != "_check-heavy" {
			want = append(want, dep.Recipe)
		}
	}
	for _, dep := range split.Dependencies {
		got = append(got, dep.Recipe)
	}
	if !slices.Equal(got, want) {
		t.Errorf("check-without-go dependencies = %v, want check dependencies except _check-heavy: %v", got, want)
	}
}

func TestGateGuardNamedRecipes(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	justfile, err := os.ReadFile(filepath.Join(repoRoot, "justfile"))
	if err != nil {
		t.Fatal(err)
	}
	// Exercise both recipes with no tool downloads or real Go test run.
	files := []struct {
		path, contents string
		mode           os.FileMode
	}{
		{"justfile", string(justfile), 0o600},
		{"bin/go", "#!/bin/sh\nprintf '%s' \"$STUB_GO_OUTPUT\"\nexit \"$STUB_GO_EXIT\"\n", 0o700},
		{"internal/sbom/validation/provision-linux-tools.sh", "#!/bin/sh\nexit 0\n", 0o700},
	}
	for _, f := range files {
		path := filepath.Join(dir, f.path)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(f.contents), f.mode); err != nil {
			t.Fatal(err)
		}
	}
	for _, recipe := range []struct {
		args, names []string
	}{
		{[]string{"test-authority-inventory"}, []string{"TestRoleNameAuthorityIsAllowlisted", "TestCapabilitiesBuiltFromStringsAreClosed", "TestDirectRoleCapabilityAuthorityUsesPrincipal", "TestNativeOwnerCallSiteAllowlist"}},
		{[]string{"sbom-contract", filepath.Join(dir, "validators"), "arm64"}, []string{"TestExecutableAdaptersRunProvisionedTools"}},
	} {
		last := recipe.names[len(recipe.names)-1]
		var log strings.Builder
		for _, name := range recipe.names[:len(recipe.names)-1] {
			log.WriteString("--- PASS: " + name + " (0.00s)\n")
		}
		pass := log.String() + "--- PASS: " + last + " (0.00s)\n"
		for _, tc := range []struct {
			name, log, diagnostic string
			goExit, wantExit      int
		}{
			{"passed", pass, "", 0, 0},
			{"skipped", log.String() + "--- SKIP: " + last + " (0.00s)\n", last + " did not pass", 0, 1},
			{"pipeline failure despite PASS lines", pass, "", 17, 17},
		} {
			t.Run(recipe.args[0]+"/"+tc.name, func(t *testing.T) {
				cmd := exec.CommandContext(t.Context(), "just", recipe.args...) // #nosec G204 -- fixed program and recipes; path is a temp directory.
				cmd.Dir = dir
				cmd.Env = append(recipeEnv("PATH=", "STUB_GO_"),
					"PATH="+filepath.Join(dir, "bin")+string(os.PathListSeparator)+os.Getenv("PATH"),
					"GOFLAGS=-count=1", "STUB_GO_OUTPUT="+tc.log, "STUB_GO_EXIT="+strconv.Itoa(tc.goExit))
				out, err := cmd.CombinedOutput()
				if gotExit := cmd.ProcessState.ExitCode(); gotExit != tc.wantExit || !strings.Contains(string(out), tc.log) || !strings.Contains(string(out), tc.diagnostic) {
					t.Fatalf("want exit %d, Go output and diagnostic %q, got %v\n%s", tc.wantExit, tc.diagnostic, err, out)
				}
			})
		}
	}
}
