package gaterecipe

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func TestPinnedCopiesAgree(t *testing.T) {
	t.Parallel()
	read := func(path string) string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(repoRoot, path)) // #nosec G304 -- fixed repository-relative paths named by this test.
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	one := func(path, pattern string) string {
		t.Helper()
		m := regexp.MustCompile(pattern).FindAllStringSubmatch(read(path), -1)
		if len(m) != 1 {
			t.Fatalf("%s: expected one match for %s, got %d", path, pattern, len(m))
		}
		return m[0][1]
	}
	image := one("internal/testdb/harness.go", `(?m)^const PostgresImage = "(docker\.io/library/postgres:[^"]+)"$`)
	compose := one("compose.yaml", `(?m)^\s+image: (postgres:[^\s]+)\s*$`)
	if strings.TrimPrefix(image, "docker.io/library/") != compose {
		t.Errorf("compose %s disagrees with testdb image %s", compose, image)
	}
	for _, c := range []struct {
		path, pkg, method string
		arg               int
		qualified         bool
	}{
		{"internal/testdb/harness.go", "postgres", "Run", 1, false},
		{"internal/testdb/readiness_integration_test.go", "postgres", "Run", 1, false},
		{"internal/mdm/ade/custody_file_test.go", "exec", "CommandContext", 9, true},
	} {
		file, err := parser.ParseFile(token.NewFileSet(), c.path, read(c.path), 0)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		ast.Inspect(file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) <= c.arg {
				return true
			}
			fn, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || fn.Sel.Name != c.method {
				return true
			}
			pkg, ok := fn.X.(*ast.Ident)
			if !ok || pkg.Name != c.pkg {
				return true
			}
			if c.qualified {
				sel, ok := call.Args[c.arg].(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != "PostgresImage" {
					return true
				}
				id, ok := sel.X.(*ast.Ident)
				found = found || (ok && id.Name == "testdb")
			} else {
				id, ok := call.Args[c.arg].(*ast.Ident)
				found = found || (ok && id.Name == "PostgresImage")
			}
			return true
		})
		if !found {
			t.Errorf("%s does not use canonical image at consumer", c.path)
		}
	}
	versions := []string{
		one("justfile", `(?m)^golangci_version := "v?([^"]+)"$`),
		one("scripts/cloud-environment-setup.sh", `(?m)^readonly GOLANGCI_LINT_VERSION="v?([^"]+)"$`),
	}
	if versions[0] != versions[1] {
		t.Errorf("golangci-lint pin drift: %v", versions)
	}
	cmd := exec.Command("git", "ls-files", "-z") // #nosec G204 -- fixed command.
	cmd.Dir = repoRoot
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	files := strings.Split(strings.TrimSuffix(string(out), "\x00"), "\x00")
	literal := regexp.MustCompile(`postgres:[0-9]`)
	for _, path := range files {
		if !strings.HasSuffix(path, ".go") {
			continue
		}
		want := 0
		if path == "internal/testdb/harness.go" {
			want = 1
		}
		if n := len(literal.FindAllString(read(path), -1)); n != want {
			t.Errorf("%s has %d PostgreSQL image literals, want %d", path, n, want)
		}
	}
	var config struct {
		PackageRules []struct {
			MatchDatasources  []string `json:"matchDatasources"`
			MatchPackageNames []string `json:"matchPackageNames"`
			MatchDepNames     []string `json:"matchDepNames"`
			MatchFileNames    []string `json:"matchFileNames"`
			GroupName         string   `json:"groupName"`
			Automerge         *bool    `json:"automerge"`
		} `json:"packageRules"`
		CustomManagers []struct {
			ManagerFilePatterns    []string `json:"managerFilePatterns"`
			MatchStrings           []string `json:"matchStrings"`
			DatasourceTemplate     string   `json:"datasourceTemplate"`
			DepNameTemplate        string   `json:"depNameTemplate"`
			ExtractVersionTemplate string   `json:"extractVersionTemplate"`
		} `json:"customManagers"`
	}
	if err := json.Unmarshal([]byte(read("renovate.json")), &config); err != nil {
		t.Fatal(err)
	}
	postgresGroup, runnerGroup := false, false
	arbitreRules, arbitreManual := 0, false
	for _, rule := range config.PackageRules {
		if slices.Contains(rule.MatchDepNames, "jdx/arbitre") {
			arbitreRules++
			arbitreManual = len(rule.MatchDepNames) == 1 && rule.GroupName != "" && rule.GroupName != "runner-image tools" && rule.Automerge != nil && !*rule.Automerge
		}
		if rule.GroupName == "postgres" && len(rule.MatchDatasources) == 1 && rule.MatchDatasources[0] == "docker" && len(rule.MatchPackageNames) == 1 && rule.MatchPackageNames[0] == "postgres" {
			postgresGroup = true
		}
		if rule.GroupName == "runner-image tools" {
			for _, path := range rule.MatchFileNames {
				if path == "justfile" {
					runnerGroup = true
				}
			}
		}
	}
	if !postgresGroup || !runnerGroup {
		t.Errorf("missing postgres or runner-image grouping")
	}
	if arbitreRules != 1 || !arbitreManual {
		t.Errorf("jdx/arbitre must match exactly one dedicated non-automerge rule (found %d matching rules)", arbitreRules)
	}
	found := map[string]bool{"internal/testdb/harness.go": false}
	for _, manager := range config.CustomManagers {
		for _, pattern := range manager.ManagerFilePatterns {
			if len(pattern) < 2 || pattern[0] != '/' || pattern[len(pattern)-1] != '/' {
				t.Fatalf("unsupported manager file pattern %q", pattern)
			}
			re, err := regexp.Compile(pattern[1 : len(pattern)-1])
			if err != nil {
				t.Fatal(err)
			}
			matched := false
			for target := range found {
				if re.MatchString(target) {
					for _, other := range files {
						if other != target && re.MatchString(other) {
							t.Errorf("manager for %s also matches %s", target, other)
						}
					}
				}
			}
			for _, path := range files {
				if !re.MatchString(path) {
					continue
				}
				matched = true
				for _, match := range manager.MatchStrings {
					r, err := regexp.Compile(match)
					if err != nil {
						t.Fatal(err)
					}
					captures := r.FindAllStringSubmatch(read(path), -1)
					if len(captures) == 0 {
						t.Errorf("manager %s does not match %s", pattern, path)
					}
					if _, ok := found[path]; ok {
						if len(captures) != 1 {
							t.Errorf("manager for %s matches %d times", path, len(captures))
							continue
						}
						index := r.SubexpIndex("currentValue")
						if index < 0 {
							t.Errorf("manager for %s has no currentValue", path)
							continue
						}
						want := strings.TrimPrefix(compose, "postgres:")
						if !strings.Contains(captures[0][0], `const PostgresImage = "`+image+`"`) {
							t.Errorf("postgres manager does not match qualified literal")
						}
						if captures[0][index] != want || manager.DepNameTemplate != "postgres" || manager.DatasourceTemplate != "docker" || manager.ExtractVersionTemplate != "" {
							t.Errorf("manager for %s captured wrong value or metadata", path)
						} else {
							found[path] = true
						}
					}
				}
			}
			if !matched {
				t.Errorf("manager pattern %s matches no tracked file", pattern)
			}
		}
	}
	for path, ok := range found {
		if !ok {
			t.Errorf("no valid manager for %s", path)
		}
	}
}

func TestHubActionPinsCarryVersionComments(t *testing.T) {
	t.Parallel()
	var paths []string
	for _, pattern := range []string{".github/workflows/*.yml", ".github/workflows/*.yaml", ".github/actions/*/action.yml"} {
		found, err := filepath.Glob(filepath.Join(repoRoot, pattern))
		if err != nil {
			t.Fatal(err)
		}
		paths = append(paths, found...)
	}
	if len(paths) == 0 {
		t.Fatal("no workflow or action files found")
	}
	// Every rknightion/.github action or reusable workflow pin must carry a 40-character SHA
	// and a trailing # vX.Y.Z comment so Renovate tracks updates.
	usesLine := regexp.MustCompile(`^\s*(?:-\s*)?uses:\s*['"]?(rknightion/\.github/[^'"\s]+)['"]?(.*)$`)
	shaWithTag := regexp.MustCompile(`^@[0-9a-f]{40}\s+#\s*v[0-9]+\.[0-9]+\.[0-9]+(?:\s|$)`)
	for _, path := range paths {
		data, err := os.ReadFile(path) // #nosec G304 -- workflow or action file found by Glob in this repository.
		if err != nil {
			t.Fatal(err)
		}
		rel, err := filepath.Rel(repoRoot, path)
		if err != nil {
			t.Fatal(err)
		}
		rel = filepath.ToSlash(rel)
		for i, line := range strings.Split(string(data), "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			m := usesLine.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			ref := m[1]
			tail := strings.TrimRight(m[2], "\r")
			at := strings.IndexByte(ref, '@')
			if at < 0 || !shaWithTag.MatchString(ref[at:]+tail) {
				t.Errorf("%s:%d: rknightion/.github pin must use a 40-character SHA with a # vX.Y.Z comment: %s", rel, i+1, trimmed)
			}
		}
	}
}
