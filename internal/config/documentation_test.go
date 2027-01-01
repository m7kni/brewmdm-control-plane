package config_test

import (
	"bytes"
	"io/fs"
	"os"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/config"
)

// TestOperatorGuideNamesEveryEnvironmentKey keeps the operator guide's
// configuration reference whole: every BrewMDM or OpenTelemetry key named
// by non-test Go under internal/ or cmd/ must appear there as a complete word.
func TestOperatorGuideNamesEveryEnvironmentKey(t *testing.T) {
	t.Parallel()

	repo := openDocumentationRepository(t)
	keys := sourceConfigurationKeys(t, repo)
	if len(keys) == 0 {
		t.Fatal("found no configuration keys in non-test Go source")
	}

	guide, err := fs.ReadFile(repo, "docs/operator-guide.md")
	if err != nil {
		t.Fatal(err)
	}
	_, reference, found := strings.Cut(string(guide), "\n## Configuration reference\n")
	if !found {
		t.Fatal("docs/operator-guide.md has no Configuration reference section")
	}
	reference, _, _ = strings.Cut(reference, "\n## ")
	documented := map[string]struct{}{}
	for _, key := range configurationKeyPattern.FindAllString(reference, -1) {
		documented[key] = struct{}{}
	}
	var missing []string
	for key := range keys {
		if _, found := documented[key]; !found {
			missing = append(missing, key)
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Fatalf("docs/operator-guide.md Configuration reference is missing %d configuration keys:\n%s", len(missing), strings.Join(missing, "\n"))
	}
}

// startupEnablementKeys are the only *_ENABLED keys the server may read. Each
// enables start-up configuration (a server role with its secret references,
// a telemetry export, a credentialed connection or a development-only path), never a finished
// feature: features ship on, and a switch with a wider effect is a runtime
// setting in Settings (#1566, docs/decisions.md "Every finished feature is on").
var startupEnablementKeys = map[string]string{
	"BREWMDM_FARO_REPLAY_ENABLED":             "permission to export replay to the deployment's external telemetry collector",
	"BREWMDM_DEV_AUTH_ENABLED":                "development authentication, refused in production",
	"BREWMDM_NONPRODUCTION_OIDC_SEED_ENABLED": "the non-production first-Owner seed",
}

var configurationKeyPattern = regexp.MustCompile(`\b(?:BREWMDM|OTEL)_[A-Z0-9_]+\b`)

// Scan source spellings, including constants and tables outside lookup calls.
func sourceConfigurationKeys(t *testing.T, repo fs.FS) map[string][]string {
	t.Helper()
	keys := map[string][]string{}
	for _, dir := range []string{"internal", "cmd"} {
		err := fs.WalkDir(repo, dir, func(path string, entry fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			source, err := fs.ReadFile(repo, path)
			if err != nil {
				return err
			}
			// Most files have neither literal prefix required by the pattern.
			if !bytes.Contains(source, []byte("BREWMDM_")) && !bytes.Contains(source, []byte("OTEL_")) {
				return nil
			}
			for _, key := range configurationKeyPattern.FindAllString(string(source), -1) {
				keys[key] = append(keys[key], path)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return keys
}

// TestNoFeatureFlagEnvironmentKeys fails when Go source names an *_ENABLED
// environment key that is neither start-up enablement nor retired: a finished
// feature has no environment switch.
func TestNoFeatureFlagEnvironmentKeys(t *testing.T) {
	t.Parallel()
	repo := openDocumentationRepository(t)
	retired := map[string]bool{}
	for _, key := range config.RetiredKeys {
		retired[key] = true
	}
	var flags []string
	for key, paths := range sourceConfigurationKeys(t, repo) {
		if !strings.HasSuffix(key, "_ENABLED") || strings.HasPrefix(key, "OTEL_") {
			continue
		}
		if _, ok := startupEnablementKeys[key]; ok || retired[key] {
			continue
		}
		flags = append(flags, key+" ("+strings.Join(paths, ", ")+")")
	}
	sort.Strings(flags)
	if len(flags) > 0 {
		t.Fatalf("Go source reads feature-flag environment keys; ship the feature on or make its switch a runtime setting (internal/runtimesettings):\n%s", strings.Join(flags, "\n"))
	}
}

// TestOperatorGuideReferenceNamesOnlyKeysTheServerKnows is the reverse of
// TestOperatorGuideNamesEveryEnvironmentKey: a key the reference documents
// must still be named by non-test Go source, so a removed key cannot linger
// as if the server read it. Retired keys stay documented as retired.
func TestOperatorGuideReferenceNamesOnlyKeysTheServerKnows(t *testing.T) {
	t.Parallel()
	repo := openDocumentationRepository(t)
	keys := sourceConfigurationKeys(t, repo)
	guide, err := fs.ReadFile(repo, "docs/operator-guide.md")
	if err != nil {
		t.Fatal(err)
	}
	_, reference, found := strings.Cut(string(guide), "\n## Configuration reference\n")
	if !found {
		t.Fatal("docs/operator-guide.md has no Configuration reference section")
	}
	reference, _, _ = strings.Cut(reference, "\n## ")
	retiredSection, hasRetired := "", false
	if _, after, ok := strings.Cut(reference, "\n### Retired keys\n"); ok {
		retiredSection, _, _ = strings.Cut(after, "\n### ")
		hasRetired = true
	}
	if !hasRetired {
		t.Fatal("the Configuration reference has no Retired keys section")
	}
	var stale []string
	for _, key := range regexp.MustCompile(`\b(?:BREWMDM|OTEL)_[A-Z0-9_]+\b`).FindAllString(reference, -1) {
		if _, ok := keys[key]; !ok && !slices.Contains(environmentLibraryKeys, key) {
			stale = append(stale, key)
		}
	}
	for _, key := range config.RetiredKeys {
		if !strings.Contains(retiredSection, "`"+key+"`") {
			stale = append(stale, key+" (retired, but missing from the Retired keys section)")
		}
	}
	sort.Strings(stale)
	stale = slices.Compact(stale)
	if len(stale) > 0 {
		t.Fatalf("docs/operator-guide.md Configuration reference documents keys the server does not know:\n%s", strings.Join(stale, "\n"))
	}
}

func TestOperatorGuideRetiresMDMCommissioningInputsForReleaseReader(t *testing.T) {
	t.Parallel()

	guide, err := fs.ReadFile(openDocumentationRepository(t), "docs/operator-guide.md")
	if err != nil {
		t.Fatal(err)
	}
	_, reference, found := strings.Cut(string(guide), "\n## Configuration reference\n")
	if !found {
		t.Fatal("docs/operator-guide.md has no Configuration reference section")
	}
	reference, _, _ = strings.Cut(reference, "\n## ")
	_, section, found := strings.Cut(reference, "\n### Retired keys\n")
	if !found {
		t.Fatal("the Configuration reference has no Retired keys section")
	}
	section, _, _ = strings.Cut(section, "\n### ")

	// Match how a deployment reads this table.
	// A key mentioned in a grouped cell is not a retired row to that reader.
	row := regexp.MustCompile("^\\| `([A-Z][A-Z0-9_]+)` \\|[^|]*\\|")
	retired := map[string]bool{}
	for line := range strings.SplitSeq(section, "\n") {
		if match := row.FindStringSubmatch(line); match != nil {
			retired[match[1]] = true
		}
	}
	for _, key := range []string{
		"BREWMDM_MDM_ENABLED",
		"BREWMDM_MDM_PUSH_SECRET_REFERENCE",
		"BREWMDM_MDM_PUSH_SECRET_VERSION",
		"BREWMDM_MDM_TOPIC",
		"BREWMDM_MDM_SIGNATURE_SKEW_SECONDS",
	} {
		if !retired[key] {
			t.Errorf("release reader cannot classify %s as retired: expected a one-key table row under Retired keys", key)
		}
	}
}

// TestOperatorGuideStatesAssetSidecarDatabaseRules keeps the guide honest about
// the asset sidecar's database URL: it is stricter than the application
// authority, so the guide must name the dedicated login and the one accepted
// TLS mode the sidecar enforces in cmd/brewmdm-mdm-assets.
func TestOperatorGuideStatesAssetSidecarDatabaseRules(t *testing.T) {
	t.Parallel()

	repo := openDocumentationRepository(t)
	source, err := fs.ReadFile(repo, "cmd/brewmdm-mdm-assets/main.go")
	if err != nil {
		t.Fatal(err)
	}
	login := regexp.MustCompile(`Username\(\) != "([a-z0-9_]+)"`).FindStringSubmatch(string(source))
	if login == nil {
		t.Fatal("cmd/brewmdm-mdm-assets no longer pins a database login in validDatabaseURL; update this test")
	}
	mode := regexp.MustCompile(`sslmode\[0\] == "([a-z-]+)"`).FindStringSubmatch(string(source))
	if mode == nil {
		t.Fatal("cmd/brewmdm-mdm-assets no longer pins an sslmode in validDatabaseURL; update this test")
	}

	guide, err := fs.ReadFile(repo, "docs/operator-guide.md")
	if err != nil {
		t.Fatal(err)
	}
	_, section, found := strings.Cut(string(guide), "### Sidecar listen addresses")
	if !found {
		t.Fatal("docs/operator-guide.md has no \"Sidecar listen addresses\" section")
	}
	for _, want := range []string{login[1], "sslmode=" + mode[1]} {
		if !strings.Contains(section, want) {
			t.Errorf("the sidecar section of docs/operator-guide.md does not state %q, which the asset sidecar requires of BREWMDM_DATABASE_URL", want)
		}
	}
}

// TestPublishedDocsAvoidExcludedAndBrokenMarkdownLinks guards the strict
// brewmdm-docs hub build: a published Markdown page under docs/ must not link
// to a missing page, a path outside docs/, or a page excluded by docs.toml.
func TestPublishedDocsAvoidExcludedAndBrokenMarkdownLinks(t *testing.T) {
	t.Parallel()

	repo := openDocumentationRepository(t)
	rawManifest, err := fs.ReadFile(repo, "docs.toml")
	if err != nil {
		t.Fatal(err)
	}
	excludes := parseDocsManifestExcludes(t, string(rawManifest))
	// Always match the hub's default excludes in m7kni/brewmdm-docs scripts/build_docs.py.
	excludes = append(excludes, "history/**", "superpowers/**")

	isExcluded := func(docRel string) bool {
		for _, pattern := range excludes {
			if prefix, ok := strings.CutSuffix(pattern, "/**"); ok {
				if docRel == prefix || strings.HasPrefix(docRel, prefix+"/") {
					return true
				}
				continue
			}
			matched, err := path.Match(pattern, docRel)
			if err != nil {
				t.Fatalf("invalid exclude glob %q in docs.toml: %v", pattern, err)
			}
			if matched {
				return true
			}
		}
		return false
	}

	linkPattern := regexp.MustCompile(`\[[^\]]+\]\(([^)]+)\)`)
	var problems []string
	err = fs.WalkDir(repo, "docs", func(filePath string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() || !strings.HasSuffix(filePath, ".md") {
			return nil
		}
		docRel := strings.TrimPrefix(filePath, "docs/")
		if isExcluded(docRel) {
			return nil
		}
		data, err := fs.ReadFile(repo, filePath)
		if err != nil {
			return err
		}
		inFence := false
		for idx, line := range strings.Split(string(data), "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "~~~") {
				inFence = !inFence
				continue
			}
			if inFence {
				continue
			}
			for _, match := range linkPattern.FindAllStringSubmatch(line, -1) {
				target := strings.TrimSpace(match[1])
				target, _, _ = strings.Cut(target, "#")
				target, _, _ = strings.Cut(target, "?")
				if target == "" || strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") || strings.HasPrefix(target, "mailto:") {
					continue
				}
				if !strings.HasSuffix(target, ".md") {
					continue
				}
				resolved := path.Clean(path.Join(path.Dir(docRel), target))
				if resolved == ".." || strings.HasPrefix(resolved, "../") || strings.HasPrefix(resolved, "/") {
					problems = append(problems, filePath+":"+strconv.Itoa(idx+1)+" links outside docs/: "+target)
					continue
				}
				if isExcluded(resolved) {
					problems = append(problems, filePath+":"+strconv.Itoa(idx+1)+" links to docs.toml-excluded page "+resolved)
					continue
				}
				if _, statErr := fs.Stat(repo, "docs/"+resolved); statErr != nil {
					problems = append(problems, filePath+":"+strconv.Itoa(idx+1)+" links to missing page "+resolved)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(problems) > 0 {
		t.Fatalf("published docs contain broken or excluded Markdown links:\n%s", strings.Join(problems, "\n"))
	}
}

func parseDocsManifestExcludes(t *testing.T, manifest string) []string {
	t.Helper()
	_, after, found := strings.Cut(manifest, "exclude = [")
	if !found {
		t.Fatal("docs.toml has no exclude = [ array")
	}
	block, _, found := strings.Cut(after, "]")
	if !found {
		t.Fatal("docs.toml exclude array is unterminated")
	}
	entryPattern := regexp.MustCompile(`"([^"]+)"`)
	var excludes []string
	for _, match := range entryPattern.FindAllStringSubmatch(block, -1) {
		excludes = append(excludes, match[1])
	}
	return excludes
}

func openDocumentationRepository(t *testing.T) fs.FS {
	t.Helper()
	root, err := os.OpenRoot("../..")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	})
	return root.FS()
}
