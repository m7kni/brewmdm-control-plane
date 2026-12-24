package schema_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

func currentFragmentNames(t *testing.T) []string {
	t.Helper()
	paths, err := filepath.Glob("../../db/schema/*.sql")
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) == 0 {
		t.Fatal("no current fragments")
	}
	names := make([]string, 0, len(paths))
	for _, p := range paths {
		names = append(names, filepath.Base(p))
	}
	sort.Strings(names)
	return names
}

func TestCurrentSchemaNumericAndSQLCByteOrdersAgree(t *testing.T) {
	t.Parallel()
	names := currentFragmentNames(t)
	source := currentSchemaCached(t)
	var runtimeNames []string
	for _, line := range strings.Split(string(source.SQL), "\n") {
		if name, ok := strings.CutPrefix(line, "-- brewmdm-schema-fragment: "); ok {
			runtimeNames = append(runtimeNames, name)
		}
	}
	// Check the actual order first so the legacy RED discriminates the order bug,
	// rather than merely observing the new canonical-name requirement.
	if strings.Join(runtimeNames, "\n") != strings.Join(names, "\n") {
		t.Fatalf("runtime numeric order differs from sqlc byte order\nruntime: %v\nbyte: %v", runtimeNames, names)
	}
	canonical := regexp.MustCompile(`^[0-9]{12}_[a-z][a-z0-9_]*\.sql$`)
	for _, name := range names {
		if !canonical.MatchString(name) {
			t.Fatalf("current fragment is not canonical: %s", name)
		}
	}
	data, err := os.ReadFile("../../sqlc.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var config struct {
		SQL []struct {
			Schema any `yaml:"schema"`
		} `yaml:"sql"`
	}
	if err := yaml.Unmarshal(data, &config); err != nil {
		t.Fatal(err)
	}
	if len(config.SQL) == 0 {
		t.Fatal("sqlc has no directory inputs")
	}
	for _, block := range config.SQL {
		if block.Schema != "db/schema" {
			t.Fatalf("sqlc schema input = %#v, want directory db/schema", block.Schema)
		}
	}
}

func TestFreshSchemaByteOrderCatalogMatchesRuntime(t *testing.T) {
	harness := startEmptyParallel(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	current := currentSchemaCached(t)
	fpApply(ctx, t, harness, current)
	want := fpCatalogFingerprint(ctx, t, harness)
	harness.Reset(t)
	var sql bytes.Buffer
	for _, name := range currentFragmentNames(t) {
		data, err := os.ReadFile(filepath.Join("../../db/schema", name)) // #nosec G304 -- basename from the fixed repository SQL glob, not external input.
		if err != nil {
			t.Fatal(err)
		}
		sql.Write(data)
		sql.WriteByte('\n')
	}
	if _, err := harness.MigrationPool().Exec(ctx, sql.String()); err != nil {
		t.Fatalf("whole-catalog byte-order application: %v", err)
	}
	if got := fpCatalogFingerprint(ctx, t, harness); !bytes.Equal(got, want) {
		t.Fatalf("byte-order catalog differs from runtime\ngot: %s\nwant: %s", got, want)
	}
}
