package schema_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSQLCDirectoryGenerationResolvesFourDigitDependency(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	version, err := exec.CommandContext(ctx, "sqlc", "version").CombinedOutput()
	if err != nil {
		t.Fatalf("sqlc version: %v\n%s", err, version)
	}
	// The task surface, not a second pin, owns the required tool version.
	taskSurface, err := os.ReadFile("../../justfile")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(taskSurface), `sqlc_version := "`+strings.TrimSpace(string(version))+`"`) {
		t.Fatalf("sqlc version %q is not pinned in justfile", version)
	}
	root := t.TempDir()
	dir := filepath.Join(root, "schema")
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	for _, name := range currentFragmentNames(t) {
		data, err := os.ReadFile(filepath.Join("../../db/schema", name)) // #nosec G304 -- basename from the fixed repository SQL glob, not external input.
		if err != nil {
			t.Fatal(err)
		}
		// #nosec G703 -- name is a glob-derived basename and dir is beneath t.TempDir.
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(root, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("schema/000000001000_ordering_probe.sql", "ALTER TABLE advisory_finding_transitions ADD COLUMN ordering_probe boolean NOT NULL DEFAULT false;\n")
	write("query.sql", "-- name: ReadOrderingProbe :one\nSELECT ordering_probe FROM advisory_finding_transitions LIMIT 1;\n")
	write("sqlc.yaml", "version: \"2\"\nsql:\n  - engine: postgresql\n    schema: schema\n    queries: query.sql\n    gen:\n      go:\n        package: probe\n        out: generated\n")
	cmd := exec.CommandContext(ctx, "sqlc", "generate")
	cmd.Dir = root
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("sqlc whole catalog plus ordinal-1000 dependency: %v\n%s", err, output)
	}
	generated, err := os.ReadFile(filepath.Join(root, "generated", "query.sql.go")) // #nosec G304 -- fixed generated filename beneath t.TempDir.
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(generated), "ReadOrderingProbe(ctx context.Context) (bool, error)") {
		t.Fatalf("generated public query does not consume boolean probe:\n%s", generated)
	}
	models, err := os.ReadFile(filepath.Join(root, "generated", "models.go")) // #nosec G304 -- fixed generated filename beneath t.TempDir.
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(models), "OrderingProbe") {
		t.Fatal("generated model has no probe field")
	}
}
