package main

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
)

func TestGateCanonicalRenameTransition(t *testing.T) {
	for _, mode := range []string{"valid", "missing_step", "renamed_snapshot"} {
		t.Run(mode, func(t *testing.T) {
			fixture := newMigrationFixture(t)
			name := "000000000000_common.sql"
			content := []byte("CREATE TABLE base (id integer PRIMARY KEY);\n")
			candidate := buildTestSource(t, name, content)
			if err := os.Rename(filepath.Join(fixture.root, "db/schema/00_common.sql"), filepath.Join(fixture.root, "db/schema", name)); err != nil {
				t.Fatal(err)
			}
			writeTestFile(t, fixture.root, "db/schema/schema.sha256", candidate.HexDigest()+"\n")
			snapshot := fixture.baseSource.SQL
			if mode == "renamed_snapshot" {
				snapshot = candidate.SQL
			}
			writeTestFile(t, fixture.root, "db/migrations/snapshots/"+fixture.baseDigest+".sql.gz", string(gzipTestData(t, snapshot)))
			paths := []string{"db/schema/00_common.sql", "db/schema/" + name, "db/schema/schema.sha256", "db/migrations/snapshots/" + fixture.baseDigest + ".sql.gz"}
			if mode != "missing_step" {
				writeTestFile(t, fixture.root, "db/migrations/001_canonical_fragment_numbering.sql", fmt.Sprintf("-- brewmdm-migration: 001\n-- from-digest: %s\n-- to-digest: %s\nSELECT 1;\n", fixture.baseDigest, candidate.HexDigest()))
				paths = append(paths, "db/migrations/001_canonical_fragment_numbering.sql")
			}
			gitRun(t, fixture.root, append([]string{"add", "--"}, paths...)...)
			err := checkRepository(fixture.root)
			if mode != "valid" {
				if err == nil {
					t.Fatalf("accepted %s transition", mode)
				}
				if mode == "renamed_snapshot" && !strings.Contains(err.Error(), "snapshot") {
					t.Fatalf("wrong snapshot refusal: %v", err)
				}
				if mode == "missing_step" && !strings.Contains(err.Error(), "migration") {
					t.Fatalf("wrong missing-step refusal: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("staged canonical transition: %v", err)
			}
			gitRun(t, fixture.root, "commit", "-m", "canonical numbering")
			if err := checkRepository(fixture.root); err != nil {
				t.Fatalf("clean first-parent canonical transition: %v", err)
			}
		})
	}
}

func TestGateAcceptsStagedSchemaChange(t *testing.T) {
	fixture := newMigrationFixture(t)
	fixture.stageCandidate(t, fixture.migrationSQL(t, fixture.candidateDigest))

	if err := checkRepository(fixture.root); err != nil {
		t.Fatalf("checkRepository rejected a valid staged change: %v", err)
	}
}

func TestGateRejectsWorktreeIndexDrift(t *testing.T) {
	fixture := newMigrationFixture(t)
	fixture.stageCandidate(t, fixture.migrationSQL(t, fixture.candidateDigest))
	writeTestFile(t, fixture.root, "db/schema/00_common.sql", "CREATE TABLE base (id integer PRIMARY KEY);\nCREATE TABLE drifted (id integer PRIMARY KEY);\n")

	err := checkRepository(fixture.root)
	if err == nil || !strings.Contains(err.Error(), "worktree/index") {
		t.Fatalf("checkRepository error = %v, want worktree/index drift refusal", err)
	}
}

func TestGateRejectsUnmatchedStepDigest(t *testing.T) {
	fixture := newMigrationFixture(t)
	fixture.stageCandidate(t, fixture.migrationSQLWithTo(t, strings.Repeat("0", 64)))

	err := checkRepository(fixture.root)
	if err == nil || !strings.Contains(err.Error(), "migration") {
		t.Fatalf("checkRepository error = %v, want unmatched migration refusal", err)
	}
}

func TestGateRejectsTamperedPriorStep(t *testing.T) {
	fixture := newMigrationFixture(t)
	fixture.stageCandidate(t, fixture.migrationSQL(t, fixture.candidateDigest))
	if err := checkRepository(fixture.root); err != nil {
		t.Fatalf("checkRepository rejected the setup transition: %v", err)
	}
	gitRun(t, fixture.root, "commit", "-m", "add migration")

	stepPath := filepath.Join(fixture.root, "db/migrations/001_add_table.sql")
	step, err := os.ReadFile(stepPath) // #nosec G304 -- fixed fixture filename beneath t.TempDir.
	if err != nil {
		t.Fatal(err)
	}
	step = bytes.Replace(step, []byte("CREATE TABLE added"), []byte("CREATE TABLE altered"), 1)
	// #nosec G703 -- fixed fixture filename beneath t.TempDir.
	if err := os.WriteFile(stepPath, step, 0o600); err != nil {
		t.Fatal(err)
	}
	gitRun(t, fixture.root, "add", "db/migrations/001_add_table.sql")

	err = checkRepository(fixture.root)
	if err == nil || !strings.Contains(err.Error(), "immutable") {
		t.Fatalf("checkRepository error = %v, want immutable step refusal", err)
	}
}

func TestGateRejectsTamperedPriorSnapshot(t *testing.T) {
	fixture := newMigrationFixture(t)
	fixture.stageCandidate(t, fixture.migrationSQL(t, fixture.candidateDigest))
	if err := checkRepository(fixture.root); err != nil {
		t.Fatalf("checkRepository rejected the setup transition: %v", err)
	}
	gitRun(t, fixture.root, "commit", "-m", "add migration")

	snapshotPath := filepath.Join(fixture.root, "db/migrations/snapshots", fixture.baseDigest+".sql.gz")
	data, err := os.ReadFile(snapshotPath) // #nosec G304 -- fixture digest names a file beneath t.TempDir.
	if err != nil {
		t.Fatal(err)
	}
	data[len(data)-1] ^= 1
	// #nosec G703 -- fixture digest names a file beneath t.TempDir.
	if err := os.WriteFile(snapshotPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	gitRun(t, fixture.root, "add", "db/migrations/snapshots/"+fixture.baseDigest+".sql.gz")

	err = checkRepository(fixture.root)
	if err == nil || !strings.Contains(err.Error(), "snapshot") {
		t.Fatalf("checkRepository error = %v, want snapshot refusal", err)
	}
}

func TestGateAcceptsCleanHeadAgainstFirstParent(t *testing.T) {
	fixture := newMigrationFixture(t)
	fixture.stageCandidate(t, fixture.migrationSQL(t, fixture.candidateDigest))
	if err := checkRepository(fixture.root); err != nil {
		t.Fatalf("checkRepository rejected the staged transition: %v", err)
	}
	gitRun(t, fixture.root, "commit", "-m", "add migration")

	if err := checkRepository(fixture.root); err != nil {
		t.Fatalf("checkRepository rejected clean HEAD against its parent: %v", err)
	}
}

func TestGateRejectsUntrackedAndIgnoredSQLInputs(t *testing.T) {
	for _, test := range []struct {
		name  string
		path  string
		setup func(t *testing.T, root string)
	}{
		{
			name: "untracked schema",
			path: "db/schema/untracked.sql",
		},
		{
			name: "ignored migration",
			path: "db/migrations/ignored.sql",
			setup: func(t *testing.T, root string) {
				writeTestFile(t, root, ".gitignore", "db/migrations/ignored.sql\n")
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := newMigrationFixture(t)
			if test.setup != nil {
				test.setup(t, fixture.root)
			}
			writeTestFile(t, fixture.root, test.path, "CREATE TABLE untracked (id integer);\n")

			err := checkRepository(fixture.root)
			if err == nil || !strings.Contains(err.Error(), ".sql") {
				t.Fatalf("checkRepository error = %v, want SQL pathname refusal", err)
			}
		})
	}
}

type migrationFixture struct {
	root            string
	baseDigest      string
	candidateDigest string
	baseSource      appschema.Source
}

func newMigrationFixture(t *testing.T) *migrationFixture {
	t.Helper()
	root := t.TempDir()
	gitRun(t, root, "init", "--quiet")
	gitRun(t, root, "config", "user.name", "BrewMDM migration gate test")
	gitRun(t, root, "config", "user.email", "migration-gate@brewmdm.invalid")

	baseSQL := "CREATE TABLE base (id integer PRIMARY KEY);\n"
	writeTestFile(t, root, "db/schema/00_common.sql", baseSQL)
	baseSource := buildTestSource(t, "00_common.sql", []byte(baseSQL))
	writeTestFile(t, root, "db/schema/schema.sha256", baseSource.HexDigest()+"\n")
	gitRun(t, root, "add", "db/schema/00_common.sql", "db/schema/schema.sha256")
	gitRun(t, root, "commit", "-m", "base schema")

	candidateSQL := baseSQL + "CREATE TABLE added (id integer PRIMARY KEY);\n"
	candidateSource := buildTestSource(t, "00_common.sql", []byte(candidateSQL))
	return &migrationFixture{
		root:            root,
		baseDigest:      baseSource.HexDigest(),
		candidateDigest: candidateSource.HexDigest(),
		baseSource:      baseSource,
	}
}

func (fixture *migrationFixture) stageCandidate(t *testing.T, migrationSQL []byte) {
	t.Helper()
	writeTestFile(t, fixture.root, "db/schema/00_common.sql", "CREATE TABLE base (id integer PRIMARY KEY);\nCREATE TABLE added (id integer PRIMARY KEY);\n")
	writeTestFile(t, fixture.root, "db/schema/schema.sha256", fixture.candidateDigest+"\n")
	writeTestFile(t, fixture.root, "db/migrations/001_add_table.sql", string(migrationSQL))
	writeTestFile(t, fixture.root, "db/migrations/snapshots/"+fixture.baseDigest+".sql.gz", string(gzipTestData(t, fixture.baseSource.SQL)))
	gitRun(t, fixture.root, "add", "db/schema/00_common.sql", "db/schema/schema.sha256", "db/migrations/001_add_table.sql", "db/migrations/snapshots/"+fixture.baseDigest+".sql.gz")
}

func (fixture *migrationFixture) migrationSQL(t *testing.T, toDigest string) []byte {
	t.Helper()
	return fixture.migrationSQLWithTo(t, toDigest)
}

func (fixture *migrationFixture) migrationSQLWithTo(_ *testing.T, toDigest string) []byte {
	return []byte(fmt.Sprintf("-- brewmdm-migration: 001\n-- from-digest: %s\n-- to-digest: %s\nCREATE TABLE added (id integer PRIMARY KEY);\n", fixture.baseDigest, toDigest))
}

func buildTestSource(t *testing.T, name string, content []byte) appschema.Source {
	t.Helper()
	source, err := appschema.Build(fstest.MapFS{name: &fstest.MapFile{Data: content}})
	if err != nil {
		t.Fatalf("build test source: %v", err)
	}
	return source
}

func gzipTestData(t *testing.T, data []byte) []byte {
	t.Helper()
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	if _, err := writer.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return compressed.Bytes()
}

func writeTestFile(t *testing.T, root, relativePath, contents string) {
	t.Helper()
	path := filepath.Join(root, relativePath)
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatalf("make test directory: %v", err)
	}
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatalf("write test file: %v", err)
	}
}

func gitRun(t *testing.T, root string, args ...string) string {
	t.Helper()
	command := exec.Command("git", args...) // #nosec G204 -- only test-authored Git plumbing arguments.
	command.Dir = root
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, output)
	}
	return strings.TrimSpace(string(output))
}
