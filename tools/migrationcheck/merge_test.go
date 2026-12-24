package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
)

// The first new fragment sorts before an existing fragment, just as migration
// 054 does in the original failing merge. The merge adds three ledger steps.
func TestGateBatchedMergeCustody(t *testing.T) {
	for _, mode := range []string{"valid", "valid_grouped", "missing_step", "reordered_steps", "changed_prior_step", "changed_prior_snapshot", "changed_old_fragment", "inexact_intermediate", "changed_merged_step", "changed_merged_snapshot"} {
		t.Run(mode, func(t *testing.T) {
			root, states := newBatchFixture(t, mode == "valid_grouped")
			switch mode {
			case "missing_step":
				gitRun(t, root, "rm", "db/migrations/003_batch.sql")
			case "reordered_steps":
				left := readFixtureFile(t, root, "db/migrations/002_batch.sql")
				right := readFixtureFile(t, root, "db/migrations/003_batch.sql")
				writeTestFile(t, root, "db/migrations/002_batch.sql", strings.Replace(string(right), "migration: 003", "migration: 002", 1))
				writeTestFile(t, root, "db/migrations/003_batch.sql", strings.Replace(string(left), "migration: 002", "migration: 003", 1))
			case "changed_prior_step":
				name := "db/migrations/001_batch.sql"
				writeTestFile(t, root, name, string(readFixtureFile(t, root, name))+"-- altered old SQL\n")
			case "changed_prior_snapshot":
				name := snapshotRoot + "/" + states[0].HexDigest() + ".sql.gz"
				// A different gzip header preserves the digest of the expanded SQL.
				data := readFixtureFile(t, root, name)
				data[4] ^= 1
				writeTestFile(t, root, name, string(data))
			case "changed_old_fragment":
				writeTestFile(t, root, schemaRoot+"/000000000100_base.sql", "CREATE TABLE changed (id integer);\n")
				changed := batchSource(t, root)
				writeTestFile(t, root, schemaDigestPath, changed.HexDigest()+"\n")
				name := "db/migrations/004_batch.sql"
				writeTestFile(t, root, name, strings.ReplaceAll(string(readFixtureFile(t, root, name)), states[4].HexDigest(), changed.HexDigest()))
			case "inexact_intermediate":
				// Keep the ledger and snapshot hashes self-consistent, but replace
				// the intermediate Build SQL with bytes no canonical fragments build.
				oldDigest := states[2].HexDigest()
				inexact := append(append([]byte(nil), states[2].SQL...), '\n')
				newDigest := fmt.Sprintf("%x", sha256.Sum256(inexact))
				gitRun(t, root, "rm", snapshotRoot+"/"+oldDigest+".sql.gz")
				writeTestFile(t, root, snapshotRoot+"/"+newDigest+".sql.gz", string(gzipTestData(t, inexact)))
				for _, name := range []string{"db/migrations/002_batch.sql", "db/migrations/003_batch.sql"} {
					writeTestFile(t, root, name, strings.ReplaceAll(string(readFixtureFile(t, root, name)), oldDigest, newDigest))
				}
			}
			valid := strings.HasPrefix(mode, "valid")
			postMerge := strings.HasPrefix(mode, "changed_merged")
			if !valid && !postMerge {
				gitRun(t, root, "add", "--", schemaRoot, migrationRoot)
				gitRun(t, root, "commit", "-m", "branch candidate mutation")
			}
			finishBatchMerge(t, root)
			if postMerge {
				name := "db/migrations/002_batch.sql"
				if mode == "changed_merged_snapshot" {
					name = snapshotRoot + "/" + states[2].HexDigest() + ".sql.gz"
				}
				data := readFixtureFile(t, root, name)
				if mode == "changed_merged_snapshot" {
					data[4] ^= 1 // Hash-valid expanded SQL, changed committed gzip bytes.
				} else {
					data = append(data, []byte("-- changed after branch commit\n")...)
				}
				writeTestFile(t, root, name, string(data))
				gitRun(t, root, "add", "--", name)
				// Amend only a disposable fixture merge, preserving its two parents.
				gitRun(t, root, "commit", "--amend", "--no-edit")
			}
			err := checkRepository(root)
			if valid {
				if err != nil {
					t.Fatalf("valid three-step merge: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("accepted %s merge", mode)
			}
			want := map[string]string{
				"missing_step":            "not contiguous",
				"reordered_steps":         "forks or leaves a gap",
				"changed_prior_step":      "immutable",
				"changed_prior_snapshot":  "immutable",
				"changed_old_fragment":    "changed or deleted prior schema fragment",
				"inexact_intermediate":    "exact intermediate Build SQL",
				"changed_merged_step":     "immutable",
				"changed_merged_snapshot": "immutable",
			}[mode]
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("want %q refusal, got %v", want, err)
			}
			t.Logf("rejected %s: %v", mode, err)
		})
	}
}

func TestGateBatchStillRequiresMerge(t *testing.T) {
	root, _ := newBatchFixture(t, false)
	finishBatchMerge(t, root)
	gitRun(t, root, "reset", "--soft", "HEAD^1")
	if err := checkRepository(root); err == nil || !strings.Contains(err.Error(), "expected exactly one new migration step") {
		t.Fatalf("staged batch must retain single-step invariant: %v", err)
	}
	gitRun(t, root, "commit", "-m", "linear multi-step transition")
	if err := checkRepository(root); err == nil || !strings.Contains(err.Error(), "expected exactly one new migration step") {
		t.Fatalf("linear batch must retain single-step invariant: %v", err)
	}
}

func newBatchFixture(t *testing.T, grouped bool) (string, []appschema.Source) {
	t.Helper()
	root := t.TempDir()
	gitRun(t, root, "init", "--quiet")
	gitRun(t, root, "config", "user.name", "BrewMDM migration gate test")
	gitRun(t, root, "config", "user.email", "migration-gate@brewmdm.invalid")
	writeTestFile(t, root, schemaRoot+"/000000000100_base.sql", "CREATE TABLE base (id integer);\n")
	base := batchSource(t, root)
	writeTestFile(t, root, schemaDigestPath, base.HexDigest()+"\n")
	gitRun(t, root, "add", "--", schemaRoot)
	gitRun(t, root, "commit", "-m", "base schema")
	states := []appschema.Source{base}
	groups := [][]int{{300}, {200}, {400}, {500}}
	if grouped {
		groups[1] = append(groups[1], 250)
	}
	for i, ordinals := range groups {
		var forwardSQL strings.Builder
		for _, ordinal := range ordinals {
			sql := fmt.Sprintf("CREATE TABLE added%d (id integer);\n", ordinal)
			writeTestFile(t, root, fmt.Sprintf("%s/%012d_added.sql", schemaRoot, ordinal), sql)
			forwardSQL.WriteString(sql)
		}
		next := batchSource(t, root)
		prior := states[len(states)-1]
		writeTestFile(t, root, schemaDigestPath, next.HexDigest()+"\n")
		writeTestFile(t, root, fmt.Sprintf("%s/%03d_batch.sql", migrationRoot, i+1), fmt.Sprintf("-- brewmdm-migration: %03d\n-- from-digest: %s\n-- to-digest: %s\n%s", i+1, prior.HexDigest(), next.HexDigest(), forwardSQL.String()))
		writeTestFile(t, root, snapshotRoot+"/"+prior.HexDigest()+".sql.gz", string(gzipTestData(t, prior.SQL)))
		gitRun(t, root, "add", "--", schemaRoot, migrationRoot)
		gitRun(t, root, "commit", "-m", "one canonical transition")
		states = append(states, next)
		if i == 0 {
			gitRun(t, root, "branch", "before-batch")
			gitRun(t, root, "checkout", "-b", "batch")
		}
	}
	return root, states
}

func finishBatchMerge(t *testing.T, root string) {
	t.Helper()
	gitRun(t, root, "checkout", "--detach", "before-batch")
	gitRun(t, root, "merge", "--no-ff", "-m", "integrate batch", "batch")
}

func batchSource(t *testing.T, root string) appschema.Source {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(root, schemaRoot, "*.sql"))
	if err != nil {
		t.Fatal(err)
	}
	files := fstest.MapFS{}
	for _, name := range paths {
		files[filepath.Base(name)] = &fstest.MapFile{Data: readFixtureFile(t, root, schemaRoot+"/"+filepath.Base(name))}
	}
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatal(err)
	}
	return source
}

func readFixtureFile(t *testing.T, root, name string) []byte {
	t.Helper()
	confined, err := os.OpenRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = confined.Close() }()
	contents, err := confined.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return contents
}
