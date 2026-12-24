package fingerprinttest_test

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

// Count distinct fresh schema shapes needed in each process: an immediate
// target can also supply the next baseline in that process. Keep the expensive
// early walks balanced as the migration chain grows.
func TestFingerprintShardsShareFreshTargetsWithNearbyBaselines(t *testing.T) {
	const steps = 26 * fingerprinttest.Shards
	var shapes [fingerprinttest.Shards]map[int]bool
	var counts [fingerprinttest.Shards]int
	for index := range steps {
		shard := fingerprinttest.ShardOf(index)
		counts[shard]++
		if shapes[shard] == nil {
			shapes[shard] = make(map[int]bool)
		}
		shapes[shard][index] = true
		shapes[shard][index+1] = true
	}
	for i, count := range counts {
		if count != 26 || len(shapes[i]) > 39 {
			t.Errorf("shard %d needs %d fresh shapes for %d steps, want at most 39 for 26 steps", i, len(shapes[i]), count)
		}
	}
}

// TestShardPackagesCoverEveryStep is the custody proof for the split: the
// shard packages on disk are exactly shard00..shard(Shards-1), each runs the
// fingerprint walk for its own index and nothing else, and ShardOf deals every
// current migration step to exactly one of them. Losing a shard package, or
// two packages claiming one index, would silently drop steps from the walk.
func TestShardPackagesCoverEveryStep(t *testing.T) {
	if fingerprinttest.Shards < 1 {
		t.Fatalf("Shards = %d", fingerprinttest.Shards)
	}
	entries, err := os.ReadDir("shards")
	if err != nil {
		t.Fatalf("read shard packages: %v", err)
	}
	var got []string
	for _, entry := range entries {
		got = append(got, entry.Name())
	}
	var want []string
	for shard := range fingerprinttest.Shards {
		want = append(want, shardPackage(shard))
	}
	if !slices.Equal(got, want) {
		t.Fatalf("shard packages = %v, want exactly %v", got, want)
	}
	for shard, name := range want {
		checkShardPackage(t, filepath.Join("shards", name), shard)
	}

	current, err := dbschema.Source()
	if err != nil {
		t.Fatalf("load current schema: %v", err)
	}
	if len(current.Steps) < fingerprinttest.Shards {
		t.Fatalf("%d migration steps cannot occupy %d shards", len(current.Steps), fingerprinttest.Shards)
	}
	owned := make([]int, fingerprinttest.Shards)
	for index := range current.Steps {
		shard := fingerprinttest.ShardOf(index)
		if shard < 0 || shard >= fingerprinttest.Shards {
			t.Fatalf("step %s assigned to shard %d outside [0, %d)", current.Steps[index].ID, shard, fingerprinttest.Shards)
		}
		owned[shard]++
	}
	for shard, count := range owned {
		if count == 0 {
			t.Fatalf("shard %d owns no migration step", shard)
		}
	}
}

func shardPackage(shard int) string {
	return fmt.Sprintf("shard%02d", shard)
}

// checkShardPackage requires dir to hold only unconstrained _test.go files
// whose one call to fingerprinttest.RunShard is the sole statement of
// TestMigrationFingerprintsPreserveStructureAndCustody and passes shard as an
// integer literal. A build constraint, a non-test file, or a skip or early
// return before RunShard would let a shard silently run none of its steps.
func checkShardPackage(t *testing.T, dir string, shard int) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read %s: %v", dir, err)
	}
	var calls []int
	fset := token.NewFileSet()
	for _, entry := range entries {
		name := filepath.Join(dir, entry.Name())
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), "_test.go") {
			t.Fatalf("%s: shard packages hold only *_test.go files", name)
		}
		file, err := parser.ParseFile(fset, name, nil, parser.ParseComments)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		for _, group := range file.Comments {
			for _, comment := range group.List {
				if strings.HasPrefix(comment.Text, "//go:build") || strings.HasPrefix(comment.Text, "// +build") {
					t.Fatalf("%s: shard files must not carry a build constraint (%s)", name, comment.Text)
				}
			}
		}
		for _, declaration := range file.Decls {
			function, ok := declaration.(*ast.FuncDecl)
			if !ok || function.Body == nil {
				continue
			}
			ast.Inspect(function.Body, func(node ast.Node) bool {
				call, ok := node.(*ast.CallExpr)
				if !ok {
					return true
				}
				selector, ok := call.Fun.(*ast.SelectorExpr)
				if !ok || selector.Sel.Name != "RunShard" {
					return true
				}
				if function.Name.Name != "TestMigrationFingerprintsPreserveStructureAndCustody" {
					t.Fatalf("%s calls RunShard from %s", name, function.Name.Name)
				}
				if len(function.Body.List) != 1 {
					t.Fatalf("%s: RunShard must be the only statement of %s, found %d statements", name, function.Name.Name, len(function.Body.List))
				}
				statement, ok := function.Body.List[0].(*ast.ExprStmt)
				if !ok || statement.X != call {
					t.Fatalf("%s: RunShard must be the only statement of %s", name, function.Name.Name)
				}
				if len(call.Args) != 2 {
					t.Fatalf("%s calls RunShard with %d arguments", name, len(call.Args))
				}
				literal, ok := call.Args[1].(*ast.BasicLit)
				if !ok || literal.Kind != token.INT {
					t.Fatalf("%s passes a non-literal shard index to RunShard", name)
				}
				value, err := strconv.Atoi(literal.Value)
				if err != nil {
					t.Fatalf("%s shard index %q: %v", name, literal.Value, err)
				}
				calls = append(calls, value)
				return true
			})
		}
	}
	if !slices.Equal(calls, []int{shard}) {
		t.Fatalf("%s calls RunShard with %v, want exactly [%d] from TestMigrationFingerprintsPreserveStructureAndCustody", dir, calls, shard)
	}
}
