package availabilityindex

import (
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The two ceilings are numeric bounds owned by internal/availabilityindex/availability-index-limits.v1.json. This
// walks every Go file of the registry, its generator and its limits loader and fails when a
// literal or a folded constant expression (such as 2 << 20) equals either ceiling, so the
// number can only come from the limits file.
func TestCeilingsAppearAsLiteralsOnlyInTheLimitsFile(t *testing.T) {
	limits := testLimits(t)
	banned := map[string]string{}
	for name, value := range map[string]uint64{"maxEntries": limits.MaxEntries, "maxPayloadBytes": limits.MaxPayloadBytes} {
		banned[strings.TrimSpace(types.ExprString(&ast.BasicLit{Kind: token.INT, Value: formatUint(value)}))] = name
	}
	roots := []string{".", "../../tools/availabilityindexgen", "../../api"}
	scanned := 0
	for _, root := range roots {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if path != root && root == "../../api" {
					return fs.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(path, ".go") || (root == "../../api" && !strings.HasPrefix(d.Name(), "availability_index_limits")) {
				return nil
			}
			if filepath.Base(path) == "limits_literals_test.go" {
				return nil
			}
			scanned++
			src, err := os.ReadFile(path) // #nosec G304 G122 -- read-only walk of fixed source directories in this repository.
			if err != nil {
				return err
			}
			fset := token.NewFileSet()
			file, err := parser.ParseFile(fset, path, src, 0)
			if err != nil {
				return err
			}
			ast.Inspect(file, func(n ast.Node) bool {
				switch n.(type) {
				case *ast.BasicLit, *ast.BinaryExpr:
				default:
					return true
				}
				tv, err := types.Eval(token.NewFileSet(), nil, token.NoPos, types.ExprString(n.(ast.Expr)))
				if err != nil || tv.Value == nil {
					return true
				}
				if name, hit := banned[tv.Value.ExactString()]; hit {
					t.Errorf("%s: %s is written as a literal; read it from the limits file", fset.Position(n.Pos()), name)
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if scanned < 6 {
		t.Fatalf("scanned only %d files; the guard no longer reaches the registry and generator", scanned)
	}
}

func formatUint(v uint64) string {
	if v == 0 {
		return "0"
	}
	var b []byte
	for ; v > 0; v /= 10 {
		b = append([]byte{byte('0' + v%10)}, b...)
	}
	return string(b)
}
