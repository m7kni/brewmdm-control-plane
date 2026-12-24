package obs

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// Recognize only constant expressions that preserve a cause type. Converting
// one to string or taking len does not declare another typed cause.
func recorderCauseExpression(expression ast.Expr, types, names map[string]bool) bool {
	switch expression := expression.(type) {
	case *ast.Ident:
		return names[expression.Name]
	case *ast.ParenExpr:
		return recorderCauseExpression(expression.X, types, names)
	case *ast.UnaryExpr:
		return recorderCauseExpression(expression.X, types, names)
	case *ast.BinaryExpr:
		return recorderCauseExpression(expression.X, types, names) || recorderCauseExpression(expression.Y, types, names)
	case *ast.CallExpr:
		function := expression.Fun
		for {
			parenthesized, ok := function.(*ast.ParenExpr)
			if !ok {
				break
			}
			function = parenthesized.X
		}
		kind, ok := function.(*ast.Ident)
		return ok && types[kind.Name]
	}
	return false
}

// This inventory reads non-test producers, not a test loop that emits every
// registry entry. A cause must occur in executable production code, and each
// existing producer's emission seam must still call the actual recorder.
// Together with caller-path export tests this detects both vocabulary padding
// and removal of a real emission while leaving its constants/fixtures intact.
func TestRecorderCausesHaveProductionEmissionSeams(t *testing.T) {
	t.Parallel()
	declared := map[string]bool{}
	paths, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	type constantSpec struct{ original, effective *ast.ValueSpec }
	var constants []constantSpec
	causeTypes := map[string]bool{"AuthenticationCause": true, "ReadUnavailableCause": true, "Cause": true}
	var typeAliases []*ast.TypeSpec
	for _, path := range paths {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, declaration := range file.Decls {
			group, ok := declaration.(*ast.GenDecl)
			if !ok {
				continue
			}
			if group.Tok == token.TYPE {
				for _, spec := range group.Specs {
					alias := spec.(*ast.TypeSpec)
					if alias.Assign.IsValid() {
						typeAliases = append(typeAliases, alias)
					}
				}
			}
			if group.Tok != token.CONST {
				continue
			}
			var previous *ast.ValueSpec
			for _, spec := range group.Specs {
				value := spec.(*ast.ValueSpec)
				if len(value.Values) != 0 {
					previous = value
				}
				constants = append(constants, constantSpec{value, previous})
			}
		}
	}
	// Resolve aliases and inferred const references across files in either
	// declaration order. Cause constants must still spell their type explicitly:
	// inferred conversions/aliases and implicit const repetition are rejected,
	// not silently excluded from the declared-but-unused inventory.
	for changed := true; changed; {
		changed = false
		for _, alias := range typeAliases {
			if kind, ok := alias.Type.(*ast.Ident); ok && causeTypes[kind.Name] && !causeTypes[alias.Name.Name] {
				causeTypes[alias.Name.Name] = true
				changed = true
			}
		}
	}
	classified := map[*ast.ValueSpec]bool{}
	for changed := true; changed; {
		changed = false
		for _, constant := range constants {
			value := constant.effective
			if value == nil || classified[constant.original] {
				continue
			}
			cause := false
			if kind, ok := value.Type.(*ast.Ident); ok {
				cause = causeTypes[kind.Name]
			}
			if value.Type == nil {
				for _, expression := range value.Values {
					cause = cause || recorderCauseExpression(expression, causeTypes, declared)
				}
			}
			if !cause {
				continue
			}
			classified[constant.original] = true
			changed = true
			for _, name := range constant.original.Names {
				declared[name.Name] = true
			}
		}
	}
	for _, constant := range constants {
		if classified[constant.original] && constant.original.Type == nil {
			for _, name := range constant.original.Names {
				t.Errorf("cause constant %s must declare its type explicitly; inferred/implicit cause declarations are forbidden", name.Name)
			}
		}
	}
	// These are producer contracts, not log text or incidental call counts. A
	// second OIDC seam is intentional: domain and HTTP failures emit separately.
	seams := map[string]string{
		"auth/reportedSessionFailure":              "RecordAuthenticationFailure",
		"auth/freshSessionRefusal":                 "RecordRefusal",
		"httpapi/attributeResolvedFailure":         "RecordUncausedRequestFailure",
		"oidc/reportAuthenticationFailure":         "RecordAuthenticationFailure",
		"oidc/reportHTTPAuthenticationFailure":     "RecordAuthenticationFailure",
		"devauth/recordFailure":                    "RecordAuthenticationFailure",
		"mdm/checkin/recordCheckinRefusal":         "RecordRefusal",
		"mdm/command/recordConnectRefusal":         "RecordRefusal",
		"mdm/command/ServeHTTP":                    "RecordRefusal",
		"mdm/enrol/writeSCEPRefusal":               "RecordSCEPRefusal",
		"mdm/enrol/recordADEEnrolRefusal":          "RecordRefusal",
		"mdm/NewDiscoveryHandler":                  "RecordRefusal",
		"mdm/assetdelivery/record":                 "RecordRefusal",
		"auditexport/unavailable":                  "RecordReadUnavailable",
		"mdm/ade/RecordFailure":                    "RecordADEFailure",
		"mdm/adesync/syncWithSummary":              "RecordADEFailure",
		"cmd/brewmdmd/recordADECommandFailure":     "RecordADEFailure",
		"cmd/brewmdmd/executeADELifecycle":         "RecordADEFailure",
		"cmd/brewmdmd/recordStartupFailure":        "RecordRefusal",
		"cmd/brewmdmd/recordStartupFailure#config": "RecordConfigurationRefusal",
	}
	seen := map[string]bool{}
	foundSeams := map[string]bool{}
	for _, root := range []string{"..", "../../cmd/brewmdmd"} {
		err = filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if entry.IsDir() {
				if path == "../obs" {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
			if err != nil {
				return err
			}
			aliases := map[string]bool{}
			for _, spec := range file.Imports {
				imported, err := strconv.Unquote(spec.Path.Value)
				if err != nil {
					return err
				}
				if imported != "github.com/m7kni/brewmdm-control-plane/internal/obs" {
					continue
				}
				name := "obs"
				if spec.Name != nil {
					name = spec.Name.Name
				}
				if name == "." {
					t.Errorf("%s: dot import obscures cause inventory", path)
				}
				aliases[name] = true
			}
			for _, declaration := range file.Decls {
				function, ok := declaration.(*ast.FuncDecl)
				if !ok || function.Body == nil {
					continue
				}
				directory := filepath.ToSlash(filepath.Dir(strings.TrimPrefix(path, "../")))
				if root == "../../cmd/brewmdmd" {
					directory = "cmd/brewmdmd"
				}
				seam := directory + "/" + function.Name.Name
				ast.Inspect(function.Body, func(node ast.Node) bool {
					if selector, ok := node.(*ast.SelectorExpr); ok {
						if pkg, ok := selector.X.(*ast.Ident); ok && aliases[pkg.Name] && declared[selector.Sel.Name] {
							seen[selector.Sel.Name] = true
						}
					}
					call, ok := node.(*ast.CallExpr)
					if !ok {
						return true
					}
					selector, ok := call.Fun.(*ast.SelectorExpr)
					if !ok {
						return true
					}
					pkg, ok := selector.X.(*ast.Ident)
					if ok && aliases[pkg.Name] {
						for _, key := range []string{seam, seam + "#config"} {
							if seams[key] == selector.Sel.Name {
								foundSeams[key] = true
							}
						}
					}
					return true
				})
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for name := range declared {
		if !seen[name] {
			t.Errorf("declared cause %s has no executable production reference", name)
		}
	}
	for seam, recorder := range seams {
		if !foundSeams[seam] {
			t.Errorf("production emission seam %s no longer calls obs.%s", seam, recorder)
		}
	}
}
