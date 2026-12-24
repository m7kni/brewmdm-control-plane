package authz

import (
	"go/ast"
	"strings"
	"testing"
)

// Only the exact structural boundaries below still combine their role-name
// predicate with the preset matrix. No file-wide or seven-site exceptions.
var retainedDirectRoleAuthority = []roleNameSite{
	{"internal/policy/fleet_apply.go", "lockFleetApplyAuthority", 1, reasonFleetApply},
}

// Prospective lifecycle policy input is not current database authority. Keep
// that one call distinct from the canonical Principal preset construction so
// rewriting a missed Allows(role,c) as Preset(role).Has(c) cannot hide it.
var retainedPresetConstruction = []roleNameSite{
	{"internal/auth/principal.go", "presetPrincipal", 1, "canonical preset Principal construction"},
	{"internal/apitoken/service.go", "roleRetainsScopes", 1, "prospective remaining-role policy, never current actor/minter authority"},
}

func TestDirectRoleCapabilityAuthorityUsesPrincipal(t *testing.T) {
	t.Parallel()
	if problems := compareRoleNameFindings(scanDirectRoleCalls(t, "Allows"), retainedDirectRoleAuthority); len(problems) > 0 {
		t.Fatalf("direct role capability gating or field filtering outside structural boundaries:\n%s", strings.Join(problems, "\n"))
	}
}

func TestPresetConstructionIsResolverOrProspectivePolicy(t *testing.T) {
	if problems := compareRoleNameFindings(scanDirectRoleCalls(t, "Preset"), retainedPresetConstruction); len(problems) > 0 {
		t.Fatalf("preset construction outside resolver or explicit prospective policy:\n%s", strings.Join(problems, "\n"))
	}
}

func scanDirectRoleCalls(t *testing.T, name string) []roleNameFinding {
	t.Helper()
	repo := openRepository(t)
	var findings []roleNameFinding
	for _, path := range goSourceFiles(t, repo) {
		fset, file, generated := parseGo(t, repo, path)
		if generated {
			continue
		}
		names := authzNames(file)
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			scope := fn.Name.Name
			if fn.Recv != nil {
				recv := fn.Recv.List[0].Type
				if ptr, ok := recv.(*ast.StarExpr); ok {
					recv = ptr.X
				}
				if id, ok := recv.(*ast.Ident); ok {
					scope = id.Name + "." + scope
				}
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != name {
					return true
				}
				id, ok := sel.X.(*ast.Ident)
				if !ok || !names[id.Name] {
					return true
				}
				findings = append(findings, roleNameFinding{file: path, scope: scope, line: fset.Position(call.Pos()).String(), text: "direct authz." + name + " call"})
				return true
			})
		}
	}
	return findings
}
