package authz

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"io/fs"
	"sort"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
)

// Issue #84 AC6: every use of software.manage across handlers, services,
// helpers, OpenAPI declarations and route authority manifest entries must be
// explicitly classified as delegable (fleet-wide software.manage) or reserved
// (explicit Owner or Admin with software.manage and operations.create). A new
// unclassified use, count mismatch, or a reserved route/service that drops its
// administrative preset guard fails this test.

type softwareManageClass string

const (
	softwareDelegable  softwareManageClass = "delegable"
	softwareReserved   softwareManageClass = "reserved"
	scheduledStageFile                     = "internal/mdm/pkgcatalogue/scheduled_stage.go"
)

type softwareManageSite struct {
	file   string
	scope  string
	count  int
	class  softwareManageClass
	reason string
}

type softwareManageFinding struct {
	file, scope, line, text string
	hasAdminPresetGuard     bool
}

func (f softwareManageFinding) key() string { return f.file + "|" + f.scope }

var softwareManageCodeInventory = []softwareManageSite{
	// Delegable: caller-supplied application packages, agent package sequence and replay.
	{"internal/httpapi/mdm_application_routes.go", "MountMDMApplicationRoutes", 2, softwareDelegable, "POST /mdm/applications and /mdm/applications/agent route admission"},
	{"internal/httpapi/mdm_application_agent_openapi.go", "addMDMApplicationAgentOpenAPI", 1, softwareDelegable, "agent application delivery OpenAPI x-capability"},
	{"internal/mdm/appinstall/service.go", "Service.create", 1, softwareDelegable, "idempotent replay recheck for caller-supplied application delivery"},
	{"internal/mdm/appinstall/service.go", "Service.createTx", 1, softwareDelegable, "default capability for non-catalogue application delivery"},
	{"internal/mdm/appinstall/service.go", "requireCreate", 2, softwareDelegable, "fleet-wide browser session enforcement for software.manage application delivery"},
	{"internal/mdm/appinstall/agent.go", "Service.createNativeAgentTx", 1, softwareDelegable, "agent package declaration delivery recheck"},
	{"internal/mdm/appinstall/homebrew_sequence.go", "requireHoldAgent", 1, softwareDelegable, "deferred held agent delivery recheck"},
	{"internal/mdm/cohort/service.go", "Service.publish", 3, softwareDelegable, "fleet-wide cohort publication carrying an AppWorkload"},
	{"internal/mdm/command/requester.go", "deliveryAccess.allowed", 2, softwareDelegable, "deferred MDM command delivery fleet-wide software.manage recheck"},

	// Delegable: package catalogue management, intake, definitions, scripts, curated advancement and uninstall.
	{"internal/httpapi/mdm_package_catalogue_routes.go", "MountMDMPackageCatalogueRoutes", 11, softwareDelegable, "eleven package catalogue management POST routes"},
	{"internal/httpapi/mdm_package_catalogue_openapi.go", "addMDMPackageCatalogueOpenAPI", 12, softwareDelegable, "package catalogue OpenAPI descriptions and x-capability"},
	{"internal/mdm/pkgcatalogue/service.go", "actor.requireSoftware", 1, softwareDelegable, "shared catalogue management authority helper (intake, definitions, release source, revisions, approval, promotion, uninstall)"},
	{"internal/mdm/pkgcatalogue/service.go", "actor.requireCapability", 1, softwareDelegable, "fleet-wide session enforcement whenever software.manage or scripts.manage is required"},
	{"internal/mdm/pkgcatalogue/scripts.go", "Service.SetItemScripts", 1, softwareDelegable, "package script attachment requires fleet-wide software.manage and scripts.manage together"},
	{scheduledStageFile, "actor.lockAdmission", 1, softwareReserved, "scheduled staging requires the consenting active Owner with fleet-wide software.manage"},
	{"internal/mdm/pkgcatalogue/curated_policy.go", "actor.requireAdvancement", 2, softwareDelegable, "fresh fleet-wide software.manage for automatic advancement under approved curated policy"},
	{"internal/mdm/pkgcatalogue/mac_request.go", "macRequest.checkDelivery", 1, softwareDelegable, "deferred package uninstall handoff fleet-wide software.manage recheck via auth.CheckDeliveryWith"},

	// Delegable: Homebrew tap creation/change and tap-adding installs across operations, campaigns and schedules.
	{"internal/httpapi/owner_tap_routes.go", "MountTapRoutes", 1, softwareDelegable, "POST /tap-operations agent admission uses software.manage without operations.create"},
	{"internal/command/tap_authority.go", "requireTapSoftwareAuthority", 2, softwareDelegable, "direct tap creation or change requires fleet-wide software.manage alone"},
	{"internal/command/tap_authority.go", "requireInstallSoftwareAuthority", 2, softwareDelegable, "install introducing a tap requires fleet-wide software.manage alongside operations.create"},
	{"internal/command/delivery.go", "Store.NextOffer", 1, softwareDelegable, "deferred homebrew-install delivery fleet-wide software.manage recheck when adding a tap"},
	{"internal/schedule/service.go", "Service.runDueAfter", 1, softwareDelegable, "scheduled install materialisation fleet-wide software.manage recheck when InstallAddsTap"},
	{"internal/tap/types.go", "Store.NextOffer", 3, softwareDelegable, "deferred tap operation delivery fleet-wide software.manage recheck"},

	// Reserved: profile imports, custom profiles, protected replacements, reusable data files and code-bearing declarations.
	{"internal/mdm/profiles/custom_profile.go", "RequireCustomProfileAuthority", 2, softwareReserved, "profile imports, custom profiles, protected replacements, restore and layer file claims require Owner or Admin with operations.create and software.manage"},
	{"internal/mdm/declarative/operator.go", "OperatorService.requireActor", 2, softwareReserved, "declarations where carriesSoftware is true (background tasks, data assets, optional packages, manifest-URL managed apps) require Owner or Admin with operations.create and software.manage"},
}

type softwareManageRouteEntry struct {
	route  string
	class  softwareManageClass
	reason string
}

var softwareManageRouteInventory = []softwareManageRouteEntry{
	// Delegable (17 routes).
	{"POST /api/v1/mdm/applications", softwareDelegable, "caller-supplied application package delivery"},
	{"POST /api/v1/mdm/applications/agent", softwareDelegable, "agent application package delivery"},
	{"POST /api/v1/mdm/package-catalogue/items", softwareDelegable, "catalogue item creation"},
	{"POST /api/v1/mdm/package-catalogue/items/inspection", softwareDelegable, "catalogue package inspection"},
	{"POST /api/v1/mdm/package-catalogue/items/from-package", softwareDelegable, "catalogue item intake from package"},
	{"POST /api/v1/mdm/package-catalogue/definitions", softwareDelegable, "catalogue definitions admission"},
	{"POST /api/v1/mdm/package-catalogue/definitions/{itemId}/revisions/{revisionId}/approval", softwareDelegable, "catalogue definitions approval"},
	{"POST /api/v1/mdm/package-catalogue/items/{itemId}/scripts", softwareDelegable, "catalogue script attachment (also requires scripts.manage)"},
	{"POST /api/v1/mdm/package-catalogue/items/{itemId}/release-source", softwareDelegable, "catalogue release source"},
	{"POST /api/v1/mdm/package-catalogue/items/{itemId}/revisions", softwareDelegable, "catalogue revision upload"},
	{"POST /api/v1/mdm/package-catalogue/items/{itemId}/revisions/{revisionId}/approval", softwareDelegable, "catalogue revision approval"},
	{"POST /api/v1/mdm/package-catalogue/items/{itemId}/promotion", softwareDelegable, "catalogue revision promotion"},
	{"POST /api/v1/mdm/package-catalogue/items/{itemId}/uninstall", softwareDelegable, "catalogue Mac uninstall"},
	{"POST /api/v1/operation-campaigns", softwareDelegable, "campaign install introducing a tap"},
	{"POST /api/v1/operation-schedules", softwareDelegable, "scheduled install introducing a tap"},
	{"POST /api/v1/operations", softwareDelegable, "immediate install introducing a tap"},
	{"POST /api/v1/tap-operations", softwareDelegable, "direct tap creation or change with software.manage alone"},

	// Reserved routes. Typed settings forms use operations.create; raw imports stay here.
	{"POST /api/v1/mdm/declarations", softwareReserved, "code-bearing declarations and data assets reserved to Owner or Admin"},
	{"POST /api/v1/mdm/declarations/upload", softwareReserved, "reusable data asset file uploads reserved to Owner or Admin"},
	{"POST /api/v1/mdm/layer-assignments", softwareReserved, "layer assignments carrying raw profile files reserved to Owner or Admin"},
	{"POST /api/v1/mdm/layer-assignments/{assignmentId}/revisions", softwareReserved, "layer assignment revisions carrying raw profile files reserved to Owner or Admin"},
	{"POST /api/v1/mdm/profiles", softwareReserved, "profile imports and custom profile uploads reserved to Owner or Admin"},
	{"POST /api/v1/mdm/profiles/library/{profileId}/revisions", softwareReserved, "protected library profile replacements reserved to Owner or Admin"},
	{"POST /api/v1/mdm/profiles/restore/{enrolmentId}", softwareReserved, "profile backup restore reserved to Owner or Admin"},
}

func TestSoftwareManageDelegationIsClassified(t *testing.T) {
	t.Parallel()
	repo := openRepository(t)

	checkScheduledStageGuard(t, repo)
	codeFindings, routeFindings := scanSoftwareManageUses(t, repo)
	if problems := compareSoftwareManageCode(codeFindings, softwareManageCodeInventory); len(problems) > 0 {
		t.Fatalf("unclassified or mismatched software.manage code uses (issue #84 AC6):\n%s", strings.Join(problems, "\n"))
	}
	if problems := compareSoftwareManageRoutes(routeFindings, softwareManageRouteInventory); len(problems) > 0 {
		t.Fatalf("unclassified or mismatched software.manage route declarations (issue #84 AC6):\n%s", strings.Join(problems, "\n"))
	}

	// Negative control: ensure the guard reports an unclassified site, wrong
	// count, stale entry, or a reserved site missing its administrative guard.
	extra := append(append([]softwareManageFinding(nil), codeFindings...), softwareManageFinding{
		file: "internal/example/new.go", scope: "Handler", line: "1", text: "authz.SoftwareManage",
	})
	if problems := compareSoftwareManageCode(extra, softwareManageCodeInventory); len(problems) == 0 {
		t.Fatal("guard did not report an unclassified software.manage code site")
	}
	weakened := append([]softwareManageFinding(nil), routeFindings...)
	for i := range weakened {
		if weakened[i].scope == "POST /api/v1/mdm/profiles" {
			weakened[i].hasAdminPresetGuard = false
		}
	}
	if problems := compareSoftwareManageRoutes(weakened, softwareManageRouteInventory); len(problems) == 0 {
		t.Fatal("guard did not report a reserved route missing AdministrativePresets")
	}
}

// Mutate only the authority decision. Each variant must still be counted as
// one reserved use, but the guard must reject it even with a session decoy.
func checkScheduledStageGuard(t *testing.T, repo fs.FS) {
	t.Helper()
	source, err := fs.ReadFile(repo, scheduledStageFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range []struct{ from, to string }{
		{"who.user, auth.LockShare", "who.user, auth.LockNone"},
		{"authz.StructuralOwnerPresets()", "authz.AdministrativePresets()"},
		{"(), All: []authz.Capability", "()}, {All: []authz.Capability"},
		{"decision.Result != auth.Permit", "decision.Result == auth.Permit"},
	} {
		changed := strings.Replace(string(source), change.from, change.to, 1)
		if changed == string(source) {
			t.Fatalf("scheduled guard control did not change %q", change.from)
		}
		changed = strings.Replace(changed, "now, err := who.requireSoftware", "_ = auth.RequireFleetAdministrativeCapability\nnow, err := who.requireSoftware", 1)
		findings, _ := scanSoftwareManageUses(t, fstest.MapFS{
			"cmd": {Mode: fs.ModeDir}, scheduledStageFile: {Data: []byte(changed)},
		})
		if len(findings) != 1 || findings[0].scope != "actor.lockAdmission" || findings[0].hasAdminPresetGuard {
			t.Errorf("scheduled guard with %q: got %+v, want one unguarded use", change.to, findings)
		}
	}
}

// Scheduled work has no session. Match the straight-line decision after the
// interactive branch, not selectors elsewhere in the method. One requirement
// binds the preset and capability to the same assignment; no targets means
// fleet-wide. The catalogue integration test exercises both calls across I/O.
func scheduledStageGuard(t *testing.T, root ast.Node) bool {
	t.Helper()
	decl, ok := root.(*ast.FuncDecl)
	if !ok || decl.Body == nil || len(decl.Body.List) == 0 {
		return false
	}
	// Print both ASTs without source positions so layout and comments do not
	// matter. Keep the error exits and permit check part of the contract.
	syntax := func(node ast.Node) string {
		var buf strings.Builder
		if err := printer.Fprint(&buf, token.NewFileSet(), node); err != nil {
			t.Fatal(err)
		}
		return buf.String()
	}
	interactive, ok := decl.Body.List[0].(*ast.IfStmt)
	if !ok || interactive.Init != nil || interactive.Else != nil || syntax(interactive.Cond) != "who.scheduled == nil" {
		return false
	}
	pattern, err := parser.ParseExpr(`func() {
		principal, err := auth.ResolveActiveUserPrincipal(ctx, tx, who.user, auth.LockShare)
		if errors.Is(err, auth.ErrSessionUnavailable) { return itemTarget{}, time.Time{}, ErrForbidden }
		if err != nil { return itemTarget{}, time.Time{}, err }
		decision, err := auth.Decide(ctx, tx, auth.Actor{Principal: principal}, auth.Operation{
			Key: "package-catalogue.scheduled-stage", AnyOf: []auth.Requirement{{
				Presets: authz.StructuralOwnerPresets(), All: []authz.Capability{authz.SoftwareManage},
			}},
		})
		if err != nil { return itemTarget{}, time.Time{}, err }
		if decision.Result != auth.Permit { return itemTarget{}, time.Time{}, ErrForbidden }
	}`)
	if err != nil {
		t.Fatal(err)
	}
	got := decl.Body.List[1:]
	for i, want := range pattern.(*ast.FuncLit).Body.List {
		if i >= len(got) || syntax(got[i]) != syntax(want) {
			return false
		}
	}
	return true
}

func scanSoftwareManageUses(t *testing.T, repo fs.FS) (codeFindings []softwareManageFinding, routeFindings []softwareManageFinding) {
	t.Helper()
	const manifestFile = "internal/httpapi/route_authority_manifest_data.go"
	for _, rel := range goSourceFiles(t, repo) {
		if rel == "internal/authz/authz.go" || rel == "internal/authz/capability_tiers.go" {
			continue
		}
		fset, file, generated := parseGo(t, repo, rel)
		if generated {
			continue
		}
		aliases := authzNames(file)
		inAuthz := file.Name.Name == "authz"
		isSoftwareManageNode := func(node ast.Node) (string, bool) {
			switch value := node.(type) {
			case *ast.SelectorExpr:
				pkg, ok := value.X.(*ast.Ident)
				if ok && aliases[pkg.Name] && value.Sel.Name == "SoftwareManage" {
					return pkg.Name + ".SoftwareManage", true
				}
			case *ast.Ident:
				if inAuthz && value.Name == "SoftwareManage" {
					return "SoftwareManage", true
				}
			case *ast.BasicLit:
				if value.Kind == token.STRING && unquote(value.Value) == string(SoftwareManage) {
					return value.Value, true
				}
			}
			return "", false
		}

		if rel == manifestFile {
			ast.Inspect(file, func(node ast.Node) bool {
				pair, ok := node.(*ast.KeyValueExpr)
				if !ok {
					return true
				}
				hasSoftware := false
				hasAdminPresets := false
				ast.Inspect(pair.Value, func(inner ast.Node) bool {
					if _, matched := isSoftwareManageNode(inner); matched {
						hasSoftware = true
					}
					if sel, ok := inner.(*ast.SelectorExpr); ok && aliases[identName(sel.X)] && sel.Sel.Name == "AdministrativePresets" {
						hasAdminPresets = true
					}
					return true
				})
				if !hasSoftware {
					return false
				}
				routeKey := "<non-literal-route>"
				if keyLit, ok := pair.Key.(*ast.BasicLit); ok && keyLit.Kind == token.STRING {
					routeKey = unquote(keyLit.Value)
				}
				routeFindings = append(routeFindings, softwareManageFinding{
					file:                rel,
					scope:               routeKey,
					line:                strconv.Itoa(fset.Position(pair.Pos()).Line),
					text:                routeKey,
					hasAdminPresetGuard: hasAdminPresets,
				})
				return false
			})
			continue
		}

		visit := func(scope string, root ast.Node) {
			hasAdminGuard := false
			ast.Inspect(root, func(node ast.Node) bool {
				if sel, ok := node.(*ast.SelectorExpr); ok && sel.Sel.Name == "RequireFleetAdministrativeCapability" {
					hasAdminGuard = true
				}
				return true
			})
			if rel == scheduledStageFile && scope == "actor.lockAdmission" {
				hasAdminGuard = scheduledStageGuard(t, root)
			}
			ast.Inspect(root, func(node ast.Node) bool {
				if text, matched := isSoftwareManageNode(node); matched {
					codeFindings = append(codeFindings, softwareManageFinding{
						file:                rel,
						scope:               scope,
						line:                strconv.Itoa(fset.Position(node.Pos()).Line),
						text:                text,
						hasAdminPresetGuard: hasAdminGuard,
					})
				}
				return true
			})
		}
		for _, decl := range file.Decls {
			switch value := decl.(type) {
			case *ast.FuncDecl:
				visit(funcScope(value), value)
			case *ast.GenDecl:
				if value.Tok == token.IMPORT {
					continue
				}
				visit("<package>", value)
			}
		}
	}
	return codeFindings, routeFindings
}

func identName(expr ast.Expr) string {
	if ident, ok := expr.(*ast.Ident); ok {
		return ident.Name
	}
	return ""
}

func compareSoftwareManageCode(findings []softwareManageFinding, inventory []softwareManageSite) []string {
	byKey := map[string][]softwareManageFinding{}
	for _, f := range findings {
		byKey[f.key()] = append(byKey[f.key()], f)
	}
	allowed := map[string]softwareManageSite{}
	var problems []string
	for _, site := range inventory {
		key := site.file + "|" + site.scope
		if _, dup := allowed[key]; dup {
			problems = append(problems, "duplicate software.manage entry "+key)
		}
		if site.count < 1 || site.reason == "" || (site.class != softwareDelegable && site.class != softwareReserved) {
			problems = append(problems, "invalid software.manage entry "+key)
		}
		allowed[key] = site
	}
	keys := make([]string, 0, len(byKey))
	for k := range byKey {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, key := range keys {
		got := byKey[key]
		site, ok := allowed[key]
		if !ok || site.count != len(got) {
			want := 0
			if ok {
				want = site.count
			}
			problems = append(problems, fmt.Sprintf("%s: %d software.manage use(s), inventory says %d", key, len(got), want))
			for _, f := range got {
				problems = append(problems, fmt.Sprintf("    %s:%s %s", f.file, f.line, f.text))
			}
			continue
		}
		if site.class == softwareReserved && !got[0].hasAdminPresetGuard {
			guard := "RequireFleetAdministrativeCapability"
			if site.file == scheduledStageFile && site.scope == "actor.lockAdmission" {
				guard = "the locked active Owner decision for scheduled staging"
			}
			problems = append(problems, fmt.Sprintf("%s: reserved site does not enforce %s", key, guard))
		}
	}
	for _, site := range inventory {
		if _, seen := byKey[site.file+"|"+site.scope]; !seen {
			problems = append(problems, "stale software.manage entry "+site.file+"|"+site.scope)
		}
	}
	return problems
}

func compareSoftwareManageRoutes(findings []softwareManageFinding, inventory []softwareManageRouteEntry) []string {
	byRoute := map[string]softwareManageFinding{}
	var problems []string
	for _, f := range findings {
		if _, dup := byRoute[f.scope]; dup {
			problems = append(problems, "duplicate manifest route finding "+f.scope)
		}
		byRoute[f.scope] = f
	}
	allowed := map[string]softwareManageRouteEntry{}
	for _, entry := range inventory {
		if _, dup := allowed[entry.route]; dup {
			problems = append(problems, "duplicate route inventory entry "+entry.route)
		}
		if entry.reason == "" || (entry.class != softwareDelegable && entry.class != softwareReserved) {
			problems = append(problems, "invalid route inventory entry "+entry.route)
		}
		allowed[entry.route] = entry
	}
	routes := make([]string, 0, len(byRoute))
	for r := range byRoute {
		routes = append(routes, r)
	}
	sort.Strings(routes)
	for _, route := range routes {
		f := byRoute[route]
		entry, ok := allowed[route]
		if !ok {
			problems = append(problems, fmt.Sprintf("unclassified route manifest entry %s (%s:%s)", route, f.file, f.line))
			continue
		}
		if entry.class == softwareReserved && !f.hasAdminPresetGuard {
			problems = append(problems, fmt.Sprintf("reserved route %s must require authz.AdministrativePresets() on its software.manage clause", route))
		}
	}
	for _, entry := range inventory {
		if _, seen := byRoute[entry.route]; !seen {
			problems = append(problems, "stale route inventory entry "+entry.route)
		}
	}
	return problems
}
