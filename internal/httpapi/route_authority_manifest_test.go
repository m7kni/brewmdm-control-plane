package httpapi

import (
	"context"
	"fmt"
	"go/ast"
	"go/token"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/access"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layerread"
	"github.com/m7kni/brewmdm-control-plane/internal/oidc"
	"github.com/m7kni/brewmdm-control-plane/internal/repotest"
)

// This file is the BMC-0106 S1a route manifest (design
// docs/design/custom-rbac-and-sensitive-access-audit.md, section 7 item 3 and
// section 2.4). Every route NewRouter mounts must declare its authority in
// routeAuthorityManifest (route_authority_manifest_data.go): the
// capability that gates it, or that it is structural Owner authority, a
// general session without a capability, a device or
// agent principal, or public. The test builds the router with every
// RouterConfig family populated, walks its chi route tree and fails on any
// route without a declaration and on any declaration with no route.
//
// NewRouter also compiles routeAuthorityManifest at initialisation time and
// enforces it at runtime via routeAuthorityBoundary (route_authority_manifest.go).

func TestEveryMountedRouteDeclaresItsAuthority(t *testing.T) {
	t.Parallel()
	walked := walkFullRouter(t)
	if problems := compareRouteManifest(walked, legacyRouteAuthorityManifest()); len(problems) > 0 {
		t.Fatalf("route authority manifest does not match the mounted routes (BMC-0106 S1a; declare each route in route_authority_manifest_data.go):\n%s", strings.Join(problems, "\n"))
	}
}

func legacyRouteAuthorityManifest() map[string]routeAuthority {
	manifest := make(map[string]routeAuthority, len(routeAuthorityManifest))
	for route, authority := range routeAuthorityManifest {
		if route != "POST "+mdmFileVaultRevealApprovalPath {
			manifest[route] = authority
		}
	}
	return manifest
}

func compareRouteManifest(walked map[string]bool, manifest map[string]routeAuthority) []string {
	var problems []string
	for _, route := range manifestSortedKeys(walked) {
		if _, ok := manifest[route]; !ok {
			problems = append(problems, "undeclared route: "+route)
		}
	}
	for _, route := range manifestSortedKeys(manifest) {
		declaration := manifest[route]
		if !walked[route] {
			problems = append(problems, "declared route is not mounted: "+route)
		}
		switch declaration.kind {
		case routeCapability, routeToken:
			if len(declaration.capabilities) == 0 {
				problems = append(problems, route+": a capability or token route must name its capability")
			}
		case routeStructural:
		case routeSession, routePortalSession, routeDevice, routePublic, routeIntegration, routeSignedDelivery:
			if len(declaration.capabilities) != 0 {
				problems = append(problems, route+": "+string(declaration.kind)+" routes take no capability")
			}
		default:
			problems = append(problems, route+": unknown authority kind "+string(declaration.kind))
		}
		for _, granted := range declaration.capabilities {
			if !authz.ValidCapability(granted) {
				problems = append(problems, fmt.Sprintf("%s: %q is not a closed authz capability", route, granted))
			}
		}
	}
	return problems
}

func manifestSortedKeys[V any](values map[string]V) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// walkFullRouter builds NewRouter with every RouterConfig family populated,
// composes the external device metadata routes the way cmd/brewmdmd does, and
// returns every registered "METHOD /path" in the manifest's notation.
func walkFullRouter(t *testing.T) map[string]bool {
	t.Helper()
	return walkManifestRouter(t, composeFullManifestRouter(t, fullManifestRouterConfig(t)))
}

func walkManifestRouter(t *testing.T, handler http.Handler) map[string]bool {
	t.Helper()
	registered := inspectOfflineRegistrations(t, handler)
	allMethods := map[string]bool{}
	for _, route := range registered {
		if pattern, ok := strings.CutPrefix(route.key, "ANY "); ok {
			allMethods[pattern] = true
		}
	}
	walked := map[string]bool{}
	for _, route := range registered {
		method, pattern, _ := strings.Cut(route.key, " ")
		// The legacy manifest spells an actual all-method registration ANY.
		// The offline inventory also retains its concrete methods.
		if method == "ANY" || !allMethods[pattern] {
			walked[route.key] = true
		}
	}
	if len(walked) == 0 {
		t.Fatal("route inventory found no routes")
	}
	return walked
}

// TestEveryGovernedRouteCompilesExplicitOperation verifies AC1: every governed
// route compiles a non-empty auth.Operation with explicit AnyOf clauses, and
// multi-capability routes cannot omit withAnyOf.
func TestEveryGovernedRouteCompilesExplicitOperation(t *testing.T) {
	t.Parallel()
	for _, key := range manifestSortedKeys(routeAuthorityManifest) {
		decl := routeAuthorityManifest[key]
		if err := validateManifestDeclaration(key, decl, true); err != nil {
			t.Errorf("validateManifestDeclaration(%s): %v", key, err)
		}
		op := buildRouteOperation(key, decl)
		switch decl.kind {
		case routeCapability, routeStructural, routeToken:
			if op.Key != key {
				t.Errorf("%s: operation key = %q, want %q", key, op.Key, key)
			}
			if len(op.AnyOf) == 0 {
				t.Errorf("%s: governed route compiled empty AnyOf", key)
			}
			for idx, clause := range op.AnyOf {
				if len(clause.All) == 0 && len(clause.Presets) == 0 {
					t.Errorf("%s: AnyOf[%d] is empty", key, idx)
				}
			}
		default:
			if op.Key != "" || len(op.AnyOf) != 0 {
				t.Errorf("%s: non-governed route (%s) must not compile an Operation, got %+v", key, decl.kind, op)
			}
		}
	}

	// A multi-capability declaration without explicit withAnyOf must fail.
	if err := validateManifestDeclaration("POST /api/v1/example", needs(authz.OperationsCreate, authz.SoftwareManage), false); err == nil {
		t.Fatal("validateManifestDeclaration accepted a multi-capability route without explicit withAnyOf")
	}
	// A capability-less structural route with a preset-less withAnyOf clause must fail.
	if err := validateManifestDeclaration("POST /api/v1/example", ownerOnly().withAnyOf(reqAll(authz.OperationsCreate)), false); err == nil {
		t.Fatal("validateManifestDeclaration accepted a structural route withAnyOf clause lacking presets")
	}
}

var designInventoryRoutePattern = regexp.MustCompile("`(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|ANY) (/[^`]+)`")

// TestDesignRouteInventoryMatchesBothRouterCompositions verifies AC4: the
// route inventory in docs/design/roles-and-scoped-access/appendix-routes.md
// matches both the OIDC-only production router and the legacy test router by
// unique (method, path) pair, and PUT /api/v1/access/users/{userId}/display-name
// appears only in the legacy test router with Owner authority.
func TestDesignRouteInventoryMatchesBothRouterCompositions(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "design", "roles-and-scoped-access", "appendix-routes.md"))
	if err != nil {
		t.Fatalf("read design route inventory: %v", err)
	}
	_, section, ok := strings.Cut(string(raw), "## Routes by capability")
	if !ok {
		t.Fatal("appendix-routes.md is missing '## Routes by capability'")
	}
	docRoutes := make(map[string]bool)
	for _, match := range designInventoryRoutePattern.FindAllStringSubmatch(section, -1) {
		docRoutes[match[1]+" /api/v1"+match[2]] = true
	}
	if len(docRoutes) == 0 {
		t.Fatal("parsed zero routes from appendix-routes.md")
	}

	legacyWalked := walkFullRouter(t)
	oidcWalked := walkedRoutes(t, composeFullManifestRouter(t, oidcOnlyManifestConfig(t)))

	const legacyDisplayNameRoute = "PUT /api/v1/access/users/{userId}/display-name"
	if !legacyWalked[legacyDisplayNameRoute] {
		t.Fatalf("%s must be mounted on the legacy test router", legacyDisplayNameRoute)
	}
	if oidcWalked[legacyDisplayNameRoute] {
		t.Fatalf("%s must not be mounted on the OIDC-only router", legacyDisplayNameRoute)
	}
	displayDecl, ok := routeAuthorityManifest[legacyDisplayNameRoute]
	if !ok || displayDecl.kind != routeStructural {
		t.Fatalf("%s manifest declaration = %+v (present=%t), want routeStructural (Owner)", legacyDisplayNameRoute, displayDecl, ok)
	}
	displayOp := buildRouteOperation(legacyDisplayNameRoute, displayDecl)
	if len(displayOp.AnyOf) != 1 || !reflect.DeepEqual(displayOp.AnyOf[0].Presets, authz.StructuralOwnerPresets()) {
		t.Fatalf("%s operation = %+v, want structural Owner preset", legacyDisplayNameRoute, displayOp)
	}

	isConsoleOrTokenRoute := func(key string) bool {
		decl, ok := routeAuthorityManifest[key]
		if !ok {
			return false
		}
		switch decl.kind {
		case routeCapability, routeStructural, routeToken, routeSession:
			return true
		default:
			return false
		}
	}

	unionConsole := make(map[string]bool)
	for key := range legacyWalked {
		if isConsoleOrTokenRoute(key) {
			unionConsole[key] = true
		}
	}
	for key := range oidcWalked {
		if isConsoleOrTokenRoute(key) {
			unionConsole[key] = true
		}
	}

	var problems []string
	for _, key := range manifestSortedKeys(docRoutes) {
		if !unionConsole[key] {
			problems = append(problems, "in appendix-routes.md only: "+key)
		}
	}
	for _, key := range manifestSortedKeys(unionConsole) {
		if !docRoutes[key] {
			problems = append(problems, "in router composition only: "+key)
		}
	}
	if len(problems) > 0 {
		t.Fatalf("appendix-routes.md inventory drifted from mounted router compositions:\n%s", strings.Join(problems, "\n"))
	}
}

// composeFullManifestRouter builds the production router from config.
func composeFullManifestRouter(t *testing.T, config RouterConfig) http.Handler {
	t.Helper()
	handler, err := NewRouter(config)
	if err != nil {
		t.Fatalf("NewRouter with every family populated: %v (teach manifestFill the new dependency)", err)
	}
	return handler
}

// fullManifestRouterConfig populates every RouterConfig field. Interfaces get
// a placeholder that satisfies the interface and panics if called (the walk
// never calls a handler); strings, limits and flags get valid values. A
// family that refuses to mount fails the test instead of being skipped.
func fullManifestRouterConfig(t *testing.T) RouterConfig {
	t.Helper()
	var config RouterConfig
	value := reflect.ValueOf(&config).Elem()
	for index := 0; index < value.NumField(); index++ {
		field := value.Type().Field(index)
		if field.Name != "UserEnrolment" {
			manifestFill(t, value.Field(index), field.Name, 0)
		}
	}
	config.ReleaseVersion = "manifest"
	config.Ready = manifestReady{}
	config.UI = nil
	config.Observe = nil
	config.Logger = nil
	// The composition the serving binary builds. The OIDC-only composition has
	// its own walk (TestOIDCOnlyCompositionMountsTheProductionRoutesLessTheRetired).
	config.OIDCSessionAuthority = false
	// Optional route extensions are mounted only when the service also
	// implements them, as the production services do.
	config.OwnerWaveTwo.Reads = manifestOwnerWaveTwoReads{OwnerWaveTwoReads: config.OwnerWaveTwo.Reads}
	config.APITokens.Service = manifestReadScopeTokens{APITokenBrowserService: config.APITokens.Service}
	config.MDMProfiles.Service = manifestMDMProfileService{MDMProfileService: config.MDMProfiles.Service}
	config.Brewfiles.Service = manifestBrewfileService{BrewfileService: config.Brewfiles.Service}
	config.AccessLifecycle.Service = manifestAccessLifecycleService{AccessLifecycleService: config.AccessLifecycle.Service}
	config.MDMConfiguration.Service = manifestMDMConfigurationService{MDMConfigurationReadService: config.MDMConfiguration.Service}
	config.RuntimeSettings.Service = struct {
		RuntimeSettingsService
		deviceViewPreferencesService
	}{RuntimeSettingsService: config.RuntimeSettings.Service}
	// The route walk never executes the service or the ceremony. The portal
	// must use the same browser origin as the shared OIDC callback.
	config.UserEnrolment = &UserEnrolmentRoutesConfig{
		Service: struct{ UserEnrolmentService }{}, ExpectedOrigin: config.OIDC.ExpectedOrigin, Ceremony: new(oidc.EnrolmentHTTP),
	}
	return config
}

type manifestReady struct{}

func (manifestReady) Ready(context.Context) error { return nil }

type manifestOwnerWaveTwoReads struct {
	OwnerWaveTwoReads
	ownerUpgradeDeferralReader
}

type manifestMDMProfileService struct {
	MDMProfileService
	mdmFileVaultEditorService
	mdmFileVaultRotationScheduleService
	mdmProfileEditorService
	mdmSystemExtensionsEditorService
	mdmEditorRevisionDownloadService
	mdmCustomPreferenceService
}

type manifestBrewfileService struct {
	BrewfileService
	brewfileLegacyPublicationService
}

type manifestMDMConfigurationService struct{ MDMConfigurationReadService }

func (manifestMDMConfigurationService) GroupOverlaps(context.Context, auth.Session, layerread.GroupOverlapQuery) (layerread.GroupOverlaps, error) {
	panic("manifest placeholder is never called")
}

type manifestAccessLifecycleService struct{ AccessLifecycleService }

func (manifestAccessLifecycleService) SetNativeDisplayName(context.Context, auth.Session, string, *string) error {
	panic("manifest placeholder is never called")
}

func (manifestAccessLifecycleService) SetDeviceGroupScope(context.Context, auth.Session, string, []string) error {
	panic("manifest placeholder is never called")
}

func (manifestAccessLifecycleService) Preassign(context.Context, auth.Session, access.PreassignRequest) (access.PreassignResult, error) {
	panic("manifest placeholder is never called")
}

func (manifestAccessLifecycleService) ReadUpgradePlan(context.Context, auth.Session) (access.UpgradePlanView, error) {
	panic("manifest placeholder is never called")
}

func (manifestAccessLifecycleService) ConfirmUpgradePlan(context.Context, auth.Session, access.ConfirmUpgradePlanRequest) (access.UpgradePlanView, error) {
	panic("manifest placeholder is never called")
}

func (manifestAccessLifecycleService) ReplaceLimitedAdmin(context.Context, auth.Session, access.ReplaceLimitedAdminRequest) (access.UpgradePlanView, error) {
	panic("manifest placeholder is never called")
}

const manifestModule = "github.com/m7kni/brewmdm-control-plane/"

func manifestFill(t *testing.T, value reflect.Value, name string, depth int) {
	t.Helper()
	if !value.CanSet() {
		return
	}
	kind := value.Type()
	if override, ok := manifestTypeOverrides(t)[kind]; ok {
		value.Set(override)
		return
	}
	switch kind.Kind() {
	case reflect.Interface:
		if kind.NumMethod() == 0 {
			return
		}
		// A struct embedding the interface has its method set; calling a
		// method panics, which the walk never does.
		placeholder := reflect.StructOf([]reflect.StructField{{Name: "Placeholder", Type: kind, Anonymous: true}})
		value.Set(reflect.New(placeholder).Elem())
	case reflect.Pointer:
		if kind.Elem().Kind() != reflect.Struct {
			return
		}
		pointer := reflect.New(kind.Elem())
		if depth < 3 && strings.HasPrefix(kind.Elem().PkgPath(), manifestModule) {
			manifestFillStruct(t, pointer.Elem(), depth+1)
		}
		value.Set(pointer)
	case reflect.Struct:
		if depth < 3 && strings.HasPrefix(kind.PkgPath(), manifestModule) {
			manifestFillStruct(t, value, depth+1)
		}
	case reflect.String:
		if strings.Contains(name, "Path") {
			value.SetString("/")
			return
		}
		value.SetString("https://manifest.example.test")
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		if kind == reflect.TypeOf(time.Duration(0)) {
			value.SetInt(int64(time.Minute))
			return
		}
		value.SetInt(64)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		value.SetUint(64)
	case reflect.Bool:
		value.SetBool(true)
	case reflect.Func:
		value.Set(reflect.MakeFunc(kind, func([]reflect.Value) []reflect.Value {
			panic("manifest placeholder is never called")
		}))
	}
}

func manifestFillStruct(t *testing.T, value reflect.Value, depth int) {
	t.Helper()
	for index := 0; index < value.NumField(); index++ {
		field := value.Type().Field(index)
		if field.IsExported() {
			manifestFill(t, value.Field(index), field.Name, depth)
		}
	}
}

// manifestTypeOverrides supplies the concrete auth types route mounts check
// beyond nil. The pools are never connected.
func manifestTypeOverrides(t *testing.T) map[reflect.Type]reflect.Value {
	t.Helper()
	store := auth.NewStore(new(pgxpool.Pool))
	overrides := map[reflect.Type]reflect.Value{
		reflect.TypeOf(store): reflect.ValueOf(store),
	}
	manifestLimits(t, overrides, adminapi.LimitsV1)
	manifestLimits(t, overrides, adminapi.CohortLimitsV1)
	manifestLimits(t, overrides, adminapi.EnrolmentIssuerLimitsV1)
	manifestLimits(t, overrides, adminapi.LibraryAssignmentLimitsV1)
	manifestLimits(t, overrides, adminapi.MigrationWaveLimitsV1)
	manifestLimits(t, overrides, adminapi.PostureLimitsV1)
	manifestLimits(t, overrides, adminapi.ServiceCertificateLimitsV1)
	return overrides
}

// manifestLimits fills a limits type from its limits file, because route
// descriptions, and so the published API reference, quote those numbers.
func manifestLimits[T any](t *testing.T, overrides map[reflect.Type]reflect.Value, read func() (T, error)) {
	t.Helper()
	limits, err := read()
	if err != nil {
		t.Fatal(err)
	}
	overrides[reflect.TypeOf(limits)] = reflect.ValueOf(limits)
}

// routeMountersNotCalledByNewRouter are functions that register routes but
// that neither NewRouter nor cmd/brewmdmd calls, with the reason. Their
// routes are not in the walk. The test fails if one gains a non-test caller,
// so its routes then have to be declared.
var routeMountersNotCalledByNewRouter = map[string]string{
	"mountOwnerEnrollmentRoutesForTest": "test-only; the superseded claim locator lookup is not a production route",
}

// externalRouteConstants resolves route paths that come from another module
// (the protocol), by the constant's own value.
var externalRouteConstants = map[string]string{}

var routeRegistrationMethods = map[string]bool{"Get": true, "Post": true, "Put": true, "Patch": true, "Delete": true, "Head": true, "Options": true, "Connect": true, "Trace": true, "Method": true, "MethodFunc": true, "Handle": true, "HandleFunc": true}

const manifestModulePath = "github.com/m7kni/brewmdm-control-plane"

type routeRegistration struct {
	file, mounter, path string
	line                int
}

// TestRouteRegistrationsAreWalked guards the walk itself. It finds every
// route registration call in non-test Go under internal/ with go/ast,
// resolves its path (a literal, a constant of this module, a concatenation,
// a chi Route prefix, or a protocol constant listed in
// externalRouteConstants), and requires that exact path in the walk of the
// populated startup-bound or legacy routers, or a separately composed private
// router, unless the registering function is in routeMountersNotCalledByNewRouter.
func TestRouteRegistrationsAreWalked(t *testing.T) {
	t.Parallel()
	production := walkManifestRouter(t, composeFullManifestRouter(t, oidcOnlyManifestConfig(t)))
	legacy := walkFullRouter(t)
	hosted := walkManifestRouter(t, hostedRouter(t, &hostedRouteService{}))
	notices := walkManifestRouter(t, privateAgentNoticeRouter(t, &agentNoticeFake{}))
	problems := compareRouteManifest(hosted, hostedPackageRouteAuthorityManifest)
	problems = append(problems, compareRouteManifest(notices, agentNoticeRouteAuthorityManifest)...)
	paths := map[string]bool{}
	for _, walked := range []map[string]bool{production, legacy, hosted, notices} {
		for route := range walked {
			paths[route[strings.IndexByte(route, ' ')+1:]] = true
		}
	}
	root, err := os.OpenRoot(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	repo := root.FS()
	files := manifestGoFiles(t, repo)
	constants, callers := manifestConstantsAndReferences(t, repo, files)
	registrations, unresolved := manifestRegistrations(t, repo, files, constants)
	problems = append(problems, unresolved...)
	mounters := map[string]bool{}
	for _, registration := range registrations {
		if _, excused := routeMountersNotCalledByNewRouter[registration.mounter]; excused {
			mounters[registration.mounter] = true
			continue
		}
		if !paths[registration.path] {
			problems = append(problems, fmt.Sprintf("%s:%d (%s) registers %s, which the populated router does not mount", registration.file, registration.line, registration.mounter, registration.path))
		}
	}
	for _, mounter := range manifestSortedKeys(routeMountersNotCalledByNewRouter) {
		if !mounters[mounter] {
			problems = append(problems, "stale not-called entry "+mounter+": it registers no route")
		}
		for _, site := range callers[mounter] {
			problems = append(problems, fmt.Sprintf("%s is excused as not mounted but %s now references it; declare its routes and remove the excuse", mounter, site))
		}
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		t.Fatalf("route registration walk or private route authority mismatch:\n%s", strings.Join(problems, "\n"))
	}
}

func manifestGoFiles(t *testing.T, repo fs.FS) []string {
	t.Helper()
	var files []string
	for _, top := range []string{"cmd", "internal"} {
		err := fs.WalkDir(repo, top, func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if entry.IsDir() {
				if entry.Name() == "testdata" {
					return fs.SkipDir
				}
				return nil
			}
			if strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, "_test.go") {
				files = append(files, path)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	sort.Strings(files)
	return files
}

func manifestParse(t *testing.T, repo fs.FS, path string) (*token.FileSet, *ast.File) {
	t.Helper()
	source, err := fs.ReadFile(repo, path)
	if err != nil {
		t.Fatal(err)
	}
	// Resolve objects once so the registration pass can follow router aliases.
	fset, file, err := repotest.ParseFile(path, source, 0)
	if err != nil {
		t.Fatal(err)
	}
	return fset, file
}

func manifestImports(file *ast.File) map[string]string {
	imports := map[string]string{}
	for _, spec := range file.Imports {
		path, _ := strconv.Unquote(spec.Path.Value)
		name := path[strings.LastIndex(path, "/")+1:]
		if spec.Name != nil {
			name = spec.Name.Name
		}
		imports[name] = path
	}
	return imports
}

func manifestPackage(path string) string {
	return manifestModulePath + "/" + filepath.ToSlash(filepath.Dir(path))
}

// Collect string constants and mounter references in one syntax pass.
func manifestConstantsAndReferences(t *testing.T, repo fs.FS, files []string) (map[string]string, map[string][]string) {
	t.Helper()
	type pending struct {
		key, pkg string
		value    ast.Expr
		imports  map[string]string
	}
	var specs []pending
	references := map[string][]string{}
	for _, path := range files {
		fset, file := manifestParse(t, repo, path)
		collectMounterReferences(references, path, fset, file)
		imports := manifestImports(file)
		for _, decl := range file.Decls {
			gen, ok := decl.(*ast.GenDecl)
			if !ok || gen.Tok != token.CONST {
				continue
			}
			for _, spec := range gen.Specs {
				value := spec.(*ast.ValueSpec)
				for index, name := range value.Names {
					if index < len(value.Values) {
						specs = append(specs, pending{key: manifestPackage(path) + "." + name.Name, pkg: manifestPackage(path), value: value.Values[index], imports: imports})
					}
				}
			}
		}
	}
	constants := map[string]string{}
	for changed := true; changed; {
		changed = false
		for _, spec := range specs {
			if _, done := constants[spec.key]; done {
				continue
			}
			if value, ok := manifestEval(spec.value, spec.pkg, spec.imports, constants); ok {
				constants[spec.key] = value
				changed = true
			}
		}
	}
	return constants, references
}

// manifestEval evaluates a constant string expression: a literal, a
// constant of this module or a listed protocol constant, or a concatenation.
func manifestEval(expr ast.Expr, pkg string, imports, constants map[string]string) (string, bool) {
	switch value := ast.Unparen(expr).(type) {
	case *ast.BasicLit:
		if value.Kind != token.STRING {
			return "", false
		}
		text, err := strconv.Unquote(value.Value)
		return text, err == nil
	case *ast.Ident:
		text, ok := constants[pkg+"."+value.Name]
		return text, ok
	case *ast.SelectorExpr:
		x, ok := value.X.(*ast.Ident)
		if !ok {
			return "", false
		}
		path, ok := imports[x.Name]
		if !ok {
			return "", false
		}
		if text, ok := constants[path+"."+value.Sel.Name]; ok {
			return text, true
		}
		text, ok := externalRouteConstants[path+"."+value.Sel.Name]
		return text, ok
	case *ast.BinaryExpr:
		if value.Op != token.ADD {
			return "", false
		}
		left, ok := manifestEval(value.X, pkg, imports, constants)
		if !ok {
			return "", false
		}
		right, ok := manifestEval(value.Y, pkg, imports, constants)
		return left + right, ok
	case *ast.CallExpr:
		// A conversion such as string(path) keeps its value.
		if fun, ok := value.Fun.(*ast.Ident); ok && fun.Name == "string" && len(value.Args) == 1 {
			return manifestEval(value.Args[0], pkg, imports, constants)
		}
	}
	return "", false
}

// manifestRegistrations finds route registration calls: router.Get(path,
// ...), router.Method(method, path, ...), router.Handle(path, ...), with
// paths inside router.Route(prefix, func(r chi.Router) {...}) prefixed. A
// call whose path argument names something it cannot evaluate is reported
// for syntactically known chi receivers, even for local variables and calls.
// Other services also have Get/Delete methods: unresolved arguments on those
// are not presumed to be paths. chi.Router/Mux parameters, NewRouter results
// and their With/Group chains are recognised without go/types; arbitrary
// wrappers/fields remain covered by the mounted-router walk.
func manifestRegistrations(t *testing.T, repo fs.FS, files []string, constants map[string]string) ([]routeRegistration, []string) {
	t.Helper()
	var registrations []routeRegistration
	var unresolved []string
	for _, path := range files {
		fset, file := manifestParse(t, repo, path)
		imports := manifestImports(file)
		pkg := manifestPackage(path)
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			isRouter := manifestRouterReceiver(fn, imports)
			var visit func(node ast.Node, prefix string)
			visit = func(node ast.Node, prefix string) {
				ast.Inspect(node, func(node ast.Node) bool {
					call, ok := node.(*ast.CallExpr)
					if !ok {
						return true
					}
					selector, ok := call.Fun.(*ast.SelectorExpr)
					if !ok {
						return true
					}
					if selector.Sel.Name == "Route" && len(call.Args) == 2 {
						if literal, ok := manifestEval(call.Args[0], pkg, imports, constants); ok {
							if body, ok := call.Args[1].(*ast.FuncLit); ok {
								visit(body.Body, prefix+literal)
								return false
							}
						} else if isRouter(selector.X) {
							unresolved = append(unresolved, fmt.Sprintf("%s:%d registers an unevaluable Route prefix; use a constant path", path, fset.Position(call.Pos()).Line))
						}
					}
					if !routeRegistrationMethods[selector.Sel.Name] || len(call.Args) < 2 {
						return true
					}
					argument := call.Args[0]
					if selector.Sel.Name == "Method" || selector.Sel.Name == "MethodFunc" {
						if len(call.Args) < 3 {
							return true
						}
						argument = call.Args[1]
					}
					value, ok := manifestEval(argument, pkg, imports, constants)
					if !ok {
						if foreign, isForeign := manifestForeignSelector(argument, imports); isForeign {
							unresolved = append(unresolved, fmt.Sprintf("%s:%d registers a route at %s, which the test cannot evaluate; add it to externalRouteConstants", path, fset.Position(call.Pos()).Line, foreign))
						} else if isRouter(selector.X) {
							unresolved = append(unresolved, fmt.Sprintf("%s:%d registers an unevaluable %s path; use a constant path", path, fset.Position(call.Pos()).Line, selector.Sel.Name))
						}
						return true
					}
					if !strings.HasPrefix(value, "/") {
						return true
					}
					registrations = append(registrations, routeRegistration{file: path, mounter: fn.Name.Name, path: prefix + value, line: fset.Position(call.Pos()).Line})
					return true
				})
			}
			visit(fn.Body, "")
		}
		_ = pkg
	}
	return registrations, unresolved
}

// manifestRouterReceiver tracks chi objects by parser binding, not spelling,
// so a service variable shadowing a router name is not mistaken for a router.
func manifestRouterReceiver(fn *ast.FuncDecl, imports map[string]string) func(ast.Expr) bool {
	// Parser bindings suffice for this bounded lexical chi-receiver guard;
	// ambiguous composite-literal keys are not used as receivers. The mounted
	// router walk remains the independent route-coverage proof.
	objects := map[*ast.Object]bool{} //nolint:staticcheck // SA1019: intentional test-only parser identity, not type resolution.
	isChi := func(expr ast.Expr, names ...string) bool {
		selector, ok := ast.Unparen(expr).(*ast.SelectorExpr)
		if !ok {
			return false
		}
		pkg, ok := selector.X.(*ast.Ident)
		if !ok || imports[pkg.Name] != "github.com/go-chi/chi/v5" {
			return false
		}
		for _, name := range names {
			if selector.Sel.Name == name {
				return true
			}
		}
		return false
	}
	var receiver func(ast.Expr) bool
	receiver = func(expr ast.Expr) bool {
		switch value := ast.Unparen(expr).(type) {
		case *ast.Ident:
			return value.Obj != nil && objects[value.Obj]
		case *ast.CallExpr:
			if isChi(value.Fun, "NewRouter") {
				return true
			}
			if selector, ok := value.Fun.(*ast.SelectorExpr); ok && (selector.Sel.Name == "With" || selector.Sel.Name == "Group") {
				return receiver(selector.X)
			}
		}
		return false
	}
	ast.Inspect(fn, func(node ast.Node) bool {
		if field, ok := node.(*ast.Field); ok {
			typ := field.Type
			if pointer, ok := typ.(*ast.StarExpr); ok {
				typ = pointer.X
			}
			if isChi(typ, "Router", "Mux") {
				for _, name := range field.Names {
					if name.Obj != nil {
						objects[name.Obj] = true
					}
				}
			}
		}
		return true
	})
	// Iterate to include aliases and chained local router declarations.
	for changed := true; changed; {
		changed = false
		bind := func(names []ast.Expr, values []ast.Expr) {
			for i, name := range names {
				ident, ok := name.(*ast.Ident)
				if ok && ident.Obj != nil && !objects[ident.Obj] && i < len(values) && receiver(values[i]) {
					objects[ident.Obj] = true
					changed = true
				}
			}
		}
		ast.Inspect(fn.Body, func(node ast.Node) bool {
			switch value := node.(type) {
			case *ast.AssignStmt:
				bind(value.Lhs, value.Rhs)
			case *ast.ValueSpec:
				names := make([]ast.Expr, len(value.Names))
				for i, name := range value.Names {
					names[i] = name
				}
				bind(names, value.Values)
			}
			return true
		})
	}
	return receiver
}

// manifestForeignSelector reports a pkg.Name path argument from another
// module of this organisation (the protocol), which must be listed.
func manifestForeignSelector(expr ast.Expr, imports map[string]string) (string, bool) {
	selector, ok := ast.Unparen(expr).(*ast.SelectorExpr)
	if !ok {
		return "", false
	}
	x, ok := selector.X.(*ast.Ident)
	if !ok {
		return "", false
	}
	path, ok := imports[x.Name]
	if !ok || strings.HasPrefix(path, manifestModulePath+"/") || !strings.HasPrefix(path, "github.com/m7kni/") {
		return "", false
	}
	return path + "." + selector.Sel.Name, true
}

// Record references to each unmounted function except its declaration.
func collectMounterReferences(references map[string][]string, path string, fset *token.FileSet, file *ast.File) {
	declared := map[*ast.Ident]bool{}
	for _, decl := range file.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok {
			declared[fn.Name] = true
		}
	}
	ast.Inspect(file, func(node ast.Node) bool {
		ident, ok := node.(*ast.Ident)
		if !ok || declared[ident] {
			return true
		}
		if _, excused := routeMountersNotCalledByNewRouter[ident.Name]; excused {
			references[ident.Name] = append(references[ident.Name], fmt.Sprintf("%s:%d", path, fset.Position(ident.Pos()).Line))
		}
		return true
	})
}
