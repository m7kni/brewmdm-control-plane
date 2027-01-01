// Package nativeownercallsites holds one test and no code. The test lists every call site of the
// fresh native Owner check by parsing every Go file under internal/. It lives apart from the
// profiles package so that package's database tests do not depend on every Go file in the
// repository, which would rerun them on any change anywhere.
package nativeownercallsites

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"
)

// These lists make a future native-Owner call-site change explicit (#1550).
// want is the step-up set, narrowed to secrets, wipe and
// erase, recovery keys and role changes: secret and recovery-key reveals and
// writes (Activation Lock custody, Recovery Lock and local administrator
// passwords, FileVault editor, escrow epochs, anomaly resolution and rotation,
// baseline tenant binding secrets, profile and declaration values, restores,
// effective setting values, the isolated
// productivity document reader, audit stream secrets), an agent credential
// that can issue MDM enrolment profiles (#1767), and the secret-bearing trust-anchor uploads
// (the Apps and Books token, a service certificate configuration's SCEP
// challenge or ACME identifier). wantRoutine
// runs on the normal signed-in native Owner session: profile upload and
// removal (the enrolment profile included), settings commands, Setup
// Assistant release, posture exceptions,
// code-ownership suspension, push certificate custody, Apps and
// Books custody without the token, and service certificate deliveries and
// revocations. wantVariants pins the callers that choose between a step-up and
// a routine wrapper around those checks (authorityVariants), so swapping one
// wrapper for the other fails here although the wrapped check never moved.
// docs/design/custom-rbac-and-sensitive-access-audit.md section 11 records
// the classification of every fresh-gated call site.
func TestNativeOwnerCallSiteAllowlist(t *testing.T) {
	t.Parallel()
	root := filepath.Join("..", "..", "..")
	want := []string{
		"auditstream/service.go:requireOwner:RequireActorAdministrative",
		"groups/secret_targets.go:requireCheckPolicyAuthority:RequireFreshNativeAdministrativeSession",
		"mdm/activationlock/service.go:requireOwnerStepUp:RequireFreshNativeAdministrativeSession",
		"mdm/appsbooks/custody.go:authorizeOwner:RequireActorAdministrative(proof)",
		"mdm/baseline/postgres.go:authorizeSave:RequireFreshNativeAdministrativeSession",
		"mdm/builderread/owner_values.go:ReadRevisionDiffValues:RequireFreshNativeAdministrativeSession",
		"mdm/builderread/profile_diff.go:ReadProfileDiffValues:RequireFreshNativeAdministrativeSession",
		// Starting or manually advancing a staged rollout authorises configuration delivery.
		"mdm/cohort/rollouts.go:lockRolloutPublisher:RequireFreshNativeAdministrativeSession",
		"mdm/declarative/document.go:ReadProductivityDocument:requireFreshNative",
		"mdm/declarative/document.go:ReadProductivityDocument:requireFreshNative",
		"mdm/declarative/operator.go:Save:RequireFreshNativeAdministrativeSession",
		"mdm/declarative/operator.go:requireFreshNative:RequireFreshNativeAdministrativeSession",
		"mdm/declarative/restore.go:hydrateRestore:RequireFreshNativeAdministrativeSession",
		// An external enrolment issuer seals its CA's challenge and decides where new
		// device identities come from: save, activate and retire are step-up actions (#4355).
		"mdm/enrolissuer/postgres.go:authorize:RequireFreshNativeAdministrativeSession",
		// Pin both entries into the escrow writer and each of its four proof points.
		// FileVault editor saves, first-epoch setup via the editor, rotation
		// schedules and layered form saves moved to fresh operations.create under #93
		// (AC1/AC2) while preserving step-up confirmation.
		"mdm/filevault/escrowkey.go:InstallFirst:RequireFreshNativeAdministrativeSession",
		"mdm/filevault/escrowkey.go:InstallFirst:installFirst",
		"mdm/filevault/escrowkey.go:InstallFirstForEditor:RequireEditorOwner",
		"mdm/filevault/escrowkey.go:InstallFirstForEditor:installFirst",
		"mdm/filevault/escrowkey.go:installFirst:recheckEscrowOwner",
		"mdm/filevault/escrowkey.go:installFirst:recheckEscrowOwner",
		"mdm/filevault/escrowkey.go:installFirst:recheckEscrowOwner",
		"mdm/filevault/escrowkey.go:installFirst:recheckEscrowOwner",
		"mdm/filevault/resolution.go:ResolveAnomaly:RequireFreshNativeAdministrativeSession",
		"mdm/filevault/rotation/rotation.go:requireOwner:RequireFreshNativeAdministrativeSession",
		"mdm/layercompose/authoring.go:authorizeFileVaultClaimTx:requireFileVaultOwnerTx",
		"mdm/layercompose/authoring.go:requireFileVaultOwnerTx:RequireActorAdministrative",
		"mdm/layercompose/q4_adapter.go:ExcludeFileVault:requireFileVaultEditorAuthor",
		"mdm/layercompose/q4_adapter.go:ExcludeFileVault:requireFileVaultEditorAuthor",
		"mdm/layercompose/q4_adapter.go:upsertProfile:requireFileVaultEditorAuthor",
		"mdm/layercompose/q4_adapter.go:requireFileVaultEditorAuthor:RequireEditorOwner",
		"mdm/layercompose/withdraw.go:authorizeFileVaultRetractionsTx:requireFileVaultOwnerTx",
		"mdm/layerread/settings.go:Settings:RequireFreshNativeAdministrativeSession",
		"mdm/localadmin/service.go:requireOwner:RequireFreshNativeAdministrativeSession",
		"mdm/pkgcatalogue/curated_policy.go:requirePolicyOwner:RequireFreshNativeAdministrativeSession",
		// Five browser proof points plus the delegated exclusion's final recheck.
		"mdm/profiles/editor_filevault.go:SaveFileVaultEditor:InstallFirstForEditor",
		"mdm/profiles/editor_filevault.go:SaveFileVaultEditor:requireFileVaultEditorOwnerTx",
		"mdm/profiles/editor_filevault.go:SaveFileVaultEditor:requireFileVaultEditorOwnerTx",
		"mdm/profiles/editor_filevault.go:SaveFileVaultEditor:requireFileVaultEditorOwnerTx",
		"mdm/profiles/editor_filevault.go:SaveFileVaultEditor:requireFileVaultEditorOwnerTx",
		"mdm/profiles/editor_filevault.go:SaveFileVaultEditor:requireFileVaultEditorOwnerTx",
		"mdm/profiles/editor_filevault.go:SaveFileVaultEditor:requireFileVaultEditorOwnerTx",
		"mdm/profiles/editor_filevault.go:requireFileVaultEditorOwnerTx:RequireEditorOwner",
		"mdm/profiles/postgres.go:storeProfileWithMode:requireFileVaultEditorOwnerTx",
		"mdm/recoverylock/service.go:requireOwner:RequireFreshNativeAdministrativeSession",
		"mdm/servicecert/service.go:authorize:RequireFreshNativeAdministrativeSession",
		// Changing or retiring the policy signing key decides what every Mac trusts.
		"policy/key_change.go:changeKeys:RequireFreshNativeAdministrativeSession",
		// The delegated half of the upgrade-safety check. Its browser half needs a
		// fresh administrative session.
		"policy/activation.go:publishFleetTx:RequireActorAdministrative",
		// Changing where the deployment sends its MDM push signing bearer requires step-up.
		"runtimesettings/store.go:write:RequireFreshNativeAdministrativeSession",
	}
	wantRoutine := []string{
		"codeownership/suspend.go:Suspend:RequireNativeAdministrativeSession",
		"httpapi/mdm_onboarding_service.go:requirePushCustodyOwner:RequireActorAdministrative",
		"mdm/appsbooks/custody.go:authorizeOwner:RequireActorAdministrative(proof)",
		"mdm/profiles/postgres.go:RemoveAndEnqueue:RequireActorAdministrative",
		"mdm/remoteops/service.go:requireBrowserAuthority:RequireNativeAdministrativeSession",
		"mdm/servicecert/service.go:authorize:RequireNativeAdministrativeSession",
		"mdm/settings/service.go:Enqueue:RequireNativeAdministrativeSession",
		"policy/activation.go:lockSessionOwnerAuthority:RequireNativeAdministrativeSession",
		"posture/service.go:write:RequireNativeAdministrativeSession",
	}
	wantVariants := []string{
		"mdm/appsbooks/custody.go:Quarantine:tx",
		"mdm/appsbooks/custody.go:StageImport:stepUpTx",
		"mdm/appsbooks/custody.go:StageImport:stepUpTx",
		"mdm/appsbooks/custody.go:VerifyAndActivate:tx",
		"mdm/appsbooks/custody.go:VerifyAndActivate:tx",
		"mdm/appsbooks/custody.go:VerifyAndActivate:tx",
		"mdm/appsbooks/custody.go:authorize:authorizeOwner",
		"mdm/appsbooks/custody.go:authorizeStepUp:authorizeOwner",
		"mdm/appsbooks/custody.go:authorize:SignedIn",
		"mdm/appsbooks/custody.go:authorizeStepUp:StepUp",
		"mdm/appsbooks/custody.go:stepUpTx:authorizeStepUp",
		"mdm/appsbooks/custody.go:stepUpTx:authorizedTx",
		"mdm/appsbooks/custody.go:tx:authorize",
		"mdm/appsbooks/custody.go:tx:authorizedTx",
		"mdm/appsbooks/custody.go:withCurrentToken:tx",
		"mdm/appsbooks/custody.go:withCurrentToken:tx",
		"mdm/appsbooks/custody_webhook.go:ApplyWebhookProof:tx",
		"mdm/appsbooks/custody_webhook.go:RegisterWebhook:tx",
		"mdm/appsbooks/custody_webhook.go:RegisterWebhook:tx",
		"mdm/appsbooks/custody_webhook.go:RegisterWebhook:tx",
		"mdm/appsbooks/custody_webhook.go:RegisterWebhook:tx",
		"mdm/appsbooks/custody_webhook.go:RetireWebhook:tx",
		"mdm/appsbooks/custody_webhook.go:StageWebhook:tx",
		"mdm/appsbooks/custody_webhook.go:StageWebhook:tx",
		"mdm/appsbooks/custody_webhook.go:VerifyWebhook:tx",
		// Licence worker transactions are session-less: they run on the registered location token and the stored plan, never an Owner session.
		"mdm/appsbooks/group_licences.go:pollUnownedJob:tx",
		"mdm/appsbooks/group_licences.go:pollUnownedJob:tx",
		"mdm/appsbooks/group_licences.go:reconcileLicenceTarget:tx",
		"mdm/appsbooks/group_licences.go:runLicenceWork:tx",
		"mdm/appsbooks/group_licences.go:runLicenceWork:tx",
		"mdm/appsbooks/group_licences.go:runLicenceWork:tx",
		"mdm/appsbooks/owner_registration.go:activateRegistration:authorizedTx",
		"mdm/appsbooks/owner_registration.go:claimAndActivate:authorizedTx",
		"mdm/appsbooks/owner_registration.go:claimAndActivate:tx",
		"mdm/appsbooks/owner_renewal.go:activateReplacement:stepUpTx",
		"mdm/appsbooks/owner_renewal.go:replaceToken:stepUpTx",
		"mdm/appsbooks/owner_setup.go:Preview:authorizedTx",
		"mdm/appsbooks/owner_setup.go:Register:authorizedTx",
		"mdm/appsbooks/owner_setup.go:Register:authorizedTx",
		"mdm/appsbooks/owner_setup.go:inspectRegistrationToken:authorizedTx",
		"mdm/appsbooks/owner_setup.go:refresh:tx",
		"mdm/appsbooks/owner_setup.go:refresh:tx",
		"mdm/appsbooks/owner_setup.go:Preview:authorizeStepUp",
		"mdm/appsbooks/owner_setup.go:Register:authorizeStepUp",
		"mdm/appsbooks/user_licences.go:reconcileLicenceUsers:tx",
		"mdm/appsbooks/user_licences.go:registerLicenceUser:tx",
		"mdm/appsbooks/user_licences.go:registerLicenceUser:tx",
		// Built-in CA set-up and activation are Owner step-up actions (#2948).
		"mdm/servicecert/builtin_ca.go:ActivateIssuingCA:stepUpNativeAuthority",
		"mdm/servicecert/builtin_ca.go:ActivateIssuingCA:stepUpNativeAuthority",
		"mdm/servicecert/builtin_ca.go:BeginIssuingCA:stepUpNativeAuthority",
		"mdm/servicecert/builtin_ca.go:BeginIssuingCA:stepUpNativeAuthority",
		"mdm/servicecert/service.go:<package>:routineNativeAuthority",
		"mdm/servicecert/service.go:<package>:stepUpNativeAuthority",
		"mdm/servicecert/service.go:Deliver:routineNativeAuthority",
		"mdm/servicecert/service.go:Deliver:routineNativeAuthority",
		"mdm/servicecert/service.go:Deliver:routineNativeAuthority",
		"mdm/servicecert/service.go:Revoke:routineNativeAuthority",
		"mdm/servicecert/service.go:Revoke:routineNativeAuthority",
		"mdm/servicecert/service.go:Revoke:routineNativeAuthority",
		"mdm/servicecert/service.go:Save:stepUpNativeAuthority",
		"mdm/servicecert/service.go:authorize:routineNativeAuthority",
		"mdm/servicecert/service.go:authorize:stepUpNativeAuthority",
		// Publishing a group scope also requires the routine delivery capability, checked beside the stepped-up save.
		"mdm/servicecert/service.go:insertRevision:routineNativeAuthority",
		"mdm/servicecert/service.go:insertRevision:routineNativeAuthority",
		"mdm/servicecert/service.go:insertRevision:stepUpNativeAuthority",
		"mdm/servicecert/service.go:insertRevision:stepUpNativeAuthority",
		"mirrormaterialization/postgres.go:AuthorizeOwner:authorizeOwner",
		"mirrormaterialization/postgres.go:AuthorizeOwnerStepUp:authorizeOwner",
		"mirrormaterialization/postgres.go:authorizeOwner:RequireFreshSessionCapability",
		"mirrormaterialization/postgres.go:authorizeOwner:RequireRoutineSessionCapability",
		"mirrormaterialization/service.go:CreateMaterialisationJob:AuthorizeOwner",
		"mirrormaterialization/service.go:IssueMaterialiserCredential:AuthorizeOwnerStepUp",
		"mirrormaterialization/service.go:RevokeMaterialiserCredential:AuthorizeOwner",
	}
	var gotRoutine []string
	var got []string
	var gotVariants []string
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") || strings.Contains(path, string(filepath.Separator)+"store"+string(filepath.Separator)) {
			return nil
		}
		fileSet := token.NewFileSet()
		file, err := parser.ParseFile(fileSet, path, nil, 0)
		if err != nil {
			return err
		}
		relative, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		gotVariants = append(gotVariants, authorityVariantReferences(filepath.ToSlash(relative), file)...)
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
				name := ""
				switch fn := call.Fun.(type) {
				case *ast.Ident:
					name = fn.Name
				case *ast.SelectorExpr:
					name = fn.Sel.Name
				}
				switch name {
				case "RequireFreshNativeOwnerSession", "RequireFreshNativeAdministrativeSession", "requireFreshNativeOwner", "requireFreshNative",
					"InstallFirst", "InstallFirstForEditor", "installFirst", "recheckEscrowOwner",
					"RequireEditorOwner", "requireFileVaultEditorOwnerTx", "requireFileVaultEditorAuthor", "requireFileVaultOwnerTx":
					got = append(got, filepath.ToSlash(relative)+":"+function.Name.Name+":"+name)
				case "RequireNativeOwnerSession", "RequireNativeAdministrativeSession", "requireNative":
					gotRoutine = append(gotRoutine, filepath.ToSlash(relative)+":"+function.Name.Name+":"+name)
				case "RequireActorOwner", "RequireActorAdministrative":
					// The shared check for a person or an administrative agent credential
					// names its proof as the last argument.
					site := filepath.ToSlash(relative) + ":" + function.Name.Name + ":" + name
					proof, _ := call.Args[len(call.Args)-1].(*ast.SelectorExpr)
					switch {
					case proof != nil && proof.Sel.Name == "StepUp":
						got = append(got, site)
					case proof != nil && proof.Sel.Name == "SignedIn":
						gotRoutine = append(gotRoutine, site)
					default:
						got, gotRoutine = append(got, site+"(proof)"), append(gotRoutine, site+"(proof)")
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
	sort.Strings(got)
	sort.Strings(want)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("fresh native Owner (step-up) call sites changed:\n got %v\nwant %v", got, want)
	}
	sort.Strings(gotRoutine)
	sort.Strings(wantRoutine)
	if !reflect.DeepEqual(gotRoutine, wantRoutine) {
		t.Fatalf("routine native Owner call sites changed:\n got %v\nwant %v", gotRoutine, wantRoutine)
	}
	sort.Strings(gotVariants)
	sort.Strings(wantVariants)
	if !reflect.DeepEqual(gotVariants, wantVariants) {
		t.Fatalf("step-up and routine variant references changed:\n got %v\nwant %v", gotVariants, wantVariants)
	}
}

// authorityVariants names, per package under internal/, the step-up and routine
// methods and constants a caller chooses between (#1550).
var authorityVariants = map[string]struct{ methods, constants []string }{
	"mdm/appsbooks": {methods: []string{
		"authorize", "authorizeStepUp", "authorizeOwner", "authorizedTx", "stepUpTx", "tx",
		"SignedIn", "StepUp",
	}},
	"mdm/servicecert": {constants: []string{"stepUpNativeAuthority", "routineNativeAuthority"}},
	"mirrormaterialization": {methods: []string{
		"AuthorizeOwner", "AuthorizeOwnerStepUp", "authorizeOwner",
		"RequireFreshSessionCapability", "RequireRoutineSessionCapability",
	}},
}

// authorityVariantReferences lists every reference to a watched method, called
// or taken as a method value, and to a watched constant (its declaration
// included), as file:declaration:name.
func authorityVariantReferences(relative string, file *ast.File) []string {
	watched, ok := authorityVariants[path.Dir(relative)]
	if !ok {
		return nil
	}
	var references []string
	for _, declaration := range file.Decls {
		scope := "<package>"
		if function, ok := declaration.(*ast.FuncDecl); ok {
			scope = function.Name.Name
		}
		ast.Inspect(declaration, func(node ast.Node) bool {
			switch reference := node.(type) {
			case *ast.SelectorExpr:
				if slices.Contains(watched.methods, reference.Sel.Name) {
					references = append(references, relative+":"+scope+":"+reference.Sel.Name)
				}
			case *ast.Ident:
				if slices.Contains(watched.constants, reference.Name) {
					references = append(references, relative+":"+scope+":"+reference.Name)
				}
			}
			return true
		})
	}
	return references
}
