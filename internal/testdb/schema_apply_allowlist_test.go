package testdb_test

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// startWithSchemaPackages are the packages whose database tests use
// testdb.StartWithSchema. The guard checks that each still does, so the list
// cannot go stale.
var startWithSchemaPackages = []string{
	"cmd/brewmdm-fleet",
	"cmd/brewmdm-mdm-assets",
	"cmd/brewmdmd",
	"internal/access",
	"internal/accessread",
	"internal/advisory",
	"internal/audit",
	"internal/auth",
	"internal/brewconfiguration",
	"internal/brewfile",
	"internal/campaign",
	"internal/catalogue",
	"internal/command",
	"internal/commandanalytics",
	"internal/commandanalyticscontrol",
	"internal/commandanalyticsexport",
	"internal/compliance",
	"internal/crypto",
	"internal/customattribute",
	"internal/customrole",
	"internal/devauth",
	"internal/device",
	"internal/devicefacts",
	"internal/deviceliveness",
	"internal/devicemeta",
	"internal/diagnostics",
	"internal/displaynamereportcmd",
	"internal/endpoint",
	"internal/endpointlogstream",
	"internal/endpointsecret",
	"internal/export",
	"internal/fleetconfig",
	"internal/fleetsim",
	"internal/groups",
	"internal/httpapi",
	"internal/httpapi/integrationtest/fleetbrewfilesuite",
	"internal/httpapi/integrationtest/mdmcommandsuite",
	"internal/httpapi/integrationtest/mdmreadsuite",
	"internal/inventory",
	"internal/lifecycledeadline",
	"internal/maintenance",
	"internal/maintenancewindow",
	"internal/mdm",
	"internal/mdm/activationlock",
	"internal/mdm/ade",
	"internal/mdm/adebridge",
	"internal/mdm/adeprofile",
	"internal/mdm/adesync",
	"internal/mdm/appinstall",
	"internal/mdm/appsbooks",
	"internal/mdm/assetdelivery",
	"internal/mdm/baseline",
	"internal/mdm/betaprogramme",
	"internal/mdm/capture",
	"internal/mdm/checkin",
	"internal/mdm/cohort",
	"internal/mdm/command",
	"internal/mdm/credentialalarm",
	"internal/mdm/declarative",
	"internal/mdm/destructive",
	"internal/mdm/deviceread",
	"internal/mdm/enrol",
	"internal/mdm/enrolissuer",
	"internal/mdm/enrolmentlife",
	"internal/mdm/filevault",
	"internal/mdm/filevault/rotation",
	"internal/mdm/inventory",
	"internal/mdm/iosdestructive",
	"internal/mdm/layercompose",
	"internal/mdm/localadmin",
	"internal/mdm/migrationwave",
	"internal/mdm/onboarding",
	"internal/mdm/profiledelivery",
	"internal/mdm/profiles",
	"internal/mdm/push",
	"internal/mdm/recoverylock",
	"internal/mdm/servicecert",
	"internal/mdm/softwareupdate",
	"internal/mdm/statusfacts",
	"internal/mdm/validationtarget",
	"internal/nestedkeyreportcmd",
	"internal/notification",
	"internal/oidc",
	"internal/onboarding",
	"internal/outbox",
	"internal/ownerread",
	"internal/packagerollup",
	"internal/policy",
	"internal/policyassignmentstate",
	"internal/policyread",
	"internal/posture",
	"internal/quota",
	"internal/remediation",
	"internal/report",
	"internal/retention",
	"internal/runtimesettings",
	"internal/runtimesurfacestatus",
	"internal/schedule",
	"internal/store/externaldevicemetadatadb",
	"internal/store/mdmdb",
	"internal/tap",
	"internal/transport",
	"internal/update",
	"internal/upgradesafety",
	"internal/usernamereportcmd",
	"internal/vettedcommand",
}

// staysOnStart names, with the reason, every file in the module that still calls
// testdb.Start or applies a schema itself (including the apply entry point
// that takes asset keys): migration and fingerprint proofs, tests that apply as a role
// other than brewmdm_migration or into a second database, tests that reset
// their database or start an empty one, tests that build tables or run fragment
// SQL themselves, tests that depend on a seeded value being fresh or on the
// instance identity differing between two harnesses, and the two product files
// that apply the schema. This is the only list: a new file on the slow path
// fails the guard until it is added here with its reason.
var staysOnStart = map[string]string{
	"cmd/brewmdmd/local_sign_in_retirement_test.go":                                            "TestLocalSignInRetirementUpgradeAndRestore applies the schema of the release before the drop to a restored backup and to the upgraded database, because which one it accepts is what it tests",
	"cmd/brewmdmd/main.go":                                                                     "the server's own startup migration applies the schema through schema.ApplyWithAssetKeysReport; it is product code, not a test fixture",
	"cmd/brewmdmd/mdm_ade_sync_test.go":                                                        "TestADEHostLifecycleDispatcherOffline and TestADELifecyclePublicCustodyRuntime use adeLifecycleCanonicalSchema, which applies the 040 snapshot and walks forward to the current schema on the same database",
	"cmd/brewmdmd/node_handover_integration_test.go":                                           "TestANewReleaseTakesOverWithoutAnInterruption starts from StartWithSchema and applies one further migration, because the handover between two releases is what it tests",
	"internal/advisory/notifications_integration_test.go":                                      "TestAdvisoryNotificationMigrationPreservesHistoricalUnattributedEvents is a migration proof: it applies a historical advisory source, then the current source, on the same database",
	"internal/audit/mdm_declaration_values_read_migration_integration_test.go":                 "migration proof: apply the pre-087 snapshot, then walk forward to the current schema on the same database",
	"internal/audit/mdm_destructive_sql_test.go":                                               "TestMDMDestructiveAuditSQLSessionKind calls Reset and applies a fresh and a forward source to the same database",
	"internal/audit/reveal_burst_migration_integration_test.go":                                "migration proof: apply the pre-081 snapshot, then walk forward to the current schema on the same database",
	"internal/auth/sign_in_migration_integration_test.go":                                      "migration proof: apply the pre-034 snapshot with its ledger, then walk forward to 034 on the same database",
	"internal/crypto/tx_cipher_integration_test.go":                                            "newCipherFixture needs a distinct persisted brewmdm_instance_identity instance per harness (TestAppsBooksBindingsAndKeyRotation and TestTxCipherOIDCDisplaySingleConnection start two fixtures and compare instances), and every clone of a template carries the template's instance",
	"internal/devauth/postgres_auditor_test.go":                                                "TestPostgresAuditorPropagatesAppenderError, TestPostgresAuditorRejectsUnknownOutcomeBeforeAppend and TestPostgresAuditorPropagatesDatabaseContextError start an empty database and apply no schema",
	"internal/device/wave1_concurrency_integration_test.go":                                    "TestTerminalOperationIngressRacingAuthorityFenceIsSerializable calls Reset in each subtest and reapplies the rotation service subset",
	"internal/endpointsecret/metadata_migration_integration_test.go":                           "TestMetadataAuditMigration080PreservesImmutablePriorFacts is a migration proof: it applies the prior source, then the 080 target, on the same database",
	"internal/fleetconfig/migration_test.go":                                                   "TestFleetConfigurationRevisionMigration045 is a migration proof: it applies the predecessor snapshot, then walks forward to 045 on the same database",
	"internal/httpapi/integrationtest/mdmcommandsuite/mdm_remote_operations_routes_test.go":    "TestMDMRemoteOperationsCanonicalAnd035Audit is a migration proof: it applies the pre-035 snapshot, then the current schema on the same database, walking forward or after Reset",
	"internal/httpapi/integrationtest/mdmcommandsuite/mdm_settings_commands_migration_test.go": "TestMDMSettingsCommandsCanonicalAndActual057Upgrade is a migration proof: it applies the pre-057 snapshot, then the current schema on the same database, walking forward or after Reset",
	"internal/httpapi/mdm_declarations_read_routes_test.go":                                    "TestMDMDeclarationsReadRealTransportRolesIsolationAndEvidence also applies the schema into a second database it creates",
	"internal/maintenance/ade_refusal_upgrade_integration_test.go":                             "migration proofs: apply the 057 schema, then walk forward on the same database; the fresh-database case shares their Start fixture and reads the class introduction instant its own fragment seeded",
	"internal/mdm/ade/custody_security_test.go":                                                "migration proofs: apply the 038 custody schema, then walk forward to 039 on the same database",
	"internal/mdm/ade/onboard_debit_migration_test.go":                                         "TestADEOnboardingDebitMigration207Admission applies 206 to an empty database, seeds legacy custody and unattributed Validate evidence, then applies 207 to that same database to prove retention and admission",
	"internal/mdm/ade/onboard_key_incident_test.go":                                            "TestADEOnboardingLegacyMissingKeyIncident seeds unkeyed Validate evidence on 206 and migrates the same database before testing current replay and rotation",
	"internal/mdm/ade/onboard_migration_test.go":                                               "migration proofs: apply 038 or 040, then walk forward to 041 on the same database",
	"internal/mdm/aderead/tuple_test.go":                                                       "starts an empty database and evaluates a SQL expression; applies no schema",
	"internal/mdm/adesync/migration_test.go":                                                   "migration proof: applies the 039 snapshot, then walks forward to 040 and later on the same database, including after Reset",
	"internal/mdm/adesync/schedule_migration_test.go":                                          "migration proof: applies the 119 snapshot, then walks forward to 120 on the same database",
	"internal/mdm/assetdelivery/hosted_asset_upgrade_integration_test.go":                      "TestHostedCredentialUpgradePreservesAuthorisedDelivery seeds the exact predecessor clone, proves refusal without asset keys, then applies the conversion with keys to the same rows to prove preservation and delivery",
	"internal/mdm/checkin/return_to_service_migration_test.go":                                 "TestReturnToServiceMigration044CustodyAndPermissions is a migration proof: it applies the current schema, calls Reset, applies the pre-044 schema and walks forward to 044 on the same database",
	"internal/mdm/command/sealed_integration_test.go":                                          "TestClosedSealedRepliesDoNotReachDurableSinks dumps the shared database by name with pg_dump -d brewmdm_test, so it needs the Start database",
	"internal/mdm/command/sealed_migration_test.go":                                            "migration proof: apply the predecessor snapshot, then the 075 step, on the same database",
	"internal/mdm/layercompose/migration_integration_test.go":                                  "migration proof: apply the 027 snapshot, then walk forward to 028 on the same database",
	"internal/mdm/profiles/editor_sysext_integration_test.go":                                  "TestSystemExtensionsActualParentMigrationForward is a migration proof: it applies the 036 predecessor snapshot, then walks forward on the same database",
	"internal/mdm/profiles/filevault_integration_test.go":                                      "the migrated variant of testFileVaultEditorCertificate applies the prior snapshot, then the current schema on the same database",
	"internal/mdm/profiles/schema_integration_test.go":                                         "TestProfileSchemaRefusesOperatorLegacyWithoutPartialChanges applies a bounded pre-routing subset, then runs the 909 fragment with Exec",
	"internal/mdm/softwareupdate/migration_integration_test.go":                                "migration proof: applies the predecessor snapshot, then the current schema on the same database",
	"internal/mdm/statusfacts/passcode_migration_test.go":                                      "migration proof: applies the prior snapshot, then walks forward on the same database",
	"internal/mdm/statusfacts/security_baseline_migration_test.go":                             "the 038 baseline test applies the prior snapshot, then the current schema on the same database",
	"internal/mdm/validationtarget/os_observation_integration_test.go":                         "migration proof: applies the 079 predecessor snapshot, then the fragment step on the same database",
	"internal/mdm/validationtarget/target_integration_test.go":                                 "migration proof: applies the 042 predecessor, then walks forward on the same database",
	"internal/mdm/validationtarget/upgrade_integration_test.go":                                "migration proofs: apply the 042 predecessor, then walk forward to the current schema on the same database",
	"internal/notification/liveness_integration_test.go":                                       "applyLivenessNotificationSchema applies a base subset, then runs the notification fragments' SQL directly with Exec",
	"internal/notification/service_integration_test.go":                                        "applyNotificationSchema applies a base subset, then runs the notification fragments' SQL directly with Exec",
	"internal/obs/database_test.go":                                                            "starts an empty database; applies no schema",
	"internal/policyack/replay_integration_test.go":                                            "uses the reduced policy acknowledgement schema; TestReplayWindowAfterUpgrade seeds old receipts before applying migration 334",
	"internal/policyack/service_integration_test.go":                                           "hand-built tables plus fragments run with Exec; one test is a forward-migration proof",
	"internal/posture/service_integration_test.go":                                             "startPostureFreshActivation starts an empty database and applies the schema because the expiry custody test reads posture_notification_activation.activated_at, which a clone carries from its template build",
	"internal/sbom/service_integration_test.go":                                                "runs BuildSQLOnly output with Exec instead of schema.Apply",
	"internal/schema/fingerprinttest/administrative_action_attribution_integration_test.go":    "compares the fresh target with an upgrade from the exact predecessor seeded with legacy patcher publications and ADE retirements after Reset",
	"internal/schema/fingerprinttest/filevault_approval_catalogue_rename_integration_test.go":  "applies the predecessor to prove that a value-free catalogue rename is refused before the upgrade and admitted after it without changing the prior audit fact",
	"internal/schema/fingerprinttest/fingerprint.go":                                           "the fingerprint proofs' own harness: it applies each candidate schema to an empty database to compare fingerprints (not a test file)",
	"internal/schema/fingerprinttest/local_admin_rotation_integration_test.go":                 "seeds local-admin custody and retained reveal events in the predecessor, then walks forward on the same database to prove the reveal-timer backfill leaves existing custody intact",
	"internal/schema/fingerprinttest/package_catalogue_retirement_integration_test.go":         "compares the fresh target with an upgrade from the exact predecessor after Reset, retaining the seeded signed package item, revision, promotion and audit history",
	"internal/schema/fingerprinttest/settings_writer_attribution_integration_test.go":          "applies the fresh target, resets to its exact predecessor and seeds browser settings and audit rows, then walks forward to compare the schema and prove those rows are retained",
	"internal/versionlock/service_integration_test.go":                                         "hand-built tables and fragments run with Exec",
	"internal/versionlock/signed_receipt_integration_test.go":                                  "hand-built tables and fragments run with Exec",
}

const modulePath = "github.com/m7kni/brewmdm-control-plane"

var (
	schemaApplyNames = map[string]bool{"Apply": true, "ApplyWithBounds": true, "ApplyWithReport": true, "ApplyWithAssetKeysReport": true}
	// A test binary that builds a template cannot also drop a role: the
	// template's grants keep the role in pg_shdepend, so the drop fails.
	roleDrop = regexp.MustCompile(`(?i)\bDROP\s+ROLE\b`)
)

// slowPathUse is one reference to testdb.Start or to a schema apply entry point.
type slowPathUse struct {
	position string
	call     string
}

type moduleScan struct {
	// slowPath maps a file (module-relative, slash separated) to its uses.
	slowPath map[string][]slowPathUse
	// startWithSchema and roleDrops map a package directory to the files in
	// it that call StartWithSchema or drop a role.
	startWithSchema map[string][]string
	roleDrops       map[string][]string
}

// TestStartWithSchemaPackagesApplyNoSchemaOffTheList fails for any file in the
// module that takes the slow path and is not on staysOnStart, and for a list
// entry that has gone stale.
func TestStartWithSchemaPackagesApplyNoSchemaOffTheList(t *testing.T) {
	root := moduleRoot(t)
	scan := scanModule(t, root)

	// The walk must see non-test files and resolve import aliases, or every
	// check below passes on nothing. fingerprint.go applies through its
	// appschema alias from a non-test file.
	if len(scan.slowPath["internal/schema/fingerprinttest/fingerprint.go"]) == 0 {
		t.Fatal("the module walk did not find the schema apply in internal/schema/fingerprinttest/fingerprint.go; it is blind")
	}

	inScope := map[string]bool{}
	for _, dir := range startWithSchemaPackages {
		inScope[dir] = true
		if len(scan.startWithSchema[dir]) == 0 {
			t.Errorf("%s is listed as moved to StartWithSchema but no file in it calls testdb.StartWithSchema", dir)
		}
	}

	files := make([]string, 0, len(scan.slowPath))
	for file := range scan.slowPath {
		files = append(files, file)
	}
	sort.Strings(files)
	for _, file := range files {
		if _, listed := staysOnStart[file]; listed {
			continue
		}
		for _, use := range scan.slowPath[file] {
			t.Errorf("%s uses %s; use testdb.StartWithSchema, or add the file to staysOnStart with the reason", use.position, use.call)
		}
	}

	for file, reason := range staysOnStart {
		if strings.TrimSpace(reason) == "" {
			t.Errorf("staysOnStart entry %s gives no reason", file)
		}
		if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(file))); err != nil {
			t.Errorf("staysOnStart entry %s no longer exists: %v", file, err)
			continue
		}
		if len(scan.slowPath[file]) == 0 {
			t.Errorf("staysOnStart entry %s no longer calls testdb.Start or applies a schema; remove it from the list", file)
		}
	}

	for dir, users := range scan.startWithSchema {
		if droppers := scan.roleDrops[dir]; len(droppers) > 0 {
			t.Errorf("package %s calls StartWithSchema (%s) and drops a role (%s); its templates hold role grants, so that drop fails. Keep the package on Start",
				dir, strings.Join(users, ", "), strings.Join(droppers, ", "))
		}
	}
}

func moduleRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("no go.mod above the test's working directory")
		}
		dir = parent
	}
}

// scanModule parses every Go file in the module, test and non-test alike, the
// way the go tool sees them: it skips testdata, vendor, node_modules and
// directories starting with a dot or an underscore.
func scanModule(t *testing.T, root string) moduleScan {
	t.Helper()
	scan := moduleScan{slowPath: map[string][]slowPathUse{}, startWithSchema: map[string][]string{}, roleDrops: map[string][]string{}}
	module, err := os.OpenRoot(root)
	if err != nil {
		t.Fatalf("open module root: %v", err)
	}
	defer func() {
		if err := module.Close(); err != nil {
			t.Errorf("close module root: %v", err)
		}
	}()
	fset := token.NewFileSet()
	err = filepath.WalkDir(root, func(full string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := entry.Name()
		if entry.IsDir() {
			if full != root && (name == "testdata" || name == "vendor" || name == "node_modules" || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_")) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(name, ".go") {
			return nil
		}
		rel, err := filepath.Rel(root, full)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		dir := path.Dir(rel)
		source, err := module.ReadFile(filepath.FromSlash(rel))
		if err != nil {
			return err
		}
		// The harness and the schema package define these entry points; they
		// are not callers.
		if dir == "internal/testdb" || dir == "internal/schema" {
			return nil
		}
		imports, err := parser.ParseFile(fset, rel, source, parser.ImportsOnly)
		if err != nil {
			return fmt.Errorf("parse imports of %s: %w", rel, err)
		}
		schemaName, testdbName := importNames(imports)
		if schemaName == "" && testdbName == "" {
			return nil
		}
		file, err := parser.ParseFile(fset, rel, source, parser.SkipObjectResolution)
		if err != nil {
			return fmt.Errorf("parse %s: %w", rel, err)
		}
		callsStartWithSchema := false
		ast.Inspect(file, func(node ast.Node) bool {
			qualifier, selected, ok := reference(node)
			if !ok {
				return true
			}
			switch {
			case qualifier == schemaName && schemaApplyNames[selected]:
				scan.slowPath[rel] = append(scan.slowPath[rel], slowPathUse{position: fset.Position(node.Pos()).String(), call: "schema." + selected})
			case qualifier == testdbName && selected == "Start":
				scan.slowPath[rel] = append(scan.slowPath[rel], slowPathUse{position: fset.Position(node.Pos()).String(), call: "testdb.Start"})
			case qualifier == testdbName && selected == "StartWithSchema":
				callsStartWithSchema = true
			}
			return true
		})
		if callsStartWithSchema {
			scan.startWithSchema[dir] = append(scan.startWithSchema[dir], rel)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk module: %v", err)
	}
	// Only a package that builds templates can be hurt by a role drop.
	for dir := range scan.startWithSchema {
		entries, err := fs.ReadDir(module.FS(), dir)
		if err != nil {
			t.Fatalf("read package %s: %v", dir, err)
		}
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") {
				continue
			}
			source, err := module.ReadFile(filepath.Join(filepath.FromSlash(dir), entry.Name()))
			if err != nil {
				t.Fatalf("read %s: %v", entry.Name(), err)
			}
			if roleDrop.Match(source) {
				scan.roleDrops[dir] = append(scan.roleDrops[dir], path.Join(dir, entry.Name()))
			}
		}
	}
	return scan
}

// importNames returns the names a file gives the schema and testdb packages:
// the alias, the package name, "." for a dot import, or "" when not imported.
func importNames(file *ast.File) (schemaName, testdbName string) {
	for _, spec := range file.Imports {
		importPath, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			continue
		}
		name := path.Base(importPath)
		if spec.Name != nil {
			name = spec.Name.Name
		}
		switch importPath {
		case modulePath + "/internal/schema":
			schemaName = name
		case modulePath + "/internal/testdb":
			testdbName = name
		}
	}
	return schemaName, testdbName
}

// reference reports a qualified identifier (pkg.Name), or a bare identifier
// under the "." qualifier for dot imports. Method values and calls alike count.
func reference(node ast.Node) (qualifier, selected string, ok bool) {
	switch typed := node.(type) {
	case *ast.SelectorExpr:
		if ident, isIdent := typed.X.(*ast.Ident); isIdent {
			return ident.Name, typed.Sel.Name, true
		}
	case *ast.Ident:
		return ".", typed.Name, true
	}
	return "", "", false
}
