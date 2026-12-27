package mdm_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// A new writer must carry a requester. Review each exception at its
// caller, including the specific duty being fulfilled. Count duplicates
// so that adding a second call in a reviewed function fails too.
func TestDeliveryWritersDeclareAuthority(t *testing.T) {
	t.Parallel()
	repo := os.DirFS("../..")
	var found []string
	for _, root := range []string{"internal", "cmd", "db/queries", "db/schema"} {
		err := fs.WalkDir(repo, root, func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			// Inspect the canonical queries instead of sqlc and registry copies.
			if path == "internal/dbquery/queries_generated.go" || strings.HasPrefix(path, "internal/store/") && (strings.HasSuffix(path, ".sql.go") || strings.HasSuffix(path, "/querier.go")) {
				return nil
			}
			if entry.IsDir() || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			ext := filepath.Ext(path)
			if ext != ".sql" && ext != ".go" {
				return nil
			}
			body, err := fs.ReadFile(repo, path)
			if err != nil {
				return err
			}
			record := func(fn, operation string) { found = append(found, path+" "+fn+" "+operation) }
			insert := func(fn, sql string) {
				for _, match := range deliveryInsert.FindAllStringSubmatch(sql, -1) {
					record(fn, "insert "+strings.ToLower(match[1]))
					if strings.EqualFold(match[1], "mdm_commands") && ext == ".go" && path != "internal/mdm/commandorigin/origin.go" {
						for _, column := range []string{"requested_by_user_id", "request_authority", "agent_use_id"} {
							if !strings.Contains(strings.ToLower(sql), column) {
								t.Errorf("%s %s: missing %s", path, fn, column)
							}
						}
					}
				}
			}
			if ext == ".sql" {
				insert("query", string(body))
				return nil
			}
			originSource := filepath.Dir(path) == "internal/mdm/commandorigin"
			if !originSource && !deliveryInsert.Match(body) && !authorityHelper.Match(body) {
				return nil
			}
			file, err := parser.ParseFile(token.NewFileSet(), path, body, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			originPackage := ""
			for _, imp := range file.Imports {
				if !strings.HasSuffix(imp.Path.Value, "/commandorigin\"") {
					continue
				}
				originPackage = "commandorigin"
				if imp.Name != nil {
					originPackage = imp.Name.Name
				}
				if originPackage == "." {
					t.Errorf("%s: use qualified delivery origins", path)
				}
			}
			for _, decl := range file.Decls {
				called := map[*ast.SelectorExpr]bool{}
				fn := "global"
				if f, ok := decl.(*ast.FuncDecl); ok {
					fn = f.Name.Name
					// Review every function in the small origin package, including
					// constructors that never call Automatic by name.
					if originSource {
						record(fn, "origin function")
					}
				}
				ast.Inspect(decl, func(n ast.Node) bool {
					switch node := n.(type) {
					case *ast.BasicLit:
						if node.Kind == token.STRING {
							sql, _ := strconv.Unquote(node.Value)
							insert(fn, sql)
						}
					case *ast.SelectorExpr:
						pkg, qualified := node.X.(*ast.Ident)
						if qualified && pkg.Name == originPackage && node.Sel.Name == "Automatic" && !called[node] {
							t.Errorf("%s %s: call %s directly", path, fn, node.Sel.Name)
						}
					case *ast.CallExpr:
						name, ok := node.Fun.(*ast.SelectorExpr)
						if !ok || !authorityHelper.MatchString(name.Sel.Name) {
							return true
						}
						called[name] = true
						if name.Sel.Name == "Automatic" {
							if len(node.Args) != 1 {
								t.Errorf("%s %s: expected a named owner", path, fn)
								return true
							}
							reason, ok := node.Args[0].(*ast.BasicLit)
							if !ok || reason.Kind != token.STRING {
								t.Errorf("%s %s: name the system duty at the enqueue site", path, fn)
								return true
							}
							text, _ := strconv.Unquote(reason.Value)
							record(fn, text)
						} else {
							record(fn, name.Sel.Name)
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
	reviewed := map[string]int{}
	for _, site := range strings.Split(strings.TrimSpace(deliveryWriters), "\n") {
		reviewed[site]++
	}
	for _, site := range found {
		reviewed[site]--
	}
	for site, delta := range reviewed {
		if delta < 0 {
			t.Errorf("unreviewed delivery writer or automatic origin: %s", site)
		}
		if delta > 0 {
			t.Errorf("stale delivery authority entry: %s", site)
		}
	}
}

var deliveryInsert = regexp.MustCompile(`(?i)\binsert\s+into\s+(?:public\.)?"?(mdm_commands|mdm_enrolment_queue|operations|operation_targets|tap_operations|tap_operation_targets|command_invocations|command_targets|managed_script_run_requests)\b`)
var authorityHelper = regexp.MustCompile(`\b(Automatic|PrepareScheduledReadOnlyCommandInTx|CreateScheduledReadOnlyCommandInTx|CreateDeviceSelfService|QueueManagedAppRemoval|InsertOperation|EnqueueMDMCommand|EnqueueMDMCommandForEnrolment|QueueManagedAppExits|CreateAssignedCatalogueTx|QueueForCatalogue|QueueManagedAppInstall|CreateSelfServiceTx|RequestInstalledApplicationsTx|QueueManifestSync|PrepareMaterializationInTx|MaterializeAuthorizedInTx)\b`)

// A profile saved for one enrolment is a standing assignment. Its
// author and any retrier belong in the audit trail. queueWithdrawalCommands
// applies that decision in bulk. RemoveAndEnqueue also handles an Owner's
// one-off removal of an unassigned profile, which remains personal.
const deliveryWriters = `
db/queries/mdm/commands.sql query insert mdm_commands
db/queries/mdm/commands.sql query insert mdm_enrolment_queue
db/queries/schedules/schedules.sql query insert operations
internal/campaign/scheduled.go PrepareScheduledInTx PrepareMaterializationInTx
internal/campaign/store.go materializeStage MaterializeAuthorizedInTx
internal/catalogue/command_adapter.go CreateDeviceSelfInstall CreateDeviceSelfService
internal/command/command_lifecycle.go CreateScheduledReadOnlyCommandInTx PrepareScheduledReadOnlyCommandInTx
internal/command/command_lifecycle.go createCommand insert command_invocations
internal/command/command_lifecycle.go createCommand insert command_targets
internal/command/command_lifecycle.go persistScheduledReadOnlyCommand insert command_invocations
internal/command/command_lifecycle.go persistScheduledReadOnlyCommand insert command_targets
internal/command/device_self_service.go CreateDeviceSelfService insert operation_targets
internal/command/device_self_service.go CreateDeviceSelfService insert operations
internal/command/store.go CreateRevalidated MaterializeAuthorizedInTx
internal/command/store.go MaterializeAuthorizedInTx PrepareMaterializationInTx
internal/command/store.go insertCreationTargets insert operation_targets
internal/command/store.go persistPreparedMaterialization InsertOperation
internal/managedscript/catalogue.go QueueForCatalogue insert managed_script_run_requests
internal/managedscript/ingest.go queueRetry insert managed_script_run_requests
internal/managedscript/service.go queueRun insert managed_script_run_requests
internal/managedscript/service.go queueRun insert managed_script_run_requests
internal/posture/remediation_script.go insertRemediationAttempt insert managed_script_run_requests
internal/mdm/activationlock/custody.go requestFetch bypass escrow
internal/mdm/activationlock/custody.go requestFetch insert mdm_enrolment_queue
internal/mdm/activationlock/service.go SetPolicy insert mdm_commands
internal/mdm/activationlock/service.go SetPolicy insert mdm_enrolment_queue
internal/mdm/agentrollout/sweep.go queueCommand agent rollout
internal/mdm/agentrollout/sweep.go queueCommand insert mdm_enrolment_queue
internal/mdm/appconfig/delivery.go reconcileBundle assigned app configuration
internal/mdm/appconfig/delivery.go reconcileBundle insert mdm_enrolment_queue
internal/mdm/appconfig/server.go ReconcileServerTx insert mdm_enrolment_queue
internal/mdm/appconfig/server.go ReconcileServerTx server app configuration
internal/mdm/appinstall/catalogue_definitions.go queuePatcherPackage catalogue patch policy
internal/mdm/appinstall/catalogue_definitions.go queuePatcherPackage insert mdm_enrolment_queue
internal/mdm/appinstall/catalogue_scheduler.go CreateRequestedTx self-service offer or legacy request
internal/mdm/appinstall/catalogue_scheduler.go CreateTx catalogue assignment
internal/mdm/appinstall/service.go createTx device self-service
internal/mdm/appinstall/service.go createTx insert mdm_enrolment_queue
internal/mdm/appinstall/service.go createTx published app assignment
internal/mdm/appsbooks/group_assignment_removal.go queueAutomaticAppRemovals QueueManagedAppExits
internal/mdm/appsbooks/group_assignment_removal.go queueScheduledAppRemoval QueueManagedAppRemoval
internal/mdm/appsbooks/group_exit_review.go QueueStaticGroupExits QueueManagedAppExits
internal/mdm/appsbooks/install_producer.go queueInstall QueueManagedAppInstall
internal/mdm/appsbooks/removal.go queueAuditedAppRemoval QueueManagedAppRemoval
internal/mdm/checkin/device_configured.go enqueueDeviceConfiguredTx EnqueueMDMCommandForEnrolment
internal/mdm/checkin/device_configured.go enqueueDeviceConfiguredTx setup release
internal/mdm/command/declarative_sync.go queueManifestSync EnqueueMDMCommand
internal/mdm/command/declarative_sync.go queueManifestSync EnqueueMDMCommandForEnrolment
internal/mdm/command/default_time_zone.go enqueueDefaultTimeZone default time zone
internal/mdm/command/default_time_zone.go enqueueDefaultTimeZone insert mdm_enrolment_queue
internal/mdm/command/device_name.go enqueueDeviceName device naming policy
internal/mdm/command/device_name.go enqueueDeviceName insert mdm_enrolment_queue
internal/mdm/command/managed_app_install.go QueueManagedAppInstall managed app assignment
internal/mdm/command/managed_app_removal.go QueueManagedAppRemoval assignment exit
internal/mdm/command/managed_app_removal.go enqueueAppRemovalCommand EnqueueMDMCommandForEnrolment
internal/mdm/command/managed_app_removal.go queueAppRemovalSet insert mdm_commands
internal/mdm/command/managed_app_removal.go queueAppRemovalSet insert mdm_enrolment_queue
internal/mdm/command/managed_app_removal.go settleAppRemovalCheck automatic or legacy management check
internal/mdm/command/postgres.go Enqueue EnqueueMDMCommandForEnrolment
internal/mdm/command/postgres.go enqueueEnterpriseVerification insert mdm_enrolment_queue
internal/mdm/command/postgres.go enqueueEnterpriseVerification inventory after install
internal/mdm/command/sealed.go Write EnqueueMDMCommandForEnrolment
internal/mdm/commandorigin/origin.go Automatic origin function
internal/mdm/commandorigin/origin.go Insert insert mdm_commands
internal/mdm/commandorigin/origin.go Insert insert mdm_commands
internal/mdm/commandorigin/origin.go Insert origin function
internal/mdm/commandorigin/origin.go Personal origin function
internal/mdm/declarative/operator.go Enable EnqueueMDMCommandForEnrolment
internal/mdm/declarative/operator.go Enable insert mdm_commands
internal/mdm/declarative/operator.go queueManifestSync QueueManifestSync
internal/mdm/declarative/operator.go runSync EnqueueMDMCommandForEnrolment
internal/mdm/declarative/operator.go runSync insert mdm_commands
internal/mdm/destructive/service.go enqueue insert mdm_commands
internal/mdm/destructive/service.go enqueue insert mdm_enrolment_queue
internal/mdm/enrol/identity_renewal.go queueIdentityRenewal identity renewal
internal/mdm/enrol/identity_renewal.go queueIdentityRenewal insert mdm_enrolment_queue
internal/mdm/filevault/rotation/rotation.go origin rotate after reveal
internal/mdm/filevault/rotation/rotation.go origin scheduled key rotation
internal/mdm/filevault/rotation/rotation.go request insert mdm_enrolment_queue
internal/mdm/filevault/schedule.go EnqueueSecurityInfo escrow observation
internal/mdm/filevault/schedule.go EnqueueSecurityInfo insert mdm_enrolment_queue
internal/mdm/inventory/applications_schedule.go enqueueScheduledInventory insert mdm_enrolment_queue
internal/mdm/inventory/applications_schedule.go enqueueScheduledInventory scheduled inventory
internal/mdm/inventory/certificates_schedule.go EnqueueScheduledCertificateList insert mdm_enrolment_queue
internal/mdm/inventory/certificates_schedule.go EnqueueScheduledCertificateList scheduled certificates
internal/mdm/inventory/enrolment.go insertDeviceInformation enrolment inventory
internal/mdm/inventory/enrolment.go insertDeviceInformation insert mdm_enrolment_queue
internal/mdm/inventory/information_schedule.go enqueue scheduled inventory
internal/mdm/inventory/service.go RequestInstalledApplicationsTx catalogue inventory
internal/mdm/inventory/service.go RequestUserListAfterUserCommandTx shared device roster
internal/mdm/inventory/service.go insertQuery insert mdm_enrolment_queue
internal/mdm/localadmin/provision.go enqueuePlaceholder insert mdm_enrolment_queue
internal/mdm/localadmin/provision.go queueAccountConfiguration account provisioning
internal/mdm/localadmin/service.go queueRotation scheduled password rotation
internal/mdm/lostmode/service.go Enqueue insert mdm_commands
internal/mdm/lostmode/service.go Enqueue insert mdm_enrolment_queue
internal/mdm/pkgcatalogue/reconcile.go reconcileOne CreateAssignedCatalogueTx
internal/mdm/pkgcatalogue/scheduler.go requestInventoryAfter RequestInstalledApplicationsTx
internal/mdm/pkgcatalogue/selfservice.go askInventory RequestInstalledApplicationsTx
internal/mdm/pkgcatalogue/selfservice.go fulfil CreateSelfServiceTx
internal/mdm/pkgcatalogue/steps.go insertScriptStep QueueForCatalogue
internal/mdm/profiles/effect_observation.go enqueueEffectObservation profile observation
internal/mdm/profiles/intent_postgres.go enqueueProfileCommand EnqueueMDMCommandForEnrolment
internal/mdm/profiles/intent_postgres.go persistValidatedIntentTx standing profile assignment
internal/mdm/profiles/layer_units.go applyPresentLayerUnitTx standing profile assignment
internal/mdm/profiles/layer_withdrawal.go withdrawLayerUnitTx standing profile assignment
internal/mdm/profiles/postgres.go RemoveAndEnqueue EnqueueMDMCommandForEnrolment
internal/mdm/profiles/postgres.go RemoveAndEnqueue insert mdm_commands
internal/mdm/profiles/removal_intent.go removeAssignmentTx standing profile assignment
internal/mdm/profiles/result_observer.go advanceWithdrawalProbe standing profile assignment
internal/mdm/profiles/result_observer.go advanceWithdrawalSync profile observation
internal/mdm/profiles/result_observer.go withdrawDeclarationTx standing profile assignment
internal/mdm/profiles/retry.go retryObservationActionsTx standing profile assignment
internal/mdm/profiles/schedule.go scheduleAssignmentTx standing profile assignment
internal/mdm/profiles/withdraw_tx.go queueWithdrawalCommands insert mdm_commands
internal/mdm/profiles/withdraw_tx.go queueWithdrawalCommands insert mdm_enrolment_queue
internal/mdm/profiles/withdrawal_refresh.go refreshWithdrawalSyncTx standing profile assignment
internal/mdm/recoverylock/delivery.go queueVerification verify reported recovery lock
internal/mdm/recoverylock/service.go enqueuePlaceholder insert mdm_enrolment_queue
internal/mdm/remoteops/service.go Enqueue insert mdm_commands
internal/mdm/remoteops/service.go Enqueue insert mdm_enrolment_queue
internal/mdm/servicecert/delivery.go Reconcile certificate renewal
internal/mdm/servicecert/group_assignment.go reconcileGroupAssignments certificate assignment
internal/mdm/servicecert/service.go queue insert mdm_enrolment_queue
internal/mdm/settings/service.go Enqueue insert mdm_commands
internal/mdm/settings/service.go Enqueue insert mdm_enrolment_queue
internal/remediation/scheduler.go MaterializeAutomaticUpgrade MaterializeAuthorizedInTx
internal/schedule/service.go prepareWork PrepareMaterializationInTx
internal/tap/store.go create insert tap_operations
internal/tap/store.go insertTargets insert tap_operation_targets
internal/vettedcommand/service.go PrepareScheduleInTx PrepareScheduledReadOnlyCommandInTx
`
