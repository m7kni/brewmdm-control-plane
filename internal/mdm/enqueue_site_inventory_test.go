package mdm_test

import (
	"io/fs"
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

// enqueueGuard names, for each production file that inserts into the
// enrolment command queue, how it refuses a command a User Enrollment
// (personally owned) target cannot receive. The marker must stay in the file.
// A new queue writer fails this test until it is reviewed and listed.
var enqueueGuard = map[string]struct{ marker, mechanism string }{
	// Declarations of the sqlc query; they hold no policy, their callers are the writers below.
	"db/queries/mdm/commands.sql":                      {"EnqueueMDMCommandForEnrolment", "query declaration"},
	"internal/dbquery/queries_generated.go":            {"EnqueueMDMCommandForEnrolment", "telemetry-only exact query declaration copy; registry never executes SQL"},
	"internal/store/mdmdb/commands.sql.go":             {"EnqueueMDMCommandForEnrolment", "generated query declaration"},
	"internal/store/mdmdb/querier.go":                  {"EnqueueMDMCommandForEnrolment", "generated interface declaration"},
	"internal/mdm/activationlock/custody.go":           {"Eligible(", "User Enrollment excluded by Eligible, then schema.Validate"},
	"internal/mdm/activationlock/service.go":           {"policyEligible(", "target.Enrollment user excluded, then schema.ValidateKey"},
	"internal/mdm/agentrollout/sweep.go":               {"e.enrolment_type='device'", "eligibleSQL, clearableFrom and trustDueSQL share activeEnrolmentSQL, which admits Device Enrollment on its device channel only and needs the issued right to install profiles to start; both are read again under the Mac's locks before a command is queued"},
	"internal/mdm/appconfig/delivery.go":               {"eligibleTarget(ctx, tx, enrolment)", "eligibleTarget admits Device Enrollment on the device channel only and checks issued Settings and App Management rights before reconciliation and at delivery"},
	"internal/mdm/appconfig/server.go":                 {"serverTarget(ctx, tx, enrolment)", "the management app's server keys go only to an iPhone or iPad on its device channel. Apple's tables permit the ApplicationConfiguration setting on User Enrollment: serverTarget checks each key against the persisted target, and the issued Settings and App Management rights of a Device Enrollment, before queueing and again at delivery"},
	"internal/mdm/appinstall/catalogue_definitions.go": {"e.enrolment_type='device'", "Apple permits InstallEnterpriseApplication on a Mac's User Enrollment, so both producers refuse anything but a Device Enrollment on its device channel"},
	"internal/mdm/appinstall/service.go":               {"RequiredAccessRight(", "schema.RequiredAccessRight validates the command against the target first"},
	"internal/mdm/command/managed_app_removal.go":      {"e.enrolment_type='device'", "device enrolment and persisted app installation right, or an iPhone or iPad User Enrolment whose rights Apple fixes, with Apple's schema for both commands, at admission and wire handoff; an install it queues for the Apps and Books producer was planned for the target first, and on User Enrollment userLicenceHolder runs schema.Validate"},
	"internal/mdm/command/postgres.go":                 {"userenrollment.RefuseCommand(", "generic Enqueue refuses through userenrollment.RefuseCommand; the verification query uses RequiredAccessRight"},
	"internal/mdm/command/declarative_sync.go":         {"mdmschema.Validate(", "Validates DeclarativeManagement and its Data key against the current enrolment before queuing a system sync"},
	"internal/mdm/command/device_name.go":              {"devicename.Intended(", "the ADE rule shares DeviceName eligibility, which excludes User Enrollment and checks each key and the issued Settings right"},
	"internal/mdm/command/default_time_zone.go":        {"timezone.Eligible(", "the ADE default shares the time zone command's eligibility, which admits a supervised Device Enrollment on its device channel and checks each key and the issued Settings right"},
	"internal/mdm/command/sealed.go":                   {"userenrollment.RefuseCommand(", "sealed writer refuses through userenrollment.RefuseCommand"},
	"internal/mdm/checkin/device_configured.go":        {"userenrollment.RefuseCommand(", "DeviceConfigured only for an ADE device-channel enrolment (enrolment_type='device', user_channel_id NULL), then userenrollment.RefuseCommand"},
	"internal/mdm/declarative/operator.go":             {"mdmschema.Validate(", "DeclarativeManagement validated against the target"},
	"internal/mdm/destructive/service.go":              {"iosdestructive.ReadPreflight(", "destructive contract refuses User Enrollment (iosdestructive.CodeUserEnrollment)"},
	"internal/mdm/enrol/identity_renewal.go":           {"e.enrolment_type='device' AND e.user_channel_id IS NULL", "only Device Enrollment is admitted on its device channel, rechecked under the channel lock before enqueue and again at delivery"},
	"internal/mdm/filevault/rotation/rotation.go":      {"userenrollment.RefuseCommand(", "RotateFileVaultKey refused through userenrollment.RefuseCommand, then schema.RequiredAccessRight and ValidateKey"},
	"internal/mdm/filevault/schedule.go":               {"AllowQuerySecurity", "SecurityInfo only; Apple's tables permit it on User Enrollment (asserted below)"},
	"internal/mdm/inventory/enrolment.go":              {"target.Enrollment", "incomplete bootstrap excludes User Enrollment; complete targets require generated command and key legality"},
	"internal/mdm/inventory/service.go":                {"RequiredAccessRight(", "schema.RequiredAccessRight validates the command against the target first"},
	"internal/mdm/inventory/applications_schedule.go":  {"target.Enrollment", "only device or supervised enrolments are scheduled, then schema.RequiredAccessRight"},
	"internal/mdm/inventory/certificates_schedule.go":  {"RequiredAccessRight(", "CertificateList only, after schema.RequiredAccessRight for the persisted target; Apple's tables permit it on User Enrollment (asserted below)"},
	"internal/mdm/localadmin/provision.go":             {"userenrollment.RefuseCommand(", "AccountConfiguration and SetAutoAdminPassword placeholders refused through userenrollment.RefuseCommand; creation needs an active ADE bridge and rotation a creation"},
	"internal/mdm/lostmode/service.go":                 {"Eligible(", "User Enrollment excluded by Eligible, then schema.Validate"},
	"internal/mdm/profiles/intent_postgres.go":         {"userenrollment.RefuseCommand(", "every profile command is refused through userenrollment.RefuseCommand"},
	"internal/mdm/profiles/postgres.go":                {"schema.Validate(", "RemoveProfile only; InstallProfile and DeclarativeManagement validated against the target"},
	"internal/mdm/profiles/withdraw_tx.go":             {"userenrollment.CommandRefusal(", "RemoveProfile and ProfileList for a bulk withdrawal: schema.RequiredAccessRight and profileCommandTarget first, then userenrollment.CommandRefusal for each User Enrollment, before any row is queued"},
	"internal/mdm/recoverylock/service.go":             {"recoveryLockSupport(", "the lock read model refuses User Enrollment (LockReasonUserEnrolment), then schema.RequiredAccessRight"},
	"internal/mdm/remoteops/service.go":                {"target.Enrollment", "only device or supervised enrolments are admitted"},
	"internal/mdm/settings/service.go":                 {"target.Enrollment", "only device or supervised enrolments are admitted"},
	"internal/mdm/servicecert/service.go":              {"e.enrolment_type='device'", "only device enrolments are admitted, on their device channel or a Mac's user channel (User Enrollment excluded), then schema.RequiredAccessRight for InstallProfile; the profile is rendered for the persisted target through schema.ValidateRawProfileKeys at an Owner Deliver and again at fetch"},
}

// allowedOnUserEnrollment lists commands a route sends without a per-route
// refusal because Apple's generated tables permit them on User Enrollment.
var allowedOnUserEnrollment = map[string][]string{"internal/mdm/filevault/schedule.go": {"SecurityInfo"}, "internal/mdm/inventory/certificates_schedule.go": {"CertificateList"}}

// queueWrite matches a statement that writes the enrolment queue however it is
// cased or wrapped, and the sqlc method that does.
var queueWrite = regexp.MustCompile(`(?i)insert\s+into\s+mdm_enrolment_queue|enqueuemdmcommandforenrolment`)

func writesEnrolmentQueue(body string) bool {
	// Both the table and the generated method contain this word. Keep the
	// original text for the case-insensitive expression and guard inventory.
	return strings.Contains(strings.ToLower(body), "enrolment") && queueWrite.MatchString(body)
}

func TestEveryCommandQueueWriterHasAUserEnrollmentRefusal(t *testing.T) {
	t.Parallel()
	repository := os.DirFS("../..")
	found := map[string]string{}
	err := fs.WalkDir(repository, ".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := entry.Name()
		if entry.IsDir() {
			switch path {
			case ".git", "node_modules", "web", "backlog", "codex", "docs", "worktrees", "db/schema", "db/migrations":
				return fs.SkipDir
			}
			return nil
		}
		if (!strings.HasSuffix(name, ".go") && !strings.HasSuffix(name, ".sql")) || strings.HasSuffix(name, "_test.go") {
			return nil
		}
		body, err := fs.ReadFile(repository, path)
		if err != nil {
			return err
		}
		if writesEnrolmentQueue(string(body)) {
			found[path] = string(body)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	var unlisted, stale []string
	for file, body := range found {
		guard, listed := enqueueGuard[file]
		if !listed {
			unlisted = append(unlisted, file)
		} else if !strings.Contains(body, guard.marker) {
			stale = append(stale, file+" lost "+guard.marker)
		}
	}
	for file := range enqueueGuard {
		if _, present := found[file]; !present {
			stale = append(stale, file+" no longer writes the queue")
		}
	}
	sort.Strings(unlisted)
	sort.Strings(stale)
	if len(unlisted) > 0 || len(stale) > 0 {
		t.Fatalf("command queue writers changed; review each for User Enrollment and update enqueueGuard.\nunlisted: %v\nstale: %v", unlisted, stale)
	}
	for file, commands := range allowedOnUserEnrollment {
		for _, platform := range []string{"iOS", "macOS"} {
			target := schema.Target{OS: platform, OSVersion: "27.0", Channel: "device", Enrollment: "user", Scope: "system", SupervisionKnown: true}
			for _, command := range commands {
				if err := schema.Validate(schema.FamilyCommand, command, target); err != nil {
					t.Errorf("%s sends %s unguarded, but Apple's tables do not permit it on %s User Enrollment: %v", file, command, platform, err)
				}
			}
		}
	}
}

// Wrapped, lower-cased or oddly spaced statements are still queue writes.
func TestQueueWriteMatcherIsCaseAndWhitespaceInsensitive(t *testing.T) {
	for _, text := range []string{"INSERT INTO mdm_enrolment_queue(", "insert into mdm_enrolment_queue", "Insert\n\tInto   MDM_ENROLMENT_QUEUE (id)", "queries.EnqueueMDMCommandForEnrolment(", "enqueueMDMcommandForEnrolment"} {
		if !writesEnrolmentQueue(text) {
			t.Errorf("%q was not recognised as a queue write", text)
		}
	}
	if writesEnrolmentQueue("SELECT 1 FROM mdm_enrolment_queue") {
		t.Error("a read was recognised as a queue write")
	}
}
