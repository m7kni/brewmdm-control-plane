package appsbooks

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

var errRollbackRemoval = errors.New("roll back the removal probe")

// Removal is refused only by intent that can manage the app being removed. An
// Apps and Books assignment, declaration or licence change whose asset Apple's
// content metadata names as another app no longer blocks; one whose asset has
// no verified bundle identifier still does, because a conflict cannot be ruled
// out. An app the assignment installs names the assignment's route out.
func TestManagedAppRemovalIsBlockedOnlyByIntentForTheSameApp(t *testing.T) {
	t.Parallel()
	f := newCatalogueStoreFixture(t)
	pool := f.h.ApplicationPool()
	const removed, other, serial = "app.example.removed", "app.example.other", "fixture-removal-serial"
	const otherAdam, unknownAdam, removedAdam, pricing = "111111", "222222", "333333", "STDQ"
	device := f.seedInstallDevice(t, serial)
	group := f.seedGroup(t, "removal-blocker-group")
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := f.h.MigrationPool().Exec(f.ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2)`, group, device)
	for adam, bundle := range map[string]string{otherAdam: other, removedAdam: removed} {
		if err := recordBundle(f.ctx, pool, ContentMetadata{AdamID: adam, BundleID: bundle}); err != nil {
			t.Fatal(err)
		}
	}
	probe := func() *command.ManagedAppRemovalBlocker {
		t.Helper()
		var blocker *command.ManagedAppRemovalBlocker
		err := pgx.BeginFunc(f.ctx, pool, func(tx pgx.Tx) error {
			scope, err := mdm.LockTargetMutationScope(f.ctx, tx, mdm.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{device}})
			if err != nil {
				return err
			}
			now, err := store.DatabaseNow(f.ctx, tx)
			if err != nil {
				return err
			}
			if _, err := command.QueueManagedAppRemoval(f.ctx, tx, scope, uuid.MustParse(f.session.UserID), uuid.New(), device, removed, now); err != nil {
				return err
			}
			return errRollbackRemoval
		})
		switch {
		case errors.As(err, &blocker):
			return blocker
		case errors.Is(err, errRollbackRemoval):
			return nil
		default:
			t.Fatal(err)
			return nil
		}
	}
	assign := func(adam string) uuid.UUID {
		t.Helper()
		id := uuid.New()
		exec(`INSERT INTO mdm_apps_books_group_assignments(id,unit_id,adam_id,pricing_param,group_id,assigned_by_user_id,assigned_at) VALUES($1,$2,$3,$4,$5,$6,clock_timestamp())`, id, f.uid, adam, pricing, group, f.session.UserID)
		return id
	}
	withdraw := func(id uuid.UUID) {
		t.Helper()
		exec(`UPDATE mdm_apps_books_group_assignments SET removed_at=clock_timestamp() WHERE id=$1`, id)
	}
	declare := func(identifier, payload string) (uuid.UUID, uuid.UUID) {
		t.Helper()
		declaration, revision, assignment := uuid.New(), uuid.New(), uuid.New()
		exec(`INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier) VALUES($1,'configuration','com.apple.configuration.app.managed',$2)`, declaration, identifier)
		exec(`INSERT INTO mdm_declaration_revisions(id,declaration_id,payload) VALUES($1,$2,$3::jsonb)`, revision, declaration, payload)
		exec(`UPDATE mdm_declarations SET current_revision_id=$2 WHERE id=$1`, declaration, revision)
		exec(`INSERT INTO mdm_declaration_assignments(id,declaration_id,enrolment_id) VALUES($1,$2,$3)`, assignment, declaration, device)
		return declaration, assignment
	}
	if blocker := probe(); blocker != nil {
		t.Fatalf("a device with no intent for the app was refused: %v", blocker)
	}

	// Assignments: another verified app passes, an unverified asset blocks, and
	// an assignment of this app names its group.
	assignment := assign(otherAdam)
	if blocker := probe(); blocker != nil {
		t.Fatalf("an assignment of another verified app blocked removal: %v", blocker)
	}
	withdraw(assignment)
	assignment = assign(unknownAdam)
	if blocker := probe(); blocker == nil || blocker.Kind != "group-assignment" {
		t.Fatalf("an assignment whose asset is unverified did not block: %v", blocker)
	}
	withdraw(assignment)
	assignment = assign(removedAdam)
	if blocker := probe(); blocker == nil || blocker.Kind != "assigned-app" || !strings.Contains(blocker.Error(), group.String()) {
		t.Fatalf("an assignment of this app did not name its group: %v", blocker)
	}
	withdraw(assignment)

	// Direct intent must also block before an install row exists. It must not
	// block the removal of a different app with a verified bundle identifier.
	for _, adam := range []string{otherAdam, removedAdam} {
		id := uuid.New()
		exec(`INSERT INTO mdm_apps_books_enrolment_assignments(id,unit_id,adam_id,pricing_param,enrolment_id,assigned_by_user_id,assigned_at)
 VALUES($1,$2,$3,$4,$5,$6,clock_timestamp())`, id, f.uid, adam, pricing, device, f.session.UserID)
		blocker := probe()
		if adam == otherAdam && blocker != nil || adam == removedAdam && (blocker == nil || blocker.ID != id || blocker.Kind != "direct-assignment") {
			t.Fatalf("direct assignment %s returned wrong removal blocker: %v", adam, blocker)
		}
		exec(`UPDATE mdm_apps_books_enrolment_assignments SET removed_at=clock_timestamp() WHERE id=$1`, id)
	}

	// Declarations naming an app only by AppStoreID resolve through the verified
	// bundle identifier.
	_, declared := declare("com.example.other-store-app", `{"AppStoreID":"`+otherAdam+`","InstallBehavior":{"Install":"Required"}}`)
	if blocker := probe(); blocker != nil {
		t.Fatalf("a declaration of another verified app blocked removal: %v", blocker)
	}
	exec(`DELETE FROM mdm_declaration_assignments WHERE id=$1`, declared)
	_, declared = declare("com.example.unknown-store-app", `{"AppStoreID":"`+unknownAdam+`","InstallBehavior":{"Install":"Required"}}`)
	if blocker := probe(); blocker == nil || blocker.Kind != "required-declaration" {
		t.Fatalf("a declaration of an unverified app did not block: %v", blocker)
	}
	exec(`DELETE FROM mdm_declaration_assignments WHERE id=$1`, declared)

	// An Apps and Books install's own declaration names the assignment as the way
	// to remove the app.
	install := uuid.New()
	declaration, declared := declare("app.brewmdm.managed-app."+install.String(), `{"AppStoreID":"`+removedAdam+`","InstallBehavior":{"Install":"Required","License":{"Assignment":"Device"}}}`)
	exec(`INSERT INTO mdm_apps_books_installs(id,unit_id,adam_id,pricing_param,enrolment_id,serial_number,declaration_id,declared_at) VALUES($1,$2,$3,$4,$5,$6,$7,clock_timestamp())`, install, f.uid, removedAdam, pricing, device, serial, declaration)
	if blocker := probe(); blocker == nil || blocker.Kind != "apps-books-declaration" || !strings.Contains(blocker.Error(), "assignment") {
		t.Fatalf("an Apps and Books declaration did not name the assignment: %v", blocker)
	}
	exec(`DELETE FROM mdm_declaration_assignments WHERE id=$1`, declared)

	// Licence changes: another verified app's request or uncertain licence passes;
	// an unverified asset's request blocks.
	job := f.seedLedgerJob(t, "ASSOCIATE", "pending", time.Now().UTC(), otherAdam, pricing, map[string]string{serial: "pending"})
	f.seedLicence(t, job, otherAdam, pricing, serial, true, true, time.Now().UTC())
	if blocker := probe(); blocker != nil {
		t.Fatalf("another app's licence change blocked removal: %v", blocker)
	}
	f.seedLedgerJob(t, "DISASSOCIATE", "prepared", time.Now().UTC(), unknownAdam, pricing, map[string]string{serial: "pending"})
	if blocker := probe(); blocker == nil || blocker.Kind != "licence" {
		t.Fatalf("an unverified asset's licence change did not block: %v", blocker)
	}
}

// An app stays while any current group of the device still assigns it, whether
// the device is a member by its enrolment or by its Mac agent. A group it is
// about to leave does not count, and one it is about to join does.
func TestManagedAppRemovalFollowsEveryGroupOfTheDevice(t *testing.T) {
	f := newCatalogueStoreFixture(t)
	const app, adam = "app.example.shared", "444444"
	device := f.seedInstallDevice(t, "fixture-removal-groups")
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := f.h.MigrationPool().Exec(f.ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	if err := recordBundle(f.ctx, f.h.ApplicationPool(), ContentMetadata{AdamID: adam, BundleID: app}); err != nil {
		t.Fatal(err)
	}
	direct, agents, joins := f.seedGroup(t, "removal-direct"), f.seedGroup(t, "removal-agents"), f.seedGroup(t, "removal-joins")
	assignments := map[uuid.UUID]uuid.UUID{}
	for _, group := range []uuid.UUID{direct, agents, joins} {
		assignments[group] = uuid.New()
		exec(`INSERT INTO mdm_apps_books_group_assignments(id,unit_id,adam_id,pricing_param,group_id,assigned_by_user_id,assigned_at) VALUES($1,$2,$3,'STDQ',$4,$5,clock_timestamp())`, assignments[group], f.uid, adam, group, f.session.UserID)
	}
	exec(`INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2)`, direct, device)
	check := func(name string, want bool, left, joined []uuid.UUID) {
		t.Helper()
		if err := pgx.BeginFunc(f.ctx, f.h.ApplicationPool(), func(tx pgx.Tx) error {
			removed, err := command.PreviewManagedAppGroupExits(f.ctx, tx, []command.ManagedAppExit{{Enrolment: device, Bundle: app}},
				command.ManagedAppGroupChange{Left: map[uuid.UUID][]uuid.UUID{device: left}, Joined: map[uuid.UUID][]uuid.UUID{device: joined}})
			if err == nil && removed[0] != want {
				t.Errorf("%s: the app would be removed is %t, want %t", name, removed[0], want)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	check("a member that stays", false, nil, nil)
	check("a member that leaves", true, []uuid.UUID{direct}, nil)
	check("a member that leaves for another group", false, []uuid.UUID{direct}, []uuid.UUID{joins})
	exec(`UPDATE mdm_apps_books_group_assignments SET removed_at=clock_timestamp() WHERE id=$1`, assignments[direct])
	check("a member of a group that no longer assigns the app", true, nil, nil)

	endpoint := uuid.New()
	exec(`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,authority_version,created_at,platform,homebrew_prefix) VALUES($1,'Fixture Mac','test','active',$2,1,clock_timestamp(),'macos','/opt/homebrew')`, endpoint, f.session.UserID)
	exec(`INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id) VALUES($1,1,$2)`, agents, endpoint)
	exec(`INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at)
 SELECT gen_random_uuid(),device_channel_id,$2,'verified','verified','{}',sha256('fixture'::bytea),clock_timestamp() FROM mdm_enrolments WHERE id=$1`, device, endpoint)
	blocker := func() *command.ManagedAppRemovalBlocker {
		t.Helper()
		var found *command.ManagedAppRemovalBlocker
		if err := pgx.BeginFunc(f.ctx, f.h.ApplicationPool(), func(tx pgx.Tx) error {
			return command.PreviewManagedAppWithdrawal(f.ctx, tx, device, app, uuid.Nil)
		}); err != nil && !errors.As(err, &found) {
			t.Fatal(err)
		}
		return found
	}
	if found := blocker(); found == nil || found.Kind != "assigned-app" || found.ID != agents {
		t.Errorf("the group of the device's Mac agent did not keep the app: %v", found)
	}
	exec(`UPDATE mdm_agent_device_correlations SET status='high',confidence='high' WHERE agent_device_id=$1`, endpoint)
	if found := blocker(); found != nil {
		t.Errorf("an unverified match with a Mac agent kept the app: %v", found)
	}
	var held *command.ManagedAppRemovalBlocker
	if err := pgx.BeginFunc(f.ctx, f.h.ApplicationPool(), func(tx pgx.Tx) error {
		return command.PreviewManagedAppAutomaticRemoval(f.ctx, tx, device, app, nil)
	}); !errors.As(err, &held) || held.Kind != "unknown-membership" {
		t.Errorf("an unverified match did not hold an automatic removal: %v", err)
	}
	exec(`UPDATE mdm_agent_device_correlations SET status='verified',confidence='verified' WHERE agent_device_id=$1`, endpoint)
	exec(`INSERT INTO device_group_revisions SELECT (jsonb_populate_record(r,'{"revision":2,"previous_revision":1}')).* FROM device_group_revisions r WHERE group_id=$1`, agents)
	exec(`SELECT end_device_group_memberships($1,2,NULL,NULL)`, agents)
	exec(`UPDATE device_groups SET current_revision=2 WHERE id=$1`, agents)
	if found := blocker(); found != nil {
		t.Errorf("an earlier membership of the Mac agent kept the app: %v", found)
	}
}
