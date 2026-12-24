package appsbooks

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// An iPhone's subscription carries app.managed.list, so the typed list an
// iPhone reports is what latches the one-way app ownership. The fixture is a
// supervised iPhone on 17.2, the iOS floor of the app.managed declaration. The
// facts are stored the way production stores them: filtered through the
// allowed set of the validation target the database holds for the enrolment.
const declarativeCapabilities = `{"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.app.managed"],"activations":["com.apple.activation.simple"]}}}`

func TestIPhoneOwnershipLatchesFromTheTypedManagedAppList(t *testing.T) {
	t.Parallel()
	f := newLedgerFixture(t)
	enrolment := uuid.New()
	generation := uuid.New()
	report := uuid.New()
	declarationID := uuid.New()
	revision := uuid.New()
	channel := "apps-iphone-" + uuid.NewString()
	bundle := "app.example.fixture"
	declaration := "fixture.managed-app"
	for _, query := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation,serial_number) VALUES($1,'ios','iPhone','iOS','17.2',$2,'fixture-serial-1')`, []any{channel, generation}},
		{`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex,supervised) VALUES($1,$2,$2,'device',true,1,'fixture.topic','fixture-magic','aa',true)`, []any{enrolment, channel}},
		{`INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier) VALUES($1,'configuration','com.apple.configuration.app.managed',$2)`, []any{declarationID, declaration}},
		{`INSERT INTO mdm_declaration_revisions(id,declaration_id,payload) VALUES($1,$2,'{"AppStoreID":"123456"}')`, []any{revision, declarationID}},
		{`UPDATE mdm_declarations SET current_revision_id=$2 WHERE id=$1`, []any{declarationID, revision}},
		{`INSERT INTO mdm_declaration_assignments(id,declaration_id,enrolment_id) VALUES($1,$2,$3)`, []any{uuid.New(), declarationID, enrolment}},
		{`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, []any{enrolment}},
		{`INSERT INTO mdm_enrolment_declarative_state(enrolment_id,enabled_by) VALUES($1,'fixture')`, []any{enrolment}},
		{`UPDATE mdm_enrolments SET ddm_client_capabilities=$2 WHERE id=$1`, []any{enrolment, declarativeCapabilities}},
	} {
		if _, err := f.h.MigrationPool().Exec(f.ctx, query.sql, query.args...); err != nil {
			t.Fatal(err)
		}
	}
	f.capabilityReport(t, enrolment)
	scoped := func(run func(tx pgx.Tx, scope *mdmboundary.TargetMutationScope) error) error {
		return f.tx(func(tx pgx.Tx) error {
			scope, err := mdmboundary.LockTargetMutationScope(f.ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{enrolment}})
			if err != nil {
				return err
			}
			return run(tx, scope)
		})
	}
	latch := func(name string) (owned bool, err error) {
		err = scoped(func(tx pgx.Tx, scope *mdmboundary.TargetMutationScope) error {
			owned, err = LatchReportedOwnershipTx(f.ctx, tx, scope, enrolment, name)
			return err
		})
		return owned, err
	}
	plan := func() (DeliveryPlan, error) {
		var p DeliveryPlan
		a := Assignment{"123456", "STDQ", "fixture-serial-1"}
		err := scoped(func(tx pgx.Tx, scope *mdmboundary.TargetMutationScope) (err error) {
			p, err = PlanManagedAppTx(f.ctx, tx, scope, f.uid, enrolment, a, bundle)
			return err
		})
		return p, err
	}
	a := Assignment{"123456", "STDQ", "fixture-serial-1"}
	f.prepare(t, Associate, "fixture-event-associate", []Assignment{a})
	secret := []byte("constructed-webhook-secret")
	if err := f.tx(func(tx pgx.Tx) error {
		return ApplyNotificationTx(f.ctx, tx, f.uid, secret, secret, fixture(t, "notification.json"))
	}); err != nil {
		t.Fatal(err)
	}

	if owned, err := latch(bundle); err != nil || owned {
		t.Fatalf("an iPhone that has reported nothing latched ownership: %v %v", owned, err)
	}

	// Positive control, as in the Mac ledger test: with the native route gone (no
	// capabilities, no saved assignment) and nothing latched, this iPhone plans
	// the imperative install. The one-way check below can therefore only pass
	// because of the latch, never because of an unrelated ErrUnavailable.
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_enrolments SET ddm_client_capabilities='{}' WHERE id=$1`, enrolment); err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.MigrationPool().Exec(f.ctx, `DELETE FROM mdm_declaration_assignments WHERE declaration_id=$1 AND enrolment_id=$2`, declarationID, enrolment); err != nil {
		t.Fatal(err)
	}
	if p, err := plan(); err != nil || p.Route != InstallApplication {
		t.Fatalf("an unlatched iPhone without the native route did not plan the imperative install: %q %v", p.Route, err)
	}
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_enrolments SET ddm_client_capabilities=$2 WHERE id=$1`, enrolment, declarativeCapabilities); err != nil {
		t.Fatal(err)
	}
	f.capabilityReport(t, enrolment)
	if _, err := f.h.MigrationPool().Exec(f.ctx, `INSERT INTO mdm_declaration_assignments(id,declaration_id,enrolment_id) VALUES($1,$2,$3)`, uuid.New(), declarationID, enrolment); err != nil {
		t.Fatal(err)
	}

	// The typed document an iPhone ingest stores: filtered to the allowed set of
	// the target the database holds, never to a hand-built target.
	var allowed []string
	if err := f.tx(func(tx pgx.Tx) error {
		target, err := validationtarget.Read(f.ctx, mdmdb.New(tx), enrolment)
		if err != nil {
			return err
		}
		if target.OS != "iOS" || target.Platform != "ios" || target.OSVersion != "17.2" {
			t.Fatalf("fixture target is not the iPhone: %+v", target)
		}
		allowed = declarative.StatusItemsForTarget(target)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(allowed, "app.managed.list") {
		t.Fatalf("an iPhone is not subscribed to app.managed.list: %v", allowed)
	}
	reportJSON := []byte(`{"StatusItems":{"app.managed.list":[{"identifier":"app.example.fixture","declaration-identifier":"fixture.managed-app","state":"managed"}]},"Errors":[]}`)
	items := []statusfacts.ItemValue{
		{Name: "app.managed.list", Value: json.RawMessage(`[{"identifier":"app.example.fixture","declaration-identifier":"fixture.managed-app","state":"managed"}]`)},
	}
	document, err := statusfacts.Apply(statusfacts.Unreported(), items, false, report, time.Now().UTC(), allowed)
	if err != nil {
		t.Fatal(err)
	}
	if len(statusfacts.Disallowed(items, allowed)) != 0 {
		t.Fatal("ingest would drop the iPhone's app.managed.list")
	}
	raw, _ := json.Marshal(document)
	digest := sha256.Sum256(reportJSON)
	if _, err = f.h.MigrationPool().Exec(f.ctx, `INSERT INTO mdm_declaration_status_reports(id,enrolment_id,report,report_digest,authentication_generation) VALUES($1,$2,$3,$4,$5)`, report, enrolment, reportJSON, digest[:], generation); err != nil {
		t.Fatal(err)
	}
	if _, err = f.h.MigrationPool().Exec(f.ctx, `INSERT INTO mdm_enrolment_device_facts(enrolment_id,projection_version,device_facts,last_applied_report_id,authentication_generation,updated_at) VALUES($1,$2,$3,$4,$5,clock_timestamp())`, enrolment, statusfacts.CurrentSchemaVersion, raw, report, generation); err != nil {
		t.Fatal(err)
	}

	if owned, err := latch("app.example.other"); err != nil || owned {
		t.Fatalf("an app the iPhone does not report as managed latched: %v %v", owned, err)
	}
	if owned, err := latch(bundle); err != nil || !owned {
		t.Fatalf("the iPhone's typed managed app list did not latch ownership: %v %v", owned, err)
	}
	var confirmed int
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT count(*) FROM mdm_app_management_ownership WHERE enrolment_id=$1 AND bundle_identifier=$2 AND declaration_identifier=$3 AND report_id=$4`, enrolment, bundle, declaration, report).Scan(&confirmed); err != nil || confirmed != 1 {
		t.Fatalf("latch row for the iPhone report: %d %v", confirmed, err)
	}

	// The latch is one-way: losing DDM capabilities or the status afterwards
	// cannot send the app back to the imperative install command. The saved
	// native assignment is removed first, because while it exists the planner
	// refuses the imperative route on its own and would hide a lost latch.
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_enrolments SET ddm_client_capabilities='{}' WHERE id=$1`, enrolment); err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.MigrationPool().Exec(f.ctx, `DELETE FROM mdm_declaration_assignments WHERE declaration_id=$1 AND enrolment_id=$2`, declarationID, enrolment); err != nil {
		t.Fatal(err)
	}
	if _, err := plan(); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("an owned iPhone app fell back on capability loss: %v", err)
	}
	if _, err := f.h.MigrationPool().Exec(f.ctx, `DELETE FROM mdm_enrolment_device_facts WHERE enrolment_id=$1`, enrolment); err != nil {
		t.Fatal(err)
	}
	if owned, err := latch(bundle); err != nil || !owned {
		t.Fatalf("one-way ownership lost with the iPhone's typed facts: %v %v", owned, err)
	}
}
