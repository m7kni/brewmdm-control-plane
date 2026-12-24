package inventory

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// requiredAdoptionFixture is a device with an inventory session and a
// delivered policy whose required packages and upgrade targets the test sets.
type requiredAdoptionFixture struct {
	t        *testing.T
	ctx      context.Context
	harness  *testdb.Harness
	service  *Service
	token    []byte
	device   uuid.UUID
	at       time.Time
	revision int64
}

func startRequiredAdoption(t *testing.T) *requiredAdoptionFixture {
	t.Helper()
	harness := startAdoptionInventorySchema(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)
	f := &requiredAdoptionFixture{t: t, ctx: ctx, harness: harness, service: NewService(harness.ApplicationPool(), audit.NewPostgresAppender())}
	f.token = seedAdoptionInventoryAuthority(ctx, t, harness)
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT id FROM managed_endpoints`).Scan(&f.device); err != nil {
		t.Fatal(err)
	}
	f.at = time.Now().UTC().Add(-2 * time.Hour).Truncate(time.Millisecond)
	if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO policy_signing_roots (epoch,instance_id,public_key,public_key_fingerprint,wrapping_key_version,nonce,ciphertext,tag,state,created_at)
 SELECT 1,instance_id,$1,$2,1,$3,$4,$5,'active',clock_timestamp() FROM brewmdm_instance_identity`, make([]byte, 65), make([]byte, 32), make([]byte, 12), make([]byte, 32), make([]byte, 16)); err != nil {
		t.Fatal(err)
	}
	return f
}

// deliver records that the device was handed a policy requiring formulae, with
// optional upgrade-safety target versions keyed by identity.
func (f *requiredAdoptionFixture) deliver(required []string, targets map[string]string) {
	f.t.Helper()
	payload := protocol.EffectivePolicyPayloadV2{
		SchemaRevision: "brewmdm.effective-policy/v2",
		Formulae:       protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open, Allowed: []string{}, Required: required, Prohibited: []string{}},
		Casks:          protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open, Allowed: []string{}, Required: []string{}, Prohibited: []string{}},
	}
	if targets != nil {
		deadline := uint64(time.Now().Add(24 * time.Hour).Unix()) // #nosec G115 -- a current Unix time is positive.
		safety := &protocol.EffectivePolicyBundleV2UpgradeSafety{QuietHours: protocol.EffectivePolicyBundleV2UpgradeSafetyQuietHours{StartMinute: 0, EndMinute: 60, TimeZone: "Europe/London"}, Packages: []protocol.EffectivePolicyBundleV2UpgradeSafetyPackage{}}
		for identity, version := range targets {
			safety.Packages = append(safety.Packages, protocol.EffectivePolicyBundleV2UpgradeSafetyPackage{
				Package: protocol.EffectivePolicyBundleV2PackageReference{Kind: "formula", Identity: identity}, TargetVersion: version,
				UpgradeRequirementID: uuid.NewString(), DeadlineAt: &deadline, BlockingBehavior: "proceed", BlockingProcesses: []protocol.EffectivePolicyBundleV2UpgradeSafetyBlockingProcess{},
			})
		}
		payload.UpgradeSafety = safety
	}
	canonical, err := protocol.CanonicalizeEffectivePolicyPayloadV2(payload)
	if err != nil {
		f.t.Fatal(err)
	}
	f.revision++
	if _, err := f.harness.MigrationPool().Exec(f.ctx, `INSERT INTO policy_baselines (id,revision,activated_by_owner_user_id,activated_at,signing_epoch,canonical_payload,canonical_payload_digest)
 VALUES (gen_random_uuid(),$1,gen_random_uuid(),clock_timestamp(),1,$2,sha256($2))`, f.revision, canonical); err != nil {
		f.t.Fatal(err)
	}
	if _, err := f.harness.MigrationPool().Exec(f.ctx, `INSERT INTO policy_delivery_records (endpoint_id,effective_revision,baseline_revision,delivered_at) VALUES ($1,$2,$2,clock_timestamp())`, f.device, f.revision); err != nil {
		f.t.Fatal(err)
	}
}

func (f *requiredAdoptionFixture) accept(minute int, formulae ...inventoryFormula) Result {
	f.t.Helper()
	if formulae == nil {
		formulae = []inventoryFormula{}
	}
	r, err := f.service.Accept(f.ctx, endpoint.SessionTokenDigest(f.token), validInventorySnapshotWithCatalogue(f.t, f.at.Add(time.Duration(minute)*time.Minute), formulae, nil))
	if err != nil {
		f.t.Fatal(err)
	}
	return r
}

type adoptionRow struct {
	state, conflict, observedTaps, observedVersions string
	installedBy                                     *uuid.UUID
	hasIncarnation                                  bool
	confirmed                                       uuid.UUID
}

func (f *requiredAdoptionFixture) current(token string) (adoptionRow, bool) {
	f.t.Helper()
	var row adoptionRow
	err := f.harness.ApplicationPool().QueryRow(f.ctx, `SELECT decision.state,COALESCE(decision.conflict,''),decision.observed_taps::text,decision.observed_versions::text,decision.install_execution_id,decision.incarnation_id IS NOT NULL,current.confirmed_observation_id
 FROM homebrew_package_adoption_current current JOIN homebrew_package_adoption_decisions decision ON decision.id=current.decision_id
 WHERE current.device_id=$1 AND current.kind='formula' AND current.tap_key='homebrew/core' AND current.token=$2`, f.device, token).Scan(&row.state, &row.conflict, &row.observedTaps, &row.observedVersions, &row.installedBy, &row.hasIncarnation, &row.confirmed)
	if err != nil {
		return adoptionRow{}, false
	}
	return row, true
}

func (f *requiredAdoptionFixture) count(sql string) int {
	f.t.Helper()
	var n int
	if err := f.harness.ApplicationPool().QueryRow(f.ctx, sql).Scan(&n); err != nil {
		f.t.Fatal(err)
	}
	return n
}

func TestRequiredPackageAlreadyInstalledIsAdoptedWithoutInstall(t *testing.T) {
	t.Parallel()
	f := startRequiredAdoption(t)
	f.deliver([]string{"homebrew/core/jq"}, nil)
	first := f.accept(0, inventoryFormula{token: "jq", version: "1.7.1"})
	row, ok := f.current("jq")
	if !ok || row.state != "adopted" || row.conflict != "" || row.installedBy != nil || !row.hasIncarnation || row.observedVersions != `["1.7.1"]` {
		t.Fatalf("adoption=%#v ok=%v", row, ok)
	}
	if row.confirmed.String() != first.Receipt().ID() {
		t.Fatalf("confirmed=%s want %s", row.confirmed, first.Receipt().ID())
	}
	// AC1: adoption issues nothing to the endpoint.
	if n := f.count(`SELECT count(*) FROM operations`); n != 0 {
		t.Fatalf("adoption created %d operations", n)
	}
	// An unchanged heartbeat confirms the same decision rather than repeating it.
	second := f.accept(1, inventoryFormula{token: "jq", version: "1.7.1"})
	row, _ = f.current("jq")
	if n := f.count(`SELECT count(*) FROM homebrew_package_adoption_decisions`); n != 1 || row.confirmed.String() != second.Receipt().ID() || row.state != "adopted" {
		t.Fatalf("decisions=%d row=%#v", n, row)
	}
	// Dropping the requirement leaves the current view and keeps the history.
	f.deliver([]string{}, nil)
	f.accept(2, inventoryFormula{token: "jq", version: "1.7.1"})
	if _, ok := f.current("jq"); ok {
		t.Fatal("a package no longer required is still shown as adopted")
	}
	if n := f.count(`SELECT count(*) FROM homebrew_package_adoption_decisions`); n != 1 {
		t.Fatalf("history decisions=%d", n)
	}
}

// Homebrew reports homebrew/homebrew-core as homebrew/core.
func TestRequirementStoredUnderALongTapNameIsAdopted(t *testing.T) {
	t.Parallel()
	f := startRequiredAdoption(t)
	f.deliver([]string{"homebrew/homebrew-core/jq"}, map[string]string{"homebrew/homebrew-core/jq": "1.7"})
	f.accept(0, inventoryFormula{token: "jq", version: "1.7.1"})
	if row, ok := f.current("jq"); !ok || row.state != "adopted" || row.observedVersions != `["1.7.1"]` {
		t.Fatalf("adoption=%#v ok=%v, want jq adopted from homebrew/core", row, ok)
	}
}

func TestRequiredPackageConflictsAreRecordedNotAdopted(t *testing.T) {
	t.Parallel()
	f := startRequiredAdoption(t)
	f.deliver([]string{"homebrew/core/jq"}, map[string]string{"homebrew/core/jq": "1.8"})
	f.accept(0, inventoryFormula{token: "jq", version: "1.7.1"})
	if row, ok := f.current("jq"); !ok || row.state != "conflict" || row.conflict != "out-of-window" || !row.hasIncarnation {
		t.Fatalf("below the target version=%#v ok=%v", row, ok)
	}
	// The same evidence never quietly turns into adoption.
	f.accept(1, inventoryFormula{token: "jq", version: "1.7.1"})
	if row, _ := f.current("jq"); row.state != "conflict" || row.conflict != "out-of-window" {
		t.Fatalf("repeated out-of-window=%#v", row)
	}
	// An endpoint upgrade into the window is new evidence: the same install,
	// never installed by the platform, is adopted.
	f.accept(2, inventoryFormula{token: "jq", version: "1.8.0"})
	if row, _ := f.current("jq"); row.state != "adopted" || row.observedVersions != `["1.8.0"]` {
		t.Fatalf("in-window upgrade=%#v", row)
	}
	f.accept(3, inventoryFormula{token: "jq", version: "HEAD-1a2b3c4"})
	if row, _ := f.current("jq"); row.state != "conflict" || row.conflict != "version-unverifiable" {
		t.Fatalf("floating version=%#v", row)
	}
	f.accept(4, inventoryFormula{token: "jq", version: "1.8.0"}, inventoryFormula{token: "jq", version: "1.8.0", tap: "other/tools"})
	if row, _ := f.current("jq"); row.state != "conflict" || row.conflict != "mixed-tap" || row.observedTaps != `["homebrew/core", "other/tools"]` {
		t.Fatalf("two taps=%#v", row)
	}
	f.accept(5, inventoryFormula{token: "jq", version: "1.8.0", tap: "other/tools"})
	if row, _ := f.current("jq"); row.state != "conflict" || row.conflict != "wrong-tap" || row.hasIncarnation {
		t.Fatalf("only another tap=%#v", row)
	}
	if n := f.count(`SELECT count(*) FROM operations`); n != 0 {
		t.Fatalf("a conflict created %d operations", n)
	}
}

func TestRequiredPackageInstalledByPlatformIsNotAdopted(t *testing.T) {
	t.Parallel()
	f := startRequiredAdoption(t)
	f.deliver([]string{"homebrew/core/jq"}, nil)
	f.accept(0)
	if row, ok := f.current("jq"); !ok || row.state != "absent" {
		t.Fatalf("missing=%#v ok=%v", row, ok)
	}
	// The endpoint installs a missing required package itself; when it shows up
	// before its containment report, it was still installed while required.
	f.accept(1, inventoryFormula{token: "jq", version: "1.7.1"})
	if row, _ := f.current("jq"); row.state != "platform-installed" || row.installedBy != nil {
		t.Fatalf("installed while required=%#v", row)
	}
	// A wget install executed through the containment coordinator before the
	// ledger ever saw it missing is named as the installing execution: it ran
	// under a revision first delivered after the last inventory without wget
	// and before the first inventory with it.
	f.deliver([]string{"homebrew/core/jq", "homebrew/core/wget"}, nil)
	execution := f.installReport("homebrew/core/wget", f.revision)
	f.accept(2, inventoryFormula{token: "jq", version: "1.7.1"}, inventoryFormula{token: "wget", version: "1.25.0"})
	row, _ := f.current("wget")
	if row.state != "platform-installed" || row.installedBy == nil || *row.installedBy != execution {
		t.Fatalf("operation install=%#v", row)
	}
	// That report describes that install only: once wget is removed and comes
	// back, the old report is not named for the new install. It is still the
	// platform's, because the ledger saw it missing while required.
	f.accept(3, inventoryFormula{token: "jq", version: "1.7.1"})
	f.accept(4, inventoryFormula{token: "jq", version: "1.7.1"}, inventoryFormula{token: "wget", version: "1.25.0"})
	if row, _ := f.current("wget"); row.state != "platform-installed" || row.installedBy != nil {
		t.Fatalf("reinstall named an earlier report=%#v", row)
	}
}

// installReport records a successful containment install report for identity,
// executed under revision, as received now.
func (f *requiredAdoptionFixture) installReport(identity string, revision int64) uuid.UUID {
	f.t.Helper()
	execution := uuid.New()
	if _, err := f.harness.MigrationPool().Exec(f.ctx, `INSERT INTO homebrew_containment_reports (device_id,execution_id,request_digest,operation,target_kind,target_identity,effective_revision,authenticated_envelope_digest,plan_digest,pre_state_digest,post_state_digest,outcome,compliance_status,accepted_at)
 VALUES ($1,$2,$3,'install','formula',$4,$5,'envelope','plan','pre','post','executed-contained','compliant',clock_timestamp())`, f.device, execution, make([]byte, 32), identity, revision); err != nil {
		f.t.Fatal(err)
	}
	return execution
}

// Absence counts as evidence of a platform install only inside the same
// unbroken requirement period: a package installed while it was not required
// and required again later was adopted, not installed by the platform.
func TestRequiredPackageInstalledOutsideTheRequirementIsAdopted(t *testing.T) {
	t.Parallel()
	t.Run("requirement removed and restored", func(t *testing.T) {
		f := startRequiredAdoption(t)
		f.deliver([]string{"homebrew/core/jq"}, nil)
		f.accept(0)
		f.deliver([]string{}, nil)
		f.accept(1)
		if _, ok := f.current("jq"); ok {
			t.Fatal("a package no longer required is still current")
		}
		f.accept(2, inventoryFormula{token: "jq", version: "1.7.1"})
		f.deliver([]string{"homebrew/core/jq"}, nil)
		f.accept(3, inventoryFormula{token: "jq", version: "1.7.1"})
		if row, ok := f.current("jq"); !ok || row.state != "adopted" || row.installedBy != nil {
			t.Fatalf("installed while not required=%#v ok=%v", row, ok)
		}
	})
	t.Run("requirement dropped and restored between inventories", func(t *testing.T) {
		f := startRequiredAdoption(t)
		f.deliver([]string{"homebrew/core/jq"}, nil)
		f.accept(0)
		f.deliver([]string{}, nil)
		f.deliver([]string{"homebrew/core/jq"}, nil)
		f.accept(1, inventoryFormula{token: "jq", version: "1.7.1"})
		if row, ok := f.current("jq"); !ok || row.state != "adopted" {
			t.Fatalf("install of unknown period=%#v ok=%v", row, ok)
		}
	})
	t.Run("a new revision that still requires it", func(t *testing.T) {
		f := startRequiredAdoption(t)
		f.deliver([]string{"homebrew/core/jq"}, nil)
		f.accept(0)
		f.deliver([]string{"homebrew/core/jq", "homebrew/core/wget"}, nil)
		f.accept(1, inventoryFormula{token: "jq", version: "1.7.1"})
		if row, ok := f.current("jq"); !ok || row.state != "platform-installed" {
			t.Fatalf("installed while still required=%#v ok=%v", row, ok)
		}
		// The provenance belongs to that install and outlives a requirement lapse.
		f.deliver([]string{}, nil)
		f.accept(2, inventoryFormula{token: "jq", version: "1.7.1"})
		f.deliver([]string{"homebrew/core/jq"}, nil)
		f.accept(3, inventoryFormula{token: "jq", version: "1.7.1"})
		if row, ok := f.current("jq"); !ok || row.state != "platform-installed" {
			t.Fatalf("same install after a lapse=%#v ok=%v", row, ok)
		}
	})
}

func TestRequiredPackageAbsentAfterRequirementRestarts(t *testing.T) {
	t.Parallel()
	f := startRequiredAdoption(t)
	required := []string{"homebrew/core/jq"}
	f.deliver(required, nil) // Revision 1: required and absent.
	f.accept(0)
	f.deliver([]string{}, nil) // Revision 2: dropped without an inventory in between.
	f.deliver(required, nil)   // Revision 3: required again, still absent.
	restarted := f.accept(1).Receipt()
	if !restarted.BecameCurrent() || restarted.PackagesChanged() {
		t.Fatal("the restart fixture must accept current inventory without a package change")
	}
	assertAbsence := func(confirmed Receipt) {
		t.Helper()
		var revision int64
		var observation, confirmation string
		var collected time.Time
		err := f.harness.ApplicationPool().QueryRow(f.ctx, `SELECT decision.effective_revision,decision.observation_id::text,decision.collected_at,current.confirmed_observation_id::text
 FROM homebrew_package_adoption_current current JOIN homebrew_package_adoption_decisions decision ON decision.id=current.decision_id
 WHERE current.device_id=$1 AND current.kind='formula' AND current.tap_key='homebrew/core' AND current.token='jq' AND decision.state='absent'`, f.device).Scan(&revision, &observation, &collected, &confirmation)
		if err != nil {
			t.Fatal(err)
		}
		if revision != 3 || observation != restarted.ID() || !collected.Equal(restarted.CollectedAt()) || confirmation != confirmed.ID() {
			t.Errorf("absence revision=%d observation=%s collected=%s confirmation=%s; want revision 3, observation=%s collected=%s confirmation=%s",
				revision, observation, collected, confirmation, restarted.ID(), restarted.CollectedAt(), confirmed.ID())
		}
	}
	assertAbsence(restarted)

	// A later delivered revision in the same period only confirms the new decision.
	f.deliver(required, nil)
	assertAbsence(f.accept(2).Receipt())
	if n := f.count(`SELECT count(*) FROM homebrew_package_adoption_decisions`); n != 2 {
		t.Errorf("absence decisions=%d, want one per period", n)
	}
	f.accept(3, inventoryFormula{token: "jq", version: "1.7.1"})
	if row, ok := f.current("jq"); !ok || row.state != "platform-installed" || row.installedBy != nil {
		t.Fatalf("installed after fresh absence without a report=%#v ok=%v", row, ok)
	}
}

// A containment report received after inventory has seen the install it
// describes removed is not evidence for a later install: the server cannot
// tell when the report's install ran, so nothing ties it to the new one.
func TestRequiredPackageDelayedInstallReportDoesNotClaimALaterInstall(t *testing.T) {
	t.Parallel()
	f := startRequiredAdoption(t)
	f.deliver([]string{}, nil)
	f.accept(0)
	f.accept(1, inventoryFormula{token: "jq", version: "1.7.1"})
	f.accept(2)
	f.installReport("homebrew/core/jq", f.revision)
	f.accept(3, inventoryFormula{token: "jq", version: "1.7.1"})
	f.deliver([]string{"homebrew/core/jq"}, nil)
	f.accept(4, inventoryFormula{token: "jq", version: "1.7.1"})
	if row, ok := f.current("jq"); !ok || row.state != "adopted" || row.installedBy != nil {
		t.Fatalf("delayed report=%#v ok=%v", row, ok)
	}
}

func TestRequiredPackageAdoptionNeedsFreshInventoryAndDeliveredPolicy(t *testing.T) {
	t.Parallel()
	f := startRequiredAdoption(t)
	// No policy has been delivered: nothing is required, nothing is adopted.
	f.accept(0, inventoryFormula{token: "jq", version: "1.7.1"})
	if n := f.count(`SELECT count(*) FROM homebrew_package_adoption_decisions`); n != 0 {
		t.Fatalf("decisions without a delivered policy=%d", n)
	}
}

func TestRequiredPackageAdoptionIgnoresStaleInventory(t *testing.T) {
	t.Parallel()
	f := startRequiredAdoption(t)
	f.deliver([]string{"homebrew/core/jq"}, nil)
	// Inventory older than the freshness bound never establishes adoption,
	// even when it is the newest the device has sent.
	f.at = time.Now().UTC().Add(-8 * 24 * time.Hour).Truncate(time.Millisecond)
	stale := f.accept(0, inventoryFormula{token: "jq", version: "1.7.1"})
	if !stale.Receipt().BecameCurrent() {
		t.Fatal("stale fixture did not become current")
	}
	if n := f.count(`SELECT count(*) FROM homebrew_package_adoption_decisions`); n != 0 {
		t.Fatalf("decisions from stale inventory=%d", n)
	}
}
