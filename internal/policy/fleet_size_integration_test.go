package policy

import (
	"bytes"
	"context"
	"encoding/hex"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

type statementCounter struct{ count atomic.Int64 }

func (counter *statementCounter) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	counter.count.Add(1)
	return ctx
}

func (*statementCounter) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

// An activation holds the policy lock that every new operation waits for, so
// it must not go to the database for each device. Each device still gets one
// new policy, and an upgrade requirement that the policy dropped goes for all.
func TestActivationStatementsDoNotGrowWithDevices(t *testing.T) {
	t.Parallel()
	const fleet = 300 // more than one batch
	harness := startPolicySchema(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	owner := seedPolicyOwner(ctx, t, harness, "owner", "general", true, true)
	seedPolicyEnrollment(ctx, t, harness, owner.userID)
	config := harness.ApplicationPool().Config()
	counter := &statementCounter{}
	config.ConnConfig.Tracer = counter
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	service := NewService(pool, testWrappingKeyProvider(t), audit.NewPostgresAppender())
	activate := func(expected uint64, label string) int64 {
		t.Helper()
		if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO policy_upgrade_requirements(device_id,kind,package_identity,first_required_at)
			SELECT id,'formula','homebrew/core/dropped',1 FROM managed_endpoints`); err != nil {
			t.Fatal(err)
		}
		before, start := counter.count.Load(), time.Now()
		if _, err := service.Activate(ctx, testActivationRequest(t, owner, expected, label, testAuthoringInput(t, protocol.EffectivePolicyAdmissionV2Allowlist))); err != nil {
			t.Fatalf("Activate(%s) = %v", label, err)
		}
		count := counter.count.Load() - before
		t.Logf("%s: %d statements, %s", label, count, time.Since(start))
		return count
	}
	activate(0, "warm-up")
	one := activate(1, "one")
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at)
		SELECT gen_random_uuid(),'Fleet Mac '||number,'test','active',$1,clock_timestamp() FROM generate_series(2,$2::integer) AS number`, owner.userID, fleet); err != nil {
		t.Fatal(err)
	}
	if all := activate(2, "all"); all > one+10 {
		t.Errorf("activation took %d statements for %d devices, %d for one", all, fleet, one)
	}
	var devices, bundles, heads, requirements int
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(DISTINCT device_id) FROM policy_effective_bundles WHERE baseline_revision=3 AND setup_delivery_preissued),
		(SELECT count(*) FROM policy_effective_bundles WHERE baseline_revision=3),
		(SELECT count(*) FROM policy_device_heads AS head JOIN policy_effective_bundles AS bundle ON bundle.device_id=head.device_id AND bundle.effective_revision=head.highest_effective_revision WHERE bundle.baseline_revision=3),
		(SELECT count(*) FROM policy_upgrade_requirements)`).Scan(&devices, &bundles, &heads, &requirements); err != nil {
		t.Fatal(err)
	}
	if devices != fleet || bundles != fleet || heads != fleet || requirements != 0 {
		t.Errorf("devices=%d bundles=%d heads=%d requirements=%d, want %d of each and no requirement", devices, bundles, heads, requirements, fleet)
	}
}

// One activation signs the fleet policy for the devices that follow it, each
// with its own terms, and leaves a device with its own policy alone. A fetch
// checks the stored policy against that one device, so it must serve the same
// bytes and use no new revision.
func TestActivationSignsWhatEachDeviceFetches(t *testing.T) {
	t.Parallel()
	harness := startPolicySchema(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	owner := seedPolicyOwner(ctx, t, harness, "owner", "general", true, true)
	plain, own, linux := seedPolicyEnrollment(ctx, t, harness, owner.userID), seedPolicyEnrollment(ctx, t, harness, owner.userID), seedPolicyEnrollment(ctx, t, harness, owner.userID)
	locked, alsoLocked := seedPolicyEnrollment(ctx, t, harness, owner.userID), seedPolicyEnrollment(ctx, t, harness, owner.userID)
	revoked := seedPolicyEnrollment(ctx, t, harness, owner.userID)
	manifest := seedVersionLockAssignmentForPolicy(ctx, t, harness, owner.userID, locked.deviceID, 2)
	if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO version_lock_assignments(endpoint_id,effective_revision,manifest_digest,snapshot_id,signed_assignment,assigned_at)
		SELECT $1,effective_revision,manifest_digest,snapshot_id,signed_assignment,assigned_at+interval '1 second' FROM version_lock_assignments WHERE endpoint_id=$2`, alsoLocked.deviceID, locked.deviceID); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE managed_endpoints SET platform='linux', homebrew_prefix='/home/linuxbrew/.linuxbrew' WHERE id=$1`, linux.deviceID); err != nil {
		t.Fatal(err)
	}
	section := func(identity string) protocol.EffectivePolicySectionV2 {
		return protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Allowlist, Allowed: []string{identity}, Required: []string{identity}}
	}
	input, err := NewAuthoringInput(section("homebrew/core/git"), section("homebrew/cask/firefox"))
	if err != nil {
		t.Fatal(err)
	}
	service := NewService(harness.ApplicationPool(), testWrappingKeyProvider(t), audit.NewPostgresAppender())
	if _, err := service.Activate(ctx, testActivationRequest(t, owner, 0, "first", input)); err != nil {
		t.Fatal(err)
	}
	scoped, err := NewScopedActivationRequest(testActivationRequest(t, owner, 1, "own", testAuthoringInput(t, protocol.EffectivePolicyAdmissionV2Open)), Selector{Kind: SelectorDevice, DeviceID: own.deviceID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.ActivateScoped(ctx, scoped); err != nil {
		t.Fatal(err)
	}
	ownBefore, err := service.Effective(ctx, own.tokenDigest)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE managed_endpoints SET status='revoked' WHERE id=$1`, revoked.deviceID); err != nil {
		t.Fatal(err)
	}
	// Only the devices with a version lock differ at their second revision.
	if _, err := service.Activate(ctx, testActivationRequest(t, owner, 1, "second", input)); err != nil {
		t.Fatal(err)
	}

	stored := func(device policyDeviceFixture) (transport []byte, head, baselineRevision int64) {
		t.Helper()
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT bundle.transport,head.highest_effective_revision,bundle.baseline_revision FROM policy_device_heads AS head
			JOIN policy_effective_bundles AS bundle ON bundle.device_id=head.device_id AND bundle.effective_revision=head.highest_effective_revision WHERE head.device_id=$1`, uuid.MustParse(device.deviceID)).Scan(&transport, &head, &baselineRevision); err != nil {
			t.Fatal(err)
		}
		return transport, head, baselineRevision
	}
	for name, device := range map[string]policyDeviceFixture{"plain": plain, "linux": linux, "locked": locked, "also locked": alsoLocked} {
		signed, head, baselineRevision := stored(device)
		if head != 2 || baselineRevision != 3 {
			t.Errorf("%s device is at revision %d of policy %d, want 2 of 3", name, head, baselineRevision)
		}
		served, err := service.Effective(ctx, device.tokenDigest)
		if err != nil || !bytes.Equal(served, signed) {
			t.Errorf("%s device was served other bytes than the activation signed: %v", name, err)
		}
		if _, after, _ := stored(device); after != head {
			t.Errorf("%s device needed revision %d after the activation signed %d", name, after, head)
		}
	}
	for _, device := range []policyDeviceFixture{plain, linux} {
		signed, _, _ := stored(device)
		decoded, err := protocol.DecodeEffectivePolicyTransportV2(signed)
		if err != nil {
			t.Fatal(err)
		}
		if want := device.deviceID == plain.deviceID; (len(decoded.Payload.Casks.Required) == 1) != want || len(decoded.Payload.Formulae.Required) != 1 || decoded.DeviceID != device.deviceID {
			t.Errorf("device got %+v, cask terms wanted: %t", decoded.Payload, want)
		}
	}
	issued := map[string]bool{}
	for _, device := range []policyDeviceFixture{locked, alsoLocked} {
		signed, _, _ := stored(device)
		decoded, err := protocol.DecodeEffectivePolicyTransportV3(signed, []string{protocol.VisibilityCapabilityV1})
		if err != nil || decoded.Payload.VersionLockAssignment == nil {
			t.Fatalf("a device with a version lock got %+v, %v", decoded.Payload, err)
		}
		if lock := decoded.Payload.VersionLockAssignment; lock.EffectiveRevision != 2 || lock.ManifestDigest != hex.EncodeToString(manifest) {
			t.Errorf("version lock = %+v", lock)
		}
		issued[decoded.Payload.VersionLockAssignment.IssuedAt] = true
	}
	if len(issued) != 2 {
		t.Error("two devices were given one device's version lock")
	}
	if after, _, baselineRevision := stored(own); !bytes.Equal(after, ownBefore) || baselineRevision != 2 {
		t.Errorf("the activation changed the device with its own policy, now %d", baselineRevision)
	}
	if _, _, baselineRevision := stored(revoked); baselineRevision != 1 {
		t.Errorf("the activation signed policy %d for a revoked device", baselineRevision)
	}
}
