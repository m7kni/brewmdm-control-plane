package brewfile

import (
	"context"
	"crypto/sha256"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestBrewfilePersistsLosslessSourceAndEnforcesManageAuthority(t *testing.T) {
	ctx, harness := context.Background(), startBrewfileSchema(t)
	owner := seedBrewfileOwner(ctx, t, harness, "owner")
	service := NewService(harness.ApplicationPool(), activationStub{})
	source := "# retain this comment\n\nbrew \"zebra\"\n# retain this order\ncask \"visual-studio-code\"\n"
	created, err := service.Create(ctx, owner, CreateInput{Name: "Developer tools", Source: source})
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if created.Source != source {
		t.Fatalf("created source = %q, want byte-identical %q", created.Source, source)
	}
	sets, err := service.List(ctx, owner)
	if err != nil || len(sets) != 1 || sets[0].Source != source {
		t.Fatalf("List() = %#v, %v", sets, err)
	}
	var stored []byte
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT source FROM brewfiles WHERE id=$1`, created.ID).Scan(&stored); err != nil || string(stored) != source {
		t.Fatalf("stored source = %q, %v", stored, err)
	}
	if _, err := service.Create(ctx, owner, CreateInput{Name: "Unsupported", Source: "mas \"Store app\"\n"}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("unsupported create = %v, want invalid", err)
	}
	auditor := seedBrewfileOwner(ctx, t, harness, "auditor")
	if _, err := service.List(ctx, auditor); !errors.Is(err, ErrForbidden) {
		t.Fatalf("auditor List() = %v, want forbidden", err)
	}
}

func TestFleetBrewfileCompilesForActivationAndRecordsOnlyPublishedDevices(t *testing.T) {
	ctx, harness := context.Background(), startBrewfileSchema(t)
	owner := seedBrewfileOwner(ctx, t, harness, "owner")
	publisher := &activationRecorder{}
	service := NewService(harness.ApplicationPool(), publisher)
	seedBrewfilePolicyRevision(ctx, t, harness, owner.UserID)
	created, err := service.Create(ctx, owner, CreateInput{Name: "Fleet tools", Source: "brew \"zebra\"\ncask \"visual-studio-code\"\n"})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"first device", "second device"} {
		if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix) VALUES($1,$2,'test','active',$3,clock_timestamp(),'macos','/opt/homebrew')`, uuid.NewString(), name, owner.UserID); err != nil {
			t.Fatal(err)
		}
	}
	idempotency, fingerprint := brewfileDigest("fleet-idempotency"), brewfileDigest("fleet-fingerprint")
	activated, err := service.Activate(ctx, owner, ActivateInput{ID: created.ID, ExpectedRevision: 0, IdempotencyDigest: idempotency, RequestFingerprint: endpoint.RequestFingerprint(fingerprint)})
	if err != nil {
		t.Fatalf("Activate() = %v", err)
	}
	if activated.Policy.Status != policy.ActivationStatusActivated || activated.Policy.Revision != 1 || activated.Brewfile.CompiledPolicyRevision == nil || *activated.Brewfile.CompiledPolicyRevision != 1 {
		t.Fatalf("receipt = %#v", activated)
	}
	if publisher.calls != 1 || len(activated.History) != 0 {
		t.Fatalf("activation calls/history = %d/%#v", publisher.calls, activated.History)
	}
	newDevice := uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix) VALUES($1,'new device','test','active',$2,clock_timestamp(),'macos','/opt/homebrew')`, newDevice, owner.UserID); err != nil {
		t.Fatal(err)
	}
	history, err := service.History(ctx, owner, created.ID)
	if err != nil || len(history) != 0 {
		t.Fatalf("new device history = %#v, %v; it must not fabricate policy publication", history, err)
	}
}

func TestBrewfileActivationRefusesUnnegotiatedTapTrustInBaseline(t *testing.T) {
	ctx, harness := context.Background(), startBrewfileSchema(t)
	pool := harness.ApplicationPool()
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE brewmdm_instance_identity SET public_origin = 'https://control.example.test' WHERE singleton`); err != nil {
		t.Fatal(err)
	}
	owner := seedBrewfileOwner(ctx, t, harness, "owner")
	wrappingKey := sha256.Sum256([]byte("test-only Brewfile tap trust wrapping material"))
	provider, err := policy.NewStaticWrappingKeyProvider(1, wrappingKey[:])
	if err != nil {
		t.Fatal(err)
	}
	service := NewService(pool, policy.NewService(pool, provider, audit.NewPostgresAppender()))
	initial := activateTestBrewfile(ctx, t, service, owner, CreateInput{Name: "Fleet taps", Source: "tap \"example/tools\"\n"})
	if initial.CompiledPolicyRevision == nil {
		t.Fatal("initial Brewfile published no policy revision")
	}

	// Model an unsupported fleet baseline in the disposable database, not a
	// wire contract. The admission term from the real publication stays intact.
	var canonical string
	if err := pool.QueryRow(ctx, `SELECT convert_from(canonical_payload, 'UTF8') FROM policy_baselines WHERE revision=$1`, *initial.CompiledPolicyRevision).Scan(&canonical); err != nil {
		t.Fatal(err)
	}
	prefix, ok := strings.CutSuffix(canonical, "}")
	if !ok {
		t.Fatal("published baseline is not a JSON object")
	}
	unsupported := []byte(prefix + `,"tapTrust":[]}`)
	digest := sha256.Sum256(unsupported)
	var unsupportedRevision uint64
	if err := pool.QueryRow(ctx, `
		WITH inserted AS (
			INSERT INTO policy_baselines(id,revision,activated_by_owner_user_id,activated_at,signing_epoch,canonical_payload,canonical_payload_digest)
			SELECT $1,revision+1,activated_by_owner_user_id,activated_at,signing_epoch,$2,$3
			FROM policy_baselines WHERE revision=$4 RETURNING revision
		)
		UPDATE policy_state SET current_baseline_revision=inserted.revision
		FROM inserted WHERE singleton RETURNING current_baseline_revision`, uuid.New(), unsupported, digest[:], *initial.CompiledPolicyRevision).Scan(&unsupportedRevision); err != nil {
		t.Fatal(err)
	}
	draft, err := service.Create(ctx, owner, CreateInput{Name: "Fleet tools", Source: "brew \"zebra\"\n"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = service.Activate(ctx, owner, ActivateInput{
		ID: draft.ID, ExpectedRevision: unsupportedRevision,
		IdempotencyDigest: brewfileDigest("tap-trust-refusal"), RequestFingerprint: endpoint.RequestFingerprint(brewfileDigest("tap-trust-refusal-request")),
	})
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Brewfile activation over unnegotiated tap trust = %v, want unavailable", err)
	}
	var head uint64
	var compiled *int64
	if err := pool.QueryRow(ctx, `SELECT current_baseline_revision,compiled_policy_revision FROM policy_state CROSS JOIN brewfiles WHERE singleton AND id=$1`, draft.ID).Scan(&head, &compiled); err != nil {
		t.Fatal(err)
	}
	if head != unsupportedRevision || compiled != nil {
		t.Fatalf("refused activation changed fleet head to %d or compiled revision to %v", head, compiled)
	}
}

func TestSavedGroupBrewfileUsesScopedActivation(t *testing.T) {
	ctx, harness := context.Background(), startBrewfileSchema(t)
	owner := seedBrewfileOwner(ctx, t, harness, "owner")
	groupID := uuid.NewString()
	tx, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,'Test group',0,$2,clock_timestamp(),clock_timestamp())`, groupID, owner.UserID); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("test group membership"))
	if _, err := tx.Exec(ctx, `INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,'Test group',$2,$3,clock_timestamp())`, groupID, digest[:], owner.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `UPDATE device_groups SET current_revision=1 WHERE id=$1`, groupID); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	service := NewService(harness.ApplicationPool(), activationStub{})
	seedBrewfilePolicyRevision(ctx, t, harness, owner.UserID)
	created, err := service.Create(ctx, owner, CreateInput{Name: "Scoped", Source: "brew \"zebra\"\n", TargetGroup: &TargetGroup{GroupID: groupID, Revision: 1}})
	if err != nil {
		t.Fatal(err)
	}
	idempotency, fingerprint := brewfileDigest("scoped-idempotency"), brewfileDigest("scoped-fingerprint")
	if _, err := service.Activate(ctx, owner, ActivateInput{ID: created.ID, IdempotencyDigest: idempotency, RequestFingerprint: endpoint.RequestFingerprint(fingerprint)}); err != nil {
		t.Fatalf("scoped Activate() = %v", err)
	}
}

func TestScopedSelectorsDeliverOnlyToTheirEffectiveDevices(t *testing.T) {
	ctx, harness := context.Background(), startBrewfileSchema(t)
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE brewmdm_instance_identity SET public_origin = 'https://control.example.test' WHERE singleton`); err != nil {
		t.Fatal(err)
	}
	owner := seedBrewfileOwner(ctx, t, harness, "owner")
	wrappingKey := sha256.Sum256([]byte("test-only scoped Brewfile wrapping material"))
	provider, err := policy.NewStaticWrappingKeyProvider(1, wrappingKey[:])
	if err != nil {
		t.Fatal(err)
	}
	policyService := policy.NewService(harness.ApplicationPool(), provider, audit.NewPostgresAppender())
	service := NewService(harness.ApplicationPool(), policyService)

	fleet := activateTestBrewfile(ctx, t, service, owner, CreateInput{Name: "Fleet", Source: "brew \"fleet-only\"\n"})
	groupDevice := seedBrewfilePolicyDevice(ctx, t, harness, owner.UserID, "group device")
	outsideDevice := seedBrewfilePolicyDevice(ctx, t, harness, owner.UserID, "outside device")
	lowGroupID := seedBrewfileGroup(ctx, t, harness, owner.UserID, "Regional", []string{groupDevice.id})
	lowGroup := activateTestBrewfile(ctx, t, service, owner, CreateInput{Name: "Low priority group", Source: "brew \"low-only\"\n", TargetGroup: &TargetGroup{GroupID: lowGroupID, Revision: 1, Priority: 10}})
	groupID := seedBrewfileGroup(ctx, t, harness, owner.UserID, "Engineering", []string{groupDevice.id})
	group := activateTestBrewfile(ctx, t, service, owner, CreateInput{Name: "Group", Source: "brew \"group-only\"\n", TargetGroup: &TargetGroup{GroupID: groupID, Revision: 1, Priority: 20}})
	if _, err := service.Create(ctx, owner, CreateInput{Name: "Priority mismatch", Source: "brew \"wrong-priority\"\n", TargetGroup: &TargetGroup{GroupID: groupID, Revision: 1, Priority: 21}}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("same group with a different priority = %v, want invalid", err)
	}

	groupBundle := effectiveBrewfileBundle(ctx, t, policyService, groupDevice.token)
	outsideBundle := effectiveBrewfileBundle(ctx, t, policyService, outsideDevice.token)
	if got := groupBundle.Payload.Formulae.Required; !containsString(got, "homebrew/core/group-only") || containsString(got, "homebrew/core/low-only") {
		t.Fatalf("group device required = %#v, want only highest-priority scoped package", got)
	}
	if got := outsideBundle.Payload.Formulae.Required; containsString(got, "homebrew/core/group-only") || !containsString(got, "homebrew/core/fleet-only") {
		t.Fatalf("outside device required = %#v, want fleet only and no scoped package", got)
	}
	var outsideScopedBundles int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM policy_effective_bundles WHERE device_id=$1 AND baseline_revision=$2`, outsideDevice.id, *group.CompiledPolicyRevision).Scan(&outsideScopedBundles); err != nil || outsideScopedBundles != 0 {
		t.Fatalf("outside scoped signed bundles = %d, %v; want zero", outsideScopedBundles, err)
	}
	replacement := activateTestBrewfile(ctx, t, service, owner, CreateInput{Name: "Replacement group", Source: "brew \"replacement-only\"\n", TargetGroup: &TargetGroup{GroupID: groupID, Revision: 1, Priority: 20}})
	replacementBundle := effectiveBrewfileBundle(ctx, t, policyService, groupDevice.token)
	if got := replacementBundle.Payload.Formulae.Required; !containsString(got, "homebrew/core/replacement-only") || !containsString(got, "homebrew/core/group-only") || *replacement.CompiledPolicyRevision <= *group.CompiledPolicyRevision {
		t.Fatalf("same-selector declared union required = %#v revisions=%d/%d", got, *group.CompiledPolicyRevision, *replacement.CompiledPolicyRevision)
	}

	device := activateTestBrewfile(ctx, t, service, owner, CreateInput{Name: "Device", Source: "brew \"device-only\"\n", TargetDeviceID: &groupDevice.id})
	deviceBundle := effectiveBrewfileBundle(ctx, t, policyService, groupDevice.token)
	if got := deviceBundle.Payload.Formulae.Required; !containsString(got, "homebrew/core/device-only") || containsString(got, "homebrew/core/group-only") {
		t.Fatalf("device override required = %#v, want device selector to win", got)
	}

	// The list must still report the current head of each selector. A
	// replacement advances the older group row without changing the fleet
	// head or a per-device override.
	listed, err := service.List(ctx, owner)
	if err != nil || len(listed) != 5 {
		t.Fatalf("list returned %d rows: %v", len(listed), err)
	}
	heads := map[string]uint64{lowGroup.ID: *lowGroup.CompiledPolicyRevision, fleet.ID: *fleet.CompiledPolicyRevision, group.ID: *replacement.CompiledPolicyRevision, replacement.ID: *replacement.CompiledPolicyRevision, device.ID: *device.CompiledPolicyRevision}
	for _, item := range listed {
		if item.CurrentPolicyRevision != heads[item.ID] {
			t.Errorf("%s head = %d, want %d", item.Name, item.CurrentPolicyRevision, heads[item.ID])
		}
	}
	for _, activated := range []Set{fleet, group, replacement, device} {
		history, err := service.History(ctx, owner, activated.ID)
		if err != nil {
			t.Fatal(err)
		}
		if activated.ID == group.ID && (len(history) != 1 || history[0].ApplicationState != "unknown" || history[0].ApplicationReason != nil || history[0].ApplicationAt != nil || history[0].ApplicationSeenAt != nil) {
			t.Fatalf("group delivery history = %#v, want the actually delivered device with unknown application state", history)
		}
	}
}

func TestEqualPriorityOverlappingGroupActivationRefusesBeforePublication(t *testing.T) {
	ctx, harness := context.Background(), startBrewfileSchema(t)
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE brewmdm_instance_identity SET public_origin = 'https://control.example.test' WHERE singleton`); err != nil {
		t.Fatal(err)
	}
	owner := seedBrewfileOwner(ctx, t, harness, "owner")
	wrappingKey := sha256.Sum256([]byte("test-only conflict wrapping material"))
	provider, err := policy.NewStaticWrappingKeyProvider(1, wrappingKey[:])
	if err != nil {
		t.Fatal(err)
	}
	policyService := policy.NewService(harness.ApplicationPool(), provider, audit.NewPostgresAppender())
	service := NewService(harness.ApplicationPool(), policyService)
	activateTestBrewfile(ctx, t, service, owner, CreateInput{Name: "Fleet fallback", Source: "brew \"fleet-only\"\n"})
	device := seedBrewfilePolicyDevice(ctx, t, harness, owner.UserID, "overlap device")
	firstGroup := seedBrewfileGroup(ctx, t, harness, owner.UserID, "Engineering", []string{device.id})
	secondGroup := seedBrewfileGroup(ctx, t, harness, owner.UserID, "London", []string{device.id})
	activateTestBrewfile(ctx, t, service, owner, CreateInput{Name: "Engineering policy", Source: "brew \"engineering-only\"\n", TargetGroup: &TargetGroup{GroupID: firstGroup, Revision: 1, Priority: 10}})
	second, err := service.Create(ctx, owner, CreateInput{Name: "London policy", Source: "brew \"london-only\"\n", TargetGroup: &TargetGroup{GroupID: secondGroup, Revision: 1, Priority: 10}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = service.Activate(ctx, owner, ActivateInput{ID: second.ID, IdempotencyDigest: brewfileDigest("equal-priority"), RequestFingerprint: endpoint.RequestFingerprint(brewfileDigest("equal-priority-fingerprint"))})
	var conflict *SelectorConflictError
	matchedConflict := errors.As(err, &conflict)
	groupsMatch := conflict != nil && ((conflict.FirstGroupID == firstGroup && conflict.SecondGroupID == secondGroup && conflict.FirstGroupName == "Engineering" && conflict.SecondGroupName == "London") || (conflict.FirstGroupID == secondGroup && conflict.SecondGroupID == firstGroup && conflict.FirstGroupName == "London" && conflict.SecondGroupName == "Engineering"))
	if !matchedConflict || conflict.DeviceID != device.id || !groupsMatch {
		t.Fatalf("Activate() conflict = %#v, %v", conflict, err)
	}
	var compiled *int64
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT compiled_policy_revision FROM brewfiles WHERE id=$1`, second.ID).Scan(&compiled); err != nil || compiled != nil {
		t.Fatalf("refused Brewfile compiled revision = %v, %v", compiled, err)
	}
	var publications int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM policy_scoped_activations WHERE group_id=$1`, secondGroup).Scan(&publications); err != nil || publications != 0 {
		t.Fatalf("refused scoped publications = %d, %v", publications, err)
	}
	var baselines int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM policy_baselines`).Scan(&baselines); err != nil || baselines != 2 {
		t.Fatalf("refused activation baseline count = %d, %v; want fleet and first group only", baselines, err)
	}
}

func TestFleetBrewfileUsesSignedPolicyServiceAndADeviceEnrolledLaterConverges(t *testing.T) {
	ctx, harness := context.Background(), startBrewfileSchema(t)
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE brewmdm_instance_identity SET public_origin = 'https://control.example.test' WHERE singleton`); err != nil {
		t.Fatalf("bind test public origin: %v", err)
	}
	owner := seedBrewfileOwner(ctx, t, harness, "owner")
	wrappingKey := sha256.Sum256([]byte("test-only brewfile policy wrapping material"))
	provider, err := policy.NewStaticWrappingKeyProvider(1, wrappingKey[:])
	if err != nil {
		t.Fatal(err)
	}
	policyService := policy.NewService(harness.ApplicationPool(), provider, audit.NewPostgresAppender())
	service := NewService(harness.ApplicationPool(), policyService)
	created, err := service.Create(ctx, owner, CreateInput{Name: "Post-enrollment policy", Source: "brew \"zebra\"\n"})
	if err != nil {
		t.Fatal(err)
	}
	idempotency, fingerprint := brewfileDigest("signed-idempotency"), brewfileDigest("signed-fingerprint")
	activated, err := service.Activate(ctx, owner, ActivateInput{ID: created.ID, ExpectedRevision: 0, IdempotencyDigest: idempotency, RequestFingerprint: endpoint.RequestFingerprint(fingerprint)})
	if err != nil || activated.Policy.Status != policy.ActivationStatusActivated {
		t.Fatalf("signed Activate() = %#v, %v", activated, err)
	}

	deviceID, keyID, challengeID, sessionID := uuid.NewString(), uuid.NewString(), uuid.NewString(), uuid.NewString()
	token := sha256.Sum256([]byte("post-activation-device-session-" + sessionID))
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix) VALUES($1,'post-activation device','test','active',$2,clock_timestamp(),'macos','/opt/homebrew')`, deviceID, owner.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_keys(id,device_id,generation,public_key,status,created_at) VALUES($1,$2,1,$3,'active',clock_timestamp())`, keyID, deviceID, []byte("post-activation-key-"+keyID)); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_authentication_challenges(id,device_id,key_id,challenge_digest,body_digest,purpose,status,issued_at,expires_at,consumed_at) VALUES($1,$2,$3,$4,$5,'device-session','consumed',clock_timestamp(),clock_timestamp()+interval '5 minutes',clock_timestamp())`, challengeID, deviceID, keyID, []byte("challenge"), []byte("body")); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_sessions(id,device_id,key_id,authentication_challenge_id,token_digest,status,created_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,$3,$4,$5,'active',clock_timestamp(),clock_timestamp(),clock_timestamp()+make_interval(secs=>$6),clock_timestamp()+make_interval(secs=>$7))`, sessionID, deviceID, keyID, challengeID, token[:], int64(deviceauthv2.DeviceAuthenticationV2DeviceSessionIdleLifetimeSeconds), int64(deviceauthv2.DeviceAuthenticationV2DeviceSessionAbsoluteLifetimeSeconds)); err != nil {
		t.Fatal(err)
	}
	transport, err := policyService.Effective(ctx, endpoint.SessionTokenDigest(token[:]))
	if err != nil {
		t.Fatalf("Effective(new device) = %v", err)
	}
	bundle, err := protocol.DecodeEffectivePolicyTransportV2(transport)
	if err != nil || bundle.DeviceID != deviceID || len(bundle.Payload.Formulae.Required) != 1 || bundle.Payload.Formulae.Required[0] != "homebrew/core/zebra" {
		t.Fatalf("new-device signed bundle = %#v, %v", bundle, err)
	}
	if activated.Policy.Revision > uint64(^uint64(0)>>1) {
		t.Fatalf("activated policy revision is not representable: %d", activated.Policy.Revision)
	}
	baselineRevision := int64(activated.Policy.Revision) // #nosec G115 -- explicitly bounded above.
	var bundles int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM policy_effective_bundles WHERE device_id=$1 AND baseline_revision=$2`, deviceID, baselineRevision).Scan(&bundles); err != nil || bundles != 1 {
		t.Fatalf("new-device convergence bundles=%d err=%v", bundles, err)
	}
}

type activationStub struct{}

func (activationStub) ActivateInTx(context.Context, pgx.Tx, policy.ActivationRequest) (policy.ActivationReceipt, error) {
	return policy.ActivationReceipt{Status: policy.ActivationStatusActivated, PolicyID: uuid.NewString(), Revision: 1, ActivatedAt: time.Now().UTC(), ActivatedByOwnerUserID: uuid.NewString()}, nil
}
func (activationStub) ActivateScopedInTx(context.Context, pgx.Tx, policy.ScopedActivationRequest) (policy.ActivationReceipt, error) {
	return policy.ActivationReceipt{Status: policy.ActivationStatusActivated, PolicyID: uuid.NewString(), Revision: 1, ActivatedAt: time.Now().UTC(), ActivatedByOwnerUserID: uuid.NewString()}, nil
}

type activationRecorder struct{ calls int }

func (stub *activationRecorder) ActivateInTx(context.Context, pgx.Tx, policy.ActivationRequest) (policy.ActivationReceipt, error) {
	stub.calls++
	return policy.ActivationReceipt{Status: policy.ActivationStatusActivated, PolicyID: uuid.NewString(), Revision: 1, ActivatedAt: time.Now().UTC(), ActivatedByOwnerUserID: uuid.NewString()}, nil
}
func (stub *activationRecorder) ActivateScopedInTx(context.Context, pgx.Tx, policy.ScopedActivationRequest) (policy.ActivationReceipt, error) {
	stub.calls++
	return policy.ActivationReceipt{Status: policy.ActivationStatusActivated, PolicyID: uuid.NewString(), Revision: 1, ActivatedAt: time.Now().UTC(), ActivatedByOwnerUserID: uuid.NewString()}, nil
}
func brewfileDigest(value string) endpoint.IdempotencyDigest {
	sum := sha256.Sum256([]byte(value))
	return endpoint.IdempotencyDigest(sum[:])
}

type brewfilePolicyDevice struct {
	id    string
	token endpoint.SessionTokenDigest
}

func seedBrewfilePolicyDevice(ctx context.Context, t *testing.T, harness *testdb.Harness, ownerID, name string) brewfilePolicyDevice {
	t.Helper()
	deviceID, keyID, challengeID, sessionID := uuid.NewString(), uuid.NewString(), uuid.NewString(), uuid.NewString()
	token := sha256.Sum256([]byte("scoped-device-session-" + sessionID))
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix) VALUES($1,$2,'test','active',$3,clock_timestamp(),'macos','/opt/homebrew')`, deviceID, name, ownerID); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_keys(id,device_id,generation,public_key,status,created_at) VALUES($1,$2,1,$3,'active',clock_timestamp())`, keyID, deviceID, []byte("scoped-key-"+keyID)); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_authentication_challenges(id,device_id,key_id,challenge_digest,body_digest,purpose,status,issued_at,expires_at,consumed_at) VALUES($1,$2,$3,$4,$5,'device-session','consumed',clock_timestamp(),clock_timestamp()+interval '5 minutes',clock_timestamp())`, challengeID, deviceID, keyID, []byte("challenge"), []byte("body")); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_sessions(id,device_id,key_id,authentication_challenge_id,token_digest,status,created_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,$3,$4,$5,'active',clock_timestamp(),clock_timestamp(),clock_timestamp()+make_interval(secs=>$6),clock_timestamp()+make_interval(secs=>$7))`, sessionID, deviceID, keyID, challengeID, token[:], int64(deviceauthv2.DeviceAuthenticationV2DeviceSessionIdleLifetimeSeconds), int64(deviceauthv2.DeviceAuthenticationV2DeviceSessionAbsoluteLifetimeSeconds)); err != nil {
		t.Fatal(err)
	}
	return brewfilePolicyDevice{id: deviceID, token: endpoint.SessionTokenDigest(token[:])}
}

func seedBrewfileGroup(ctx context.Context, t *testing.T, harness *testdb.Harness, ownerID, name string, deviceIDs []string) string {
	t.Helper()
	groupID := uuid.NewString()
	digest := sha256.Sum256([]byte(name))
	tx, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,$2,0,$3,clock_timestamp(),clock_timestamp())`, groupID, name, ownerID); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,$2,$3,$4,clock_timestamp())`, groupID, name, digest[:], ownerID); err != nil {
		t.Fatal(err)
	}
	for _, deviceID := range deviceIDs {
		if _, err := tx.Exec(ctx, `INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id) VALUES($1,1,$2)`, groupID, deviceID); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE device_groups SET current_revision=1 WHERE id=$1`, groupID); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return groupID
}

func activateTestBrewfile(ctx context.Context, t *testing.T, service *Service, owner auth.Session, input CreateInput) Set {
	t.Helper()
	created, err := service.Create(ctx, owner, input)
	if err != nil {
		t.Fatalf("create %s: %v", input.Name, err)
	}
	digest := brewfileDigest("activate-" + created.ID)
	receipt, err := service.Activate(ctx, owner, ActivateInput{ID: created.ID, ExpectedRevision: created.CurrentPolicyRevision, IdempotencyDigest: digest, RequestFingerprint: endpoint.RequestFingerprint(brewfileDigest("fingerprint-" + created.ID))})
	if err != nil {
		t.Fatalf("activate %s: %v", input.Name, err)
	}
	return receipt.Brewfile
}

func effectiveBrewfileBundle(ctx context.Context, t *testing.T, service *policy.Service, token endpoint.SessionTokenDigest) protocol.EffectivePolicyBundleV2 {
	t.Helper()
	transport, err := service.Effective(ctx, token)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := protocol.DecodeEffectivePolicyTransportV2(transport)
	if err != nil {
		t.Fatal(err)
	}
	return bundle
}

func containsString(values []string, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}

func seedBrewfilePolicyRevision(ctx context.Context, t *testing.T, harness *testdb.Harness, ownerID string) {
	t.Helper()
	var instanceID string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT instance_id::text FROM brewmdm_instance_identity WHERE singleton=true`).Scan(&instanceID); err != nil {
		t.Fatal(err)
	}
	publicKey := make([]byte, 65)
	fingerprint := sha256.Sum256([]byte("brewfile test root"))
	nonce, ciphertext, tag := make([]byte, 12), make([]byte, 32), make([]byte, 16)
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO policy_signing_roots(epoch,instance_id,public_key,public_key_fingerprint,wrapping_key_version,nonce,ciphertext,tag,state,created_at) VALUES(1,$1,$2,$3,1,$4,$5,$6,'active',clock_timestamp())`, instanceID, publicKey, fingerprint[:], nonce, ciphertext, tag); err != nil {
		t.Fatal(err)
	}
	payload := []byte(`{"schemaRevision":"brewmdm.effective-policy/v2"}`)
	digest := sha256.Sum256(payload)
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO policy_baselines(id,revision,activated_by_owner_user_id,activated_at,signing_epoch,canonical_payload,canonical_payload_digest) VALUES($1,1,$2,clock_timestamp(),1,$3,$4)`, uuid.NewString(), ownerID, payload, digest[:]); err != nil {
		t.Fatal(err)
	}
}

func seedBrewfileOwner(ctx context.Context, t *testing.T, harness *testdb.Harness, role string) auth.Session {
	t.Helper()
	userID, sessionID, identityID := uuid.NewString(), uuid.NewString(), uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state,created_at) VALUES ($1,'active',clock_timestamp()) RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, userID, role); err != nil {
		t.Fatal(err)
	}
	testdb.SeedStartupBoundIdentity(ctx, t, harness.ApplicationPool(), identityID, userID)
	token, csrf := sha256.Sum256([]byte("token-"+sessionID)), sha256.Sum256([]byte("csrf-"+sessionID))
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO sessions(id,user_id,scope,oidc_identity_id,token_digest,csrf_digest,fresh_at,created_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,$5,clock_timestamp(),clock_timestamp(),clock_timestamp(),clock_timestamp()+make_interval(secs=>$6),clock_timestamp()+make_interval(secs=>$7))`, sessionID, userID, identityID, token[:], csrf[:], int64(browserauth.BrowserAuthGeneralSessionIdleLifetimeSeconds), int64(browserauth.BrowserAuthGeneralSessionAbsoluteLifetimeSeconds)); err != nil {
		t.Fatal(err)
	}
	return auth.Session{ID: sessionID, UserID: userID, Scope: authz.GeneralSession}
}

func startBrewfileSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	entries, err := os.ReadDir("../../db/schema")
	if err != nil {
		t.Fatal(err)
	}
	files := fstest.MapFS{}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") {
			continue
		}
		data, err := os.ReadFile(filepath.Join("../../db/schema", entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		files[entry.Name()] = &fstest.MapFile{Data: data}
	}
	// Load the complete canonical schema, including transitive ownership and
	// fleet-apply dependencies, rather than a fragment-number approximation.
	// BuildSQLOnly gives the test the same ordered SQL surface that integration
	// will embed, without taking ownership of the shared digest artifact.
	source, err := appschema.BuildSQLOnly(files)
	if err != nil {
		t.Fatal(err)
	}
	return testdb.StartWithSchema(t, source)
}

var _ fs.FS = fstest.MapFS{}
var _ = sort.Strings

// A group's first Brewfile gives it its priority, which is audited once.
func TestBrewfileGroupPriorityIsAudited(t *testing.T) {
	ctx, harness := context.Background(), startBrewfileSchema(t)
	owner := seedBrewfileOwner(ctx, t, harness, "owner")
	group := seedBrewfileGroup(ctx, t, harness, owner.UserID, "Prioritised", nil)
	service := NewService(harness.ApplicationPool(), activationStub{})
	for _, name := range []string{"First", "Second"} {
		if _, err := service.Create(ctx, owner, CreateInput{Name: name, Source: "brew \"zebra\"\n", TargetGroup: &TargetGroup{GroupID: group, Revision: 1}}); err != nil {
			t.Fatal(err)
		}
	}
	var events int
	var actor, changes string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*),COALESCE(min(actor_user_id::text),''),COALESCE(min(data->>'changes'),'')
		FROM audit_events WHERE event_type='device-group.updated' AND subject_id=$1`, group).Scan(&events, &actor, &changes); err != nil {
		t.Fatal(err)
	}
	if events != 1 || actor != owner.UserID || changes != `["priority"]` {
		t.Fatalf("priority events = %d by %q changing %q", events, actor, changes)
	}
}
