package upgradesafety

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"testing"
	"testing/fstest"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	protocol "github.com/m7kni/brewmdm-protocol/go/upgradesafety"
)

func TestReportStoresChainReplayAndCurrentProjection(t *testing.T) {
	ctx := context.Background()
	harness := startUpgradeSafetySchema(t)
	device := uuid.New()
	if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO managed_endpoints (id,name,endpoint_update_variant,status,created_at) VALUES ($1,'upgrade-safety-test','test','active',clock_timestamp())`, device); err != nil {
		t.Fatal(err)
	}
	initial := testStatus(t, device, 0, nil, protocol.StateV1Evaluating, 0)
	service := NewService(harness.ApplicationPool(), offerResolver{}, startVerifier{})
	first := reportStatus(ctx, t, service, device, initial)
	if first.Replayed || first.Receipt.Sequence != 0 || first.Receipt.AcceptedState != protocol.StateV1Evaluating {
		t.Fatalf("initial report = %#v", first)
	}
	replay := reportStatus(ctx, t, service, device, initial)
	if !replay.Replayed || replay.Receipt != first.Receipt {
		t.Fatalf("replay = %#v, want original %#v", replay, first.Receipt)
	}
	conflicting := initial
	conflicting.ObservedAt++
	_, recalculated, err := protocol.StatusDigestV1(conflicting)
	if err != nil {
		t.Fatal(err)
	}
	conflicting.StatusDigest = recalculated
	rawConflict, err := json.Marshal(conflicting)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Report(ctx, device.String(), rawConflict); !errors.Is(err, ErrConflict) {
		t.Fatalf("same coordinate with changed canonical content = %v, want conflict", err)
	}
	next := testStatus(t, device, 1, &initial.StatusDigest, protocol.StateV1DeferredBlockingProcess, 1)
	second := reportStatus(ctx, t, service, device, next)
	if second.Replayed || second.Receipt.Sequence != 1 {
		t.Fatalf("next report = %#v", second)
	}
	projection, err := service.List(ctx, device.String())
	if err != nil || len(projection) != 1 {
		t.Fatalf("List() = %#v, %v", projection, err)
	}
	if projection[0].DeferralID != next.DeferralID || projection[0].State != protocol.StateV1DeferredBlockingProcess || projection[0].DeferralCount != 1 || projection[0].PackageIdentity != "homebrew/core/hello" {
		t.Fatalf("projection = %#v", projection[0])
	}
}

func TestReportRefusesBindingMismatchWithoutProjectionMutation(t *testing.T) {
	ctx := context.Background()
	harness := startUpgradeSafetySchema(t)
	device := uuid.New()
	if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO managed_endpoints (id,name,endpoint_update_variant,status,created_at) VALUES ($1,'upgrade-safety-reject','test','active',clock_timestamp())`, device); err != nil {
		t.Fatal(err)
	}
	status := testStatus(t, device, 0, nil, protocol.StateV1Evaluating, 0)
	service := NewService(harness.ApplicationPool(), rejectResolver{}, startVerifier{})
	raw, err := json.Marshal(status)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Report(ctx, device.String(), raw); !errors.Is(err, ErrConflict) {
		t.Fatalf("Report() error = %v, want conflict", err)
	}
	projection, err := service.List(ctx, device.String())
	if err != nil || len(projection) != 0 {
		t.Fatalf("List() after refusal = %#v, %v", projection, err)
	}
}

type offerResolver struct{}

func (offerResolver) ResolveUpgradeSafetyOffer(_ context.Context, status Status) (OfferBinding, error) {
	return OfferBinding{InstanceID: status.InstanceID, DeviceID: status.DeviceID, OperationID: status.OperationID, DeliveryAttemptID: status.DeliveryAttemptID, OfferDigest: status.OfferDigest, EffectiveRevision: status.PolicyIdentity.EffectiveRevision, EnvelopeDigest: status.PolicyIdentity.AuthenticatedEnvelopeDigest, PackageKind: status.Package.Kind, PackageIdentity: status.Package.Identity, TargetVersion: status.TargetVersion, RequirementID: status.UpgradeRequirementID, DeadlineAt: status.DeadlineAt}, nil
}

type rejectResolver struct{}

func (rejectResolver) ResolveUpgradeSafetyOffer(context.Context, Status) (OfferBinding, error) {
	return OfferBinding{}, nil
}

type startVerifier struct{}

func (startVerifier) VerifyOrdinaryStartReceipt(context.Context, Status) error { return nil }

func reportStatus(ctx context.Context, t *testing.T, service *Service, device uuid.UUID, status Status) ReportResult {
	t.Helper()
	raw, err := json.Marshal(status)
	if err != nil {
		t.Fatal(err)
	}
	result, err := service.Report(ctx, device.String(), raw)
	if err != nil {
		t.Fatalf("Report() error = %v", err)
	}
	return result
}

func testStatus(t *testing.T, device uuid.UUID, sequence uint64, previous *string, state protocol.StateV1, count uint64) Status {
	t.Helper()
	value := Status{
		SchemaID: protocol.StatusSchemaIDV1, ProtocolVersion: protocol.ProtocolVersion, DeferralID: "10000000-0000-4000-8000-000000000001", Sequence: sequence, PreviousStatusDigest: previous,
		InstanceID: "20000000-0000-4000-8000-000000000001", DeviceID: device.String(), OperationID: "30000000-0000-4000-8000-000000000001", DeliveryAttemptID: "40000000-0000-4000-8000-000000000001", OfferDigest: digest("offer"),
		PolicyIdentity: protocol.PolicyIdentityV1{EffectiveRevision: 7, AuthenticatedEnvelopeDigest: digest("policy")}, Package: protocol.PackageReferenceV1{Kind: "formula", Identity: "homebrew/core/hello"}, TargetVersion: "2.12.3", UpgradeRequirementID: "50000000-0000-4000-8000-000000000001",
		DeadlineDisposition: protocol.DeadlineDispositionV1NotReached, State: state, DeferralCount: count, ObservedAt: 1_700_000_000,
	}
	if state == protocol.StateV1DeferredBlockingProcess {
		processes := []protocol.ObservedBlockingProcessV1{{Kind: "bundle-identifier", Value: "com.example.Hello"}}
		count := uint64(len(processes))
		next := uint64(1_700_000_060)
		value.ObservedBlockingProcesses, value.ObservedBlockingProcessCount, value.NextEvaluationAt = &processes, &count, &next
	}
	_, calculated, err := protocol.StatusDigestV1(value)
	if err != nil {
		t.Fatal(err)
	}
	value.StatusDigest = calculated
	if !protocol.ValidStatusV1(value) {
		t.Fatalf("invalid fixture: %#v", value)
	}
	return value
}

func digest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func startUpgradeSafetySchema(t *testing.T) *testdb.Harness {
	t.Helper()
	files := fstest.MapFS{}
	for _, name := range []string{"000000000000_common.sql", "000000000010_crypto.sql", "000000000020_auth.sql", "000000000040_endpoint_device.sql", "000000000162_upgrade_safety_deferrals.sql", "000000001175_upgrade_safety_terminal_replay_expiry.sql"} {
		content, err := os.ReadFile("../../db/schema/" + name) // #nosec G304 -- static test-owned names.
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		files[name] = &fstest.MapFile{Data: content, Mode: fs.FileMode(0o600)}
	}
	source, err := schema.Build(files)
	if err != nil {
		t.Fatal(err)
	}
	return testdb.StartWithSchema(t, source)
}
