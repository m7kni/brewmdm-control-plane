package command

import (
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/availabilityindex"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	"github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestLinuxFormulaInstall(t *testing.T) {
	testLinuxFormulaOperation(t, protocol.HomebrewPolicyOperationV1Install)
}

func TestLinuxFormulaUpgrade(t *testing.T) {
	testLinuxFormulaOperation(t, protocol.HomebrewPolicyOperationV1Upgrade)
}

func TestLinuxFormulaUninstall(t *testing.T) {
	testLinuxFormulaOperation(t, protocol.HomebrewPolicyOperationV1Uninstall)
}

func testLinuxFormulaOperation(t *testing.T, operation protocol.HomebrewPolicyOperationV1) {
	t.Helper()
	t.Parallel()
	ctx, h := t.Context(), startOperationSchema(t)
	policies, owner, session, device, oldSession, _ := seedLivePolicyEndpoint(ctx, t, h)
	store := NewStore(h.ApplicationPool())
	old := DeviceBinding{EndpointID: device.endpointID, KeyID: device.keyID, SessionID: oldSession}
	input := operationCreateInput(owner, session, []string{device.endpointID}, "linux-"+string(operation))
	input.Operation = operation
	download := operation != protocol.HomebrewPolicyOperationV1Uninstall
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := h.MigrationPool().Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`UPDATE managed_endpoints SET platform='linux',homebrew_prefix='/home/linuxbrew/.linuxbrew' WHERE id=$1`, device.endpointID)
	exec(`WITH observation AS (
		INSERT INTO device_fact_observations(id,device_id,collected_at,accepted_at,content_digest,facts)
		VALUES(gen_random_uuid(),$1,now(),now(),$2,'{"hardware":{"architecture":"arm64"}}')
		RETURNING *)
		INSERT INTO device_fact_heads(device_id,observation_id,collected_at,accepted_at) SELECT device_id,id,collected_at,accepted_at FROM observation`, device.endpointID, digestBytes("linux-facts"))
	snapshot := uuid.New()
	exec(`INSERT INTO catalogue_availability_baseline_snapshots(id,generator_format,generated_at,source_as_of,payload_digest,freshness_state,complete,activated_at)
		VALUES($1,'test',now(),now(),$2,'fresh',true,now())`, snapshot, digestBytes("linux-bottles"))
	exec(`INSERT INTO catalogue_availability_baseline_state VALUES(true,$1,now())`, snapshot)
	exec(`INSERT INTO catalogue_availability_baseline_rows(snapshot_id,package_kind,package_identity,platform,architecture,status,bottle_tag)
		VALUES($1,'formula',$2,'linux','arm64','bottle','arm64_linux')`, snapshot, input.Target.Identity)

	refuse := func(label string, req CreateInput) {
		t.Helper()
		if _, err := store.Create(ctx, req); !errors.Is(err, ErrConflict) {
			t.Fatalf("%s: Create = %v, want conflict", label, err)
		}
	}
	refuse("ordinary session", input)
	capable := old
	id, token := seedOperationDeviceSessionToken(ctx, t, h, device)
	capable.SessionID = id
	// Model a second authenticated session for the same key. Only this
	// session presented the executor claim.
	reader := deviceauthv2.LinuxFormulaReaderCapabilitiesV11()
	exec(`UPDATE device_authentication_challenges SET reader_capabilities=$2::text[],consumed_at=now()
		WHERE id=(SELECT authentication_challenge_id FROM device_sessions WHERE id=$1)`, id, reader)
	exec(`UPDATE device_sessions SET reader_capabilities=$2::text[] WHERE id=$1`, id, reader)
	if _, err := policies.Effective(ctx, token); err != nil {
		t.Fatalf("Linux policy: %v", err)
	}
	exec(`UPDATE device_sessions SET idle_expires_at=created_at+interval '1 microsecond' WHERE id=$1`, id)
	refuse("expired capable session", input)
	exec(`UPDATE device_sessions SET idle_expires_at=absolute_expires_at WHERE id=$1`, id)
	if download {
		exec(`UPDATE catalogue_availability_baseline_rows SET architecture='x86_64' WHERE snapshot_id=$1`, snapshot)
		refuse("wrong architecture", input)
		exec(`UPDATE catalogue_availability_baseline_rows SET architecture='arm64' WHERE snapshot_id=$1`, snapshot)
		limits, err := availabilityindex.LimitsV1()
		if err != nil {
			t.Fatal(err)
		}
		exec(`UPDATE catalogue_availability_baseline_snapshots SET source_as_of=$2 WHERE id=$1`, snapshot, time.Now().Add(-limits.StaleAfter-time.Hour))
		refuse("stale bottle", input)
		exec(`UPDATE catalogue_availability_baseline_snapshots SET source_as_of=now() WHERE id=$1`, snapshot)
	} else {
		// A formula may disappear from the catalogue before it is removed.
		exec(`DELETE FROM catalogue_availability_baseline_rows WHERE snapshot_id=$1`, snapshot)
	}
	other := input
	other.Target.Identity = "sl"
	if _, err := store.Create(ctx, other); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unqualified identity: %v, want invalid", err)
	}
	other = input
	other.Operation = protocol.HomebrewPolicyOperationV1Uninstall
	other.Target.Kind = protocol.HomebrewPackageKindV1Cask
	refuse("cask", other)
	mac := seedOperationEndpoint(ctx, t, h, owner)
	other = input
	other.TargetEndpointIDs = []string{device.endpointID, mac.endpointID}
	refuse("mixed fleet", other)

	created, err := store.Create(ctx, input)
	if err != nil {
		t.Fatalf("create Linux %s: %v", operation, err)
	}
	if replay, err := store.Create(ctx, input); err != nil || !replay.Replayed || replay.Request.OperationID != created.Request.OperationID {
		t.Fatalf("create replay: %v", err)
	}
	noOffer := func(label string, binding DeviceBinding) {
		t.Helper()
		if _, err := store.NextOffer(ctx, binding); !errors.Is(err, ErrNotFound) {
			t.Fatalf("%s: NextOffer = %v, want no work", label, err)
		}
	}
	noOffer("ordinary session", old)
	offer, err := store.NextOffer(ctx, capable)
	if err != nil || offer.OperationID != created.Request.OperationID || offer.Operation != input.Operation || offer.Target != input.Target {
		t.Fatalf("poll Linux %s: %v", operation, err)
	}
	noOffer("resume with ordinary session", old)
	journal := encodedDigest("linux-received")
	ack := protocol.OperationAcknowledgementRequestV1{
		OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationAcknowledgementRequestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion},
		OperationID:     offer.OperationID, DeliveryAttemptID: offer.DeliveryAttemptID, OfferDigest: offer.OfferDigest, JournalDigest: journal, AcknowledgedAt: testUnixNow(),
	}
	if _, err := store.Acknowledge(ctx, old, ack); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("ordinary acknowledgement: %v", err)
	}
	if _, err := store.Acknowledge(ctx, capable, ack); err != nil {
		t.Fatal(err)
	}
	noOffer("resume acknowledged with ordinary session", old)
	if resumed, err := store.NextOffer(ctx, capable); err != nil || resumed.OfferDigest != offer.OfferDigest {
		t.Fatalf("resume: %v", err)
	}
	start := operationStart(offer, journal, offer.PolicyIdentity, "linux-pre")
	if _, err := store.Start(ctx, old, start); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("ordinary start: %v", err)
	}
	if download {
		exec(`UPDATE catalogue_availability_baseline_rows SET status='no-bottle',bottle_tag=NULL WHERE snapshot_id=$1`, snapshot)
		noOffer("bottle withdrawn", capable)
		if _, err := store.Start(ctx, capable, start); !errors.Is(err, ErrConflict) {
			t.Fatalf("start after bottle withdrawal: %v", err)
		}
		exec(`UPDATE catalogue_availability_baseline_rows SET status='bottle',bottle_tag='arm64_linux' WHERE snapshot_id=$1`, snapshot)
	}
	receipt, err := store.Start(ctx, capable, start)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Start(ctx, old, start); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("ordinary start replay: %v", err)
	}
	if replay, err := store.Start(ctx, capable, start); err != nil || replay != receipt {
		t.Fatalf("start replay: %v", err)
	}
	post := encodedDigest("linux-post")
	report := seedContainmentReport(ctx, t, h, device.endpointID, offer, receipt.PolicyIdentity, start.PreStateDigest, &post, protocol.HomebrewContainmentOutcomeV1ExecutedContained)
	result := protocol.OperationResultV1{
		OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationResultV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion},
		OperationID:     offer.OperationID, DeliveryAttemptID: offer.DeliveryAttemptID, OfferDigest: offer.OfferDigest,
		JournalDigest: encodedDigest("linux-completed"), PostStateDigest: &post, ContainmentReportDigest: report, CompletedAt: testUnixNow(),
		OutputManifest: protocol.OperationOutputManifestV1{
			OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationOutputManifestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion},
			Disposition:     "not-captured", ChunkDigests: []string{}, AggregateDigest: encodedBytesDigest(nil),
		},
	}
	for _, binding := range []DeviceBinding{capable, old} {
		if got, err := store.AcceptResult(ctx, binding, result); err != nil || got.TargetState != "succeeded" {
			t.Fatalf("result or replay: %v, %v", got.TargetState, err)
		}
	}
	view, err := store.Read(ctx, ReadInput{OwnerUserID: owner, SessionID: session, OperationID: offer.OperationID, PageItems: operationReadTestPageItems})
	if err != nil || len(view.Targets) != 1 || view.Targets[0].State != TargetSucceeded {
		t.Fatalf("owner readback: %v", err)
	}
	var creations, terminal int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FILTER (WHERE event_type='operation.created'),
		count(*) FILTER (WHERE event_type='operation.target.terminal') FROM audit_events`).Scan(&creations, &terminal); err != nil || creations != 1 || terminal != 1 {
		t.Fatalf("audit created=%d terminal=%d: %v", creations, terminal, err)
	}
	cancel := operationCreateInput(owner, session, input.TargetEndpointIDs, "linux-cancel")
	cancel.Operation = operation
	next, err := store.Create(ctx, cancel)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Cancel(ctx, CancelInput{OwnerUserID: owner, SessionID: session, OperationID: next.Request.OperationID, IdempotencyDigest: digestBytes("linux-cancel"), RequestFingerprint: digestBytes("cancel-request")}); err != nil {
		t.Fatal(err)
	}
	noOffer("cancelled", capable)
}
