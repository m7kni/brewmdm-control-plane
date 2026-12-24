package pkgcatalogue_test

import (
	"bytes"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestSetupProgressEvidencePolicyDeliveryPhase(t *testing.T) {
	t.Parallel()
	for _, phase := range []struct {
		name    string
		readers []string
	}{
		{"activation-time projection", []string{}},
		{"fetch-time projection", []string{deviceauthv2.UpgradeSafetyReaderCapabilityV1}},
	} {
		t.Run(phase.name, func(t *testing.T) {
			for _, first := range []struct {
				name      string
				contended bool
			}{{"current", false}, {"contended", true}} {
				t.Run(first.name, func(t *testing.T) {
					f := newSetupEvidenceFixture(t)
					f.activatePolicy(t)
					f.exec(t, `UPDATE device_sessions SET reader_capabilities=$2 WHERE token_digest=$1`, f.token, phase.readers)
					verifySetupPolicyFirstDelivery(t, f, len(phase.readers) == 0, first.contended)
				})
			}
		})
	}
}

func verifySetupPolicyFirstDelivery(t *testing.T, f setupEvidenceFixture, reuse, contended bool) {
	t.Helper()
	app := f.h.ApplicationPool()
	var preissued uint64
	var signedAtActivation []byte
	var delivered bool
	if err := app.QueryRow(f.ctx, `SELECT b.effective_revision,b.transport,
		EXISTS(SELECT 1 FROM policy_delivery_records r WHERE r.endpoint_id=b.device_id)
		FROM policy_device_heads h JOIN policy_effective_bundles b
		ON b.device_id=h.device_id AND b.effective_revision=h.highest_effective_revision
		WHERE h.device_id=$1`, f.endpointID).Scan(&preissued, &signedAtActivation, &delivered); err != nil || preissued == 0 || delivered {
		t.Fatalf("expected an allocated revision but no delivery at activation; head=%d delivered=%t err=%v", preissued, delivered, err)
	}
	var generation uuid.UUID
	if err := app.QueryRow(f.ctx, `SELECT authentication_generation FROM mdm_devices WHERE device_channel_id=$1`, f.channel).Scan(&generation); err != nil {
		t.Fatal(err)
	}
	var lock pgx.Tx
	if contended {
		lock = f.lockChannel(t)
	}
	raw, err := f.policy.Effective(f.ctx, f.token)
	if err != nil {
		t.Fatalf("first authenticated fetch: %v", err)
	}
	bundle, err := protocol.DecodeEffectivePolicyTransportV2(raw)
	if err != nil {
		t.Fatal(err)
	}
	revision := bundle.EffectiveRevision
	wantRevision := preissued + 1
	if reuse {
		wantRevision = preissued
		if !bytes.Equal(raw, signedAtActivation) {
			t.Fatal("first fetch did not return the activation-time signed bytes")
		}
	}
	if bundle.DeviceID != f.endpointID.String() || revision != wantRevision {
		t.Fatalf("fixture did not separate reuse from allocation; activated=%d served=%d want=%d", preissued, revision, wantRevision)
	}
	f.wantEvidence(t, "first fetch is not policy acknowledgement or contact", nil, nil)
	var wantEnrolment, wantGeneration pgtype.UUID
	if !contended {
		wantEnrolment = pgtype.UUID{Bytes: f.enrolment, Valid: true}
		wantGeneration = pgtype.UUID{Bytes: generation, Valid: true}
	}
	checkDelivery := func() time.Time {
		t.Helper()
		var enrolment, gotGeneration pgtype.UUID
		var at time.Time
		if err := app.QueryRow(f.ctx, `SELECT setup_enrolment_id,setup_authentication_generation,delivered_at
			FROM policy_delivery_records WHERE endpoint_id=$1 AND effective_revision=$2`, f.endpointID, revision).Scan(&enrolment, &gotGeneration, &at); err != nil {
			t.Fatalf("read exact delivery: %v", err)
		}
		if enrolment != wantEnrolment || gotGeneration != wantGeneration {
			t.Errorf("delivery %d attribution = %v/%v, want %v/%v", revision, enrolment, gotGeneration, wantEnrolment, wantGeneration)
		}
		return at
	}
	checkReceipt := func(at time.Time) {
		t.Helper()
		var enrolment, gotGeneration pgtype.UUID
		if err := app.QueryRow(f.ctx, `SELECT setup_enrolment_id,setup_authentication_generation
			FROM policy_application_acknowledgements WHERE endpoint_id=$1 AND effective_revision=$2 AND received_at=$3 AND outcome='applied'`,
			f.endpointID, revision, at).Scan(&enrolment, &gotGeneration); err != nil {
			t.Fatalf("read exact applied receipt: %v", err)
		}
		if enrolment != wantEnrolment || gotGeneration != wantGeneration {
			t.Errorf("receipt for delivery %d at %v attribution = %v/%v, want %v/%v", revision, at, enrolment, gotGeneration, wantEnrolment, wantGeneration)
		}
	}
	firstAt := checkDelivery()
	if !contended {
		applied := f.receipt(t, setupAppliedReceipt(revision), "committed")
		checkReceipt(applied)
		f.wantEvidence(t, "first applied receipt is proven independently of contact", nil, &applied)
		return
	}
	// Release contention without rotating the generation. Even a new receipt
	// with no lifecycle change cannot make the first delivery attributable.
	if err := lock.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	if again := f.deliverPolicy(t); again != revision {
		t.Fatalf("refetch revision = %d, want %d", again, revision)
	}
	if again := checkDelivery(); !again.Equal(firstAt) {
		t.Fatalf("refetch changed first delivery time to %v, want %v", again, firstAt)
	}
	applied := f.receipt(t, setupAppliedReceipt(revision), "committed")
	checkReceipt(applied)
	f.wantEvidence(t, "refetch and new receipt cannot upgrade an unbound first delivery", nil, nil)
}
