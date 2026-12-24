package checkin

import (
	"bytes"
	"context"
	"crypto/sha256"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"

	"github.com/google/uuid"
	"github.com/micromdm/plist"
)

// Frozen negative-response policy: ineligible targets return Enabled=false
// without opening unused Wi-Fi/bootstrap material. The original RED is retained
// in evidence. An ineligible request has no use for the secrets, so a private
// witness that holds none of them preserves native ordering.
// Needed corrupt ciphertext remains an error, never permission to answer false.
func TestOwnedRTSPreservesIneligibleNegativeWithoutDecrypt(t *testing.T) {
	t.Parallel()
	graph := newOwnedCheckinGraph(t)
	f := graph.f
	requireSignedStatus(f.ctx, t, graph.transport, raceAuthenticate(f.channel), 200)
	requireSignedStatus(f.ctx, t, graph.transport, raceToken(t, f.channel, "negative-policy"), 200)
	var id uuid.UUID
	if err := f.pool.QueryRow(f.ctx, `SELECT id FROM mdm_enrolments WHERE normalised_id=$1`, f.channel).Scan(&id); err != nil {
		t.Fatal(err)
	}
	// No synthetic eligibility projection is installed: the target remains
	// genuinely ineligible under the existing production rtsEligible predicate.
	plan := f.plan(t, id, []byte("unused-ineligible-wifi"), false)
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_return_to_service_wifi SET tag=$2 WHERE plan_id=$1`, plan, make([]byte, 16)); err != nil {
		t.Fatal(err)
	}
	// Original no-opener branch is an actual pool-owned service control, not a
	// fake crypto result or raw transaction/savepoint success promoted to output.
	legacy := NewPostgresService(f.pool, nil)
	legacy.RequireIssuedIdentity()
	body, err := legacy.ReturnToServiceWithCertificate(f.ctx, f.cert, &ReturnToServiceRequest{UDID: f.channel})
	defer clear(body)
	var control struct{ ReturnToService struct{ Enabled bool } }
	if err != nil || plist.Unmarshal(body, &control) != nil || control.ReturnToService.Enabled {
		t.Fatal("native ineligible control no longer returns false", err)
	}
	// Real signed handler -> new closed owner must retain that same policy.
	requireRTS(t, runSignedCheckin(f.ctx, graph.transport, map[string]any{"MessageType": "ReturnToService", "UDID": f.channel}), false)
	// Neither E nor plan/ciphertext relations are dependencies of ineligibility.
	// Keep them unavailable while the real signed negative request completes.
	unused, err := f.h.MigrationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unused.Rollback(f.ctx) }()
	if _, err = unused.Exec(f.ctx, `SELECT 1 FROM instance_dek_envelopes FOR UPDATE; LOCK TABLE mdm_return_to_service_plans,mdm_return_to_service_wifi IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(f.ctx, 2*time.Second)
	reply := runSignedCheckin(ctx, graph.transport, map[string]any{"MessageType": "ReturnToService", "UDID": f.channel})
	cancel()
	requireRTS(t, reply, false)
	if err = unused.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	// Turn the same target genuinely eligible. Its selected corrupt Wi-Fi is
	// now needed: normal static preparation MUST fail, not emit a false reply.
	if _, err = f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_devices SET platform='ios',model_family='iPhone',operating_system='iOS',os_version='27.0' WHERE device_channel_id=$1`, f.channel); err != nil {
		t.Fatal(err)
	}
	if _, err = f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_enrolments SET ade=true,supervised=true WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	requirePolicyEmpty(t, runSignedCheckin(f.ctx, graph.transport, map[string]any{"MessageType": "ReturnToService", "UDID": f.channel}), 503)
}

func TestOwnedRTSPreferredPlanAppearsAfterSignedNegativeWait(t *testing.T) {
	f := newPolicyFixture(t)
	transport, cert, id := f.device(t, "preferred-wait")
	f.eligible(t, "preferred-wait")
	old := f.plan(t, id, "preferred-wait", cert, true)
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_return_to_service_plans SET state='voided',terminal_at=clock_timestamp() WHERE id=$1`, old); err != nil {
		t.Fatal(err)
	}
	// Old terminal ciphertext is unused. Preseal the future preferred plan BEFORE
	// the owner holds its one connection; fixture setup must not reacquire it.
	next := uuid.New()
	wifi := []byte("new-preferred-plan-wifi")
	sealed, err := f.custody.SealEndpointSecret(f.ctx, rtsWiFiRecordID(next).String(), wifi)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(wifi)
	var pid uint32
	if err = f.service.pool.QueryRow(f.ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	holder, err := f.h.MigrationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Rollback(f.ctx) }()
	if err = mdmboundary.LockDeviceChannel(f.ctx, holder, "preferred-wait"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(f.ctx, 6*time.Second)
	defer cancel()
	done := make(chan signedReply, 1)
	go func() { done <- runSignedCheckin(ctx, transport, rtsRequest("preferred-wait")) }()
	awaitOwnedPIDWait(f.ctx, t, f.h, pid, "pg_advisory_xact_lock", contenderReturned("signed request", done))
	if _, err = holder.Exec(f.ctx, `INSERT INTO mdm_return_to_service_plans(id,enrolment_id,device_channel_id,approved_certificate_sha256,approved_by,approved_session_id,approved_at,expires_at,app_preservation,wifi_sha256) SELECT $2,enrolment_id,device_channel_id,approved_certificate_sha256,approved_by,approved_session_id,clock_timestamp(),clock_timestamp()+interval '1 hour',true,$3 FROM mdm_return_to_service_plans WHERE id=$1`, old, next, digest[:]); err != nil {
		t.Fatal(err)
	}
	if _, err = holder.Exec(f.ctx, `INSERT INTO mdm_return_to_service_wifi(plan_id,record_id,dek_generation,aad_version,nonce,ciphertext,tag) VALUES($1,$2,1,1,$3,$4,$5)`, next, rtsWiFiRecordID(next), sealed.Nonce, sealed.Ciphertext, sealed.Tag); err != nil {
		t.Fatal(err)
	}
	if err = holder.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case reply := <-done:
		requirePolicyEmpty(t, reply, 400)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	var untouched bool
	if err = f.h.ApplicationPool().QueryRow(f.ctx, `SELECT state='approved' AND EXISTS(SELECT 1 FROM mdm_return_to_service_wifi WHERE plan_id=$1) AND NOT EXISTS(SELECT 1 FROM audit_events WHERE data->>'planId'=$1::text) FROM mdm_return_to_service_plans WHERE id=$1`, next).Scan(&untouched); err != nil || !untouched {
		t.Fatal("negative witness fell back to a new preferred plan", err)
	}
	// A NEW signed request may prepare that now-current plan normally.
	response := requireRTS(t, runSignedCheckin(f.ctx, transport, rtsRequest("preferred-wait")), true)
	if !bytes.Equal(response["ReturnToService"].(map[string]any)["WiFiProfileData"].([]byte), wifi) {
		t.Fatal("fresh request did not use its own preferred-plan preparation")
	}
}

func TestOwnedRTSNegativeBecomesPositiveAfterObservedWait(t *testing.T) {
	t.Parallel()
	graph := newOwnedCheckinGraph(t)
	f := graph.f
	requireSignedStatus(f.ctx, t, graph.transport, raceAuthenticate(f.channel), 200)
	requireSignedStatus(f.ctx, t, graph.transport, raceToken(t, f.channel, "negative-wait"), 200)
	blocker, err := f.h.MigrationPool().BeginTx(f.ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = blocker.Rollback(f.ctx) }()
	if err = mdmboundary.LockDeviceChannel(f.ctx, blocker, f.channel); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(f.ctx, 8*time.Second)
	defer cancel()
	done := make(chan signedReply, 1)
	go func() {
		done <- runSignedCheckin(ctx, graph.transport, map[string]any{"MessageType": "ReturnToService", "UDID": f.channel})
	}()
	waitChannelWait(t, f.h, contenderReturned("signed request", done))
	if _, err = blocker.Exec(f.ctx, `UPDATE mdm_devices SET platform='ios',model_family='iPhone',operating_system='iOS',os_version='27.0' WHERE device_channel_id=$1`, f.channel); err != nil {
		t.Fatal(err)
	}
	if _, err = blocker.Exec(f.ctx, `UPDATE mdm_enrolments SET ade=true,supervised=true WHERE device_channel_id=$1`, f.channel); err != nil {
		t.Fatal(err)
	}
	// No newly relevant plan/ciphertext read is allowed after that changed
	// target observation. An unopened plan relation is held unavailable.
	unused, err := f.h.MigrationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unused.Rollback(f.ctx) }()
	if _, err = unused.Exec(f.ctx, `LOCK TABLE mdm_return_to_service_plans IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	if err = blocker.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case reply := <-done:
		// Changed authority metadata is ErrUnauthenticated, whose existing
		// transport policy is400; it is not a needed-crypto availability error.
		requirePolicyEmpty(t, reply, 400)
	case <-ctx.Done():
		t.Fatal("changed-negative owner waited for newly relevant resource")
	}
}
