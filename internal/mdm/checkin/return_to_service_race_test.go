package checkin

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/micromdm/nanomdm/test/protocol"
	"github.com/micromdm/plist"
)

func TestReturnToServiceConcurrentAndTerminalPlans(t *testing.T) {
	f := newPolicyFixture(t)
	transport, cert, id := f.device(t, "concurrent")
	f.eligible(t, "concurrent")
	plan := f.plan(t, id, "concurrent", cert, true)
	replies := make(chan signedReply, 2)
	var start sync.WaitGroup
	start.Add(1)
	for range 2 {
		go func() { start.Wait(); replies <- runSignedCheckin(f.ctx, transport, rtsRequest("concurrent")) }()
	}
	start.Done()
	enabled := 0
	for range 2 {
		reply := <-replies
		var root map[string]any
		if err := plist.Unmarshal(reply.body, &root); err != nil {
			t.Fatal(err)
		}
		yes := root["ReturnToService"].(map[string]any)["Enabled"].(bool)
		requireRTS(t, reply, yes)
		if yes {
			enabled++
		}
	}
	if enabled != 1 {
		t.Fatalf("R4 concurrent true answers=%d want1", enabled)
	}
	f.reason(t, id, "already-consumed")

	for _, state := range []string{"revoked", "voided", "expired"} {
		t.Run(state, func(t *testing.T) {
			next := f.plan(t, id, "concurrent", cert, true)
			if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_return_to_service_plans SET state=$2,terminal_at=clock_timestamp() WHERE id=$1`, next, state); err != nil {
				t.Fatal(err)
			}
			// Authoring/revocation owns immediate destruction of terminal secrets.
			if _, err := f.h.MigrationPool().Exec(f.ctx, `DELETE FROM mdm_return_to_service_wifi WHERE plan_id=$1`, next); err != nil {
				t.Fatal(err)
			}
			requireRTS(t, runSignedCheckin(f.ctx, transport, rtsRequest("concurrent")), false)
			f.reason(t, id, state)
		})
	}
	_ = plan
	next := f.plan(t, id, "concurrent", cert, true)
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_return_to_service_plans SET expires_at=clock_timestamp()-interval '1 millisecond' WHERE id=$1`, next); err != nil {
		t.Fatal(err)
	}
	// An already-expired plan must refuse before opening secrets. Make an
	// incorrect premature custody call observable even if final SQL also refuses.
	restoreCustody := f.corruptCustody(t)
	requireRTS(t, runSignedCheckin(f.ctx, transport, rtsRequest("concurrent")), false)
	restoreCustody()
	f.reason(t, id, "expired")
	var wifi int
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT count(*) FROM mdm_return_to_service_wifi WHERE plan_id=$1`, next).Scan(&wifi); err != nil || wifi != 0 {
		t.Fatalf("expired Wi-Fi not destroyed: %d %v", wifi, err)
	}
	// This fixture is strictly past expiry (DB clock minus1ms), not an observed
	// exact-equality timestamp. Equality refusal follows the inspected <=/> SQL
	// predicates; this case supplies elapsed-expiry behavior, not that witness.
	t.Log("R4 single winner; R5 terminal/encountered-expired exact false with destroyed Wi-Fi")
}

func TestReturnToServiceAuthenticateVoidsAndRollsBack(t *testing.T) {
	for _, entry := range []string{"legacy", "certificate"} {
		t.Run(entry, func(t *testing.T) {
			f := newPolicyFixture(t)
			_, cert, id := f.device(t, "void-plan")
			f.eligible(t, "void-plan")
			plan := f.plan(t, id, "void-plan", cert, true)
			replacement, replacementCertificate := issuedSuccessorTransport(t, f.h, f.server, cert)
			before := f.snapshot(t, plan)
			lifecycle := lifecycleSnapshot(t, f.h, "void-plan")
			if _, err := f.h.MigrationPool().Exec(f.ctx, `CREATE FUNCTION rts_fail_void() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.event_type='mdm.return-to-service.voided' THEN RAISE EXCEPTION 'synthetic invalidation audit fault'; END IF; RETURN NEW; END $$; CREATE TRIGGER rts_fail_void BEFORE INSERT ON audit_events FOR EACH ROW EXECUTE FUNCTION rts_fail_void()`); err != nil {
				t.Fatal(err)
			}
			apply := func() error {
				if entry == "legacy" {
					return NewPostgresService(f.service.pool, nil).Authenticate(f.ctx, raceAuthenticate("void-plan"))
				}
				return f.service.AuthenticateWithCertificate(f.ctx, replacementCertificate, raceAuthenticate("void-plan"))
			}
			if err := apply(); err == nil {
				t.Fatal("Authenticate invalidation fault unexpectedly committed")
			}
			if !bytes.Equal(before, f.snapshot(t, plan)) || !bytes.Equal(lifecycle, lifecycleSnapshot(t, f.h, "void-plan")) {
				t.Fatal("Authenticate invalidation rollback lost custody/lifecycle")
			}
			if _, err := f.h.MigrationPool().Exec(f.ctx, `DROP TRIGGER rts_fail_void ON audit_events`); err != nil {
				t.Fatal(err)
			}
			if err := apply(); err != nil {
				t.Fatal(err)
			}
			var state string
			var wifi int
			if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT state,(SELECT count(*) FROM mdm_return_to_service_wifi WHERE plan_id=$1) FROM mdm_return_to_service_plans WHERE id=$1`, plan).Scan(&state, &wifi); err != nil || state != "voided" || wifi != 0 {
				t.Fatalf("Authenticate %s state=%s wifi=%d err=%v", entry, state, wifi, err)
			}
			if entry == "certificate" {
				requireSignedStatus(f.ctx, t, replacement, raceToken(t, "void-plan", "again"), 200)
				// Reauthentication clears projected ADE provenance (BMC-0330); reseed
				// the synthetic eligibility so the voided plan is what refuses RTS.
				f.eligible(t, "void-plan")
				requireRTS(t, runSignedCheckin(f.ctx, replacement, rtsRequest("void-plan")), false)
				f.reason(t, id, "voided")
			}
		})
	}
}

func TestReturnToServiceRequestSignerRaceAndApprovedDigest(t *testing.T) {
	f := newPolicyFixture(t)
	a, certA, id := f.device(t, "signer-race")
	f.eligible(t, "signer-race")
	oldPlan := f.plan(t, id, "signer-race", certA, true)
	paused := &pauseSignerService{PostgresService: f.service, digest: sha256.Sum256(certA.Raw), authorized: make(chan struct{}), resume: make(chan struct{})}
	paused.armed.Store(true)
	verifier, err := mdmboundary.NewSignatureVerifier(0)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(NewHandler(HandlerConfig{Verifier: verifier, Service: paused}))
	defer server.Close()
	// Retain the real old signing key while changing only the local destination.
	// protocol.WithMDMURLs is a public option function, not a verifier mock.
	// Configure the existing transport without touching its identity provider.
	setPolicyTransportURL(a, server.URL)
	pending := make(chan signedReply, 1)
	go func() { pending <- runSignedCheckin(f.ctx, a, rtsRequest("signer-race")) }()
	select {
	case <-paused.authorized:
	case <-f.ctx.Done():
		t.Fatal(f.ctx.Err())
	}
	b, certB := issuedSuccessorTransport(t, f.h, f.server, certA)
	requireSignedStatus(f.ctx, t, b, raceAuthenticate("signer-race"), 200)
	requireSignedStatus(f.ctx, t, b, raceToken(t, "signer-race", "new"), 200)
	f.eligible(t, "signer-race")
	successor := f.plan(t, id, "signer-race", certB, true)
	before := f.snapshot(t, successor)
	close(paused.resume)
	select {
	case reply := <-pending:
		requirePolicyEmpty(t, reply, 400)
	case <-f.ctx.Done():
		t.Fatal(f.ctx.Err())
	}
	if !bytes.Equal(before, f.snapshot(t, successor)) {
		t.Fatal("preauthorized superseded request consumed successor plan")
	}
	var oldState string
	if err = f.h.ApplicationPool().QueryRow(f.ctx, `SELECT state FROM mdm_return_to_service_plans WHERE id=$1`, oldPlan).Scan(&oldState); err != nil || oldState != "voided" {
		t.Fatal("old approval not voided")
	}
	requireRTS(t, runSignedCheckin(f.ctx, b, rtsRequest("signer-race")), true)
	// Isolate plan/request digest equality with a CURRENT authorized signer and
	// a deliberately stale approved digest, not a decoder/auth failure proxy.
	stale := f.plan(t, id, "signer-race", certA, true)
	before = f.custodySnapshot(t, stale)
	requireRTS(t, runSignedCheckin(f.ctx, b, rtsRequest("signer-race")), false)
	f.reason(t, id, "digest-mismatch")
	var state string
	var wifi int
	if err = f.h.ApplicationPool().QueryRow(f.ctx, `SELECT state,(SELECT count(*) FROM mdm_return_to_service_wifi WHERE plan_id=$1) FROM mdm_return_to_service_plans WHERE id=$1`, stale).Scan(&state, &wifi); err != nil || state != "approved" || wifi != 1 {
		t.Fatal("digest mismatch consumed stale approval")
	}
	if !bytes.Equal(before, f.custodySnapshot(t, stale)) {
		t.Fatal("digest mismatch changed full approval/custody snapshot")
	}
}

func TestReturnToServiceFinalTransitionRechecksExpiry(t *testing.T) {
	f := newPolicyFixture(t)
	transport, cert, id := f.device(t, "final-expiry")
	f.eligible(t, "final-expiry")
	plan := f.plan(t, id, "final-expiry", cert, true)
	// Retain the original two-second expiry, but wait on the actual native
	// channel barrier AFTER production static preparation, not a fake opener.
	expires := time.Now().Add(2 * time.Second)
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_return_to_service_plans SET expires_at=$2 WHERE id=$1`, plan, expires); err != nil {
		t.Fatal(err)
	}
	blocker, err := f.h.MigrationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = blocker.Rollback(f.ctx) }()
	if err = lockMDMDeviceChannel(f.ctx, blocker, "final-expiry"); err != nil {
		t.Fatal(err)
	}
	pending := make(chan signedReply, 1)
	go func() { pending <- runSignedCheckin(f.ctx, transport, rtsRequest("final-expiry")) }()
	waitChannelWait(t, f.h, contenderReturned("signed request", pending))
	timer := time.NewTimer(time.Until(expires.Add(30 * time.Millisecond)))
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-f.ctx.Done():
		t.Fatal(f.ctx.Err())
	}
	if err = blocker.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case reply := <-pending:
		requireRTS(t, reply, false)
	case <-f.ctx.Done():
		t.Fatal(f.ctx.Err())
	}
	f.reason(t, id, "expired")
	var state string
	var wifi int
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT state,(SELECT count(*) FROM mdm_return_to_service_wifi WHERE plan_id=$1) FROM mdm_return_to_service_plans WHERE id=$1`, plan).Scan(&state, &wifi); err != nil || state != "expired" || wifi != 0 {
		t.Fatalf("final expiry state=%s wifi=%d err=%v", state, wifi, err)
	}
}

// Test-only transport rerouting uses the public option; the real CMS signer is
// unchanged and never exported into an artifact.
func setPolicyTransportURL(transport *protocol.Transport, base string) {
	protocol.WithMDMURLs(base+"/mdm/v1/connect", base+"/mdm/v1/checkin")(transport)
}

// A local SQL clock fixture supplies a measured exact equality, rather than a
// elapsed wall-clock approximation. Only this consumer's pool uses the fixture
// search path; migration and production pools keep pg_catalog.clock_timestamp.
func TestReturnToServiceExpiryClockBoundaries(t *testing.T) {
	f := newPolicyFixture(t)
	transport, cert, id := f.device(t, "clock-boundary")
	f.eligible(t, "clock-boundary")
	var instant time.Time
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT clock_timestamp()`).Scan(&instant); err != nil {
		t.Fatal(err)
	}
	instant = instant.Truncate(time.Microsecond)
	if _, err := f.h.MigrationPool().Exec(f.ctx, `CREATE TABLE rts_synthetic_clock(instant timestamptz NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.MigrationPool().Exec(f.ctx, `CREATE FUNCTION public.clock_timestamp() RETURNS timestamptz LANGUAGE sql AS 'SELECT instant FROM public.rts_synthetic_clock'; GRANT SELECT ON rts_synthetic_clock TO brewmdm_app; GRANT EXECUTE ON FUNCTION public.clock_timestamp() TO brewmdm_app`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.MigrationPool().Exec(f.ctx, `INSERT INTO rts_synthetic_clock VALUES($1)`, instant); err != nil {
		t.Fatal(err)
	}
	config := f.h.ApplicationPool().Config()
	config.ConnConfig.RuntimeParams["search_path"] = "public,pg_catalog"
	pool, err := pgxpool.NewWithConfig(f.ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	f.usePool(t, pool)
	for _, tc := range []struct {
		name      string
		remaining time.Duration
		enabled   bool
	}{{"above", time.Microsecond, true}, {"equal", 0, false}, {"below", -time.Microsecond, false}} {
		instant = instant.Add(time.Second)
		if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE rts_synthetic_clock SET instant=$1`, instant); err != nil {
			t.Fatal(err)
		}
		t.Run(tc.name, func(t *testing.T) {
			plan := f.plan(t, id, "clock-boundary", cert, true)
			if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_return_to_service_plans SET approved_at=$2,expires_at=$3 WHERE id=$1`, plan, instant.Add(-time.Second), instant.Add(tc.remaining)); err != nil {
				t.Fatal(err)
			}
			var observedNow, observedExpiry time.Time
			if err := pool.QueryRow(f.ctx, `SELECT clock_timestamp(),expires_at FROM mdm_return_to_service_plans WHERE id=$1`, plan).Scan(&observedNow, &observedExpiry); err != nil {
				t.Fatal(err)
			}
			if observedExpiry.Sub(observedNow) != tc.remaining {
				t.Fatal("synthetic database clock did not supply requested boundary")
			}
			// A missing early expiry guard must hit real custody and return503, even if
			// final conditional consume still prevents a true response.
			t.Logf("observed SQL expiry minus clock=%s", observedExpiry.Sub(observedNow))
			restoreCustody := func() {}
			if !tc.enabled {
				restoreCustody = f.corruptCustody(t)
			}
			requireRTS(t, runSignedCheckin(f.ctx, transport, rtsRequest("clock-boundary")), tc.enabled)
			restoreCustody()
			if !tc.enabled {
				f.reason(t, id, "expired")
			}
			t.Logf("measured SQL expiry minus clock=%s; signed HTTP enabled=%v", tc.remaining, tc.enabled)
		})
	}
	// Same exact-clock fixture crosses expiry while the actual channel barrier
	// blocks consumption; a pre-wait view cannot authorize a later expired plan.
	plan := f.plan(t, id, "clock-boundary", cert, true)
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_return_to_service_plans SET approved_at=$2,expires_at=$3 WHERE id=$1`, plan, instant.Add(-time.Second), instant.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	blocker, err := f.h.MigrationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = blocker.Rollback(f.ctx) }()
	if err := lockMDMDeviceChannel(f.ctx, blocker, "clock-boundary"); err != nil {
		t.Fatal(err)
	}
	pending := make(chan signedReply, 1)
	go func() { pending <- runSignedCheckin(f.ctx, transport, rtsRequest("clock-boundary")) }()
	waitChannelWait(t, f.h, contenderReturned("signed request", pending))
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE rts_synthetic_clock SET instant=$1`, instant.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	restoreCustody := f.corruptCustody(t)
	if err := blocker.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case reply := <-pending:
		requireRTS(t, reply, false)
	case <-f.ctx.Done():
		t.Fatal(f.ctx.Err())
	}
	restoreCustody()
	f.reason(t, id, "expired")
	f.scanPolicyOutputs(t)
}

func TestReturnToServiceConcurrentWithoutSecrets(t *testing.T) {
	f := newPolicyFixture(t)
	plainTransport, plainCert, plainID := f.device(t, "concurrent-plain")
	f.eligible(t, "concurrent-plain")
	f.plan(t, plainID, "concurrent-plain", plainCert, false)
	replies := make(chan signedReply, 2)
	ready := make(chan struct{})
	for range 2 {
		go func() { <-ready; replies <- runSignedCheckin(f.ctx, plainTransport, rtsRequest("concurrent-plain")) }()
	}
	close(ready)
	enabled := 0
	for range 2 {
		reply := <-replies
		if reply.err != nil || reply.status != 200 {
			t.Fatalf("R4 concurrent no-secret reply status=%d bytes=%d err=%v want200", reply.status, len(reply.body), reply.err)
		}
		var envelope map[string]any
		if err := plist.Unmarshal(reply.body, &envelope); err != nil {
			t.Fatal(err)
		}
		yes := envelope["ReturnToService"].(map[string]any)["Enabled"].(bool)
		requireRTS(t, reply, yes)
		if yes {
			enabled++
		}
	}
	if enabled != 1 {
		t.Fatalf("R4 concurrent no-secret true answers=%d want1", enabled)
	}
	f.reason(t, plainID, "already-consumed")
}

// A competing consumer can terminalise the SAME plan after this request's
// metadata discovery read it approved and before its preparation reads the
// plan. That is the native already-consumed negative, never a refusal (BMC-0329).
func TestReturnToServiceConsumedBetweenDiscoveryAndPreparation(t *testing.T) {
	f := newPolicyFixture(t)
	transport, cert, id := f.device(t, "prepare-window")
	f.eligible(t, "prepare-window")
	plan := f.plan(t, id, "prepare-window", cert, false)
	competing := make(chan error, 1)
	// Only preparation's selector carries the enrolment-present parameter.
	f.queries.arm("p.device_channel_id=$2 AND $3::boolean", func(context.Context) {
		body := sha256.Sum256([]byte("competing consumer"))
		tag, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_return_to_service_plans SET state='consumed',terminal_at=clock_timestamp(),consumed_body_sha256=$2 WHERE id=$1 AND state='approved'`, plan, body[:])
		if err == nil && tag.RowsAffected() != 1 {
			err = fmt.Errorf("competing consume rows=%d", tag.RowsAffected())
		}
		competing <- err
	})
	reply := runSignedCheckin(f.ctx, transport, rtsRequest("prepare-window"))
	select {
	case err := <-competing:
		if err != nil {
			t.Fatalf("competing consume: %v", err)
		}
	default:
		t.Fatal("competing consume never ran inside the preparation window")
	}
	requireRTS(t, reply, false)
	f.reason(t, id, "already-consumed")
	f.scanPolicyOutputs(t)
}
