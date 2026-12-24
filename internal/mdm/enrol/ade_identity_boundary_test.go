package enrol

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"fmt"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adebridge"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adesync"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/checkin"
	wire "github.com/micromdm/nanomdm/mdm"
	"github.com/smallstep/scep"
)

func activateIdentityFixture(t *testing.T, f *identityFixture, certificate *x509.Certificate) {
	t.Helper()
	escrow, err := checkin.NewEscrowPreparation(f.pool, f.factory, f.factory.InstanceID())
	if err != nil {
		t.Fatal(err)
	}
	service, err := checkin.NewADEPostgresService(f.pool, f.core, f.prep, escrow)
	if err != nil {
		t.Fatal(err)
	}
	// Direct native owner calls establish the active maintenance precondition;
	// this is not claimed as a signed check-in HTTP or issuer qualification.
	auth := &wire.Authenticate{Enrollment: wire.Enrollment{UDID: "UDID"}}
	auth.Raw = []byte(`<?xml version="1.0"?><plist version="1.0"><dict><key>MessageType</key><string>Authenticate</string><key>UDID</key><string>UDID</string><key>SerialNumber</key><string>SERIAL</string></dict></plist>`)
	if err = service.AuthenticateWithCertificate(f.ctx, certificate, auth); err != nil {
		t.Fatal(err)
	}
	if err = service.TokenUpdateWithCertificate(f.ctx, certificate, &wire.TokenUpdate{Enrollment: wire.Enrollment{UDID: "UDID"}, Topic: "topic", PushMagic: "magic", Token: []byte{1}}); err != nil {
		t.Fatal(err)
	}
}
func requireSCEPRefusal(t *testing.T, code int, contentType string, body []byte) {
	t.Helper()
	if code == 200 || contentType == "application/x-pki-message" {
		t.Fatalf("refusal delivered SCEP success: %d %s", code, contentType)
	}
	if _, err := scep.ParsePKIMessage(body); err == nil {
		t.Fatal("tentative certificate CMS escaped refusal")
	}
}
func assertInitialIdentityRollback(t *testing.T, f *identityFixture) {
	t.Helper()
	var consumed bool
	var identities, links, events int
	var revision int
	err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT consumed_at IS NOT NULL,(SELECT count(*) FROM mdm_scep_identities),(SELECT count(*) FROM mdm_issued_profile_identities),(SELECT count(*) FROM mdm_ade_bridge_events WHERE kind='issued'),(SELECT revision FROM mdm_ade_enrolment_bridges WHERE challenge_sha256=$1) FROM mdm_scep_challenges WHERE digest=$1`, f.digest[:]).Scan(&consumed, &identities, &links, &events, &revision)
	if err != nil || consumed || identities != 0 || links != 0 || events != 0 || revision != 1 {
		t.Fatalf("partial initial SCEP escaped rollback: %v %d %d %d %d %v", consumed, identities, links, events, revision, err)
	}
}
func TestADESCEPRenewalNativeBoundaryWithoutInitialToken(t *testing.T) {
	t.Parallel()
	f := newIdentityFixture(t)
	first := f.issued(t)
	activateIdentityFixture(t, f, first)
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_instance_credentials SET expires_at=clock_timestamp()-interval '1 second' WHERE credential_kind='ade-token'`); err != nil {
		t.Fatal(err)
	}
	out := f.request(f.ctx, t, scep.RenewalReq, first, f.clientKey, "")
	if out.Code != 200 {
		t.Fatalf("active SCEP renewal depended on initial token: %d %s", out.Code, out.Body.String())
	}
	response, err := scep.ParsePKIMessage(out.Body.Bytes(), scep.WithCACerts(f.authority.chain()))
	if err != nil {
		t.Fatal(err)
	}
	if err = response.DecryptPKIEnvelope(first, f.clientKey); err != nil || response.Certificate == nil {
		t.Fatalf("renewal response certificate absent %v", err)
	}
	successor := sha256.Sum256(response.Certificate.Raw)
	predecessor := sha256.Sum256(first.Raw)
	var exact bool
	err = f.pool.QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM mdm_ade_bridge_renewals r JOIN mdm_issued_profile_identities p ON p.certificate_sha256=r.successor_certificate_sha256 JOIN mdm_ade_bridge_events e ON e.challenge_sha256=r.challenge_sha256 AND e.renewal_certificate_sha256=r.successor_certificate_sha256 WHERE r.successor_certificate_sha256=$1 AND r.predecessor_certificate_sha256=$2 AND p.challenge_sha256=$3 AND e.kind='renewed')`, successor[:], predecessor[:], f.digest[:]).Scan(&exact)
	if err != nil || !exact {
		t.Fatalf("SCEP renewal lacked same-lineage core history: %v", err)
	}
}
func TestADESCEPManualNativeOrigin(t *testing.T) {
	t.Parallel()
	f := newIdentityFixture(t)
	issuance, err := f.store.NewProfileIssuance(f.ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	// Explicit native manual issuance, not missing/errored ADE provenance.
	out := f.request(f.ctx, t, scep.PKCSReq, f.clientCert, f.clientKey, issuance.challenge)
	if out.Code != 200 {
		t.Fatalf("manual native SCEP refused: %d %s", out.Code, out.Body.String())
	}
	message, err := scep.ParsePKIMessage(out.Body.Bytes(), scep.WithCACerts(f.authority.chain()))
	if err != nil {
		t.Fatal(err)
	}
	if err = message.DecryptPKIEnvelope(f.clientCert, f.clientKey); err != nil || message.Certificate == nil {
		t.Fatalf("manual SCEP reply invalid: %v", err)
	}
	digest := sha256.Sum256(message.Certificate.Raw)
	challenge := sha256.Sum256([]byte(issuance.challenge))
	var exact bool
	err = f.pool.QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM mdm_issued_profile_identities i JOIN mdm_issued_profile_rights r USING(challenge_sha256) WHERE i.certificate_sha256=$1 AND i.challenge_sha256=$2 AND r.rights_mask=1) AND NOT EXISTS(SELECT 1 FROM mdm_ade_profile_provenance WHERE challenge_sha256=$2)`, digest[:], challenge[:]).Scan(&exact)
	if err != nil || !exact {
		t.Fatalf("manual provenance changed: %v", err)
	}
}

func TestADESCEPRenewalRejectsGenerationChangeAfterWait(t *testing.T) {
	t.Parallel()
	f := newIdentityFixture(t)
	first := f.issued(t)
	activateIdentityFixture(t, f, first)
	blocker, err := f.h.ApplicationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = blocker.Rollback(f.ctx) }()
	if err = mdmboundary.LockDeviceChannel(f.ctx, blocker, "UDID"); err != nil {
		t.Fatal(err)
	}
	var pid int
	if err = f.pool.QueryRow(f.ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- f.request(f.ctx, t, scep.RenewalReq, first, f.clientKey, "") }()
	waitIdentityLock(t, f, pid)
	if _, err = f.h.ApplicationPool().Exec(f.ctx, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id='UDID'`); err != nil {
		t.Fatal(err)
	}
	if err = blocker.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case out := <-done:
		requireSCEPRefusal(t, out.Code, out.Header().Get("Content-Type"), out.Body.Bytes())
	case <-f.ctx.Done():
		t.Fatal(f.ctx.Err())
	}
	var identities, renewals int
	if err = f.pool.QueryRow(f.ctx, `SELECT (SELECT count(*) FROM mdm_scep_identities),(SELECT count(*) FROM mdm_ade_bridge_renewals)`).Scan(&identities, &renewals); err != nil || identities != 1 || renewals != 0 {
		t.Fatalf("stale renewal persisted: %d %d %v", identities, renewals, err)
	}
}

func TestADESCEPConfigurationOriginalContextAndNoFallback(t *testing.T) {
	t.Parallel()
	f := newIdentityFixture(t)
	// Deliberately forge a full structural copy of this fresh, unused core,
	// retaining its ORIGINAL owner pointer. Test-only reflection avoids a
	// copylock assignment; no live mutex is copied, and the forged core must
	// be refused by constructor identity checks before its mutex is reached.
	copiedCore := new(adebridge.BridgeCore)
	reflect.ValueOf(copiedCore).Elem().Set(reflect.ValueOf(f.core).Elem())
	copiedPrep := *f.prep
	for _, pair := range []struct {
		core *adebridge.BridgeCore
		prep *ade.CredentialPreparation
	}{{nil, f.prep}, {f.core, nil}, {copiedCore, f.prep}, {f.core, &copiedPrep}} {
		if s, e := NewADEIdentityStore(f.pool, pair.core, pair.prep); e == nil || s != nil {
			t.Fatal("unclosed constructor accepted")
		}
	}
	foreign, e := ade.NewCredentialPreparation(f.pool, f.factory, f.factory.InstanceID())
	if e != nil {
		t.Fatal(e)
	}
	if s, e := NewADEIdentityStore(f.pool, f.core, foreign); e == nil || s != nil {
		t.Fatal("foreign preparer accepted")
	}
	copyStore := *f.store
	if _, e := LoadAuthority("/unreadable-test-path", "1", &copyStore); e == nil || e.Error() != "SCEP identity store unavailable" {
		t.Fatal("copied graph reached material loading")
	}
	out := f.request(context.Background(), t, scep.PKCSReq, f.clientCert, f.clientKey, f.challenge)
	requireSCEPRefusal(t, out.Code, out.Header().Get("Content-Type"), out.Body.Bytes())
	assertInitialIdentityRollback(t, f)
	cert, e := f.authority.issue(certificateRequest(t, f.clientKey, "managed-device", f.challenge))
	if e != nil {
		t.Fatal(e)
	}
	if ok, e := NewPostgresIdentityStore(f.pool).ConsumeAndRecord(f.ctx, f.challenge, cert); e == nil || ok {
		t.Fatal("legacy owner bypassed ADE")
	}
	if ok, e := f.store.Consume(f.ctx, f.challenge); e == nil || ok {
		t.Fatal("split consume bypassed owned initial")
	}
	if e := f.store.RecordCertificate(f.ctx, cert); e == nil {
		t.Fatal("split recorder bypassed owned initial")
	}
	if _, e = f.h.MigrationPool().Exec(f.ctx, `ALTER TABLE mdm_ade_profile_provenance RENAME TO hidden_component_provenance`); e != nil {
		t.Fatal(e)
	}
	out = f.request(f.ctx, t, scep.PKCSReq, f.clientCert, f.clientKey, f.challenge)
	requireSCEPRefusal(t, out.Code, out.Header().Get("Content-Type"), out.Body.Bytes())
	if _, e = f.h.MigrationPool().Exec(f.ctx, `ALTER TABLE hidden_component_provenance RENAME TO mdm_ade_profile_provenance`); e != nil {
		t.Fatal(e)
	}
	assertInitialIdentityRollback(t, f)
	f.issued(t)
	f.pool.Close()
	if _, e = NewADEIdentityStore(f.pool, f.core, f.prep); e != nil {
		t.Fatalf("constructor probed readiness: %v", e)
	}
}
func TestADESCEPInitialPostimageAndDeferredRollback(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, table, when, body string }{
		{"identity-binding", "mdm_scep_identities", "BEFORE", `NEW.revoked_at=clock_timestamp(); RETURN NEW;`},
		{"identity-expiry", "mdm_scep_identities", "BEFORE", `NEW.expires_at=NEW.expires_at+interval '1 second'; RETURN NEW;`},
		{"link-time", "mdm_issued_profile_identities", "BEFORE", `NEW.linked_at='infinity'::timestamptz; RETURN NEW;`},
		{"deferred", "mdm_issued_profile_identities", "AFTER", `RAISE EXCEPTION 'synthetic SCEP deferred failure';`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newIdentityFixture(t)
			constraint, deferred := "", ""
			if tc.when == "AFTER" {
				constraint = "CONSTRAINT "
				deferred = "DEFERRABLE INITIALLY DEFERRED "
			}
			_, err := f.h.MigrationPool().Exec(f.ctx, fmt.Sprintf(`CREATE FUNCTION scep_component_fault() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN %s END $$; CREATE %sTRIGGER scep_component_fault %s INSERT ON %s %sFOR EACH ROW EXECUTE FUNCTION scep_component_fault()`, tc.body, constraint, tc.when, tc.table, deferred))
			if err != nil {
				t.Fatal(err)
			}
			out := f.request(f.ctx, t, scep.PKCSReq, f.clientCert, f.clientKey, f.challenge)
			requireSCEPRefusal(t, out.Code, out.Header().Get("Content-Type"), out.Body.Bytes())
			assertInitialIdentityRollback(t, f)
			if _, err = f.h.MigrationPool().Exec(f.ctx, fmt.Sprintf(`DROP TRIGGER scep_component_fault ON %s; DROP FUNCTION scep_component_fault()`, tc.table)); err != nil {
				t.Fatal(err)
			}
			f.issued(t)
		})
	}
}
func waitIdentityLock(t *testing.T, f *identityFixture, pid int) {
	t.Helper()
	timer := time.NewTimer(3 * time.Second)
	defer timer.Stop()
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		var waiting bool
		if err := f.h.AdminPool().QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE pid=$1 AND wait_event_type='Lock')`, pid).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			return
		}
		select {
		case <-timer.C:
			t.Fatal("actual SCEP backend wait not observed")
		case <-f.ctx.Done():
			t.Fatal(f.ctx.Err())
		case <-ticker.C:
		}
	}
}
func TestADESCEPInitialCredentialExpiryAfterObservedWait(t *testing.T) {
	t.Parallel()
	f := newIdentityFixtureWithLifetime(t, 15*time.Second)
	blocker, err := f.h.ApplicationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = blocker.Rollback(f.ctx) }()
	if err = mdmboundary.LockDeviceChannel(f.ctx, blocker, "UDID"); err != nil {
		t.Fatal(err)
	}
	var pid int
	if err = f.pool.QueryRow(f.ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- f.request(f.ctx, t, scep.PKCSReq, f.clientCert, f.clientKey, f.challenge) }()
	waitIdentityLock(t, f, pid)
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		var expired bool
		if err = f.h.ApplicationPool().QueryRow(f.ctx, `SELECT clock_timestamp()>=expires_at FROM mdm_instance_credentials WHERE credential_kind='ade-token'`).Scan(&expired); err != nil {
			t.Fatal(err)
		}
		if expired {
			break
		}
		select {
		case <-f.ctx.Done():
			t.Fatal(f.ctx.Err())
		case <-ticker.C:
		}
	}
	if err = blocker.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case out := <-done:
		requireSCEPRefusal(t, out.Code, out.Header().Get("Content-Type"), out.Body.Bytes())
	case <-f.ctx.Done():
		t.Fatal(f.ctx.Err())
	}
	assertInitialIdentityRollback(t, f)
}

func TestADESCEPRenewalDeferredRollback(t *testing.T) {
	t.Parallel()
	f := newIdentityFixture(t)
	first := f.issued(t)
	activateIdentityFixture(t, f, first)
	_, err := f.h.MigrationPool().Exec(f.ctx, `CREATE FUNCTION renewal_component_fault() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'synthetic renewal final failure'; END $$; CREATE CONSTRAINT TRIGGER renewal_component_fault AFTER INSERT ON mdm_ade_bridge_renewals DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION renewal_component_fault()`)
	if err != nil {
		t.Fatal(err)
	}
	out := f.request(f.ctx, t, scep.RenewalReq, first, f.clientKey, "")
	requireSCEPRefusal(t, out.Code, out.Header().Get("Content-Type"), out.Body.Bytes())
	var identities, links, renewals, events int
	err = f.pool.QueryRow(f.ctx, `SELECT (SELECT count(*) FROM mdm_scep_identities),(SELECT count(*) FROM mdm_issued_profile_identities),(SELECT count(*) FROM mdm_ade_bridge_renewals),(SELECT count(*) FROM mdm_ade_bridge_events WHERE kind='renewed')`).Scan(&identities, &links, &renewals, &events)
	if err != nil || identities != 1 || links != 1 || renewals != 0 || events != 0 {
		t.Fatalf("partial renewal: %d %d %d %d %v", identities, links, renewals, events, err)
	}
	if _, err = f.h.MigrationPool().Exec(f.ctx, `DROP TRIGGER renewal_component_fault ON mdm_ade_bridge_renewals; DROP FUNCTION renewal_component_fault()`); err != nil {
		t.Fatal(err)
	}
	out = f.request(f.ctx, t, scep.RenewalReq, first, f.clientKey, "")
	if out.Code != 200 {
		t.Fatalf("restored renewal failed: %d %s", out.Code, out.Body.String())
	}
}

func TestADESCEPInitialWaitCancellationAndChangedOrigin(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"cancel", "origin-change"} {
		t.Run(mode, func(t *testing.T) {
			f := newIdentityFixture(t)
			blocker, err := f.h.ApplicationPool().Begin(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = blocker.Rollback(f.ctx) }()
			if err = mdmboundary.LockDeviceChannel(f.ctx, blocker, "UDID"); err != nil {
				t.Fatal(err)
			}
			var pid int
			if err = f.pool.QueryRow(f.ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(f.ctx)
			defer cancel()
			cert, err := f.authority.issue(certificateRequest(t, f.clientKey, "managed-device", f.challenge))
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				ok, e := f.store.ConsumeAndRecord(ctx, f.challenge, cert)
				if e == nil && !ok {
					e = ErrIdentityRefused
				}
				done <- e
			}()
			waitIdentityLock(t, f, pid)
			if mode == "cancel" {
				cancel()
			} else {
				// Complete a competing terminal transition without weakening prototype
				// constraints. The original discovery must refuse after its actual wait.
				tx, e := f.h.ApplicationPool().Begin(f.ctx)
				if e != nil {
					t.Fatal(e)
				}
				defer func() { _ = tx.Rollback(f.ctx) }()
				if _, e = tx.Exec(f.ctx, `INSERT INTO mdm_ade_bridge_events(challenge_sha256,revision,previous_revision,kind,state,reason,occurred_at) VALUES($1,2,1,'expired','expired','eligibility-lost',clock_timestamp())`, f.digest[:]); e != nil {
					t.Fatal(e)
				}
				if _, e = tx.Exec(f.ctx, `UPDATE mdm_ade_enrolment_bridges SET revision=2,state='expired',updated_at=(SELECT occurred_at FROM mdm_ade_bridge_events WHERE challenge_sha256=$1 AND revision=2) WHERE challenge_sha256=$1`, f.digest[:]); e != nil {
					t.Fatal(e)
				}
				if e = tx.Commit(f.ctx); e != nil {
					t.Fatal(e)
				}
				if e = blocker.Commit(f.ctx); e != nil {
					t.Fatal(e)
				}
			}
			select {
			case e := <-done:
				if e == nil {
					t.Fatal("stale/cancelled SCEP accepted")
				}
			case <-f.ctx.Done():
				t.Fatal(f.ctx.Err())
			}
			if mode == "cancel" {
				assertInitialIdentityRollback(t, f)
				if err = blocker.Rollback(f.ctx); err != nil {
					t.Fatal(err)
				}
				f.issued(t) // original cancellation released the single pool connection
			} else {
				var n int
				if err = f.h.ApplicationPool().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM mdm_scep_identities)+(SELECT count(*) FROM mdm_ade_bridge_events WHERE kind='issued')`).Scan(&n); err != nil || n != 0 {
					t.Fatal("stale origin issued", err)
				}
			}
		})
	}
}

// BMC-0340 (AC3): ADE SCEP issuance takes the sync-state fence before its
// device channel, lineage and challenge prefix (BMC-0338), because a sync or
// assignment writer holding the sync-state row clears enrolment rows at
// commit. While a writer holds that row, the waiting issuance must hold none
// of its prefix.
func TestADESCEPIssuanceTakesSyncFenceBeforePrefix(t *testing.T) {
	t.Parallel()
	f := newIdentityFixture(t)
	sync, err := f.h.MigrationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sync.Rollback(f.ctx) }()
	if _, err = sync.Exec(f.ctx, `SELECT 1 FROM mdm_ade_sync_state WHERE server_id='server' FOR UPDATE`); err != nil {
		t.Fatal(err)
	}
	var pid int
	if err = f.pool.QueryRow(f.ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- f.request(f.ctx, t, scep.PKCSReq, f.clientCert, f.clientKey, f.challenge) }()
	waitIdentityLock(t, f, pid)
	probe, err := f.h.MigrationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	var channelFree bool
	if err = probe.QueryRow(f.ctx, `SELECT pg_try_advisory_xact_lock(hashtextextended($1,0))`, "brewmdm.mdm-device-channel/v1:UDID").Scan(&channelFree); err != nil {
		t.Fatal(err)
	}
	_, challengeErr := probe.Exec(f.ctx, `SELECT 1 FROM mdm_scep_challenges WHERE digest=$1 FOR UPDATE NOWAIT`, f.digest[:])
	_ = probe.Rollback(f.ctx)
	if !channelFree || challengeErr != nil {
		t.Fatalf("ADE SCEP issuance waited on the sync-state row while holding its prefix: channel free=%v, challenge row lock=%v", channelFree, challengeErr)
	}
	if err = sync.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case out := <-done:
		if out.Code != 200 {
			t.Fatalf("issuance after the sync committed: status=%d body=%s", out.Code, out.Body.String())
		}
	case <-f.ctx.Done():
		t.Fatal(f.ctx.Err())
	}
}

func TestADERefusalRequiresMatchingIssuedIdentity(t *testing.T) {
	t.Parallel()
	f := newIdentityFixture(t)
	cert := f.issued(t)
	escrow, err := checkin.NewEscrowPreparation(f.pool, f.factory, f.factory.InstanceID())
	if err != nil {
		t.Fatal(err)
	}
	service, err := checkin.NewADEPostgresService(f.pool, f.core, f.prep, escrow)
	if err != nil {
		t.Fatal(err)
	}
	attempt := func(udid, serial string) {
		t.Helper()
		auth := &wire.Authenticate{Enrollment: wire.Enrollment{UDID: udid}}
		auth.Raw = []byte(fmt.Sprintf(`<?xml version="1.0"?><plist version="1.0"><dict><key>MessageType</key><string>Authenticate</string><key>UDID</key><string>%s</string><key>SerialNumber</key><string>%s</string></dict></plist>`, udid, serial))
		if service.AuthenticateWithCertificate(f.ctx, cert, auth) == nil {
			t.Fatal("unexpected admission")
		}
	}
	attempt("OTHER", "SERIAL")
	attempt("UDID", "OTHER")
	var count int
	if err = f.pool.QueryRow(f.ctx, `SELECT count(*) FROM mdm_ade_device_refusals`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("unproved assertion attributed: %d %v", count, err)
	}
	invalidateADEAssignment(t, f)
	attempt("UDID", "SERIAL")
	waitDeviceRefusal(t, f.pool, "SERIAL", "authenticate", "bridge-assignment-unproven")
	var exact bool
	if err = f.pool.QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM mdm_ade_device_refusals WHERE server_id='server' AND serial_number='SERIAL' AND stage='authenticate' AND cause='bridge-assignment-unproven' AND refused_at<=clock_timestamp()) AND EXISTS(SELECT 1 FROM mdm_ade_enrolment_bridges WHERE state='reserved') AND NOT EXISTS(SELECT 1 FROM mdm_devices)`).Scan(&exact); err != nil || !exact {
		t.Fatalf("missing refusal or partial authentication: %v", err)
	}
}

func waitDeviceRefusal(t *testing.T, pool *pgxpool.Pool, serial, stage, cause string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		var found bool
		if err := pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_ade_device_refusals WHERE server_id='server' AND serial_number=$1 AND stage=$2 AND cause=$3 AND refused_at<=clock_timestamp())`, serial, stage, cause).Scan(&found); err != nil {
			t.Fatal(err)
		}
		if found {
			return
		}
		select {
		case <-tick.C:
		case <-ctx.Done():
			t.Fatalf("missing %s refusal %s", stage, cause)
		}
	}
}

func TestADESCEPBridgeRefusalSurvivesRollback(t *testing.T) {
	t.Parallel()
	f := newIdentityFixture(t)
	invalidateADEAssignment(t, f)
	out := f.request(f.ctx, t, scep.PKCSReq, f.clientCert, f.clientKey, f.challenge)
	requireSCEPRefusal(t, out.Code, out.Header().Get("Content-Type"), out.Body.Bytes())
	assertInitialIdentityRollback(t, f)
	waitDeviceRefusal(t, f.pool, "SERIAL", "scep", "bridge-assignment-unproven")
}

func TestADEActivationRefusalRollsBackToken(t *testing.T) {
	t.Parallel()
	f := newIdentityFixture(t)
	cert := f.issued(t)
	escrow, err := checkin.NewEscrowPreparation(f.pool, f.factory, f.factory.InstanceID())
	if err != nil {
		t.Fatal(err)
	}
	service, err := checkin.NewADEPostgresService(f.pool, f.core, f.prep, escrow)
	if err != nil {
		t.Fatal(err)
	}
	auth := &wire.Authenticate{Enrollment: wire.Enrollment{UDID: "UDID"}}
	auth.Raw = []byte(`<?xml version="1.0"?><plist version="1.0"><dict><key>MessageType</key><string>Authenticate</string><key>UDID</key><string>UDID</string><key>SerialNumber</key><string>SERIAL</string></dict></plist>`)
	if err = service.AuthenticateWithCertificate(f.ctx, cert, auth); err != nil {
		t.Fatal(err)
	}
	invalidateADEAssignment(t, f)
	token := &wire.TokenUpdate{Enrollment: wire.Enrollment{UDID: "UDID"}, Topic: "topic", PushMagic: "magic", Token: []byte{1}}
	token.Raw = []byte(`<?xml version="1.0"?><plist version="1.0"><dict><key>MessageType</key><string>TokenUpdate</string><key>UDID</key><string>UDID</string><key>Token</key><data>AQ==</data><key>Topic</key><string>topic</string><key>PushMagic</key><string>magic</string></dict></plist>`)
	if service.TokenUpdateWithCertificate(f.ctx, cert, token) == nil {
		t.Fatal("unexpected activation")
	}
	waitDeviceRefusal(t, f.pool, "SERIAL", "activate", "bridge-assignment-unproven")
	var exact bool
	if err = f.pool.QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM mdm_ade_enrolment_bridges WHERE state='authenticated') AND NOT EXISTS(SELECT 1 FROM mdm_enrolments WHERE enabled)`).Scan(&exact); err != nil || !exact {
		t.Fatalf("activation escaped rollback: %v", err)
	}
}

func invalidateADEAssignment(t *testing.T, f *identityFixture) {
	t.Helper()
	store, err := adesync.NewPostgresStore(f.pool)
	if err != nil {
		t.Fatal(err)
	}
	failed, err := store.BeginSync(f.ctx, adesync.Binding{ServerID: "server", CredentialVersion: f.version})
	if err != nil {
		t.Fatal(err)
	}
	failed.Close(f.ctx)
}
