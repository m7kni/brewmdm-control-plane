package checkin

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"math/big"
	"testing"
	"time"

	"github.com/google/uuid"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/nanomdm/test/protocol"
)

func ownedShortIssuedSigner(t *testing.T, f *policyFixture) (*protocol.Transport, *x509.Certificate) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(5 * time.Second), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	signer := sha256.Sum256(der)
	challenge := sha256.Sum256([]byte(uuid.NewString()))
	for _, step := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO mdm_scep_challenges(digest,expires_at,consumed_at) VALUES($1,clock_timestamp()+interval '1 hour',clock_timestamp())`, []any{challenge[:]}},
		{`INSERT INTO mdm_issued_profile_rights(challenge_sha256,rights_mask) VALUES($1,8191)`, []any{challenge[:]}},
		{`INSERT INTO mdm_scep_identities(certificate_sha256,certificate_der,expires_at) VALUES($1,$2,$3)`, []any{signer[:], der, cert.NotAfter}},
		{`INSERT INTO mdm_issued_profile_identities(certificate_sha256,challenge_sha256) VALUES($1,$2)`, []any{signer[:], challenge[:]}},
	} {
		if _, err = f.h.ApplicationPool().Exec(f.ctx, step.sql, step.args...); err != nil {
			t.Fatal(err)
		}
	}
	transport := protocol.NewTransport(protocol.WithSignMessage(), protocol.WithIdentityProvider(func(context.Context) (*x509.Certificate, crypto.PrivateKey, error) { return cert, key, nil }), protocol.WithMDMURLs(f.server.URL+"/mdm/v1/connect", f.server.URL+"/mdm/v1/checkin"), protocol.WithClient(f.server.Client()))
	return transport, cert
}
func awaitOwnedDBExpiry(ctx context.Context, t *testing.T, h *testdb.Harness, expires time.Time) {
	t.Helper()
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for {
		var elapsed bool
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT clock_timestamp()>=$1`, expires).Scan(&elapsed); err != nil {
			t.Fatal(err)
		}
		if elapsed {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-tick.C:
		}
	}
}
func TestOwnedRTSRealSignerExpiryAfterObservedChannelWait(t *testing.T) {
	f := newPolicyFixture(t)
	transport, cert := ownedShortIssuedSigner(t, f)
	const channel = "real-signer-expiry"
	requireSignedStatus(f.ctx, t, transport, raceAuthenticate(channel), 200)
	requireSignedStatus(f.ctx, t, transport, raceToken(t, channel, "short-signer"), 200)
	var id uuid.UUID
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT id FROM mdm_enrolments WHERE normalised_id=$1`, channel).Scan(&id); err != nil {
		t.Fatal(err)
	}
	f.eligible(t, channel)
	plan := f.plan(t, id, channel, cert, true)
	before := f.snapshot(t, plan)
	var pid uint32
	if err := f.service.pool.QueryRow(f.ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	blocker, err := f.h.MigrationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = blocker.Rollback(f.ctx) }()
	if err = mdmboundary.LockDeviceChannel(f.ctx, blocker, channel); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(f.ctx, 8*time.Second)
	defer cancel()
	done := make(chan signedReply, 1)
	go func() { done <- runSignedCheckin(ctx, transport, rtsRequest(channel)) }()
	awaitOwnedPIDWait(f.ctx, t, f.h, pid, "pg_advisory_xact_lock", contenderReturned("signed request", done))
	awaitOwnedDBExpiry(ctx, t, f.h, cert.NotAfter)
	if err = blocker.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case reply := <-done:
		requirePolicyEmpty(t, reply, 400)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if !bytes.Equal(before, f.snapshot(t, plan)) {
		t.Fatal("expired signer left consume/delete/audit or plaintext output")
	}
}

func TestOwnedCredentialExpiryAfterWaitAndActiveMaintenance(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"initial-refuses-after-sync-wait", "active-maintains-after-expiry"} {
		t.Run(mode, func(t *testing.T) {
			graph := newOwnedCheckinGraph(t)
			f := graph.f
			expiry := time.Now().Add(5 * time.Second)
			seedOwnedIssuedADEUntil(t, graph, expiry)
			requireSignedStatus(f.ctx, t, graph.transport, map[string]any{"MessageType": "Authenticate", "UDID": f.channel}, 200)
			token := raceToken(t, f.channel, "credential-expiry")
			token.UnlockToken = []byte("expiry-bound-unlock")
			ctx, cancel := context.WithTimeout(f.ctx, 8*time.Second)
			defer cancel()
			if mode == "active-maintains-after-expiry" {
				requireSignedStatus(ctx, t, graph.transport, token, 200)
				var id uuid.UUID
				var generation uuid.UUID
				if err := f.pool.QueryRow(ctx, `SELECT e.id,d.authentication_generation FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id) WHERE normalised_id=$1 AND enabled`, f.channel).Scan(&id, &generation); err != nil {
					t.Fatal(err)
				}
				awaitOwnedDBExpiry(ctx, t, f.h, expiry)
				requireSignedStatus(ctx, t, graph.transport, token, 200)
				requireSignedStatus(ctx, t, graph.transport, map[string]any{"MessageType": "Authenticate", "UDID": f.channel}, 200)
				var preserved bool
				if err := f.pool.QueryRow(ctx, `SELECT e.id=$2 AND e.enabled AND e.token_update_tally=2 AND d.authentication_generation=$3 FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id) WHERE normalised_id=$1`, f.channel, id, generation).Scan(&preserved); err != nil || !preserved {
					t.Fatal("active maintenance incorrectly borrowed an initial credential/deadline", err)
				}
				return
			}
			var pid uint32
			if err := f.pool.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
				t.Fatal(err)
			}
			channel, err := f.h.MigrationPool().Begin(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = channel.Rollback(f.ctx) }()
			if err = mdmboundary.LockDeviceChannel(f.ctx, channel, f.channel); err != nil {
				t.Fatal(err)
			}
			// BMC-0338: the sync-state fence precedes the channel lock, so the
			// sync holds the row before the request and is observed first.
			sync, err := f.h.MigrationPool().Begin(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = sync.Rollback(f.ctx) }()
			if _, err = sync.Exec(f.ctx, `SELECT 1 FROM mdm_ade_sync_state WHERE server_id='owned-server' FOR UPDATE`); err != nil {
				t.Fatal(err)
			}
			done := make(chan signedReply, 1)
			go func() { done <- runSignedCheckin(ctx, graph.transport, token) }()
			awaitOwnedPIDWait(f.ctx, t, f.h, pid, "mdm_ade_sync_state", contenderReturned("signed request", done))
			if err = channel.Commit(f.ctx); err != nil {
				t.Fatal(err)
			}
			awaitOwnedDBExpiry(ctx, t, f.h, expiry)
			if err = sync.Commit(f.ctx); err != nil {
				t.Fatal(err)
			}
			select {
			case reply := <-done:
				if reply.err != nil || len(reply.body) != 0 {
					t.Fatalf("expired initial transport err=%v bytes=%d", reply.err, len(reply.body))
				}
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			var refused bool
			if err = f.h.ApplicationPool().QueryRow(f.ctx, `SELECT state='authenticated' AND actual_enrolment_id IS NULL AND NOT EXISTS(SELECT 1 FROM mdm_enrolments WHERE device_channel_id=$1 AND enabled) AND NOT EXISTS(SELECT 1 FROM mdm_device_escrow WHERE device_channel_id=$1 AND token_kind='unlock') FROM mdm_ade_enrolment_bridges WHERE claimed_udid=$1`, f.channel).Scan(&refused); err != nil || !refused {
				t.Fatal("expired initial borrowed its own tentative active postimage", err)
			}
		})
	}
}

func TestOwnedRTSConsumeNoRowsUsesNativeExpiryFallback(t *testing.T) {
	f := newPolicyFixture(t)
	transport, cert, id := f.device(t, "consume-expiry")
	f.eligible(t, "consume-expiry")
	plan := f.plan(t, id, "consume-expiry", cert, true)
	expires := time.Now().Add(2 * time.Second)
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_return_to_service_plans SET expires_at=$2 WHERE id=$1`, plan, expires); err != nil {
		t.Fatal(err)
	}
	const fence = "test.brewmdm.owned-consume-expiry"
	if _, err := f.h.MigrationPool().Exec(f.ctx, `CREATE FUNCTION owned_consume_fence() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_advisory_xact_lock(hashtextextended('test.brewmdm.owned-consume-expiry',0)); RETURN NULL; END $$; CREATE TRIGGER owned_consume_fence BEFORE UPDATE ON mdm_return_to_service_plans FOR EACH STATEMENT EXECUTE FUNCTION owned_consume_fence()`); err != nil {
		t.Fatal(err)
	}
	holder, err := f.h.MigrationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Rollback(f.ctx) }()
	if _, err = holder.Exec(f.ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, fence); err != nil {
		t.Fatal(err)
	}
	var pid uint32
	if err = f.service.pool.QueryRow(f.ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(f.ctx, 8*time.Second)
	defer cancel()
	done := make(chan signedReply, 1)
	go func() { done <- runSignedCheckin(ctx, transport, rtsRequest("consume-expiry")) }()
	awaitOwnedPIDWait(f.ctx, t, f.h, pid, "ConsumeMDMReturnToServicePlan", contenderReturned("signed request", done))
	awaitOwnedDBExpiry(ctx, t, f.h, expires)
	if err = holder.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case reply := <-done:
		requireRTS(t, reply, false)
		f.scanPolicyOutputs(t, reply.body)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	f.reason(t, id, "expired")
	var exact bool
	if err = f.h.ApplicationPool().QueryRow(f.ctx, `SELECT state='expired' AND consumed_body_sha256 IS NULL AND terminal_at IS NOT NULL AND NOT EXISTS(SELECT 1 FROM mdm_return_to_service_wifi WHERE plan_id=$1) FROM mdm_return_to_service_plans WHERE id=$1`, plan).Scan(&exact); err != nil || !exact {
		t.Fatal("zero-row consume did not commit exact expiry/delete/false outcome", err)
	}
}
