package checkin

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"

	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
)

// Current manual associations are storage preconditions, not ADE renewal or
// extra actor grants. The request uses the real primary private-key signer.
// Two actual lineages make ordering observable: while larger blocks, smaller
// MUST already be retained by the exact owned request backend.
func TestOwnedTokenLocksCompleteLineageUnionInByteOrder(t *testing.T) {
	t.Parallel()
	graph := newOwnedCheckinGraph(t)
	f := graph.f
	requireSignedStatus(f.ctx, t, graph.transport, raceAuthenticate(f.channel), 200)
	// A second genuine issued-cert fixture gives the manual selector two legal
	// association rows. This is NOT a claim that ADE attachment may add two.
	_, secondary := issuedSignerTransport(t, f.h, graph.server)
	digest := sha256.Sum256(secondary.Raw)
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_scep_identities SET device_channel_id=$1 WHERE certificate_sha256=$2`, f.channel, digest[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.MigrationPool().Exec(f.ctx, `INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256) VALUES($1,$2)`, f.channel, digest[:]); err != nil {
		t.Fatal(err)
	}
	rows, err := f.pool.Query(f.ctx, `SELECT i.challenge_sha256 FROM mdm_issued_profile_identities i JOIN mdm_certificate_auth_associations a USING(certificate_sha256) WHERE a.device_channel_id=$1 ORDER BY i.challenge_sha256`, f.channel)
	if err != nil {
		t.Fatal(err)
	}
	var lineages [][]byte
	for rows.Next() {
		var digest []byte
		if err = rows.Scan(&digest); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		lineages = append(lineages, digest)
	}
	err = rows.Err()
	rows.Close()
	if err != nil || len(lineages) != 2 {
		t.Fatal("two-lineage fixture missing", err)
	}
	var pid uint32
	if err = f.pool.QueryRow(f.ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	holder, err := f.h.MigrationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Rollback(f.ctx) }()
	if err = mdmboundary.LockProfileLineage(f.ctx, holder, lineages[1]); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(f.ctx, 6*time.Second)
	defer cancel()
	done := make(chan signedReply, 1)
	token := raceToken(t, f.channel, "sorted-union")
	token.UnlockToken = []byte("sorted-union-unlock")
	go func() { done <- runSignedCheckin(ctx, graph.transport, token) }()
	awaitOwnedPIDWait(f.ctx, t, f.h, pid, "pg_advisory_xact_lock", contenderReturned("signed request", done))
	probe, err := f.h.MigrationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = probe.Rollback(f.ctx) }()
	var stoleSmaller bool
	if err = probe.QueryRow(f.ctx, `SELECT pg_try_advisory_xact_lock(hashtextextended($1,0))`, "brewmdm.mdm-profile-lineage/v1:"+hex.EncodeToString(lineages[0])).Scan(&stoleSmaller); err != nil {
		t.Fatal(err)
	}
	if stoleSmaller {
		t.Fatal("owned union did not retain smaller lineage before waiting on larger")
	}
	if err = probe.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	if err = holder.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case reply := <-done:
		if reply.err != nil || reply.status != 200 || len(reply.body) != 0 {
			t.Fatalf("sorted owner transport=%+v", reply)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	var committed bool
	if err = f.pool.QueryRow(f.ctx, `SELECT enabled AND EXISTS(SELECT 1 FROM mdm_issued_access_rights WHERE enrolment_id=e.id) AND EXISTS(SELECT 1 FROM mdm_device_escrow WHERE device_channel_id=$1 AND token_kind='unlock') FROM mdm_enrolments e WHERE normalised_id=$1`, f.channel).Scan(&committed); err != nil || !committed {
		t.Fatal("sorted union did not commit native token/rights/unlock", err)
	}
}
