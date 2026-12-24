package checkin

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
)

// Issue #2941 (a re-enrolled device reappears on its existing record), on the
// production ADE composition: an Owner-retired ADE Mac that installs a freshly
// issued profile enrols again on its existing enrolment record. The retired
// ADE signer stays denied, the retired ADE epoch does not come back, and the
// returned enrolment can be retired again.
func TestRetiredADEDeviceReturnsFromAFreshProfile(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	graph, _, id := activeADEBridge(ctx, t)
	retirement := adeRetirementService(t, graph)
	if _, err := retirement.Retire(ctx, adeOwnerRetirement(ctx, t, graph, id)); err != nil {
		t.Fatalf("Owner retirement of the active ADE enrolment: %v", err)
	}

	fresh, _ := issuedSignerTransport(t, graph.f.h, graph.server)
	if reply := runSignedCheckin(ctx, fresh, adeAuthenticate(graph.f.channel)); reply.err != nil || reply.status != 200 {
		t.Fatalf("retired device Authenticate from a freshly issued profile: status=%d err=%v, want 200", reply.status, reply.err)
	}
	requireSignedStatus(ctx, t, fresh, raceToken(t, graph.f.channel, "retired-reentry"), 200)

	var rows int
	var returned uuid.UUID
	var enabled, checkedOut bool
	if err := graph.f.h.MigrationPool().QueryRow(ctx, `SELECT count(*) OVER (), id, enabled, checked_out FROM mdm_enrolments WHERE device_channel_id=$1 AND user_channel_id IS NULL`, graph.f.channel).Scan(&rows, &returned, &enabled, &checkedOut); err != nil {
		t.Fatal(err)
	}
	if rows != 1 || returned != id || !enabled || checkedOut {
		t.Fatalf("returned device: rows=%d same record=%v enabled=%v checked out=%v, want its one existing record enabled", rows, returned == id, enabled, checkedOut)
	}
	if channelADE(ctx, t, graph) || adeBridgeState(ctx, t, graph) != "retired" {
		t.Fatal("re-enrolment from a fresh profile revived the retired ADE epoch")
	}
	var revoked bool
	if err := graph.f.h.MigrationPool().QueryRow(ctx, `SELECT revoked_at IS NOT NULL FROM mdm_scep_identities WHERE certificate_sha256=sha256($1::bytea)`, graph.f.cert.Raw).Scan(&revoked); err != nil || !revoked {
		t.Fatalf("retired ADE signer revoked=%v err=%v, want revoked once the device returned", revoked, err)
	}
	if reply := runSignedCheckin(ctx, graph.transport, raceToken(t, graph.f.channel, "retired-signer")); reply.err != nil || reply.status == 200 {
		t.Fatalf("retired ADE signer TokenUpdate on the returned channel: status=%d err=%v, want refusal", reply.status, reply.err)
	}

	if _, err := retirement.Retire(ctx, adeOwnerRetirement(ctx, t, graph, id)); err != nil {
		t.Fatalf("second Owner retirement of the returned enrolment: %v", err)
	}
	if reply := runSignedCheckin(ctx, fresh, raceToken(t, graph.f.channel, "after-second-retirement")); reply.err != nil || reply.status == 200 {
		t.Fatalf("returned signer TokenUpdate after the second retirement: status=%d err=%v, want refusal", reply.status, reply.err)
	}
}
