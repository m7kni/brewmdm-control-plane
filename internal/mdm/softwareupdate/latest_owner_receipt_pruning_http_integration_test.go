package softwareupdate_test

import (
	"bytes"
	"net/http"
	"testing"

	limits "github.com/m7kni/brewmdm-protocol/go/maintenance"
)

func TestLatestResolveHTTPRecentReceiptReplaysAndPrunedKeyResolvesAgain(t *testing.T) {
	t.Parallel()
	fault := &resolveCommitFault{}
	fault.fired.Store(true) // No network fault in this retention/replay proof.
	h, service, owner := resolveHTTPFixture(t, fault)
	const key = "synthetic-retention-http-key"
	first := resolveHTTPCall(t, service, h, key)
	if first.Code != http.StatusOK {
		t.Fatalf("first resolve=%d %s", first.Code, first.Body.String())
	}
	facts := []latestFact{{"laptop", 1, "stored"}, {"server", 1, "stored"}}
	assertLatestBrowserFacts(t, h, owner, facts...)
	// The real writer's receipt remains recent while an older response is pruned.
	if _, err := h.AdminPool().Exec(t.Context(), `INSERT INTO mdm_update_latest_resolve_receipts SELECT sha256('older-response'::bytea),actor_user_id,request_fingerprint,response_json,clock_timestamp()-make_interval(secs=>$1::double precision) FROM mdm_update_latest_resolve_receipts`, limits.RetentionMaintenanceV1TransientStateRetentionSeconds+1); err != nil {
		t.Fatal(err)
	}
	prune := func() int {
		t.Helper()
		var n int
		if err := h.ReceiptMaintenancePool().QueryRow(t.Context(), `SELECT public.prune_mdm_update_latest_resolve_receipts($1)`, limits.RetentionMaintenanceV1TransientMaintenanceBatchSize).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := prune(); n != 1 {
		t.Fatalf("old response removed=%d", n)
	}
	replay := resolveHTTPCall(t, service, h, key)
	if replay.Code != http.StatusOK || !bytes.Equal(first.Body.Bytes(), replay.Body.Bytes()) {
		t.Fatal("recent response lost truthful replay during pruning")
	}
	assertLatestBrowserFacts(t, h, owner, facts...)
	if _, err := h.AdminPool().Exec(t.Context(), `UPDATE mdm_update_latest_resolve_receipts SET created_at=clock_timestamp()-make_interval(secs=>$1::double precision)`, limits.RetentionMaintenanceV1TransientStateRetentionSeconds+1); err != nil {
		t.Fatal(err)
	}
	if n := prune(); n != 1 {
		t.Fatalf("expired real response removed=%d", n)
	}
	renewed := resolveHTTPCall(t, service, h, key)
	if renewed.Code != http.StatusOK || bytes.Equal(first.Body.Bytes(), renewed.Body.Bytes()) {
		t.Fatalf("pruned key did not resolve anew: %d %s", renewed.Code, renewed.Body.String())
	}
	facts = append(facts, latestFact{"laptop", 2, "stored"}, latestFact{"server", 2, "stored"})
	assertLatestBrowserFacts(t, h, owner, facts...)
	replay = resolveHTTPCall(t, service, h, key)
	if !bytes.Equal(renewed.Body.Bytes(), replay.Body.Bytes()) {
		t.Fatal("new response did not become same-key replay")
	}
	assertLatestBrowserFacts(t, h, owner, facts...)
}
