package fleetbrewfilesuite

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/brewfile"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
)

// Browser authentication deliberately refreshes session activity in its own
// transaction. Every other public row remains in the refusal witness.
func sourceEditWitness(f *fleetApplyFixture) string {
	var tables map[string]string
	if err := json.Unmarshal([]byte(f.witness("")), &tables); err != nil {
		f.t.Fatal(err)
	}
	delete(tables, "sessions")
	raw, err := json.Marshal(tables)
	if err != nil {
		f.t.Fatal(err)
	}
	return string(raw)
}

func TestFleetWitnessReadsEveryTableInOneBatch(t *testing.T) {
	t.Parallel()
	f := newFleetApplyFixture(t)
	if _, err := f.h.MigrationPool().Exec(f.ctx, `
CREATE TABLE witness_a (n int);
CREATE TABLE witness_b (n int);
CREATE TABLE witness_c (n int);
INSERT INTO witness_a VALUES (2),(1);
INSERT INTO witness_b VALUES (1),(2);`); err != nil {
		t.Fatal(err)
	}
	pool := f.h.AdminPool()
	before := pool.Stat().AcquireCount()
	first := f.witness("witness_")
	if calls := pool.Stat().AcquireCount() - before; calls > 2 {
		t.Errorf("table discovery and snapshot used %d pool acquisitions, want at most two", calls)
	}
	var got map[string]string
	if err := json.Unmarshal([]byte(first), &got); err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || !strings.HasPrefix(got["witness_a"], "2:") || got["witness_a"] != got["witness_b"] || !strings.HasPrefix(got["witness_c"], "0:") {
		t.Fatalf("snapshot lost rows, order independence or empty tables: %v", got)
	}
	if _, err := f.h.MigrationPool().Exec(f.ctx, "UPDATE witness_b SET n=3 WHERE n=2"); err != nil {
		t.Fatal(err)
	}
	if first == f.witness("witness_") {
		t.Fatal("same-count row edit went undetected")
	}
}

// Saving authored source must cross the browser boundary while leaving the
// published policy alone; delivery history is not authored revision custody.
func TestSavedBrewfileSourceEditHTTPRetainsAuthoredHistory(t *testing.T) {
	t.Parallel()
	f := newFleetApplyFixture(t)
	service := brewfile.NewService(f.h.ApplicationPool(), f.policy, audit.NewPostgresAppender())
	credentials := removalBrowserCredentials(f)
	const oldSource = "brew \"git\"\n"
	const newSource = "brew \"jq\"\n"
	created, err := service.Create(f.ctx, f.owner, brewfile.CreateInput{Name: "Saved source", Source: oldSource})
	if err != nil {
		t.Fatal(err)
	}
	var previousRevision int64
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT configuration_revision FROM brewfiles WHERE id=$1`, created.ID).Scan(&previousRevision); err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	if err := httpapi.MountBrewfileRoutes(router, &httpapi.BrewfileRoutesConfig{Sessions: auth.NewStore(f.h.ApplicationPool()), Service: service, ExpectedOrigin: endpointTestOrigin}); err != nil {
		t.Fatal(err)
	}
	beforePolicy := f.witness("policy_")
	beforeDelivery := f.witness("brewfile_execution_history")
	body, err := json.Marshal(map[string]any{
		"name": "Saved source", "source": newSource, "authoritative": false,
		"expectedConfigurationRevision": previousRevision,
	})
	if err != nil {
		t.Fatal(err)
	}
	request := endpointSecretOwnerRequest(http.MethodPut, "/api/v1/brewfiles/"+created.ID, string(body))
	request.Header.Del("Cookie")
	request.Header.Del("Idempotency-Key")
	addBrowserSessionCredentials(request, credentials.SessionToken, credentials.CSRFToken)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("saved source edit returned %d: %s", response.Code, response.Body.String())
	}
	var currentSource []byte
	var currentRevision int64
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT source,configuration_revision FROM brewfiles WHERE id=$1`, created.ID).Scan(&currentSource, &currentRevision); err != nil {
		t.Fatal(err)
	}
	if string(currentSource) != newSource || currentRevision != previousRevision+1 {
		t.Fatalf("saved source=%q revision=%d, want new source at revision %d", currentSource, currentRevision, previousRevision+1)
	}
	if after := f.witness("policy_"); after != beforePolicy {
		t.Fatal("draft save changed published policy")
	}
	if after := f.witness("brewfile_execution_history"); after != beforeDelivery {
		t.Fatal("draft save changed delivery history")
	}
	var auditData string
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT data::text FROM audit_events WHERE event_type='brewfile.source-revised' AND subject_id=$1 AND actor_user_id=$2`, created.ID, f.owner.UserID).Scan(&auditData); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(auditData, newSource) || !strings.Contains(auditData, f.owner.ID) {
		t.Fatalf("incorrect audit attribution: %s", auditData)
	}
	// Every refusal is witnessed across all persisted tables, not source alone.
	before := sourceEditWitness(f)
	stale := httptest.NewRecorder()
	request = endpointSecretOwnerRequest(http.MethodPut, "/api/v1/brewfiles/"+created.ID, string(body))
	request.Header.Del("Cookie")
	request.Header.Del("Idempotency-Key")
	addBrowserSessionCredentials(request, credentials.SessionToken, credentials.CSRFToken)
	router.ServeHTTP(stale, request)
	if stale.Code != http.StatusConflict || sourceEditWitness(f) != before {
		t.Fatalf("stale save=%d changed persisted state", stale.Code)
	}
	for _, statement := range []string{
		`UPDATE brewfile_source_revisions SET source='corrupt' WHERE brewfile_id=$1`,
		`DELETE FROM brewfile_source_revisions WHERE brewfile_id=$1`,
		`INSERT INTO brewfile_source_revisions SELECT * FROM brewfile_source_revisions WHERE brewfile_id=$1`,
	} {
		if _, err := f.h.ApplicationPool().Exec(f.ctx, statement, created.ID); err == nil {
			t.Fatal("application can mutate immutable source custody")
		}
	}
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE brewfile_source_revisions SET source='corrupt' WHERE brewfile_id=$1`, created.ID); err == nil {
		t.Fatal("history mutation trigger missing")
	}
	if sourceEditWitness(f) != before {
		t.Fatal("refused history mutations changed state")
	}
	for revision, source := range map[int64]string{previousRevision: oldSource, currentRevision: newSource} {
		var retained []byte
		if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT source FROM brewfile_source_revisions WHERE brewfile_id=$1 AND configuration_revision=$2`, created.ID, revision).Scan(&retained); err != nil {
			t.Fatalf("authored revision %d not retained: %v", revision, err)
		}
		if string(retained) != source {
			t.Fatalf("authored revision %d has wrong source", revision)
		}
	}
}
