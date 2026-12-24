package declarative

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

func TestStatusCommitsWhenBetaIssuanceDiagnosticFails(t *testing.T) {
	t.Parallel()
	ctx, h, engine, id := statusEngine(t)
	// Only the diagnostic relation is unavailable. There is no private
	// publication, beta material reader, or enrolled beta device in this fixture.
	if _, err := h.MigrationPool().Exec(ctx, `ALTER TABLE mdm_beta_declaration_issuances RENAME TO unavailable_beta_issuance_fixture`); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	ctx = obs.WithLogger(ctx, slog.New(slog.NewTextHandler(&logs, nil)))
	const report = `{"StatusItems":{"management.declarations":{"activations":[],"assets":[],"configurations":[{"identifier":"fixture-configuration","server-token":"fixture-revision","active":true,"valid":"valid"}],"management":[]}},"Errors":[]}`
	if err := serveStatus(ctx, t, engine, id, report); err != nil {
		t.Fatalf("diagnostic failure prevented status acceptance: %v", err)
	}
	var committed bool
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT EXISTS (
 SELECT 1 FROM mdm_declaration_status_ingest ingest
 JOIN mdm_declaration_status_reports report ON report.id = ingest.last_applied_report_id
 JOIN mdm_declaration_status_facts fact ON fact.report_id = report.id AND fact.enrolment_id = report.enrolment_id
 WHERE ingest.enrolment_id=$1 AND report.enrolment_id=$1 AND fact.path='management.declarations'
   AND fact.value @> '{"configurations":[{"identifier":"fixture-configuration","server-token":"fixture-revision"}]}'::jsonb
   AND `+statusfacts.CurrentGenerationFactPredicate("fact")+`
)`, id).Scan(&committed); err != nil || !committed {
		t.Fatalf("status did not commit its applied report and current configuration fact: committed=%t err=%v", committed, err)
	}
	const warning = "beta declaration issuance diagnostic unavailable"
	if msg := logs.String(); strings.Count(msg, warning) != 1 ||
		strings.Contains(msg, "fixture-revision") || strings.Contains(msg, "mdm_beta_declaration_issuances") {
		t.Fatal("expected one diagnostic warning without status values or SQL details")
	}
}
