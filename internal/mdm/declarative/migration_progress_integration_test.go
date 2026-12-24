package declarative

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

func TestMigrationProgressIngestionReadLifecycle(t *testing.T) {
	t.Parallel()
	ctx, h, _, id := statusEngine(t)
	engine := NewPostgresEngine(h.ApplicationPool(), false).WithStatusSubscriptionsEnabled(true)
	if _, err := h.AdminPool().Exec(ctx, `UPDATE mdm_devices SET os_version='26.4'`); err != nil {
		t.Fatal(err)
	}
	capabilities := `{"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.management.status-subscriptions"],"activations":["com.apple.activation.simple"]},"status-items":["migration-assistant.state","migration-assistant.report"]}}`
	if err := serveStatus(ctx, t, engine, id, `{"StatusItems":{"management.client-capabilities":`+capabilities+`},"Errors":[]}`); err != nil {
		t.Fatal(err)
	}
	if err := engine.ReconcileStatusSubscriptions(ctx); err != nil {
		t.Fatal(err)
	}
	subscription, err := engine.Serve(ctx, declarativeRequest(id, "declaration/configuration/"+statusSubscriptionPrefix+id.String(), nil))
	if err != nil || !strings.Contains(string(subscription.Body), MigrationStatePath) || !strings.Contains(string(subscription.Body), MigrationReportPath) {
		t.Fatalf("served subscriptions missing: %v", err)
	}
	read := func() []MigrationProgressFact {
		t.Helper()
		tx, err := h.ApplicationPool().BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(context.Background()) }()
		facts, err := ReadMigrationProgress(ctx, tx, id)
		if err != nil {
			t.Fatal(err)
		}
		return facts
	}
	report := func(raw string) {
		t.Helper()
		var envelope map[string]any
		if err := json.Unmarshal([]byte(raw), &envelope); err != nil {
			t.Fatal(err)
		}
		if _, ok := envelope["Errors"]; !ok {
			envelope["Errors"] = []any{}
		}
		if _, ok := envelope["FullReport"]; !ok {
			envelope["FullReport"] = false
		}
		body, err := json.Marshal(envelope)
		if err != nil {
			t.Fatal(err)
		}
		if err := serveStatus(ctx, t, engine, id, string(body)); err != nil {
			t.Fatal(err)
		}
	}
	initial := `{"StatusItems":{"migration-assistant":{"state":"migrating","report":{"completed-file-count":2,"total-file-count":10,"source-user":"private-source","target-user":"private-target","errors":["private-diagnostic"],"start-time":"2026-10-01T12:00:00Z","extension":"private-extension"}}}}`
	report(initial)
	facts := read()
	if len(facts) != 2 {
		t.Fatalf("progress facts=%d", len(facts))
	}
	encoded, _ := json.Marshal(facts)
	for _, s := range []string{"private-source", "private-target", "private-diagnostic", "private-extension"} {
		if containsBytes(encoded, s) {
			t.Fatalf("private report content escaped: %s", s)
		}
	}
	before := facts[0].ObservedAt
	if _, err := h.AdminPool().Exec(ctx, `UPDATE mdm_devices SET os_version='26.3'`); err != nil {
		t.Fatal(err)
	}
	for _, fact := range read() {
		if fact.Value.Status != "unknown" || fact.Value.State != nil || fact.Value.CompletedFileCount != nil {
			t.Fatalf("ineligible target progress escaped generated gate: %+v", fact)
		}
	}
	if _, err := h.AdminPool().Exec(ctx, `UPDATE mdm_devices SET os_version='26.4'`); err != nil {
		t.Fatal(err)
	}
	report(initial)
	facts = read()
	if !facts[0].ObservedAt.Equal(before) {
		t.Fatal("immediate replay refreshed observation")
	}
	report(`{"StatusItems":{"migration-assistant.state":"completed"}}`)
	facts = read()
	if len(facts) != 2 {
		t.Fatal("delta discarded report")
	}
	report(`{"StatusItems":{"migration-assistant.state":"completed"},"Errors":[{"StatusItem":"migration-assistant.state","Reasons":[{"Code":"unavailable","Description":"private reason"}]}]}`)
	facts = read()
	for _, f := range facts {
		if f.Path == "migration-assistant.state" && f.Value.Status != "invalid" {
			t.Fatalf("error did not withdraw state: %+v", f)
		}
	}
	if _, err := h.AdminPool().Exec(ctx, `UPDATE mdm_devices SET authentication_generation=$1`, uuid.New()); err != nil {
		t.Fatal(err)
	}
	facts = read()
	for _, f := range facts {
		if f.Value.Status != "stale" || f.Value.State != nil || f.Value.CompletedFileCount != nil {
			t.Fatalf("old generation progress usable: %+v", f)
		}
	}
	report(`{"FullReport":true,"StatusItems":{}}`)
	if facts := read(); len(facts) != 0 {
		t.Fatalf("full omission retained progress: %+v", facts)
	}
}

func containsBytes(raw []byte, s string) bool { return strings.Contains(string(raw), s) }
