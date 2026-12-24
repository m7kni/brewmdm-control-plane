package customattribute

import (
	"errors"
	"testing"
	"time"
)

func TestScriptResultSharesCallerCommitAndPublicationOrder(t *testing.T) {
	t.Parallel()
	harness, service, owner := startRevisionHarness(t)
	ctx := t.Context()
	definition := scripted("Reading", "integer", "7")
	if _, err := service.Create(ctx, owner, 0, []Definition{definition}); err != nil {
		t.Fatal(err)
	}
	device := seedDevice(ctx, t, harness, owner)
	result := ScriptResult{DefinitionID: definition.DefinitionID, ScriptRevision: 1, ValueType: "integer", Value: 7, StartedAt: time.Now().UTC().Add(-time.Minute)}
	tx, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := ApplyScriptResultTx(ctx, tx, device, result); err != nil {
		t.Fatal(err)
	}
	assertPublicationBlocked(t, harness)
	var value string
	if err := tx.QueryRow(ctx, `SELECT value::text FROM custom_attribute_values WHERE device_id=$1 AND definition_id=$2 AND NOT stale`, device, definition.DefinitionID).Scan(&value); err != nil || value != "7" {
		t.Fatalf("pending value = %q, %v", value, err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Create(ctx, owner, 1, nil); err != nil {
		t.Fatal(err)
	}
	if err := service.ApplyScriptResult(ctx, device, result); !errors.Is(err, ErrSupersededScript) {
		t.Fatalf("result after retirement = %v", err)
	}
	_, values, err := service.List(ctx, owner)
	if err != nil || len(values) != 0 {
		t.Fatalf("rolled back or retired observation escaped: %+v, %v", values, err)
	}
}
