package groups

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/customattribute"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/configvariable"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// A script's value is judged on its own latest run. The device's agent report
// neither ages it nor proves it, a failed run makes the last good value stale
// and so neither match nor non-match, and a good run restores it.
func TestScriptedCustomAttributeIsJudgedOnItsOwnRun(t *testing.T) {
	t.Parallel()
	f, service, session := startInventory(t)
	endpoint := seedGroupEndpoint(f.ctx, t, f.h, session.UserID, "Scripted Mac")
	published := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	f.publishAttributes(published)
	f.exec(`INSERT INTO custom_attribute_scripts (definition_id,revision,script_id,set_id,interpreter,body,interval_seconds,timeout_milliseconds,output_bytes_per_stream,created_at,run_as)
		SELECT $1,1,$2,id,'bash','echo Engineering',900,30000,4096,$3,'root' FROM custom_attribute_definition_sets ORDER BY revision DESC LIMIT 1`, departmentID, uuid.New(), published)
	attributes := customattribute.NewService(f.h.ApplicationPool())
	run := func(minutesAgo int, failure string, value any) {
		t.Helper()
		if err := attributes.ApplyScriptResult(f.ctx, endpoint, customattribute.ScriptResult{DefinitionID: departmentID, ScriptRevision: 1, ValueType: "string", Value: value, StartedAt: time.Now().UTC().Add(-time.Duration(minutesAgo) * time.Minute), Failure: failure}); err != nil {
			t.Fatalf("script result: %v", err)
		}
	}
	engineering := predicateRule(CustomAttributeFactPrefix+departmentID, "equals", "Engineering")

	f.wantCounts(service, session, "no run yet", engineering, PreviewCounts{Unknown: 1})
	run(30, "", "Engineering")
	f.wantCounts(service, session, "first good run", engineering, PreviewCounts{Matching: 1})
	// The agent reports another attribute later: the scripted value stands.
	if err := attributes.Report(f.ctx, endpoint, attributeReport(t, time.Now().UTC().Add(-20*time.Minute), protocol.CustomAttributeValueV1{DefinitionID: cyclesID, ValueType: "integer", Value: 7})); err != nil {
		t.Fatal(err)
	}
	f.wantCounts(service, session, "agent report for another attribute", engineering, PreviewCounts{Matching: 1})
	run(10, "timed-out", nil)
	f.wantCounts(service, session, "failed run keeps the value stale", engineering, PreviewCounts{Unknown: 1})
	run(5, "", "Engineering")
	f.wantCounts(service, session, "recovered run", engineering, PreviewCounts{Matching: 1})
}

func TestScriptPublicationSupersedesOrdinaryReading(t *testing.T) {
	t.Parallel()
	f, service, owner := startInventory(t)
	session := seedAttributeOwnerSession(f.ctx, t, f.h, uuid.MustParse(owner.UserID))
	endpoint := seedGroupEndpoint(f.ctx, t, f.h, session.UserID, "Fixture Mac")
	attributes := customattribute.NewService(f.h.ApplicationPool())
	definition := customattribute.Definition{DefinitionID: departmentID, Name: "Department", ValueType: "string"}
	if _, err := attributes.Create(f.ctx, session, 0, []customattribute.Definition{definition}); err != nil {
		t.Fatal(err)
	}
	if err := attributes.Report(f.ctx, endpoint, attributeReport(t, time.Now().UTC(), protocol.CustomAttributeValueV1{DefinitionID: departmentID, ValueType: "string", Value: "Engineering"})); err != nil {
		t.Fatal(err)
	}
	engineering := predicateRule(CustomAttributeFactPrefix+departmentID, "equals", "Engineering")
	f.wantCounts(service, session, "ordinary value", engineering, PreviewCounts{Matching: 1})
	definition.Script = &customattribute.Script{RunAs: "root", Interpreter: "bash", Body: "fixture"}
	if _, err := attributes.Create(f.ctx, session, 1, []customattribute.Definition{definition}); err != nil {
		t.Fatal(err)
	}
	f.wantCounts(service, session, "awaiting first run", engineering, PreviewCounts{Unknown: 1})
	_, values, err := attributes.List(f.ctx, session)
	if err != nil || len(values) != 1 || !values[0].Stale || values[0].Source != "agent" {
		t.Fatalf("previous source should remain visible but stale: %+v, %v", values, err)
	}
	if err := attributes.ApplyScriptResult(f.ctx, endpoint, customattribute.ScriptResult{DefinitionID: departmentID, ScriptRevision: 1, ValueType: "string", Value: "Engineering", StartedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	f.wantCounts(service, session, "current typed result", engineering, PreviewCounts{Matching: 1})
}

func TestScheduleRechecksPublicationAfterStagingRoster(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	h := startGroupSchema(t)
	owner := seedFreshOwner(ctx, t, h)
	device := seedGroupEndpoint(ctx, t, h, owner.UserID, "Fixture Mac")
	attributes := customattribute.NewService(h.ApplicationPool())
	definition := customattribute.Definition{DefinitionID: departmentID, Name: "Department", ValueType: "string"}
	if _, err := attributes.Create(ctx, owner, 0, []customattribute.Definition{definition}); err != nil {
		t.Fatal(err)
	}
	if err := attributes.Report(ctx, device, attributeReport(t, time.Now().UTC(), protocol.CustomAttributeValueV1{DefinitionID: departmentID, ValueType: "string", Value: "Engineering"})); err != nil {
		t.Fatal(err)
	}
	service := newGroupService(h)
	created, err := service.Create(ctx, CreateInput{UserID: owner.UserID, SessionID: owner.ID, Name: "Engineering", IdempotencyDigest: testDigest("create-engineering"), RequestFingerprint: testDigest("request-engineering")})
	if err != nil {
		t.Fatal(err)
	}
	rule := predicateRule(CustomAttributeFactPrefix+departmentID, "equals", "Engineering")
	if err := service.SetRule(ctx, SetRuleInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: created.Group.ID, Rule: rule}); err != nil {
		t.Fatal(err)
	}
	// SHARE admits the evaluator's SELECTs but blocks its revision INSERT
	// after the ordinary reading matched, before the editor FK takes KEY SHARE.
	barrier, err := h.AdminPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = barrier.Rollback(ctx) }()
	if _, err := barrier.Exec(ctx, `LOCK TABLE device_group_revisions IN SHARE MODE`); err != nil {
		t.Fatal(err)
	}
	var holder int32
	if err := barrier.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&holder); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	var scheduled []ScheduledEvaluation
	go func() {
		var runErr error
		scheduled, runErr = service.EvaluateScheduled(ctx)
		done <- runErr
	}()
	waitForBlockedBy(ctx, t, h, holder)
	definition.Script = &customattribute.Script{RunAs: "root", Interpreter: "bash", Body: "fixture"}
	if _, err := attributes.Create(ctx, owner, 1, []customattribute.Definition{definition}); err != nil {
		t.Fatal(err)
	}
	if err := barrier.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil || len(scheduled) != 1 || scheduled[0].Changed || len(scheduled[0].Revision.EndpointIDs) != 0 {
		t.Fatalf("stale roster escaped or retry failed: %+v, %v", scheduled, err)
	}
	var revisions int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM device_group_revisions WHERE group_id=$1`, created.Group.ID).Scan(&revisions); err != nil || revisions != 1 {
		t.Fatalf("rolled-back roster persisted: revisions=%d err=%v", revisions, err)
	}
	if err := attributes.ApplyScriptResult(ctx, device, customattribute.ScriptResult{DefinitionID: departmentID, ScriptRevision: 1, ValueType: "string", Value: "Engineering", StartedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	// Exhaust the bounded retries with the singleton held. No attempt may
	// leave the new roster behind, and the next scheduled pass must pick it up.
	busy, err := h.AdminPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = busy.Rollback(ctx) }()
	if _, err := busy.Exec(ctx, `SELECT current_revision FROM custom_attribute_state WHERE singleton FOR UPDATE`); err != nil {
		t.Fatal(err)
	}
	if refused, err := service.EvaluateScheduled(ctx); !errors.Is(err, ErrUnavailable) || len(refused) != 0 {
		t.Fatalf("busy schedule = %+v, %v", refused, err)
	}
	if err := busy.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	next, err := service.EvaluateScheduled(ctx)
	if err != nil || len(next) != 1 || !next[0].Changed || len(next[0].Revision.EndpointIDs) != 1 || next[0].Revision.EndpointIDs[0] != device {
		t.Fatalf("current result not published: %+v, %v", next, err)
	}
}

func TestRetiredScriptNeedsAnOrdinaryReadingAfterItsRetirementSecond(t *testing.T) {
	t.Parallel()
	f, service, owner := startInventory(t)
	device := seedGroupEndpoint(f.ctx, t, f.h, owner.UserID, "Fixture Mac")
	retired := time.Now().UTC().Add(-time.Minute).Truncate(time.Second)
	f.publishAttributes(retired.Add(-time.Hour))
	attributes := customattribute.NewService(f.h.ApplicationPool())
	report := func(at time.Time) {
		t.Helper()
		// Preserve the fractional instant on the wire, not just in the fixture.
		raw, err := json.Marshal(protocol.CustomAttributeValuesV1{
			HashRevision: "brewmdm.custom-attribute-values/v1", CollectedAt: at.Format(time.RFC3339Nano),
			Values: []protocol.CustomAttributeValueV1{{DefinitionID: departmentID, ValueType: "string", Value: "Engineering"}},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := attributes.Report(f.ctx, device, raw); err != nil {
			t.Fatal(err)
		}
	}
	report(retired)
	for _, id := range []string{departmentID, cyclesID} {
		f.exec(`INSERT INTO custom_attribute_scripts(definition_id,revision,script_id,set_id,created_at) SELECT $1,2,$2,id,$3 FROM custom_attribute_definition_sets WHERE revision=1`, id, uuid.New(), retired)
	}
	rule := predicateRule(CustomAttributeFactPrefix+departmentID, "equals", "Engineering")
	omitted := predicateRule(CustomAttributeFactPrefix+cyclesID, "absent", "")
	wantVariable := func(want string) {
		t.Helper()
		tx, err := f.h.ApplicationPool().Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(f.ctx) }()
		got, err := configvariable.CustomAttributeForEnrolment(f.ctx, tx, uuid.Nil, uuid.MustParse(device), uuid.MustParse(departmentID))
		if err != nil || got != want {
			t.Errorf("profile variable = %q, %v; want %q", got, err, want)
		}
	}
	wantReading := func(at time.Time, stale bool) {
		t.Helper()
		_, values, err := attributes.List(f.ctx, owner)
		if err != nil || len(values) != 1 || values[0].Stale != stale || !values[0].CollectedAt.Equal(at) || values[0].Value != "Engineering" {
			t.Errorf("report at %v: want stale=%t, got %+v, %v", at, stale, values, err)
		}
	}
	wantVariable("")
	f.wantCounts(service, owner, "ambiguous retirement second", rule, PreviewCounts{Unknown: 1})
	wantReading(retired, true)
	fractional := retired.Add(999 * time.Millisecond)
	report(fractional)
	wantReading(fractional, true)
	wantVariable("")
	f.wantCounts(service, owner, "fractional retirement second", rule, PreviewCounts{Unknown: 1})
	f.wantCounts(service, owner, "same-second omission", omitted, PreviewCounts{Unknown: 1})
	later := retired.Add(time.Second)
	report(later)
	wantReading(later, false)
	wantVariable("Engineering")
	f.wantCounts(service, owner, "later ordinary observation", rule, PreviewCounts{Matching: 1})
	f.wantCounts(service, owner, "later omission", omitted, PreviewCounts{Matching: 1})
}
