package mdmreadsuite

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/customattribute"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/cohort"
)

func TestCohortHTTPReadsCommittedTypedScriptOutput(t *testing.T) {
	t.Parallel()
	f, _, engine, declaration, call := cohortHTTPFixture(t)
	ctx, pool := f.ctx, f.h.ApplicationPool()
	var endpoint, generation string
	if err := pool.QueryRow(ctx, `SELECT c.agent_device_id::text,d.authentication_generation::text
 FROM mdm_enrolments e JOIN mdm_devices d USING (device_channel_id)
 JOIN mdm_agent_device_correlations c USING (device_channel_id) WHERE e.id=$1`, agentRouteEnrolment).Scan(&endpoint, &generation); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		kind, operator, operand string
		match, nonmatch         any
	}{
		{"integer", "greater_than", "9", 12, 2}, // Numeric, not lexical ordering.
		{"date-time", "greater_than", "2025-01-01T00:00:00Z", "2025-02-01T00:00:00Z", "2025-01-01T00:00:00Z"},
		{"string", "equals", "fixture-pilot", "fixture-pilot", "fixture-pilot-other"},
		{"boolean", "equals", "false", false, true},
	}
	var definitions []customattribute.Definition
	rule := groups.Rule{}
	for _, arm := range cases {
		id := uuid.NewString()
		definitions = append(definitions, customattribute.Definition{DefinitionID: id, Name: "Fixture " + arm.kind, ValueType: arm.kind,
			Script: &customattribute.Script{RunAs: "root", Interpreter: "bash", Body: ":"}})
		rule.All = append(rule.All, groups.Rule{Predicate: &groups.Predicate{Fact: groups.CustomAttributeFactPrefix + id, Op: arm.operator, Value: arm.operand}})
	}
	attributes := customattribute.NewService(pool)
	publishDefinitions := func(expected uint64) {
		t.Helper()
		if _, err := attributes.Create(ctx, f.session, expected, definitions); err != nil {
			t.Fatal(err)
		}
	}
	publishDefinitions(0)
	manager := groups.NewService(pool, groups.Limits{PageItems: 10, CursorUTF8Bytes: 1024, ResponseBytes: 65536, NameUTF8Bytes: 128, DescriptionUTF8Bytes: 512, MaximumTargets: 10})
	digest := sha256.Sum256([]byte("typed cohort fixture"))
	group, err := manager.Create(ctx, groups.CreateInput{UserID: f.session.UserID, SessionID: f.session.ID,
		Name: "Typed cohort fixture", IdempotencyDigest: digest[:], RequestFingerprint: digest[:]})
	if err != nil {
		t.Fatal(err)
	}
	groupID := group.Group.ID
	if err := manager.SetRule(ctx, groups.SetRuleInput{UserID: f.session.UserID, SessionID: f.session.ID, GroupID: groupID, Rule: rule}); err != nil {
		t.Fatal(err)
	}
	workload := cohort.Workload{ID: uuid.NewString(), Kind: cohort.DeclarationWorkload, IncludeGroups: []string{groupID}}
	request := cohort.Request{Workloads: []cohort.Proposal{{Workload: workload, SourceID: declaration.String()}}}
	const previewPath = "/api/v1/mdm/cohorts/previews"
	publishBody := map[string]string{"overrideReason": ""}
	if response := call(http.MethodPost, previewPath, request, false); response.Code != http.StatusUnauthorized {
		t.Fatalf("preview without a session: status %d", response.Code)
	}

	readDecision := func(label, path string, class cohort.Class, reason string) cohort.Decision {
		t.Helper()
		response := call(http.MethodGet, path, nil, true)
		var page cohort.Page
		if err := json.Unmarshal(response.Body.Bytes(), &page); response.Code != http.StatusOK || err != nil || !page.Complete || page.Total != 1 || len(page.Items) != 1 {
			t.Fatalf("%s decision page: status=%d page=%+v err=%v", label, response.Code, page, err)
		}
		item := page.Items[0]
		if item.Class != class || item.DeviceID != agentRouteEnrolment || item.EnrolmentID != agentRouteEnrolment || item.AuthenticationGeneration != generation || item.WorkloadID != workload.ID ||
			!slices.ContainsFunc(item.Reasons, func(r cohort.Reason) bool { return r.Code == reason && r.SourceID == groupID }) {
			t.Fatalf("%s decision: %+v", label, item)
		}
		return item
	}
	preview := func(label string, class cohort.Class, reason string) cohort.Preview {
		t.Helper()
		response := call(http.MethodPost, previewPath, request, true)
		var p cohort.Preview
		if err := json.Unmarshal(response.Body.Bytes(), &p); response.Code != http.StatusOK || err != nil || p.Total != 1 || p.Publishable != (class != cohort.Unknown) {
			t.Fatalf("%s preview: status=%d preview=%+v err=%v", label, response.Code, p, err)
		}
		readDecision(label, previewPath+"/"+p.ID, class, reason)
		return p
	}
	refuse := func(label string, p cohort.Preview, code string) {
		t.Helper()
		response := call(http.MethodPost, previewPath+"/"+p.ID+"/publish", publishBody, true)
		var reply struct{ Error string }
		if err := json.Unmarshal(response.Body.Bytes(), &reply); response.Code != http.StatusConflict || err != nil || reply.Error != code {
			t.Fatalf("%s publication: status=%d error=%q decode=%v; want %s", label, response.Code, reply.Error, err, code)
		}
	}
	held := func(label string) {
		t.Helper()
		refuse(label, preview(label, cohort.Unknown, "include-group-unknown"), "cohort-targets-blocked")
	}
	held("no committed result")

	// Seed outputs at the inventory transaction seam. No script runs and no
	// readiness acknowledgement or device result goes through HTTP.
	seed := func(i int, value any) customattribute.ScriptResult {
		return customattribute.ScriptResult{DefinitionID: definitions[i].DefinitionID, ScriptRevision: 1, ValueType: cases[i].kind, Value: value, StartedAt: time.Now().UTC()}
	}
	commitOutputs := func(first, end int, beforeCommit func()) {
		t.Helper()
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		for i := first; i < end; i++ {
			if err := customattribute.ApplyScriptResultTx(ctx, tx, endpoint, seed(i, cases[i].match)); err != nil {
				t.Fatalf("stage %s fixture output: %v", cases[i].kind, err)
			}
		}
		if beforeCommit != nil {
			beforeCommit()
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	boolean := len(cases) - 1
	commitOutputs(0, boolean, nil)
	held("only the boolean is missing")
	commitOutputs(boolean, len(cases), func() {
		preview("staged false is still missing", cohort.Unknown, "include-group-unknown")
	})
	preview("committed false completes the match", cohort.Included, "include-group")

	// Change only the integer after the publisher stages its decisions. The
	// session reader and competitor use the fixture pool. Every acquisition
	// on the isolated pool below therefore belongs to the publisher itself.
	if err := attributes.ApplyScriptResult(ctx, endpoint, seed(0, cases[0].nonmatch)); err != nil {
		t.Fatal(err)
	}
	exclusion := preview("exclusion before late commit", cohort.Excluded, "include-group-nonmember")
	fence := &scriptOutputFenceTrace{commit: func(ctx context.Context) error {
		return attributes.ApplyScriptResult(ctx, endpoint, seed(0, cases[0].match))
	}}
	cfg := pool.Config()
	cfg.ConnConfig.Tracer = fence
	publisher, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(publisher.Close)
	service, err := cohort.NewService(publisher)
	if err != nil {
		t.Fatal(err)
	}
	service.WithMaterializer(cohort.Materializer{Declarations: engine})
	publish := cohortHTTPCaller(t, f, service)
	before := publisher.Stat().AcquireCount()
	stale := publish(http.MethodPost, previewPath+"/"+exclusion.ID+"/publish", publishBody, true)
	var refusal struct{ Error string }
	if err := json.Unmarshal(stale.Body.Bytes(), &refusal); err != nil || stale.Code != http.StatusConflict || refusal.Error != "cohort-preview-stale" {
		t.Fatalf("late script update: status=%d error=%q decode=%v", stale.Code, refusal.Error, err)
	}
	// Counting fence visits alone misses a lock retry that refuses the
	// preview during recapture, before reaching the fence a second time.
	if n := publisher.Stat().AcquireCount() - before; n != 1 || fence.calls != 1 || !fence.locked || fence.writeErr != nil {
		t.Fatalf("expected one publication attempt with a successful source lock and competing commit: acquisitions=%d fences=%d locked=%t write=%v", n, fence.calls, fence.locked, fence.writeErr)
	}
	var effects, movements, updates int
	if err := pool.QueryRow(ctx, `SELECT
 (SELECT count(*) FROM mdm_cohort_publications) + (SELECT count(*) FROM mdm_cohort_publication_decisions)
 + (SELECT count(*) FROM mdm_cohort_desired_heads) + (SELECT count(*) FROM mdm_cohort_target_heads)
 + (SELECT count(*) FROM mdm_cohort_outbox) + (SELECT count(*) FROM mdm_declaration_assignments),
 count(*), count(*) FILTER (WHERE m.source_name='custom_attribute_values' AND m.operation='UPDATE'
 AND EXISTS (SELECT 1 FROM custom_attribute_values v WHERE v.device_id=$2 AND v.definition_id=$3
 AND v.source='script' AND v.script_revision=1 AND NOT v.stale AND v.value_type='integer' AND v.value='12'::jsonb
 AND m.new_key=mdm_cohort_key_hash(to_jsonb(v),ARRAY['device_id','definition_id'])
 AND m.new_row=mdm_cohort_row_hash(to_jsonb(v))))
 FROM mdm_cohort_source_movements m CROSS JOIN mdm_cohort_previews p
 WHERE p.id=$1 AND NOT pg_visible_in_snapshot(m.writer_xid,p.source_snapshot)`, exclusion.ID, endpoint, definitions[0].DefinitionID).Scan(&effects, &movements, &updates); err != nil || effects != 0 || movements != 1 || updates != 1 {
		t.Fatalf("late update must be the sole source movement with no publication effects: effects=%d movements=%d script updates=%d err=%v", effects, movements, updates, err)
	}
	original := preview("fresh decision after late commit", cohort.Included, "include-group")

	// Change only one typed operand at a time. Every predicate must be able
	// to exclude on its own and make the same decision include on recovery.
	for i, arm := range cases {
		if err := attributes.ApplyScriptResult(ctx, endpoint, seed(i, arm.nonmatch)); err != nil {
			t.Fatalf("commit nonmatching %s: %v", arm.kind, err)
		}
		preview("nonmatching "+arm.kind, cohort.Excluded, "include-group-nonmember")
		if err := attributes.ApplyScriptResult(ctx, endpoint, seed(i, arm.match)); err != nil {
			t.Fatalf("commit matching %s: %v", arm.kind, err)
		}
		original = preview("matching "+arm.kind, cohort.Included, "include-group")
	}

	number := definitions[0].DefinitionID
	result := func(rev uint64, kind string, value any, failure string, want error) {
		t.Helper()
		err := attributes.ApplyScriptResult(ctx, endpoint, customattribute.ScriptResult{DefinitionID: number, ScriptRevision: rev, ValueType: kind, Value: value, StartedAt: time.Now().UTC(), Failure: failure})
		if !errors.Is(err, want) {
			t.Fatalf("fixture result revision %d type %s failure %q: got %v, want %v", rev, kind, failure, err, want)
		}
	}
	definitions[0].Script = &customattribute.Script{RunAs: "root", Interpreter: "bash", Body: ": # replacement fixture"}
	publishDefinitions(1)
	refuse("old preview after script replacement", original, "cohort-preview-stale")
	result(1, "integer", 12, "", customattribute.ErrSupersededScript)
	result(2, "string", "12", "", customattribute.ErrInvalidInput)
	held("replacement cannot use the prior result or the wrong type")
	result(2, "integer", 2, "", nil)
	preview("a valid but nonmatching integer", cohort.Excluded, "include-group-nonmember")
	result(2, "integer", 12, "", nil)
	recovered := preview("current revision matches", cohort.Included, "include-group")
	response := call(http.MethodPost, previewPath+"/"+recovered.ID+"/publish", publishBody, true)
	var publication cohort.Publication
	if err := json.Unmarshal(response.Body.Bytes(), &publication); response.Code != http.StatusOK || err != nil || publication.Status != "accepted" || publication.PreviewID != recovered.ID || publication.Pending != 1 {
		t.Fatalf("current publication: status=%d receipt=%+v err=%v", response.Code, publication, err)
	}
	accepted := readDecision("accepted", "/api/v1/mdm/cohorts/publications/"+publication.ID+"/targets", cohort.Included, "include-group")
	if accepted.Delta != cohort.Add || accepted.AuthorityGeneration != generation || !accepted.AuthorityCurrent || accepted.MaterialisationState != "pending" || accepted.AuthorityID == "" {
		t.Fatalf("accepted work not pinned to the current enrolment generation: %+v", accepted)
	}

	result(2, "integer", nil, "timed-out", nil)
	held("failed run makes its last good output unusable")
	_, values, err := attributes.List(ctx, f.session)
	if err != nil || len(values) != len(cases) || !slices.ContainsFunc(values, func(v customattribute.Value) bool {
		return v.DeviceID == endpoint && v.DefinitionID == number && v.ScriptRevision == 2 && v.Source == "script" &&
			v.ValueType == "integer" && v.Value == float64(12) && v.Stale && v.LastError == "timed-out"
	}) {
		t.Fatalf("stale report lost the last good output or added a new row: values=%+v err=%v", values, err)
	}
	result(2, "integer", 12, "", nil)
	preview("fresh output clears failure", cohort.Included, "include-group")
	definitions[0].Script = nil
	publishDefinitions(2)
	result(2, "integer", 12, "", customattribute.ErrSupersededScript)
	held("withdrawn script cannot reintroduce its old output")
	var commits, nativeAssignments int
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_cohort_publications),
 (SELECT count(*) FROM mdm_declaration_assignments WHERE declaration_id=$1)`, declaration).Scan(&commits, &nativeAssignments); err != nil || commits != 1 || nativeAssignments != 0 {
		t.Fatalf("expected only the accepted synthetic decision and no materialisation: publications=%d assignments=%d err=%v", commits, nativeAssignments, err)
	}
}

// scriptOutputFenceTrace runs synchronously on the isolated publisher.
// Observe a successful NOWAIT lock, not merely an attempted one.
type scriptOutputFenceTrace struct {
	commit   func(context.Context) error
	calls    int
	writeErr error
	locked   bool
}

type scriptFenceQuery struct{}

func (f *scriptOutputFenceTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if data.SQL != "SELECT lock_mdm_cohort_sources()" {
		return ctx
	}
	f.calls++
	if f.calls == 1 {
		f.writeErr = f.commit(ctx)
	}
	return context.WithValue(ctx, scriptFenceQuery{}, true)
}

func (f *scriptOutputFenceTrace) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryEndData) {
	if ctx.Value(scriptFenceQuery{}) == true {
		f.locked = data.Err == nil
	}
}
