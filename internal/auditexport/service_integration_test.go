package auditexport

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestExportPersistsArtifactAndBulkReadReceiptAtomically(t *testing.T) {
	ctx := context.Background()
	// The Timeline and export projections use the real directory and
	// credential-ledger tables, even when the selected events have no links.
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	harness := testdb.StartWithSchema(t, source)
	actor := uuid.New()
	now := time.Now().UTC().Truncate(time.Microsecond).Add(123 * time.Nanosecond)
	databaseNow := now.Truncate(time.Microsecond)
	// The download receipt uses the database clock. Fix the two range-boundary
	// events in the past so that receipt cannot fall between them.
	eventStart := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state,created_at) VALUES ($1,'active',$2) RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, actor, eventStart); err != nil {
		t.Fatal(err)
	}
	for index := range 2 {
		if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO audit_events (event_type,actor_user_id,subject_id,occurred_at,data) VALUES ('user.authenticated',$1,$1,$2,'{}'::jsonb)`, actor, eventStart.Add(time.Duration(index)*time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	service, err := NewService(harness.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	service.maximum, service.retention, service.now = 1, time.Hour, func() time.Time { return now }
	// This test proves what is persisted, not how fast a loaded runner reads 10k
	// rows, so windowed exports here run without the wall-clock bound. That the
	// production bound is the two-second budget is pinned by
	// TestNewServiceBoundsWindowedExportsByTheReadBudget; the deadline subtests
	// below prove a deadline at begin and at the receipt write persists nothing.
	service.bound = func(ctx context.Context) (context.Context, context.CancelFunc) { return context.WithCancel(ctx) }
	page, err := service.Timeline(ctx, TimelineQuery{Category: "user", ActorUserID: actor.String(), Search: "authenticated"})
	if err != nil || len(page.Items) != 2 || page.HasMore || page.Items[0].EventType != "user.authenticated" || page.Items[0].ActorUserID == nil || *page.Items[0].ActorUserID != actor.String() {
		t.Fatalf("Timeline() = %+v, %v", page, err)
	}
	if raw, err := json.Marshal(page); err != nil || strings.Contains(string(raw), "data") {
		t.Fatalf("timeline discloses event data: %s, %v", raw, err)
	}
	artifact, err := service.Export(ctx, actor.String(), Scope{EventTypes: []string{"user.authenticated"}}, JSON)
	if err != nil {
		t.Fatal(err)
	}
	if artifact.RowCount != 1 || !artifact.Truncated || artifact.MaximumRows != 1 {
		t.Fatalf("artifact = %#v content=%s", artifact, artifact.Content)
	}
	wantDigest, err := hex.DecodeString(artifact.EvidenceDigest)
	if err != nil {
		t.Fatal(err)
	}
	var artifacts, receipts int
	var persistedDigest, receiptDigest []byte
	var scope string
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT (SELECT count(*) FROM audit_export_artifacts WHERE id=$1 AND requested_by_user_id=$2 AND row_count=1 AND maximum_rows=1 AND truncated AND expires_at=$3),
		       (SELECT count(*) FROM audit_export_bulk_reads WHERE artifact_id=$1 AND actor_user_id=$2 AND row_count=1 AND maximum_rows=1 AND truncated),
		       (SELECT evidence_digest FROM audit_export_artifacts WHERE id=$1),
		       (SELECT evidence_digest FROM audit_export_bulk_reads WHERE artifact_id=$1),
		       (SELECT applied_scope::text FROM audit_export_bulk_reads WHERE artifact_id=$1)`, artifact.ID, actor, databaseNow.Add(time.Hour)).Scan(&artifacts, &receipts, &persistedDigest, &receiptDigest, &scope); err != nil {
		t.Fatal(err)
	}
	if artifacts != 1 || receipts != 1 || !strings.Contains(scope, "user.authenticated") || sha256.Sum256(persistedDigest) != sha256.Sum256(wantDigest) || sha256.Sum256(receiptDigest) != sha256.Sum256(wantDigest) {
		t.Fatalf("artifacts=%d receipts=%d scope=%s digests=%x/%x want=%x", artifacts, receipts, scope, persistedDigest, receiptDigest, wantDigest)
	}
	listed, err := service.List(ctx)
	if err != nil || len(listed) != 1 || listed[0].RequesterUserID != actor.String() || listed[0].Format != JSON || len(listed[0].Scope.EventTypes) != 1 || listed[0].State != Available {
		t.Fatalf("List() = %#v, %v", listed, err)
	}
	reopened, err := service.Open(ctx, actor.String(), artifact.ID)
	if err != nil || string(reopened.Content) != string(artifact.Content) {
		t.Fatalf("Open() = %#v, %v", reopened, err)
	}
	var downloads int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type='export.downloaded' AND actor_user_id=$1 AND subject_id=$2`, actor, artifact.ID).Scan(&downloads); err != nil || downloads != 1 {
		t.Fatalf("download audit events = %d, %v", downloads, err)
	}
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE audit_export_artifacts SET content='{}'::bytea WHERE id=$1`, artifact.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Open(ctx, actor.String(), artifact.ID); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("corrupt Open() error = %v", err)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type='export.downloaded' AND actor_user_id=$1 AND subject_id=$2`, actor, artifact.ID).Scan(&downloads); err != nil || downloads != 1 {
		t.Fatalf("corrupt download audit events = %d, %v", downloads, err)
	}
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE audit_export_artifacts SET content=$2 WHERE id=$1`, artifact.ID, artifact.Content); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE audit_export_artifacts SET expires_at=created_at + interval '1 microsecond' WHERE id=$1`, artifact.ID); err != nil {
		t.Fatal(err)
	}
	listed, err = service.List(ctx)
	if err != nil || len(listed) != 1 || listed[0].State != Expired {
		t.Fatalf("expired List() = %#v, %v", listed, err)
	}
	if _, err := service.Open(ctx, actor.String(), artifact.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired Open() error = %v", err)
	}
	if _, err := service.Export(ctx, actor.String(), Scope{EventTypes: []string{"not-in-current-vocabulary"}}, JSON); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("unknown exact identifier must fail closed: %v", err)
	}
	for _, selective := range []Scope{{Category: "user"}, {ActorID: actor.String()}, {Search: "authenticated"}} {
		if _, err := service.Export(ctx, actor.String(), selective, JSON); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("unanchored selective export scope=%+v error=%v, want invalid", selective, err)
		}
	}
	// A selective miss must stay bounded at a realistic 10k+ population, and
	// traversal must not repeat page-one rows after a newer event arrives.
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO audit_events (event_type, actor_user_id, subject_id, occurred_at, data)
		SELECT 'user.authenticated', $1::uuid, $1::uuid, $2::timestamptz + n * interval '1 microsecond', '{}'::jsonb
		FROM generate_series(1, 10001) AS n`, actor, databaseNow.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	t.Run("dated timeline and current export share names and range", func(t *testing.T) {
		if _, err := harness.MigrationPool().Exec(ctx, `UPDATE users SET display_name='Fixture Auditor', display_name_source='scim', display_name_updated_at=$2 WHERE id=$1`, actor, databaseNow); err != nil {
			t.Fatal(err)
		}
		from, until := eventStart, eventStart.Add(time.Second)
		filters, err := json.Marshal(map[string]any{"from": from, "until": until})
		if err != nil {
			t.Fatal(err)
		}
		var query TimelineQuery
		if err := json.Unmarshal(filters, &query); err != nil {
			t.Fatal(err)
		}
		page, err := service.Timeline(ctx, query)
		if err != nil || len(page.Items) != 1 || !page.Items[0].OccurredAt.Equal(from) || page.WindowTruncated {
			t.Fatalf("dated window = %d rows, truncated=%v, err=%v; want just the inclusive start", len(page.Items), page.WindowTruncated, err)
		}
		wire, err := json.Marshal(page.Items[0])
		if err != nil || !strings.Contains(string(wire), `"actorUserName":"Fixture Auditor"`) || !strings.Contains(string(wire), `"subjectName":"Fixture Auditor"`) {
			t.Fatalf("timeline names = %s, %v", wire, err)
		}
		if _, err := service.Timeline(ctx, TimelineQuery{Cursor: page.WindowToken}); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("removing the dates accepted a signed window: %v", err)
		}
		retained, err := service.Export(ctx, actor.String(), Scope{From: &from, Until: &until}, JSON)
		if err != nil || retained.RowCount != 1 || retained.Truncated || strings.Contains(string(retained.Content), "Fixture Auditor") {
			t.Fatalf("retained range: count=%d truncated=%t err=%v; want one raw row without projected names", retained.RowCount, retained.Truncated, err)
		}
		for _, format := range []Format{JSON, CSV} {
			artifact, err := service.Export(ctx, actor.String(), Scope{From: &from, Until: &until, WindowToken: page.WindowToken}, format)
			if err != nil || artifact.RowCount != 1 || !strings.Contains(string(artifact.Content), "Fixture Auditor") {
				t.Fatalf("%s current filters: count=%d names=%v err=%v", format, artifact.RowCount, strings.Contains(string(artifact.Content), "Fixture Auditor"), err)
			}
			opened, err := service.Open(ctx, actor.String(), artifact.ID)
			if err != nil || opened.EvidenceDigest != artifact.EvidenceDigest || string(opened.Content) != string(artifact.Content) {
				t.Fatalf("reopening named %s artifact did not preserve bytes and digest: %v", format, err)
			}
		}
	})
	t.Run("linked credential stays out of signed-window artifacts", func(t *testing.T) {
		pool := harness.ApplicationPool()
		from := eventStart.Add(time.Minute)
		until := from.Add(time.Second)
		credential, use, linked, unlinked, subject := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
		lower, upper := uuid.New(), uuid.New()
		if _, err := pool.Exec(ctx, `INSERT INTO api_tokens(id,name,token_digest,created_by_user_id,created_at,expires_at)
 VALUES($1,'Fixture agent',sha256(uuid_send($1)),$2,$3,$4)`, credential, actor, eventStart, databaseNow.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `INSERT INTO api_token_audit_events(id,operation,actor_kind,actor_user_id,actor_token_id,subject_token_id,scopes,request_operation,occurred_at)
 VALUES($1,'use','api-token',$2,$3,$3,ARRAY['agent:operations'],'fixture.approve',$4)`, use, actor, credential, from.Add(time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		// The artifact contains the raw window boundary IDs even if those rows
		// fail the filter. Keep both cases under test inside the boundaries so
		// their IDs in the artifact can only come from the exported content.
		if _, err := pool.Exec(ctx, `WITH events AS (
 INSERT INTO audit_events(id,event_type,actor_user_id,subject_id,occurred_at,data) VALUES
 ($7,'foundation.started',NULL,NULL,$5::timestamptz,'{}'),
 ($1,'device.enrollment.approved',$3,$4,$5 + interval '1 millisecond','{}'),
 ($2,'device.enrollment.rejected',$3,$4,$5 + interval '2 milliseconds','{}'),
 ($8,'foundation.started',NULL,NULL,$5 + interval '3 milliseconds','{}') RETURNING id
 ) INSERT INTO api_agent_domain_events(event_id,use_event_id) SELECT id,$6 FROM events WHERE id=$1`, linked, unlinked, actor, subject, from, use, lower, upper); err != nil {
			t.Fatal(err)
		}
		plain, err := service.Timeline(ctx, TimelineQuery{EventID: unlinked.String(), From: &from, Until: &until})
		if err != nil || len(plain.Items) != 1 || plain.Items[0].ActorUserName != "Fixture Auditor" || plain.Items[0].ActorTokenID != "" || plain.Items[0].ActorTokenName != "" {
			t.Fatalf("unlinked event must not borrow the user's credential: %v", err)
		}
		selected := []string{"device.enrollment.approved"}
		query := TimelineQuery{From: &from, Until: &until, ActorUserID: actor.String(), EventNames: selected}
		page, err := service.Timeline(ctx, query)
		if err != nil || len(page.Items) != 1 || page.Items[0].ID != linked.String() || page.Items[0].ActorTokenID != credential.String() || page.Items[0].ActorTokenName != "Fixture agent" {
			t.Fatalf("exact credential attribution did not match the fixture: %v", err)
		}
		claims, err := service.parseWindow(page.WindowToken, query)
		if err != nil || claims.Lower.ID != lower.String() || claims.Upper.ID != upper.String() {
			t.Fatal("raw window boundaries must not be the linked or unlinked event")
		}
		for _, format := range []Format{JSON, CSV} {
			artifact, err := service.Export(ctx, actor.String(), Scope{From: &from, Until: &until, ActorID: actor.String(), EventTypes: selected, WindowToken: page.WindowToken}, format)
			if err != nil {
				t.Errorf("%s signed-window export of linked event: %v", format, err)
				continue
			}
			content := string(artifact.Content)
			if artifact.RowCount != 1 || artifact.Truncated || !strings.Contains(content, linked.String()) || !strings.Contains(content, "Fixture Auditor") ||
				strings.Contains(content, unlinked.String()) || strings.Contains(content, credential.String()) || strings.Contains(content, "Fixture agent") {
				t.Errorf("%s signed-window export did not preserve its row and person, or exposed timeline-only credential data", format)
			}
		}
	})
	t.Run("a configuration token is named for its owner's events only", func(t *testing.T) {
		pool := harness.ApplicationPool()
		from := eventStart.Add(2 * time.Minute)
		until := from.Add(time.Second)
		credential, use, applied, foreign, other := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
		if _, err := pool.Exec(ctx, `WITH person AS (INSERT INTO users(id,state,created_at) VALUES ($1,'active',$2) RETURNING id)
			INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, other, eventStart); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `INSERT INTO api_tokens(id,name,token_digest,created_by_user_id,created_at,expires_at)
 VALUES($1,'Fixture apply',sha256(uuid_send($1)),$2,$3,$4)`, credential, actor, eventStart, databaseNow.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `INSERT INTO api_token_audit_events(id,operation,actor_kind,actor_token_id,subject_token_id,scopes,occurred_at)
 VALUES($1,'use','api-token',$2,$2,ARRAY['fleet-config:apply'],$3)`, use, credential, from); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `WITH events AS (
 INSERT INTO audit_events(id,event_type,actor_user_id,subject_id,occurred_at,data) VALUES
 ($1,'device.enrollment.approved',$3,$3,$5,'{}'),
 ($2,'device.enrollment.approved',$4,$4,$5,'{}') RETURNING id
 ) INSERT INTO api_agent_domain_events(event_id,use_event_id) SELECT id,$6 FROM events`, applied, foreign, actor, other, from, use); err != nil {
			t.Fatal(err)
		}
		for event, want := range map[uuid.UUID]string{applied: "Fixture apply", foreign: ""} {
			page, err := service.Timeline(ctx, TimelineQuery{EventID: event.String(), From: &from, Until: &until})
			if err != nil || len(page.Items) != 1 || page.Items[0].ActorTokenName != want {
				t.Fatalf("timeline names %+v, want token %q: %v", page.Items, want, err)
			}
		}
	})
	t.Run("person picker, System and device selectors", func(t *testing.T) {
		people, err := service.People(ctx, "fixture aud")
		if err != nil || len(people) != 1 || people[0].ID != actor.String() || people[0].Name != "Fixture Auditor" {
			t.Fatalf("people = %+v, %v", people, err)
		}
		device := uuid.New()
		from, until := databaseNow.Add(-time.Hour), databaseNow
		if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix)
			VALUES($1,'Fixture Mac','test','active',$2,$3,'macos','/opt/homebrew')`, device, actor, from); err != nil {
			t.Fatal(err)
		}
		if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data) VALUES
			('device.enrollment.approved',$1,$2,$3,'{}'), ('foundation.started',NULL,NULL,$3,'{}')`, actor, device, from); err != nil {
			t.Fatal(err)
		}
		devicePage, err := service.Timeline(ctx, TimelineQuery{From: &from, Until: &until, DeviceID: device.String()})
		if err != nil || len(devicePage.Items) != 1 || devicePage.Items[0].SubjectName != "Fixture Mac" || devicePage.Items[0].SubjectKind != "device" {
			t.Fatalf("device filter = %+v, %v", devicePage, err)
		}
		if _, err := service.Export(ctx, actor.String(), Scope{From: &from, Until: &until, WindowToken: devicePage.WindowToken}, JSON); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("removing the device admitted a signed export: %v", err)
		}
		deviceExport, err := service.Export(ctx, actor.String(), Scope{From: &from, Until: &until, WindowToken: devicePage.WindowToken, DeviceID: device.String()}, JSON)
		if err != nil || deviceExport.RowCount != 1 || !strings.Contains(string(deviceExport.Content), "Fixture Mac") {
			t.Fatalf("device export count=%d err=%v", deviceExport.RowCount, err)
		}
		systemPage, err := service.Timeline(ctx, TimelineQuery{From: &from, Until: &until, ActorUserID: "system"})
		if err != nil || len(systemPage.Items) != 1 || systemPage.Items[0].EventType != "foundation.started" {
			t.Fatalf("System filter = %+v, %v", systemPage, err)
		}
	})
	first, err := service.Timeline(ctx, TimelineQuery{})
	if err != nil || len(first.Items) != TimelinePageSize || !first.WindowTruncated || !first.HasMore || first.NextCursor == "" || first.WindowToken == "" {
		t.Fatalf("first bounded page = %+v, %v", first, err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO audit_events (event_type, actor_user_id, subject_id, occurred_at, data) VALUES ('user.authenticated',$1,$1,$2,'{}'::jsonb)`, actor, databaseNow.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	second, err := service.Timeline(ctx, TimelineQuery{Cursor: first.NextCursor})
	if err != nil || len(second.Items) != TimelinePageSize || second.Items[0].ID == first.Items[0].ID || !second.Items[0].OccurredAt.Before(first.Items[len(first.Items)-1].OccurredAt) {
		t.Fatalf("second cursor page = %+v, %v", second, err)
	}
	anchoredFirst, err := service.Timeline(ctx, TimelineQuery{Cursor: first.WindowToken})
	if err != nil || anchoredFirst.WindowToken != first.WindowToken || len(anchoredFirst.Items) != TimelinePageSize || anchoredFirst.Items[0].ID != first.Items[0].ID {
		t.Fatalf("returning to first page changed anchor/window: first=%+v reloaded=%+v err=%v", first, anchoredFirst, err)
	}
	if _, err := service.Timeline(ctx, TimelineQuery{Search: "different", Cursor: first.NextCursor}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("cursor must reject filter changes: %v", err)
	}
	service.maximum = MaximumRows
	service.timelineSlots <- struct{}{}
	service.timelineSlots <- struct{}{}
	_, busyErr := service.Export(ctx, actor.String(), Scope{WindowToken: first.WindowToken}, JSON)
	<-service.timelineSlots
	<-service.timelineSlots
	if !errors.Is(busyErr, ErrUnavailable) {
		t.Fatalf("busy window export = %v, want unavailable", busyErr)
	}
	bounded, err := service.Export(ctx, actor.String(), Scope{WindowToken: first.WindowToken}, JSON)
	if err != nil || bounded.RowCount != TimelineWindowSize || bounded.Truncated {
		logArtifactWriteTiming(t, err)
		t.Fatalf("window export = %+v, %v", bounded, err)
	}
	var boundScope Scope
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT applied_scope FROM audit_export_bulk_reads WHERE artifact_id=$1`, bounded.ID).Scan(&boundScope); err != nil || boundScope.WindowLower == nil || boundScope.WindowUpper == nil || !boundScope.WindowTruncated || boundScope.WindowToken != first.WindowToken {
		t.Fatalf("window receipt = %+v, %v", boundScope, err)
	}
	if _, err := service.Export(ctx, actor.String(), Scope{Category: "user", WindowToken: first.WindowToken}, JSON); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("window export must reject filter changes: %v", err)
	}
	names, err := service.Timeline(ctx, TimelineQuery{Category: "user", ActorUserID: actor.String(), EventNames: []string{"user.authenticated"}, Search: "authenticated"})
	if err != nil || len(names.Items) != TimelinePageSize {
		t.Fatalf("exact-name intersection = %+v, %v", names, err)
	}
	filteredWindow, err := service.Export(ctx, actor.String(), Scope{Category: "user", ActorID: actor.String(), Search: "authenticated", EventTypes: []string{"user.authenticated"}, WindowToken: names.WindowToken}, JSON)
	if err != nil || filteredWindow.RowCount != TimelineWindowSize || filteredWindow.Truncated {
		t.Fatalf("matching window export = %+v, %v", filteredWindow, err)
	}
	var applied Scope
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT applied_scope FROM audit_export_bulk_reads WHERE artifact_id=$1`, filteredWindow.ID).Scan(&applied); err != nil || applied.Category != "user" || applied.ActorID != actor.String() || applied.Search != "authenticated" || len(applied.EventTypes) != 1 || applied.EventTypes[0] != "user.authenticated" || applied.WindowLower == nil || applied.WindowUpper == nil || !applied.WindowTruncated {
		t.Fatalf("filtered-window receipt scope = %+v, %v", applied, err)
	}
	emptyIntersection, err := service.Timeline(ctx, TimelineQuery{Category: "mdm", EventNames: []string{"user.authenticated"}})
	if err != nil || len(emptyIntersection.Items) != 0 || emptyIntersection.WindowToken == "" {
		t.Fatalf("empty intersection = %+v, %v", emptyIntersection, err)
	}
	missing, err := service.Timeline(ctx, TimelineQuery{Search: "a name that cannot match any audit event"})
	if err != nil || len(missing.Items) != 0 || !missing.WindowTruncated {
		t.Fatalf("selective miss = %+v, %v", missing, err)
	}
	missExport, err := service.Export(ctx, actor.String(), Scope{Search: "a name that cannot match any audit event", WindowToken: missing.WindowToken}, JSON)
	if err != nil || missExport.RowCount != 0 || missExport.Truncated {
		t.Fatalf("window with zero matches should disclose raw-window exclusion but not claim returned-row truncation: artifact=%+v err=%v", missExport, err)
	}
	var missedScope Scope
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT applied_scope FROM audit_export_bulk_reads WHERE artifact_id=$1`, missExport.ID).Scan(&missedScope); err != nil || !missedScope.WindowTruncated {
		t.Fatalf("zero-match exclusion receipt scope=%+v err=%v", missedScope, err)
	}

	t.Run("deadline exhausted at begin persists nothing", func(t *testing.T) {
		const counts = `SELECT (SELECT count(*) FROM audit_export_artifacts), (SELECT count(*) FROM audit_export_bulk_reads)`
		var artifactsBefore, receiptsBefore int
		if err := harness.ApplicationPool().QueryRow(ctx, counts).Scan(&artifactsBefore, &receiptsBefore); err != nil {
			t.Fatal(err)
		}
		bound := service.bound
		defer func() { service.bound = bound }()
		// A deadline in the past is exhausted whatever the runner speed.
		service.bound = func(ctx context.Context) (context.Context, context.CancelFunc) {
			return context.WithDeadline(ctx, time.Unix(0, 0))
		}
		artifact, err := service.Export(ctx, actor.String(), Scope{WindowToken: first.WindowToken}, JSON)
		if !errors.Is(err, ErrUnavailable) || artifact.ID != "" || len(artifact.Content) != 0 || !strings.Contains(err.Error(), "stage=begin cause=deadline") {
			t.Fatalf("exhausted deadline = %+v, %v", artifact, err)
		}
		var artifactsAfter, receiptsAfter int
		if err := harness.ApplicationPool().QueryRow(ctx, counts).Scan(&artifactsAfter, &receiptsAfter); err != nil {
			t.Fatal(err)
		}
		if artifactsAfter != artifactsBefore || receiptsAfter != receiptsBefore {
			t.Fatalf("exhausted deadline changed counts: artifacts %d to %d, receipts %d to %d", artifactsBefore, artifactsAfter, receiptsBefore, receiptsAfter)
		}
	})

	t.Run("deadline during the receipt write persists nothing", func(t *testing.T) {
		const counts = `SELECT (SELECT count(*) FROM audit_export_artifacts), (SELECT count(*) FROM audit_export_bulk_reads)`
		var artifactsBefore, receiptsBefore int
		if err := harness.ApplicationPool().QueryRow(ctx, counts).Scan(&artifactsBefore, &receiptsBefore); err != nil {
			t.Fatal(err)
		}
		bound := service.bound
		defer func() { service.bound = bound }()
		// Cancel the export's own bound (not the caller) at a point the test chooses.
		expired := make(chan context.CancelFunc, 1)
		service.bound = func(ctx context.Context) (context.Context, context.CancelFunc) {
			bounded, expire := context.WithCancel(ctx)
			expired <- expire
			return bounded, expire
		}
		lock, err := harness.MigrationPool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = lock.Rollback(ctx) }()
		if _, err := lock.Exec(ctx, `LOCK TABLE audit_export_bulk_reads IN SHARE MODE`); err != nil {
			t.Fatal(err)
		}
		type result struct {
			artifact Artifact
			err      error
		}
		done := make(chan result, 1)
		go func() {
			artifact, err := service.Export(ctx, actor.String(), Scope{WindowToken: first.WindowToken}, JSON)
			done <- result{artifact, err}
		}()
		// The artifact insert has succeeded and the receipt insert waits on the lock.
		// A block anywhere else fails here within the wait, not at the test watchdog.
		waitUntil := time.Now().Add(30 * time.Second)
		for {
			if time.Now().After(waitUntil) {
				t.Fatal("the receipt insert never blocked on the table lock")
			}
			var waiting int
			if err := harness.MigrationPool().QueryRow(ctx, `SELECT count(*) FROM pg_locks WHERE relation='audit_export_bulk_reads'::regclass AND NOT granted`).Scan(&waiting); err != nil {
				t.Fatal(err)
			}
			if waiting > 0 {
				break
			}
			select {
			case early := <-done:
				t.Fatalf("export finished before the receipt write blocked: %+v, %v", early.artifact, early.err)
			case <-time.After(10 * time.Millisecond):
			}
		}
		(<-expired)()
		got := <-done
		if err := lock.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		if !errors.Is(got.err, ErrUnavailable) || got.artifact.ID != "" || len(got.artifact.Content) != 0 || !strings.Contains(got.err.Error(), "stage=write-receipt cause=deadline") {
			t.Fatalf("deadline during receipt write = %+v, %v", got.artifact, got.err)
		}
		var artifactsAfter, receiptsAfter int
		if err := harness.ApplicationPool().QueryRow(ctx, counts).Scan(&artifactsAfter, &receiptsAfter); err != nil {
			t.Fatal(err)
		}
		if artifactsAfter != artifactsBefore || receiptsAfter != receiptsBefore {
			t.Fatalf("deadline during receipt write changed counts: artifacts %d to %d, receipts %d to %d", artifactsBefore, artifactsAfter, receiptsBefore, receiptsAfter)
		}
	})

	t.Run("receipt write refusal", func(t *testing.T) {
		const counts = `SELECT (SELECT count(*) FROM audit_export_artifacts), (SELECT count(*) FROM audit_export_bulk_reads)`
		var artifactsBefore, receiptsBefore int
		if err := harness.ApplicationPool().QueryRow(ctx, counts).Scan(&artifactsBefore, &receiptsBefore); err != nil {
			t.Fatal(err)
		}
		// Reject new receipts without changing the existing rows in this disposable database.
		if _, err := harness.MigrationPool().Exec(ctx, `ALTER TABLE audit_export_bulk_reads ADD CONSTRAINT fixture_refuses_receipts CHECK (false) NOT VALID`); err != nil {
			t.Fatal(err)
		}
		artifact, err := service.Export(ctx, actor.String(), Scope{Search: "a name that cannot match any audit event", WindowToken: missing.WindowToken}, JSON)
		if !errors.Is(err, ErrUnavailable) || artifact.ID != "" || len(artifact.Content) != 0 {
			t.Fatalf("receipt refusal returned an artifact=%t, error=%v", artifact.ID != "" || len(artifact.Content) != 0, err)
		}
		var artifactsAfter, receiptsAfter int
		if err := harness.ApplicationPool().QueryRow(ctx, counts).Scan(&artifactsAfter, &receiptsAfter); err != nil {
			t.Fatal(err)
		}
		if artifactsAfter != artifactsBefore || receiptsAfter != receiptsBefore {
			t.Fatalf("receipt refusal changed counts: artifacts %d to %d, receipts %d to %d", artifactsBefore, artifactsAfter, receiptsBefore, receiptsAfter)
		}
		if err.Error() != "audit export unavailable: stage=write-receipt cause=database sqlstate=23514" {
			t.Fatalf("receipt refusal did not identify its stage and class without database error text: %v", err)
		}
	})
}

func logArtifactWriteTiming(t *testing.T, err error) {
	t.Helper()
	var unavailable *unavailableError
	if !errors.As(err, &unavailable) || unavailable.writeTiming == nil {
		return
	}
	timing := unavailable.writeTiming
	t.Logf("artifact-write deadline timing: admission=%s begin=%s read=%s prepare_artifact=%s remaining_before_artifact=%s write_artifact=%s",
		timing.admission, timing.begin, timing.read, timing.prepareArtifact, timing.remainingBeforeArtifact, timing.writeArtifact)
}

func TestPersistedAuditExportScopesRetainHistoricalEventNames(t *testing.T) {
	scope := Scope{EventTypes: []string{"retired.audit.identifier"}}
	if !scope.valid() || scope.canonical().EventTypes[0] != "retired.audit.identifier" {
		t.Fatalf("historical exact identifier rejected from receipt: %+v", scope)
	}
}

func TestAuditEventSearchNormalizesEnrollmentSpelling(t *testing.T) {
	for _, term := range []string{"enrollment", "enrolment", "ENROLMENT"} {
		matches := matchingEventTypes("", term)
		var device, mdm bool
		for _, eventType := range matches {
			device = device || strings.HasPrefix(eventType, "device.enrollment.")
			mdm = mdm || strings.HasPrefix(eventType, "mdm.enrolment.")
		}
		if !device || !mdm {
			t.Fatalf("%q matched device=%t mdm=%t", term, device, mdm)
		}
	}
	// The console labels these events in British spelling.
	for term, want := range map[string]string{
		"preauthorisation minted": "device.enrollment.preauthorization.minted",
		"schedule materialised":   "operation.schedule.materialized",
	} {
		if matches := matchingEventTypes("", term); len(matches) != 1 || matches[0] != want {
			t.Fatalf("%q matched %q, want %q", term, matches, want)
		}
	}
	if len(matchingEventTypes("", "a name that cannot match any audit event")) != 0 {
		t.Fatal("unmatched selective search broadened")
	}
}

func TestExportUsesTimelineRangeBoundaries(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	pool := testdb.StartWithSchema(t, source).ApplicationPool()
	actor := uuid.New()
	at := time.Date(2025, time.January, 1, 0, 0, 0, 0, time.UTC)
	if _, err := pool.Exec(ctx, `WITH person AS (INSERT INTO users(id,state,created_at) VALUES ($1,'active',$2) RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, actor, at); err != nil {
		t.Fatal(err)
	}
	for i := range 2 {
		if _, err := pool.Exec(ctx, `INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data) VALUES ('user.authenticated',$1,$1,$2,'{}'::jsonb)`, actor, at.Add(time.Duration(i)*time.Microsecond)); err != nil {
			t.Fatal(err)
		}
	}
	service, err := NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	from := at.Add(time.Nanosecond)
	until := from.Add(time.Microsecond)
	page, err := service.Timeline(ctx, TimelineQuery{From: &from, Until: &until})
	if err != nil || len(page.Items) != 1 || !page.Items[0].OccurredAt.Equal(at.Add(time.Microsecond)) {
		t.Fatalf("timeline returned %d events, want only the second: %v", len(page.Items), err)
	}
	for _, format := range []Format{JSON, CSV} {
		artifact, err := service.Export(ctx, actor.String(), Scope{From: &from, Until: &until}, format)
		if err != nil {
			t.Fatal(err)
		}
		if artifact.RowCount != 1 || !strings.Contains(string(artifact.Content), page.Items[0].ID) {
			t.Errorf("%s export disagreed with the timeline at fractional bounds (%d rows)", format, artifact.RowCount)
		}
	}
}
