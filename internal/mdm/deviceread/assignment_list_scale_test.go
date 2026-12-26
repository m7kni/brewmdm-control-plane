package deviceread

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb/rolefixture"
)

// BenchmarkAssignmentListScaleEnrolments times individual pages. Use -benchtime=200x
// for ten full walks after warm-up. Keep the device workload in step.
func BenchmarkAssignmentListScaleEnrolments(b *testing.B) {
	ctx := devicescope.WithNarrowed(b.Context())
	source, err := currentSchema()
	if err != nil {
		b.Fatal(err)
	}
	h := testdb.StartWithSchema(b, source)
	actor := seedAssignmentList(b, h)
	trace := new(assignmentListTrace)
	config := h.ApplicationPool().Config()
	config.ConnConfig.Tracer = trace
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(pool.Close)
	service, err := NewService(pool, ProfileIdentity{Identifier: "com.example.enrolment", UUID: uuid.NewString()}, 100)
	if err != nil {
		b.Fatal(err)
	}
	limits := adminapi.Limits{PageItems: 50, CursorUTF8Bytes: 256, ResponseBytes: 1 << 20}
	cursor := ""
	read := func(b *testing.B, page int) time.Duration {
		start := time.Now()
		result, err := service.Enrolments(ctx, actor, cursor, EnrolmentListActive, limits)
		elapsed := time.Since(start)
		if err != nil || len(result.Enrolments) != 50 || (result.NextCursor != nil) != (page < 19) {
			b.Fatalf("page %d: rows=%d more=%t err=%v", page, len(result.Enrolments), result.NextCursor != nil, err)
		}
		for i, item := range result.Enrolments {
			// The first 20 of every 200 consecutive IDs are in scope.
			index := page*50 + i
			want := fmt.Sprintf("10000000-0000-4000-8000-%012d", index/20*200+index%20+1)
			if item.EnrolmentID != want {
				b.Fatalf("row %d: got %s, want %s", index, item.EnrolmentID, want)
			}
		}
		cursor = ""
		if result.NextCursor != nil {
			cursor = *result.NextCursor
		}
		return elapsed
	}
	for page := range 20 {
		read(b, page)
	}
	b.Run("Service", func(b *testing.B) {
		trace.explain(b, h.ApplicationPool())
		cursor = ""
		measureAssignmentPages(b, func(page int) time.Duration { return read(b, page) })
	})
	b.Run("ListSQL", func(b *testing.B) {
		trace.replay(b, h.ApplicationPool())
	})
}

func measureAssignmentPages(b *testing.B, read func(int) time.Duration) {
	var samples []time.Duration
	for b.Loop() {
		samples = append(samples, read(len(samples)%20))
	}
	slices.Sort(samples)
	b.ReportMetric(float64(samples[(95*len(samples)-1)/100]), "ns/p95-page")
}

func seedAssignmentList(b *testing.B, h *testdb.Harness) auth.Session {
	ctx, db := b.Context(), h.MigrationPool()
	exec := func(sql string) {
		b.Helper()
		if _, err := db.Exec(ctx, sql); err != nil {
			b.Fatal(err)
		}
	}
	owner, err := rolefixture.Create(ctx, db, rolefixture.RoleSpec{UserID: uuid.MustParse("20000000-0000-4000-8000-000000000001"), Role: "owner"})
	if err != nil {
		b.Fatal(err)
	}
	exec(`INSERT INTO custom_roles(id,name,revision,created_by_user_id,created_at,updated_by_user_id,updated_at)
 SELECT ('30000000-0000-4000-8000-'||lpad(n::text,12,'0'))::uuid,'Scale '||n,1,id,now(),id,now()
 FROM users CROSS JOIN generate_series(1,20) n WHERE id='20000000-0000-4000-8000-000000000001';
 INSERT INTO custom_role_capabilities(role_id,capability) SELECT id,'fleet.read' FROM custom_roles WHERE name LIKE 'Scale %';
 INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at)
 SELECT ('40000000-0000-4000-8000-'||lpad(n::text,12,'0'))::uuid,'Scale '||n,1,'20000000-0000-4000-8000-000000000001',now(),now() FROM generate_series(1,200) n;
 INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at)
 SELECT id,1,name,sha256(id::text::bytea),created_by_user_id,created_at FROM device_groups;
 INSERT INTO mdm_devices(device_channel_id,operating_system,os_version,platform,model_family,authentication_generation)
 SELECT n::text,'iOS','26.1','ios','iPhone',md5('generation-'||n)::uuid FROM generate_series(1,10000) n;
 INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,topic,push_magic,token_hex,token_update_tally)
 SELECT ('10000000-0000-4000-8000-'||lpad(n::text,12,'0'))::uuid,n::text,n::text,'device',true,'topic','magic','aa',1 FROM generate_series(1,10000) n;
 INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id)
 SELECT ('40000000-0000-4000-8000-'||lpad(((n-1)%200+1)::text,12,'0'))::uuid,1,
 ('10000000-0000-4000-8000-'||lpad(n::text,12,'0'))::uuid FROM generate_series(1,10000) n`)
	person, err := rolefixture.Create(ctx, db, rolefixture.RoleSpec{UserID: uuid.MustParse("20000000-0000-4000-8000-000000000002"), Role: "custom", Source: "local", CustomRoleID: uuid.NullUUID{UUID: uuid.MustParse("30000000-0000-4000-8000-000000000001"), Valid: true}})
	if err != nil {
		b.Fatal(err)
	}
	var groups []uuid.UUID
	for n := range 20 {
		groups = append(groups, uuid.MustParse(fmt.Sprintf("40000000-0000-4000-8000-%012d", n+1)))
	}
	if err := rolefixture.SetScope(ctx, db, rolefixture.ScopeSpec{UserID: person, Limited: true, GroupIDs: groups, SetByUserID: uuid.NullUUID{UUID: owner, Valid: true}}); err != nil {
		b.Fatal(err)
	}
	session := uuid.New()
	if _, err := db.Exec(ctx, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,idle_expires_at,absolute_expires_at)
 VALUES($1,$2,'general',sha256('scale token'),sha256('scale csrf'),now(),now()+interval '1 hour',now()+interval '2 hours')`, session, person); err != nil {
		b.Fatal(err)
	}
	testdb.SignIn(ctx, b, db, session)
	exec(`ANALYZE`)
	return auth.Session{ID: session.String(), UserID: person.String(), Scope: authz.GeneralSession}
}

// Capture a real page, including the qualified assignment IDs. Re-plan on a
// separate application connection so EXPLAIN is outside the timed requests.
type assignmentListTrace struct{ pages []pgx.TraceQueryStartData }

func (t *assignmentListTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if len(t.pages) < 20 && strings.Contains(data.SQL, "WITH access_scope AS MATERIALIZED") {
		data.Args = slices.Clone(data.Args)
		t.pages = append(t.pages, data)
	}
	return ctx
}
func (*assignmentListTrace) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

// Replay the service's SQL separately to measure the coverage join without
// requiring a multiple-role session. Include the lookahead row before paging.
func (t *assignmentListTrace) replay(b *testing.B, pool *pgxpool.Pool) {
	t.explain(b, pool)
	read := func(page int) time.Duration {
		q := t.pages[page]
		start := time.Now()
		rows, err := pool.Query(b.Context(), q.SQL, q.Args...)
		if err != nil {
			b.Fatal(err)
		}
		defer rows.Close()
		var ids [51]uuid.UUID
		fields := make([]any, len(rows.FieldDescriptions()))
		count := 0
		for rows.Next() {
			fields[0] = &ids[count]
			if err := rows.Scan(fields...); err != nil {
				b.Fatal(err)
			}
			count++
		}
		elapsed := time.Since(start)
		if rows.Err() != nil || count != min(51, 1000-page*50) {
			b.Fatalf("SQL page %d: rows=%d err=%v", page, count, rows.Err())
		}
		for i, id := range ids[:count] {
			index := page*50 + i
			if id.String() != fmt.Sprintf("10000000-0000-4000-8000-%012d", index/20*200+index%20+1) {
				b.Fatalf("SQL row %d: unexpected ID %s", index, id)
			}
		}
		return elapsed
	}
	for page := range 20 {
		read(page)
	}
	measureAssignmentPages(b, read)
}

func (t *assignmentListTrace) explain(b *testing.B, pool *pgxpool.Pool) {
	if len(t.pages) != 20 {
		b.Fatalf("captured %d pages, want 20", len(t.pages))
	}
	type node struct {
		Name     string `json:"Subplan Name"`
		Relation string `json:"Relation Name"`
		Loops    int    `json:"Actual Loops"`
		Rows     int    `json:"Actual Rows"`
		Plans    []node
	}
	var plans []struct{ Plan node }
	if err := pool.QueryRow(b.Context(), "EXPLAIN (ANALYZE, TIMING OFF, FORMAT JSON) "+t.pages[0].SQL, t.pages[0].Args...).Scan(&plans); err != nil {
		b.Fatal(err)
	}
	var scope bool
	var visit func(node, bool)
	visit = func(n node, inScope bool) {
		if n.Name == "CTE access_scope" {
			inScope = true
			scope = n.Loops == 1 && n.Rows == 20
		}
		if inScope || n.Relation == "access_assignments" || n.Relation == "access_assignment_groups" {
			b.Logf("EXPLAIN %s %s loops=%d rows=%d", n.Name, n.Relation, n.Loops, n.Rows)
			if !inScope || n.Loops > 20 {
				b.Fatal("assignment lookup outside once-per-page scope resolution")
			}
		}
		for _, child := range n.Plans {
			visit(child, inScope)
		}
	}
	visit(plans[0].Plan, false)
	if !scope {
		b.Fatal("expected one scope evaluation yielding 20 group rows")
	}
}
