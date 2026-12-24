package groups

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type summaryTrace struct {
	sync.Mutex
	statements []string
}

func (s *summaryTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	s.Lock()
	defer s.Unlock()
	s.statements = append(s.statements, data.SQL)
	return ctx
}

func (*summaryTrace) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func (s *summaryTrace) queries() []string {
	s.Lock()
	defer s.Unlock()
	queries := s.statements
	s.statements = nil
	return queries
}

func TestGroupSummariesIncludeMDMOnlyMembersWithoutPerGroupReads(t *testing.T) {
	t.Parallel()
	h := startGroupSchema(t)
	ctx := context.Background()
	owner := seedGroupSession(ctx, t, h, "owner")
	f := newAgentlessFixture(ctx, t, h)
	tracer := &summaryTrace{}
	config := h.ApplicationPool().Config().Copy()
	config.ConnConfig.Tracer = tracer
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	service := NewService(pool, Limits{PageItems: 2, CursorUTF8Bytes: 1024, ResponseBytes: 1 << 20, NameUTF8Bytes: 128, DescriptionUTF8Bytes: 512, MaximumTargets: 8})
	create := func(name string, endpoints ...string) MutationResult {
		t.Helper()
		result, err := service.Create(ctx, CreateInput{UserID: owner.UserID, SessionID: owner.ID, Name: name, EndpointIDs: endpoints, IdempotencyDigest: testDigest("summary-" + name), RequestFingerprint: testDigest("summary-request-" + name)})
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	const endpointName = `Studio "Mac" & desk`
	endpoint := seedGroupEndpoint(ctx, t, h, owner.UserID, endpointName)
	seedGroupEndpoint(ctx, t, h, owner.UserID, "outside this group")
	create("A empty")
	create("B static", endpoint)
	dynamic := create("C dynamic")
	correlated := f.device("macos", "Mac", "macOS")
	f.correlate(correlated, "verified", &endpoint)
	f.osVersion(correlated, "26.0")
	mdmOnly := f.device("macos", "Mac", "macOS")
	f.osVersion(mdmOnly, "26.0")
	rule := Rule{Predicate: &Predicate{Fact: "ddm.device.operating-system.version", Op: "equals", Value: "26.0"}}
	if err := service.SetRule(ctx, SetRuleInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: dynamic.Group.ID, Rule: rule}); err != nil {
		t.Fatal(err)
	}
	if _, changed, err := service.Evaluate(ctx, EvaluateInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: dynamic.Group.ID, TriggerKind: "on-demand"}); err != nil || !changed {
		t.Fatalf("evaluate changed=%v err=%v", changed, err)
	}

	type wireSummary struct {
		Name            string
		Kind            string
		CurrentRevision uint64
		MemberCount     *uint64
	}
	assertPage := func(search, cursor string, names, kinds []string, revisions, counts []uint64) (*string, int) {
		t.Helper()
		tracer.queries()
		page, err := service.List(ctx, ListInput{UserID: owner.UserID, SessionID: owner.ID, Search: search, Cursor: cursor})
		if err != nil {
			t.Fatal(err)
		}
		queries := tracer.queries()
		raw, err := json.Marshal(page.Items)
		if err != nil {
			t.Fatal(err)
		}
		var items []wireSummary
		if err := json.Unmarshal(raw, &items); err != nil {
			t.Fatal(err)
		}
		if len(items) != len(names) {
			t.Fatalf("page items=%d want %d", len(items), len(names))
		}
		for i, item := range items {
			if item.Name != names[i] || item.Kind != kinds[i] || item.CurrentRevision != revisions[i] || item.MemberCount == nil || *item.MemberCount != counts[i] {
				t.Fatalf("list summary %d = %s; want %s / %s / %d / %d", i, raw, names[i], kinds[i], revisions[i], counts[i])
			}
		}
		summaryReads := 0
		for _, query := range queries {
			if strings.Contains(query, "device_group_enrolment_memberships") {
				summaryReads++
			}
		}
		if summaryReads != 1 {
			t.Fatalf("membership reads = %d; want one summary statement", summaryReads)
		}
		return page.NextCursor, len(queries)
	}
	cursor, firstQueries := assertPage("", "", []string{"A empty", "B static"}, []string{"static", "static"}, []uint64{1, 1}, []uint64{0, 1})
	if cursor == nil {
		t.Fatal("missing continuation")
	}
	_, secondQueries := assertPage("", *cursor, []string{"C dynamic"}, []string{"dynamic"}, []uint64{2}, []uint64{2})
	_, searchedQueries := assertPage("static", "", []string{"B static"}, []string{"static"}, []uint64{1}, []uint64{1})
	if firstQueries != secondQueries || firstQueries != searchedQueries {
		t.Fatalf("queries for two groups, one group, search = %d, %d, %d; want fixed work per nonempty page", firstQueries, secondQueries, searchedQueries)
	}

	read, err := service.Read(ctx, owner.UserID, owner.ID, dynamic.Group.ID)
	if err != nil {
		t.Fatal(err)
	}
	if read.Group.Kind != KindDynamic || read.Group.MemberCount != 2 || len(read.EndpointMembers) != 1 {
		t.Fatalf("current summary was not mixed or its endpoint detail was not scoped: %+v", read)
	}
	member := read.EndpointMembers[0]
	if member.EndpointID != endpoint || member.Name != endpointName || member.Platform != "macos" || member.Liveness == nil || *member.Liveness != "never-seen" {
		t.Fatalf("endpoint display did not preserve fleet data: %+v", member)
	}
	t.Run("display projection cannot consume the required roster budget", func(t *testing.T) {
		size := func(result MutationResult) uint64 {
			t.Helper()
			encoded, err := json.Marshal(CurrentDetail{Result: result})
			if err != nil {
				t.Fatal(err)
			}
			return uint64(len(encoded) + 1) // include the wire newline
		}
		core := read
		core.EndpointMembers = nil
		for _, check := range []struct {
			cap        uint64
			incomplete bool
			members    []EndpointMember
		}{
			{size(core), true, nil},
			{size(read) - 1, true, nil},
			{size(read), false, read.EndpointMembers},
		} {
			limits := service.limits
			limits.ResponseBytes = check.cap
			got, err := NewService(pool, limits).Read(ctx, owner.UserID, owner.ID, dynamic.Group.ID)
			if err != nil || !reflect.DeepEqual(got.Revision, read.Revision) {
				t.Fatalf("required exact revision did not survive the display budget %d: %v", check.cap, err)
			}
			if size(got) > check.cap || !reflect.DeepEqual(got.EndpointMembers, check.members) || got.EndpointMembersIncomplete != check.incomplete {
				t.Fatalf("display data or incomplete state is wrong at %d bytes: %+v", check.cap, got)
			}
		}
	})
	revision, err := service.ReadRevision(ctx, owner.UserID, owner.ID, dynamic.Group.ID, read.Group.CurrentRevision)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range []Revision{read.Revision, revision} {
		raw, err := json.Marshal(item)
		if err != nil {
			t.Fatal(err)
		}
		var wire struct {
			EndpointIDs []string
			MDMMembers  []struct {
				EnrolmentID string
				Source      string
			}
		}
		if err := json.Unmarshal(raw, &wire); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(wire.EndpointIDs, []string{endpoint}) || len(wire.MDMMembers) != 1 || wire.MDMMembers[0].EnrolmentID != mdmOnly.enrolment.String() || wire.MDMMembers[0].Source != "mdm" {
			t.Fatalf("revision did not separate the agent endpoint and the MDM-only enrolment: %s", raw)
		}
	}
	tx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	frozen, err := service.ResolveRevisionTx(ctx, tx, dynamic.Group.ID, read.Group.CurrentRevision)
	if err != nil || !reflect.DeepEqual(frozen.EndpointIDs, []string{endpoint}) {
		t.Fatalf("frozen endpoint targeting changed: %+v %v", frozen, err)
	}
}
