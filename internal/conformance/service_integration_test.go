package conformance

import (
	"context"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestMain(m *testing.M) { testdb.Main(m) }

type queryCounter struct{ count atomic.Int64 }

func (c *queryCounter) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	c.count.Add(1)
	return ctx
}

func (*queryCounter) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func TestListCandidateEvidenceQueryCountDoesNotGrow(t *testing.T) {
	ctx := t.Context()
	source, err := schema.Source()
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	seed := h.ApplicationPool()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := seed.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	owner, actor, session := uuid.New(), uuid.New(), uuid.New()
	exec(`WITH person AS (INSERT INTO users(id,state) VALUES ($1,'active'),($2,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,CASE id WHEN $1 THEN 'owner' ELSE 'operator' END,false FROM person`, owner, actor)
	exec(`INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,idle_expires_at,absolute_expires_at)
		VALUES($1,$2,'general',sha256($3),sha256($4),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '2 hours')`,
		session, actor, []byte(session.String()), []byte(actor.String()))
	testdb.SignIn(ctx, t, seed, session)
	principal := auth.Session{ID: session.String(), UserID: actor.String(), Scope: authz.GeneralSession}
	first, second := uuid.New(), uuid.New()
	for _, id := range []uuid.UUID{first, second} {
		exec(`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix)
			VALUES($1,$2,'production','active',$3,clock_timestamp(),'macos','/opt/homebrew')`, id, "endpoint-"+id.String(), owner)
	}

	counter := &queryCounter{}
	config := seed.Config()
	config.ConnConfig.Tracer = counter
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	service := NewService(pool, 3)
	list := func() (Page, int64) {
		t.Helper()
		counter.count.Store(0)
		page, err := service.List(ctx, principal)
		if err != nil {
			t.Fatal(err)
		}
		return page, counter.count.Load()
	}

	at := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	report := func(device, observation uuid.UUID, age time.Duration, complete bool) {
		t.Helper()
		exec(`INSERT INTO install_candidate_licence_evidence
			(device_id,observation_id,collected_at,candidate_kind,candidate_identity,closure_complete,raw_evidence,received_at)
			VALUES($1,$2,$3,'formula','candidate',$4,$5,$3)`, device, observation, at.Add(-age), complete, []byte(`{}`))
	}
	entry := func(device, observation uuid.UUID, identity string, direct bool, depth int64) {
		t.Helper()
		exec(`INSERT INTO install_candidate_licence_evidence_packages
			(device_id,observation_id,package_kind,package_identity,direct,closure_depth)
			VALUES($1,$2,'formula',$3,$4,$5)`, device, observation, identity, direct, depth)
	}
	shared, empty := uuid.New(), uuid.New()
	report(first, shared, 0, true)
	entry(first, shared, "a-dependency", false, 1)
	entry(first, shared, "z-main", true, 0)
	single, one := list()
	if single.Truncated || len(single.CandidateEvidence) != 1 {
		t.Fatalf("wanted one untruncated candidate: %+v", single)
	}

	// Device and observation IDs are only unique as a pair. The empty report
	// still has a result, while the oldest report only signals truncation.
	report(first, empty, time.Minute, false)
	report(second, shared, 2*time.Minute, true)
	entry(second, shared, "other-device", true, 0)
	report(second, empty, 3*time.Minute, true)
	entry(second, empty, "overflow-package", true, 0)
	page, many := list()
	if !page.Truncated || len(page.CandidateEvidence) != 3 {
		t.Fatalf("wanted three candidates and truncation: %+v", page)
	}
	for i, want := range []struct {
		device, observation uuid.UUID
		gaps                []Finding
	}{
		{first, shared, []Finding{
			{Package: PackageKey{Kind: "formula", Identity: "z-main"}, Outcome: LicenceUnknown, Reason: "licence-evidence"},
			{Package: PackageKey{Kind: "formula", Identity: "a-dependency"}, Outcome: LicenceUnknown, Reason: "licence-evidence"},
		}},
		{first, empty, []Finding{{Outcome: LicenceUnknown, Reason: "incomplete-closure"}}},
		{second, shared, []Finding{{Package: PackageKey{Kind: "formula", Identity: "other-device"}, Outcome: LicenceUnknown, Reason: "licence-evidence"}}},
	} {
		got := page.CandidateEvidence[i]
		if got.DeviceID != want.device.String() || got.ObservationID != want.observation.String() || !slices.Equal(got.Result.CoverageGaps, want.gaps) {
			t.Fatalf("candidate %d: got %+v, want %s/%s with gaps %+v", i, got, want.device, want.observation, want.gaps)
		}
	}
	t.Logf("candidate query count: one report=%d, full page=%d", one, many)
	if many != one {
		t.Fatalf("query count grew: one report=%d, full page=%d", one, many)
	}
}
