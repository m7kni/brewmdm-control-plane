package layercompose

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrolmentlife"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/onboarding"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// These calls enter through the public profile service and real PostgreSQL
// authority. The retirement idempotency barrier pauses its production transaction
// after native authority, before the target prefix; no authority is substituted.
func TestQ4ProfileMutationSerializesWithRetirement(t *testing.T) {
	t.Parallel()
	for _, mutation := range []string{"upsert", "retract"} {
		t.Run(mutation, func(t *testing.T) {
			probe := &q4ActorAuthorityProbe{}
			h, owner, enrolment, service := q4AuthorityFixture(t, probe)
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			channel, retirement := q4RetirementFixture(ctx, t, h, owner, enrolment)
			retireService, err := enrolmentlife.New(enrolmentlife.Config{
				Pool: h.ApplicationPool(), Audit: audit.NewPostgresAppender(),
				// Retirement never signs or reads issuance custody. Inert concrete process
				// collaborators satisfy the issuance constructor without any external I/O.
				Custody: &onboarding.PostgresCustody{}, Signer: &onboarding.SigningClient{},
				SigningChain: []*x509.Certificate{{}}, Topic: "synthetic-profile-retirement",
			})
			if err != nil {
				t.Fatal(err)
			}
			barrier, err := h.ApplicationPool().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = barrier.Rollback(context.Background()) }()
			var barrierPID int
			lock := "brewmdm.mdm-enrolment-retire/v1:" + hex.EncodeToString(retirement.IdempotencyDigest[:])
			if err := barrier.QueryRow(ctx, `SELECT pg_backend_pid() FROM pg_advisory_xact_lock(hashtextextended($1,0))`, lock).Scan(&barrierPID); err != nil {
				t.Fatal(err)
			}
			retireDone := make(chan error, 1)
			go func() { _, err := retireService.Retire(ctx, retirement); retireDone <- err }()
			retirePID := q4WaitBlocked(ctx, t, h, barrierPID, "pg_advisory_xact_lock")
			profileDone := make(chan error, 1)
			go func() { profileDone <- q4ProfileMutation(ctx, service, owner, enrolment, mutation) }()
			profilePID := q4WaitActorUserAuthority(ctx, t, h, probe, uuid.MustParse(owner.UserID), retirePID)
			// In the repaired order the profile is still waiting for authority and
			// cannot own the device-channel barrier required by retirement.
			var ownsTarget bool
			if err := h.AdminPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_locks WHERE pid=$1 AND locktype='advisory' AND granted AND objsubid=1 AND classid=((hashtextextended($2,0)>>32)&4294967295)::oid AND objid=(hashtextextended($2,0)&4294967295)::oid)`, profilePID, "brewmdm.mdm-device-channel/v1:"+channel).Scan(&ownsTarget); err != nil {
				t.Fatal(err)
			}
			t.Logf("retirement backend=%d owns authority; profile backend=%d blocked on authority; profile owns target=%v", retirePID, profilePID, ownsTarget)
			if err := barrier.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			retireErr, profileErr := <-retireDone, <-profileDone
			t.Logf("retirement=%v profile=%v", retireErr, profileErr)
			if ownsTarget || retireErr != nil || !errors.Is(profileErr, profiles.ErrNotFound) {
				t.Fatalf("authority/target cycle or unsafe outcome: profile owns target=%v retirement=%v profile=%v", ownsTarget, retireErr, profileErr)
			}
			q4AssertProfileCustody(ctx, t, h)
			var retired, archived, receipts, audits int
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_retired_device_channels WHERE device_channel_id=$1),(SELECT count(*) FROM mdm_issued_access_rights_archive WHERE enrolment_id=$2),(SELECT count(*) FROM mdm_enrolment_retirement_receipts WHERE target_enrolment_id=$2),(SELECT count(*) FROM audit_events WHERE event_type='mdm.enrolment.retired')`, channel, enrolment).Scan(&retired, &archived, &receipts, &audits); err != nil {
				t.Fatal(err)
			}
			if retired != 1 || archived != 1 || receipts != 1 || audits != 1 {
				t.Fatalf("retired=%d archived=%d receipts=%d audits=%d", retired, archived, receipts, audits)
			}
		})
	}
}

// An authority-first check alone is insufficient: the session can expire while
// the target is held elsewhere. Keep the real post-wait check before custody.
func TestQ4ProfileMutationRechecksAuthorityAfterTargetWait(t *testing.T) {
	t.Parallel()
	for _, mutation := range []string{"upsert", "retract"} {
		t.Run(mutation, func(t *testing.T) {
			h, owner, enrolment, service := q4AuthorityFixture(t, nil)
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			barrier, err := h.ApplicationPool().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = barrier.Rollback(context.Background()) }()
			var barrierPID int
			if err := barrier.QueryRow(ctx, `SELECT pg_backend_pid() FROM mdm_enrolments, LATERAL pg_advisory_xact_lock(hashtextextended('brewmdm.mdm-device-channel/v1:'||device_channel_id,0)) WHERE id=$1`, enrolment).Scan(&barrierPID); err != nil {
				t.Fatal(err)
			}
			var expires time.Time
			if err := h.ApplicationPool().QueryRow(ctx, `UPDATE sessions SET idle_expires_at=clock_timestamp()+interval '2 seconds' WHERE id=$1 RETURNING idle_expires_at`, owner.ID).Scan(&expires); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- q4ProfileMutation(ctx, service, owner, enrolment, mutation) }()
			q4WaitBlocked(ctx, t, h, barrierPID, "pg_advisory_xact_lock")
			for {
				var expired bool
				if err := h.ApplicationPool().QueryRow(ctx, `SELECT clock_timestamp()>=$1`, expires).Scan(&expired); err != nil {
					t.Fatal(err)
				}
				if expired {
					break
				}
				select {
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				case <-time.After(10 * time.Millisecond):
				}
			}
			if err := barrier.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			if err := <-done; !errors.Is(err, profiles.ErrForbidden) {
				t.Fatalf("expired authority after target wait: %v", err)
			}
			q4AssertProfileCustody(ctx, t, h)
		})
	}
}

func q4AuthorityFixture(t *testing.T, probe *q4ActorAuthorityProbe) (*testdb.Harness, auth.Session, uuid.UUID, *profiles.Service) {
	t.Helper()
	h := layerHarness(t)
	ctx := t.Context()
	owner := layerSession(t, h, "owner")
	enrolment := layerEnrolment(t, h)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, enrolment); err != nil {
		t.Fatal(err)
	}
	validator, err := profiles.NewValidator(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	pool := h.ApplicationPool()
	if probe != nil {
		config := pool.Config()
		config.ConnConfig.Tracer = probe
		traced, err := pgxpool.NewWithConfig(ctx, config)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(traced.Close)
		pool = traced
	}
	service, err := profiles.NewService(profiles.NewPostgresStore(pool, audit.NewPostgresAppender()), validator)
	if err != nil {
		t.Fatal(err)
	}
	service.SetLayerAdapter(NewAuthoring(pool, validator, nil))
	if _, err := service.Upload(ctx, owner, enrolment.String(), q4Profile(), "q4-authority-seed-upload"); err != nil {
		t.Fatal(err)
	}
	return h, owner, enrolment, service
}

func q4ProfileMutation(ctx context.Context, service *profiles.Service, owner auth.Session, enrolment uuid.UUID, mutation string) error {
	if mutation == "upsert" {
		_, err := service.Upload(ctx, owner, enrolment.String(), q4Profile(), "q4-authority-concurrent-upsert")
		return err
	}
	_, err := service.Remove(ctx, owner, enrolment.String(), "com.example.layer-adapter", "q4-authority-concurrent-retract")
	return err
}

func q4RetirementFixture(ctx context.Context, t *testing.T, h *testdb.Harness, owner auth.Session, enrolment uuid.UUID) (string, enrolmentlife.RetirementRequest) {
	t.Helper()
	var channel string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, enrolment).Scan(&channel); err != nil {
		t.Fatal(err)
	}
	digest, lineage := sha256.Sum256(layerStatusSignerDER), sha256.Sum256([]byte("q4-authority-lineage"))
	for _, statement := range []struct {
		query string
		args  []any
	}{
		{`INSERT INTO mdm_scep_challenges(digest,expires_at,consumed_at) VALUES($1,clock_timestamp()+interval '15 minutes',clock_timestamp())`, []any{lineage[:]}},
		{`INSERT INTO mdm_issued_profile_rights(challenge_sha256,rights_mask) VALUES($1,8191)`, []any{lineage[:]}},
		{`INSERT INTO mdm_scep_identities(certificate_sha256,certificate_der,device_channel_id,expires_at) VALUES($1,$2,$3,clock_timestamp()+interval '1 hour')`, []any{digest[:], layerStatusSignerDER, channel}},
		{`INSERT INTO mdm_issued_profile_identities(certificate_sha256,challenge_sha256) VALUES($1,$2)`, []any{digest[:], lineage[:]}},
	} {
		if _, err := h.ApplicationPool().Exec(ctx, statement.query, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	key, fingerprint := enrolmentlife.Digests("q4-authority-retirement", &enrolment)
	return channel, enrolmentlife.RetirementRequest{IssueRequest: enrolmentlife.IssueRequest{OwnerUserID: uuid.MustParse(owner.UserID), SessionID: uuid.MustParse(owner.ID), IdempotencyDigest: key, RequestFingerprint: fingerprint}, EnrolmentID: enrolment}
}

const q4ActorUserUpdateSQL = "SELECT id FROM users WHERE id=$1 FOR UPDATE"

// Observe in-flight profile queries at the pgx boundary without supplying rows,
// errors or authority. Only the profile service's pool carries this tracer.
type q4ActorUserQuery struct {
	pid        uint32
	query      string
	actor      uuid.UUID
	actorValid bool
}

type q4ActorAuthorityProbe struct {
	mu     sync.Mutex
	active map[uint32]q4ActorUserQuery
}

func (probe *q4ActorAuthorityProbe) TraceQueryStart(ctx context.Context, conn *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	query := q4ActorUserQuery{pid: conn.PgConn().PID(), query: strings.Join(strings.Fields(data.SQL), " ")}
	if len(data.Args) == 1 {
		query.actor, query.actorValid = data.Args[0].(uuid.UUID)
	}
	probe.mu.Lock()
	defer probe.mu.Unlock()
	if probe.active == nil {
		probe.active = make(map[uint32]q4ActorUserQuery)
	}
	probe.active[query.pid] = query
	return ctx
}

func (probe *q4ActorAuthorityProbe) TraceQueryEnd(_ context.Context, conn *pgx.Conn, _ pgx.TraceQueryEndData) {
	probe.mu.Lock()
	defer probe.mu.Unlock()
	delete(probe.active, conn.PgConn().PID())
}

func (probe *q4ActorAuthorityProbe) queries() []q4ActorUserQuery {
	probe.mu.Lock()
	defer probe.mu.Unlock()
	queries := make([]q4ActorUserQuery, 0, len(probe.active))
	for _, query := range probe.active {
		queries = append(queries, query)
	}
	return queries
}

type q4ActorUserActivity struct {
	pid      uint32
	query    string
	blockers []int32
}

func q4MatchesActorUserWait(query q4ActorUserQuery, activity q4ActorUserActivity, actor uuid.UUID, blocker int) bool {
	if actor == uuid.Nil || !query.actorValid || query.actor != actor || query.pid == 0 || query.pid != activity.pid ||
		query.query != q4ActorUserUpdateSQL || strings.Join(strings.Fields(activity.query), " ") != q4ActorUserUpdateSQL {
		return false
	}
	for _, pid := range activity.blockers {
		if int(pid) == blocker {
			return true
		}
	}
	return false
}

func q4WaitActorUserAuthority(ctx context.Context, t *testing.T, h *testdb.Harness, probe *q4ActorAuthorityProbe, actor uuid.UUID, blocker int) uint32 {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for time.Now().Before(deadline) {
		for _, query := range probe.queries() {
			var activity q4ActorUserActivity
			err := h.AdminPool().QueryRow(ctx, `SELECT pid,query,pg_blocking_pids(pid) FROM pg_stat_activity WHERE datname=current_database() AND pid=$1`, query.pid).Scan(&activity.pid, &activity.query, &activity.blockers)
			if errors.Is(err, pgx.ErrNoRows) {
				continue
			}
			if err != nil {
				t.Fatal(err)
			}
			if !q4MatchesActorUserWait(query, activity, actor, blocker) {
				continue
			}
			// Discriminate these controls using the actual captured service query,
			// actor argument and live PostgreSQL activity, not fake SQL results.
			wrongQuery, wrongBackend := activity, activity
			wrongQuery.query = "SELECT id FROM users WHERE id=$1 FOR SHARE"
			wrongBackend.pid++
			if q4MatchesActorUserWait(query, activity, uuid.New(), blocker) ||
				q4MatchesActorUserWait(query, wrongQuery, actor, blocker) ||
				q4MatchesActorUserWait(query, wrongBackend, actor, blocker) ||
				q4MatchesActorUserWait(query, activity, actor, blocker+1) {
				t.Fatal("actor-user probe admitted wrong actor/query/backend/blocker")
			}
			t.Logf("exact standalone actor-user UPDATE wait: profile=%d retirement=%d actor=%s SQL=%q; wrong actor/query/backend/blocker refused", query.pid, blocker, query.actor, activity.query)
			return query.pid
		}
		select {
		case <-ticker.C:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	t.Fatalf("no exact profile actor-user UPDATE waiter on retirement backend %d for actor %s", blocker, actor)
	return 0
}

func q4WaitBlocked(ctx context.Context, t *testing.T, h *testdb.Harness, blocker int, query string) int {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		var pid int
		err := h.AdminPool().QueryRow(ctx, `SELECT pid FROM pg_stat_activity WHERE datname=current_database() AND $1::integer=ANY(pg_blocking_pids(pid)) AND query LIKE '%'||$2||'%' LIMIT 1`, blocker, query).Scan(&pid)
		if err == nil {
			return pid
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			t.Fatal(err)
		}
	}
	t.Fatalf("no real PostgreSQL waiter for backend %d (%s)", blocker, query)
	return 0
}

func q4AssertProfileCustody(ctx context.Context, t *testing.T, h *testdb.Harness) {
	t.Helper()
	var sources, assignments, revisions, triggers, current, direct, commands int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_profiles),(SELECT count(*) FROM mdm_layer_assignments),(SELECT count(*) FROM mdm_layer_assignment_revisions),(SELECT count(*) FROM mdm_layer_triggers),(SELECT current_revision FROM mdm_layer_assignments LIMIT 1),(SELECT count(*) FROM mdm_profile_assignments),(SELECT count(*) FROM mdm_commands)`).Scan(&sources, &assignments, &revisions, &triggers, &current, &direct, &commands); err != nil {
		t.Fatal(err)
	}
	if sources != 1 || assignments != 1 || revisions != 1 || triggers != 1 || current != 1 || direct != 0 || commands != 0 {
		t.Fatalf("partial profile custody: sources=%d assignments=%d revisions=%d triggers=%d current=%d direct=%d commands=%d", sources, assignments, revisions, triggers, current, direct, commands)
	}
}
