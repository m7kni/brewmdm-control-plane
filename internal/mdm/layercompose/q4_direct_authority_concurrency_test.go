package layercompose

import (
	"context"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"reflect"
	"strings"
	"sync/atomic"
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

// The fallback really runs the adapter transaction first. Pause only after its
// COMMIT has completed at the pgx process edge so retirement can acquire real
// native authority before Remove continues into its direct-store transaction.
// Neither the adapter nor the authority/target implementation is substituted.
func TestQ4DirectProfileMutationSerializesWithRetirement(t *testing.T) {
	t.Parallel()
	for _, mutation := range []string{"upload", "editor", "fallback-remove"} {
		t.Run(mutation, func(t *testing.T) {
			probe := &q4ActorAuthorityProbe{}
			h, owner, enrolment, service, gate := q4DirectAuthorityFixture(t, mutation == "fallback-remove", probe)
			ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
			defer cancel()
			channel, retirement := q4RetirementFixture(ctx, t, h, owner, enrolment)
			before := q4DirectCustody(ctx, t, h)
			var deadlocksBefore int64
			if err := h.AdminPool().QueryRow(ctx, `SELECT deadlocks FROM pg_stat_database WHERE datname=current_database()`).Scan(&deadlocksBefore); err != nil {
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
			profileDone := make(chan error, 1)
			startProfile := func() { go func() { profileDone <- q4DirectMutation(ctx, service, owner, enrolment, mutation) }() }
			if gate != nil {
				gate.armed.Store(true)
				startProfile()
				select {
				case <-gate.committed:
					t.Log("real adapter transaction committed before public direct-owned removal fallback")
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
			}
			retireService, err := enrolmentlife.New(enrolmentlife.Config{Pool: h.ApplicationPool(), Audit: audit.NewPostgresAppender(), Custody: &onboarding.PostgresCustody{}, Signer: &onboarding.SigningClient{}, SigningChain: []*x509.Certificate{{}}, Topic: "synthetic-profile-retirement"})
			if err != nil {
				t.Fatal(err)
			}
			retireDone := make(chan error, 1)
			go func() { _, err := retireService.Retire(ctx, retirement); retireDone <- err }()
			retirePID := q4WaitBlocked(ctx, t, h, barrierPID, "pg_advisory_xact_lock")
			if gate != nil {
				close(gate.resume)
			} else {
				startProfile()
			}
			profilePID := q4WaitActorUserAuthority(ctx, t, h, probe, uuid.MustParse(owner.UserID), retirePID)
			var ownsTarget bool
			if err := h.AdminPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_locks WHERE pid=$1 AND locktype='advisory' AND granted AND objsubid=1 AND classid=((hashtextextended($2,0)>>32)&4294967295)::oid AND objid=(hashtextextended($2,0)&4294967295)::oid)`, profilePID, "brewmdm.mdm-device-channel/v1:"+channel).Scan(&ownsTarget); err != nil {
				t.Fatal(err)
			}
			if err := barrier.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			retireErr, profileErr := <-retireDone, <-profileDone
			var deadlocksAfter int64
			deadline := time.Now().Add(2 * time.Second)
			for {
				if err := h.AdminPool().QueryRow(ctx, `SELECT deadlocks FROM pg_stat_database WHERE datname=current_database()`).Scan(&deadlocksAfter); err != nil {
					t.Fatal(err)
				}
				if !ownsTarget || deadlocksAfter > deadlocksBefore || time.Now().After(deadline) {
					break
				}
			}
			t.Logf("real retirement=%d profile=%d profile owns target=%v PostgreSQL deadlocks delta=%d retirement=%v profile=%v", retirePID, profilePID, ownsTarget, deadlocksAfter-deadlocksBefore, retireErr, profileErr)
			if ownsTarget || deadlocksAfter != deadlocksBefore || retireErr != nil || !errors.Is(profileErr, profiles.ErrNotFound) {
				t.Fatalf("public direct mutation did not safely serialize with retirement")
			}
			if after := q4DirectCustody(ctx, t, h); !reflect.DeepEqual(before, after) {
				t.Fatal("retirement race partially changed profile, assignment, command, receipt, editor or audit custody")
			}
			var receipts, archived, audits int
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_enrolment_retirement_receipts WHERE target_enrolment_id=$1),(SELECT count(*) FROM mdm_issued_access_rights_archive WHERE enrolment_id=$1),(SELECT count(*) FROM audit_events WHERE event_type='mdm.enrolment.retired')`, enrolment).Scan(&receipts, &archived, &audits); err != nil {
				t.Fatal(err)
			}
			if receipts != 1 || archived != 1 || audits != 1 {
				t.Fatalf("retirement receipt=%d archived rights=%d audit=%d", receipts, archived, audits)
			}
		})
	}
}

func TestQ4DirectProfileMutationRechecksAuthorityAfterTargetWait(t *testing.T) {
	t.Parallel()
	for _, mutation := range []string{"upload", "editor", "remove"} {
		t.Run(mutation, func(t *testing.T) {
			h, owner, enrolment, service, _ := q4DirectAuthorityFixture(t, false, nil)
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			before := q4DirectCustody(ctx, t, h)
			barrier, err := h.ApplicationPool().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = barrier.Rollback(context.Background()) }()
			var barrierPID int
			if err := barrier.QueryRow(ctx, `SELECT pg_backend_pid() FROM mdm_enrolments,LATERAL pg_advisory_xact_lock(hashtextextended('brewmdm.mdm-device-channel/v1:'||device_channel_id,0)) WHERE id=$1`, enrolment).Scan(&barrierPID); err != nil {
				t.Fatal(err)
			}
			var expires time.Time
			if err := h.ApplicationPool().QueryRow(ctx, `UPDATE sessions SET idle_expires_at=clock_timestamp()+interval '2 seconds' WHERE id=$1 RETURNING idle_expires_at`, owner.ID).Scan(&expires); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- q4DirectMutation(ctx, service, owner, enrolment, mutation) }()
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
				t.Fatalf("expired direct authority after target wait=%v", err)
			}
			if after := q4DirectCustody(ctx, t, h); !reflect.DeepEqual(before, after) {
				t.Fatal("expired direct mutation changed custody")
			}
		})
	}
}

type q4CommitGateKey struct{}
type q4CommitGate struct {
	probe             *q4ActorAuthorityProbe
	armed             atomic.Bool
	committed, resume chan struct{}
}

func (g *q4CommitGate) TraceQueryStart(ctx context.Context, conn *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if g.probe != nil {
		ctx = g.probe.TraceQueryStart(ctx, conn, data)
	}
	if strings.EqualFold(strings.TrimSpace(data.SQL), "commit") {
		return context.WithValue(ctx, q4CommitGateKey{}, true)
	}
	return ctx
}
func (g *q4CommitGate) TraceQueryEnd(ctx context.Context, conn *pgx.Conn, data pgx.TraceQueryEndData) {
	if g.probe != nil {
		g.probe.TraceQueryEnd(ctx, conn, data)
	}
	if ctx.Value(q4CommitGateKey{}) == true && data.Err == nil && g.armed.CompareAndSwap(true, false) {
		close(g.committed)
		select {
		case <-g.resume:
		case <-ctx.Done():
		}
	}
}

func q4DirectAuthorityFixture(t *testing.T, withAdapter bool, probe *q4ActorAuthorityProbe) (*testdb.Harness, auth.Session, uuid.UUID, *profiles.Service, *q4CommitGate) {
	t.Helper()
	h := layerHarness(t)
	ctx := t.Context()
	owner := layerSession(t, h, "owner")
	enrolment := layerEnrolment(t, h)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, enrolment); err != nil {
		t.Fatal(err)
	}
	pool := h.ApplicationPool()
	var gate *q4CommitGate
	if withAdapter || probe != nil {
		trace := &q4CommitGate{probe: probe}
		if withAdapter {
			trace.committed, trace.resume = make(chan struct{}), make(chan struct{})
			gate = trace
		}
		config := pool.Config()
		config.ConnConfig.Tracer = trace
		traced, err := pgxpool.NewWithConfig(ctx, config)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(traced.Close)
		pool = traced
	}
	validator, err := profiles.NewValidator(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	service, err := profiles.NewService(profiles.NewPostgresStore(pool, audit.NewPostgresAppender()), validator)
	if err != nil {
		t.Fatal(err)
	}
	direct, err := service.Upload(ctx, owner, enrolment.String(), q4Profile(), "q4-direct-authority-seed")
	if err != nil || direct.AssignmentID == "" {
		t.Fatalf("direct seed=%#v err=%v", direct, err)
	}
	if withAdapter {
		service.SetLayerAdapter(NewAuthoring(pool, validator, nil))
	}
	return h, owner, enrolment, service, gate
}

func q4DirectMutation(ctx context.Context, service *profiles.Service, owner auth.Session, enrolment uuid.UUID, mutation string) error {
	switch mutation {
	case "upload":
		_, err := service.Upload(ctx, owner, enrolment.String(), q4Profile(), "q4-direct-authority-upload")
		return err
	case "editor":
		_, err := service.SavePPPCEditor(ctx, owner, profiles.PPPCEditorSaveRequest{EnrolmentID: enrolment.String(), DisplayName: "Concurrent privacy policy", ProfileIdentifier: "com.example.q4-direct-editor", Payload: []byte(`{"Services":{"AddressBook":[{"Identifier":"com.example.agent","IdentifierType":"bundleID","CodeRequirement":"identifier com.example.agent and anchor apple generic","Authorization":"Allow"}]}}`)}, "q4-direct-authority-editor")
		return err
	default:
		_, err := service.Remove(ctx, owner, enrolment.String(), "com.example.layer-adapter", "q4-direct-authority-remove")
		return err
	}
}

func q4DirectCustody(ctx context.Context, t *testing.T, h *testdb.Harness) map[string]string {
	t.Helper()
	result := map[string]string{}
	for _, table := range []string{"mdm_profiles", "mdm_profile_assignments", "mdm_profile_intent_receipts", "mdm_profile_command_ownership", "mdm_profile_documents", "mdm_profile_document_revisions", "mdm_profile_document_profile_owners", "mdm_commands", "mdm_layer_assignments", "mdm_layer_assignment_revisions", "mdm_layer_triggers"} {
		var rows string
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT COALESCE(jsonb_agg(row ORDER BY row::text)::text,'[]') FROM (SELECT to_jsonb(t) AS row FROM `+pgx.Identifier{table}.Sanitize()+` t) rows`).Scan(&rows); err != nil {
			t.Fatal(err)
		}
		result[table] = rows
	}
	var audits string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT COALESCE(jsonb_agg(to_jsonb(event) ORDER BY id)::text,'[]') FROM audit_events event WHERE event_type<>'mdm.enrolment.retired'`).Scan(&audits); err != nil {
		t.Fatal(err)
	}
	result["profile audits"] = audits
	return result
}
