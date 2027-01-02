package auditexport

import (
	"errors"
	"testing"

	"github.com/google/uuid"

	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestEmergencyAccessAcknowledgementRequiresOwnerAndPreservesAudit(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	pool := h.ApplicationPool()
	makeSession := func(role string) auth.Session {
		t.Helper()
		user, id := uuid.New(), uuid.New()
		if _, err := pool.Exec(ctx, `WITH person AS (INSERT INTO users (id,state) VALUES ($1,'active') RETURNING id)
			INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, user, role); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `INSERT INTO sessions (id,user_id,scope,token_digest,csrf_digest,fresh_at,idle_expires_at,absolute_expires_at)
			VALUES ($1,$2,'general',decode(replace($1::uuid::text,'-','')||repeat('11',16),'hex'),decode(replace($1::uuid::text,'-','')||repeat('22',16),'hex'),
				clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '2 hours')`, id, user); err != nil {
			t.Fatal(err)
		}
		testdb.SignIn(ctx, t, h.AdminPool(), id)
		return auth.Session{ID: id.String(), UserID: user.String(), Scope: auth.GeneralSession}
	}
	owner, otherOwner, auditor := makeSession("owner"), makeSession("owner"), makeSession("auditor")
	service, err := NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	first, second, ordinary := uuid.NewString(), uuid.NewString(), uuid.NewString()
	if _, err := pool.Exec(ctx, `INSERT INTO audit_events(id,event_type,actor_user_id,subject_id,occurred_at,data)
		VALUES ($1,'oidc.emergency.signed-in',$4,$4,now(), '{"generation":1}'),
		       ($2,'oidc.emergency.elevated',$4,$4,now()+interval '1 second', '{"generation":1}'),
		       ($3,'user.authenticated',$4,$4,now(), '{}')`, first, second, ordinary, owner.UserID); err != nil {
		t.Fatal(err)
	}
	assertOutstanding := func(want ...string) {
		t.Helper()
		page, err := service.OpenEmergencyAccess(ctx, auditor)
		if err != nil || page.HasMore || len(page.Events) != len(want) {
			t.Fatalf("outstanding = %+v, %v; want %v", page, err, want)
		}
		for i, id := range want {
			if page.Events[i].EventID != id {
				t.Fatalf("event %d = %s, want %s", i, page.Events[i].EventID, id)
			}
		}
	}
	assertOutstanding(second, first)
	if err := service.AcknowledgeEmergencyAccess(ctx, auditor, first); !errors.Is(err, auth.ErrOwnerSessionForbidden) {
		t.Fatalf("auditor acknowledgement = %v", err)
	}
	if err := service.AcknowledgeEmergencyAccess(ctx, owner, ordinary); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ordinary event acknowledgement = %v", err)
	}
	if err := service.AcknowledgeEmergencyAccess(ctx, owner, uuid.NewString()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing event acknowledgement = %v", err)
	}
	results := make(chan error, 2)
	for _, session := range []auth.Session{owner, otherOwner} {
		go func() { results <- service.AcknowledgeEmergencyAccess(ctx, session, first) }()
	}
	for range 2 {
		if err := <-results; err != nil {
			t.Fatalf("Owner acknowledgement = %v", err)
		}
	}
	assertOutstanding(second)
	var receipts, outbox, original int
	if err := pool.QueryRow(ctx, `
		SELECT (SELECT count(*) FROM audit_events WHERE subject_id=$1 AND event_type='oidc.emergency.acknowledged' AND actor_user_id IN ($2,$3) AND data='{}'::jsonb),
		       (SELECT count(*) FROM outbox_events WHERE topic='audit.event-recorded' AND payload->>'auditEventId' IN
		         (SELECT id::text FROM audit_events WHERE subject_id=$1 AND event_type='oidc.emergency.acknowledged')),
		       (SELECT count(*) FROM audit_events WHERE id=$1 AND event_type='oidc.emergency.signed-in')`, first, owner.UserID, otherOwner.UserID).Scan(&receipts, &outbox, &original); err != nil {
		t.Fatal(err)
	}
	if receipts != 1 || outbox != 1 || original != 1 {
		t.Fatalf("receipt/outbox/original = %d/%d/%d, want 1/1/1", receipts, outbox, original)
	}
}
