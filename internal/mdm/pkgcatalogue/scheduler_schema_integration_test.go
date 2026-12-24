package pkgcatalogue_test

import (
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// Only the SQL checkpoint is exercised here. The keys name no actual rows,
// and neither a device nor a command producer is involved.
func TestCatalogueSweepCheckpointResumesAndRejectsAnObsoleteWriter(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	pool := startSchema(t).ApplicationPool()
	key := func(last byte) pgtype.UUID { return pgtype.UUID{Bytes: [16]byte{15: last}, Valid: true} }
	round := pgtype.UUID{Bytes: uuid.New(), Valid: true}
	item, first, second := key(1), key(2), key(3)
	var absent pgtype.UUID
	inTx := func(run func(*mdmdb.Queries) error) error {
		return storepkg.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error { return run(mdmdb.New(tx)) })
	}
	checkRows := func(n int64, err error, want int64) {
		t.Helper()
		if err != nil || n != want {
			t.Fatalf("updated %d rows, want %d: %v", n, want, err)
		}
	}
	read := func(q *mdmdb.Queries, wantRound, wantItem, wantEnrolment pgtype.UUID) {
		t.Helper()
		got, err := q.LockMDMCatalogueSweepCheckpoint(ctx)
		if err != nil || got.RoundID != wantRound || got.LastItemID != wantItem || got.LastEnrolmentID != wantEnrolment {
			t.Fatalf("checkpoint = %+v, want round %v after (%v, %v): %v", got, wantRound, wantItem, wantEnrolment, err)
		}
	}
	start := func(q *mdmdb.Queries, id pgtype.UUID) {
		t.Helper()
		n, err := q.BeginMDMCatalogueSweepRound(ctx, mdmdb.BeginMDMCatalogueSweepRoundParams{RoundID: id, UpperItemID: item, UpperEnrolmentID: second})
		checkRows(n, err, 1)
	}
	advance := func(q *mdmdb.Queries, previousItem, previousEnrolment, nextEnrolment pgtype.UUID, want int64) {
		t.Helper()
		n, err := q.AdvanceMDMCatalogueSweepCheckpoint(ctx, mdmdb.AdvanceMDMCatalogueSweepCheckpointParams{
			RoundID: round, PreviousItemID: previousItem, PreviousEnrolmentID: previousEnrolment, NextItemID: item, NextEnrolmentID: nextEnrolment,
		})
		checkRows(n, err, want)
	}
	if err := inTx(func(q *mdmdb.Queries) error {
		read(q, absent, absent, absent)
		start(q, round)
		advance(q, absent, absent, first, 1)
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	aborted := errors.New("simulated interruption before commit")
	if err := inTx(func(q *mdmdb.Queries) error {
		read(q, round, item, first)
		advance(q, item, first, first, 0)  // same or backwards position
		advance(q, item, first, key(4), 0) // outside this round's bounds
		advance(q, item, first, second, 1)
		return aborted
	}); !errors.Is(err, aborted) {
		t.Fatalf("interrupted transaction: %v", err)
	}
	if err := inTx(func(q *mdmdb.Queries) error {
		read(q, round, item, first)
		advance(q, absent, absent, second, 0) // previously committed page cannot be replayed as new
		advance(q, item, first, second, 1)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := inTx(func(q *mdmdb.Queries) error {
		read(q, round, item, second)
		n, err := q.FinishMDMCatalogueSweepRound(ctx, mdmdb.FinishMDMCatalogueSweepRoundParams{RoundID: round, PreviousItemID: item, PreviousEnrolmentID: second})
		checkRows(n, err, 1)
		freshRound := pgtype.UUID{Bytes: uuid.New(), Valid: true}
		start(q, freshRound)
		advance(q, absent, absent, first, 0) // old round, same initial key
		read(q, freshRound, absent, absent)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestCatalogueSchedulerAttemptRequiresItsOwnActor(t *testing.T) {
	t.Parallel()
	f := deliveryFixture{fixture: newFixture(t, 0)}
	f.item = f.fixture.item(t)
	f.first = f.admitApproved(t, nil)
	enrolment, generation, delivery, attempt := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	channel := "inert-catalogue-" + enrolment.String()
	f.exec(t, `INSERT INTO mdm_devices(device_channel_id, authentication_generation) VALUES($1,$2)`, channel, generation)
	f.exec(t, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type) VALUES($1,$2,$2,'device')`, enrolment, channel)
	// Deliberately no command, queue entry, rights, push token or binding.
	f.exec(t, `INSERT INTO mdm_enterprise_application_deliveries(id,enrolment_id,command_uuid,manifest_url,manifest,package_url,package_sha256,package_size,bundle_identifier,expected_version)
 SELECT $1,$2,$3,'https://example.test/manifest','inert'::bytea,'https://example.test/package',package_sha256,package_size,'com.example.tool',target_version
 FROM mdm_package_catalogue_revisions WHERE id=$4`, delivery, enrolment, uuid.NewString(), f.first.ID)

	app := f.h.ApplicationPool()
	insert := func(scheduled bool, actor, session any) error {
		// Only the actor constraint is under test here. This inert citation
		// cannot authorise delivery because it has no corresponding receipt.
		var citation any
		if scheduled {
			citation = uuid.New()
		}
		_, err := app.Exec(f.ctx, `INSERT INTO mdm_package_catalogue_delivery_attempts(id,item_id,revision_id,enrolment_id,authentication_generation,attempt,reason,delivery_id,queued_by_scheduler,queued_by_user_id,queued_by_session_id,queued_at,inventory_queue_id)
 VALUES($1,$2,$3,$4,$5,1,'install',$6,$7,$8,$9,clock_timestamp(),$10)`, attempt, f.item, f.first.ID, enrolment, generation, delivery, scheduled, actor, session, citation)
		return err
	}
	for _, err := range []error{insert(false, nil, nil), insert(true, f.owner.UserID, f.owner.ID), insert(false, nil, f.owner.ID)} {
		var refused *pgconn.PgError
		if !errors.As(err, &refused) || refused.ConstraintName != "mdm_package_catalogue_attempt_actor_check" {
			t.Fatalf("mixed or missing attempt actor: %v", err)
		}
	}
	if err := insert(true, nil, nil); err != nil {
		t.Fatal(err)
	}
	var gotRevision, gotGeneration, gotDelivery uuid.UUID
	var schedulerAlone bool
	if err := app.QueryRow(f.ctx, `SELECT revision_id, authentication_generation, delivery_id,
 queued_by_scheduler AND num_nonnulls(queued_by_user_id, queued_by_session_id, agent_use_id) = 0
 FROM mdm_package_catalogue_delivery_attempts WHERE id=$1`, attempt).Scan(&gotRevision, &gotGeneration, &gotDelivery, &schedulerAlone); err != nil {
		t.Fatal(err)
	}
	if !schedulerAlone || gotRevision.String() != f.first.ID || gotGeneration != generation || gotDelivery != delivery {
		t.Fatalf("scheduler attempt = revision %s, generation %s, delivery %s, scheduler alone %v", gotRevision, gotGeneration, gotDelivery, schedulerAlone)
	}
}

func TestCatalogueSchedulerAuditRecordsNoPersonOrCredential(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	pool := startSchema(t).ApplicationPool()
	fact := audit.MDMCatalogueSchedulerDelivery{
		Enrolment: uuid.New(), Delivery: uuid.New(), CommandUUID: uuid.New(),
		BundleIdentifier: "com.example.inert", ExpectedVersion: "1.0", PackageSHA256: sha256.Sum256([]byte("inert fixture")), At: time.Now().UTC(),
	}
	entry, err := audit.NewMDMCatalogueSchedulerDeliveryRequested(fact)
	if err != nil {
		t.Fatal(err)
	}
	appender := audit.NewPostgresAppender()
	appendInTx := func() error {
		return storepkg.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
			if err := appender.Append(audit.WithAgentUse(ctx, uuid.New()), tx, entry); err == nil {
				t.Fatal("scheduler fact accepted an agent-use context")
			}
			// A transaction poisoned by a failed attempted agent stamp would
			// also fail here. The mixed attribution must be refused up front.
			return appender.Append(ctx, tx, entry)
		})
	}
	if err := appendInTx(); err != nil {
		t.Fatal(err)
	}
	var noActor bool
	var kind, delivery, command string
	if err := pool.QueryRow(ctx, `SELECT actor_user_id IS NULL AND actor_device_id IS NULL
 AND NOT (data ?| ARRAY['sessionId','agentCredentialId']), data->>'actorKind', data->>'deliveryId', data->>'commandUuid'
 FROM audit_events WHERE event_type='mdm.application.delivery-requested' AND subject_id=$1`, fact.Enrolment).Scan(&noActor, &kind, &delivery, &command); err != nil {
		t.Fatal(err)
	}
	if !noActor || kind != "catalogue-scheduler" || delivery != fact.Delivery.String() || command != fact.CommandUUID.String() {
		t.Fatalf("scheduler audit = actor absent %v, %s, %s, %s", noActor, kind, delivery, command)
	}

	for _, mutation := range []string{
		`{"actorKind":"agent"}`, `{"sessionId":"00000000-0000-0000-0000-000000000001"}`,
		`{"agentCredentialId":"00000000-0000-0000-0000-000000000001"}`, `{"route":"declaration"}`,
	} {
		_, err := pool.Exec(ctx, `INSERT INTO audit_events(event_type, subject_id, occurred_at, data)
 SELECT event_type, subject_id, occurred_at, data || $2::jsonb FROM audit_events
 WHERE event_type='mdm.application.delivery-requested' AND subject_id=$1`, fact.Enrolment, mutation)
		var refused *pgconn.PgError
		if !errors.As(err, &refused) || refused.ConstraintName != "audit_events_mdm_application_delivery_actor_check" {
			t.Fatalf("mixed scheduler audit %s: %v", mutation, err)
		}
	}
}
