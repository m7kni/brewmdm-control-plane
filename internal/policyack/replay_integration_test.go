package policyack

import (
	"bytes"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestReplayConcurrentDeviceClaims(t *testing.T) {
	ctx := t.Context()
	h := testdb.Start(t)
	policyAckSchema(ctx, t, h)
	first, device := policyAckSeed(ctx, t, h, true)
	second, other := policyAckSeed(ctx, t, h, true)
	pool := h.ApplicationPool()
	if _, err := pool.Exec(ctx, `INSERT INTO policy_delivery_records(endpoint_id,effective_revision,baseline_revision,delivered_at)
		VALUES($1,1,1,clock_timestamp()),($2,1,1,clock_timestamp())`, device, other); err != nil {
		t.Fatal(err)
	}
	s := NewService(pool)
	raw := policyAckRaw(uuid.NewString(), 1, "applied")
	type claim struct {
		device uuid.UUID
		result Result
		err    error
	}
	claims := make(chan claim, 4)
	start := make(chan struct{})
	for owner, token := range map[uuid.UUID][]byte{device: first, other: second} {
		for range 2 {
			go func() {
				<-start
				result, err := s.Accept(ctx, endpoint.SessionTokenDigest(token), raw)
				claims <- claim{owner, result, err}
			}()
		}
	}
	close(start)
	var committed, replayed claim
	var refused []uuid.UUID
	for range 4 {
		c := <-claims
		switch {
		case errors.Is(c.err, ErrConflict):
			refused = append(refused, c.device)
		case c.err == nil && c.result.Status == "committed":
			committed = c
		case c.err == nil && c.result.Status == "replayed":
			replayed = c
		default:
			t.Errorf("unexpected claim result %+v: %v", c.result, c.err)
		}
	}
	if committed.device == uuid.Nil || committed.device != replayed.device || !committed.result.ReceivedAt.Equal(replayed.result.ReceivedAt) ||
		len(refused) != 2 || refused[0] != refused[1] || refused[0] == committed.device {
		t.Fatalf("commit=%+v replay=%+v refused=%v", committed, replayed, refused)
	}
}

func TestReplayWindowAfterUpgrade(t *testing.T) {
	ctx := t.Context()
	h := testdb.Start(t)
	policyAckSchemaBeforeReplays(ctx, t, h)
	token, device := policyAckSeed(ctx, t, h, true)
	otherToken, other := policyAckSeed(ctx, t, h, true)
	pool := h.ApplicationPool()
	if _, err := pool.Exec(ctx, `INSERT INTO policy_delivery_records(endpoint_id,effective_revision,baseline_revision,delivered_at)
		VALUES($1,1,1,clock_timestamp()),($2,1,1,clock_timestamp())`, device, other); err != nil {
		t.Fatal(err)
	}
	oldest, next := uuid.New(), uuid.New()
	received := time.Date(2026, 8, 13, 12, 0, 0, 0, time.UTC)
	if _, err := pool.Exec(ctx, `INSERT INTO policy_application_acknowledgements
		(acknowledgement_id,endpoint_id,effective_revision,outcome,reason,occurred_at_wire,occurred_at,received_at)
		VALUES($1,$3,1,'failed','test failure','2026-08-12T10:15:30Z','2026-08-12T10:15:30Z',$4),
		($2,$3,1,'applied',NULL,'2026-08-12T10:15:30Z','2026-08-12T10:15:30Z',$5)`, oldest, next, device, received, received.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	migration, err := os.ReadFile("../../db/migrations/334_policy_application_replays.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.MigrationPool().Exec(ctx, string(migration)); err != nil {
		t.Fatal(err)
	}
	s := NewService(pool)
	s.replayCapacity = 3
	accept := func(key []byte, raw []byte, want string) time.Time {
		t.Helper()
		got, err := s.Accept(ctx, endpoint.SessionTokenDigest(key), raw)
		if err != nil || got.Status != want {
			t.Fatalf("accept = %+v, %v, want %s", got, err, want)
		}
		return got.ReceivedAt
	}
	original := policyAckRaw(oldest.String(), 1, "failed")
	if !accept(token, original, "replayed").Equal(received) {
		t.Fatal("upgrade changed the original receipt")
	}
	unrelated := policyAckRaw(uuid.NewString(), 1, "failed")
	otherTime := accept(otherToken, unrelated, "committed")
	third, fourth := uuid.New(), uuid.New()
	accept(token, policyAckRaw(third.String(), 1, "applied"), "committed")
	// Stand in for full receipt eviction in this reduced schema. The HTTP
	// lifecycle test exercises actual retention with the setup tables present.
	if _, err := pool.Exec(ctx, `DELETE FROM policy_application_acknowledgements WHERE acknowledgement_id IN ($1,$2)`, oldest, next); err != nil {
		t.Fatal(err)
	}
	if !accept(token, original, "replayed").Equal(received) {
		t.Fatal("first post-upgrade write lost the original receipt")
	}
	changed := bytes.Replace(original, []byte("test failure"), []byte("another failure"), 1)
	if _, err := s.Accept(ctx, endpoint.SessionTokenDigest(token), changed); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed reason = %v", err)
	}
	link := uuid.New()
	if _, err := s.AcceptDelivery(ctx, endpoint.SessionTokenDigest(token), original, &link); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed delivery = %v", err)
	}
	if _, err := s.Accept(ctx, endpoint.SessionTokenDigest(otherToken), original); !errors.Is(err, ErrConflict) {
		t.Fatalf("same ID from another device = %v", err)
	}
	accept(token, policyAckRaw(fourth.String(), 1, "failed"), "committed")
	var retained, isolated bool
	if err := pool.QueryRow(ctx, `SELECT
		(SELECT array_agg(acknowledgement_id ORDER BY receipt_order) FROM policy_application_replays WHERE endpoint_id=$1)=ARRAY[$2::uuid,$3::uuid,$4::uuid],
		(SELECT count(*)=1 AND min(received_at)=$6 FROM policy_application_replays WHERE endpoint_id=$5)`,
		device, next, third, fourth, other, otherTime).Scan(&retained, &isolated); err != nil || !retained || !isolated {
		t.Fatalf("retained newest results=%t, other window intact=%t: %v", retained, isolated, err)
	}
	if !accept(token, policyAckRaw(next.String(), 1, "applied"), "replayed").Equal(received.Add(time.Second)) {
		t.Fatal("oldest remaining result lost its receipt time")
	}
}
