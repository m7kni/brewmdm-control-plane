package profiles

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
)

func TestProfileDeliveryReadSeparatesRequestDispatchAndResultTimes(t *testing.T) {
	t.Parallel()
	harness := startProfileSchema(t)
	ctx := context.Background()
	session := seedProfileOwner(ctx, t, harness)
	enrolment := seedProfileDeliveryTarget(ctx, t, harness)
	pool := harness.ApplicationPool()
	service, err := NewService(NewPostgresStore(pool, audit.NewPostgresAppender()), fixtureValidator(t))
	if err != nil {
		t.Fatal(err)
	}
	delivery, err := service.Upload(ctx, session, enrolment.String(), []byte(validProfileXML()), "fixture-delivery-evidence")
	if err != nil {
		t.Fatal(err)
	}
	read := func() map[string]json.RawMessage {
		t.Helper()
		rows, err := service.ListForEnrolment(ctx, session, enrolment.String())
		if err != nil || len(rows) != 1 || rows[0].ID != delivery.ID {
			t.Fatalf("read the exact receipt for the enrolment: got %d rows, err=%v", len(rows), err)
		}
		wire, err := json.Marshal(rows[0])
		if err != nil {
			t.Fatal(err)
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(wire, &fields); err != nil {
			t.Fatal(err)
		}
		return fields
	}
	queued := read()
	if queued["sentAt"] != nil || queued["resultReceivedAt"] != nil {
		t.Fatal("queued receipt invented a dispatch or result time")
	}

	// Seed the queue and result observations for this receipt's exact command.
	// The read must not use the receipt's request time for either observation.
	sent := delivery.RequestedAt.UTC().Truncate(time.Microsecond).Add(time.Minute)
	received := sent.Add(time.Minute)
	if _, err := pool.Exec(ctx, `WITH dispatched AS (
  UPDATE mdm_enrolment_queue q SET state='failed', sent_at=$3, attempts=1
  FROM mdm_commands c WHERE q.command_id=c.id AND c.command_uuid=$1 AND q.enrolment_id=$2
  RETURNING q.id, q.enrolment_id, q.command_id
)
INSERT INTO mdm_command_results (queue_id, enrolment_id, command_id, status, raw_payload, received_at)
SELECT id, enrolment_id, command_id, 'Error', ''::bytea, $4 FROM dispatched`, delivery.CommandUUID, enrolment, sent, received); err != nil {
		t.Fatal(err)
	}
	observed := read()
	if string(observed["status"]) != `"Error"` {
		t.Fatalf("device result = %s, want Error", observed["status"])
	}
	for name, want := range map[string]time.Time{"sentAt": sent, "resultReceivedAt": received} {
		var got time.Time
		if err := json.Unmarshal(observed[name], &got); err != nil || !got.Equal(want) {
			t.Errorf("%s = %q, want %s (decode error: %v)", name, observed[name], want, err)
		}
	}
}
