package destructive_test

import (
	"context"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/destructive"
)

func TestDestructiveAuditRecordsPersistedSessionKind(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	x := newHarness(t)
	session := x.session(t, "admin")
	// Neither projection freshness nor any new caller field supplies provenance.
	session.FreshAt = time.Time{}
	for _, command := range destructive.Commands {
		enrolment, _ := x.enrol(t, iPhone)
		receipt, err := x.service.Enqueue(ctx, session, enrolment, request(command, enrolment), key())
		if err != nil {
			t.Fatal(err)
		}
		var version int
		var got string
		if err = x.app.QueryRow(ctx, `SELECT (data->>'schemaVersion')::int, data->>'sessionKind' FROM audit_events WHERE event_type='mdm.destructive-command.requested' AND data->>'commandUuid'=$1`, receipt.CommandUUID.String()).Scan(&version, &got); err != nil || version != 2 || got != "oidc" {
			t.Fatalf("%s: version=%d kind=%q err=%v", command, version, got, err)
		}
	}
}
