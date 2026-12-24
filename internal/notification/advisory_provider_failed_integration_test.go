package notification

import (
	"testing"
	"time"

	"github.com/google/uuid"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// An exploitation source can fail in a refresh whose advisory sources answered.
// The email describes the provider that failed.
func TestProviderFailedEmailStatesTheFailedProvider(t *testing.T) {
	ctx := t.Context()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	pool := testdb.StartWithSchema(t, source).ApplicationPool()
	now, refresh, event := time.Now().UTC(), uuid.New(), uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO advisory_refreshes (id, provider, provider_state, inventory_as_of, provider_as_of, completed_at) VALUES ($1, 'multi', 'available', $2, $2, $2)`, refresh, now); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO advisory_notification_events (id, refresh_id, event_type, provider, created_at) VALUES ($1, $2, 'advisory.provider-failed', 'kev', $3)`, event, refresh, now); err != nil {
		t.Fatal(err)
	}
	details, err := (&Dispatcher{pool: pool, publicOrigin: "https://control.example.test"}).notificationSourceDetails(ctx, AdvisoryProviderFailed, event)
	if err != nil {
		t.Fatal(err)
	}
	facts := map[string]string{}
	for _, fact := range details.Facts {
		facts[fact.Label] = fact.Value
	}
	if facts["Provider"] != "kev" || facts["Provider state"] != "unavailable" {
		t.Fatalf("facts = %#v", facts)
	}
}
