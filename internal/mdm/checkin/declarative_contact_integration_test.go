package checkin

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// A DeclarativeManagement check-in is device contact, as a command poll is: it
// writes the enrolment's last connect, and the first one after an accepted push
// is recorded even inside the write throttle.
func TestDeclarativeManagementCheckInCountsAsDeviceContact(t *testing.T) {
	t.Parallel()
	graph := newOwnedCheckinGraph(t)
	f := graph.f
	engine := declarative.NewPostgresEngine(f.pool, false)
	graph.service.WithDeclarativeEngine(engine)
	requireSignedStatus(f.ctx, t, graph.transport, map[string]any{
		"MessageType": "Authenticate", "UDID": f.channel,
		"ProductName": "iPhone16,2", "OSVersion": "18.0",
	}, 200)
	requireSignedStatus(f.ctx, t, graph.transport, raceToken(t, f.channel, "ddm-contact"), 200)
	var enrolment uuid.UUID
	if err := f.pool.QueryRow(f.ctx, `SELECT id FROM mdm_enrolments WHERE normalised_id=$1`, f.channel).Scan(&enrolment); err != nil {
		t.Fatal(err)
	}
	// Seed supervision known false so the declaration validation target exists.
	if err := mdmdb.New(f.pool).RecordMDMDeviceInformationSupervision(f.ctx, mdmdb.RecordMDMDeviceInformationSupervisionParams{
		DeviceChannelID: f.channel, Supervised: pgtype.Bool{Bool: false, Valid: true},
	}); err != nil {
		t.Fatal(err)
	}
	if err := engine.Enable(f.ctx, enrolment, "ddm contact proof"); err != nil {
		t.Fatal(err)
	}
	connect := func() (time.Time, bool) {
		t.Helper()
		var at time.Time
		rows, err := f.pool.Query(f.ctx, `SELECT last_connect_at FROM mdm_enrolment_connects WHERE enrolment_id=$1`, enrolment)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		if !rows.Next() {
			return time.Time{}, false
		}
		if err := rows.Scan(&at); err != nil {
			t.Fatal(err)
		}
		return at, true
	}
	send := func() {
		t.Helper()
		requireSignedStatus(f.ctx, t, graph.transport, map[string]any{"MessageType": "DeclarativeManagement", "UDID": f.channel, "Endpoint": "status", "Data": []byte(`{"StatusItems":{},"Errors":[]}`)}, 200)
	}
	if _, ok := connect(); ok {
		t.Fatal("a connect row exists before any DeclarativeManagement check-in")
	}
	before := time.Now().Add(-time.Second)
	send()
	first, ok := connect()
	if !ok || first.Before(before) {
		t.Fatalf("DeclarativeManagement check-in left last connect at %v (recorded %v), want now", first, ok)
	}

	// Inside the throttle a later check-in leaves the row alone ...
	old := time.Now().Add(-10 * time.Minute).UTC().Truncate(time.Microsecond)
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_enrolment_connects SET last_connect_at=$2 WHERE enrolment_id=$1`, enrolment, old); err != nil {
		t.Fatal(err)
	}
	send()
	if at, _ := connect(); !at.Equal(old) {
		t.Fatalf("throttled check-in rewrote last connect to %v", at)
	}
	// ... unless the provider accepted a push after the stored contact.
	if _, err := f.pool.Exec(f.ctx, `INSERT INTO mdm_push_observations(enrolment_id,outcome,observed_at) VALUES($1,'accepted',$2)`, enrolment, time.Now().Add(-5*time.Minute).UTC()); err != nil {
		t.Fatal(err)
	}
	send()
	if at, _ := connect(); at.Before(before) {
		t.Fatalf("first check-in after an accepted push left last connect at %v", at)
	}
}
