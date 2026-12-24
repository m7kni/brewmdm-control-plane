package checkin

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// The observer is installed only in the fixture. Neither the publication nor
// a competing install is issued. Check the authenticated status boundary.
func TestCatalogueWithdrawalNeedsExactStatusRemoval(t *testing.T) {
	t.Parallel()
	graph := newOwnedCheckinGraph(t)
	f := graph.f
	const configuration = "example.catalogue.withdrawn"
	const activation = configuration + ".activation"
	publication := pkgcatalogue.DeclaredPackageRevision{
		Revision: uuid.New(), Configuration: configuration, Activation: activation,
	}
	var mu sync.Mutex
	var withdrawnAt time.Time
	var seen, observed, priorGeneration bool
	engine := declarative.NewPostgresEngine(f.pool, false).WithC2StatusObserver(func(_ context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, _ uuid.UUID, receipt *declarative.StatusReceipt) error {
		mu.Lock()
		defer mu.Unlock()
		seen = true
		observed = publication.WithdrawalReported(tx, scope, withdrawnAt, receipt)
		wrong := publication
		wrong.Generation = uuid.New()
		priorGeneration = wrong.WithdrawalReported(tx, scope, withdrawnAt, receipt)
		return nil
	})
	graph.service.WithDeclarativeEngine(engine)
	requireSignedStatus(f.ctx, t, graph.transport, map[string]any{
		"MessageType": "Authenticate", "UDID": f.channel,
		"ProductName": "VirtualMac2,1", "OSVersion": "26.0",
	}, 200)
	requireSignedStatus(f.ctx, t, graph.transport, raceToken(t, f.channel, "catalogue-withdrawal"), 200)
	var enrolment uuid.UUID
	if err := f.pool.QueryRow(f.ctx, `SELECT id FROM mdm_enrolments WHERE normalised_id=$1`, f.channel).Scan(&enrolment); err != nil {
		t.Fatal(err)
	}
	queries := mdmdb.New(f.pool)
	if err := queries.RecordMDMDeviceInformationSupervision(f.ctx, mdmdb.RecordMDMDeviceInformationSupervisionParams{
		DeviceChannelID: f.channel, Supervised: pgtype.Bool{Bool: true, Valid: true},
	}); err != nil {
		t.Fatal(err)
	}
	if err := engine.Enable(f.ctx, enrolment, "synthetic catalogue withdrawal qualification"); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	publication.Enrolment = enrolment
	err := f.pool.QueryRow(f.ctx, `SELECT authentication_generation, clock_timestamp() FROM mdm_devices WHERE device_channel_id=$1`, f.channel).Scan(&publication.Generation, &publication.PublishedAt)
	mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	send := func(raw string, want bool) {
		t.Helper()
		mu.Lock()
		seen, observed, priorGeneration = false, false, false
		mu.Unlock()
		requireSignedStatus(f.ctx, t, graph.transport, map[string]any{"MessageType": "DeclarativeManagement", "UDID": f.channel, "Endpoint": "status", "Data": []byte(raw)}, 200)
		mu.Lock()
		defer mu.Unlock()
		if !seen || observed != want || priorGeneration {
			t.Fatalf("status observer called = %t, withdrawal = %t, previous generation = %t; want true, %t, false", seen, observed, priorGeneration, want)
		}
	}
	complete := func(activations, configurations, marker string) string {
		return `{"StatusItems":{"management.declarations":{"activations":` + activations + `,"configurations":` + configurations + `,"assets":[],"management":[]},"device.operating-system.build-version":"` + marker + `"},"Errors":[],"FullReport":true}`
	}
	emptyBefore := complete(`[]`, `[]`, "before")
	send(emptyBefore, false)
	mu.Lock()
	err = f.pool.QueryRow(f.ctx, `SELECT clock_timestamp()`).Scan(&withdrawnAt)
	mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	send(emptyBefore, false)
	send(`{"StatusItems":{"package.list":[]},"Errors":[],"FullReport":true}`, false)
	send(complete(`[{"identifier":"`+activation+`","server-token":"synthetic","active":false,"valid":"valid"}]`, `[]`, "activation-still-present"), false)
	send(complete(`[]`, `[{"identifier":"`+configuration+`","server-token":"synthetic","active":false,"valid":"valid"}]`, "configuration-still-present"), false)
	send(complete(`[]`, `[]`, "both-removed"), true)
	send(complete(`[]`, `[]`, "both-removed"), false)
}
