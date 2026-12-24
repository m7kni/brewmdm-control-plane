package checkin

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adesync"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// BMC-0333: an active ADE bridge loses mdm_enrolments.ade when its ADE
// assignment or its credential version no longer stands, without any new
// Authenticate. Every change below goes through the production sync store,
// assigner or token custody on the application pool.

func adeGeneration(ctx context.Context, t *testing.T, graph *ownedCheckinGraph) uuid.UUID {
	t.Helper()
	var generation uuid.UUID
	if err := graph.f.h.MigrationPool().QueryRow(ctx, `SELECT authentication_generation FROM mdm_devices WHERE device_channel_id=$1`, graph.f.channel).Scan(&generation); err != nil {
		t.Fatal(err)
	}
	return generation
}

func adeBridgeState(ctx context.Context, t *testing.T, graph *ownedCheckinGraph) string {
	t.Helper()
	var state string
	if err := graph.f.h.MigrationPool().QueryRow(ctx, `SELECT state FROM mdm_ade_enrolment_bridges WHERE claimed_udid=$1`, graph.f.channel).Scan(&state); err != nil {
		t.Fatal(err)
	}
	return state
}

func channelADE(ctx context.Context, t *testing.T, graph *ownedCheckinGraph) bool {
	t.Helper()
	var bit bool
	if err := graph.f.h.MigrationPool().QueryRow(ctx, `SELECT COALESCE(bool_or(ade),false) FROM mdm_enrolments WHERE device_channel_id=$1`, graph.f.channel).Scan(&bit); err != nil {
		t.Fatal(err)
	}
	return bit
}

// activeADEBridge drives a real ADE Authenticate and TokenUpdate and returns
// the projected enrolment, with ade=true and the bridge active.
func activeADEBridge(ctx context.Context, t *testing.T) (*ownedCheckinGraph, *ownedADEAssignment, uuid.UUID) {
	t.Helper()
	graph := newOwnedCheckinGraph(t)
	seeded := seedOwnedIssuedADE(t, graph)
	requireSignedStatus(ctx, t, graph.transport, map[string]any{"MessageType": "Authenticate", "UDID": graph.f.channel}, 200)
	requireSignedStatus(ctx, t, graph.transport, raceToken(t, graph.f.channel, "ade-loss"), 200)
	id, bit := readADEBit(ctx, t, graph)
	if !bit || adeBridgeState(ctx, t, graph) != "active" {
		t.Fatal("ADE activation precondition: want ade=true on an active bridge")
	}
	return graph, seeded, id
}

// sync runs one production sync page transaction for owned-server.
func (a *ownedADEAssignment) sync(ctx context.Context, t *testing.T, full bool, devices []ade.Device) {
	t.Helper()
	if err := a.trySync(ctx, full, devices); err != nil {
		t.Fatal(err)
	}
}

func (a *ownedADEAssignment) trySync(ctx context.Context, full bool, devices []ade.Device) error {
	tx, err := a.store.BeginSync(ctx, a.binding)
	if err != nil {
		return err
	}
	defer tx.Close(ctx)
	if full {
		if err = tx.Reset(ctx); err != nil {
			return err
		}
	}
	if err = tx.Apply(ctx, devices, time.Now()); err != nil {
		return err
	}
	return tx.Commit(ctx, adesync.Cursor{Value: "loss-" + uuid.NewString(), ObservedAt: time.Now()})
}

// separatePool returns the same assignment state with a sync store on the
// harness application pool. The checkin fixture pool holds one connection,
// so a concurrent sync on it would queue for the connection, not the lock.
func (a *ownedADEAssignment) separatePool(t *testing.T, graph *ownedCheckinGraph) *ownedADEAssignment {
	t.Helper()
	store, err := adesync.NewPostgresStore(graph.f.h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	other := *a
	other.store = store
	return &other
}

// reimport replaces the instance ADE token through production custody; the
// replacement gets a new credential version for the same server and account,
// as an annual renewal does.
func (a *ownedADEAssignment) reimport(ctx context.Context, t *testing.T) string {
	t.Helper()
	version, err := a.tryReimport(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return version
}

func (a *ownedADEAssignment) tryReimport(ctx context.Context) (string, error) {
	return a.tryReimportWith(ctx, a.config, ade.ImportOptions{})
}

// reimportAs imports a token whose provider reports account, with the
// owner confirmation options a server or account change needs.
func (a *ownedADEAssignment) reimportAs(ctx context.Context, t *testing.T, account adeFixtureAccount, options ade.ImportOptions) string {
	t.Helper()
	version, err := a.tryReimportWith(ctx, adeFixtureConfig(account), options)
	if err != nil {
		t.Fatal(err)
	}
	return version
}

func (a *ownedADEAssignment) tryReimportWith(ctx context.Context, config ade.ClientConfig, options ade.ImportOptions) (string, error) {
	token, err := json.Marshal(map[string]string{"consumer_key": "synthetic", "consumer_secret": "synthetic", "access_token": "synthetic-next", "access_secret": "synthetic", "access_token_expiry": time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)})
	if err != nil {
		return "", err
	}
	defer clear(token)
	if err = a.custody.ImportWithOptions(ctx, token, options, config); err != nil {
		return "", err
	}
	next, err := a.custody.Coordinates(ctx)
	if err != nil {
		return "", err
	}
	if next.Version == a.coordinates.Version {
		return "", errors.New("token replacement kept the credential version")
	}
	return next.Version, nil
}

// assign runs the production assigner for SERIAL against a provider that
// answers with the given per-device state, defining the profile first.
func (a *ownedADEAssignment) assign(ctx context.Context, t *testing.T, profile, state string) {
	t.Helper()
	if err := a.store.PutDefinedProfile(ctx, a.binding, profile, adesync.Target{Platform: "macos", Major: 27}, ade.ProfileDefinition{ProfileName: "Fixture " + profile}); err != nil {
		t.Fatal(err)
	}
	config := a.config
	config.Transport = ownedProviderWire(func(r *http.Request) (*http.Response, error) {
		body := ""
		switch r.URL.Path {
		case "/session":
			body = `{"auth_session_token":"synthetic-session"}`
		case "/profile/devices":
			body = `{"profile_uuid":"` + profile + `","devices":{"SERIAL":"` + state + `"}}`
		default:
			t.Errorf("unexpected fixture request: %s", r.URL.Path)
			return nil, errors.New("refused")
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	client, err := ade.NewClient(config, a.custody)
	if err != nil {
		t.Fatal(err)
	}
	if err = client.BindCredential(ctx, a.coordinates); err != nil {
		t.Fatal(err)
	}
	assigner, err := adesync.New(client, a.store, a.binding, "https://control.example.invalid")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = assigner.Assign(ctx, profile, []string{"SERIAL"}); err != nil {
		t.Fatal(err)
	}
}

func adeDevice(serial, profile, status string, op string, at time.Time) ade.Device {
	d := ade.Device{SerialNumber: serial}
	if profile != "" {
		d.ProfileUUID = &profile
	}
	if status != "" {
		s := ade.ProfileStatus(status)
		d.ProfileStatus = &s
	}
	if op != "" {
		o := ade.OperationType(op)
		d.OpType, d.OpDate = &o, &at
	}
	return d
}

func TestActiveADEBridgeAssignmentLossClearsEligibility(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		change func(context.Context, *testing.T, *ownedCheckinGraph, *ownedADEAssignment)
	}{
		{"deleted", func(ctx context.Context, t *testing.T, _ *ownedCheckinGraph, a *ownedADEAssignment) {
			a.sync(ctx, t, false, []ade.Device{adeDevice("SERIAL", "", "", "deleted", time.Now())})
		}},
		{"absent-from-full-refetch", func(ctx context.Context, t *testing.T, _ *ownedCheckinGraph, a *ownedADEAssignment) {
			a.sync(ctx, t, true, []ade.Device{adeDevice("OTHER", "owned-profile", "assigned", "", time.Time{})})
		}},
		{"other-profile", func(ctx context.Context, t *testing.T, _ *ownedCheckinGraph, a *ownedADEAssignment) {
			a.sync(ctx, t, false, []ade.Device{adeDevice("SERIAL", "other-profile", "assigned", "", time.Time{})})
		}},
		{"removed-status", func(ctx context.Context, t *testing.T, _ *ownedCheckinGraph, a *ownedADEAssignment) {
			a.sync(ctx, t, false, []ade.Device{adeDevice("SERIAL", "owned-profile", "removed", "", time.Time{})})
		}},
		// An older deletion leaves the chronological device projection assigned;
		// only the retained contradicting observation can clear the bit.
		{"contradicting-observation", func(ctx context.Context, t *testing.T, graph *ownedCheckinGraph, a *ownedADEAssignment) {
			a.sync(ctx, t, false, []ade.Device{adeDevice("SERIAL", "", "", "deleted", time.Now().Add(-24*time.Hour))})
			var assigned bool
			if err := graph.f.h.MigrationPool().QueryRow(ctx, `SELECT NOT deleted AND document->>'profile_uuid'='owned-profile' FROM mdm_ade_devices WHERE server_id='owned-server' AND serial_number='SERIAL'`).Scan(&assigned); err != nil || !assigned {
				t.Fatal("older deletion changed the device projection", err)
			}
		}},
		{"reassigned", func(ctx context.Context, t *testing.T, _ *ownedCheckinGraph, a *ownedADEAssignment) {
			a.assign(ctx, t, "other-profile", "SUCCESS")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
			defer cancel()
			graph, seeded, id := activeADEBridge(ctx, t)
			generation := adeGeneration(ctx, t, graph)
			tc.change(ctx, t, graph, seeded)
			if _, bit := readADEBit(ctx, t, graph); bit || readTargetADE(ctx, t, graph, id) {
				t.Fatal("loss of ADE assignment left ade=true")
			}
			if adeBridgeState(ctx, t, graph) != "active" || adeGeneration(ctx, t, graph) != generation {
				t.Fatal("the bit must clear without a bridge transition or a new Authenticate")
			}
		})
	}
}

// Over-clearing guard: a full refetch deletes and re-inserts every device row
// in one transaction, other serials change freely, and a receipt that is not
// a SUCCESS for another profile (a failed re-push of the intended profile, a
// failed push of another one) leaves the assignment standing; none is a loss.
func TestActiveADEBridgeKeepsEligibilityWhileAssigned(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	graph, seeded, _ := activeADEBridge(ctx, t)
	// A replacement's removal is retained as an observation, while the same
	// page leaves the current assigned profile as the device projection.
	seeded.sync(ctx, t, false, []ade.Device{adeDevice("SERIAL", "old-profile", "removed", "", time.Time{}), adeDevice("SERIAL", "owned-profile", "assigned", "", time.Time{})})
	var assigned bool
	if err := graph.f.h.MigrationPool().QueryRow(ctx, `SELECT NOT deleted AND document->>'profile_uuid'='owned-profile' AND document->>'profile_status'='assigned' FROM mdm_ade_devices WHERE server_id='owned-server' AND serial_number='SERIAL'`).Scan(&assigned); err != nil || !assigned {
		t.Fatal("current assigned projection precondition", err)
	}
	if _, bit := readADEBit(ctx, t, graph); !bit {
		t.Fatal("removed replacement profile cleared active ADE eligibility")
	}
	seeded.sync(ctx, t, true, []ade.Device{adeDevice("SERIAL", "owned-profile", "pushed", "", time.Time{}), adeDevice("OTHER", "other-profile", "assigned", "", time.Time{})})
	seeded.sync(ctx, t, false, []ade.Device{adeDevice("OTHER", "", "", "deleted", time.Now())})
	seeded.assign(ctx, t, "owned-profile", "FAILED")
	seeded.assign(ctx, t, "other-profile", "NOT_ACCESSIBLE")
	var failed int
	if err := graph.f.h.MigrationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_ade_bridge_assignment_receipts WHERE serial_number='SERIAL' AND state<>'SUCCESS'`).Scan(&failed); err != nil || failed != 2 {
		t.Fatal("non-SUCCESS receipt precondition", failed, err)
	}
	if _, bit := readADEBit(ctx, t, graph); !bit {
		t.Fatal("a still-assigned refetch or an unrelated serial cleared ade")
	}
}

// BMC-0341 narrowed the credential clear: a token from another ADE server or
// organisation still clears the bit; a renewal from the same server and
// organisation keeps it (ade_eligibility_renewal_test.go).
func TestADECredentialVersionChangeClearsEligibility(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		account adeFixtureAccount
		options ade.ImportOptions
	}{
		{"server-change", adeFixtureAccount{Server: "other-server", Name: "fixture", Admin: "fixture", Org: "owned-org"}, ade.ImportOptions{ConfirmServerChange: "other-server"}},
		// The same admin under another organisation: admin_id is not the key.
		{"organisation-change", adeFixtureAccount{Server: "owned-server", Name: "fixture", Admin: "fixture", Org: "other-org"}, ade.ImportOptions{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
			defer cancel()
			graph, seeded, id := activeADEBridge(ctx, t)
			generation := adeGeneration(ctx, t, graph)
			seeded.reimportAs(ctx, t, tc.account, tc.options)
			if _, bit := readADEBit(ctx, t, graph); bit || readTargetADE(ctx, t, graph, id) {
				t.Fatal("credential version change left ade=true")
			}
			if adeBridgeState(ctx, t, graph) != "active" || adeGeneration(ctx, t, graph) != generation {
				t.Fatal("the bit must clear without a bridge transition or a new Authenticate")
			}
		})
	}
}

// BMC-0133.01 AC2 real-route negatives against the projection writer.
func TestADEEligibilityRouteNegatives(t *testing.T) {
	t.Parallel()
	t.Run("serial-only", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
		defer cancel()
		graph := newOwnedCheckinGraph(t)
		seedOwnedADEAssignment(t, graph, time.Now().Add(time.Hour))
		authenticate := raceAuthenticate(graph.f.channel)
		authenticate.SerialNumber = "SERIAL"
		requireSignedStatus(ctx, t, graph.transport, authenticate, 200)
		requireSignedStatus(ctx, t, graph.transport, raceToken(t, graph.f.channel, "serial-only"), 200)
		if id, bit := readADEBit(ctx, t, graph); bit || readTargetADE(ctx, t, graph, id) {
			t.Fatal("an ADE-assigned serial alone projected ade=true")
		}
	})
	t.Run("supervision-only", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
		defer cancel()
		graph := newOwnedCheckinGraph(t)
		requireSignedStatus(ctx, t, graph.transport, raceAuthenticate(graph.f.channel), 200)
		requireSignedStatus(ctx, t, graph.transport, raceToken(t, graph.f.channel, "supervision-only"), 200)
		if err := mdmdb.New(graph.f.h.ApplicationPool()).RecordMDMDeviceInformationSupervision(ctx, mdmdb.RecordMDMDeviceInformationSupervisionParams{Supervised: pgtype.Bool{Bool: true, Valid: true}, DeviceChannelID: graph.f.channel}); err != nil {
			t.Fatal(err)
		}
		requireSignedStatus(ctx, t, graph.transport, raceToken(t, graph.f.channel, "supervision-only-repeat"), 200)
		var supervised bool
		if err := graph.f.h.MigrationPool().QueryRow(ctx, `SELECT bool_and(supervised) FROM mdm_enrolments WHERE device_channel_id=$1`, graph.f.channel).Scan(&supervised); err != nil || !supervised {
			t.Fatal("supervision precondition", err)
		}
		if id, bit := readADEBit(ctx, t, graph); bit || readTargetADE(ctx, t, graph, id) {
			t.Fatal("supervision alone projected ade=true")
		}
	})
	t.Run("stale-credential-version", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
		defer cancel()
		graph := newOwnedCheckinGraph(t)
		seeded := seedOwnedIssuedADE(t, graph)
		requireSignedStatus(ctx, t, graph.transport, map[string]any{"MessageType": "Authenticate", "UDID": graph.f.channel}, 200)
		seeded.reimport(ctx, t)
		// The handler degrades a refused TokenUpdate to an empty 200.
		requireSignedStatus(ctx, t, graph.transport, raceToken(t, graph.f.channel, "stale-version"), 200)
		if adeBridgeState(ctx, t, graph) != "authenticated" || channelADE(ctx, t, graph) {
			t.Fatal("activation under a replaced credential version projected ade=true")
		}
	})
	// The sync commits a deletion while the TokenUpdate waits for the sync
	// state share lock; activation then reads the loss and refuses.
	t.Run("concurrent-assignment-change-sync-first", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
		defer cancel()
		graph := newOwnedCheckinGraph(t)
		seeded := seedOwnedIssuedADE(t, graph)
		requireSignedStatus(ctx, t, graph.transport, map[string]any{"MessageType": "Authenticate", "UDID": graph.f.channel}, 200)
		concurrent := seeded.separatePool(t, graph)
		tx, err := concurrent.store.BeginSync(ctx, concurrent.binding)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Close(ctx)
		if err = tx.Apply(ctx, []ade.Device{adeDevice("SERIAL", "", "", "deleted", time.Now())}, time.Now()); err != nil {
			t.Fatal(err)
		}
		token := raceToken(t, graph.f.channel, "sync-first")
		done := make(chan signedReply, 1)
		go func() { done <- runSignedCheckin(ctx, graph.transport, token) }()
		waitForLockWaiters(ctx, t, graph, 1)
		if err = tx.Commit(ctx, adesync.Cursor{Value: "sync-first", ObservedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
		if reply := <-done; reply.err != nil || reply.status != 200 {
			t.Fatalf("TokenUpdate reply=%+v", reply)
		}
		if adeBridgeState(ctx, t, graph) != "authenticated" || channelADE(ctx, t, graph) {
			t.Fatal("activation after a committed assignment loss projected ade=true")
		}
	})
	// Activation holds the sync state share lock (proved by NOWAIT) while it
	// waits on the bridge row; the sync deleting the assignment queues behind
	// it, commits after the activation and must clear the bit it projected.
	t.Run("concurrent-assignment-change-activation-first", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
		defer cancel()
		graph := newOwnedCheckinGraph(t)
		seeded := seedOwnedIssuedADE(t, graph)
		requireSignedStatus(ctx, t, graph.transport, map[string]any{"MessageType": "Authenticate", "UDID": graph.f.channel}, 200)
		blocker, err := graph.f.h.MigrationPool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = blocker.Rollback(ctx) }()
		var state string
		if err = blocker.QueryRow(ctx, `SELECT state FROM mdm_ade_enrolment_bridges WHERE claimed_udid=$1 FOR UPDATE`, graph.f.channel).Scan(&state); err != nil || state != "authenticated" {
			t.Fatal("bridge blocker", state, err)
		}
		token := raceToken(t, graph.f.channel, "activation-first")
		done := make(chan signedReply, 1)
		go func() { done <- runSignedCheckin(ctx, graph.transport, token) }()
		waitForLockWaiters(ctx, t, graph, 1)
		probe, err := graph.f.h.MigrationPool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		_, err = probe.Exec(ctx, `SELECT 1 FROM mdm_ade_sync_state WHERE server_id='owned-server' FOR UPDATE NOWAIT`)
		_ = probe.Rollback(ctx)
		var pg *pgconn.PgError
		if !errors.As(err, &pg) || pg.Code != "55P03" {
			t.Fatalf("the waiting activation must hold the sync state share lock: %v", err)
		}
		concurrent := seeded.separatePool(t, graph)
		synced := make(chan error, 1)
		go func() {
			synced <- concurrent.trySync(ctx, false, []ade.Device{adeDevice("SERIAL", "", "", "deleted", time.Now())})
		}()
		waitForLockWaitersOr(ctx, t, graph, 2, synced)
		if err = blocker.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		if reply := <-done; reply.err != nil || reply.status != 200 {
			t.Fatalf("TokenUpdate reply=%+v", reply)
		}
		if err = <-synced; err != nil {
			t.Fatal("assignment loss sync", err)
		}
		if adeBridgeState(ctx, t, graph) != "active" {
			t.Fatal("activation precondition: the TokenUpdate must activate before the sync")
		}
		if channelADE(ctx, t, graph) {
			t.Fatal("a sync loss committed after activation left ade=true")
		}
	})
}

// waitForLockWaiters waits until at least n sessions of this test database
// wait on a heavyweight lock. pg_locks, unlike pg_stat_activity wait events,
// is visible across roles.
func waitForLockWaiters(ctx context.Context, t *testing.T, graph *ownedCheckinGraph, n int) {
	t.Helper()
	waitForLockWaitersOr(ctx, t, graph, n, nil)
}

// waitForLockWaitersOr also fails if the watched goroutine ends first.
func waitForLockWaitersOr(ctx context.Context, t *testing.T, graph *ownedCheckinGraph, n int, ended <-chan error) {
	t.Helper()
	for {
		select {
		case err := <-ended:
			t.Fatalf("watched operation ended before waiting on a lock: %v", err)
		default:
		}
		var waiting int
		if err := graph.f.h.MigrationPool().QueryRow(ctx, `SELECT count(DISTINCT l.pid) FROM pg_locks l JOIN pg_stat_activity a ON a.pid=l.pid WHERE NOT l.granted AND a.datname=current_database()`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting >= n {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatalf("lock waiters=%d want %d: %v", waiting, n, ctx.Err())
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// The application role cannot call the loss helper, and the trigger
// functions are not callable outside their triggers.
func TestApplicationRoleCannotInvokeADEEligibilityClear(t *testing.T) {
	t.Parallel()
	graph := newOwnedCheckinGraph(t)
	ctx, cancel := context.WithTimeout(graph.f.ctx, 30*time.Second)
	defer cancel()
	app := graph.f.h.ApplicationPool()
	_, err := app.Exec(ctx, `SELECT clear_mdm_ade_eligibility_for_serial('owned-server','SERIAL',false,NULL,false)`)
	requirePrivilegeDenied(t, err, "application EXECUTE of the loss helper")
	var execute bool
	if err = app.QueryRow(ctx, `SELECT has_function_privilege('brewmdm_app','clear_mdm_ade_eligibility_on_assignment_change()','EXECUTE') OR has_function_privilege('brewmdm_app','clear_mdm_ade_eligibility_on_credential_change()','EXECUTE')`).Scan(&execute); err != nil || execute {
		t.Fatal("application EXECUTE on a loss trigger function", err)
	}
}
