package deviceread

import (
	"context"
	"encoding/json"
	"os"
	"reflect"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	mdmschema "github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

type serverDerivedDriftCase struct {
	Name     string          `json:"name"`
	Manifest json.RawMessage `json:"manifest"`
	Reported json.RawMessage `json:"reported"`
	Channel  struct {
		AssignedCount int                   `json:"assignedCount"`
		Drift         string                `json:"drift"`
		Declarations  []MDMDeclarationState `json:"declarations"`
	} `json:"channel"`
	Verdict string `json:"verdict"`
}

// The console reads the same vectors (declaration-drift.test.mjs).
func serverDerivedDriftCases(t *testing.T) []serverDerivedDriftCase {
	t.Helper()
	raw, err := os.ReadFile("testdata/server_derived_drift.v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		Cases []serverDerivedDriftCase `json:"cases"`
	}
	if err := json.Unmarshal(raw, &document); err != nil || len(document.Cases) == 0 {
		t.Fatalf("vectors: %d cases, %v", len(document.Cases), err)
	}
	for index := range document.Cases {
		if string(document.Cases[index].Reported) == "null" {
			document.Cases[index].Reported = nil
		}
	}
	return document.Cases
}

// A declaration the server derives is shown, and does not decide a Mac's drift
// before the device has fetched it. The device evidence and the fleet read agree.
func TestServerDerivedDeclarationDrift(t *testing.T) {
	for _, test := range serverDerivedDriftCases(t) {
		t.Run(test.Name, func(t *testing.T) {
			channel, err := buildMDMDeclarativeChannel(uuid.New(), "device", nil, nil, true, false, nil, mdmschema.Target{OS: "macOS", OSVersion: "26.0", Channel: "device", Enrollment: "device", Scope: "system"}, json.RawMessage(`{}`), nil, test.Manifest, nil, nil, nil, test.Channel.AssignedCount, test.Reported)
			if err != nil || channel.Drift != test.Channel.Drift || !reflect.DeepEqual(channel.Declarations, test.Channel.Declarations) {
				t.Errorf("device evidence = %s %+v, %v", channel.Drift, channel.Declarations, err)
			}
			drift, sent, err := declarationDrift(test.Manifest, test.Reported)
			if err != nil || drift != test.Channel.Drift {
				t.Errorf("fleet drift = %s, %v", drift, err)
			}
			if verdict := driftVerdict(drift, test.Channel.AssignedCount, sent); verdict != test.Verdict {
				t.Errorf("verdict = %s (%d sent), want %s", verdict, sent, test.Verdict)
			}
		})
	}
}

// The deploy itself: the maintenance sweep of the new build adds the server's
// declaration to manifests whose devices already agreed. No verdict moves.
func TestServerCapabilitiesSweepKeepsEveryDriftVerdict(t *testing.T) {
	t.Parallel()
	harness := startDeviceReadHarness(t)
	ctx := context.Background()
	pool := harness.ApplicationPool()
	engine := declarative.NewPostgresEngine(pool, true).WithStatusSubscriptionsEnabled(true)
	// Constructed from Apple's management.client-capabilities schema.
	const capabilities = `{"supported-versions":["1.0.0"],"supported-features":{},"supported-payloads":{"declarations":{"management":["com.apple.management.organization-info","com.apple.management.server-capabilities"]},"status-items":[]}}`
	agreeing := seedDriftEnrolment(ctx, t, pool, 200, driftSeed{platform: "macos", model: "Mac", enabled: true, manifest: driftEmptyManifest, reported: `{}`}, uuid.Nil)
	untargeted := seedDriftEnrolment(ctx, t, pool, 201, driftSeed{platform: "macos", model: "Mac", enabled: true, manifest: driftEmptyManifest, reported: `{}`}, uuid.Nil)
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := harness.MigrationPool().Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	// Enabled while the client had reported nothing, so neither manifest lists
	// the declaration: the state an earlier build leaves.
	for _, id := range []uuid.UUID{agreeing, untargeted} {
		if err := engine.Enable(ctx, id, "drift-test"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := engine.Save(ctx, declarative.SaveRequest{DeclarationClass: "management", DeclarationType: "com.apple.management.organization-info", Identifier: "com.example.organisation", Payload: []byte(`{"Name":"Example"}`), EnrolmentIDs: []uuid.UUID{agreeing}}); err != nil {
		t.Fatal(err)
	}
	var token string
	if err := pool.QueryRow(ctx, `SELECT r.server_token FROM mdm_declarations d JOIN mdm_declaration_revisions r ON r.id=d.current_revision_id WHERE d.identifier='com.example.organisation'`).Scan(&token); err != nil {
		t.Fatal(err)
	}
	exec(`UPDATE mdm_enrolment_declaration_manifests SET manifest=jsonb_set(manifest,'{Declarations,Management}',jsonb_build_array(jsonb_build_object('Identifier','com.example.organisation','ServerToken',$2::text))) WHERE enrolment_id=$1`, agreeing, token)
	exec(`UPDATE mdm_declaration_status_facts SET value=jsonb_build_object('management',jsonb_build_array(jsonb_build_object('identifier','com.example.organisation','server-token',$2::text,'active',false,'valid','valid'))) WHERE enrolment_id=$1 AND path='management.declarations'`, agreeing, token)
	exec(`UPDATE mdm_enrolments SET ddm_client_capabilities=$1::jsonb`, capabilities)
	exec(`INSERT INTO mdm_declaration_status_facts(enrolment_id,status_item,path,value,observed_at,report_id) SELECT enrolment_id,'management.client-capabilities','management.client-capabilities',$1::jsonb,observed_at,report_id FROM mdm_declaration_status_facts WHERE path='management.declarations'`, capabilities)

	read := func(id uuid.UUID) (string, string, int) {
		t.Helper()
		verdicts, _ := readDriftPages(ctx, t, pool, 10)
		var channel string
		if err := pool.QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, id).Scan(&channel); err != nil {
			t.Fatal(err)
		}
		var evidence MDMDeclarative
		if err := store.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
			var err error
			evidence, err = readMDMDeclarative(ctx, tx, channel, 10)
			return err
		}); err != nil || len(evidence.Channels) != 1 {
			t.Fatalf("device evidence = %+v, %v", evidence, err)
		}
		pending := 0
		for _, row := range evidence.Channels[0].Declarations {
			if row.Identifier == "com.brewmdm.server-capabilities" && row.State == "pending" {
				pending++
			}
		}
		return verdicts[id.String()].Verdict, evidence.Channels[0].Drift, pending
	}
	for _, want := range []struct {
		id      uuid.UUID
		verdict string
	}{{agreeing, DriftVerdictInSync}, {untargeted, DriftVerdictNotTargeted}} {
		if verdict, drift, pending := read(want.id); verdict != want.verdict || drift != "converged" || pending != 0 {
			t.Fatalf("before the deploy: %s %s, %d pending, want %s", verdict, drift, pending, want.verdict)
		}
	}
	if err := engine.ReconcileStatusSubscriptions(ctx); err != nil {
		t.Fatal(err)
	}
	for _, want := range []struct {
		id      uuid.UUID
		verdict string
	}{{agreeing, DriftVerdictInSync}, {untargeted, DriftVerdictNotTargeted}} {
		if verdict, drift, pending := read(want.id); verdict != want.verdict || drift != "converged" || pending != 1 {
			t.Fatalf("after the deploy: %s %s, %d pending, want %s with the derived declaration pending", verdict, drift, pending, want.verdict)
		}
	}
}
