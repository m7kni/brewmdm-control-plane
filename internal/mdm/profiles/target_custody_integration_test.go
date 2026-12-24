package profiles

import (
	"bytes"
	"context"
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/plist"
)

func profilePhysicalPrefixWait(ctx context.Context, t *testing.T, h *testdb.Harness, id uuid.UUID, call func() error) {
	t.Helper()
	held, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = held.Rollback(ctx) }()
	if _, err := held.Exec(ctx, `UPDATE mdm_devices SET os_version='15.0' WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, id); err != nil {
		t.Fatal(err)
	}
	before := releaseEffects(t, h)
	done := make(chan error, 1)
	go func() { done <- call() }()
	until := time.Now().Add(3 * time.Second)
	for {
		var waiting bool
		if err := h.AdminPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND usename='brewmdm_app' AND wait_event_type='Lock' AND query LIKE '%FROM mdm_devices WHERE device_channel_id=$1 FOR UPDATE%')`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("profile branch bypassed outer physical prefix: %v", err)
		default:
		}
		if time.Now().After(until) {
			t.Fatal("profile branch never waited at physical prefix")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if got := releaseEffects(t, h); !reflect.DeepEqual(got, before) {
		t.Fatal("profile branch committed suffix effects before target prefix")
	}
	if err := held.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}

func TestProfileProductionCustodyForUploadPredecessorForwarderAndStatus(t *testing.T) {
	t.Parallel()
	h := systemExtensionsCanonicalHarness(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	session := seedProfileOwner(ctx, t, h)
	id := seedProfileDeliveryTarget(ctx, t, h)
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_devices SET os_version='15.0' WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, id); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolments SET supervised=true,ddm_client_capabilities=$2 WHERE id=$1`, id, []byte(releaseCapabilities)); err != nil {
		t.Fatal(err)
	}
	seedProfileCapabilityReport(ctx, t, h, id)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolment_declarative_state(enrolment_id,enabled_by) VALUES($1,'custody test')`, id); err != nil {
		t.Fatal(err)
	}
	store := NewPostgresStore(h.ApplicationPool(), audit.NewPostgresAppender(), RoutingConfig{DeclarativeEnabled: true, ProfileHostReady: true, ProfileOrigin: "https://mdm-assets.brewmdm.uk"})
	service, err := NewService(store, fixtureValidator(t))
	if err != nil {
		t.Fatal(err)
	}
	var first Delivery
	profilePhysicalPrefixWait(ctx, t, h, id, func() error {
		var err error
		first, err = service.Upload(ctx, session, id.String(), []byte(validProfileXML()), "custody-upload-first")
		return err
	})
	queue := mdmcommand.NewPostgresQueue(h.ApplicationPool(), store.ObserveProfileListResult).WithProfilePollGuard(store.GuardQueuedCommands)
	sent, err := queue.ReportAndNext(ctx, id, mdmcommand.Result{Status: "Idle"})
	if err != nil || sent.Command == nil {
		t.Fatalf("initial profile send=%+v %v", sent, err)
	}
	replacement := bytes.ReplaceAll([]byte(validProfileXML()), []byte("Example profile"), []byte("Revised profile"))
	second, err := service.Upload(ctx, session, id.String(), replacement, "custody-upload-replacement")
	if err != nil {
		t.Fatal(err)
	}
	if second.Generation != first.Generation+1 || second.CommandUUID != "" {
		t.Fatalf("replacement did not retain served predecessor: %+v", second)
	}
	probe, err := queue.ReportAndNext(ctx, id, mdmcommand.Result{Status: "Acknowledged", CommandUUID: sent.Command.UUID, Raw: []byte(`<plist version="1.0"><dict/></plist>`)})
	if err != nil || probe.Command == nil || probe.Command.RequestType != "ProfileList" {
		t.Fatalf("predecessor observation=%+v %v", probe, err)
	}
	raw, err := plist.Marshal(map[string]any{"ProfileList": []any{map[string]any{"PayloadIdentifier": first.ProfileIdentifier, "PayloadUUID": first.ProfileUUID, "Source": declarativeProfileSource}}})
	if err != nil {
		t.Fatal(err)
	}
	var next mdmcommand.Reply
	// Real forwarder -> result observer -> releasePredecessorTx -> delayed
	// validation -> scheduleAssignmentTx -> SaveProfileRouteLegacyTx.
	profilePhysicalPrefixWait(ctx, t, h, id, func() error {
		var err error
		next, err = queue.ReportAndNext(ctx, id, mdmcommand.Result{Status: "Acknowledged", CommandUUID: probe.Command.UUID, Raw: raw})
		return err
	})
	if next.Command == nil || next.Command.RequestType != "DeclarativeManagement" {
		t.Fatalf("predecessor release did not schedule declarative replacement: %+v", next)
	}
	var config, configToken, activation, activationToken, channel string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT configuration.identifier,revision.server_token,activation.identifier,activation_revision.server_token,enrolment.device_channel_id FROM mdm_profile_assignments assignment JOIN mdm_enrolments enrolment ON enrolment.id=assignment.enrolment_id JOIN mdm_declarations configuration ON configuration.id=assignment.profile_declaration_id JOIN mdm_declaration_revisions revision ON revision.id=configuration.current_revision_id JOIN mdm_declarations activation ON activation.identifier=configuration.identifier||'.activation' JOIN mdm_declaration_revisions activation_revision ON activation_revision.id=activation.current_revision_id WHERE assignment.id=$1`, second.AssignmentID).Scan(&config, &configToken, &activation, &activationToken, &channel); err != nil {
		t.Fatal(err)
	}
	report, err := json.Marshal(map[string]any{"StatusItems": map[string]any{"management.declarations": map[string]any{"activations": []any{map[string]any{"identifier": activation, "server-token": activationToken, "active": true, "valid": "valid"}}, "configurations": []any{map[string]any{"identifier": config, "server-token": configToken, "active": true, "valid": "valid"}}}}, "Errors": []any{}})
	if err != nil {
		t.Fatal(err)
	}
	engine := declarative.NewPostgresEngine(h.ApplicationPool(), false).WithProfileStatusObserver(store.ObserveDeclarationStatus)
	profilePhysicalPrefixWait(ctx, t, h, id, func() error {
		_, err := engine.Serve(ctx, declarative.Request{EnrolmentID: id, Channel: mdmboundary.EnrolmentChannel{NormalisedID: channel, DeviceChannelID: channel, Type: "device"}, Endpoint: "status", Data: report, SignerCertificateDER: profileStatusSignerDER})
		return err
	})
	var observers int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_profile_route_actions WHERE assignment_id=$1 AND generation=$2 AND action='declarative_observation'`, second.AssignmentID, second.Generation).Scan(&observers); err != nil || observers != 1 {
		t.Fatalf("status observer scope did not commit one effect action: %d %v", observers, err)
	}
}
