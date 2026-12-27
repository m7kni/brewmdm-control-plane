package profiles

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"math/big"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/micromdm/plist"
)

var profileStatusSignerDER = func() []byte {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(243), NotBefore: time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		panic(err)
	}
	return der
}()

func TestProfileInstallACKRequiresExactFreshObservation(t *testing.T) {
	t.Parallel()
	harness := startProfileSchema(t)
	ctx := context.Background()
	session := seedProfileOwner(ctx, t, harness)
	enrolment := seedProfileDeliveryTarget(ctx, t, harness)
	store := NewPostgresStore(harness.ApplicationPool(), audit.NewPostgresAppender())
	service, err := NewService(store, fixtureValidator(t))
	if err != nil {
		t.Fatal(err)
	}
	delivery, err := service.Upload(ctx, session, enrolment.String(), []byte(validProfileXML()), "install-effect-observation")
	if err != nil {
		t.Fatal(err)
	}
	queue := mdmcommand.NewPostgresQueue(harness.ApplicationPool(), store.ObserveCommandResult)
	first, err := queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "Idle"})
	if err != nil || first.Command == nil || first.Command.UUID != delivery.CommandUUID {
		t.Fatalf("initial poll=%#v err=%v", first, err)
	}
	next, err := queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "Acknowledged", CommandUUID: delivery.CommandUUID, Raw: []byte(`<plist version="1.0"><dict><key>Status</key><string>Acknowledged</string></dict></plist>`)})
	if err != nil {
		t.Fatalf("install ACK: %v", err)
	}
	var effective bool
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT effective_profile_id IS NOT NULL FROM mdm_profile_assignments WHERE id=$1`, delivery.AssignmentID).Scan(&effective); err != nil {
		t.Fatal(err)
	}
	if effective {
		t.Fatal("transport ACK was incorrectly promoted to device effect")
	}
	if next.Command == nil || next.Command.RequestType != "ProfileList" {
		t.Fatalf("ACK must issue an exact fresh ProfileList: %#v", next)
	}
	raw, err := plist.Marshal(map[string]any{"ProfileList": []any{map[string]any{"PayloadIdentifier": delivery.ProfileIdentifier, "PayloadUUID": delivery.ProfileUUID}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "Acknowledged", CommandUUID: next.Command.UUID, Raw: raw}); err != nil {
		t.Fatal(err)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT effective_profile_id=desired_profile_id AND effective_route='imperative' AND transition_state='effective' FROM mdm_profile_assignments WHERE id=$1`, delivery.AssignmentID).Scan(&effective); err != nil {
		t.Fatal(err)
	}
	if !effective {
		t.Fatal("exact fresh present observation did not establish effect")
	}
}

func TestProfileDeclarativeStatusRequiresExactTokenAndDeviceOwnership(t *testing.T) {
	t.Parallel()
	testProfileOwnership(t, false)
}

func TestProfileAssetMatchedTakeoverAndWithdrawal(t *testing.T) {
	t.Parallel()
	testProfileOwnership(t, true)
}

func testProfileOwnership(t *testing.T, asset bool) {
	t.Helper()
	harness := systemExtensionsCanonicalHarness(t)
	ctx := context.Background()
	session := seedProfileOwner(ctx, t, harness)
	enrolment := seedProfileDeliveryTarget(ctx, t, harness)
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE mdm_devices SET os_version='15.0' WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, enrolment); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolments SET supervised=true,ddm_client_capabilities=$2 WHERE id=$1`, enrolment, []byte(`{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":["com.apple.configuration.legacy"]}}}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolment_declarative_state(enrolment_id,enabled_by) VALUES($1,'test')`, enrolment); err != nil {
		t.Fatal(err)
	}
	store := NewPostgresStore(harness.ApplicationPool(), audit.NewPostgresAppender(), RoutingConfig{DeclarativeEnabled: true, ProfileHostReady: true, ProfileOrigin: "https://mdm-assets.brewmdm.uk"})
	service, err := NewService(store, fixtureValidator(t))
	if err != nil {
		t.Fatal(err)
	}
	if asset {
		if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE mdm_devices SET os_version='27.0'; UPDATE mdm_enrolments SET ddm_client_capabilities='{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":["com.apple.configuration.legacy"],"assets":["com.apple.asset.data"]}}}'::jsonb`); err != nil {
			t.Fatal(err)
		}
	}
	seedProfileCapabilityReport(ctx, t, harness, enrolment)
	delivery, err := service.Upload(ctx, session, enrolment.String(), []byte(validProfileXML()), "declarative-effect-observation")
	if err != nil {
		t.Fatal(err)
	}
	queue := mdmcommand.NewPostgresQueue(harness.ApplicationPool(), store.ObserveCommandResult)
	if _, err := queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "Idle"}); err != nil {
		t.Fatal(err)
	}
	if _, err := queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "Acknowledged", CommandUUID: delivery.CommandUUID, Raw: []byte(`<plist version="1.0"><dict/></plist>`)}); err != nil {
		t.Fatal(err)
	}
	var effective bool
	check := func(want bool) {
		t.Helper()
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT effective_profile_id IS NOT NULL FROM mdm_profile_assignments WHERE id=$1`, delivery.AssignmentID).Scan(&effective); err != nil {
			t.Fatal(err)
		}
		if effective != want {
			t.Fatalf("effective=%v want %v", effective, want)
		}
	}
	check(false)
	var identifier, token, channel string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT declaration.identifier,revision.server_token,enrolment.device_channel_id FROM mdm_declarations declaration JOIN mdm_declaration_revisions revision ON revision.id=declaration.current_revision_id JOIN mdm_enrolments enrolment ON enrolment.id=$2 WHERE declaration.id=$1`, delivery.DeclarationID, enrolment).Scan(&identifier, &token, &channel); err != nil {
		t.Fatal(err)
	}
	engine := declarative.NewPostgresEngine(harness.ApplicationPool(), false).WithProfileStatusObserver(store.ObserveDeclarationStatus)
	var activationID uuid.UUID
	var activationIdentifier, activationToken string
	var activationPayload []byte
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT declaration.id,declaration.identifier,revision.server_token,revision.payload FROM mdm_declarations declaration JOIN mdm_declaration_revisions revision ON revision.id=declaration.current_revision_id JOIN mdm_declaration_assignments assignment ON assignment.declaration_id=declaration.id WHERE declaration.origin='profile_route' AND declaration.declaration_type='com.apple.activation.simple' AND assignment.enrolment_id=$1`, enrolment).Scan(&activationID, &activationIdentifier, &activationToken, &activationPayload); err != nil {
		t.Fatalf("profile route must assign its activation in the configuration transaction: %v", err)
	}
	if activationIdentifier != identifier+".activation" {
		t.Fatalf("activation identifier=%q, want assignment-derived %q", activationIdentifier, identifier+".activation")
	}
	var activation map[string]json.RawMessage
	if err := json.Unmarshal(activationPayload, &activation); err != nil || len(activation) != 1 || string(activation["StandardConfigurations"]) != `["`+identifier+`"]` {
		t.Fatalf("activation must reference exactly the configuration without Predicate: %s, %v", activationPayload, err)
	}
	manifestResponse, err := engine.Serve(ctx, declarative.Request{EnrolmentID: enrolment, Channel: mdmboundary.EnrolmentChannel{NormalisedID: channel, DeviceChannelID: channel, Type: "device"}, Endpoint: "declaration-items"})
	var manifest declarative.Manifest
	if err != nil || json.Unmarshal(manifestResponse.Body, &manifest) != nil || len(manifest.Declarations.Activations) != 1 || len(manifest.Declarations.Configurations) != 1 {
		t.Fatalf("profile manifest must contain the complete activation/configuration chain: %s, %v", manifestResponse.Body, err)
	}
	for _, operation := range []struct {
		name string
		run  func() error
	}{
		{"create", func() error {
			_, err := engine.Save(ctx, declarative.SaveRequest{DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: activationIdentifier, Payload: activationPayload, EnrolmentIDs: []uuid.UUID{enrolment}})
			return err
		}},
		{"revise", func() error {
			_, err := engine.Save(ctx, declarative.SaveRequest{DeclarationID: activationID, DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: activationIdentifier, Payload: activationPayload, EnrolmentIDs: []uuid.UUID{enrolment}})
			return err
		}},
		{"assign", func() error { return engine.Assign(ctx, activationID, enrolment) }},
		{"unassign", func() error { return engine.Unassign(ctx, activationID, enrolment) }},
		{"alternate activation", func() error {
			_, err := engine.Save(ctx, declarative.SaveRequest{DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: "com.example.alternate-activation", Payload: activationPayload, EnrolmentIDs: []uuid.UUID{enrolment}})
			return err
		}},
	} {
		if err := operation.run(); !errors.Is(err, declarative.ErrProfileRouteDeclarationReserved) {
			t.Fatalf("generic activation %s=%v, want profile-route reservation", operation.name, err)
		}
	}
	// This trigger turns deletion order into an observable contract: removing
	// the configuration while its route activation is assigned aborts the tx.
	if _, err := harness.MigrationPool().Exec(ctx, `CREATE FUNCTION enforce_profile_withdrawal_order() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
IF EXISTS (SELECT 1 FROM mdm_declarations configuration JOIN mdm_declarations activation ON activation.identifier=configuration.identifier||'.activation' JOIN mdm_declaration_assignments assigned ON assigned.declaration_id=activation.id AND assigned.enrolment_id=OLD.enrolment_id WHERE configuration.id=OLD.declaration_id AND configuration.declaration_type='com.apple.configuration.legacy') THEN RAISE EXCEPTION 'configuration removed before activation'; END IF;
RETURN OLD; END $$;
CREATE TRIGGER profile_withdrawal_order BEFORE DELETE ON mdm_declaration_assignments FOR EACH ROW EXECUTE FUNCTION enforce_profile_withdrawal_order()`); err != nil {
		t.Fatal(err)
	}
	var assets []map[string]any
	if asset {
		if len(manifest.Declarations.Assets) != 1 {
			t.Fatalf("missing profile data asset: %s", manifestResponse.Body)
		}
		file := manifest.Declarations.Assets[0]
		assets = []map[string]any{{"identifier": file.Identifier, "server-token": file.ServerToken, "active": true, "valid": "valid"}}
	}
	for _, reported := range []string{"wrong-token", token} {
		body, err := json.Marshal(map[string]any{"StatusItems": map[string]any{"management.declarations": map[string]any{"configurations": []any{map[string]any{
			"identifier": identifier, "server-token": reported, "active": false, "valid": "invalid",
			"reasons": []any{map[string]any{"code": "Error.ConfigurationIsInvalid", "description": "private detail"}},
		}}}}, "Errors": []any{}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := engine.Serve(ctx, declarative.Request{EnrolmentID: enrolment, Channel: mdmboundary.EnrolmentChannel{NormalisedID: channel, DeviceChannelID: channel, Type: "device"}, Endpoint: "status", Data: body, SignerCertificateDER: profileStatusSignerDER}); err != nil {
			t.Fatal(err)
		}
		rows, err := service.ListForEnrolment(ctx, session, enrolment.String())
		if err != nil || len(rows) != 1 {
			t.Fatalf("read delivery: %v", err)
		}
		row := rows[0]
		if reported != token {
			if row.TransitionState != "declarative_apply_pending" {
				t.Fatal("stale refusal changed current delivery")
			}
		} else if row.TransitionState != "failed" || row.State != "failed" || row.Status != "Error.ConfigurationIsInvalid" {
			t.Fatalf("declaration refusal: transition=%s state=%s status=%s", row.TransitionState, row.State, row.Status)
		}
	}
	reportedActivationToken := activationToken
	status := func(token string) {
		t.Helper()
		declarations := map[string]any{"activations": []any{map[string]any{"identifier": activationIdentifier, "server-token": reportedActivationToken, "active": true, "valid": "valid"}}, "configurations": []any{map[string]any{"identifier": identifier, "server-token": token, "active": true, "valid": "valid"}}}
		if asset {
			declarations["assets"] = assets
			declarations["management"] = []any{}
		}
		body, err := json.Marshal(map[string]any{"StatusItems": map[string]any{"management.declarations": declarations}, "Errors": []any{}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := engine.Serve(ctx, declarative.Request{EnrolmentID: enrolment, Channel: mdmboundary.EnrolmentChannel{NormalisedID: channel, DeviceChannelID: channel, Type: "device"}, Endpoint: "status", Data: body, SignerCertificateDER: profileStatusSignerDER}); err != nil {
			t.Fatal(err)
		}
	}
	status("wrong-token")
	check(false)
	reportedActivationToken = "wrong-activation-token"
	status(token)
	none, err := queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "Idle"})
	if err != nil || none.Command != nil {
		t.Fatalf("configuration without current activation must not issue an effect witness: %#v, %v", none, err)
	}
	reportedActivationToken = activationToken
	if asset {
		assets[0]["server-token"] = "stale-asset-token"
		status(token)
		none, err := queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "Idle"})
		if err != nil || none.Command != nil {
			t.Fatalf("stale asset triggered effect observation: %#v %v", none, err)
		}
		assets[0]["server-token"] = manifest.Declarations.Assets[0].ServerToken
	}
	status(token)
	check(false)
	next, err := queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "Idle"})
	if err != nil {
		t.Fatal(err)
	}
	if next.Command == nil || next.Command.RequestType != "ProfileList" {
		t.Fatalf("exact active/valid status did not request DDM ownership evidence: %#v", next)
	}
	reportedActivationToken = "stale"
	status(token)
	raw, err := plist.Marshal(map[string]any{"ProfileList": []any{map[string]any{"PayloadIdentifier": delivery.ProfileIdentifier, "PayloadUUID": delivery.ProfileUUID, "Source": declarativeProfileSource}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "Acknowledged", CommandUUID: next.Command.UUID, Raw: append([]byte(nil), raw...)}); err != nil {
		t.Fatal(err)
	}
	check(false)
	reportedActivationToken = activationToken
	status(token)
	if err := store.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	next, err = queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "Idle"})
	if err != nil || next.Command == nil {
		t.Fatalf("renewed valid status observation=%#v err=%v", next, err)
	}
	if _, err := queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "Acknowledged", CommandUUID: next.Command.UUID, Raw: append([]byte(nil), raw...)}); err != nil {
		t.Fatal(err)
	}
	check(true)
	// A wipe and re-enrolment rotates the device channel's authentication
	// generation while the enrolment UUID and its stored declaration status fact
	// survive. The exact-token fact reported before the wipe must stop attesting
	// to the route chain until the device reports again in the new generation.
	chainCurrent := func() bool {
		t.Helper()
		var actionID uuid.UUID
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT id FROM mdm_profile_route_actions WHERE assignment_id=$1 AND action='declarative_observation'`, delivery.AssignmentID).Scan(&actionID); err != nil {
			t.Fatal(err)
		}
		tx, err := harness.ApplicationPool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		current, err := profileDeclarationChainCurrentTx(ctx, tx, uuid.MustParse(delivery.AssignmentID), actionID)
		if err != nil {
			t.Fatal(err)
		}
		return current
	}
	if !chainCurrent() {
		t.Fatal("exact status fact reported in the current generation must attest to the chain")
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=$1`, channel); err != nil {
		t.Fatal(err)
	}
	if chainCurrent() {
		t.Fatal("exact status fact reported before a wipe and re-enrolment still attests to the chain")
	}
	status(token)
	if !chainCurrent() {
		t.Fatal("exact status fact reported in the new generation must attest to the chain")
	}
	removal, err := service.Remove(ctx, session, enrolment.String(), delivery.ProfileIdentifier, "declarative-remove-witness")
	if err != nil {
		t.Fatal(err)
	}
	pre, err := queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "Idle"})
	if err != nil {
		t.Fatal(err)
	}
	if pre.Command == nil || pre.Command.RequestType != "ProfileList" || pre.Command.UUID != removal.CommandUUID {
		t.Fatalf("removal must begin with DDM-source observation: %#v", pre)
	}
	sync, err := queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "Acknowledged", CommandUUID: pre.Command.UUID, Raw: append([]byte(nil), raw...)})
	if err != nil {
		t.Fatalf("pre-withdrawal observation: %v", err)
	}
	if sync.Command == nil || sync.Command.RequestType != "DeclarativeManagement" {
		t.Fatalf("withdrawal sync=%#v", sync)
	}
	withdrawn, err := engine.Serve(ctx, declarative.Request{EnrolmentID: enrolment, Channel: mdmboundary.EnrolmentChannel{NormalisedID: channel, DeviceChannelID: channel, Type: "device"}, Endpoint: "declaration-items"})
	if err != nil {
		t.Fatal(err)
	}
	if json.Unmarshal(withdrawn.Body, &manifest) != nil || len(manifest.Declarations.Activations) != 0 || len(manifest.Declarations.Configurations) != 0 || len(manifest.Declarations.Assets) != 0 {
		t.Fatalf("withdrawal witness manifest must omit both declarations: %s", withdrawn.Body)
	}
	probe, err := queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "Acknowledged", CommandUUID: sync.Command.UUID, Raw: []byte(`<plist version="1.0"><dict/></plist>`)})
	if err != nil {
		t.Fatalf("withdrawal sync ACK: %v", err)
	}
	if probe.Command == nil || probe.Command.RequestType != "ProfileList" || probe.Command.UUID == pre.Command.UUID {
		t.Fatalf("fresh post-manifest probe=%#v", probe)
	}
	if _, err := queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "Acknowledged", CommandUUID: probe.Command.UUID, Raw: append([]byte(nil), raw...)}); err != nil {
		t.Fatal(err)
	}
	if err := store.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	retry, err := queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "Idle"})
	if err != nil {
		t.Fatal(err)
	}
	if retry.Command == nil || retry.Command.RequestType != "ProfileList" || retry.Command.UUID == probe.Command.UUID {
		t.Fatal("still-DDM ownership did not get a new exact probe UUID")
	}
	probe = retry
	absent, err := plist.Marshal(map[string]any{"ProfileList": []any{}})
	if err != nil {
		t.Fatal(err)
	}
	last, err := queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "Acknowledged", CommandUUID: probe.Command.UUID, Raw: absent})
	if err != nil {
		t.Fatalf("post-manifest absence: %v", err)
	}
	if last.Command != nil {
		t.Fatalf("device absence must not produce native install/removal: %#v", last)
	}
	var state string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT transition_state FROM mdm_profile_assignments WHERE id=$1`, delivery.AssignmentID).Scan(&state); err != nil {
		t.Fatal(err)
	}
	if state != "absent" {
		t.Fatalf("post-manifest absence state=%s", state)
	}
	store.routing.DeclarativeEnabled = false
	reinstalled, err := service.Upload(ctx, session, enrolment.String(), []byte(validProfileXML()), "reinstall-after-verified-removal")
	if err != nil {
		t.Fatal(err)
	}
	install, err := queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "Idle"})
	if err != nil {
		t.Fatal(err)
	}
	if install.Command == nil || install.Command.RequestType != "InstallProfile" {
		t.Fatalf("verified removal must not restart withdrawal: %#v", install)
	}
	observation, err := queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "Acknowledged", CommandUUID: reinstalled.CommandUUID, Raw: []byte(`<plist version="1.0"><dict/></plist>`)})
	if err != nil || observation.Command == nil {
		t.Fatalf("reinstall observation=%#v err=%v", observation, err)
	}
	imperative, _ := plist.Marshal(map[string]any{"ProfileList": []any{map[string]any{"PayloadIdentifier": delivery.ProfileIdentifier, "PayloadUUID": delivery.ProfileUUID}}})
	if _, err := queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "Acknowledged", CommandUUID: observation.Command.UUID, Raw: append([]byte(nil), imperative...)}); err != nil {
		t.Fatal(err)
	}
	store.routing.DeclarativeEnabled = true
	// Full status omission above withdrew the capability witness; the device
	// must advertise again before its stored document can admit a DDM return.
	seedProfileCapabilityReport(ctx, t, harness, enrolment)
	returned, err := service.Upload(ctx, session, enrolment.String(), []byte(validProfileXML()), "readmit-after-verified-removal")
	if err != nil {
		t.Fatalf("DDM return after complete withdrawal: %v", err)
	}
	if returned.DeclarationID != delivery.DeclarationID {
		t.Fatal("DDM return did not retain declaration identity")
	}
	// This Mac also took the profile as a command, so a removal that starts from
	// the declaration ends with RemoveProfile once the declaration has gone.
	removal, err = service.Remove(ctx, session, enrolment.String(), delivery.ProfileIdentifier, "remove-after-both-routes")
	if err != nil {
		t.Fatal(err)
	}
	pre, err = queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "Idle"})
	if err != nil || pre.Command == nil || pre.Command.RequestType != "ProfileList" || pre.Command.UUID != removal.CommandUUID {
		t.Fatalf("second removal observation=%#v err=%v", pre, err)
	}
	sync, err = queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "Acknowledged", CommandUUID: pre.Command.UUID, Raw: append([]byte(nil), raw...)})
	if err != nil || sync.Command == nil || sync.Command.RequestType != "DeclarativeManagement" {
		t.Fatalf("second withdrawal sync=%#v err=%v", sync, err)
	}
	if _, err := engine.Serve(ctx, declarative.Request{EnrolmentID: enrolment, Channel: mdmboundary.EnrolmentChannel{NormalisedID: channel, DeviceChannelID: channel, Type: "device"}, Endpoint: "declaration-items"}); err != nil {
		t.Fatal(err)
	}
	probe, err = queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "Acknowledged", CommandUUID: sync.Command.UUID, Raw: []byte(`<plist version="1.0"><dict/></plist>`)})
	if err != nil || probe.Command == nil || probe.Command.RequestType != "ProfileList" {
		t.Fatalf("second withdrawal probe=%#v err=%v", probe, err)
	}
	last, err = queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "Acknowledged", CommandUUID: probe.Command.UUID, Raw: imperative})
	if err != nil || last.Command == nil || last.Command.RequestType != "RemoveProfile" {
		t.Fatalf("removal after the declaration=%#v err=%v", last, err)
	}
	var requested, exact int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*),count(*) FILTER (WHERE actor_user_id=$2 AND data->>'commandUuid'=$3) FROM audit_events WHERE event_type='mdm.profile-removal.requested' AND subject_id=$1`, enrolment, session.UserID, last.Command.UUID).Scan(&requested, &exact); err != nil {
		t.Fatal(err)
	}
	if requested != 1 || exact != 1 {
		t.Fatalf("removal-requested entries=%d, for the command sent=%d, want one of each", requested, exact)
	}
}

func TestProfileRemovalCreatesAbsentGenerationAndRetiresUnservedInstall(t *testing.T) {
	t.Parallel()
	harness := startProfileSchema(t)
	ctx := context.Background()
	session := seedProfileOwner(ctx, t, harness)
	enrolment := seedProfileDeliveryTarget(ctx, t, harness)
	store := NewPostgresStore(harness.ApplicationPool(), audit.NewPostgresAppender())
	service, err := NewService(store, fixtureValidator(t))
	if err != nil {
		t.Fatal(err)
	}
	delivery, err := service.Upload(ctx, session, enrolment.String(), []byte(validProfileXML()), "remove-generation-install")
	if err != nil {
		t.Fatal(err)
	}
	removal, err := service.Remove(ctx, session, enrolment.String(), delivery.ProfileIdentifier, "remove-generation-request")
	if err != nil {
		t.Fatal(err)
	}
	var present bool
	var generation int64
	var state string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT desired_present,generation FROM mdm_profile_assignments WHERE id=$1`, delivery.AssignmentID).Scan(&present, &generation); err != nil {
		t.Fatal(err)
	}
	if present || generation != 2 {
		t.Fatalf("removal did not persist absent generation: present=%v generation=%d", present, generation)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT queue.state FROM mdm_enrolment_queue queue JOIN mdm_commands command ON command.id=queue.command_id WHERE command.command_uuid=$1`, delivery.CommandUUID).Scan(&state); err != nil {
		t.Fatal(err)
	}
	if state != "parked" {
		t.Fatalf("unserved install state=%s", state)
	}
	queue := mdmcommand.NewPostgresQueue(harness.ApplicationPool(), store.ObserveCommandResult)
	next, err := queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "Idle"})
	if err != nil {
		t.Fatal(err)
	}
	if next.Command == nil || next.Command.UUID != removal.CommandUUID || next.Command.RequestType != "RemoveProfile" {
		t.Fatalf("next=%#v removal=%#v", next, removal)
	}
	probe, err := queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "Acknowledged", CommandUUID: next.Command.UUID, Raw: []byte(`<plist version="1.0"><dict/></plist>`)})
	if err != nil {
		t.Fatal(err)
	}
	if probe.Command == nil || probe.Command.RequestType != "ProfileList" {
		t.Fatalf("remove ACK lacks fresh observation: %#v", probe)
	}
	raw, err := plist.Marshal(map[string]any{"ProfileList": []any{}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "Acknowledged", CommandUUID: probe.Command.UUID, Raw: raw}); err != nil {
		t.Fatal(err)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT transition_state FROM mdm_profile_assignments WHERE id=$1`, delivery.AssignmentID).Scan(&state); err != nil {
		t.Fatal(err)
	}
	if state != "absent" {
		t.Fatalf("observed removal state=%s", state)
	}
}

func TestProfilePollingRefusesStaleNotNowGeneration(t *testing.T) {
	t.Parallel()
	harness := startProfileSchema(t)
	ctx := context.Background()
	session := seedProfileOwner(ctx, t, harness)
	enrolment := seedProfileDeliveryTarget(ctx, t, harness)
	store := NewPostgresStore(harness.ApplicationPool(), audit.NewPostgresAppender())
	service, err := NewService(store, fixtureValidator(t))
	if err != nil {
		t.Fatal(err)
	}
	delivery, err := service.Upload(ctx, session, enrolment.String(), []byte(validProfileXML()), "stale-notnow-profile")
	if err != nil {
		t.Fatal(err)
	}
	queue := mdmcommand.NewPostgresQueue(harness.ApplicationPool(), store.ObserveCommandResult).WithProfilePollGuard(store.GuardQueuedCommands)
	if _, err := queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "Idle"}); err != nil {
		t.Fatal(err)
	}
	if _, err := queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "NotNow", CommandUUID: delivery.CommandUUID, Raw: []byte(`<plist version="1.0"><dict/></plist>`)}); err != nil {
		t.Fatal(err)
	}
	// Simulate a newer committed generation after the command requeued. The
	// dequeue guard must independently refuse it even if retirement was missed.
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE mdm_profile_assignments SET generation=generation+1 WHERE id=$1`, delivery.AssignmentID); err != nil {
		t.Fatal(err)
	}
	next, err := queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "Idle"})
	if err != nil {
		t.Fatal(err)
	}
	if next.Command != nil {
		t.Fatalf("stale NotNow command escaped at native poll: %s", next.Command.UUID)
	}
	var state string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT queue.state FROM mdm_enrolment_queue queue JOIN mdm_commands command ON command.id=queue.command_id WHERE command.command_uuid=$1`, delivery.CommandUUID).Scan(&state); err != nil {
		t.Fatal(err)
	}
	if state != "parked" {
		t.Fatalf("stale NotNow state=%s", state)
	}
}

func TestProfileServedInstallRemovalWaitsForFreshObservation(t *testing.T) {
	t.Parallel()
	harness := startProfileSchema(t)
	ctx := context.Background()
	session := seedProfileOwner(ctx, t, harness)
	enrolment := seedProfileDeliveryTarget(ctx, t, harness)
	store := NewPostgresStore(harness.ApplicationPool(), audit.NewPostgresAppender())
	service, err := NewService(store, fixtureValidator(t))
	if err != nil {
		t.Fatal(err)
	}
	delivery, err := service.Upload(ctx, session, enrolment.String(), []byte(validProfileXML()), "served-install-profile")
	if err != nil {
		t.Fatal(err)
	}
	queue := mdmcommand.NewPostgresQueue(harness.ApplicationPool(), store.ObserveCommandResult).WithProfilePollGuard(store.GuardQueuedCommands)
	if _, err := queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "Idle"}); err != nil {
		t.Fatal(err)
	}
	removal, err := service.Remove(ctx, session, enrolment.String(), delivery.ProfileIdentifier, "served-install-removal")
	if err != nil {
		t.Fatal(err)
	}
	if removal.CommandUUID != "" {
		t.Fatal("already-served install did not block conflicting removal")
	}
	probe, err := queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "Acknowledged", CommandUUID: delivery.CommandUUID, Raw: []byte(`<plist version="1.0"><dict/></plist>`)})
	if err != nil {
		t.Fatal(err)
	}
	if probe.Command == nil || probe.Command.RequestType != "ProfileList" {
		t.Fatalf("terminal predecessor must request fresh observation: %#v", probe)
	}
	raw, err := plist.Marshal(map[string]any{"ProfileList": []any{map[string]any{"PayloadIdentifier": delivery.ProfileIdentifier, "PayloadUUID": delivery.ProfileUUID}}})
	if err != nil {
		t.Fatal(err)
	}
	next, err := queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "Acknowledged", CommandUUID: probe.Command.UUID, Raw: raw})
	if err != nil {
		t.Fatal(err)
	}
	if next.Command == nil || next.Command.RequestType != "RemoveProfile" {
		t.Fatalf("observed predecessor did not release removal: %#v", next)
	}
	var requested int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type='mdm.profile-removal.requested' AND subject_id=$1 AND actor_user_id=$2 AND data->>'commandUuid'=$3`, enrolment, session.UserID, next.Command.UUID).Scan(&requested); err != nil {
		t.Fatal(err)
	}
	if requested != 1 {
		t.Fatalf("removal-requested entries for the released removal=%d, want 1", requested)
	}
}

func TestProfileReconcileAutonomouslyHandlesCapabilityLossAndReturn(t *testing.T) {
	t.Parallel()
	for _, rotate := range []bool{false, true} {
		t.Run(map[bool]string{false: "capability change", true: "wipe and re-enrolment"}[rotate], func(t *testing.T) {
			harness := startProfileSchema(t)
			ctx := context.Background()
			session := seedProfileOwner(ctx, t, harness)
			enrolment := seedProfileDeliveryTarget(ctx, t, harness)
			if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE mdm_devices SET os_version='15.0' WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, enrolment); err != nil {
				t.Fatal(err)
			}
			capabilities := []byte(`{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":["com.apple.configuration.legacy"]}}}`)
			if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolments SET supervised=true,ddm_client_capabilities=$2 WHERE id=$1`, enrolment, capabilities); err != nil {
				t.Fatal(err)
			}
			if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolment_declarative_state(enrolment_id,enabled_by) VALUES($1,'test')`, enrolment); err != nil {
				t.Fatal(err)
			}
			store := NewPostgresStore(harness.ApplicationPool(), audit.NewPostgresAppender(), RoutingConfig{DeclarativeEnabled: true, ProfileHostReady: true, ProfileOrigin: "https://mdm-assets.brewmdm.uk"})
			service, err := NewService(store, fixtureValidator(t))
			if err != nil {
				t.Fatal(err)
			}
			seedProfileCapabilityReport(ctx, t, harness, enrolment)
			delivery, err := service.Upload(ctx, session, enrolment.String(), []byte(validProfileXML()), "autonomous-route-profile")
			if err != nil {
				t.Fatal(err)
			}
			if rotate {
				if _, err := harness.MigrationPool().Exec(ctx, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, enrolment); err != nil {
					t.Fatal(err)
				}
			} else if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolments SET ddm_client_capabilities='{}'::jsonb WHERE id=$1`, enrolment); err != nil {
				t.Fatal(err)
			}
			queue := mdmcommand.NewPostgresQueue(harness.ApplicationPool(), store.ObserveCommandResult).WithProfilePollGuard(store.GuardQueuedCommands)
			if reply, err := queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "Idle"}); err != nil || reply.Command != nil {
				t.Fatalf("capability loss before worker served obsolete route: %#v err=%v", reply, err)
			}
			if err := store.Reconcile(ctx); err != nil {
				t.Fatal(err)
			}
			var generation int64
			var route, state string
			read := func() {
				t.Helper()
				if err := harness.ApplicationPool().QueryRow(ctx, `SELECT generation,desired_route,transition_state FROM mdm_profile_assignments WHERE id=$1`, delivery.AssignmentID).Scan(&generation, &route, &state); err != nil {
					t.Fatal(err)
				}
			}
			read()
			if generation != 2 || route != "imperative" || state != "declarative_withdrawal_observation_pending" {
				t.Fatalf("capability loss generation=%d route=%s state=%s", generation, route, state)
			}
			if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolments SET ddm_client_capabilities=$2 WHERE id=$1`, enrolment, capabilities); err != nil {
				t.Fatal(err)
			}
			seedProfileCapabilityReport(ctx, t, harness, enrolment)
			if err := store.Reconcile(ctx); err != nil {
				t.Fatal(err)
			}
			read()
			if generation != 3 || route != "declarative" || state != "declarative_apply_pending" {
				t.Fatalf("capability return generation=%d route=%s state=%s", generation, route, state)
			}
			var stale int
			if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_profile_command_ownership ownership JOIN mdm_enrolment_queue queue ON queue.id=ownership.queue_id WHERE ownership.assignment_id=$1 AND ownership.generation<3 AND queue.state='queued'`, delivery.AssignmentID).Scan(&stale); err != nil {
				t.Fatal(err)
			}
			if stale != 0 {
				t.Fatalf("stale queued route commands=%d", stale)
			}
		})
	}
}

func TestPPPCEditorRevisionFailureRollsBackAllIntentEffects(t *testing.T) {
	t.Parallel()
	harness := startProfileSchema(t)
	ctx := context.Background()
	session := seedProfileOwner(ctx, t, harness)
	enrolment := seedProfileDeliveryTarget(ctx, t, harness)
	if _, err := harness.MigrationPool().Exec(ctx, `CREATE FUNCTION reject_editor_revision() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'injected editor revision refusal'; END $$; CREATE TRIGGER reject_editor_revision BEFORE INSERT ON mdm_profile_document_revisions FOR EACH ROW EXECUTE FUNCTION reject_editor_revision()`); err != nil {
		t.Fatal(err)
	}
	service, err := NewService(NewPostgresStore(harness.ApplicationPool(), audit.NewPostgresAppender()), fixtureValidator(t))
	if err != nil {
		t.Fatal(err)
	}
	_, err = service.SavePPPCEditor(ctx, session, PPPCEditorSaveRequest{EnrolmentID: enrolment.String(), DisplayName: "Privacy", ProfileIdentifier: "com.example.atomic-pppc", Payload: []byte(`{"Services":{"AddressBook":[{"Identifier":"com.example.app","IdentifierType":"bundleID","CodeRequirement":"identifier com.example.app","Authorization":"Allow"}]}}`)}, "atomic-editor-revision")
	if err == nil {
		t.Fatal("injected document failure was not returned")
	}
	var effects int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_profiles)+(SELECT count(*) FROM mdm_profile_assignments)+(SELECT count(*) FROM mdm_commands)+(SELECT count(*) FROM mdm_profile_intent_receipts)+(SELECT count(*) FROM mdm_profile_route_audit)`).Scan(&effects); err != nil {
		t.Fatal(err)
	}
	if effects != 0 {
		t.Fatalf("editor revision failure committed %d intent effects", effects)
	}
}

func TestPPPCEditorReplayReturnsOriginalRevisionAfterLaterSave(t *testing.T) {
	t.Parallel()
	harness := startProfileSchema(t)
	ctx := context.Background()
	session := seedProfileOwner(ctx, t, harness)
	enrolment := seedProfileDeliveryTarget(ctx, t, harness)
	service, err := NewService(NewPostgresStore(harness.ApplicationPool(), audit.NewPostgresAppender()), fixtureValidator(t))
	if err != nil {
		t.Fatal(err)
	}
	request := PPPCEditorSaveRequest{EnrolmentID: enrolment.String(), DisplayName: "Privacy", ProfileIdentifier: "com.example.replay-pppc", Payload: []byte(`{"Services":{"AddressBook":[{"Identifier":"com.example.app","IdentifierType":"bundleID","CodeRequirement":"identifier com.example.app","Authorization":"Allow"}]}}`)}
	first, err := service.SavePPPCEditor(ctx, session, request, "editor-original-replay")
	if err != nil {
		t.Fatal(err)
	}
	replay, err := service.SavePPPCEditor(ctx, session, request, "editor-original-replay")
	if err != nil {
		t.Fatalf("create replay: %v", err)
	}
	if !reflect.DeepEqual(first, replay) {
		t.Fatal("create replay changed original response")
	}
	changedOperation := request
	changedOperation.DocumentID = first.Document.ID
	if _, err := service.SavePPPCEditor(ctx, session, changedOperation, "editor-original-replay"); !errors.Is(err, ErrConflict) {
		t.Fatalf("create key replayed as revision: %v", err)
	}
	revision := request
	revision.DocumentID = first.Document.ID
	revision.DisplayName = "Changed privacy"
	if _, err := service.SavePPPCEditor(ctx, session, revision, "editor-later-revision"); err != nil {
		t.Fatal(err)
	}
	replay, err = service.SavePPPCEditor(ctx, session, request, "editor-original-replay")
	if err != nil {
		t.Fatalf("historical replay: %v", err)
	}
	if !reflect.DeepEqual(first, replay) {
		t.Fatal("historical replay changed original document or assignment")
	}
	current, err := service.GetPPPCEditor(ctx, session, first.Document.ID)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(current)
	if err != nil {
		t.Fatal(err)
	}
	var projection struct {
		Revisions []struct {
			ID string `json:"id"`
		}
	}
	if err := json.Unmarshal(encoded, &projection); err != nil {
		t.Fatal(err)
	}
	if len(projection.Revisions) != 2 {
		t.Fatalf("immutable editor history length=%d", len(projection.Revisions))
	}
}

func TestProfileIdempotencyBindsActor(t *testing.T) {
	t.Parallel()
	harness := startProfileSchema(t)
	ctx := context.Background()
	firstOwner := seedProfileOwner(ctx, t, harness)
	otherOwner := seedProfileOwner(ctx, t, harness)
	enrolment := seedProfileDeliveryTarget(ctx, t, harness)
	service, err := NewService(NewPostgresStore(harness.ApplicationPool(), audit.NewPostgresAppender()), fixtureValidator(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Upload(ctx, firstOwner, enrolment.String(), []byte(validProfileXML()), "actor-bound-profile-key"); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Upload(ctx, otherOwner, enrolment.String(), []byte(validProfileXML()), "actor-bound-profile-key"); !errors.Is(err, ErrConflict) {
		t.Fatalf("different actor reused key: %v", err)
	}
}

func TestPPPCEditorCreateCannotAdoptRawAssignment(t *testing.T) {
	t.Parallel()
	harness := startProfileSchema(t)
	ctx := context.Background()
	session := seedProfileOwner(ctx, t, harness)
	enrolment := seedProfileDeliveryTarget(ctx, t, harness)
	service, err := NewService(NewPostgresStore(harness.ApplicationPool(), audit.NewPostgresAppender()), fixtureValidator(t))
	if err != nil {
		t.Fatal(err)
	}
	delivery, err := service.Upload(ctx, session, enrolment.String(), []byte(validProfileXML()), "raw-before-editor-create")
	if err != nil {
		t.Fatal(err)
	}
	request := PPPCEditorSaveRequest{EnrolmentID: enrolment.String(), DisplayName: "Privacy", ProfileIdentifier: delivery.ProfileIdentifier, Payload: []byte(`{"Services":{"AddressBook":[{"Identifier":"com.example.app","IdentifierType":"bundleID","CodeRequirement":"identifier com.example.app","Authorization":"Allow"}]}}`)}
	if _, err := service.SavePPPCEditor(ctx, session, request, "editor-cannot-adopt-raw"); !errors.Is(err, ErrConflict) {
		t.Fatalf("editor create adopted existing raw identity: %v", err)
	}
	var generation, documents int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT generation,(SELECT count(*) FROM mdm_profile_documents) FROM mdm_profile_assignments WHERE id=$1`, delivery.AssignmentID).Scan(&generation, &documents); err != nil {
		t.Fatal(err)
	}
	if generation != 1 || documents != 0 {
		t.Fatalf("collision left effects: generation=%d documents=%d", generation, documents)
	}
}

func TestProfileRemovalReplayReturnsOriginalResponse(t *testing.T) {
	t.Parallel()
	harness := startProfileSchema(t)
	ctx := context.Background()
	session := seedProfileOwner(ctx, t, harness)
	enrolment := seedProfileDeliveryTarget(ctx, t, harness)
	service, err := NewService(NewPostgresStore(harness.ApplicationPool(), audit.NewPostgresAppender()), fixtureValidator(t))
	if err != nil {
		t.Fatal(err)
	}
	delivery, err := service.Upload(ctx, session, enrolment.String(), []byte(validProfileXML()), "remove-replay-upload")
	if err != nil {
		t.Fatal(err)
	}
	first, err := service.Remove(ctx, session, enrolment.String(), delivery.ProfileIdentifier, "remove-exact-replay")
	if err != nil {
		t.Fatal(err)
	}
	replay, err := service.Remove(ctx, session, enrolment.String(), delivery.ProfileIdentifier, "remove-exact-replay")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(first, replay) {
		t.Fatalf("removal replay changed original response: first=%#v replay=%#v", first, replay)
	}
}

func TestProfileReconcileRetriesFailedInstallWithNewCommand(t *testing.T) {
	t.Parallel()
	harness := startProfileSchema(t)
	ctx := context.Background()
	session := seedProfileOwner(ctx, t, harness)
	enrolment := seedProfileDeliveryTarget(ctx, t, harness)
	store := NewPostgresStore(harness.ApplicationPool(), audit.NewPostgresAppender())
	service, err := NewService(store, fixtureValidator(t))
	if err != nil {
		t.Fatal(err)
	}
	delivery, err := service.Upload(ctx, session, enrolment.String(), []byte(validProfileXML()), "retry-failed-install")
	if err != nil {
		t.Fatal(err)
	}
	queue := mdmcommand.NewPostgresQueue(harness.ApplicationPool(), store.ObserveCommandResult).WithProfilePollGuard(store.GuardQueuedCommands)
	if _, err := queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "Idle"}); err != nil {
		t.Fatal(err)
	}
	if _, err := queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "Error", CommandUUID: delivery.CommandUUID, Raw: []byte(`<plist version="1.0"><dict/></plist>`)}); err != nil {
		t.Fatal(err)
	}
	if err := store.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	next, err := queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "Idle"})
	if err != nil {
		t.Fatal(err)
	}
	if next.Command == nil || next.Command.RequestType != "InstallProfile" || next.Command.UUID == delivery.CommandUUID {
		t.Fatalf("failed install did not retry with fresh challenge: %#v", next)
	}
}

func TestProfileReconcileStopsRetryingAfterRepeatedDeviceErrors(t *testing.T) {
	t.Parallel()
	harness := startProfileSchema(t)
	ctx := context.Background()
	session := seedProfileOwner(ctx, t, harness)
	enrolment := seedProfileDeliveryTarget(ctx, t, harness)
	store := NewPostgresStore(harness.ApplicationPool(), audit.NewPostgresAppender())
	service, err := NewService(store, fixtureValidator(t))
	if err != nil {
		t.Fatal(err)
	}
	delivery, err := service.Upload(ctx, session, enrolment.String(), []byte(validProfileXML()), "repeated-errors-upload")
	if err != nil {
		t.Fatal(err)
	}
	queue := mdmcommand.NewPostgresQueue(harness.ApplicationPool(), store.ObserveCommandResult).WithProfilePollGuard(store.GuardQueuedCommands)
	seen := map[string]bool{}
	for i := 0; i < 10; i++ {
		next, err := queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "Idle"})
		if err != nil {
			t.Fatal(err)
		}
		if next.Command == nil || next.Command.RequestType != "InstallProfile" || seen[next.Command.UUID] {
			t.Fatalf("attempt %d: expected a fresh install command: %#v", i+1, next)
		}
		seen[next.Command.UUID] = true
		if _, err := queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "Error", CommandUUID: next.Command.UUID, Raw: []byte(`<plist version="1.0"><dict/></plist>`)}); err != nil {
			t.Fatal(err)
		}
		if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE mdm_profile_route_actions SET retry_after=clock_timestamp()-interval '1 second' WHERE assignment_id=$1`, delivery.AssignmentID); err != nil {
			t.Fatal(err)
		}
		if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE mdm_profile_assignments SET retry_after=clock_timestamp()-interval '1 second' WHERE id=$1`, delivery.AssignmentID); err != nil {
			t.Fatal(err)
		}
		if err := store.Reconcile(ctx); err != nil {
			t.Fatal(err)
		}
	}
	next, err := queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "Idle"})
	if err != nil {
		t.Fatal(err)
	}
	if next.Command != nil {
		t.Fatalf("eleventh command after ten refusals: %#v", next.Command)
	}
	var state string
	var count int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT state FROM mdm_profile_route_actions WHERE assignment_id=$1 AND action='install'`, delivery.AssignmentID).Scan(&state); err != nil {
		t.Fatal(err)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE q.enrolment_id=$1 AND c.request_type='InstallProfile'`, enrolment).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if state != "parked" || count != 10 {
		t.Fatalf("state=%s install commands=%d, want parked and 10", state, count)
	}
	updated := strings.Replace(validProfileXML(), "Example profile", "Updated profile", 1)
	if updated == validProfileXML() {
		t.Fatal("fixture update did not change profile")
	}
	if _, err := service.Upload(ctx, session, enrolment.String(), []byte(updated), "repeated-errors-replacement"); err != nil {
		t.Fatal(err)
	}
	if err := store.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	next, err = queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "Idle"})
	if err != nil || next.Command == nil {
		t.Fatalf("new generation did not produce work: %#v, %v", next, err)
	}
}

func TestProfileReconcileExpiryDoesNotConsumeRefusal(t *testing.T) {
	t.Parallel()
	harness := startProfileSchema(t)
	ctx := context.Background()
	session := seedProfileOwner(ctx, t, harness)
	enrolment := seedProfileDeliveryTarget(ctx, t, harness)
	store := NewPostgresStore(harness.ApplicationPool(), audit.NewPostgresAppender())
	service, err := NewService(store, fixtureValidator(t))
	if err != nil {
		t.Fatal(err)
	}
	delivery, err := service.Upload(ctx, session, enrolment.String(), []byte(validProfileXML()), "expiry-does-not-count")
	if err != nil {
		t.Fatal(err)
	}
	queue := mdmcommand.NewPostgresQueue(harness.ApplicationPool(), store.ObserveCommandResult).WithProfilePollGuard(store.GuardQueuedCommands)
	for i := 0; i < 10; i++ {
		next, err := queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "Idle"})
		if err != nil || next.Command == nil || next.Command.RequestType != "InstallProfile" {
			t.Fatalf("attempt %d: expected install: %#v, %v", i+1, next, err)
		}
		if i < 9 {
			if _, err := queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "Error", CommandUUID: next.Command.UUID, Raw: []byte(`<plist version="1.0"><dict/></plist>`)}); err != nil {
				t.Fatal(err)
			}
		} else {
			if _, err := harness.MigrationPool().Exec(ctx, `UPDATE mdm_commands SET expires_at=clock_timestamp()-interval '1 second' WHERE command_uuid=$1`, next.Command.UUID); err != nil {
				t.Fatal(err)
			}
			alarms, err := queue.ParkExpired(ctx)
			if err != nil || len(alarms) != 1 || alarms[0].CommandUUID != next.Command.UUID {
				t.Fatalf("expiry sweep: %#v, %v", alarms, err)
			}
		}
		if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE mdm_profile_route_actions SET retry_after=clock_timestamp()-interval '1 second' WHERE assignment_id=$1`, delivery.AssignmentID); err != nil {
			t.Fatal(err)
		}
		if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE mdm_profile_assignments SET retry_after=clock_timestamp()-interval '1 second' WHERE id=$1`, delivery.AssignmentID); err != nil {
			t.Fatal(err)
		}
		if err := store.Reconcile(ctx); err != nil {
			t.Fatal(err)
		}
	}
	next, err := queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "Idle"})
	if err != nil || next.Command == nil || next.Command.RequestType != "InstallProfile" {
		t.Fatalf("expiry consumed a refusal: %#v, %v", next, err)
	}
}

func TestProfileWithdrawalRechecksInspectionAtBothWitnessBoundaries(t *testing.T) {
	t.Parallel()
	harness := startProfileSchema(t)
	ctx := context.Background()
	session := seedProfileOwner(ctx, t, harness)
	enrolment := seedProfileDeliveryTarget(ctx, t, harness)
	setOS := func(version string) {
		t.Helper()
		if _, err := harness.MigrationPool().Exec(ctx, `UPDATE mdm_devices SET os_version=$2 WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, enrolment, version); err != nil {
			t.Fatal(err)
		}
	}
	setRights := func(rights int) {
		t.Helper()
		if _, err := harness.MigrationPool().Exec(ctx, `UPDATE mdm_issued_access_rights SET rights_mask=$2 WHERE enrolment_id=$1`, enrolment, rights); err != nil {
			t.Fatal(err)
		}
	}
	setOS("15.0")
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolments SET supervised=true,ddm_client_capabilities=$2 WHERE id=$1`, enrolment, []byte(`{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":["com.apple.configuration.legacy"]}}}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolment_declarative_state(enrolment_id,enabled_by) VALUES($1,'test')`, enrolment); err != nil {
		t.Fatal(err)
	}
	store := NewPostgresStore(harness.ApplicationPool(), audit.NewPostgresAppender(), RoutingConfig{DeclarativeEnabled: true, ProfileHostReady: true, ProfileOrigin: "https://mdm-assets.brewmdm.uk"})
	service, err := NewService(store, fixtureValidator(t))
	if err != nil {
		t.Fatal(err)
	}
	seedProfileCapabilityReport(ctx, t, harness, enrolment)
	delivery, err := service.Upload(ctx, session, enrolment.String(), []byte(validProfileXML()), "two-boundary-profile-upload")
	if err != nil {
		t.Fatal(err)
	}
	queue := mdmcommand.NewPostgresQueue(harness.ApplicationPool(), store.ObserveCommandResult).WithProfilePollGuard(store.GuardQueuedCommands)
	poll := func(result mdmcommand.Result) mdmcommand.Reply {
		t.Helper()
		reply, err := queue.ReportAndNext(ctx, enrolment, result)
		if err != nil {
			t.Fatal(err)
		}
		return reply
	}
	reconcile := func() {
		t.Helper()
		if err := store.Reconcile(ctx); err != nil {
			t.Fatal(err)
		}
	}
	setRights(2)
	removal, err := service.Remove(ctx, session, enrolment.String(), delivery.ProfileIdentifier, "two-boundary-remove")
	if err != nil {
		t.Fatal(err)
	}
	if removal.CommandUUID != "" {
		t.Fatal("missing pre-observation inspection right still enqueued")
	}
	if reply := poll(mdmcommand.Result{Status: "Idle"}); reply.Command != nil {
		t.Fatal("missing inspection right served a command")
	}
	setRights(3)
	reconcile()
	pre := poll(mdmcommand.Result{Status: "Idle"})
	if pre.Command == nil || pre.Command.RequestType != "ProfileList" {
		t.Fatalf("pre=%#v", pre)
	}
	ddm, _ := plist.Marshal(map[string]any{"ProfileList": []any{map[string]any{"PayloadIdentifier": delivery.ProfileIdentifier, "PayloadUUID": delivery.ProfileUUID, "Source": declarativeProfileSource}}})
	setOS("14.0")
	if reply := poll(mdmcommand.Result{Status: "Acknowledged", CommandUUID: pre.Command.UUID, Raw: append([]byte(nil), ddm...)}); reply.Command != nil {
		t.Fatal("unsupported pre-observation target advanced withdrawal")
	}
	var assigned bool
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_declaration_assignments WHERE declaration_id=$1 AND enrolment_id=$2)`, delivery.DeclarationID, enrolment).Scan(&assigned); err != nil {
		t.Fatal(err)
	}
	if !assigned {
		t.Fatal("unsupported pre-observation target unassigned declaration")
	}
	setOS("15.0")
	reconcile()
	pre = poll(mdmcommand.Result{Status: "Idle"})
	if pre.Command == nil {
		t.Fatal("target return did not retry pre-observation")
	}
	sync := poll(mdmcommand.Result{Status: "Acknowledged", CommandUUID: pre.Command.UUID, Raw: append([]byte(nil), ddm...)})
	if sync.Command == nil || sync.Command.RequestType != "DeclarativeManagement" {
		t.Fatalf("sync=%#v", sync)
	}
	var channel string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, enrolment).Scan(&channel); err != nil {
		t.Fatal(err)
	}
	engine := declarative.NewPostgresEngine(harness.ApplicationPool(), false)
	if _, err := engine.Serve(ctx, declarative.Request{EnrolmentID: enrolment, Channel: mdmboundary.EnrolmentChannel{NormalisedID: channel, DeviceChannelID: channel, Type: "device"}, Endpoint: "declaration-items"}); err != nil {
		t.Fatal(err)
	}
	setRights(2)
	if reply := poll(mdmcommand.Result{Status: "Acknowledged", CommandUUID: sync.Command.UUID, Raw: []byte(`<plist version="1.0"><dict/></plist>`)}); reply.Command != nil {
		t.Fatal("missing second inspection right issued post-manifest probe")
	}
	setRights(3)
	reconcile()
	probe := poll(mdmcommand.Result{Status: "Idle"})
	if probe.Command == nil || probe.Command.RequestType != "ProfileList" {
		t.Fatalf("probe=%#v", probe)
	}
	setOS("14.0")
	absent, _ := plist.Marshal(map[string]any{"ProfileList": []any{}})
	if reply := poll(mdmcommand.Result{Status: "Acknowledged", CommandUUID: probe.Command.UUID, Raw: absent}); reply.Command != nil {
		t.Fatal("unsupported post-observation target advanced withdrawal")
	}
	var state string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT transition_state FROM mdm_profile_assignments WHERE id=$1`, delivery.AssignmentID).Scan(&state); err != nil {
		t.Fatal(err)
	}
	if state == "absent" || state == "effective" {
		t.Fatalf("unsupported post-witness target falsely completed: %s", state)
	}
}

func TestProfileConcurrentWithdrawalsDoNotLoseManifestWitnesses(t *testing.T) {
	t.Parallel()
	harness := startProfileSchema(t)
	ctx := context.Background()
	session := seedProfileOwner(ctx, t, harness)
	enrolment := seedProfileDeliveryTarget(ctx, t, harness)
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE mdm_devices SET os_version='15.0' WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, enrolment); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolments SET supervised=true,ddm_client_capabilities=$2 WHERE id=$1`, enrolment, []byte(`{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":["com.apple.configuration.legacy"]}}}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolment_declarative_state(enrolment_id,enabled_by) VALUES($1,'test')`, enrolment); err != nil {
		t.Fatal(err)
	}
	store := NewPostgresStore(harness.ApplicationPool(), audit.NewPostgresAppender(), RoutingConfig{DeclarativeEnabled: true, ProfileHostReady: true, ProfileOrigin: "https://mdm-assets.brewmdm.uk"})
	service, err := NewService(store, fixtureValidator(t))
	if err != nil {
		t.Fatal(err)
	}
	seedProfileCapabilityReport(ctx, t, harness, enrolment)
	first, err := service.Upload(ctx, session, enrolment.String(), []byte(validProfileXML()), "concurrent-withdraw-first")
	if err != nil {
		t.Fatal(err)
	}
	secondRaw := strings.ReplaceAll(strings.ReplaceAll(validProfileXML(), "com.example.profile", "com.example.second"), "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "cccccccc-cccc-4ccc-8ccc-cccccccccccc")
	second, err := service.Upload(ctx, session, enrolment.String(), []byte(secondRaw), "concurrent-withdraw-second")
	if err != nil {
		t.Fatal(err)
	}
	for _, delivery := range []Delivery{first, second} {
		if _, err := service.Remove(ctx, session, enrolment.String(), delivery.ProfileIdentifier, "remove-"+delivery.ProfileIdentifier); err != nil {
			t.Fatal(err)
		}
	}
	queue := mdmcommand.NewPostgresQueue(harness.ApplicationPool(), store.ObserveCommandResult).WithProfilePollGuard(store.GuardQueuedCommands)
	ddm, _ := plist.Marshal(map[string]any{"ProfileList": []any{map[string]any{"PayloadIdentifier": first.ProfileIdentifier, "PayloadUUID": first.ProfileUUID, "Source": declarativeProfileSource}, map[string]any{"PayloadIdentifier": second.ProfileIdentifier, "PayloadUUID": second.ProfileUUID, "Source": declarativeProfileSource}}})
	reply, err := queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "Idle"})
	if err != nil {
		t.Fatal(err)
	}
	if reply.Command == nil || reply.Command.RequestType != "ProfileList" {
		t.Fatal("missing concurrent pre-observation")
	}
	// Both withdrawals were waiting when this list was sent, so it answers both
	// and the device is not asked again (#4535).
	reply, err = queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "Acknowledged", CommandUUID: reply.Command.UUID, Raw: append([]byte(nil), ddm...)})
	if err != nil {
		t.Fatal(err)
	}
	var observed int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_profile_route_actions action JOIN mdm_profile_assignments assignment ON assignment.id=action.assignment_id WHERE assignment.enrolment_id=$1 AND action.action='withdrawal_observation' AND action.state='acknowledged' AND action.pre_observation_result_id IS NOT NULL`, enrolment).Scan(&observed); err != nil || observed != 2 {
		t.Fatalf("pre-observations with their own result=%d want 2: %v", observed, err)
	}
	var channel string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, enrolment).Scan(&channel); err != nil {
		t.Fatal(err)
	}
	engine := declarative.NewPostgresEngine(harness.ApplicationPool(), false)
	absent, _ := plist.Marshal(map[string]any{"ProfileList": []any{}})
	for step := 0; step < 12; step++ {
		if err := store.Reconcile(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := engine.Serve(ctx, declarative.Request{EnrolmentID: enrolment, Channel: mdmboundary.EnrolmentChannel{NormalisedID: channel, DeviceChannelID: channel, Type: "device"}, Endpoint: "declaration-items"}); err != nil {
			t.Fatal(err)
		}
		result := mdmcommand.Result{Status: "Idle"}
		if reply.Command != nil {
			result = mdmcommand.Result{Status: "Acknowledged", CommandUUID: reply.Command.UUID, Raw: append([]byte(nil), absent...)}
		}
		reply, err = queue.ReportAndNext(ctx, enrolment, result)
		if err != nil {
			t.Fatal(err)
		}
	}
	var complete int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_profile_assignments WHERE enrolment_id=$1 AND transition_state='absent'`, enrolment).Scan(&complete); err != nil {
		t.Fatal(err)
	}
	if complete != 2 {
		t.Fatalf("concurrent withdrawals completed=%d want 2", complete)
	}
}

func TestPPPCEditorConcurrentCreatesHaveOneAtomicWinner(t *testing.T) {
	t.Parallel()
	harness := startProfileSchema(t)
	ctx := context.Background()
	session := seedProfileOwner(ctx, t, harness)
	enrolment := seedProfileDeliveryTarget(ctx, t, harness)
	service, err := NewService(NewPostgresStore(harness.ApplicationPool(), audit.NewPostgresAppender()), fixtureValidator(t))
	if err != nil {
		t.Fatal(err)
	}
	request := PPPCEditorSaveRequest{EnrolmentID: enrolment.String(), DisplayName: "Privacy", ProfileIdentifier: "com.example.concurrent-editor", Payload: []byte(`{"Services":{"AddressBook":[{"Identifier":"com.example.app","IdentifierType":"bundleID","CodeRequirement":"identifier com.example.app","Authorization":"Allow"}]}}`)}
	start := make(chan struct{})
	results := make(chan error, 2)
	for _, key := range []string{"concurrent-editor-first", "concurrent-editor-second"} {
		go func(key string) {
			<-start
			_, err := service.SavePPPCEditor(ctx, session, request, key)
			results <- err
		}(key)
	}
	close(start)
	wins, conflicts := 0, 0
	for index := 0; index < 2; index++ {
		err := <-results
		if err == nil {
			wins++
		} else if errors.Is(err, ErrConflict) {
			conflicts++
		} else {
			t.Fatal(err)
		}
	}
	if wins != 1 || conflicts != 1 {
		t.Fatalf("wins=%d conflicts=%d", wins, conflicts)
	}
	var documents, revisions, profiles, receipts, commands int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_profile_documents),(SELECT count(*) FROM mdm_profile_document_revisions),(SELECT count(*) FROM mdm_profiles),(SELECT count(*) FROM mdm_profile_intent_receipts),(SELECT count(*) FROM mdm_commands)`).Scan(&documents, &revisions, &profiles, &receipts, &commands); err != nil {
		t.Fatal(err)
	}
	if documents != 1 || revisions != 1 || profiles != 1 || receipts != 1 || commands != 1 {
		t.Fatalf("collision leaked effects: %d %d %d %d %d", documents, revisions, profiles, receipts, commands)
	}
}

func TestProfileReplacementPreservesServedPredecessorWithoutOwnerGate(t *testing.T) {
	t.Parallel()
	harness := startProfileSchema(t)
	ctx := context.Background()
	session := seedProfileOwner(ctx, t, harness)
	enrolment := seedProfileDeliveryTarget(ctx, t, harness)
	store := NewPostgresStore(harness.ApplicationPool(), audit.NewPostgresAppender())
	service, err := NewService(store, fixtureValidator(t))
	if err != nil {
		t.Fatal(err)
	}
	first, err := service.Upload(ctx, session, enrolment.String(), []byte(validProfileXML()), "pppc-owner-union-initial")
	if err != nil {
		t.Fatal(err)
	}
	queue := mdmcommand.NewPostgresQueue(harness.ApplicationPool(), store.ObserveCommandResult)
	if _, err := queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "Idle"}); err != nil {
		t.Fatal(err)
	}
	raw, err := plist.Marshal(map[string]any{"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": first.ProfileIdentifier, "PayloadUUID": first.ProfileUUID, "PayloadContent": []any{map[string]any{"PayloadType": "com.apple.loginwindow", "PayloadVersion": 1, "PayloadIdentifier": "com.example.login", "PayloadUUID": "dddddddd-dddd-4ddd-8ddd-dddddddddddd", "LoginwindowText": "Managed endpoint"}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE access_assignments SET role='admin' WHERE user_id=$1`, session.UserID); err != nil {
		t.Fatal(err)
	}
	second, err := service.Upload(ctx, session, enrolment.String(), raw, "replace-final-pppc-payload")
	if err != nil {
		t.Fatalf("Admin replacement of PPPC: %v", err)
	}
	if second.Generation != 2 || second.CommandUUID != "" {
		t.Fatal("replacement bypassed served predecessor barrier")
	}
}

func TestDirectProfileMissingActivationRetainsLegacyRecovery(t *testing.T) {
	t.Parallel()
	h := startProfileSchemaWithLedger(t)
	ctx := context.Background()
	session := seedProfileOwner(ctx, t, h)
	e := seedProfileDeliveryTarget(ctx, t, h)
	for _, sql := range []string{
		`UPDATE mdm_devices SET os_version='15.0' WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`,
		`UPDATE mdm_enrolments SET supervised=true,ddm_client_capabilities='{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":["com.apple.configuration.legacy"]}}}'::jsonb WHERE id=$1`,
		`INSERT INTO mdm_enrolment_declarative_state(enrolment_id,enabled_by) VALUES($1,'test')`,
	} {
		if _, err := h.ApplicationPool().Exec(ctx, sql, e); err != nil {
			t.Fatal(err)
		}
	}
	store := NewPostgresStore(h.ApplicationPool(), audit.NewPostgresAppender(), RoutingConfig{DeclarativeEnabled: true, ProfileHostReady: true, ProfileOrigin: "https://mdm-assets.brewmdm.uk"})
	service, err := NewService(store, fixtureValidator(t))
	if err != nil {
		t.Fatal(err)
	}
	seedProfileCapabilityReport(ctx, t, h, e)
	first, err := service.Upload(ctx, session, e.String(), []byte(validProfileXML()), "direct-missing-activation")
	if err != nil {
		t.Fatal(err)
	}
	deleted, err := h.MigrationPool().Exec(ctx, `DELETE FROM mdm_declaration_assignments assigned USING mdm_declarations activation,mdm_declarations configuration,mdm_profile_assignments a WHERE a.id=$1 AND configuration.id=a.profile_declaration_id AND activation.identifier=configuration.identifier||'.activation' AND activation.origin='profile_route' AND activation.declaration_type='com.apple.activation.simple' AND assigned.declaration_id=activation.id AND assigned.enrolment_id=a.enrolment_id`, first.AssignmentID)
	if err != nil || deleted.RowsAffected() != 1 {
		t.Fatalf("remove direct paired activation: %v %v", deleted, err)
	}
	if err := store.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	var valid bool
	var generation int64
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT a.generation,
a.owner='direct' AND a.desired_route='declarative' AND a.transition_state='declarative_apply_pending' AND a.effective_profile_id IS NULL AND r.authority='operations.create' AND r.actor_user_id=$2 AND r.actor_session_id=$3 AND r.layer_evaluation_id IS NULL AND r.generation=a.generation
AND (SELECT count(*) FROM mdm_profile_intent_receipts WHERE assignment_id=a.id)=2
AND NOT EXISTS(SELECT 1 FROM mdm_layer_triggers WHERE enrolment_id=a.enrolment_id)
AND EXISTS(SELECT 1 FROM mdm_declarations activation JOIN mdm_declaration_assignments assigned ON assigned.declaration_id=activation.id AND assigned.enrolment_id=a.enrolment_id JOIN mdm_declarations configuration ON configuration.id=a.profile_declaration_id WHERE activation.identifier=configuration.identifier||'.activation' AND activation.origin='profile_route' AND activation.declaration_type='com.apple.activation.simple')
FROM mdm_profile_assignments a JOIN mdm_profile_intent_receipts r ON r.id=a.authority_receipt_id WHERE a.id=$1`, first.AssignmentID, session.UserID, session.ID).Scan(&generation, &valid); err != nil || !valid || generation != first.Generation+1 {
		t.Fatalf("direct recovery authority/generation valid=%v generation=%d err=%v", valid, generation, err)
	}
	if err := store.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT generation=$2 AND (SELECT count(*) FROM mdm_profile_intent_receipts WHERE assignment_id=a.id)=2 FROM mdm_profile_assignments a WHERE id=$1`, first.AssignmentID, generation).Scan(&valid); err != nil || !valid {
		t.Fatalf("intact direct pair repaired twice: valid=%v err=%v", valid, err)
	}
}

func TestProfileRepeatedReplacementObservesActualDeclarationVersion(t *testing.T) {
	t.Parallel()
	harness := startProfileSchema(t)
	ctx := context.Background()
	session := seedProfileOwner(ctx, t, harness)
	enrolment := seedProfileDeliveryTarget(ctx, t, harness)
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE mdm_devices SET os_version='15.0' WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, enrolment); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolments SET supervised=true,ddm_client_capabilities=$2 WHERE id=$1`, enrolment, []byte(`{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":["com.apple.configuration.legacy"]}}}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolment_declarative_state(enrolment_id,enabled_by) VALUES($1,'test')`, enrolment); err != nil {
		t.Fatal(err)
	}
	store := NewPostgresStore(harness.ApplicationPool(), audit.NewPostgresAppender(), RoutingConfig{DeclarativeEnabled: true, ProfileHostReady: true, ProfileOrigin: "https://mdm-assets.brewmdm.uk"})
	service, err := NewService(store, fixtureValidator(t))
	if err != nil {
		t.Fatal(err)
	}
	seedProfileCapabilityReport(ctx, t, harness, enrolment)
	first, err := service.Upload(ctx, session, enrolment.String(), []byte(validProfileXML()), "declaration-version-first")
	if err != nil {
		t.Fatal(err)
	}
	store.routing.DeclarativeEnabled = false
	for _, replacement := range []string{"cccccccc-cccc-4ccc-8ccc-cccccccccccc", "dddddddd-dddd-4ddd-8ddd-dddddddddddd"} {
		raw := strings.ReplaceAll(validProfileXML(), first.ProfileUUID, replacement)
		if _, err := service.Upload(ctx, session, enrolment.String(), []byte(raw), "replace-"+replacement); err != nil {
			t.Fatal(err)
		}
	}
	queue := mdmcommand.NewPostgresQueue(harness.ApplicationPool(), store.ObserveCommandResult).WithProfilePollGuard(store.GuardQueuedCommands)
	pre, err := queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "Idle"})
	if err != nil || pre.Command == nil || pre.Command.RequestType != "ProfileList" {
		t.Fatalf("pre=%#v err=%v", pre, err)
	}
	raw, _ := plist.Marshal(map[string]any{"ProfileList": []any{map[string]any{"PayloadIdentifier": first.ProfileIdentifier, "PayloadUUID": first.ProfileUUID, "Source": declarativeProfileSource}}})
	sync, err := queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "Acknowledged", CommandUUID: pre.Command.UUID, Raw: raw})
	if err != nil {
		t.Fatal(err)
	}
	if sync.Command == nil || sync.Command.RequestType != "DeclarativeManagement" {
		t.Fatal("withdrawal observed a superseded desired version instead of the actual declaration version")
	}
}

func TestProfileWithdrawalSyncRefreshHonoursRequesterEndedCancellation(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name         string
		closedReason *string
		wantRefresh  bool
	}{
		{name: "ordinary cancellation blocks refresh", closedReason: nil, wantRefresh: false},
		{name: "requester-ended cancellation permits refresh", closedReason: ptrString("requester-ended"), wantRefresh: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			harness := startProfileSchema(t)
			ctx := context.Background()
			session := seedProfileOwner(ctx, t, harness)
			enrolment := seedProfileDeliveryTarget(ctx, t, harness)
			if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE mdm_devices SET os_version='15.0' WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, enrolment); err != nil {
				t.Fatal(err)
			}
			if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolments SET supervised=true,ddm_client_capabilities=$2 WHERE id=$1`, enrolment, []byte(`{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":["com.apple.configuration.legacy"]}}}`)); err != nil {
				t.Fatal(err)
			}
			if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolment_declarative_state(enrolment_id,enabled_by) VALUES($1,'test')`, enrolment); err != nil {
				t.Fatal(err)
			}
			store := NewPostgresStore(harness.ApplicationPool(), audit.NewPostgresAppender(), RoutingConfig{DeclarativeEnabled: true, ProfileHostReady: true, ProfileOrigin: "https://mdm-assets.brewmdm.uk"})
			service, err := NewService(store, fixtureValidator(t))
			if err != nil {
				t.Fatal(err)
			}
			seedProfileCapabilityReport(ctx, t, harness, enrolment)
			first, err := service.Upload(ctx, session, enrolment.String(), []byte(validProfileXML()), "withdrawal-refresh-first")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := service.Remove(ctx, session, enrolment.String(), first.ProfileIdentifier, "withdrawal-refresh-remove"); err != nil {
				t.Fatal(err)
			}
			queue := mdmcommand.NewPostgresQueue(harness.ApplicationPool(), store.ObserveCommandResult).WithProfilePollGuard(store.GuardQueuedCommands)
			pre, err := queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "Idle"})
			if err != nil || pre.Command == nil || pre.Command.RequestType != "ProfileList" {
				t.Fatalf("pre=%#v err=%v", pre, err)
			}
			raw, _ := plist.Marshal(map[string]any{"ProfileList": []any{map[string]any{"PayloadIdentifier": first.ProfileIdentifier, "PayloadUUID": first.ProfileUUID, "Source": declarativeProfileSource}}})
			sync, err := queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "Acknowledged", CommandUUID: pre.Command.UUID, Raw: raw})
			if err != nil || sync.Command == nil || sync.Command.RequestType != "DeclarativeManagement" {
				t.Fatalf("sync=%#v err=%v", sync, err)
			}

			var syncQueueBefore uuid.UUID
			var genBefore int64
			if err := harness.ApplicationPool().QueryRow(ctx, `SELECT sync_queue_id, withdrawal_manifest_generation FROM mdm_profile_route_actions WHERE assignment_id=$1 AND action='withdrawal_sync' AND state='pending'`, first.AssignmentID).Scan(&syncQueueBefore, &genBefore); err != nil {
				t.Fatal(err)
			}
			if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolment_queue SET state='cancelled', closed_reason=$2 WHERE id=$1`, syncQueueBefore, tc.closedReason); err != nil {
				t.Fatal(err)
			}
			engine := declarative.NewPostgresEngine(harness.ApplicationPool(), false)
			if _, err := engine.Save(ctx, declarative.SaveRequest{
				DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple",
				Identifier: "com.example.unrelated-activation", Payload: []byte(`{"StandardConfigurations":[]}`),
				EnrolmentIDs: []uuid.UUID{enrolment},
			}); err != nil {
				t.Fatal(err)
			}
			if err := store.Reconcile(ctx); err != nil {
				t.Fatal(err)
			}

			var syncQueueAfter uuid.UUID
			var genAfter, manifestGen int64
			var queueState string
			if err := harness.ApplicationPool().QueryRow(ctx, `SELECT action.sync_queue_id, action.withdrawal_manifest_generation, manifest.manifest_generation, q.state
FROM mdm_profile_route_actions action
JOIN mdm_enrolment_declaration_manifests manifest ON manifest.enrolment_id=$2
JOIN mdm_enrolment_queue q ON q.id=action.sync_queue_id
WHERE action.assignment_id=$1 AND action.action='withdrawal_sync' AND action.state='pending'`, first.AssignmentID, enrolment).Scan(&syncQueueAfter, &genAfter, &manifestGen, &queueState); err != nil {
				t.Fatal(err)
			}
			if manifestGen <= genBefore {
				t.Fatalf("manifest generation did not advance: before=%d after=%d", genBefore, manifestGen)
			}
			if tc.wantRefresh {
				if syncQueueAfter == syncQueueBefore || genAfter != manifestGen || queueState != "queued" {
					t.Fatalf("requester-ended withdrawal sync was not refreshed: queue %s->%s gen %d->%d (manifest %d) state=%q", syncQueueBefore, syncQueueAfter, genBefore, genAfter, manifestGen, queueState)
				}
			} else if syncQueueAfter != syncQueueBefore || genAfter != genBefore {
				t.Fatalf("non-requester-ended cancelled withdrawal sync unexpectedly refreshed: queue %s->%s gen %d->%d", syncQueueBefore, syncQueueAfter, genBefore, genAfter)
			}
		})
	}
}

func ptrString(s string) *string { return &s }
