package declarative

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/fstest"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	mdmschema "github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestServedManifestRetriesSerializationWithAtomicWitness(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name     string
		code     string
		failures int
		attempts int
		wantRows int
	}{
		{name: "serialization retries", code: "40001", failures: 1, attempts: 2, wantRows: 1},
		{name: "other database error does not retry", code: "40003", failures: 1, attempts: 1},
		{name: "serialization retries are bounded", code: "40001", failures: 10, attempts: 3},
	} {
		t.Run(test.name, func(t *testing.T) {
			harness := startDeclarativeEngineHarness(t)
			ctx := t.Context()
			enrolmentID := seedDeclarativeEngineEnrolment(ctx, t, harness)
			engine := NewPostgresEngine(harness.ApplicationPool(), false)
			if err := engine.Enable(ctx, enrolmentID, "test"); err != nil {
				t.Fatal(err)
			}
			manifest, err := engine.manifest(ctx, enrolmentID, false)
			if err != nil {
				t.Fatal(err)
			}
			digest := sha256.Sum256(manifest.manifest)
			assignmentID, actionID := uuid.New(), uuid.New()
			if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO mdm_profile_assignments
(id,enrolment_id,profile_identifier,desired_present,desired_route,route_reason,route_input_digest,generation,transition_state)
VALUES ($1,$2,'com.example.withdrawal',false,'declarative','declarative_eligible',$3,1,'declarative_withdrawal_pending')`, assignmentID, enrolmentID, digest[:]); err != nil {
				t.Fatal(err)
			}
			if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO mdm_profile_route_actions
(id,assignment_id,generation,action,state,withdrawal_manifest_generation,withdrawal_declarations_token,withdrawal_manifest_digest)
VALUES ($1,$2,1,'withdrawal_sync','pending',$3,$4,$5)`, actionID, assignmentID, manifest.generation, manifest.declarationsToken, digest[:]); err != nil {
				t.Fatal(err)
			}
			// Fail after witness insertion but before its action link. Sequence
			// increments survive rollback, so each fresh transaction is counted.
			if _, err := harness.MigrationPool().Exec(ctx, fmt.Sprintf(`
CREATE SEQUENCE test_manifest_attempts;
CREATE FUNCTION test_fail_manifest_link() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER AS $$
BEGIN
  IF nextval('test_manifest_attempts') <= %d THEN
    RAISE EXCEPTION 'injected manifest failure' USING ERRCODE = '%s';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER test_manifest_link BEFORE UPDATE ON mdm_profile_route_actions
FOR EACH ROW EXECUTE FUNCTION test_fail_manifest_link();`, test.failures, test.code)); err != nil {
				t.Fatal(err)
			}
			// Non-served reads must not leave a witness or touch the trigger.
			if _, err := engine.manifest(ctx, enrolmentID, false); err != nil {
				t.Fatal(err)
			}
			served, err := engine.manifest(ctx, enrolmentID, true)
			if test.wantRows == 1 {
				if err != nil || served.generation != manifest.generation || served.declarationsToken != manifest.declarationsToken || !bytes.Equal(served.manifest, manifest.manifest) {
					t.Fatalf("served manifest = %#v, %v; want %#v", served, err, manifest)
				}
			} else {
				var postgresErr *pgconn.PgError
				if !errors.As(err, &postgresErr) || postgresErr.Code != test.code {
					t.Fatalf("served error = %v; want SQLSTATE %s", err, test.code)
				}
			}
			var attempts, rows, linked int
			if err := harness.MigrationPool().QueryRow(ctx, `SELECT last_value FROM test_manifest_attempts`).Scan(&attempts); err != nil || attempts != test.attempts {
				t.Fatalf("attempts = %d, %v; want %d", attempts, err, test.attempts)
			}
			if err := harness.MigrationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_profile_manifest_witnesses WHERE action_id=$1`, actionID).Scan(&rows); err != nil || rows != test.wantRows {
				t.Fatalf("witnesses = %d, %v; want %d", rows, err, test.wantRows)
			}
			if err := harness.MigrationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_profile_route_actions action
JOIN mdm_profile_manifest_witnesses witness ON witness.id=action.manifest_witness_id
WHERE action.id=$1 AND witness.action_id=action.id AND witness.assignment_id=action.assignment_id
AND witness.generation=action.generation AND witness.manifest_generation=$2
AND witness.declarations_token=$3 AND witness.manifest_digest=$4`, actionID, manifest.generation, manifest.declarationsToken, digest[:]).Scan(&linked); err != nil || linked != test.wantRows {
				t.Fatalf("matching witness links = %d, %v; want %d", linked, err, test.wantRows)
			}
		})
	}
}

func TestPostgresEngineServesPersistedEndpointsAndAssetTriple(t *testing.T) {
	t.Parallel()
	harness := startDeclarativeEngineHarness(t)
	ctx := context.Background()
	enrolmentID := seedDeclarativeEngineEnrolment(ctx, t, harness)
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolments SET ddm_client_capabilities=$1::jsonb WHERE id=$2`, []byte(`{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"assets":["com.apple.asset.credential.acme"]}}}`), enrolmentID); err != nil {
		t.Fatal(err)
	}
	capabilitySeed := seedCapabilityReport(ctx, t, harness, enrolmentID)
	cipher := fixtureHostedAssetCipher(t, harness)
	engine := NewPostgresEngine(harness.ApplicationPool(), false, "https://assets.example.test").WithHostedAssetCipher(cipher)

	_, err := engine.Save(ctx, SaveRequest{
		DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: "com.example.activation",
		Payload: []byte(`{"StandardConfigurations":[]}`), EnrolmentIDs: []uuid.UUID{enrolmentID},
	})
	if err != nil {
		t.Fatalf("save activation: %v", err)
	}
	if _, err := engine.Save(ctx, SaveRequest{
		DeclarationClass: "asset", DeclarationType: "com.apple.asset.credential.acme", Identifier: "com.example.missing-asset",
		Payload: []byte(`{"Authentication":{"Type":"MDM"}}`), EnrolmentIDs: []uuid.UUID{enrolmentID},
	}); !errors.Is(err, errDeclarationValidation) {
		t.Fatalf("asset create without bytes error = %v, want declaration validation", err)
	}
	if _, err := engine.Save(ctx, SaveRequest{
		DeclarationClass: "asset", DeclarationType: "com.apple.asset.credential.acme", Identifier: "com.example.oversized-asset",
		Payload: []byte(`{"Authentication":{"Type":"MDM"}}`), EnrolmentIDs: []uuid.UUID{enrolmentID},
		Asset: &AssetInput{ContentType: "application/octet-stream", Content: bytes.Repeat([]byte{'x'}, MaximumAssetBytes("com.apple.asset.credential.acme", "application/octet-stream")+1)},
	}); err == nil {
		t.Fatal("direct engine asset create accepted content over the declarationAssetBytes limit")
	}
	assetContent := []byte("engine asset")
	assetDeclarationID, err := engine.Save(ctx, SaveRequest{
		DeclarationClass: "asset", DeclarationType: "com.apple.asset.credential.acme", Identifier: "com.example.asset",
		Payload: []byte(`{"Authentication":{"Type":"MDM"}}`), EnrolmentIDs: []uuid.UUID{enrolmentID},
		Asset: &AssetInput{ContentType: "application/octet-stream", Content: assetContent},
	})
	if err != nil {
		t.Fatalf("save asset: %v", err)
	}
	if err := engine.Enable(ctx, enrolmentID, "test"); err != nil {
		t.Fatalf("enable declarative management: %v", err)
	}

	tokens, err := engine.Serve(ctx, declarativeRequest(enrolmentID, endpointTokens, nil))
	if err != nil || tokens.ContentType != declarativeJSONContentType {
		t.Fatalf("serve tokens = %#v, %v", tokens, err)
	}
	var tokenResponse struct {
		SyncTokens struct{ DeclarationsToken, Timestamp string }
	}
	if err := json.Unmarshal(tokens.Body, &tokenResponse); err != nil || tokenResponse.SyncTokens.DeclarationsToken == "" || tokenResponse.SyncTokens.Timestamp == "" {
		t.Fatalf("decode token response %s: %v", tokens.Body, err)
	}

	items, err := engine.Serve(ctx, declarativeRequest(enrolmentID, endpointDeclarationItems, nil))
	if err != nil || items.ContentType != declarativeJSONContentType {
		t.Fatalf("serve declaration-items = %#v, %v", items, err)
	}
	var manifest Manifest
	if err := json.Unmarshal(items.Body, &manifest); err != nil || manifest.DeclarationsToken != tokenResponse.SyncTokens.DeclarationsToken || len(manifest.Declarations.Activations) != 1 || len(manifest.Declarations.Assets) != 1 {
		t.Fatalf("decode manifest %s: %#v, %v", items.Body, manifest, err)
	}

	declaration, err := engine.Serve(ctx, declarativeRequest(enrolmentID, "declaration/activation/com.example.activation", nil))
	var envelope struct {
		Type        string
		Identifier  string
		ServerToken string
		Payload     json.RawMessage
	}
	if err != nil || declaration.ContentType != declarativeJSONContentType || json.Unmarshal(declaration.Body, &envelope) != nil || envelope.Type != "com.apple.activation.simple" || envelope.Identifier != "com.example.activation" || envelope.ServerToken == "" || string(envelope.Payload) != `{"StandardConfigurations":[]}` {
		t.Fatalf("serve declaration = %#v, %v", declaration, err)
	}
	_, err = engine.Serve(ctx, declarativeRequest(enrolmentID, "declaration/activation/com.example.missing", nil))
	if !errors.Is(err, ErrDeclarationNotFound) {
		t.Fatalf("missing declaration error = %v, want ErrDeclarationNotFound", err)
	}

	status, err := engine.Serve(ctx, declarativeRequest(enrolmentID, endpointStatus, []byte(`{"StatusItems":{},"Errors":[]}`)))
	if err != nil || status.ContentType != "" || len(status.Body) != 0 {
		t.Fatalf("serve status = %#v, %v", status, err)
	}
	var reports int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_declaration_status_reports WHERE enrolment_id=$1 AND id<>$2`, enrolmentID, capabilitySeed).Scan(&reports); err != nil || reports != 1 {
		t.Fatalf("status reports = %d, %v, want 1", reports, err)
	}
	if _, err := engine.Serve(ctx, declarativeRequest(enrolmentID, endpointStatus, []byte(`{"Errors":[],"StatusItems":{}}`))); err != nil {
		t.Fatalf("replay canonical status report: %v", err)
	}
	var persistedReport []byte
	var persistedDigest []byte
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT report::text, report_digest FROM mdm_declaration_status_reports WHERE enrolment_id=$1 AND id<>$2`, enrolmentID, capabilitySeed).Scan(&persistedReport, &persistedDigest); err != nil {
		t.Fatalf("read persisted status report: %v", err)
	}
	canonicalReport := []byte(`{"Errors": [], "StatusItems": {}}`)
	wantDigest := sha256.Sum256(canonicalReport)
	if string(persistedReport) != string(canonicalReport) || string(persistedDigest) != string(wantDigest[:]) {
		t.Fatalf("persisted status report=%q digest=%x, want canonical=%q digest=%x", persistedReport, persistedDigest, canonicalReport, wantDigest)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_declaration_status_reports WHERE enrolment_id=$1 AND id<>$2`, enrolmentID, capabilitySeed).Scan(&reports); err != nil || reports != 1 {
		t.Fatalf("replayed status reports = %d, %v, want 1", reports, err)
	}

	// The separately asserted capability seed remains current; it is not the
	// single canonical status receipt and replay whose count/digest we proved.
	assertCapabilityReport(ctx, t, harness, enrolmentID, capabilitySeed)
	assertStoredHostedAsset(t, harness, cipher, "com.example.asset", "application/octet-stream", assetContent)
	if _, err := engine.Asset(ctx, enrolmentID, "com.example.asset"); !errors.Is(err, ErrDeclarationNotFound) {
		t.Fatal("ordinary read did not refuse credential bytes")
	}
	if _, err := engine.Asset(ctx, enrolmentID, "com.example.activation"); !errors.Is(err, ErrDeclarationNotFound) {
		t.Fatalf("asset lookup for non-asset declaration error = %v, want ErrDeclarationNotFound", err)
	}
	if _, err := harness.AdminPool().Exec(ctx, `DELETE FROM mdm_declaration_assets WHERE declaration_id=$1`, assetDeclarationID); err != nil {
		t.Fatal(err)
	}
	if _, err := engine.Save(ctx, SaveRequest{
		DeclarationID: assetDeclarationID, DeclarationClass: "asset", DeclarationType: "com.apple.asset.credential.acme", Identifier: "com.example.asset",
		Payload: []byte(`{"Authentication":{"Type":"MDM"}}`),
	}); !errors.Is(err, errDeclarationValidation) {
		t.Fatalf("asset revision without persisted bytes error = %v, want declaration validation", err)
	}
}

func TestGenericAssignmentRejectsProfileOwnedLegacyDeclaration(t *testing.T) {
	t.Parallel()
	harness := startDeclarativeEngineHarness(t)
	ctx := context.Background()
	enrolmentID := seedDeclarativeEngineEnrolment(ctx, t, harness)
	declarationID := uuid.New()
	if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO mdm_declarations (id, declaration_class, declaration_type, identifier, origin)
VALUES ($1, 'configuration', 'com.apple.configuration.legacy', 'com.example.profile-route', 'profile_route')`, declarationID); err != nil {
		t.Fatal(err)
	}
	engine := NewPostgresEngine(harness.ApplicationPool(), false)
	for _, operation := range []struct {
		name string
		run  func() error
	}{
		{name: "assign", run: func() error { return engine.Assign(ctx, declarationID, enrolmentID) }},
		{name: "unassign", run: func() error { return engine.Unassign(ctx, declarationID, enrolmentID) }},
	} {
		t.Run(operation.name, func(t *testing.T) {
			if err := operation.run(); !errors.Is(err, ErrProfileRouteDeclarationReserved) {
				t.Fatalf("generic %s error = %v, want legacy reservation", operation.name, err)
			}
		})
	}
}

func TestSaveRefusesOperatorSuppliedAssetReferenceOnRevision(t *testing.T) {
	t.Parallel()
	harness := startDeclarativeEngineHarness(t)
	ctx := context.Background()
	enrolmentID := seedDeclarativeEngineEnrolment(ctx, t, harness)
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolments SET ddm_client_capabilities=$1::jsonb WHERE id=$2`, []byte(`{"supported-payloads":{"declarations":{"assets":["com.apple.asset.credential.acme"]}}}`), enrolmentID); err != nil {
		t.Fatal(err)
	}
	seedCapabilityReport(ctx, t, harness, enrolmentID)
	engine := NewPostgresEngine(harness.ApplicationPool(), false, "https://assets.example.test").WithHostedAssetCipher(fixtureHostedAssetCipher(t, harness))
	declarationID, err := engine.Save(ctx, SaveRequest{
		DeclarationClass: "asset", DeclarationType: "com.apple.asset.credential.acme", Identifier: "com.example.asset-reference-refusal",
		Payload: []byte(`{"Authentication":{"Type":"MDM"}}`), EnrolmentIDs: []uuid.UUID{enrolmentID},
		Asset: &AssetInput{ContentType: "application/octet-stream", Content: []byte("asset bytes")},
	})
	if err != nil {
		t.Fatalf("create asset declaration: %v", err)
	}
	if _, err := engine.Save(ctx, SaveRequest{
		DeclarationID: declarationID, DeclarationType: "com.apple.asset.credential.acme", Identifier: "com.example.asset-reference-refusal",
		Payload: []byte(`{"Authentication":{"Type":"MDM"},"Reference":{"DataURL":"https://operator.example/asset"}}`),
	}); !errors.Is(err, errDeclarationValidation) {
		t.Fatalf("asset revision with operator Reference error = %v, want declaration validation", err)
	}
	var revisions int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_declaration_revisions WHERE declaration_id=$1`, declarationID).Scan(&revisions); err != nil {
		t.Fatal(err)
	}
	if revisions != 1 {
		t.Fatalf("refused revision persisted %d revisions, want 1", revisions)
	}
}

func TestPostgresEngineSaveRejectsDisabledPredicateAndControlIdentifier(t *testing.T) {
	t.Parallel()
	harness := startDeclarativeEngineHarness(t)
	ctx := context.Background()
	enrolmentID := seedDeclarativeEngineEnrolment(ctx, t, harness)
	engine := NewPostgresEngine(harness.ApplicationPool(), false)

	for _, request := range []SaveRequest{
		{
			DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: "com.example\x1fidentifier",
			Payload: []byte(`{"StandardConfigurations":[]}`), EnrolmentIDs: []uuid.UUID{enrolmentID},
		},
		{
			DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: "com.example.predicate",
			Payload: []byte(`{"Predicate":"TRUEPREDICATE"}`), EnrolmentIDs: []uuid.UUID{enrolmentID},
		},
	} {
		if _, err := engine.Save(ctx, request); err == nil {
			t.Fatalf("Save(%q) error = nil, want service-layer refusal", request.Identifier)
		}
	}
}

func TestPostgresEngineRequiresEnabledDeclarativeStateAndMatchingChannel(t *testing.T) {
	t.Parallel()
	harness := startDeclarativeEngineHarness(t)
	ctx := context.Background()
	enrolmentID := seedDeclarativeEngineEnrolment(ctx, t, harness)
	engine := NewPostgresEngine(harness.ApplicationPool(), false)
	if _, err := engine.Save(ctx, SaveRequest{
		DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: "com.example.gated",
		Payload: []byte(`{"StandardConfigurations":[]}`), EnrolmentIDs: []uuid.UUID{enrolmentID},
	}); err != nil {
		t.Fatalf("save declaration: %v", err)
	}
	if _, err := engine.Serve(ctx, declarativeRequest(enrolmentID, endpointTokens, nil)); err == nil {
		t.Fatal("Serve before Enable error = nil, want declarative-state refusal")
	}
	if err := engine.Enable(ctx, enrolmentID, "test"); err != nil {
		t.Fatalf("enable declarative state: %v", err)
	}
	if _, err := engine.Serve(ctx, declarativeRequest(enrolmentID, endpointTokens, nil)); err != nil {
		t.Fatalf("Serve after Enable: %v", err)
	}
	missingChannel := declarativeRequest(enrolmentID, endpointTokens, nil)
	missingChannel.Channel = mdmboundary.EnrolmentChannel{}
	if _, err := engine.Serve(ctx, missingChannel); err == nil {
		t.Fatal("Serve without Request.Channel error = nil, want refusal")
	}
	for _, test := range []struct {
		name    string
		channel mdmboundary.EnrolmentChannel
	}{
		{name: "user type without user channel", channel: mdmboundary.EnrolmentChannel{NormalisedID: "declarative-engine", DeviceChannelID: "declarative-engine", Type: "user"}},
		{name: "device type with user channel", channel: mdmboundary.EnrolmentChannel{NormalisedID: "declarative-engine", DeviceChannelID: "declarative-engine", UserChannelID: "wrong-user", Type: "device"}},
		{name: "unsupported channel type", channel: mdmboundary.EnrolmentChannel{NormalisedID: "declarative-engine", DeviceChannelID: "declarative-engine", Type: "unknown"}},
		{name: "valid user channel against device target", channel: mdmboundary.EnrolmentChannel{NormalisedID: "declarative-engine:wrong-user", DeviceChannelID: "declarative-engine", UserChannelID: "wrong-user", Type: "user"}},
		{name: "wrong normalised identity in device class", channel: mdmboundary.EnrolmentChannel{NormalisedID: "wrong-device", DeviceChannelID: "declarative-engine", Type: "device"}},
		{name: "wrong device identity in device class", channel: mdmboundary.EnrolmentChannel{NormalisedID: "declarative-engine", DeviceChannelID: "wrong-device", Type: "device"}},
		{name: "wrong enrolment type in device class", channel: mdmboundary.EnrolmentChannel{NormalisedID: "declarative-engine", DeviceChannelID: "declarative-engine", Type: "user-enrollment-device"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := declarativeRequest(enrolmentID, endpointTokens, nil)
			request.Channel = test.channel
			if _, err := engine.Serve(ctx, request); err == nil {
				t.Fatal("Serve with an inconsistent channel error = nil, want refusal")
			}
		})
	}
}

func TestExpectedDeclarativeTargetChannelAcceptsCanonicalShapes(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name        string
		channel     mdmboundary.EnrolmentChannel
		wantChannel string
		wantErr     bool
	}{
		{name: "device", channel: mdmboundary.EnrolmentChannel{NormalisedID: "device", DeviceChannelID: "device", Type: "device"}, wantChannel: "device"},
		{name: "user enrollment device", channel: mdmboundary.EnrolmentChannel{NormalisedID: "device", DeviceChannelID: "device", Type: "user-enrollment-device"}, wantChannel: "device"},
		{name: "user", channel: mdmboundary.EnrolmentChannel{NormalisedID: "device:user", DeviceChannelID: "device", UserChannelID: "user", Type: "user"}, wantChannel: "user"},
		{name: "shared iPad", channel: mdmboundary.EnrolmentChannel{NormalisedID: "device:user", DeviceChannelID: "device", UserChannelID: "user", Type: "shared-ipad"}, wantChannel: "user"},
		{name: "user enrollment", channel: mdmboundary.EnrolmentChannel{NormalisedID: "device:user", DeviceChannelID: "device", UserChannelID: "user", Type: "user-enrollment"}, wantChannel: "user"},
		{name: "user class missing user ID", channel: mdmboundary.EnrolmentChannel{NormalisedID: "device", DeviceChannelID: "device", Type: "shared-ipad"}, wantErr: true},
		{name: "device class with user ID", channel: mdmboundary.EnrolmentChannel{NormalisedID: "device:user", DeviceChannelID: "device", UserChannelID: "user", Type: "user-enrollment-device"}, wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := expectedDeclarativeTargetChannel(test.channel)
			if (err != nil) != test.wantErr || got != test.wantChannel {
				t.Fatalf("expectedDeclarativeTargetChannel(%#v) = (%q, %v), want (%q, error=%t)", test.channel, got, err, test.wantChannel, test.wantErr)
			}
		})
	}
}

func TestPostgresEngineManagementTestUsesDeviceReportedSupervisionForBothChannels(t *testing.T) {
	t.Parallel()
	harness := startDeclarativeEngineHarness(t)
	ctx := context.Background()
	deviceID := "declarative-supervised"
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices (device_channel_id, operating_system, os_version, platform, model_family) VALUES ($1, 'macOS', '26.6.2','macos','Mac')`, deviceID); err != nil {
		t.Fatal(err)
	}
	deviceEnrolment := uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolments (id, normalised_id, device_channel_id, enrolment_type, topic, push_magic, token_hex, enabled, token_update_tally, supervised) VALUES ($1, $2, $2, 'device', 'com.example.test', 'push-magic', 'aa', true, 1, true)`, deviceEnrolment, deviceID); err != nil {
		t.Fatal(err)
	}
	userChannelID := deviceID + "-user"
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_users (user_channel_id, device_channel_id) VALUES ($1, $2)`, userChannelID, deviceID); err != nil {
		t.Fatal(err)
	}
	userEnrolment := uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolments (id, normalised_id, device_channel_id, user_channel_id, enrolment_type, topic, push_magic, token_hex, enabled, token_update_tally, supervised) VALUES ($1, $2, $3, $4, 'user', 'com.example.test', 'push-magic', 'aa', true, 1, true)`, userEnrolment, deviceID+":"+userChannelID, deviceID, userChannelID); err != nil {
		t.Fatal(err)
	}

	engine := NewPostgresEngine(harness.ApplicationPool(), false)
	if _, err := engine.Save(ctx, SaveRequest{
		DeclarationClass: "configuration", DeclarationType: "com.apple.configuration.management.test", Identifier: "com.example.supervised", Payload: []byte(`{"Echo":"supervised"}`), EnrolmentIDs: []uuid.UUID{deviceEnrolment, userEnrolment},
	}); err != nil {
		t.Fatalf("save management test for supervised targets: %v", err)
	}
	var declarations, assignments int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_declarations WHERE identifier='com.example.supervised'`).Scan(&declarations); err != nil {
		t.Fatal(err)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_declaration_assignments WHERE enrolment_id IN ($1, $2)`, deviceEnrolment, userEnrolment).Scan(&assignments); err != nil {
		t.Fatal(err)
	}
	if declarations != 1 || assignments != 2 {
		t.Fatalf("management test persistence declarations=%d assignments=%d, want 1 and 2", declarations, assignments)
	}
}

func TestPostgresEngineManagementTestRefusesUnknownOrFalseSupervisionBeforeWrites(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name       string
		supervised any
	}{
		{name: "unknown", supervised: nil},
		{name: "false", supervised: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			harness := startDeclarativeEngineHarness(t)
			ctx := context.Background()
			enrolmentID := seedDeclarativeEngineEnrolment(ctx, t, harness)
			if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE mdm_devices SET os_version='26.6.2' WHERE device_channel_id='declarative-engine'`); err != nil {
				t.Fatal(err)
			}
			if test.supervised == nil {
				if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolments SET supervised=NULL WHERE id=$1`, enrolmentID); err != nil {
					t.Fatal(err)
				}
			} else if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolments SET supervised=$1 WHERE id=$2`, test.supervised, enrolmentID); err != nil {
				t.Fatal(err)
			}
			engine := NewPostgresEngine(harness.ApplicationPool(), false)
			_, err := engine.Save(ctx, SaveRequest{
				DeclarationClass: "configuration", DeclarationType: "com.apple.configuration.management.test", Identifier: "com.example.refused-" + test.name, Payload: []byte(`{"Echo":"refused"}`), EnrolmentIDs: []uuid.UUID{enrolmentID},
			})
			if err == nil {
				t.Fatal("save management test error = nil, want validation refusal")
			}
			if !errors.Is(err, errDeclarationValidation) {
				t.Fatalf("save management test error = %v, want declarative validation refusal", err)
			}
			var declarations, assignments int
			if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_declarations`).Scan(&declarations); err != nil {
				t.Fatal(err)
			}
			if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_declaration_assignments`).Scan(&assignments); err != nil {
				t.Fatal(err)
			}
			if declarations != 0 || assignments != 0 {
				t.Fatalf("refused management test wrote declarations=%d assignments=%d", declarations, assignments)
			}
		})
	}
}

func TestPostgresEngineManagementTestKeepsUserEnrollmentAxis(t *testing.T) {
	t.Parallel()
	harness := startDeclarativeEngineHarness(t)
	ctx := context.Background()
	deviceID := "declarative-user-enrollment"
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices (device_channel_id, operating_system, os_version, platform, model_family) VALUES ($1, 'macOS', '26.6.2','macos','Mac')`, deviceID); err != nil {
		t.Fatal(err)
	}
	userChannelID := deviceID + "-user"
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_users (user_channel_id, device_channel_id) VALUES ($1, $2)`, userChannelID, deviceID); err != nil {
		t.Fatal(err)
	}
	enrolmentID := uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolments (id, normalised_id, device_channel_id, user_channel_id, enrolment_type, topic, push_magic, token_hex, enabled, token_update_tally, supervised) VALUES ($1, $2, $3, $4, 'user-enrollment', 'com.example.test', 'push-magic', 'aa', true, 1, false)`, enrolmentID, deviceID+":"+userChannelID, deviceID, userChannelID); err != nil {
		t.Fatal(err)
	}
	if _, err := NewPostgresEngine(harness.ApplicationPool(), false).Save(ctx, SaveRequest{
		DeclarationClass: "configuration", DeclarationType: "com.apple.configuration.management.test", Identifier: "com.example.user-enrollment", Payload: []byte(`{"Echo":"user-enrollment"}`), EnrolmentIDs: []uuid.UUID{enrolmentID},
	}); err != nil {
		t.Fatalf("save management test for user enrollment: %v", err)
	}
}

func TestPostgresEngineExistingSaveBindsPersistedIdentityAndAssets(t *testing.T) {
	t.Parallel()
	harness := startDeclarativeEngineHarness(t)
	ctx := context.Background()
	enrolmentID := seedDeclarativeEngineEnrolment(ctx, t, harness)
	engine := NewPostgresEngine(harness.ApplicationPool(), false)
	if _, err := engine.Save(ctx, SaveRequest{
		DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: "com.example.nonasset",
		Payload: []byte(`{"StandardConfigurations":[]}`), EnrolmentIDs: []uuid.UUID{enrolmentID}, Asset: &AssetInput{ContentType: "application/octet-stream", Content: []byte("must reject")},
	}); err == nil {
		t.Fatal("Save with an asset on a non-asset declaration error = nil")
	}
	declarationID, err := engine.Save(ctx, SaveRequest{
		DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: "com.example.identity",
		Payload: []byte(`{"StandardConfigurations":[]}`), EnrolmentIDs: []uuid.UUID{enrolmentID},
	})
	if err != nil {
		t.Fatalf("save declaration: %v", err)
	}
	for _, request := range []SaveRequest{
		{DeclarationID: declarationID, DeclarationType: "com.apple.activation.simple", Identifier: "com.example.other", Payload: []byte(`{"StandardConfigurations":[]}`)},
		{DeclarationID: declarationID, DeclarationType: "com.apple.configuration.management.test", Identifier: "com.example.identity", Payload: []byte(`{"Echo":"wrong type"}`)},
		{DeclarationID: declarationID, DeclarationType: "com.apple.activation.simple", Identifier: "com.example.identity", Payload: []byte(`{"StandardConfigurations":[]}`), Asset: &AssetInput{ContentType: "application/octet-stream", Content: []byte("must reject")}},
	} {
		if _, err := engine.Save(ctx, request); err == nil {
			t.Fatalf("existing Save(%#v) error = nil, want identity or asset refusal", request)
		}
	}
}

func TestAssignAndEnableValidatePersistedDeclarations(t *testing.T) {
	t.Parallel()
	harness := startDeclarativeEngineHarness(t)
	ctx := context.Background()
	enrolmentID := seedDeclarativeEngineEnrolment(ctx, t, harness)
	engine := NewPostgresEngine(harness.ApplicationPool(), false)

	assignID := insertUnvalidatedPredicateDeclaration(ctx, t, harness, "com.example.assign-validation")
	if err := engine.Assign(ctx, assignID, enrolmentID); err == nil {
		t.Fatal("Assign accepted a persisted disabled predicate")
	}
	enableID := insertUnvalidatedPredicateDeclaration(ctx, t, harness, "com.example.enable-validation")
	if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO mdm_declaration_assignments (id, declaration_id, enrolment_id) VALUES ($1, $2, $3)`, uuid.New(), enableID, enrolmentID); err != nil {
		t.Fatalf("seed invalid assignment: %v", err)
	}
	if err := engine.Enable(ctx, enrolmentID, "test"); err == nil {
		t.Fatal("Enable accepted a persisted disabled predicate")
	}
}

func TestSaveAssignAndEnableRejectCrossClassDeclarationTypes(t *testing.T) {
	t.Parallel()
	harness := startDeclarativeEngineHarness(t)
	ctx := context.Background()
	enrolmentID := seedDeclarativeEngineEnrolment(ctx, t, harness)
	engine := NewPostgresEngine(harness.ApplicationPool(), false)
	payload := []byte(`{"StandardConfigurations":[]}`)

	if _, err := engine.Save(ctx, SaveRequest{
		DeclarationClass: "configuration", DeclarationType: "com.apple.activation.simple", Identifier: "com.example.cross-save",
		Payload: payload, EnrolmentIDs: []uuid.UUID{enrolmentID},
	}); err == nil {
		t.Fatal("Save accepted an activation type in a configuration declaration")
	}
	assignID := insertUnvalidatedDeclaration(ctx, t, harness, "configuration", "com.apple.activation.simple", "com.example.cross-assign", payload)
	if err := engine.Assign(ctx, assignID, enrolmentID); err == nil {
		t.Fatal("Assign accepted an activation type in a configuration declaration")
	}
	enableID := insertUnvalidatedDeclaration(ctx, t, harness, "configuration", "com.apple.activation.simple", "com.example.cross-enable", payload)
	if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO mdm_declaration_assignments (id, declaration_id, enrolment_id) VALUES ($1, $2, $3)`, uuid.New(), enableID, enrolmentID); err != nil {
		t.Fatalf("seed cross-class assignment: %v", err)
	}
	if err := engine.Enable(ctx, enrolmentID, "test"); err == nil {
		t.Fatal("Enable accepted an activation type in a configuration declaration")
	}
}

func TestManifestSnapshotUnderConcurrentEdits(t *testing.T) {
	t.Parallel()
	harness := startDeclarativeEngineHarness(t)
	ctx := context.Background()
	enrolmentID := seedDeclarativeEngineEnrolment(ctx, t, harness)
	engine := NewPostgresEngine(harness.ApplicationPool(), false)
	declarationID, err := engine.Save(ctx, SaveRequest{
		DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: "com.example.concurrent",
		Payload: []byte(`{"StandardConfigurations":[]}`), EnrolmentIDs: []uuid.UUID{enrolmentID},
	})
	if err != nil {
		t.Fatalf("seed declaration: %v", err)
	}
	if err := engine.Enable(ctx, enrolmentID, "test"); err != nil {
		t.Fatalf("enable declarative management: %v", err)
	}

	const writers, readers, readsPerReader = 8, 4, 20
	start := make(chan struct{})
	errs := make(chan error, writers+readers)
	var writerWG sync.WaitGroup
	writerWG.Add(writers)
	for writer := range writers {
		go func(writer int) {
			defer writerWG.Done()
			<-start
			payload := []byte(`{"StandardConfigurations":["writer-` + strconv.Itoa(writer) + `"]}`)
			_, err := engine.Save(ctx, SaveRequest{
				DeclarationID: declarationID, DeclarationType: "com.apple.activation.simple", Identifier: "com.example.concurrent", Payload: payload,
			})
			if err != nil {
				errs <- fmt.Errorf("writer %d: %w", writer, err)
			}
		}(writer)
	}
	var readerWG sync.WaitGroup
	readerWG.Add(readers)
	for reader := range readers {
		go func(reader int) {
			defer readerWG.Done()
			<-start
			var previousGeneration int64
			for read := 0; read < readsPerReader; read++ {
				response, err := engine.Serve(ctx, declarativeRequest(enrolmentID, endpointDeclarationItems, nil))
				if err != nil {
					errs <- fmt.Errorf("reader %d serve %d: %w", reader, read, err)
					return
				}
				var manifest Manifest
				if err := json.Unmarshal(response.Body, &manifest); err != nil {
					errs <- fmt.Errorf("reader %d decode %d: %w", reader, read, err)
					return
				}
				items := append([]Item(nil), manifest.Declarations.Activations...)
				items = append(items, manifest.Declarations.Configurations...)
				items = append(items, manifest.Declarations.Assets...)
				items = append(items, manifest.Declarations.Management...)
				if manifest.DeclarationsToken != DeclarationsToken(items) {
					errs <- fmt.Errorf("reader %d response %d has token inconsistent with its items", reader, read)
					return
				}
				stored, err := engine.manifest(ctx, enrolmentID, false)
				if err != nil {
					errs <- fmt.Errorf("reader %d generation %d: %w", reader, read, err)
					return
				}
				if stored.generation < previousGeneration {
					errs <- fmt.Errorf("reader %d generation regressed from %d to %d", reader, previousGeneration, stored.generation)
					return
				}
				previousGeneration = stored.generation
			}
		}(reader)
	}
	close(start)
	writerWG.Wait()
	readerWG.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

func TestSharedEnrolmentManifestRetainsBothConcurrentDeclarationRevisions(t *testing.T) {
	t.Parallel()
	harness := startDeclarativeEngineHarness(t)
	ctx := context.Background()
	enrolmentID := seedDeclarativeEngineEnrolment(ctx, t, harness)
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolments SET ddm_client_capabilities='{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"]}}}'::jsonb WHERE id=$1`, enrolmentID); err != nil {
		t.Fatal(err)
	}
	seedCapabilityReport(ctx, t, harness, enrolmentID)
	engine := NewPostgresEngine(harness.ApplicationPool(), false)

	leftID, err := engine.Save(ctx, SaveRequest{
		DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: "com.example.left",
		Payload: []byte(`{"StandardConfigurations":[]}`), EnrolmentIDs: []uuid.UUID{enrolmentID},
	})
	if err != nil {
		t.Fatalf("seed left declaration: %v", err)
	}
	rightID, err := engine.Save(ctx, SaveRequest{
		DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: "com.example.right",
		Payload: []byte(`{"StandardConfigurations":[]}`), EnrolmentIDs: []uuid.UUID{enrolmentID},
	})
	if err != nil {
		t.Fatalf("seed right declaration: %v", err)
	}
	if err := engine.Enable(ctx, enrolmentID, "test"); err != nil {
		t.Fatalf("enable declarative management: %v", err)
	}

	start := make(chan struct{})
	errs := make(chan error, 2)
	for _, update := range []struct {
		id         uuid.UUID
		identifier string
		value      string
	}{
		{id: leftID, identifier: "com.example.left", value: "left-revision"},
		{id: rightID, identifier: "com.example.right", value: "right-revision"},
	} {
		go func(update struct {
			id         uuid.UUID
			identifier string
			value      string
		}) {
			<-start
			_, err := engine.Save(ctx, SaveRequest{
				DeclarationID: update.id, DeclarationType: "com.apple.activation.simple", Identifier: update.identifier,
				Payload: []byte(`{"StandardConfigurations":["` + update.value + `"]}`),
			})
			errs <- err
		}(update)
	}
	close(start)
	for range 2 {
		if err := <-errs; err != nil {
			t.Fatalf("concurrent revision save: %v", err)
		}
	}

	rows, err := mdmdb.New(harness.ApplicationPool()).GetMDMDeclarativeManifest(ctx, pgconv.ZeroToNullUUID(enrolmentID))
	if err != nil {
		t.Fatalf("read current declaration rows: %v", err)
	}
	expected, err := manifestFromRows(rows)
	if err != nil {
		t.Fatalf("build expected manifest: %v", err)
	}
	stored, err := engine.manifest(ctx, enrolmentID, false)
	if err != nil {
		t.Fatalf("read stored manifest: %v", err)
	}
	var persisted Manifest
	if err := json.Unmarshal(stored.manifest, &persisted); err != nil {
		t.Fatalf("decode stored manifest: %v", err)
	}
	if len(persisted.Declarations.Activations) != 2 || persisted.DeclarationsToken != expected.DeclarationsToken || stored.declarationsToken != expected.DeclarationsToken {
		t.Fatalf("stored manifest = %#v token=%q, want both current revisions and token %q", persisted, stored.declarationsToken, expected.DeclarationsToken)
	}
	for _, check := range []struct{ identifier, value string }{{"com.example.left", "left-revision"}, {"com.example.right", "right-revision"}} {
		response, err := engine.Serve(ctx, declarativeRequest(enrolmentID, "declaration/activation/"+check.identifier, nil))
		if err != nil || !strings.Contains(string(response.Body), check.value) {
			t.Fatalf("serve %s = %q, %v; want committed %s revision", check.identifier, response.Body, err, check.value)
		}
	}
}

var (
	declarativeEngineSchemaOnce   sync.Once
	declarativeEngineSchemaSource appschema.Source
	declarativeEngineSchemaErr    error
)

// startDeclarativeEngineHarness returns a harness holding the current schema,
// built with BuildSQLOnly, on its own clone of the binary's template.
func startDeclarativeEngineHarness(t *testing.T) *testdb.Harness {
	t.Helper()
	declarativeEngineSchemaOnce.Do(func() {
		files := fstestMapSchema(t, "../../../db/schema")
		declarativeEngineSchemaSource, declarativeEngineSchemaErr = appschema.BuildSQLOnly(files)
	})
	if declarativeEngineSchemaErr != nil {
		t.Fatalf("build schema: %v", declarativeEngineSchemaErr)
	}
	return testdb.StartWithSchema(t, declarativeEngineSchemaSource)
}

func fstestMapSchema(t *testing.T, directory string) fs.FS {
	t.Helper()
	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatalf("read schema directory: %v", err)
	}
	files := make(map[string]*fstest.MapFile)
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") {
			continue
		}
		contents, err := os.ReadFile(directory + "/" + entry.Name()) // #nosec G304 -- static test-owned schema directory.
		if err != nil {
			t.Fatalf("read schema %s: %v", entry.Name(), err)
		}
		files[entry.Name()] = &fstest.MapFile{Data: contents}
	}
	return fstest.MapFS(files)
}

func seedDeclarativeEngineEnrolment(ctx context.Context, t *testing.T, harness *testdb.Harness) uuid.UUID {
	t.Helper()
	return seedDeclarativeEngineDeviceChannel(ctx, t, harness, "device", true)
}

func seedDeclarativeEngineDeviceChannel(ctx context.Context, t *testing.T, harness *testdb.Harness, enrolmentType string, supervised bool) uuid.UUID {
	t.Helper()
	deviceChannelID := "declarative-engine"
	if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO mdm_devices (device_channel_id, operating_system, os_version, platform, model_family, authentication_generation) VALUES ($1, 'macOS', '26.0','macos','Mac',gen_random_uuid())`, deviceChannelID); err != nil {
		t.Fatalf("insert device: %v", err)
	}
	enrolmentID := uuid.New()
	if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO mdm_enrolments (id, normalised_id, device_channel_id, enrolment_type, topic, push_magic, token_hex, enabled, token_update_tally, supervised) VALUES ($1, $2, $2, $3, 'com.example.test', 'push-magic', 'aa', true, 1, $4)`, enrolmentID, deviceChannelID, enrolmentType, supervised); err != nil {
		t.Fatalf("insert enrolment: %v", err)
	}
	digest := sha256.Sum256(declarativeSignerDER)
	if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256) VALUES($1,$2)`, deviceChannelID, digest[:]); err != nil {
		t.Fatal(err)
	}
	return enrolmentID
}

func declarativeRequest(enrolmentID uuid.UUID, endpoint string, data []byte) Request {
	return Request{
		EnrolmentID:          enrolmentID,
		SignerCertificateDER: append([]byte(nil), declarativeSignerDER...),
		Channel:              mdmboundary.EnrolmentChannel{NormalisedID: "declarative-engine", DeviceChannelID: "declarative-engine", Type: "device"},
		Endpoint:             endpoint,
		Data:                 data,
	}
}

func insertUnvalidatedPredicateDeclaration(ctx context.Context, t *testing.T, harness *testdb.Harness, identifier string) uuid.UUID {
	t.Helper()
	return insertUnvalidatedDeclaration(ctx, t, harness, "activation", "com.apple.activation.simple", identifier, []byte(`{"Predicate":"TRUEPREDICATE"}`))
}

func insertUnvalidatedDeclaration(ctx context.Context, t *testing.T, harness *testdb.Harness, declarationClass, declarationType, identifier string, payload []byte) uuid.UUID {
	t.Helper()
	declarationID, revisionID := uuid.New(), uuid.New()
	if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO mdm_declarations (id, declaration_class, declaration_type, identifier) VALUES ($1, $2, $3, $4)`, declarationID, declarationClass, declarationType, identifier); err != nil {
		t.Fatalf("insert declaration: %v", err)
	}
	if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO mdm_declaration_revisions (id, declaration_id, payload, payload_digest, server_token) VALUES ($1, $2, $3::jsonb, decode(repeat('00', 32), 'hex'), '')`, revisionID, declarationID, payload); err != nil {
		t.Fatalf("insert declaration revision: %v", err)
	}
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE mdm_declarations SET current_revision_id=$2 WHERE id=$1`, declarationID, revisionID); err != nil {
		t.Fatalf("select declaration revision: %v", err)
	}
	return declarationID
}

func TestWithheldManifestIsWrittenNotErrored(t *testing.T) {
	t.Parallel()
	harness := startDeclarativeEngineHarness(t)
	ctx := context.Background()
	enrolmentID := seedDeclarativeEngineEnrolment(ctx, t, harness)
	engine := NewPostgresEngine(harness.ApplicationPool(), false)
	if _, err := engine.Save(ctx, SaveRequest{
		DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: "com.example.withheld",
		Payload: []byte(`{"StandardConfigurations":[]}`), EnrolmentIDs: []uuid.UUID{enrolmentID},
	}); err != nil {
		t.Fatalf("save with unreported capabilities: %v", err)
	}
	var raw []byte
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT manifest::text FROM mdm_enrolment_declaration_manifests WHERE enrolment_id=$1`, enrolmentID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var manifest Manifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatal(err)
	}
	if len(manifest.Declarations.Activations)+len(manifest.Declarations.Configurations)+len(manifest.Declarations.Assets)+len(manifest.Declarations.Management) != 0 {
		t.Fatalf("withheld manifest=%s, want empty declaration set", raw)
	}
}

func TestAssignAndUnassignStillSucceedForADisabledOrCheckedOutEnrolment(t *testing.T) {
	t.Parallel()
	for _, state := range []string{"disabled", "checked-out"} {
		t.Run(state, func(t *testing.T) {
			harness := startDeclarativeEngineHarness(t)
			ctx := context.Background()
			enrolmentID := seedDeclarativeEngineEnrolment(ctx, t, harness)
			if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolments SET ddm_client_capabilities='{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"]}}}'::jsonb WHERE id=$1`, enrolmentID); err != nil {
				t.Fatal(err)
			}
			seedCapabilityReport(ctx, t, harness, enrolmentID)
			engine := NewPostgresEngine(harness.ApplicationPool(), false)
			declarationID, err := engine.Save(ctx, SaveRequest{DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: "com.example.cleanup." + state, Payload: []byte(`{"StandardConfigurations":[]}`), EnrolmentIDs: []uuid.UUID{enrolmentID}})
			if err != nil {
				t.Fatal(err)
			}
			if err := engine.Unassign(ctx, declarationID, enrolmentID); err != nil {
				t.Fatalf("initial Unassign: %v", err)
			}
			if state == "disabled" {
				_, err = harness.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolments SET enabled=false,topic=NULL,push_magic=NULL,token_hex=NULL,token_update_tally=0 WHERE id=$1`, enrolmentID)
			} else {
				_, err = harness.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolments SET checked_out=true WHERE id=$1`, enrolmentID)
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := engine.Assign(ctx, declarationID, enrolmentID); err != nil {
				t.Fatalf("Assign: %v", err)
			}
			if err := engine.Unassign(ctx, declarationID, enrolmentID); err != nil {
				t.Fatalf("Unassign: %v", err)
			}
		})
	}
}

func TestUnusableTargetErrorsAndLeavesManifestIntact(t *testing.T) {
	t.Parallel()
	harness := startDeclarativeEngineHarness(t)
	ctx := context.Background()
	enrolmentID := seedDeclarativeEngineEnrolment(ctx, t, harness)
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolments SET ddm_client_capabilities='{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"]}}}'::jsonb WHERE id=$1`, enrolmentID); err != nil {
		t.Fatal(err)
	}
	seedCapabilityReport(ctx, t, harness, enrolmentID)
	engine := NewPostgresEngine(harness.ApplicationPool(), false)
	first, err := engine.Save(ctx, SaveRequest{DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: "com.example.intact", Payload: []byte(`{"StandardConfigurations":[]}`), EnrolmentIDs: []uuid.UUID{enrolmentID}})
	if err != nil {
		t.Fatal(err)
	}
	var before string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT manifest::text FROM mdm_enrolment_declaration_manifests WHERE enrolment_id=$1`, enrolmentID).Scan(&before); err != nil {
		t.Fatal(err)
	}
	second, err := engine.Save(ctx, SaveRequest{DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: "com.example.unusable", Payload: []byte(`{"StandardConfigurations":[]}`), EnrolmentIDs: []uuid.UUID{enrolmentID}})
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.Unassign(ctx, second, enrolmentID); err != nil {
		t.Fatal(err)
	}
	if err := engine.Enable(ctx, enrolmentID, "withdrawal-boundary"); err != nil {
		t.Fatal(err)
	}
	if err := serveStatus(ctx, t, engine, enrolmentID, `{"StatusItems":{"device.model.family":"Mac","device.model.identifier":"VirtualMac2,1","device.operating-system.family":"macOS","device.operating-system.version":"26.0"},"Errors":[]}`); err != nil {
		t.Fatal(err)
	}
	// Actual full-report withdrawal, not a direct SQL NULL update. Independent
	// identity survives, and repeating it cannot resurrect the withdrawn version.
	if err := serveStatus(ctx, t, engine, enrolmentID, `{"StatusItems":{"device.model.family":"Mac","device.model.identifier":"VirtualMac2,1","device.operating-system.family":"macOS"},"Errors":[],"FullReport":true}`); err != nil {
		t.Fatal(err)
	}
	type effects struct{ declarations, revisions, assignments, commands, queue, audits int }
	readEffects := func() effects {
		t.Helper()
		var result effects
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_declarations),(SELECT count(*) FROM mdm_declaration_revisions),(SELECT count(*) FROM mdm_declaration_assignments),(SELECT count(*) FROM mdm_commands),(SELECT count(*) FROM mdm_enrolment_queue),(SELECT count(*) FROM audit_events)`).Scan(&result.declarations, &result.revisions, &result.assignments, &result.commands, &result.queue, &result.audits); err != nil {
			t.Fatal(err)
		}
		return result
	}
	stable := readEffects()
	for _, phase := range []string{"withdrawn", "identity-only"} {
		if phase == "identity-only" {
			if err := serveStatus(ctx, t, engine, enrolmentID, `{"StatusItems":{"device.model.family":"Mac","device.model.identifier":"VirtualMac2,1","device.operating-system.family":"macOS"},"Errors":[]}`); err != nil {
				t.Fatal(err)
			}
		}
		if err := engine.Assign(ctx, second, enrolmentID); err == nil {
			t.Fatalf("Assign accepted unusable target after %s transition", phase)
		}
		if _, err := engine.Save(ctx, SaveRequest{DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: "com.example.refused", Payload: []byte(`{"StandardConfigurations":[]}`), EnrolmentIDs: []uuid.UUID{enrolmentID}}); err == nil {
			t.Fatalf("Save accepted unusable target after %s transition", phase)
		}
		if got := readEffects(); got != stable {
			t.Fatalf("refusal effects changed after %s: before=%+v after=%+v", phase, stable, got)
		}
	}
	var after string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT manifest::text FROM mdm_enrolment_declaration_manifests WHERE enrolment_id=$1`, enrolmentID).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if after != before {
		t.Fatalf("manifest changed after unusable target: before=%s after=%s", before, after)
	}
	if err := serveStatus(ctx, t, engine, enrolmentID, `{"StatusItems":{"device.operating-system.version":"26.1"},"Errors":[]}`); err != nil {
		t.Fatal(err)
	}
	if err := engine.Assign(ctx, second, enrolmentID); err != nil {
		t.Fatalf("fresh applicable version did not restore assignment: %v", err)
	}
	_ = first
}

// A User Enrollment iPhone or Mac refuses every declaration type Apple's generated
// tables mark forbidden for User Enrollment, before any row is written; the
// same declarations are not refused for that reason on a device enrolment.
func TestPostgresEngineSaveRefusesGeneratedUserEnrollmentForbiddenDeclarations(t *testing.T) {
	t.Parallel()
	harness := startDeclarativeEngineHarness(t)
	ctx := context.Background()
	for _, platform := range []struct{ os, platform, family string }{{"iOS", "ios", "iPhone"}, {"macOS", "macos", "Mac"}} {
		t.Run(platform.os, func(t *testing.T) {
			checkUserEnrollmentDeclarations(ctx, t, harness, platform.os, platform.platform, platform.family)
		})
	}
}

func checkUserEnrollmentDeclarations(ctx context.Context, t *testing.T, harness *testdb.Harness, osName, platform, family string) {
	t.Helper()
	seed := func(device, enrolmentType string, supervised bool) uuid.UUID {
		t.Helper()
		if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO mdm_devices (device_channel_id, operating_system, os_version, platform, model_family, authentication_generation) VALUES ($1, $2, '26.0',$3,$4,gen_random_uuid())`, device, osName, platform, family); err != nil {
			t.Fatal(err)
		}
		id := uuid.New()
		if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO mdm_enrolments (id, normalised_id, device_channel_id, enrolment_type, topic, push_magic, token_hex, enabled, token_update_tally, supervised) VALUES ($1, $2, $2, $3, 'com.example.test', 'push-magic', 'aa', true, 1, $4)`, id, device, enrolmentType, supervised); err != nil {
			t.Fatal(err)
		}
		return id
	}
	ue := seed("declarative-ue-"+platform, "user-enrollment-device", false)
	device := seed("declarative-device-"+platform, "device", true)
	engine := NewPostgresEngine(harness.ApplicationPool(), false)
	var forbidden int
	for _, item := range mdmschema.Items {
		if item.Family != mdmschema.FamilyDeclaration || item.Path != "" {
			continue
		}
		var support *mdmschema.Support
		for index := range item.Support {
			if item.Support[index].OS == osName && item.Support[index].Introduced != "n/a" {
				support = &item.Support[index]
			}
		}
		if support == nil {
			continue
		}
		userAllowed := false
		for _, enrollment := range support.AllowedEnrollments {
			userAllowed = userAllowed || enrollment == "user"
		}
		if support.UserEnrollmentMode != "forbidden" && (len(support.AllowedEnrollments) == 0 || userAllowed) {
			continue
		}
		forbidden++
		class := "configuration"
		switch {
		case strings.HasPrefix(item.Name, "com.apple.activation."):
			class = "activation"
		case strings.HasPrefix(item.Name, "com.apple.asset."):
			class = "asset"
		case strings.HasPrefix(item.Name, "com.apple.management."):
			class = "management"
		}
		request := SaveRequest{DeclarationClass: class, DeclarationType: item.Name, Identifier: "com.example.ue." + item.Name, Payload: []byte(`{}`), EnrolmentIDs: []uuid.UUID{ue}}
		if _, err := engine.Save(ctx, request); !errors.Is(err, mdmschema.ErrUserEnrollmentForbidden) {
			t.Fatalf("Save(%s) for User Enrollment = %v, want Apple's User Enrollment refusal", item.Name, err)
		}
		request.EnrolmentIDs = []uuid.UUID{device}
		if _, err := engine.Save(ctx, request); errors.Is(err, mdmschema.ErrUserEnrollmentForbidden) {
			t.Fatalf("Save(%s) for a device enrolment was refused for User Enrollment: %v", item.Name, err)
		}
	}
	if forbidden == 0 {
		t.Fatal("generated tables list no User Enrollment forbidden declaration")
	}
	var written int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_declaration_assignments WHERE enrolment_id=$1`, ue).Scan(&written); err != nil || written != 0 {
		t.Fatalf("refusals assigned %d declarations to the User Enrollment (err=%v)", written, err)
	}
}
