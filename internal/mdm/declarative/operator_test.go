package declarative

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb/rolefixture"
)

type operatorFixture struct {
	harness    *testdb.Harness
	session    auth.Session
	enrolmentA uuid.UUID
	enrolmentB uuid.UUID
}

func newOperatorFixture(t *testing.T, twoTargets bool) operatorFixture {
	t.Helper()
	harness := startDeclarativeEngineHarness(t)
	ctx := context.Background()
	userID, sessionID := uuid.New(), uuid.New()
	if _, err := rolefixture.Create(ctx, harness.ApplicationPool(), rolefixture.RoleSpec{UserID: userID, Role: "owner"}); err != nil {
		t.Fatal(err)
	}
	token := sha256.Sum256([]byte("operator-token"))
	csrf := sha256.Sum256([]byte("operator-csrf"))
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO sessions (id, user_id, scope, token_digest, csrf_digest, fresh_at, last_seen_at, idle_expires_at, absolute_expires_at) VALUES ($1, $2, 'general', $3, $4, clock_timestamp(), clock_timestamp(), 'infinity'::timestamptz, 'infinity'::timestamptz)`, sessionID, userID, token[:], csrf[:]); err != nil {
		t.Fatal(err)
	}
	testdb.SignIn(ctx, t, harness.ApplicationPool(), sessionID)
	fixture := operatorFixture{harness: harness, session: auth.Session{ID: sessionID.String(), UserID: userID.String(), Scope: authz.GeneralSession}}
	fixture.enrolmentA = seedOperatorTarget(t, harness, "operator-device-a")
	if twoTargets {
		fixture.enrolmentB = seedOperatorTarget(t, harness, "operator-device-b")
	}
	return fixture
}

func seedOperatorTarget(t *testing.T, harness *testdb.Harness, channel string) uuid.UUID {
	t.Helper()
	ctx := context.Background()
	enrolmentID := uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices (device_channel_id, operating_system, os_version, platform, model_family) VALUES ($1, 'macOS', '26.0','macos','Mac')`, channel); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolments (id, normalised_id, device_channel_id, enrolment_type, topic, push_magic, token_hex, enabled, token_update_tally, supervised, ddm_client_capabilities) VALUES ($1, $2, $2, 'device', 'com.example.operator', 'magic', 'aa', true, 1, true, '{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"]}}}'::jsonb)`, enrolmentID, channel); err != nil {
		t.Fatal(err)
	}
	seedCapabilityReport(ctx, t, harness, enrolmentID)
	signerDigest := sha256.Sum256(declarativeSignerDER)
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256) VALUES($1,$2)`, channel, signerDigest[:]); err != nil {
		t.Fatal(err)
	}
	return enrolmentID
}

func newOperatorFixtureService(fixture operatorFixture) *OperatorService {
	return NewOperatorService(fixture.harness.ApplicationPool(), audit.NewPostgresAppender(), false)
}

func TestOperatorSavePersistsRevisionManifestsAuditAndReceipt(t *testing.T) {
	t.Parallel()
	fixture := newOperatorFixture(t, true)
	service := newOperatorFixtureService(fixture)
	ctx := context.Background()
	request := OperatorSaveRequest{DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: "com.example.operator", Payload: []byte(`{"StandardConfigurations":[]}`), EnrolmentIDs: []string{fixture.enrolmentA.String(), fixture.enrolmentB.String()}}
	first, err := service.Save(ctx, fixture.session, request, "operator-save-key")
	if err != nil || first.Status != 200 {
		t.Fatalf("first save = %#v, %v", first, err)
	}
	var saved struct {
		DeclarationID string `json:"declarationId"`
	}
	if err := json.Unmarshal(first.Body, &saved); err != nil || saved.DeclarationID == "" {
		t.Fatalf("first save body=%s err=%v", first.Body, err)
	}
	before := operatorManifestSnapshot(t, fixture, []uuid.UUID{fixture.enrolmentA, fixture.enrolmentB})
	edit := request
	edit.DeclarationID = saved.DeclarationID
	edit.Payload = []byte(`{"StandardConfigurations":["revision-two"]}`)
	edit.EnrolmentIDs = nil
	second, err := service.Save(ctx, fixture.session, edit, "operator-save-edit-key")
	if err != nil || second.Status != 200 {
		t.Fatalf("edited save = %#v, %v", second, err)
	}
	after := operatorManifestSnapshot(t, fixture, []uuid.UUID{fixture.enrolmentA, fixture.enrolmentB})
	for _, enrolmentID := range []uuid.UUID{fixture.enrolmentA, fixture.enrolmentB} {
		if before[enrolmentID].token == after[enrolmentID].token || bytes.Equal(before[enrolmentID].manifest, after[enrolmentID].manifest) {
			t.Fatalf("enrolment %s manifest/token did not change: before=%#v after=%#v", enrolmentID, before[enrolmentID], after[enrolmentID])
		}
	}
	replayed, err := service.Save(ctx, fixture.session, edit, "operator-save-edit-key")
	if err != nil || string(replayed.Body) != string(second.Body) {
		t.Fatalf("replayed save = %#v, %v; want exact body", replayed, err)
	}
	var revisions, manifests, audits, receipts int
	if err := fixture.harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_declaration_revisions), (SELECT count(*) FROM mdm_enrolment_declaration_manifests), (SELECT count(*) FROM audit_events WHERE event_type='mdm.declaration.saved'), (SELECT count(*) FROM mdm_declaration_operator_receipts)`).Scan(&revisions, &manifests, &audits, &receipts); err != nil {
		t.Fatal(err)
	}
	if revisions != 2 || manifests != 2 || audits != 4 || receipts != 2 {
		t.Fatalf("effects revisions=%d manifests=%d audits=%d receipts=%d, want two revisions/manifests, four audits and two receipts", revisions, manifests, audits, receipts)
	}
	var storedResponse []byte
	if err := fixture.harness.ApplicationPool().QueryRow(ctx, `SELECT response_json FROM mdm_declaration_operator_receipts WHERE operation='save' ORDER BY created_at DESC LIMIT 1`).Scan(&storedResponse); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(storedResponse, second.Body) {
		t.Fatalf("stored replay response=%s, want %s", storedResponse, second.Body)
	}
	stable := operatorEffects(t, fixture)
	reordered := request
	reordered.EnrolmentIDs = []string{request.EnrolmentIDs[1], request.EnrolmentIDs[0]}
	if replay, err := service.Save(ctx, fixture.session, reordered, "operator-save-key"); err != nil || !bytes.Equal(replay.Body, first.Body) {
		t.Fatalf("reordered target IDs replay=%+v err=%v, want original receipt", replay, err)
	}
	for _, test := range []struct {
		name, key string
		request   OperatorSaveRequest
		want      error
	}{
		{"duplicate identifier", "duplicate-identifier-key", request, ErrOperatorConflict},
		{"duplicate revision", "duplicate-revision-key", edit, ErrOperatorConflict},
		{"identity mismatch", "identity-mismatch-key", OperatorSaveRequest{DeclarationID: saved.DeclarationID, DeclarationClass: request.DeclarationClass, DeclarationType: request.DeclarationType, Identifier: "different", Payload: request.Payload}, ErrOperatorConflict},
		{"payload bytes mismatch", "operator-save-key", OperatorSaveRequest{DeclarationClass: request.DeclarationClass, DeclarationType: request.DeclarationType, Identifier: request.Identifier, Payload: []byte(`{ "StandardConfigurations": [] }`), EnrolmentIDs: request.EnrolmentIDs}, ErrOperatorConflict},
		{"disabled predicate", "disabled-predicate-key", OperatorSaveRequest{DeclarationClass: request.DeclarationClass, DeclarationType: request.DeclarationType, Identifier: "com.example.predicate", Payload: []byte(`{"StandardConfigurations":[],"Predicate":"TRUEPREDICATE"}`), EnrolmentIDs: request.EnrolmentIDs}, ErrOperatorInvalidRequest},
		{"target schema rejection", "target-schema-key", OperatorSaveRequest{DeclarationClass: "configuration", DeclarationType: "com.apple.configuration.unknown", Identifier: "com.example.invalid", Payload: []byte(`{}`), EnrolmentIDs: request.EnrolmentIDs}, ErrOperatorInvalidRequest},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := service.Save(ctx, fixture.session, test.request, test.key); !errors.Is(err, test.want) {
				t.Errorf("save error=%v, want %v", err, test.want)
			}
			requireOperatorEffectsUnchanged(t, fixture, stable)
		})
	}
	t.Run("target lock database failure remains unavailable", func(t *testing.T) {
		held, err := fixture.harness.ApplicationPool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = held.Rollback(ctx) }()
		if _, err := held.Exec(ctx, `SELECT device_channel_id FROM mdm_devices WHERE device_channel_id='operator-device-a' FOR UPDATE`); err != nil {
			t.Fatal(err)
		}
		blocked, cancel := context.WithCancel(ctx)
		defer cancel()
		retryRequest := request
		retryRequest.Identifier = "com.example.target-lock-refusal"
		done := make(chan error, 1)
		go func() {
			_, err := service.Save(blocked, fixture.session, retryRequest, "target-lock-refusal-key")
			done <- err
		}()
		wait, cancelWait := context.WithTimeout(ctx, 5*time.Second)
		defer cancelWait()
		waitOperatorCondition(wait, t, func() bool {
			select {
			case err := <-done:
				t.Fatalf("mutation returned before reaching target row lock: %v", err)
			default:
			}
			var waiting bool
			if err := fixture.harness.AdminPool().QueryRow(wait, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND usename='brewmdm_app' AND wait_event_type='Lock' AND query LIKE '%FROM mdm_devices WHERE device_channel_id=$1 FOR UPDATE%')`).Scan(&waiting); err != nil {
				t.Fatal(err)
			}
			return waiting
		})
		cancel()
		select {
		case err := <-done:
			if !errors.Is(err, ErrOperatorUnavailable) {
				t.Fatalf("target lock database failure=%v, want unavailable", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("cancelled target lock did not return")
		}
		if err := held.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		requireOperatorEffectsUnchanged(t, fixture, stable)
		if _, err := service.Save(ctx, fixture.session, retryRequest, "target-lock-refusal-key"); err != nil {
			t.Fatalf("same-key retry after target lock failure: %v", err)
		}
	})
}

func TestOperatorAssignRecomputesManifestAndDeclarationsToken(t *testing.T) {
	t.Parallel()
	fixture := newOperatorFixture(t, true)
	service := newOperatorFixtureService(fixture)
	ctx := context.Background()
	engine := NewPostgresEngine(fixture.harness.ApplicationPool(), false)
	declarationID, err := engine.Save(ctx, SaveRequest{DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: "com.example.assign", Payload: []byte(`{"StandardConfigurations":[]}`), EnrolmentIDs: []uuid.UUID{fixture.enrolmentA}})
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.Enable(ctx, fixture.enrolmentB, fixture.session.UserID); err != nil {
		t.Fatal(err)
	}
	result, err := service.Assign(ctx, fixture.session, declarationID.String(), fixture.enrolmentB.String(), "operator-assign-key")
	if err != nil || result.Status != 200 {
		t.Fatalf("assign = %#v, %v", result, err)
	}
	row, err := mdmdb.New(fixture.harness.ApplicationPool()).GetMDMEnrolmentDeclarationManifest(ctx, pgconv.ZeroToNullUUID(fixture.enrolmentB))
	if err != nil {
		t.Fatal(err)
	}
	var declarationToken string
	if err := fixture.harness.ApplicationPool().QueryRow(ctx, `SELECT declarations_token FROM mdm_enrolment_declaration_manifests WHERE enrolment_id=$1`, fixture.enrolmentB).Scan(&declarationToken); err != nil {
		t.Fatal(err)
	}
	var manifest Manifest
	if err := json.Unmarshal(row.Manifest, &manifest); err != nil {
		t.Fatal(err)
	}
	rows, err := mdmdb.New(fixture.harness.ApplicationPool()).GetMDMDeclarativeManifest(ctx, pgconv.ZeroToNullUUID(fixture.enrolmentB))
	if err != nil {
		t.Fatal(err)
	}
	expected, err := manifestFromRows(rows)
	if err != nil {
		t.Fatal(err)
	}
	expectedJSON, err := json.Marshal(expected)
	if err != nil {
		t.Fatal(err)
	}
	if len(manifest.Declarations.Activations) != 1 || manifest.DeclarationsToken == "" || manifest.DeclarationsToken != declarationToken || manifest.DeclarationsToken != expected.DeclarationsToken || !reflect.DeepEqual(manifest, expected) {
		t.Fatalf("manifest=%#v expected=%#v json=%s expectedJSON=%s token=%q", manifest, expected, row.Manifest, expectedJSON, declarationToken)
	}
	if _, err := service.Assign(ctx, fixture.session, declarationID.String(), fixture.enrolmentB.String(), "operator-assign-replay-key"); !errors.Is(err, ErrOperatorConflict) {
		t.Fatalf("duplicate assign error=%v, want conflict", err)
	}
	var audits, receipts int
	if err := fixture.harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM audit_events WHERE event_type='mdm.declaration.assigned'), (SELECT count(*) FROM mdm_declaration_operator_receipts)`).Scan(&audits, &receipts); err != nil {
		t.Fatal(err)
	}
	if audits != 1 || receipts != 1 {
		t.Fatalf("assign effects audits=%d receipts=%d, want one each", audits, receipts)
	}
}

func TestOperatorUnassignPersistsEmptyEnabledManifest(t *testing.T) {
	t.Parallel()
	fixture := newOperatorFixture(t, false)
	service := newOperatorFixtureService(fixture)
	ctx := context.Background()
	engine := NewPostgresEngine(fixture.harness.ApplicationPool(), false)
	declarationID, err := engine.Save(ctx, SaveRequest{DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: "com.example.unassign", Payload: []byte(`{"StandardConfigurations":[]}`), EnrolmentIDs: []uuid.UUID{fixture.enrolmentA}})
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.Enable(ctx, fixture.enrolmentA, fixture.session.UserID); err != nil {
		t.Fatal(err)
	}
	result, err := service.Unassign(ctx, fixture.session, declarationID.String(), fixture.enrolmentA.String(), "operator-unassign-key")
	if err != nil || result.Status != 200 {
		t.Fatalf("unassign = %#v, %v", result, err)
	}
	row, err := mdmdb.New(fixture.harness.ApplicationPool()).GetMDMEnrolmentDeclarationManifest(ctx, pgconv.ZeroToNullUUID(fixture.enrolmentA))
	if err != nil {
		t.Fatal(err)
	}
	var manifest Manifest
	if err := json.Unmarshal(row.Manifest, &manifest); err != nil {
		t.Fatal(err)
	}
	if len(manifest.Declarations.Activations) != 0 || len(manifest.Declarations.Configurations) != 0 || len(manifest.Declarations.Assets) != 0 || len(manifest.Declarations.Management) != 0 || manifest.DeclarationsToken != BuildManifest(Snapshot{}).DeclarationsToken {
		t.Fatalf("empty manifest = %#v", manifest)
	}
	var enabled int
	if err := fixture.harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_enrolment_declarative_state WHERE enrolment_id=$1`, fixture.enrolmentA).Scan(&enabled); err != nil || enabled != 1 {
		t.Fatalf("declarative state count=%d err=%v, want 1", enabled, err)
	}
	replayed, err := service.Unassign(ctx, fixture.session, declarationID.String(), fixture.enrolmentA.String(), "operator-unassign-key")
	if err != nil || string(replayed.Body) != string(result.Body) {
		t.Fatalf("unassign replay=%#v err=%v, want stable response", replayed, err)
	}
	if _, err := service.Unassign(ctx, fixture.session, declarationID.String(), fixture.enrolmentA.String(), "operator-unassign-new-key"); !errors.Is(err, ErrOperatorConflict) {
		t.Fatalf("unassign absent error=%v, want conflict", err)
	}
	var audits, receipts int
	if err := fixture.harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM audit_events WHERE event_type='mdm.declaration.unassigned'), (SELECT count(*) FROM mdm_declaration_operator_receipts)`).Scan(&audits, &receipts); err != nil {
		t.Fatal(err)
	}
	if audits != 1 || receipts != 1 {
		t.Fatalf("unassign effects audits=%d receipts=%d, want one each", audits, receipts)
	}
}

func TestOperatorEnableEnqueuesExactDeclarativeManagementCommand(t *testing.T) {
	t.Parallel()
	fixture := newOperatorFixture(t, false)
	service := newOperatorFixtureService(fixture)
	ctx := context.Background()
	seedMissedOperatorSyncEvaluation(ctx, t, fixture)
	result, err := service.Enable(ctx, fixture.session, fixture.enrolmentA.String(), "operator-enable-key")
	if err != nil || result.Status != 202 {
		t.Fatalf("enable = %#v, %v", result, err)
	}
	var response struct {
		EnrolmentID string `json:"enrolmentId"`
		CommandUUID string `json:"commandUuid"`
		Token       string `json:"declarationsToken"`
		RequestedAt string `json:"requestedAt"`
		Newly       bool   `json:"newlyEnabled"`
	}
	if err := json.Unmarshal(result.Body, &response); err != nil || response.EnrolmentID != fixture.enrolmentA.String() || response.CommandUUID == "" || len(response.Token) != 64 || !response.Newly || response.RequestedAt == "" {
		t.Fatalf("enable response=%s err=%v", result.Body, err)
	}
	requestedAt, err := time.Parse(time.RFC3339, response.RequestedAt)
	if err != nil {
		t.Fatal(err)
	}
	var rawPayload []byte
	var expiresAt time.Time
	var position int
	var commands, queue int
	if err := fixture.harness.ApplicationPool().QueryRow(ctx, `SELECT command.raw_payload, command.expires_at, queue_entry.queue_position, (SELECT count(*) FROM mdm_commands WHERE command_uuid=$1), (SELECT count(*) FROM mdm_enrolment_queue WHERE enrolment_id=$2) FROM mdm_commands AS command JOIN mdm_enrolment_queue AS queue_entry ON queue_entry.command_id=command.id WHERE command.command_uuid=$1 AND queue_entry.enrolment_id=$2`, response.CommandUUID, fixture.enrolmentA).Scan(&rawPayload, &expiresAt, &position, &commands, &queue); err != nil {
		t.Fatal(err)
	}
	var requested bool
	if err := fixture.harness.ApplicationPool().QueryRow(ctx, `SELECT requested_by_user_id=$2 AND request_authority=$3 FROM mdm_commands WHERE command_uuid=$1`, response.CommandUUID, fixture.session.UserID, authz.OperationsCreate).Scan(&requested); err != nil || !requested {
		t.Fatalf("enable requester = %t, %v", requested, err)
	}
	if !bytes.Equal(rawPayload, declarativeManagementCommandPayload(uuid.MustParse(response.CommandUUID), response.Token, requestedAt)) {
		t.Fatalf("raw payload=%s, want exact frozen encoder output", rawPayload)
	}
	if commands != 1 || queue != 1 || position != 1 {
		t.Fatalf("commands=%d queue=%d position=%d, want one command, one queue row at position 1", commands, queue, position)
	}
	if expiresAt.Sub(requestedAt) < command.DefaultCommandTTL || expiresAt.Sub(requestedAt) >= command.DefaultCommandTTL+time.Second {
		t.Fatalf("expiresAt=%s requestedAt=%s delta=%s, want default TTL with subsecond database precision", expiresAt, requestedAt, expiresAt.Sub(requestedAt))
	}
	var stateCount, audits, receipts int
	var persistedToken, requestType string
	var markerCleared bool
	if err := fixture.harness.ApplicationPool().QueryRow(ctx, `SELECT
		(SELECT manifest_recompute_failed_at IS NULL FROM mdm_declaration_status_ingest WHERE enrolment_id=$1),
		(SELECT count(*) FROM mdm_enrolment_declarative_state WHERE enrolment_id=$1),
		(SELECT count(*) FROM audit_events WHERE event_type='mdm.declarative.enablement-requested' AND subject_id=$1),
		(SELECT count(*) FROM mdm_declaration_operator_receipts WHERE operation='enable'),
		(SELECT declarations_token FROM mdm_enrolment_declaration_manifests WHERE enrolment_id=$1),
		(SELECT request_type FROM mdm_commands WHERE command_uuid=$2)`, fixture.enrolmentA, response.CommandUUID).Scan(&markerCleared, &stateCount, &audits, &receipts, &persistedToken, &requestType); err != nil {
		t.Fatal(err)
	}
	if !markerCleared || stateCount != 1 || audits != 1 || receipts != 1 || persistedToken != response.Token || requestType != "DeclarativeManagement" {
		t.Fatalf("enable settled=%t state=%d audits=%d receipts=%d token=%s requestType=%s", markerCleared, stateCount, audits, receipts, persistedToken, requestType)
	}
}

func TestOperatorEnableIdempotentReplayDoesNotEnqueue(t *testing.T) {
	t.Parallel()
	fixture := newOperatorFixture(t, false)
	service := newOperatorFixtureService(fixture)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	appending, release := make(chan struct{}), make(chan struct{})
	defer close(release)
	firstService := NewOperatorService(fixture.harness.ApplicationPool(), operatorAppenderFunc(func(ctx context.Context, tx audit.Transaction, entry audit.Entry) error {
		close(appending)
		select {
		case <-release:
		case <-ctx.Done():
			return ctx.Err()
		}
		return audit.NewPostgresAppender().Append(ctx, tx, entry)
	}), false)
	type outcome struct {
		result OperatorResult
		err    error
	}
	firstDone, secondDone := make(chan outcome, 1), make(chan outcome, 1)
	go func() {
		result, err := firstService.Enable(ctx, fixture.session, fixture.enrolmentA.String(), "operator-enable-replay-key")
		firstDone <- outcome{result, err}
	}()
	select {
	case <-appending:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	go func() {
		result, err := service.Enable(ctx, fixture.session, fixture.enrolmentA.String(), "operator-enable-replay-key")
		secondDone <- outcome{result, err}
	}()
	// The second request must actually overlap the first uncommitted effect.
	waitOperatorCondition(ctx, t, func() bool {
		var waiting bool
		if err := fixture.harness.AdminPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND usename='brewmdm_app' AND wait_event_type='Lock')`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		return waiting
	})
	release <- struct{}{}
	var accepted [2]outcome
	for index, done := range []chan outcome{firstDone, secondDone} {
		select {
		case accepted[index] = <-done:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	first, replayed := accepted[0].result, accepted[1].result
	if accepted[0].err != nil || accepted[1].err != nil || first.Status != 202 || replayed.Status != first.Status || !bytes.Equal(first.Body, replayed.Body) {
		t.Fatalf("concurrent results=%+v, want identical accepted response", accepted)
	}
	var concurrentCommands, concurrentAudits, concurrentReceipts int
	if err := fixture.harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_commands), (SELECT count(*) FROM audit_events WHERE event_type='mdm.declarative.enablement-requested'), (SELECT count(*) FROM mdm_declaration_operator_receipts)`).Scan(&concurrentCommands, &concurrentAudits, &concurrentReceipts); err != nil {
		t.Fatal(err)
	}
	if concurrentCommands != 1 || concurrentAudits != 1 || concurrentReceipts != 1 {
		t.Fatalf("concurrent commands=%d audits=%d receipts=%d, want one each", concurrentCommands, concurrentAudits, concurrentReceipts)
	}
	var firstResponse struct {
		CommandUUID string `json:"commandUuid"`
		Token       string `json:"declarationsToken"`
		Newly       bool   `json:"newlyEnabled"`
	}
	if err := json.Unmarshal(first.Body, &firstResponse); err != nil || !firstResponse.Newly {
		t.Fatalf("first enable response=%s err=%v, want newlyEnabled=true", first.Body, err)
	}
	var enabledAtBefore time.Time
	var enabledByBefore string
	if err := fixture.harness.ApplicationPool().QueryRow(ctx, `SELECT enabled_at, enabled_by FROM mdm_enrolment_declarative_state WHERE enrolment_id=$1`, fixture.enrolmentA).Scan(&enabledAtBefore, &enabledByBefore); err != nil {
		t.Fatal(err)
	}
	engine := NewPostgresEngine(fixture.harness.ApplicationPool(), false)
	declarationID, err := engine.Save(ctx, SaveRequest{DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: "com.example.enable-replay", Payload: []byte(`{"StandardConfigurations":[]}`), EnrolmentIDs: []uuid.UUID{fixture.enrolmentA}})
	if err != nil {
		t.Fatalf("manifest change before new enable key: %v", err)
	}
	beforeReplay := operatorEffects(t, fixture)
	reconstructed := newOperatorFixtureService(fixture)
	replayed, err = reconstructed.Enable(ctx, fixture.session, fixture.enrolmentA.String(), "operator-enable-replay-key")
	if err != nil || replayed.Status != first.Status || !bytes.Equal(replayed.Body, first.Body) {
		t.Fatalf("reconstructed service replay after manifest change=%+v err=%v, want original receipt", replayed, err)
	}
	if _, err := reconstructed.Enable(ctx, fixture.session, uuid.NewString(), "operator-enable-replay-key"); !errors.Is(err, ErrOperatorConflict) {
		t.Fatalf("same-key target mismatch=%v, want conflict", err)
	}
	if _, err := reconstructed.Assign(ctx, fixture.session, declarationID.String(), fixture.enrolmentA.String(), "operator-enable-replay-key"); !errors.Is(err, ErrOperatorConflict) {
		t.Fatalf("same-key route mismatch=%v, want conflict", err)
	}
	requireOperatorEffectsUnchanged(t, fixture, beforeReplay)
	second, err := service.Enable(ctx, fixture.session, fixture.enrolmentA.String(), "operator-enable-new-key")
	if err != nil || second.Status != 202 {
		t.Fatalf("new-key enable=%#v err=%v, want accepted sync", second, err)
	}
	var secondResponse struct {
		CommandUUID string `json:"commandUuid"`
		Token       string `json:"declarationsToken"`
		Newly       bool   `json:"newlyEnabled"`
	}
	if err := json.Unmarshal(second.Body, &secondResponse); err != nil || secondResponse.Newly || secondResponse.CommandUUID == firstResponse.CommandUUID || secondResponse.Token == firstResponse.Token {
		t.Fatalf("new-key enable response=%s err=%v, want new command/current token/newlyEnabled=false", second.Body, err)
	}
	var enabledAtAfter time.Time
	var enabledByAfter string
	if err := fixture.harness.ApplicationPool().QueryRow(ctx, `SELECT enabled_at, enabled_by FROM mdm_enrolment_declarative_state WHERE enrolment_id=$1`, fixture.enrolmentA).Scan(&enabledAtAfter, &enabledByAfter); err != nil {
		t.Fatal(err)
	}
	if !enabledAtAfter.Equal(enabledAtBefore) || enabledByAfter != enabledByBefore {
		t.Fatalf("existing declarative state changed: before=%s/%q after=%s/%q", enabledAtBefore, enabledByBefore, enabledAtAfter, enabledByAfter)
	}
	var commands, receipts, audits int
	if err := fixture.harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_commands), (SELECT count(*) FROM mdm_declaration_operator_receipts), (SELECT count(*) FROM audit_events WHERE event_type='mdm.declarative.enablement-requested')`).Scan(&commands, &receipts, &audits); err != nil {
		t.Fatal(err)
	}
	if commands != 2 || receipts != 2 || audits != 2 {
		t.Fatalf("replay/new-key effects commands=%d receipts=%d audits=%d, want two each", commands, receipts, audits)
	}
}

func TestOperatorServiceAuthorizesFreshOperationsCreate(t *testing.T) {
	t.Parallel()
	fixture := newOperatorFixture(t, false)
	service := newOperatorFixtureService(fixture)
	if err := service.AuthorizeMutation(context.Background(), fixture.session); err != nil {
		t.Fatalf("fresh OperationsCreate authority = %v, want success", err)
	}
}

func TestOperatorServiceDoesNotPretendToWorkWithoutConfiguration(t *testing.T) {
	t.Parallel()
	service := &OperatorService{}
	if _, err := service.Enable(context.Background(), auth.Session{}, "11111111-1111-4111-8111-111111111111", "unconfigured-key"); !errors.Is(err, ErrOperatorUnavailable) {
		t.Fatalf("unconfigured Enable() error=%v, want ErrOperatorUnavailable", err)
	}
}

type operatorManifestSnapshotRow struct {
	token    string
	manifest []byte
}

func operatorManifestSnapshot(t *testing.T, fixture operatorFixture, enrolmentIDs []uuid.UUID) map[uuid.UUID]operatorManifestSnapshotRow {
	t.Helper()
	ctx := context.Background()
	result := make(map[uuid.UUID]operatorManifestSnapshotRow, len(enrolmentIDs))
	for _, enrolmentID := range enrolmentIDs {
		var token string
		var manifest []byte
		if err := fixture.harness.ApplicationPool().QueryRow(ctx, `SELECT declarations_token, manifest FROM mdm_enrolment_declaration_manifests WHERE enrolment_id=$1`, enrolmentID).Scan(&token, &manifest); err != nil {
			t.Fatal(err)
		}
		result[enrolmentID] = operatorManifestSnapshotRow{token: token, manifest: append([]byte(nil), manifest...)}
	}
	return result
}
