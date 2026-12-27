package declarative

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

type syncOperatorResponse struct {
	EnrolmentID       string `json:"enrolmentId"`
	CommandUUID       string `json:"commandUuid"`
	RequestedAt       string `json:"requestedAt"`
	DeclarationsToken string `json:"declarationsToken"`
	State             string `json:"state"`
}

func prepareOperatorSyncFixture(t *testing.T, withDeclaration bool) (operatorFixture, *OperatorService) {
	t.Helper()
	fixture := newOperatorFixture(t, false)
	if withDeclaration {
		seedOperatorDeclaration(t, fixture)
	}
	if err := NewPostgresEngine(fixture.harness.ApplicationPool(), false).Enable(context.Background(), fixture.enrolmentA, fixture.session.UserID); err != nil {
		t.Fatalf("enable declarative state for sync: %v", err)
	}
	return fixture, newOperatorFixtureService(fixture)
}

func syncResponse(t *testing.T, body []byte) syncOperatorResponse {
	t.Helper()
	var response syncOperatorResponse
	if err := json.Unmarshal(body, &response); err != nil {
		t.Fatalf("decode sync response %s: %v", body, err)
	}
	return response
}

func assertSyncResponse(t *testing.T, fixture operatorFixture, result OperatorResult, token string) syncOperatorResponse {
	t.Helper()
	if result.Status != 202 || !json.Valid(result.Body) {
		t.Fatalf("sync result=%#v, want accepted JSON", result)
	}
	response := syncResponse(t, result.Body)
	if response.EnrolmentID != fixture.enrolmentA.String() || !canonicalNonzeroSyncUUID(response.CommandUUID) || response.RequestedAt == "" || response.DeclarationsToken != token || response.State != "queued" {
		t.Fatalf("sync response=%#v, want enrolment=%s token=%s", response, fixture.enrolmentA, token)
	}
	return response
}

func canonicalNonzeroSyncUUID(value string) bool {
	id, err := uuid.Parse(value)
	return err == nil && id != uuid.Nil && id.String() == value
}

func currentSyncToken(t *testing.T, fixture operatorFixture) string {
	t.Helper()
	var token string
	if err := fixture.harness.ApplicationPool().QueryRow(context.Background(), `SELECT declarations_token FROM mdm_enrolment_declaration_manifests WHERE enrolment_id=$1`, fixture.enrolmentA).Scan(&token); err != nil {
		t.Fatal(err)
	}
	return token
}

func assertSyncCommand(t *testing.T, fixture operatorFixture, response syncOperatorResponse, expectedToken string) {
	t.Helper()
	requestedAt, err := time.Parse(time.RFC3339, response.RequestedAt)
	if err != nil {
		t.Fatalf("parse sync requestedAt %q: %v", response.RequestedAt, err)
	}
	var rawPayload []byte
	var position int
	var commands, queue int
	if err := fixture.harness.ApplicationPool().QueryRow(context.Background(), `SELECT command.raw_payload, queue_entry.queue_position,
		(SELECT count(*) FROM mdm_commands WHERE command_uuid=$1),
		(SELECT count(*) FROM mdm_enrolment_queue WHERE enrolment_id=$2)
		FROM mdm_commands AS command
		JOIN mdm_enrolment_queue AS queue_entry ON queue_entry.command_id=command.id
		WHERE command.command_uuid=$1 AND queue_entry.enrolment_id=$2`, response.CommandUUID, fixture.enrolmentA).Scan(&rawPayload, &position, &commands, &queue); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(rawPayload, declarativeManagementCommandPayload(uuid.MustParse(response.CommandUUID), expectedToken, requestedAt)) {
		t.Fatalf("sync raw payload=%s, want frozen encoder output", rawPayload)
	}
	if commands != 1 || queue != 1 || position != 1 {
		t.Fatalf("sync commands=%d queue=%d position=%d, want one command and queue row at position 1", commands, queue, position)
	}
	var dispatch, audits, outbox, receipts int
	if err := fixture.harness.ApplicationPool().QueryRow(context.Background(), `SELECT
		(SELECT count(*) FROM mdm_push_dispatch WHERE enrolment_id=$1),
		(SELECT count(*) FROM audit_events WHERE event_type='mdm.declarative.sync-requested' AND subject_id=$1),
		(SELECT count(*) FROM outbox_events),
		(SELECT count(*) FROM mdm_declaration_operator_receipts WHERE operation='sync')`, fixture.enrolmentA).Scan(&dispatch, &audits, &outbox, &receipts); err != nil {
		t.Fatal(err)
	}
	if dispatch != 1 || audits != 1 || outbox != 1 || receipts != 1 {
		t.Fatalf("sync effects dispatch=%d audits=%d outbox=%d receipts=%d, want one each", dispatch, audits, outbox, receipts)
	}
	var storedStatus int
	var storedBody []byte
	if err := fixture.harness.ApplicationPool().QueryRow(context.Background(), `SELECT response_status, response_json FROM mdm_declaration_operator_receipts WHERE operation='sync'`).Scan(&storedStatus, &storedBody); err != nil {
		t.Fatal(err)
	}
	if storedStatus != 202 || !bytes.Equal(storedBody, responseBody(response)) {
		t.Fatalf("stored sync receipt status=%d body=%s, want exact response body=%s", storedStatus, storedBody, responseBody(response))
	}
	var auditData []byte
	if err := fixture.harness.ApplicationPool().QueryRow(context.Background(), `SELECT data FROM audit_events WHERE event_type='mdm.declarative.sync-requested' AND subject_id=$1`, fixture.enrolmentA).Scan(&auditData); err != nil {
		t.Fatal(err)
	}
	var gotAudit, wantAudit map[string]any
	if err := json.Unmarshal(auditData, &gotAudit); err != nil {
		t.Fatalf("decode sync audit data=%s: %v", auditData, err)
	}
	wantAudit = map[string]any{"schemaVersion": float64(1), "commandUuid": response.CommandUUID, "declarationsToken": expectedToken}
	if !reflect.DeepEqual(gotAudit, wantAudit) {
		t.Fatalf("sync audit data=%s, want %#v", auditData, wantAudit)
	}
}

func responseBody(response syncOperatorResponse) []byte {
	body, _ := json.Marshal(response)
	return body
}

func TestOperatorSyncPersistsCurrentManifestAndExactEffects(t *testing.T) {
	t.Parallel()
	fixture, service := prepareOperatorSyncFixture(t, true)
	token := currentSyncToken(t, fixture)
	result, err := service.Sync(context.Background(), fixture.session, fixture.enrolmentA.String(), "operator-sync-exact-key")
	if err != nil {
		t.Fatalf("sync = %#v, %v", result, err)
	}
	response := assertSyncResponse(t, fixture, result, token)
	assertSyncCommand(t, fixture, response, token)
}

func TestSettlementReusesUndeliveredOperatorSync(t *testing.T) {
	t.Parallel()
	fixture, service := prepareOperatorSyncFixture(t, false)
	ctx := t.Context()
	pool := fixture.harness.ApplicationPool()
	engine := NewPostgresEngine(pool, false)
	id := fixture.enrolmentA
	token := currentSyncToken(t, fixture)
	result, err := service.Sync(ctx, fixture.session, id.String(), "operator-sync-settlement-key")
	if err != nil {
		t.Fatal(err)
	}
	original := assertSyncResponse(t, fixture, result, token)
	assertQueue := func(wantCount int) {
		t.Helper()
		var count, originalCount int
		var marked bool
		if err := pool.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE command.command_uuid=$2),
 (SELECT manifest_recompute_failed_at IS NOT NULL FROM mdm_declaration_status_ingest WHERE enrolment_id=$1)
FROM mdm_enrolment_queue queue JOIN mdm_commands command ON command.id=queue.command_id
WHERE queue.enrolment_id=$1 AND queue.state='queued' AND command.request_type='DeclarativeManagement'`, id, original.CommandUUID).Scan(&count, &originalCount, &marked); err != nil {
			t.Fatal(err)
		}
		if count != wantCount || originalCount != 1 || marked {
			t.Fatalf("queued syncs=%d (want %d), original still queued=%d, marker still set=%t", count, wantCount, originalCount, marked)
		}
	}
	seedMissedOperatorSyncEvaluation(ctx, t, fixture)
	if err := engine.Enable(ctx, id, fixture.session.UserID); err != nil {
		t.Fatal(err)
	}
	assertQueue(1)

	// The same command cannot cover a different token, and automatic
	// settlement must not remove an operator's queued command.
	if _, err := engine.Save(ctx, SaveRequest{DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: "com.example.sync-settlement", Payload: []byte(`{"StandardConfigurations":[]}`), EnrolmentIDs: []uuid.UUID{id}}); err != nil {
		t.Fatal(err)
	}
	if currentSyncToken(t, fixture) == token {
		t.Fatal("manifest change did not produce a new token")
	}
	assertQueue(2)

	// Retain the old queue artificially so this tests generation matching,
	// independently of Authenticate's ordinary queue clear.
	if _, err := fixture.harness.MigrationPool().Exec(ctx, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, id); err != nil {
		t.Fatal(err)
	}
	seedMissedOperatorSyncEvaluation(ctx, t, fixture)
	if err := engine.Enable(ctx, id, fixture.session.UserID); err != nil {
		t.Fatal(err)
	}
	assertQueue(3)
}

func TestSettlementLeavesUnattributedLegacyCommandIndependent(t *testing.T) {
	t.Parallel()
	fixture, service := prepareOperatorSyncFixture(t, true)
	ctx := t.Context()
	pool := fixture.harness.ApplicationPool()
	id := fixture.enrolmentA
	token := currentSyncToken(t, fixture)

	// The legacy queue shape has the same token but no coverage row. Its
	// earlier position must not make it eligible or give settlement custody.
	legacy := uuid.New()
	now := time.Now().UTC()
	payload := declarativeManagementCommandPayload(legacy, token, now)
	if err := mdmcommand.NewPostgresQueue(pool).Enqueue(ctx, commandorigin.Automatic("fixture"), mdmcommand.QueueCommand{
		EnrolmentID: id, UUID: legacy.String(), RequestType: "DeclarativeManagement", Raw: payload, ExpiresAt: now.Add(mdmcommand.DefaultCommandTTL),
	}); err != nil {
		t.Fatal(err)
	}
	result, err := service.Sync(ctx, fixture.session, id.String(), "operator-sync-after-unattributed-key")
	if err != nil {
		t.Fatal(err)
	}
	current := assertSyncResponse(t, fixture, result, token)
	seedMissedOperatorSyncEvaluation(ctx, t, fixture)
	if err := NewPostgresEngine(pool, false).Enable(ctx, id, fixture.session.UserID); err != nil {
		t.Fatal(err)
	}

	var legacyPayload []byte
	var legacyPosition, currentPosition, count int
	var legacyCovered, currentCoversDuty bool
	if err := pool.QueryRow(ctx, `SELECT legacy_command.raw_payload, legacy_queue.queue_position, current_queue.queue_position,
 (SELECT count(*) FROM mdm_enrolment_queue WHERE enrolment_id=$1),
 EXISTS (SELECT 1 FROM mdm_automatic_declarative_sync_coverage WHERE queue_id=legacy_queue.id),
 EXISTS (SELECT 1 FROM mdm_automatic_declarative_syncs duty
   JOIN mdm_automatic_declarative_sync_coverage coverage
     ON coverage.queue_id=duty.queue_id AND coverage.enrolment_id=duty.enrolment_id
     AND coverage.authentication_generation=duty.authentication_generation AND coverage.declarations_token=duty.declarations_token
   JOIN mdm_enrolments enrolment ON enrolment.id=duty.enrolment_id
   JOIN mdm_devices device ON device.device_channel_id=enrolment.device_channel_id
   WHERE duty.enrolment_id=$1 AND duty.queue_id=current_queue.id AND duty.declarations_token=$4
     AND duty.authentication_generation=device.authentication_generation AND NOT duty.observed)
FROM mdm_enrolment_queue legacy_queue JOIN mdm_commands legacy_command ON legacy_command.id=legacy_queue.command_id
JOIN mdm_enrolment_queue current_queue ON current_queue.enrolment_id=legacy_queue.enrolment_id
JOIN mdm_commands current_command ON current_command.id=current_queue.command_id
WHERE legacy_queue.enrolment_id=$1 AND legacy_command.command_uuid=$2 AND current_command.command_uuid=$3
  AND legacy_queue.state='queued' AND current_queue.state='queued'`, id, legacy.String(), current.CommandUUID, token).
		Scan(&legacyPayload, &legacyPosition, &currentPosition, &count, &legacyCovered, &currentCoversDuty); err != nil {
		t.Fatal(err)
	}
	if count != 2 || legacyPosition != 1 || currentPosition != 2 || !bytes.Equal(legacyPayload, payload) || legacyCovered || !currentCoversDuty {
		t.Fatalf("settlement queue size=%d positions legacy=%d current=%d legacy payload unchanged=%t legacy covered=%t current covers duty=%t",
			count, legacyPosition, currentPosition, bytes.Equal(legacyPayload, payload), legacyCovered, currentCoversDuty)
	}
}

func seedMissedOperatorSyncEvaluation(ctx context.Context, t *testing.T, fixture operatorFixture) {
	t.Helper()
	report := seedCapabilityReport(ctx, t, fixture.harness, fixture.enrolmentA)
	if _, err := fixture.harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_declaration_status_ingest(enrolment_id,last_report_id,last_report_at,manifest_recompute_failed_at,authentication_generation)
SELECT enrolment_id,id,received_at,clock_timestamp(),authentication_generation FROM mdm_declaration_status_reports WHERE id=$1
ON CONFLICT (enrolment_id) DO UPDATE SET last_report_id=EXCLUDED.last_report_id,last_report_at=EXCLUDED.last_report_at,
 manifest_recompute_failed_at=EXCLUDED.manifest_recompute_failed_at,authentication_generation=EXCLUDED.authentication_generation`, report); err != nil {
		t.Fatal(err)
	}
}

func TestOperatorSyncEqualReplayPreservesCommittedResponseAfterManifestChange(t *testing.T) {
	t.Parallel()
	fixture, service := prepareOperatorSyncFixture(t, true)
	ctx := context.Background()
	first, err := service.Sync(ctx, fixture.session, fixture.enrolmentA.String(), "operator-sync-replay-key")
	if err != nil {
		t.Fatal(err)
	}
	firstResponse := assertSyncResponse(t, fixture, first, currentSyncToken(t, fixture))
	if _, err := NewPostgresEngine(fixture.harness.ApplicationPool(), false).Save(ctx, SaveRequest{
		DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: "com.example.sync-replay-change",
		Payload: []byte(`{"StandardConfigurations":["changed-after-sync"]}`), EnrolmentIDs: []uuid.UUID{fixture.enrolmentA},
	}); err != nil {
		t.Fatalf("change manifest after sync: %v", err)
	}
	if current := currentSyncToken(t, fixture); current == firstResponse.DeclarationsToken {
		t.Fatal("manifest token did not change before replay")
	}
	before := operatorEffects(t, fixture)
	replayed, err := service.Sync(ctx, fixture.session, fixture.enrolmentA.String(), "operator-sync-replay-key")
	if err != nil || replayed.Status != first.Status || !bytes.Equal(replayed.Body, first.Body) {
		t.Fatalf("equal sync replay=%#v err=%v, want exact original response", replayed, err)
	}
	replayedResponse := syncResponse(t, replayed.Body)
	if replayedResponse.DeclarationsToken != firstResponse.DeclarationsToken {
		t.Fatalf("replayed token=%s, want historical token=%s", replayedResponse.DeclarationsToken, firstResponse.DeclarationsToken)
	}
	requireOperatorEffectsUnchanged(t, fixture, before)
	if _, err := service.Sync(ctx, fixture.session, uuid.NewString(), "operator-sync-replay-key"); !errors.Is(err, ErrOperatorConflict) {
		t.Fatalf("same key on another enrolment=%v, want conflict", err)
	}
}

func TestOperatorSyncConcurrentEqualReplayCreatesOneEffectSet(t *testing.T) {
	t.Parallel()
	fixture := newOperatorFixture(t, false)
	seedOperatorDeclaration(t, fixture)
	if err := NewPostgresEngine(fixture.harness.ApplicationPool(), false).Enable(context.Background(), fixture.enrolmentA, fixture.session.UserID); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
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
		result, err := firstService.Sync(ctx, fixture.session, fixture.enrolmentA.String(), "operator-sync-concurrent-key")
		firstDone <- outcome{result: result, err: err}
	}()
	select {
	case <-appending:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	go func() {
		result, err := newOperatorFixtureService(fixture).Sync(ctx, fixture.session, fixture.enrolmentA.String(), "operator-sync-concurrent-key")
		secondDone <- outcome{result: result, err: err}
	}()
	waitOperatorCondition(ctx, t, func() bool {
		var waiting bool
		if err := fixture.harness.AdminPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND usename='brewmdm_app' AND wait_event_type='Lock')`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		return waiting
	})
	release <- struct{}{}
	firstOutcome, secondOutcome := <-firstDone, <-secondDone
	if firstOutcome.err != nil || secondOutcome.err != nil || firstOutcome.result.Status != 202 || secondOutcome.result.Status != 202 || !bytes.Equal(firstOutcome.result.Body, secondOutcome.result.Body) {
		t.Fatalf("concurrent sync outcomes=%#v/%#v, want identical accepted responses", firstOutcome, secondOutcome)
	}
	var commands, queues, dispatch, audits, receipts int
	if err := fixture.harness.ApplicationPool().QueryRow(ctx, `SELECT
		(SELECT count(*) FROM mdm_commands), (SELECT count(*) FROM mdm_enrolment_queue),
		(SELECT count(*) FROM mdm_push_dispatch),
		(SELECT count(*) FROM audit_events WHERE event_type='mdm.declarative.sync-requested'),
		(SELECT count(*) FROM mdm_declaration_operator_receipts WHERE operation='sync')`).Scan(&commands, &queues, &dispatch, &audits, &receipts); err != nil {
		t.Fatal(err)
	}
	if commands != 1 || queues != 1 || dispatch != 1 || audits != 1 || receipts != 1 {
		t.Fatalf("concurrent sync effects commands=%d queues=%d dispatch=%d audits=%d receipts=%d, want one each", commands, queues, dispatch, audits, receipts)
	}
}

func TestOperatorSyncSerializesWithManifestMutationInBothCommitOrders(t *testing.T) {
	t.Parallel()
	t.Run("manifest mutation commits first", func(t *testing.T) {
		fixture, service := prepareOperatorSyncFixture(t, true)
		ctx := context.Background()
		if _, err := NewPostgresEngine(fixture.harness.ApplicationPool(), false).Save(ctx, SaveRequest{
			DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: "com.example.sync-mutation-first",
			Payload: []byte(`{"StandardConfigurations":["mutation-first"]}`), EnrolmentIDs: []uuid.UUID{fixture.enrolmentA},
		}); err != nil {
			t.Fatal(err)
		}
		token := currentSyncToken(t, fixture)
		result, err := service.Sync(ctx, fixture.session, fixture.enrolmentA.String(), "operator-sync-after-mutation-key")
		if err != nil {
			t.Fatal(err)
		}
		response := assertSyncResponse(t, fixture, result, token)
		assertSyncCommand(t, fixture, response, token)
	})

	t.Run("sync commits first", func(t *testing.T) {
		fixture, _ := prepareOperatorSyncFixture(t, true)
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		beforeMutation := currentSyncToken(t, fixture)
		appending, release := make(chan struct{}), make(chan struct{})
		defer close(release)
		blockedService := NewOperatorService(fixture.harness.ApplicationPool(), operatorAppenderFunc(func(ctx context.Context, tx audit.Transaction, entry audit.Entry) error {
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
		syncDone := make(chan outcome, 1)
		go func() {
			result, err := blockedService.Sync(ctx, fixture.session, fixture.enrolmentA.String(), "operator-sync-before-mutation-key")
			syncDone <- outcome{result: result, err: err}
		}()
		select {
		case <-appending:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		mutationDone := make(chan error, 1)
		go func() {
			_, err := NewPostgresEngine(fixture.harness.ApplicationPool(), false).Save(ctx, SaveRequest{
				DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: "com.example.sync-after-first",
				Payload: []byte(`{"StandardConfigurations":["mutation-after-sync"]}`), EnrolmentIDs: []uuid.UUID{fixture.enrolmentA},
			})
			mutationDone <- err
		}()
		waitOperatorCondition(ctx, t, func() bool {
			var waiting bool
			if err := fixture.harness.AdminPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND usename='brewmdm_app' AND wait_event_type='Lock')`).Scan(&waiting); err != nil {
				t.Fatal(err)
			}
			return waiting
		})
		release <- struct{}{}
		if err := <-mutationDone; err != nil {
			t.Fatalf("mutation after sync: %v", err)
		}
		syncResult := <-syncDone
		if syncResult.err != nil {
			t.Fatalf("sync before mutation: %v", syncResult.err)
		}
		syncResponse := syncResponse(t, syncResult.result.Body)
		requestedAt, err := time.Parse(time.RFC3339, syncResponse.RequestedAt)
		if err != nil {
			t.Fatal(err)
		}
		var rawPayload []byte
		if err := fixture.harness.ApplicationPool().QueryRow(ctx, `SELECT raw_payload FROM mdm_commands ORDER BY created_at LIMIT 1`).Scan(&rawPayload); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(rawPayload, declarativeManagementCommandPayload(uuid.MustParse(syncResponse.CommandUUID), beforeMutation, requestedAt)) {
			t.Fatalf("sync command payload=%s, want historical token %s", rawPayload, beforeMutation)
		}
		if current := currentSyncToken(t, fixture); current == beforeMutation {
			t.Fatal("manifest mutation after sync did not advance the token")
		}
	})
}

func TestOperatorSyncRefusesNeverEnabledDisabledAndCheckedOutTargetsWithoutEffects(t *testing.T) {
	t.Parallel()
	for _, candidate := range []struct {
		name      string
		prepare   func(context.Context, operatorFixture) error
		withState bool
	}{
		{name: "never enabled", withState: false},
		{name: "disabled", withState: true, prepare: func(ctx context.Context, fixture operatorFixture) error {
			_, err := fixture.harness.AdminPool().Exec(ctx, `UPDATE mdm_enrolments SET enabled=false, token_update_tally=0, topic=NULL, push_magic=NULL, token_hex=NULL WHERE id=$1`, fixture.enrolmentA)
			return err
		}},
		{name: "checked out", withState: true, prepare: func(ctx context.Context, fixture operatorFixture) error {
			_, err := fixture.harness.AdminPool().Exec(ctx, `UPDATE mdm_enrolments SET checked_out=true WHERE id=$1`, fixture.enrolmentA)
			return err
		}},
	} {
		candidate := candidate
		t.Run(candidate.name, func(t *testing.T) {
			fixture := newOperatorFixture(t, false)
			if candidate.withState {
				if err := NewPostgresEngine(fixture.harness.ApplicationPool(), false).Enable(context.Background(), fixture.enrolmentA, fixture.session.UserID); err != nil {
					t.Fatal(err)
				}
			}
			if candidate.prepare != nil {
				if err := candidate.prepare(context.Background(), fixture); err != nil {
					t.Fatal(err)
				}
			}
			before := operatorEffects(t, fixture)
			if _, err := newOperatorFixtureService(fixture).Sync(context.Background(), fixture.session, fixture.enrolmentA.String(), "operator-sync-no-effect-"+strings.ReplaceAll(candidate.name, " ", "-")); !errors.Is(err, ErrOperatorConflict) {
				t.Fatalf("sync error=%v, want conflict", err)
			}
			requireOperatorEffectsUnchanged(t, fixture, before)
		})
	}
}

func TestOperatorSyncAuditFailureRollsBackAndPermitsSameKeyRetry(t *testing.T) {
	t.Parallel()
	fixture, _ := prepareOperatorSyncFixture(t, true)
	ctx := context.Background()
	before := operatorEffects(t, fixture)
	appends := 0
	failing := NewOperatorService(fixture.harness.ApplicationPool(), operatorAppenderFunc(func(ctx context.Context, tx audit.Transaction, entry audit.Entry) error {
		if err := audit.NewPostgresAppender().Append(ctx, tx, entry); err != nil {
			return err
		}
		appends++
		return errors.New("injected sync audit failure after real append")
	}), false)
	const key = "operator-sync-audit-rollback-key"
	if _, err := failing.Sync(ctx, fixture.session, fixture.enrolmentA.String(), key); !errors.Is(err, ErrOperatorUnavailable) || appends != 1 {
		t.Fatalf("failed sync error=%v appends=%d, want unavailable after one append", err, appends)
	}
	requireOperatorEffectsUnchanged(t, fixture, before)
	result, err := newOperatorFixtureService(fixture).Sync(ctx, fixture.session, fixture.enrolmentA.String(), key)
	if err != nil || result.Status != 202 {
		t.Fatalf("same-key retry result=%#v err=%v, want accepted", result, err)
	}
	if got := countSyncEffects(t, fixture); got != 1 {
		t.Fatalf("successful retry sync effect count=%d, want 1", got)
	}
}

func TestOperatorSyncReceiptFailureRollsBackAndPermitsSameKeyRetry(t *testing.T) {
	t.Parallel()
	fixture, _ := prepareOperatorSyncFixture(t, true)
	ctx := context.Background()
	before := operatorEffects(t, fixture)
	if _, err := fixture.harness.AdminPool().Exec(ctx, `CREATE FUNCTION operator_sync_receipt_failure() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'injected sync receipt failure'; END $$`); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.harness.AdminPool().Exec(ctx, `CREATE TRIGGER operator_sync_receipt_failure BEFORE INSERT ON mdm_declaration_operator_receipts FOR EACH ROW WHEN (NEW.operation = 'sync') EXECUTE FUNCTION operator_sync_receipt_failure()`); err != nil {
		t.Fatal(err)
	}
	const key = "operator-sync-receipt-rollback-key"
	if _, err := newOperatorFixtureService(fixture).Sync(ctx, fixture.session, fixture.enrolmentA.String(), key); !errors.Is(err, ErrOperatorUnavailable) {
		t.Fatalf("failed sync receipt insert error=%v, want unavailable", err)
	}
	requireOperatorEffectsUnchanged(t, fixture, before)
	if _, err := fixture.harness.AdminPool().Exec(ctx, `DROP TRIGGER operator_sync_receipt_failure ON mdm_declaration_operator_receipts; DROP FUNCTION operator_sync_receipt_failure()`); err != nil {
		t.Fatal(err)
	}
	result, err := newOperatorFixtureService(fixture).Sync(ctx, fixture.session, fixture.enrolmentA.String(), key)
	if err != nil || result.Status != 202 {
		t.Fatalf("same-key retry result=%#v err=%v, want accepted", result, err)
	}
	if got := countSyncEffects(t, fixture); got != 1 {
		t.Fatalf("successful retry sync effect count=%d, want 1", got)
	}
}

func countSyncEffects(t *testing.T, fixture operatorFixture) int {
	t.Helper()
	var count int
	if err := fixture.harness.ApplicationPool().QueryRow(context.Background(), `SELECT count(*) FROM mdm_declaration_operator_receipts WHERE operation='sync'`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

func TestOperatorSyncAuthorityMatrixAtDirectServiceBoundary(t *testing.T) {
	t.Parallel()
	for _, candidate := range []struct {
		name    string
		setup   func(context.Context, operatorFixture) error
		allowed bool
	}{
		{name: "owner", setup: func(context.Context, operatorFixture) error { return nil }, allowed: true},
		{name: "admin", setup: setSyncRole("admin"), allowed: true},
		{name: "operator", setup: setSyncRole("operator"), allowed: true},
		{name: "auditor", setup: setSyncRole("auditor")},
		{name: "session without an identity", setup: func(ctx context.Context, fixture operatorFixture) error {
			_, err := fixture.harness.AdminPool().Exec(ctx, `UPDATE sessions SET oidc_identity_id=NULL WHERE id=$1`, fixture.session.ID)
			return err
		}},
		// Declarative sync is routine (#1550): a day-old proof syncs.
		{name: "owner a day after sign-in", setup: func(ctx context.Context, fixture operatorFixture) error {
			_, err := fixture.harness.AdminPool().Exec(ctx, `UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 day' WHERE id=$1`, fixture.session.ID)
			return err
		}, allowed: true},
		{name: "disabled identity", setup: func(ctx context.Context, fixture operatorFixture) error {
			_, err := fixture.harness.AdminPool().Exec(ctx, `UPDATE oidc_identities SET state='disabled',disabled_at=clock_timestamp() WHERE id=(SELECT oidc_identity_id FROM sessions WHERE id=$1)`, fixture.session.ID)
			return err
		}},
		{name: "wrong scope", setup: func(ctx context.Context, fixture operatorFixture) error {
			_, err := fixture.harness.AdminPool().Exec(ctx, `UPDATE sessions SET scope='recovery', oidc_identity_id=NULL WHERE id=$1`, fixture.session.ID)
			return err
		}},
	} {
		candidate := candidate
		t.Run(candidate.name, func(t *testing.T) {
			fixture := newOperatorFixture(t, false)
			if err := seedOperatorSyncStateForTest(t, fixture); err != nil {
				t.Fatal(err)
			}
			if err := candidate.setup(context.Background(), fixture); err != nil {
				t.Fatal(err)
			}
			before := operatorEffects(t, fixture)
			result, err := newOperatorFixtureService(fixture).Sync(context.Background(), fixture.session, fixture.enrolmentA.String(), "operator-sync-authority-"+strings.ReplaceAll(candidate.name, " ", "-"))
			if candidate.allowed {
				if err != nil || result.Status != 202 {
					t.Fatalf("sync=%#v err=%v, want accepted", result, err)
				}
				return
			}
			if !errors.Is(err, ErrOperatorForbidden) {
				t.Fatalf("sync error=%v, want forbidden", err)
			}
			requireOperatorEffectsUnchanged(t, fixture, before)
		})
	}
}

func seedOperatorSyncStateForTest(t *testing.T, fixture operatorFixture) error {
	t.Helper()
	return NewPostgresEngine(fixture.harness.ApplicationPool(), false).Enable(context.Background(), fixture.enrolmentA, fixture.session.UserID)
}

func setSyncRole(role string) func(context.Context, operatorFixture) error {
	return func(ctx context.Context, fixture operatorFixture) error {
		_, err := fixture.harness.AdminPool().Exec(ctx, `UPDATE access_assignments SET role=$1 WHERE user_id=$2`, role, fixture.session.UserID)
		return err
	}
}

func TestOperatorSyncReplayRechecksFreshnessAfterReceiptLock(t *testing.T) {
	t.Parallel()
	fixture, service := prepareOperatorSyncFixture(t, true)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	const key = "operator-sync-receipt-lock-expiry-key"
	if _, err := service.Sync(ctx, fixture.session, fixture.enrolmentA.String(), key); err != nil {
		t.Fatal(err)
	}
	before := operatorEffects(t, fixture)
	blocker, err := fixture.harness.AdminPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = blocker.Rollback(context.Background()) }()
	digest := operatorIdempotencyDigest(uuid.MustParse(fixture.session.UserID), key)
	if err := mdmdb.New(blocker).LockMDMDeclarationOperatorReceipt(ctx, digest[:]); err != nil {
		t.Fatal(err)
	}
	var expiresAt time.Time
	if err := fixture.harness.AdminPool().QueryRow(ctx, `UPDATE sessions SET idle_expires_at=clock_timestamp()+interval '2 seconds' WHERE id=$1 RETURNING idle_expires_at`, fixture.session.ID).Scan(&expiresAt); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := service.Sync(ctx, fixture.session, fixture.enrolmentA.String(), key)
		done <- err
	}()
	blockerPID := blocker.Conn().PgConn().PID()
	waitOperatorCondition(ctx, t, func() bool {
		var waiting bool
		if err := fixture.harness.AdminPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE $1::int=ANY(pg_blocking_pids(pid)))`, blockerPID).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		return waiting
	})
	waitOperatorCondition(ctx, t, func() bool {
		var expired bool
		if err := fixture.harness.AdminPool().QueryRow(ctx, `SELECT clock_timestamp() >= $1`, expiresAt).Scan(&expired); err != nil {
			t.Fatal(err)
		}
		return expired
	})
	if err := blocker.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	// Sync is routine (#1550); the session idling out while the receipt is
	// blocked is what the recheck must still catch.
	if err := <-done; !errors.Is(err, ErrOperatorForbidden) {
		t.Fatalf("sync replay after the session idled out while receipt blocked=%v, want forbidden", err)
	}
	requireOperatorEffectsUnchanged(t, fixture, before)
}

func TestOperatorSyncRechecksFreshnessAfterTargetLock(t *testing.T) {
	t.Parallel()
	fixture, _ := prepareOperatorSyncFixture(t, true)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	blocker, err := fixture.harness.AdminPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = blocker.Rollback(context.Background()) }()
	if err := blocker.QueryRow(ctx, `SELECT id FROM mdm_enrolments WHERE id=$1 FOR UPDATE`, fixture.enrolmentA).Scan(&fixture.enrolmentA); err != nil {
		t.Fatal(err)
	}
	var expiresAt time.Time
	if err := fixture.harness.AdminPool().QueryRow(ctx, `UPDATE sessions SET idle_expires_at=clock_timestamp()+interval '2 seconds' WHERE id=$1 RETURNING idle_expires_at`, fixture.session.ID).Scan(&expiresAt); err != nil {
		t.Fatal(err)
	}
	before := operatorEffects(t, fixture)
	done := make(chan error, 1)
	go func() {
		_, err := newOperatorFixtureService(fixture).Sync(ctx, fixture.session, fixture.enrolmentA.String(), "operator-sync-target-lock-authority-key")
		done <- err
	}()
	blockerPID := blocker.Conn().PgConn().PID()
	waitOperatorCondition(ctx, t, func() bool {
		var waiting bool
		if err := fixture.harness.AdminPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE $1::int=ANY(pg_blocking_pids(pid)))`, blockerPID).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		return waiting
	})
	waitOperatorCondition(ctx, t, func() bool {
		var expired bool
		if err := fixture.harness.AdminPool().QueryRow(ctx, `SELECT clock_timestamp() >= $1`, expiresAt).Scan(&expired); err != nil {
			t.Fatal(err)
		}
		return expired
	})
	if err := blocker.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, ErrOperatorForbidden) {
		t.Fatalf("sync after the session idled out during the target wait=%v, want forbidden", err)
	}
	requireOperatorEffectsUnchanged(t, fixture, before)
}

// A parked or refused declaration sync is recovered by the same per-device
// declarative Sync the console offers as transport recovery: it queues a fresh
// command with a full delivery budget, audits the request, and leaves the
// parked row as history that the latest delivery no longer is.
func TestOperatorSyncAfterParkedSyncRestoresDeliveryBudget(t *testing.T) {
	t.Parallel()
	fixture, service := prepareOperatorSyncFixture(t, true)
	ctx := t.Context()
	pool := fixture.harness.ApplicationPool()
	id := fixture.enrolmentA
	token := currentSyncToken(t, fixture)

	first, err := service.Sync(ctx, fixture.session, id.String(), "operator-sync-parked-first-key")
	if err != nil {
		t.Fatal(err)
	}
	parkedResponse := assertSyncResponse(t, fixture, first, token)
	// The first command used its whole delivery budget and was parked.
	if tag, err := fixture.harness.MigrationPool().Exec(ctx, `UPDATE mdm_enrolment_queue queue SET state='parked',attempts=10,sent_at=clock_timestamp(),parked_at=clock_timestamp(),park_reason='expired',updated_at=clock_timestamp()
FROM mdm_commands command WHERE command.id=queue.command_id AND command.command_uuid=$1`, parkedResponse.CommandUUID); err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("park first sync: %v rows=%d", err, tag.RowsAffected())
	}

	second, err := service.Sync(ctx, fixture.session, id.String(), "operator-sync-parked-retry-key")
	if err != nil {
		t.Fatal(err)
	}
	retry := assertSyncResponse(t, fixture, second, token)
	if retry.CommandUUID == parkedResponse.CommandUUID {
		t.Fatal("retry reused the parked command instead of queueing a fresh one")
	}

	// The sweep that settles owed syncs must adopt the retry, not queue a third.
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := QueueOwedSyncTx(ctx, tx, id); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	rows, err := pool.Query(ctx, `SELECT command.command_uuid,queue.state,queue.attempts,queue.sent_at IS NULL
FROM mdm_enrolment_queue queue JOIN mdm_commands command ON command.id=queue.command_id
WHERE queue.enrolment_id=$1 AND command.request_type='DeclarativeManagement' ORDER BY queue.queue_position`, id)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	type delivery struct {
		command, state string
		attempts       int
		unsent         bool
	}
	var got []delivery
	for rows.Next() {
		var row delivery
		if err := rows.Scan(&row.command, &row.state, &row.attempts, &row.unsent); err != nil {
			t.Fatal(err)
		}
		got = append(got, row)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	want := []delivery{{parkedResponse.CommandUUID, "parked", 10, false}, {retry.CommandUUID, "queued", 0, true}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("declaration sync deliveries=%#v, want parked history then a fresh queued retry %#v", got, want)
	}
	var audits int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type='mdm.declarative.sync-requested' AND subject_id=$1 AND data->>'commandUuid'=$2`, id, retry.CommandUUID).Scan(&audits); err != nil || audits != 1 {
		t.Fatalf("retry audit rows=%d err=%v, want one", audits, err)
	}
}
