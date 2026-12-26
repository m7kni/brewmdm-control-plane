package endpointsecret

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	protocolsecret "github.com/m7kni/brewmdm-protocol/go/endpointsecret"
)

type allowEndpointSecrets struct{}

func (allowEndpointSecrets) AuthorizeFreshEndpointSecrets(context.Context, pgx.Tx, auth.Session) error {
	return nil
}

func (allowEndpointSecrets) AuthorizeEndpointSecrets(context.Context, pgx.Tx, auth.Session) error {
	return nil
}

func TestDeliveryRemainsAvailableAfterOperationStart(t *testing.T) {
	t.Parallel()
	harness, service, session, endpointID, keyID := endpointSecretFixture(t)
	ctx := context.Background()
	created, err := service.Set(ctx, session, SetInput{
		DisplayName:             "Started operation credential",
		EnvironmentVariableName: "BREWMDM_STARTED_OPERATION_MARKER",
		Value:                   "started-operation-secret",
		Targets:                 Target{EndpointIDs: []string{endpointID.String()}},
	})
	if err != nil {
		t.Fatalf("Set() error = %v", err)
	}
	correlation := seedSecretOperation(
		t,
		harness,
		endpointID,
		keyID,
		"12121212-1212-4212-8212-121212121212",
		"34343434-3434-4434-8434-343434343434",
		0x35,
	)
	markSecretOperationRunning(t, harness, endpointID, correlation)

	delivery, err := service.Deliver(ctx, endpointID.String(), correlation)
	if err != nil {
		t.Fatalf("Deliver() after start error = %v", err)
	}
	if delivery == nil || len(delivery.Bindings) != 1 ||
		delivery.Bindings[0].SecretID != created.ID {
		t.Fatalf("Deliver() after start = %#v", delivery)
	}
}

func TestRunningDeliveryReplayKeepsItsOriginalRevision(t *testing.T) {
	t.Parallel()
	harness, service, session, endpointID, keyID := endpointSecretFixture(t)
	ctx := context.Background()
	created, err := service.Set(ctx, session, SetInput{
		DisplayName:             "Replay-stable operation credential",
		EnvironmentVariableName: "BREWMDM_REPLAY_STABLE_MARKER",
		Value:                   "original-running-secret",
		Targets:                 Target{EndpointIDs: []string{endpointID.String()}},
	})
	if err != nil {
		t.Fatalf("Set() error = %v", err)
	}
	correlation := seedSecretOperation(
		t,
		harness,
		endpointID,
		keyID,
		"90909090-9090-4090-8090-909090909090",
		"abababab-abab-4bab-8bab-abababababab",
		0x37,
	)
	markSecretOperationRunning(t, harness, endpointID, correlation)

	first, err := service.Deliver(ctx, endpointID.String(), correlation)
	if err != nil || first == nil || len(first.Bindings) != 1 {
		t.Fatalf("Deliver(first) = %#v, %v", first, err)
	}
	if _, err := service.Rotate(ctx, session, created.ID, "rotated-running-secret"); err != nil {
		t.Fatalf("Rotate() error = %v", err)
	}
	replayed, err := service.Deliver(ctx, endpointID.String(), correlation)
	if err != nil || replayed == nil || len(replayed.Bindings) != 1 {
		t.Fatalf("Deliver(replay) = %#v, %v", replayed, err)
	}
	if replayed.DeliveryID != first.DeliveryID ||
		replayed.Bindings[0].RevisionID != first.Bindings[0].RevisionID ||
		replayed.Bindings[0].WrappedValue != first.Bindings[0].WrappedValue {
		t.Fatalf("running delivery replay changed its binding: first=%#v replay=%#v", first, replayed)
	}
}

func TestTerminalAttemptRejectsDeliveryAndReceipt(t *testing.T) {
	t.Parallel()
	harness, service, session, endpointID, keyID := endpointSecretFixture(t)
	ctx := context.Background()
	if _, err := service.Set(ctx, session, SetInput{
		DisplayName:             "Terminal operation credential",
		EnvironmentVariableName: "BREWMDM_TERMINAL_OPERATION_MARKER",
		Value:                   "terminal-operation-secret",
		Targets:                 Target{EndpointIDs: []string{endpointID.String()}},
	}); err != nil {
		t.Fatalf("Set() error = %v", err)
	}
	correlation := seedSecretOperation(
		t,
		harness,
		endpointID,
		keyID,
		"cdcdcdcd-cdcd-4dcd-8dcd-cdcdcdcdcdcd",
		"efefefef-efef-4fef-8fef-efefefefefef",
		0x38,
	)
	markSecretOperationRunning(t, harness, endpointID, correlation)
	delivery, err := service.Deliver(ctx, endpointID.String(), correlation)
	if err != nil || delivery == nil || len(delivery.Bindings) != 1 {
		t.Fatalf("Deliver() = %#v, %v", delivery, err)
	}
	receipt := receiptForDelivery(*delivery)
	markSecretOperationTerminal(t, harness, endpointID, correlation)

	if _, err := service.Deliver(ctx, endpointID.String(), correlation); !errors.Is(err, ErrConflict) {
		t.Fatalf("Deliver() after terminal error = %v, want ErrConflict", err)
	}
	if _, err := service.AcceptReceipt(ctx, endpointID.String(), receipt); !errors.Is(err, ErrConflict) {
		t.Fatalf("AcceptReceipt() after terminal error = %v, want ErrConflict", err)
	}
}

func TestReceiptRemainsAcceptableWhileOperationRuns(t *testing.T) {
	t.Parallel()
	harness, service, session, endpointID, keyID := endpointSecretFixture(t)
	ctx := context.Background()
	if _, err := service.Set(ctx, session, SetInput{
		DisplayName:             "Running operation credential",
		EnvironmentVariableName: "BREWMDM_RUNNING_OPERATION_MARKER",
		Value:                   "running-operation-secret",
		Targets:                 Target{EndpointIDs: []string{endpointID.String()}},
	}); err != nil {
		t.Fatalf("Set() error = %v", err)
	}
	correlation := seedSecretOperation(
		t,
		harness,
		endpointID,
		keyID,
		"56565656-5656-4656-8656-565656565656",
		"78787878-7878-4878-8878-787878787878",
		0x36,
	)
	markSecretOperationRunning(t, harness, endpointID, correlation)
	delivery, err := service.Deliver(ctx, endpointID.String(), correlation)
	if err != nil || delivery == nil || len(delivery.Bindings) != 1 {
		t.Fatalf("Deliver() = %#v, %v", delivery, err)
	}
	receipt := protocolsecret.ReceiptV1{
		SchemaID:          protocolsecret.ReceiptSchemaIDV1,
		ProtocolVersion:   1,
		OperationID:       delivery.OperationID,
		DeliveryAttemptID: delivery.DeliveryAttemptID,
		OfferDigest:       delivery.OfferDigest,
		DeliveryID:        delivery.DeliveryID,
		AcceptedAt:        1_786_542_900,
		Bindings: []protocolsecret.ReceiptBindingV1{{
			SecretID:                delivery.Bindings[0].SecretID,
			RevisionID:              delivery.Bindings[0].RevisionID,
			EnvironmentVariableName: delivery.Bindings[0].EnvironmentVariableName,
		}},
	}

	accepted, err := service.AcceptReceipt(ctx, endpointID.String(), receipt)
	if err != nil {
		t.Fatalf("AcceptReceipt() while running error = %v", err)
	}
	if accepted.DeliveryID != receipt.DeliveryID {
		t.Fatalf("AcceptReceipt() while running = %#v", accepted)
	}
}

func TestServiceWriteOnlyEncryptionRotationDeliveryReceiptDeleteAndAudit(t *testing.T) {
	t.Parallel()
	harness := startEndpointSecretSchema(t)
	ctx := context.Background()

	ownerID := uuid.MustParse("11111111-1111-4111-8111-111111111111")
	endpointID := uuid.MustParse("77777777-7777-4777-8777-777777777777")
	keyID := uuid.MustParse("88888888-8888-4888-8888-888888888888")
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`WITH person AS (INSERT INTO users(id) VALUES ($1) RETURNING id)
			INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, []any{ownerID}},
		{`INSERT INTO managed_endpoints (id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix) VALUES ($1,'Synthetic endpoint','test','active',$2,clock_timestamp(),'macos','/opt/homebrew')`, []any{endpointID, ownerID}},
		{`INSERT INTO device_keys (id,device_id,generation,public_key,status,created_at) VALUES ($1,$2,1,'synthetic-public-key','active',clock_timestamp())`, []any{keyID, endpointID}},
	} {
		if _, err := harness.MigrationPool().Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatalf("seed endpoint secret principals: %v", err)
		}
	}
	cipher, err := NewAESGCMCipher(syntheticDEKProvider{key: bytes.Repeat([]byte{0x79}, 32)}, bytes.NewReader(bytes.Repeat([]byte{0x42}, 4096)))
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewService(harness.ApplicationPool(), cipher, allowEndpointSecrets{})
	if err != nil {
		t.Fatal(err)
	}
	session := auth.Session{ID: "22222222-2222-4222-8222-222222222222", UserID: ownerID.String(), Scope: auth.GeneralSession}
	firstMarker := "BREWMDM_SYNTHETIC_FIRST_REVISION_79"
	secondMarker := "BREWMDM_SYNTHETIC_SECOND_REVISION_79"
	groupMarker := "BREWMDM_SYNTHETIC_GROUP_REVISION_79"
	created, err := service.Set(ctx, session, SetInput{DisplayName: "Synthetic registry credential", EnvironmentVariableName: "BREWMDM_TEST_MARKER", Value: firstMarker, Targets: Target{EndpointIDs: []string{endpointID.String()}}})
	if err != nil {
		t.Fatalf("Set() error = %v", err)
	}
	if encoded := mustJSON(t, created); strings.Contains(encoded, firstMarker) || strings.Contains(encoded, `"value"`) || strings.Contains(encoded, "ciphertext") {
		t.Fatalf("Set() view exposes secret material: %s", encoded)
	}
	assertAtRestAndAuditContainNoMarkers(t, harness, firstMarker, secondMarker)

	firstCorrelation := seedSecretOperation(t, harness, endpointID, keyID, "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", 0x31)
	firstDelivery, err := service.Deliver(ctx, endpointID.String(), firstCorrelation)
	if err != nil {
		t.Fatalf("Deliver(first) error = %v", err)
	}
	if firstDelivery == nil || len(firstDelivery.Bindings) != 1 || firstDelivery.Bindings[0].WrappedValue != firstMarker || firstDelivery.Bindings[0].RevisionID != *created.RevisionID {
		t.Fatalf("first delivery = %#v", firstDelivery)
	}
	receipt := protocolsecret.ReceiptV1{SchemaID: protocolsecret.ReceiptSchemaIDV1, ProtocolVersion: 1, OperationID: firstDelivery.OperationID, DeliveryAttemptID: firstDelivery.DeliveryAttemptID, OfferDigest: firstDelivery.OfferDigest, DeliveryID: firstDelivery.DeliveryID, AcceptedAt: 1_786_499_323, Bindings: []protocolsecret.ReceiptBindingV1{{SecretID: firstDelivery.Bindings[0].SecretID, RevisionID: firstDelivery.Bindings[0].RevisionID, EnvironmentVariableName: firstDelivery.Bindings[0].EnvironmentVariableName}}}
	if accepted, err := service.AcceptReceipt(ctx, endpointID.String(), receipt); err != nil || accepted.DeliveryID != receipt.DeliveryID {
		t.Fatalf("AcceptReceipt() = %#v, %v", accepted, err)
	}

	rotated, err := service.Rotate(ctx, session, created.ID, secondMarker)
	if err != nil {
		t.Fatalf("Rotate() error = %v", err)
	}
	if rotated.RevisionID == nil || *rotated.RevisionID == *created.RevisionID {
		t.Fatalf("rotation did not publish a fresh revision: before=%v after=%v", created.RevisionID, rotated.RevisionID)
	}
	secondCorrelation := seedSecretOperation(t, harness, endpointID, keyID, "cccccccc-cccc-4ccc-8ccc-cccccccccccc", "dddddddd-dddd-4ddd-8ddd-dddddddddddd", 0x32)
	secondDelivery, err := service.Deliver(ctx, endpointID.String(), secondCorrelation)
	if err != nil {
		t.Fatalf("Deliver(next operation) error = %v", err)
	}
	if secondDelivery == nil || secondDelivery.Bindings[0].WrappedValue != secondMarker || secondDelivery.Bindings[0].RevisionID != *rotated.RevisionID {
		t.Fatalf("next operation did not receive rotated revision: %#v", secondDelivery)
	}

	groupID := uuid.MustParse("99999999-9999-4999-8999-999999999999")
	groupStatements := []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO device_groups (id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES ($1,'Synthetic endpoint secret group',1,$2,clock_timestamp(),clock_timestamp())`, []any{groupID, ownerID}},
		{`INSERT INTO device_group_revisions (group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES ($1,1,'Synthetic endpoint secret group',decode(repeat('44',32),'hex'),$2,clock_timestamp())`, []any{groupID, ownerID}},
		{`INSERT INTO device_group_membership_spans (group_id,added_revision,endpoint_id) VALUES ($1,1,$2)`, []any{groupID, endpointID}},
	}
	groupTx, err := harness.MigrationPool().Begin(ctx)
	if err != nil {
		t.Fatalf("begin endpoint secret group seed: %v", err)
	}
	for _, statement := range groupStatements {
		if _, err := groupTx.Exec(ctx, statement.sql, statement.args...); err != nil {
			_ = groupTx.Rollback(ctx)
			t.Fatalf("seed endpoint secret group: %v", err)
		}
	}
	if err := groupTx.Commit(ctx); err != nil {
		t.Fatalf("commit endpoint secret group seed: %v", err)
	}
	groupSecret, err := service.Set(ctx, session, SetInput{DisplayName: "Synthetic group credential", EnvironmentVariableName: "BREWMDM_GROUP_TEST_MARKER", Value: groupMarker, Targets: Target{GroupIDs: []string{groupID.String()}}})
	if err != nil {
		t.Fatalf("Set(group target) error = %v", err)
	}
	groupCorrelation := seedSecretOperation(t, harness, endpointID, keyID, "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee", "ffffffff-ffff-4fff-8fff-ffffffffffff", 0x33)
	groupDelivery, err := service.Deliver(ctx, endpointID.String(), groupCorrelation)
	if err != nil {
		t.Fatalf("Deliver(group target) error = %v", err)
	}
	foundGroup := false
	for _, binding := range groupDelivery.Bindings {
		if binding.SecretID == groupSecret.ID && binding.WrappedValue == groupMarker {
			foundGroup = true
		}
	}
	if !foundGroup {
		t.Fatalf("group-targeted secret was not resolved through current membership: %#v", groupDelivery)
	}

	if err := service.Delete(ctx, session, created.ID); err != nil {
		t.Fatalf("Delete() error = %v", err)
	}
	if err := service.Delete(ctx, session, groupSecret.ID); err != nil {
		t.Fatalf("Delete(group target) error = %v", err)
	}
	actions := map[string]int{}
	rows, err := harness.ApplicationPool().Query(ctx, `SELECT action,count(*) FROM endpoint_secret_audit_events GROUP BY action`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var action string
		var count int
		if err := rows.Scan(&action, &count); err != nil {
			t.Fatal(err)
		}
		actions[action] = count
	}
	rows.Close()
	if actions["set"] != 2 || actions["rotate"] != 1 || actions["delete"] != 2 || actions["delivery"] != 4 {
		t.Fatalf("audit actions = %#v", actions)
	}
	assertAtRestAndAuditContainNoMarkers(t, harness, firstMarker, secondMarker, groupMarker)
}

func endpointSecretFixture(
	t *testing.T,
) (*testdb.Harness, *Service, auth.Session, uuid.UUID, uuid.UUID) {
	t.Helper()
	harness := startEndpointSecretSchema(t)
	ctx := context.Background()
	ownerID := uuid.MustParse("11111111-1111-4111-8111-111111111111")
	endpointID := uuid.MustParse("77777777-7777-4777-8777-777777777777")
	keyID := uuid.MustParse("88888888-8888-4888-8888-888888888888")
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`WITH person AS (INSERT INTO users(id) VALUES ($1) RETURNING id)
			INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, []any{ownerID}},
		{`INSERT INTO managed_endpoints (id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix) VALUES ($1,'Synthetic endpoint','test','active',$2,clock_timestamp(),'macos','/opt/homebrew')`, []any{endpointID, ownerID}},
		{`INSERT INTO device_keys (id,device_id,generation,public_key,status,created_at) VALUES ($1,$2,1,'synthetic-public-key','active',clock_timestamp())`, []any{keyID, endpointID}},
	} {
		if _, err := harness.MigrationPool().Exec(
			ctx,
			statement.sql,
			statement.args...,
		); err != nil {
			t.Fatalf("seed endpoint secret principals: %v", err)
		}
	}
	cipher, err := NewAESGCMCipher(
		syntheticDEKProvider{key: bytes.Repeat([]byte{0x79}, 32)},
		bytes.NewReader(bytes.Repeat([]byte{0x42}, 4096)),
	)
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewService(harness.ApplicationPool(), cipher, allowEndpointSecrets{})
	if err != nil {
		t.Fatal(err)
	}
	return harness, service, auth.Session{
		ID:     "22222222-2222-4222-8222-222222222222",
		UserID: ownerID.String(),
		Scope:  auth.GeneralSession,
	}, endpointID, keyID
}

func markSecretOperationRunning(
	t *testing.T,
	harness *testdb.Harness,
	endpointID uuid.UUID,
	correlation DeliveryCorrelation,
) {
	t.Helper()
	ctx := context.Background()
	if _, err := harness.MigrationPool().Exec(
		ctx,
		`UPDATE operation_delivery_attempts SET state='running' WHERE id=$1`,
		correlation.DeliveryAttemptID,
	); err != nil {
		t.Fatalf("start delivery attempt: %v", err)
	}
	if _, err := harness.MigrationPool().Exec(
		ctx,
		`UPDATE operation_targets SET state='running' WHERE operation_id=$1 AND endpoint_id=$2`,
		correlation.OperationID,
		endpointID,
	); err != nil {
		t.Fatalf("start operation target: %v", err)
	}
}

func markSecretOperationTerminal(
	t *testing.T,
	harness *testdb.Harness,
	endpointID uuid.UUID,
	correlation DeliveryCorrelation,
) {
	t.Helper()
	ctx := context.Background()
	tx, err := harness.MigrationPool().Begin(ctx)
	if err != nil {
		t.Fatalf("begin terminal transition: %v", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(
		ctx,
		`UPDATE operation_delivery_attempts SET state='completed',terminal_at=clock_timestamp(),terminal_disposition='succeeded' WHERE id=$1`,
		correlation.DeliveryAttemptID,
	); err != nil {
		t.Fatalf("complete delivery attempt: %v", err)
	}
	if _, err := tx.Exec(
		ctx,
		`UPDATE operation_targets SET state='succeeded',terminal_at=clock_timestamp(),terminal_disposition='succeeded' WHERE operation_id=$1 AND endpoint_id=$2`,
		correlation.OperationID,
		endpointID,
	); err != nil {
		t.Fatalf("complete operation target: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit terminal transition: %v", err)
	}
}

func receiptForDelivery(delivery protocolsecret.DeliveryV1) protocolsecret.ReceiptV1 {
	bindings := make([]protocolsecret.ReceiptBindingV1, 0, len(delivery.Bindings))
	for _, binding := range delivery.Bindings {
		bindings = append(bindings, protocolsecret.ReceiptBindingV1{
			SecretID:                binding.SecretID,
			RevisionID:              binding.RevisionID,
			EnvironmentVariableName: binding.EnvironmentVariableName,
		})
	}
	return protocolsecret.ReceiptV1{
		SchemaID:          protocolsecret.ReceiptSchemaIDV1,
		ProtocolVersion:   1,
		OperationID:       delivery.OperationID,
		DeliveryAttemptID: delivery.DeliveryAttemptID,
		OfferDigest:       delivery.OfferDigest,
		DeliveryID:        delivery.DeliveryID,
		AcceptedAt:        1_786_542_901,
		Bindings:          bindings,
	}
}

func seedSecretOperation(t *testing.T, harness *testdb.Harness, endpointID, keyID uuid.UUID, operation, attempt string, digestByte byte) DeliveryCorrelation {
	t.Helper()
	digest := bytes.Repeat([]byte{digestByte}, 32)
	tx, err := harness.MigrationPool().Begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if _, err := tx.Exec(context.Background(), `INSERT INTO operations (id,creator_kind,creator_user_id,command_kind,package_kind,package_identity,target_snapshot_digest,target_snapshot_json,request_digest,request_json,protocol_version,created_at,expires_at) VALUES ($1,'console-user','11111111-1111-4111-8111-111111111111','homebrew-install','formula','homebrew/core/synthetic',decode(repeat('11',32),'hex'),'{}',$2,'{}',1,clock_timestamp(),clock_timestamp()+interval '1 hour')`, operation, bytes.Repeat([]byte{digestByte + 0x40}, 32)); err != nil {
		t.Fatalf("seed operation: %v", err)
	}
	if _, err := tx.Exec(context.Background(), `INSERT INTO operation_targets (operation_id,endpoint_id,active_key_id,active_key_fingerprint,authority_version,policy_effective_revision,policy_envelope_digest,state,next_eligible_at,created_at) VALUES ($1,$2,$3,decode(repeat('22',32),'hex'),1,0,decode(repeat('33',32),'hex'),'queued',clock_timestamp(),clock_timestamp())`, operation, endpointID, keyID); err != nil {
		t.Fatalf("seed target: %v", err)
	}
	if _, err := tx.Exec(context.Background(), `INSERT INTO operation_delivery_attempts (id,operation_id,endpoint_id,attempt_number,offer_digest,offer_json,state,offered_at,lease_expires_at) VALUES ($1,$2,$3,1,$4,'{}','offered',clock_timestamp(),clock_timestamp()+interval '5 minutes')`, attempt, operation, endpointID, digest); err != nil {
		t.Fatalf("seed attempt: %v", err)
	}
	if _, err := tx.Exec(context.Background(), `UPDATE operation_targets SET state='offered',current_delivery_attempt_id=$2 WHERE operation_id=$1 AND endpoint_id=$3`, operation, attempt, endpointID); err != nil {
		t.Fatalf("offer target: %v", err)
	}
	if err := tx.Commit(context.Background()); err != nil {
		t.Fatal(err)
	}
	return DeliveryCorrelation{OperationID: operation, DeliveryAttemptID: attempt, OfferDigest: base64.RawURLEncoding.EncodeToString(digest)}
}

func assertAtRestAndAuditContainNoMarkers(t *testing.T, harness *testdb.Harness, markers ...string) {
	t.Helper()
	rows, err := harness.MigrationPool().Query(context.Background(), `SELECT nonce,ciphertext,tag FROM endpoint_secret_revisions`)
	if err != nil {
		t.Fatal(err)
	}
	var durable []byte
	for rows.Next() {
		var nonce, ciphertext, tag []byte
		if err := rows.Scan(&nonce, &ciphertext, &tag); err != nil {
			t.Fatal(err)
		}
		durable = append(durable, nonce...)
		durable = append(durable, ciphertext...)
		durable = append(durable, tag...)
	}
	rows.Close()
	var audit, receipts string
	if err := harness.MigrationPool().QueryRow(context.Background(), `SELECT COALESCE(jsonb_agg(to_jsonb(e))::text,'[]') FROM endpoint_secret_audit_events e`).Scan(&audit); err != nil {
		t.Fatal(err)
	}
	if err := harness.MigrationPool().QueryRow(context.Background(), `SELECT COALESCE(jsonb_agg(receipt)::text,'[]') FROM endpoint_secret_deliveries WHERE receipt IS NOT NULL`).Scan(&receipts); err != nil {
		t.Fatal(err)
	}
	for _, marker := range markers {
		if bytes.Contains(durable, []byte(marker)) || strings.Contains(audit, marker) || strings.Contains(receipts, marker) {
			t.Fatalf("durable ciphertext, audit or receipt contains synthetic marker %q", marker)
		}
	}
}

func startEndpointSecretSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	entries, err := os.ReadDir("../../db/schema")
	if err != nil {
		t.Fatal(err)
	}
	files := fstest.MapFS{}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".sql") {
			continue
		}
		content, err := fs.ReadFile(os.DirFS("../../db/schema"), name)
		if err != nil {
			t.Fatal(err)
		}
		files[name] = &fstest.MapFile{Data: content}
	}
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatal(err)
	}
	return testdb.StartWithSchema(t, source)
}

func mustJSON(t *testing.T, value any) string {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}
