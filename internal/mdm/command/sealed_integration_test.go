//go:build !no_testdb

package command

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"log/slog"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/store/txentry"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/plist"
)

var closedSealedTypes = []string{"SetRecoveryLock", "ActivationLockBypassCode", "AccountConfiguration", "SetAutoAdminPassword"}

func TestClosedSealedPlaintextRefused(t *testing.T) {
	t.Parallel()
	h := startCommandSchema(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	for _, typ := range closedSealedTypes {
		t.Run(typ, func(t *testing.T) {
			raw, _ := plist.Marshal(map[string]any{"Command": map[string]any{"RequestType": typ, "Password": "custody-request-canary"}})
			// Exercise the database boundary too: callers cannot bypass the queue API.
			_, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,$3,$4,clock_timestamp()+interval '1 hour')`, uuid.New(), uuid.NewString(), typ, raw)
			var constraint *pgconn.PgError
			if !errors.As(err, &constraint) || constraint.Code != "23514" || constraint.ConstraintName != "mdm_commands_closed_sealed_body_check" {
				t.Fatal("database did not refuse plaintext through the sealed contract")
			}
			queue := NewPostgresQueue(h.ApplicationPool())
			if err := queue.Enqueue(ctx, commandorigin.Automatic("fixture"), QueueCommand{EnrolmentID: uuid.New(), UUID: uuid.NewString(), RequestType: typ, Raw: raw, ExpiresAt: time.Now().Add(time.Hour)}); !errors.Is(err, ErrInvalidCommand) {
				t.Fatal("plaintext was not rejected before database I/O")
			}
		})
	}
}

func TestClosedSealedRepliesDoNotReachDurableSinks(t *testing.T) {
	h := testdb.Start(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	applyCommandSchema(ctx, t, h)
	factory := closedSealedTestFactory(ctx, t, h)
	var logs bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	defer slog.SetDefault(old)
	for _, typ := range closedSealedTypes {
		t.Run(typ, func(t *testing.T) {
			enrolment := seedQueueEnrolment(ctx, t, h, "closed-"+typ)
			commandUUID := uuid.NewString()
			queue := NewPostgresQueue(h.ApplicationPool(), func(_ context.Context, _ pgx.Tx, _ *mdmboundary.TargetMutationScope, _ uuid.UUID, r Result) error {
				if bytes.Contains(r.Raw, []byte("custody-reply-canary")) {
					t.Error("observer received secret reply")
				}
				return nil
			})
			requestBody := map[string]any{"RequestType": typ}
			if typ != activationLockBypassCodeKey {
				requestBody["NewPassword"] = "custody-writer-canary"
			}
			rawRequest, _ := plist.Marshal(map[string]any{"CommandUUID": commandUUID, "Command": requestBody})
			c := QueueCommand{EnrolmentID: enrolment, UUID: commandUUID, RequestType: typ, Raw: rawRequest, ExpiresAt: time.Now().Add(time.Hour)}
			var prepared *SealedCommand
			if err := txentry.WithinEnvelopeResources(ctx, h.ApplicationPool(), factory.InstanceID(), func(scope *txentry.EnvelopeScope) error {
				cipher, err := factory.Open(ctx, scope)
				if err != nil {
					return err
				}
				defer cipher.Close()
				prepared, err = PrepareSealedCommand(ctx, scope, cipher, c)
				return err
			}); err != nil {
				t.Fatal(err)
			}
			tx, err := h.ApplicationPool().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(ctx) }()
			if err := prepared.Write(ctx, tx, commandorigin.Automatic("fixture")); err != nil {
				t.Fatal(err)
			}
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			var stored []byte
			var sealed brewcrypto.SealedEndpointSecret
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT c.raw_payload,b.dek_generation,b.aad_version,b.nonce,b.ciphertext,b.tag FROM mdm_commands c JOIN mdm_sealed_command_bodies b ON b.command_id=c.id WHERE c.command_uuid=$1`, commandUUID).Scan(&stored, &sealed.DEKGeneration, &sealed.AADVersion, &sealed.Nonce, &sealed.Ciphertext, &sealed.Tag); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(stored, sealedPlaceholder(typ)) {
				t.Fatal("writer stored a non-placeholder")
			}
			if err := txentry.WithinEnvelopeResources(ctx, h.ApplicationPool(), factory.InstanceID(), func(scope *txentry.EnvelopeScope) error {
				cipher, err := factory.Open(ctx, scope)
				if err != nil {
					return err
				}
				defer cipher.Close()
				plain, err := cipher.OpenMDMEscrow(ctx, scope, prepared.queueID.String(), sealed)
				if err != nil {
					return err
				}
				defer clear(plain)
				if !bytes.Equal(plain, rawRequest) {
					t.Error("sealed body did not round trip")
				}
				wrong, err := cipher.OpenMDMEscrow(ctx, scope, uuid.NewString(), sealed)
				clear(wrong)
				if err == nil {
					t.Error("wrong-record ciphertext opened")
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			// This closed primitive has no producer/materialiser. Seed in-flight custody
			// to exercise authenticated result handling without enabling delivery.
			if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolment_queue SET state='in_flight',sent_at=clock_timestamp() WHERE enrolment_id=$1`, enrolment); err != nil {
				t.Fatal(err)
			}
			for _, status := range []string{"NotNow", "Error", "Acknowledged"} {
				raw, _ := plist.Marshal(map[string]any{"Status": status, "CommandUUID": commandUUID, "Password": "custody-reply-canary", "NewPassword": "custody-reply-canary", "ActivationLockBypassCode": "custody-reply-canary", "AutoSetupAdminAccounts": []any{map[string]any{"passwordHash": []byte("custody-reply-canary")}}, "ErrorChain": []any{map[string]any{"LocalizedDescription": "custody-reply-canary"}}})
				if _, err := queue.ReportAndNext(ctx, enrolment, Result{CommandUUID: commandUUID, Status: status, Raw: raw}); err != nil {
					t.Fatal(err)
				}
				if err := assertNoResultSinkMarker(ctx, h, "custody-reply-canary"); err != nil {
					t.Fatal("plaintext reached durable result sink")
				}
				if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolment_queue SET state='in_flight',sent_at=clock_timestamp() WHERE enrolment_id=$1`, enrolment); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
	// Real PostgreSQL logical dump and server logs, not a projection of selected
	// fields. No credentials enter argv; docker exec uses the fixture's local socket.
	port := h.AdminPool().Config().ConnConfig.Port
	// #nosec G204 -- port is the fixture pool's uint16 port, formatted as decimal; fixed docker argv, no shell.
	idBytes, err := exec.CommandContext(ctx, "docker", "ps", "--filter", "publish="+strconv.Itoa(int(port)), "--format", "{{.ID}}").Output()
	if err != nil {
		t.Fatal("locate fixture container:", err)
	}
	ids := strings.Fields(string(idBytes))
	if len(ids) != 1 {
		t.Fatal("fixture container is not unique")
	}
	if strings.Trim(ids[0], "0123456789abcdef") != "" {
		t.Fatal("fixture container ID is not hexadecimal")
	}
	// #nosec G204 -- unique fixture container ID is hex-only; fixed direct-exec pg_dump argv, no shell or credentials.
	dump, err := exec.CommandContext(ctx, "docker", "exec", ids[0], "pg_dump", "-U", "postgres", "-d", "brewmdm_test", "--data-only").Output()
	if err != nil {
		t.Fatal("logical dump:", err)
	}
	// #nosec G204 -- same validated hex-only fixture container ID; fixed direct-exec docker logs argv, no shell.
	serverLogs, err := exec.CommandContext(ctx, "docker", "logs", ids[0]).CombinedOutput()
	if err != nil {
		t.Fatal("fixture logs:", err)
	}
	for _, surface := range [][]byte{dump, serverLogs, logs.Bytes()} {
		assertNoCanary(t, surface, []byte("custody-reply-canary"))
		assertNoCanary(t, surface, []byte("custody-writer-canary"))
	}
}

func TestClosedSealedPlaceholdersNeverDeliver(t *testing.T) {
	t.Parallel()
	h := startCommandSchema(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	for _, typ := range closedSealedTypes {
		t.Run(typ, func(t *testing.T) {
			enrol := seedQueueEnrolment(ctx, t, h, "park-"+typ)
			queue := NewPostgresQueue(h.ApplicationPool())
			if err := queue.Enqueue(ctx, commandorigin.Automatic("fixture"), QueueCommand{EnrolmentID: enrol, UUID: uuid.NewString(), RequestType: typ, Raw: sealedPlaceholder(typ), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
				t.Fatal(err)
			}
			reply, err := queue.ReportAndNext(ctx, enrol, Result{Status: "Idle"})
			if err != nil || reply.Command != nil || len(reply.Body) != 0 {
				t.Fatal("closed placeholder was delivered", err)
			}
			var state, reason string
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT state,park_reason FROM mdm_enrolment_queue WHERE enrolment_id=$1`, enrol).Scan(&state, &reason); err != nil || state != "parked" || reason != SecretParkReason {
				t.Fatal("closed placeholder did not park", err)
			}
		})
	}
}

func TestClosedSealedReplyExtraction(t *testing.T) {
	for _, typ := range closedSealedTypes {
		t.Run(typ, func(t *testing.T) {
			raw, _ := plist.Marshal(map[string]any{"Status": "Acknowledged", "NewPassword": "extraction-canary", "BrewMDMRedacted": []string{"device-marker-canary"}})
			safe, secret := RedactAndExtractSealedResult(raw, typ)
			defer clear(secret)
			var extracted map[string]any
			if err := plist.Unmarshal(secret, &extracted); err != nil || extracted["NewPassword"] != "extraction-canary" {
				t.Fatal("reply was not extracted in memory", err)
			}
			assertNoCanary(t, safe, []byte("extraction-canary"))
			assertNoCanary(t, safe, []byte("device-marker-canary"))
			duplicate := []byte(`<plist><dict><key>NewPassword</key><string>extraction-canary</string><key>NewPassword</key><string>other</string></dict></plist>`)
			safe, secret = RedactAndExtractSealedResult(duplicate, typ)
			if len(secret) != 0 || !bytes.Contains(safe, []byte("unparseable")) {
				t.Fatal("ambiguous reply extracted")
			}
			assertNoCanary(t, safe, []byte("extraction-canary"))
		})
	}
}

func assertNoCanary(t *testing.T, surface, canary []byte) {
	t.Helper()
	for _, encoding := range [][]byte{canary, []byte(hex.EncodeToString(canary)), []byte(base64.StdEncoding.EncodeToString(canary))} {
		if bytes.Contains(surface, encoding) {
			t.Fatal("plaintext canary reached backup/log surface")
		}
	}
}

// applyCommandSchema applies the current schema to an empty Start harness. Only
// the test that dumps the shared database by name still needs it.
func applyCommandSchema(ctx context.Context, t *testing.T, harness *testdb.Harness) {
	t.Helper()
	if err := appschema.Apply(ctx, harness.MigrationPool(), commandSchemaSource(t)); err != nil {
		t.Fatalf("apply MDM command schema: %v", err)
	}
}
