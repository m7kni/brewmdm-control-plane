package main

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/micromdm/nanomdm/test/protocol"
	"github.com/micromdm/plist"
)

// Consume only the automatic first-token query through the mounted, signed
// Connect path. Callers may then prove their original explicit-command or
// lifecycle effects without silently discarding an unexpected queue entry.
func consumeRuntimeEnrolmentInformation(ctx context.Context, t *testing.T, pool *pgxpool.Pool, transport *protocol.Transport, channel string, enrolment uuid.UUID) string {
	t.Helper()
	var commandUUID string
	var queued int
	if err := pool.QueryRow(ctx, `SELECT c.command_uuid,(SELECT count(*) FROM mdm_enrolment_queue WHERE enrolment_id=$1) FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE q.enrolment_id=$1 AND q.state='queued' AND c.request_type='DeviceInformation'`, enrolment).Scan(&commandUUID, &queued); err != nil || queued != 1 {
		t.Fatalf("first TokenUpdate must queue exactly one DeviceInformation: count=%d err=%v", queued, err)
	}
	connect := func(message map[string]any) []byte {
		t.Helper()
		body, err := plist.Marshal(message)
		if err != nil {
			t.Fatal(err)
		}
		defer clear(body)
		response, err := transport.DoReportResultsAndFetchNext(ctx, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = response.Body.Close() }()
		raw, err := io.ReadAll(response.Body)
		if err != nil || response.StatusCode != http.StatusOK {
			clear(raw)
			t.Fatalf("automatic DeviceInformation Connect: status=%d err=%v", response.StatusCode, err)
		}
		return raw
	}
	raw := connect(map[string]any{"UDID": channel, "Status": "Idle"})
	defer clear(raw)
	var delivered struct {
		CommandUUID string
		Command     struct {
			RequestType string
			Queries     []string
		}
	}
	if plist.Unmarshal(raw, &delivered) != nil || delivered.CommandUUID != commandUUID || delivered.Command.RequestType != "DeviceInformation" {
		t.Fatal("mounted Connect did not deliver the persisted automatic DeviceInformation")
	}
	asksSupervision := false
	for _, query := range delivered.Command.Queries {
		asksSupervision = asksSupervision || query == "IsSupervised"
	}
	if !asksSupervision {
		t.Fatal("automatic DeviceInformation omitted supervision")
	}
	raw = connect(map[string]any{"UDID": channel, "Status": "Acknowledged", "CommandUUID": commandUUID, "QueryResponses": map[string]any{"IsSupervised": false}})
	defer clear(raw)
	if len(raw) != 0 {
		t.Fatal("automatic DeviceInformation acknowledgement did not end the empty session")
	}
	var recorded bool
	if err := pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_command_results r JOIN mdm_commands c ON c.id=r.command_id JOIN mdm_enrolment_queue q ON q.id=r.queue_id JOIN mdm_enrolments e ON e.id=r.enrolment_id WHERE r.enrolment_id=$1 AND c.command_uuid=$2 AND c.request_type='DeviceInformation' AND r.status='Acknowledged' AND q.state='acknowledged' AND e.supervised IS FALSE)`, enrolment, commandUUID).Scan(&recorded); err != nil || !recorded {
		t.Fatalf("automatic query acknowledgement and actual supervision were not persisted: err=%v", err)
	}
	return commandUUID
}
