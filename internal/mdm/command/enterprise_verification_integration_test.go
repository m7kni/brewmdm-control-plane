//go:build !no_testdb

package command

import (
	"context"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/plist"
)

// seedAcknowledgedEnterpriseDelivery acknowledges an install for a fresh Mac
// and returns the harness pieces plus the first verification command. The
// queue's clock is the returned pointer.
func seedAcknowledgedEnterpriseDelivery(t *testing.T, name string) (*PostgresQueue, *time.Time, uuid.UUID, uuid.UUID, string, *pgxpool.Pool) {
	t.Helper()
	return seedEnterpriseDeliveryIn(t, startCommandSchema(t), name)
}

func seedEnterpriseDeliveryIn(t *testing.T, harness *testdb.Harness, name string) (*PostgresQueue, *time.Time, uuid.UUID, uuid.UUID, string, *pgxpool.Pool) {
	t.Helper()
	ctx := context.Background()
	enrolment := seedQueueEnrolment(ctx, t, harness, name)
	pool := harness.ApplicationPool()
	if _, err := pool.Exec(ctx, `UPDATE mdm_devices SET platform='macos',model_family='Mac',model_identifier='VirtualMac2,1',operating_system='macOS',os_version='26.0' WHERE device_channel_id=$1`, name); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE mdm_enrolments SET enabled=true,token_update_tally=1,topic='test',push_magic='test',token_hex='00' WHERE device_channel_id=$1`, name); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, enrolment); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	queue := NewPostgresQueue(pool)
	queue.now = func() time.Time { return now }
	commandUUID := uuid.NewString()
	if err := queue.Enqueue(ctx, commandorigin.Automatic("fixture"), QueueCommand{EnrolmentID: enrolment, UUID: commandUUID, RequestType: "InstallEnterpriseApplication", Raw: []byte("install"), ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	deliveryID := uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_enterprise_application_deliveries(id,enrolment_id,command_uuid,manifest_url,manifest,package_url,package_sha256,package_size,bundle_identifier,expected_version) VALUES($1,$2,$3,'https://control.example.test/manifest',E'\\x01','https://packages.example.test/agent.pkg',$4,1,'app.brewmdm.daemon','1.2.3')`, deliveryID, enrolment, commandUUID, make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	if _, err := queue.ReportAndNext(ctx, enrolment, Result{Status: "Idle"}); err != nil {
		t.Fatal(err)
	}
	verification, err := queue.ReportAndNext(ctx, enrolment, Result{CommandUUID: commandUUID, Status: "Acknowledged", Raw: []byte("ack")})
	if err != nil || verification.Command == nil {
		t.Fatalf("verification = %#v, %v", verification, err)
	}
	return queue, &now, enrolment, deliveryID, verification.Command.UUID, pool
}

func installedListPlist(t *testing.T, version string) []byte {
	t.Helper()
	list := []any{}
	if version != "" {
		list = append(list, map[string]any{"Identifier": "app.brewmdm.daemon", "ShortVersion": version, "Installing": false})
	}
	raw, err := plist.Marshal(map[string]any{"InstalledApplicationList": list})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// A verification answer that lacks the app is not a verdict: the delivery
// stays awaiting verification for the whole window, queries slow down after
// the short ones, and a later exact answer still verifies it.
func TestEnterpriseVerificationStaysOpenForTheWholeWindow(t *testing.T) {
	t.Parallel()
	queue, now, enrolment, deliveryID, verificationUUID, pool := seedAcknowledgedEnterpriseDelivery(t, "window-device")
	ctx := context.Background()
	state := func() (string, int) {
		var state string
		var attempts int
		if err := pool.QueryRow(ctx, `SELECT verification_state,verification_attempts FROM mdm_enterprise_application_deliveries WHERE id=$1`, deliveryID).Scan(&state, &attempts); err != nil {
			t.Fatal(err)
		}
		return state, attempts
	}
	answer := func(command string, version string) {
		t.Helper()
		if _, err := queue.ReportAndNext(ctx, enrolment, Result{CommandUUID: command, Status: "Acknowledged", Raw: installedListPlist(t, version)}); err != nil {
			t.Fatal(err)
		}
	}
	next := func() string {
		t.Helper()
		reply, err := queue.ReportAndNext(ctx, enrolment, Result{Status: "Idle"})
		if err != nil {
			t.Fatal(err)
		}
		if reply.Command == nil {
			return ""
		}
		return reply.Command.UUID
	}
	command := verificationUUID
	for round := 1; round <= 5; round++ {
		answer(command, "")
		if got, _ := state(); got != "acknowledged" {
			t.Fatalf("after missing answer %d state=%s, want acknowledged", round, got)
		}
		*now = now.Add(time.Minute)
		if err := queue.RetryEnterpriseVerification(ctx); err != nil {
			t.Fatal(err)
		}
		command = next()
		if round < 3 && command == "" {
			t.Fatalf("round %d: no spaced verification query", round)
		}
		if round >= 3 {
			if command != "" {
				t.Fatalf("round %d: a query one minute after the third, want late spacing", round)
			}
			*now = now.Add(11 * time.Minute)
			if err := queue.RetryEnterpriseVerification(ctx); err != nil {
				t.Fatal(err)
			}
			if command = next(); command == "" {
				t.Fatalf("round %d: no late verification query", round)
			}
		}
	}
	if got, attempts := state(); got != "acknowledged" || attempts != 3 {
		t.Fatalf("state=%s attempts=%d, want acknowledged/3 (capped)", got, attempts)
	}
	answer(command, "1.2.3")
	if got, _ := state(); got != "installed" {
		t.Fatalf("exact answer inside the window: state=%s, want installed", got)
	}
}

// An inventory an operator requested after the acknowledgement settles the
// delivery without waiting for the delivery's own verification query.
func TestRequestedInventoryReevaluatesAwaitingDelivery(t *testing.T) {
	t.Parallel()
	queue, now, enrolment, deliveryID, verificationUUID, pool := seedAcknowledgedEnterpriseDelivery(t, "requested-device")
	ctx := context.Background()
	// An operator asks for the inventory too, after the acknowledgement.
	*now = now.Add(time.Second)
	manual := uuid.NewString()
	raw, err := plist.Marshal(map[string]any{"CommandUUID": manual, "Command": map[string]any{"RequestType": "InstalledApplicationList"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := queue.Enqueue(ctx, commandorigin.Automatic("fixture"), QueueCommand{EnrolmentID: enrolment, UUID: manual, RequestType: "InstalledApplicationList", Raw: raw, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	// The Mac answers the verification query first, without the app yet.
	if _, err := queue.ReportAndNext(ctx, enrolment, Result{CommandUUID: verificationUUID, Status: "Acknowledged", Raw: installedListPlist(t, "")}); err != nil {
		t.Fatal(err)
	}
	if reply, err := queue.ReportAndNext(ctx, enrolment, Result{Status: "Idle"}); err != nil || reply.Command == nil || reply.Command.UUID != manual {
		t.Fatalf("next command = %#v, %v; want the requested inventory", reply, err)
	}
	if _, err := queue.ReportAndNext(ctx, enrolment, Result{CommandUUID: manual, Status: "Acknowledged", Raw: installedListPlist(t, "1.2.3")}); err != nil {
		t.Fatal(err)
	}
	var state string
	if err := pool.QueryRow(ctx, `SELECT verification_state FROM mdm_enterprise_application_deliveries WHERE id=$1`, deliveryID).Scan(&state); err != nil {
		t.Fatal(err)
	}
	if state != "installed" {
		t.Fatalf("requested inventory with the app: state=%s, want installed", state)
	}
}

func TestEnterpriseVerificationCannotCrossAuthenticate(t *testing.T) {
	t.Parallel()
	const channel = "verification-reenrolment"
	queue, now, enrolment, delivery, _, pool := seedAcknowledgedEnterpriseDelivery(t, channel)
	ctx := t.Context()
	// Authenticate keeps the enrolment ID but rotates the generation and
	// removes the install and its pending verification from the queue.
	queries := mdmdb.New(pool)
	if _, err := queries.RotateMDMAuthenticationGeneration(ctx, channel); err != nil {
		t.Fatal(err)
	}
	if cleared, err := queries.ClearMDMQueueForAuthenticate(ctx, channel); err != nil || cleared != 2 {
		t.Fatalf("cleared %d commands, want install and verification, err = %v", cleared, err)
	}

	*now = now.Add(time.Minute)
	manual := enqueueInformationCommand(t, queue, enrolment, "InstalledApplicationList")
	if _, err := queue.ReportAndNext(ctx, enrolment, Result{CommandUUID: manual, Status: "Acknowledged", Raw: installedListPlist(t, "1.2.3")}); err != nil {
		t.Fatal(err)
	}
	var state string
	var observed bool
	if err := pool.QueryRow(ctx, `SELECT verification_state,observed_at IS NOT NULL FROM mdm_enterprise_application_deliveries WHERE id=$1`, delivery).Scan(&state, &observed); err != nil {
		t.Fatal(err)
	}
	if state != "acknowledged" || observed {
		t.Fatalf("new enrolment changed old delivery: state=%s observed=%t", state, observed)
	}
}

func TestEnterpriseVerificationWaitsForInstallationToFinish(t *testing.T) {
	t.Parallel()
	harness := startCommandSchema(t)
	ctx := context.Background()
	enrolment := seedQueueEnrolment(ctx, t, harness, "installing-device")
	pool := harness.ApplicationPool()
	if _, err := pool.Exec(ctx, `UPDATE mdm_devices SET platform='macos',model_family='Mac',model_identifier='VirtualMac2,1',operating_system='macOS',os_version='26.0' WHERE device_channel_id='installing-device'; UPDATE mdm_enrolments SET enabled=true,token_update_tally=1,topic='test',push_magic='test',token_hex='00' WHERE device_channel_id='installing-device'`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, enrolment); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	queue := NewPostgresQueue(pool)
	queue.now = func() time.Time { return now }
	commandUUID := uuid.NewString()
	if err := queue.Enqueue(ctx, commandorigin.Automatic("fixture"), QueueCommand{EnrolmentID: enrolment, UUID: commandUUID, RequestType: "InstallEnterpriseApplication", Raw: []byte("install"), ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	deliveryID := uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_enterprise_application_deliveries(id,enrolment_id,command_uuid,manifest_url,manifest,package_url,package_sha256,package_size,bundle_identifier,expected_version) VALUES($1,$2,$3,'https://control.example.test/manifest',E'\\x01','https://packages.example.test/agent.pkg',$4,1,'app.brewmdm.daemon','1.2.3')`, deliveryID, enrolment, commandUUID, make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	if _, err := queue.ReportAndNext(ctx, enrolment, Result{Status: "Idle"}); err != nil {
		t.Fatal(err)
	}
	verification, err := queue.ReportAndNext(ctx, enrolment, Result{CommandUUID: commandUUID, Status: "Acknowledged", Raw: []byte("ack")})
	if err != nil || verification.Command == nil {
		t.Fatalf("verification = %#v, %v", verification, err)
	}
	raw, err := plist.Marshal(map[string]any{"InstalledApplicationList": []any{map[string]any{"Identifier": "app.brewmdm.daemon", "ShortVersion": "1.2.3", "Installing": true}}})
	if err != nil {
		t.Fatal(err)
	}
	reply, err := queue.ReportAndNext(ctx, enrolment, Result{CommandUUID: verification.Command.UUID, Status: "Acknowledged", Raw: raw})
	if err != nil {
		t.Fatal(err)
	}
	var state string
	var attempts int
	if err := pool.QueryRow(ctx, `SELECT verification_state,verification_attempts FROM mdm_enterprise_application_deliveries WHERE id=$1`, deliveryID).Scan(&state, &attempts); err != nil {
		t.Fatal(err)
	}
	if state != "acknowledged" || attempts != 1 || reply.Command != nil {
		t.Fatalf("installing response: state=%s attempts=%d next=%#v, want acknowledged/1/no immediate retry", state, attempts, reply.Command)
	}
	if err := queue.RetryEnterpriseVerification(ctx); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `SELECT verification_attempts FROM mdm_enterprise_application_deliveries WHERE id=$1`, deliveryID).Scan(&attempts); err != nil || attempts != 1 {
		t.Fatalf("early retry attempts=%d err=%v", attempts, err)
	}
	now = now.Add(time.Minute)
	if err := queue.RetryEnterpriseVerification(ctx); err != nil {
		t.Fatal(err)
	}
	// Repeated sweeps cannot duplicate a queued verification.
	if err := queue.RetryEnterpriseVerification(ctx); err != nil {
		t.Fatal(err)
	}
	verification, err = queue.ReportAndNext(ctx, enrolment, Result{Status: "Idle"})
	if err != nil || verification.Command == nil {
		t.Fatalf("delayed verification=%#v err=%v", verification, err)
	}
	raw, err = plist.Marshal(map[string]any{"InstalledApplicationList": []any{map[string]any{"Identifier": "app.brewmdm.daemon", "ShortVersion": "1.2.3", "Installing": false}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := queue.ReportAndNext(ctx, enrolment, Result{CommandUUID: verification.Command.UUID, Status: "Acknowledged", Raw: raw}); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `SELECT verification_state,verification_attempts FROM mdm_enterprise_application_deliveries WHERE id=$1`, deliveryID).Scan(&state, &attempts); err != nil {
		t.Fatal(err)
	}
	if state != "installed" || attempts != 2 {
		t.Fatalf("finished response state=%s attempts=%d", state, attempts)
	}

}

func TestEnterpriseVerificationRetriesPastFailedDelivery(t *testing.T) {
	t.Parallel()
	h := startCommandSchema(t)
	ctx := t.Context()
	for _, name := range []string{"first", "second"} {
		q, _, id, _, command, _ := seedEnterpriseDeliveryIn(t, h, name)
		if _, err := q.ReportAndNext(ctx, id, Result{CommandUUID: command, Status: "Acknowledged", Raw: installedListPlist(t, "")}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := h.MigrationPool().Exec(ctx, `CREATE FUNCTION fail_verification() RETURNS trigger LANGUAGE plpgsql AS $$
	BEGIN IF EXISTS (SELECT FROM mdm_enrolments WHERE normalised_id='first' AND id=NEW.enrolment_id) THEN RAISE EXCEPTION 'injected failure'; END IF; RETURN NEW; END $$;
	CREATE TRIGGER fail_verification BEFORE UPDATE ON mdm_enterprise_application_deliveries FOR EACH ROW EXECUTE FUNCTION fail_verification()`); err != nil {
		t.Fatal(err)
	}
	queue := NewPostgresQueue(h.ApplicationPool()).WithMaintenanceRetries(nil, &mdm.EnrolmentRetries{})
	queue.now = func() time.Time { return time.Now().Add(time.Minute) }
	if err := queue.RetryEnterpriseVerification(ctx); err == nil {
		t.Fatal("missing failed delivery")
	}
	var attempts int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT verification_attempts FROM mdm_enterprise_application_deliveries d JOIN mdm_enrolments e ON e.id=d.enrolment_id WHERE e.normalised_id='second'`).Scan(&attempts); err != nil || attempts != 2 {
		t.Fatalf("later verification attempts=%d err=%v, want 2", attempts, err)
	}

	// A single enrolment can have enough deliveries to occupy the entire
	// batch. During its pause those rows must leave room for the next Mac.
	if err := queue.RetryEnterpriseVerification(ctx); !mdm.IsTargetDeferred(err) {
		t.Fatalf("second failure: %v", err)
	}
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_enterprise_application_deliveries
 (id,enrolment_id,command_uuid,manifest_url,manifest,package_url,package_sha256,package_size,bundle_identifier,expected_version,
 acknowledged_at,verification_state,verification_command_id,verification_deadline,verification_attempts)
 SELECT gen_random_uuid(),d.enrolment_id,gen_random_uuid()::text,d.manifest_url,d.manifest,d.package_url,d.package_sha256,d.package_size,
 d.bundle_identifier,d.expected_version,d.acknowledged_at,d.verification_state,d.verification_command_id,d.verification_deadline,d.verification_attempts
 FROM mdm_enterprise_application_deliveries d JOIN mdm_enrolments e ON e.id=d.enrolment_id
 CROSS JOIN generate_series(1,$1::int) WHERE e.normalised_id='first'`, enterpriseVerificationBatch-1); err != nil {
		t.Fatal(err)
	}
	q, _, id, delivery, command, _ := seedEnterpriseDeliveryIn(t, h, "third")
	if _, err := q.ReportAndNext(ctx, id, Result{CommandUUID: command, Status: "Acknowledged", Raw: installedListPlist(t, "")}); err != nil {
		t.Fatal(err)
	}
	if err := queue.RetryEnterpriseVerification(ctx); err != nil {
		t.Fatal(err)
	}
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT verification_attempts FROM mdm_enterprise_application_deliveries WHERE id=$1`, delivery).Scan(&attempts); err != nil || attempts != 2 {
		t.Fatalf("behind a paused batch: attempts=%d err=%v, want 2", attempts, err)
	}
}
