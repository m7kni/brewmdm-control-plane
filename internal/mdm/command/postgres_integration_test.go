//go:build !no_testdb

package command

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/nanomdm/mdm"
	"github.com/micromdm/plist"
)

func TestPostgresQueueUnknownAdmittedResponseIsBoundedAndDeliversNextOverSignedHTTP(t *testing.T) {
	t.Parallel()
	h := startCommandSchema(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	id := seedQueueEnrolment(ctx, t, h, "unknown-ios")
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_devices SET platform='ios',model_family='iPhone',operating_system='iOS',os_version='26.0' WHERE device_channel_id='unknown-ios'`); err != nil {
		t.Fatal(err)
	}
	queue := NewPostgresQueue(h.ApplicationPool())
	first, next := uuid.NewString(), uuid.NewString()
	for _, commandID := range []string{first, next} {
		raw, err := plist.Marshal(map[string]any{"CommandUUID": commandID, "Command": map[string]any{"RequestType": "DeviceInformation", "Queries": []string{"Model"}}})
		if err != nil {
			t.Fatal(err)
		}
		if err := queue.Enqueue(ctx, commandorigin.Automatic("fixture"), QueueCommand{EnrolmentID: id, UUID: commandID, RequestType: "DeviceInformation", Raw: raw, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	verifier, err := mdmboundary.NewSignatureVerifier(5 * time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(NewHandler(HandlerConfig{Verifier: verifier, Service: queue}))
	defer server.Close()
	transport, certificate := commandSimulatorTransportWithIdentity(t, server)
	seedCertificateAssociation(ctx, t, h, "unknown-ios", certificate)
	send := func(raw []byte) (int, []byte) {
		t.Helper()
		response, err := transport.DoReportResultsAndFetchNext(ctx, bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = response.Body.Close() }()
		body, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatal(err)
		}
		return response.StatusCode, body
	}
	idle, err := plist.Marshal(map[string]any{"UDID": "unknown-ios", "Status": "Idle"})
	if err != nil {
		t.Fatal(err)
	}
	status, body := send(idle)
	var command struct{ CommandUUID string }
	if plist.Unmarshal(body, &command) != nil || status != 200 || command.CommandUUID != first {
		t.Fatalf("first delivery status=%d body=%q", status, body)
	}
	// Complete signed envelope within the reply bound, whose unknown array
	// expands past it on canonical re-marshalling: nine bytes an element in,
	// at least seventeen out.
	raw := []byte(`<?xml version="1.0"?><plist version="1.0"><dict><key>UDID</key><string>unknown-ios</string><key>CommandUUID</key><string>` + first + `</string><key>Status</key><string>Acknowledged</string><key>QueryResponses</key><dict><key>FutureDeviceField</key><array>` + strings.Repeat(`<string/>`, maximumResultsBytes/12) + `</array><key>FDE_PersonalRecoveryKeyCMS</key><data>c2VjcmV0LXNlbnRpbmVs</data></dict></dict></plist>`)
	if len(raw) > maximumResultsBytes {
		t.Fatal("fixture violates ingress cap")
	}
	t.Logf("admitted unknown raw bytes=%d", len(raw))
	status, body = send(raw)
	if plist.Unmarshal(body, &command) != nil || status != http.StatusOK || command.CommandUUID != next {
		t.Fatalf("unknown response stalled next delivery: status=%d command=%+v", status, command)
	}
	var current []byte
	var history []byte
	var state string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT r.raw_payload,q.state FROM mdm_command_results r JOIN mdm_commands c ON c.id=r.command_id JOIN mdm_enrolment_queue q ON q.command_id=c.id WHERE c.command_uuid=$1`, first).Scan(&current, &state); err != nil {
		t.Fatal(err)
	}
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT history.raw_payload FROM mdm_command_result_history history JOIN mdm_enrolment_queue q ON q.id=history.queue_id JOIN mdm_commands c ON c.id=q.command_id WHERE c.command_uuid=$1`, first).Scan(&history); err != nil {
		t.Fatal(err)
	}
	t.Logf("stored current/history bytes=%d/%d", len(current), len(history))
	if state != "acknowledged" || len(current) > maximumResultsBytes || len(history) > maximumResultsBytes {
		t.Fatalf("unbounded unknown custody: state=%s bytes=%d/%d", state, len(current), len(history))
	}
	for _, stored := range [][]byte{current, history} {
		if bytes.Contains(stored, []byte("FDE_PersonalRecoveryKeyCMS")) || bytes.Contains(stored, []byte("c2VjcmV0LXNlbnRpbmVs")) {
			t.Fatal("secret key/value retained")
		}
		var marker map[string]any
		if plist.Unmarshal(stored, &marker) != nil || marker["BrewMDMOriginalSHA256"] == nil {
			t.Fatal("oversized canonical custody lacks digest marker")
		}
	}
	var nextState string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT q.state FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE c.command_uuid=$1`, next).Scan(&nextState); err != nil || nextState != "in_flight" {
		t.Fatalf("next queue state=%s err=%v", nextState, err)
	}
}

func TestPostgresQueueSerializesPositionsSkipsExpiredHeadAndCanBeCleared(t *testing.T) {
	t.Parallel()
	harness := startCommandSchema(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Microsecond)
	concurrentEnrolment := seedQueueEnrolment(ctx, t, harness, "concurrent-device")
	expiryEnrolment := seedQueueEnrolment(ctx, t, harness, "expiry-device")
	queue := NewPostgresQueue(harness.ApplicationPool())
	queue.now = func() time.Time { return now }

	const commandCount = 8
	start := make(chan struct{})
	enqueueErrors := make(chan error, commandCount)
	var workers sync.WaitGroup
	for range commandCount {
		workers.Add(1)
		go func() {
			defer workers.Done()
			<-start
			enqueueErrors <- queue.Enqueue(ctx, commandorigin.Automatic("fixture"), QueueCommand{
				EnrolmentID: concurrentEnrolment,
				UUID:        uuid.NewString(),
				RequestType: "DeviceInformation",
				Raw:         []byte(uuid.NewString()),
				ExpiresAt:   now.Add(time.Hour),
			})
		}()
	}
	close(start)
	workers.Wait()
	close(enqueueErrors)
	for err := range enqueueErrors {
		if err != nil {
			t.Fatalf("concurrent Enqueue() error = %v", err)
		}
	}
	var total, distinct int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*), count(DISTINCT queue_position) FROM mdm_enrolment_queue WHERE enrolment_id=$1`, concurrentEnrolment).Scan(&total, &distinct); err != nil || total != commandCount || distinct != commandCount {
		t.Fatalf("queue positions = total:%d distinct:%d error:%v", total, distinct, err)
	}

	for _, command := range []QueueCommand{
		{EnrolmentID: expiryEnrolment, UUID: "expired", RequestType: "DeviceInformation", Raw: []byte("expired"), ExpiresAt: now.Add(-time.Minute)},
		{EnrolmentID: expiryEnrolment, UUID: "live", RequestType: "DeviceInformation", Raw: []byte("live"), ExpiresAt: now.Add(time.Hour)},
	} {
		if err := queue.Enqueue(ctx, commandorigin.Automatic("fixture"), command); err != nil {
			t.Fatal(err)
		}
	}
	reply, err := queue.ReportAndNext(ctx, expiryEnrolment, Result{Status: "Idle"})
	if err != nil || reply.Command == nil || reply.Command.UUID != "live" {
		t.Fatalf("queue after expired head = %#v, %v", reply, err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `DELETE FROM mdm_enrolment_queue WHERE enrolment_id=$1`, expiryEnrolment); err != nil {
		t.Fatalf("clear MDM queue as application role: %v", err)
	}
	t.Run("retirement-storage-fault-is-retryable", func(t *testing.T) {
		// Deny the real guard's SELECT after seeding. Target scope does not
		// read this table for a device with no signer lineage, so the failure
		// occurs at the lifecycle recheck before any queue selection.
		bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		if _, err := harness.MigrationPool().Exec(bounded, `REVOKE SELECT ON mdm_retired_device_channels FROM brewmdm_app`); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			restore, cancelRestore := context.WithTimeout(ctx, 5*time.Second)
			defer cancelRestore()
			if _, err := harness.MigrationPool().Exec(restore, `GRANT SELECT ON mdm_retired_device_channels TO brewmdm_app`); err != nil {
				t.Error(err)
			}
		})
		_, err := queue.ReportAndNext(bounded, concurrentEnrolment, Result{Status: "Idle"})
		var storageErr *pgconn.PgError
		if errors.Is(err, ErrUnauthenticated) || !errors.As(err, &storageErr) || storageErr.Code != "42501" {
			t.Fatalf("retirement storage fault=%v; want original PostgreSQL permission error, not authentication refusal", err)
		}
		var advanced int
		if err := harness.ApplicationPool().QueryRow(bounded, `SELECT count(*) FROM mdm_enrolment_queue WHERE enrolment_id=$1 AND state<>'queued'`, concurrentEnrolment).Scan(&advanced); err != nil || advanced != 0 {
			t.Fatalf("fault advanced queue=%d err=%v", advanced, err)
		}
	})
}

func seedQueueEnrolment(ctx context.Context, t *testing.T, harness *testdb.Harness, deviceID string) uuid.UUID {
	t.Helper()
	enrolmentID := uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices (device_channel_id) VALUES ($1)`, deviceID); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolments (id, normalised_id, device_channel_id, enrolment_type, enabled, topic, push_magic, token_hex, token_update_tally) VALUES ($1,$2,$2,'device',true,'topic','magic','00',1)`, enrolmentID, deviceID); err != nil {
		t.Fatal(err)
	}
	return enrolmentID
}

// commandSchemaSource is the current schema, every fragment and no migration
// ledger. Target custody uses the manifest and applied-status tables, so it
// loads their canonical dependencies rather than a partial schema.
func commandSchemaSource(t *testing.T) appschema.Source {
	t.Helper()
	files := fstest.MapFS{}
	names, err := fs.Glob(os.DirFS("../../../db/schema"), "*.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		content, err := fs.ReadFile(os.DirFS("../../../db/schema"), name)
		if err != nil {
			t.Fatalf("read schema fragment %s: %v", name, err)
		}
		files[name] = &fstest.MapFile{Data: content}
	}
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatalf("build MDM command schema: %v", err)
	}
	return source
}

// startCommandSchema returns a harness whose database already holds
// commandSchemaSource.
func startCommandSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	return testdb.StartWithSchema(t, commandSchemaSource(t))
}

// startCommandSchemaWithLedger is startCommandSchema for the embedded source,
// which also carries the migration ledger.
func startCommandSchemaWithLedger(t *testing.T) *testdb.Harness {
	t.Helper()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	return testdb.StartWithSchema(t, source)
}

func TestPostgresQueueCommitsEnterpriseAcknowledgementWhenVerificationIsUnverifiable(t *testing.T) {
	t.Parallel()
	harness := startCommandSchema(t)
	ctx := context.Background()
	enrolment := seedQueueEnrolment(ctx, t, harness, "enterprise-unverifiable")
	queue := NewPostgresQueue(harness.ApplicationPool())
	commandUUID := uuid.NewString()
	if err := queue.Enqueue(ctx, commandorigin.Automatic("fixture"), QueueCommand{EnrolmentID: enrolment, UUID: commandUUID, RequestType: "InstallEnterpriseApplication", Raw: []byte("install"), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	deliveryID := uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `
INSERT INTO mdm_enterprise_application_deliveries (
 id,enrolment_id,command_uuid,manifest_url,manifest,package_url,package_sha256,package_size,bundle_identifier,expected_version
) VALUES ($1,$2,$3,'https://control.example.test/manifest',E'\\x01','https://packages.example.test/agent.pkg',$4,1,'app.brewmdm.daemon','1.2.3')`, deliveryID, enrolment, commandUUID, make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	first, err := queue.ReportAndNext(ctx, enrolment, Result{Status: "Idle"})
	if err != nil || first.Command == nil || first.Command.UUID != commandUUID {
		t.Fatalf("initial reply = %#v, %v", first, err)
	}
	if _, err := queue.ReportAndNext(ctx, enrolment, Result{CommandUUID: commandUUID, Status: "Acknowledged", Raw: []byte("ack")}); err != nil {
		t.Fatalf("acknowledgement rolled back: %v", err)
	}
	var state, status string
	var verifiedAt *time.Time
	var history int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT verification_state,verified_at FROM mdm_enterprise_application_deliveries WHERE id=$1`, deliveryID).Scan(&state, &verifiedAt); err != nil {
		t.Fatal(err)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT status FROM mdm_command_results result JOIN mdm_commands command ON command.id=result.command_id WHERE command.command_uuid=$1`, commandUUID).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_command_result_history history JOIN mdm_enrolment_queue queue ON queue.id=history.queue_id JOIN mdm_commands command ON command.id=queue.command_id WHERE command.command_uuid=$1 AND history.status='Acknowledged'`, commandUUID).Scan(&history); err != nil {
		t.Fatal(err)
	}
	if state != "not-installed" || verifiedAt == nil || status != "Acknowledged" || history != 1 {
		t.Fatalf("delivery/result/history = %q/%v/%q/%d, want not-installed/non-nil/Acknowledged/1", state, verifiedAt, status, history)
	}
}

func TestEnterpriseVerificationUnverifiableClassifiesOnlyExpectedErrors(t *testing.T) {
	if !enterpriseVerificationUnverifiable(pgx.ErrNoRows) || !enterpriseVerificationUnverifiable(ErrInvalidCommand) {
		t.Fatal("expected verification errors were not classified")
	}
	if enterpriseVerificationUnverifiable(errors.New("database unavailable")) {
		t.Fatal("unexpected database error was classified as terminal")
	}
}

func TestPostgresQueueResolveEnrolmentAuthorizesOnlyTheAssociatedCertificate(t *testing.T) {
	t.Parallel()
	harness := startCommandSchema(t)
	ctx := context.Background()
	own := seedQueueEnrolment(ctx, t, harness, "own-device")
	other := seedQueueEnrolment(ctx, t, harness, "other-device")
	ownCertificate := &x509.Certificate{Raw: []byte("own-certificate")}
	otherCertificate := &x509.Certificate{Raw: []byte("other-certificate")}
	seedCertificateAssociation(ctx, t, harness, "own-device", ownCertificate)
	seedCertificateAssociation(ctx, t, harness, "other-device", otherCertificate)
	if _, err := harness.ApplicationPool().Exec(ctx, "UPDATE mdm_enrolments SET enabled=true, token_update_tally=1, topic='test', push_magic='test', token_hex='00' WHERE id IN ($1,$2)", own, other); err != nil {
		t.Fatal(err)
	}
	queue := NewPostgresQueue(harness.ApplicationPool())

	resolved, err := queue.ResolveEnrolment(ctx, ownCertificate, deviceEnrolment("own-device"))
	if err != nil || resolved != own {
		t.Fatalf("ResolveEnrolment() = %v, %v, want %v, nil", resolved, err, own)
	}

	// The property this method exists for: a certificate associated with one
	// enrolment must not resolve another, even though both halves of the key
	// are individually valid. Keying on either alone would pass this.
	if _, err := queue.ResolveEnrolment(ctx, otherCertificate, deviceEnrolment("own-device")); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("ResolveEnrolment() with another enrolment's certificate error = %v, want ErrUnauthenticated", err)
	}
	if _, err := queue.ResolveEnrolment(ctx, ownCertificate, deviceEnrolment("other-device")); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("ResolveEnrolment() for another enrolment error = %v, want ErrUnauthenticated", err)
	}
	if _, err := queue.ResolveEnrolment(ctx, &x509.Certificate{Raw: []byte("unknown")}, deviceEnrolment("own-device")); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("ResolveEnrolment() with an unassociated certificate error = %v, want ErrUnauthenticated", err)
	}
	if _, err := queue.ResolveEnrolment(ctx, ownCertificate, deviceEnrolment("")); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("ResolveEnrolment() with an unresolvable channel error = %v, want ErrUnauthenticated", err)
	}

	// The second enrolment is not only a decoy: it must resolve for its own
	// certificate, or the refusals above would pass for the wrong reason.
	resolved, err = queue.ResolveEnrolment(ctx, otherCertificate, deviceEnrolment("other-device"))
	if err != nil || resolved != other {
		t.Fatalf("ResolveEnrolment() for the second enrolment = %v, %v, want %v, nil", resolved, err, other)
	}
}

func deviceEnrolment(udid string) *mdm.Enrollment {
	return &mdm.Enrollment{UDID: udid}
}

func seedCertificateAssociation(ctx context.Context, t *testing.T, harness *testdb.Harness, deviceID string, certificate *x509.Certificate) {
	t.Helper()
	digest := sha256.Sum256(certificate.Raw)
	if _, err := harness.ApplicationPool().Exec(ctx,
		`INSERT INTO mdm_certificate_auth_associations (device_channel_id, certificate_sha256, created_at) VALUES ($1,$2,now())`,
		deviceID, digest[:]); err != nil {
		t.Fatal(err)
	}
}

func TestPostgresQueueParksExpiredInFlightBeforePromotingNext(t *testing.T) {
	t.Parallel()
	harness := startCommandSchema(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	pool := harness.ApplicationPool()

	t.Run("promotes-live-successor-without-inflight-overlap", func(t *testing.T) {
		now := time.Now().UTC().Truncate(time.Microsecond)
		enrolment := seedQueueEnrolment(ctx, t, harness, "expired-inflight-overlap")
		queue := NewPostgresQueue(pool)
		queue.now = func() time.Time { return now }

		first, second := uuid.NewString(), uuid.NewString()
		for _, command := range []QueueCommand{
			{EnrolmentID: enrolment, UUID: first, RequestType: "DeviceInformation", Raw: []byte("first"), ExpiresAt: now.Add(time.Hour)},
			{EnrolmentID: enrolment, UUID: second, RequestType: "DeviceInformation", Raw: []byte("second"), ExpiresAt: now.Add(3 * time.Hour)},
		} {
			if err := queue.Enqueue(ctx, commandorigin.Automatic("fixture"), command); err != nil {
				t.Fatal(err)
			}
		}

		reply, err := queue.ReportAndNext(ctx, enrolment, Result{Status: "Idle"})
		if err != nil || reply.Command == nil || reply.Command.UUID != first {
			t.Fatalf("first idle poll = %#v, err = %v; want %s", reply, err, first)
		}

		// Advance past first's expiry without running the periodic ParkExpired sweeper.
		now = now.Add(2 * time.Hour)

		reply, err = queue.ReportAndNext(ctx, enrolment, Result{Status: "Idle"})
		if err != nil || reply.Command == nil || reply.Command.UUID != second {
			t.Fatalf("second idle poll after expiry = %#v, err = %v; want %s", reply, err, second)
		}

		var inFlightCount int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM mdm_enrolment_queue WHERE enrolment_id=$1 AND state='in_flight'`, enrolment).Scan(&inFlightCount); err != nil {
			t.Fatal(err)
		}
		if inFlightCount != 1 {
			t.Fatalf("in_flight count = %d, want 1", inFlightCount)
		}

		var firstState, parkReason string
		var parkedAt *time.Time
		var hasAlarm bool
		if err := pool.QueryRow(ctx, `
SELECT q.state, COALESCE(q.park_reason,''), q.parked_at,
       EXISTS(SELECT 1 FROM mdm_command_queue_alarms a WHERE a.queue_id=q.id AND a.alarm_kind='expired')
FROM mdm_enrolment_queue q
JOIN mdm_commands c ON c.id=q.command_id
WHERE c.command_uuid=$1`, first).Scan(&firstState, &parkReason, &parkedAt, &hasAlarm); err != nil {
			t.Fatal(err)
		}
		if firstState != string(StateParked) || parkReason != "expired" || parkedAt == nil || !parkedAt.Equal(now) || !hasAlarm {
			t.Fatalf("expired first row = state:%q reason:%q parkedAt:%v alarm:%t; want parked/expired/%s/true", firstState, parkReason, parkedAt, hasAlarm, now)
		}

		var secondState string
		if err := pool.QueryRow(ctx, `SELECT q.state FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE c.command_uuid=$1`, second).Scan(&secondState); err != nil {
			t.Fatal(err)
		}
		if secondState != string(StateInFlight) {
			t.Fatalf("second row state = %q, want %q", secondState, StateInFlight)
		}
	})

	t.Run("parks-sole-expired-inflight-on-idle", func(t *testing.T) {
		now := time.Now().UTC().Truncate(time.Microsecond)
		enrolment := seedQueueEnrolment(ctx, t, harness, "expired-inflight-sole")
		queue := NewPostgresQueue(pool)
		queue.now = func() time.Time { return now }

		sole := uuid.NewString()
		if err := queue.Enqueue(ctx, commandorigin.Automatic("fixture"), QueueCommand{EnrolmentID: enrolment, UUID: sole, RequestType: "DeviceInformation", Raw: []byte("sole"), ExpiresAt: now.Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		reply, err := queue.ReportAndNext(ctx, enrolment, Result{Status: "Idle"})
		if err != nil || reply.Command == nil || reply.Command.UUID != sole {
			t.Fatalf("initial idle poll = %#v, err = %v; want %s", reply, err, sole)
		}

		now = now.Add(2 * time.Hour)
		reply, err = queue.ReportAndNext(ctx, enrolment, Result{Status: "Idle"})
		if err != nil || reply.Command != nil {
			t.Fatalf("idle poll after sole expiry = %#v, err = %v; want empty reply", reply, err)
		}

		var inFlightCount int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM mdm_enrolment_queue WHERE enrolment_id=$1 AND state='in_flight'`, enrolment).Scan(&inFlightCount); err != nil {
			t.Fatal(err)
		}
		if inFlightCount != 0 {
			t.Fatalf("in_flight count = %d, want 0", inFlightCount)
		}

		var state, parkReason string
		var parkedAt *time.Time
		var hasAlarm bool
		if err := pool.QueryRow(ctx, `
SELECT q.state, COALESCE(q.park_reason,''), q.parked_at,
       EXISTS(SELECT 1 FROM mdm_command_queue_alarms a WHERE a.queue_id=q.id AND a.alarm_kind='expired')
FROM mdm_enrolment_queue q
JOIN mdm_commands c ON c.id=q.command_id
WHERE c.command_uuid=$1`, sole).Scan(&state, &parkReason, &parkedAt, &hasAlarm); err != nil {
			t.Fatal(err)
		}
		if state != string(StateParked) || parkReason != "expired" || parkedAt == nil || !parkedAt.Equal(now) || !hasAlarm {
			t.Fatalf("sole expired row = state:%q reason:%q parkedAt:%v alarm:%t; want parked/expired/%s/true", state, parkReason, parkedAt, hasAlarm, now)
		}
	})
}

func TestPostgresQueueRefusesExpiredInFlightSideEffectsAndTerminalTransition(t *testing.T) {
	t.Parallel()
	harness := startCommandSchema(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	pool := harness.ApplicationPool()

	t.Run("late-acknowledged-device-information-no-projection-or-observer", func(t *testing.T) {
		now := time.Now().UTC().Truncate(time.Microsecond)
		const deviceID = "expired-ack-device-info"
		enrolment := seedQueueEnrolment(ctx, t, harness, deviceID)
		if _, err := pool.Exec(ctx, `UPDATE mdm_devices SET platform='macos', model_family='Mac', operating_system='macOS', os_version='26.1', model_identifier='Mac15,1', authentication_generation=gen_random_uuid() WHERE device_channel_id=$1`, deviceID); err != nil {
			t.Fatal(err)
		}
		observerCalls := 0
		queue := NewPostgresQueue(pool, func(context.Context, pgx.Tx, *mdmboundary.TargetMutationScope, uuid.UUID, Result) error {
			observerCalls++
			return nil
		})
		queue.now = func() time.Time { return now }

		cmdUUID := uuid.NewString()
		cmdRaw, err := plist.Marshal(map[string]any{"CommandUUID": cmdUUID, "Command": map[string]any{"RequestType": "DeviceInformation", "Queries": []string{"Model", "OSVersion", "ProductName", "IsSupervised"}}})
		if err != nil {
			t.Fatal(err)
		}
		if err := queue.Enqueue(ctx, commandorigin.Automatic("fixture"), QueueCommand{EnrolmentID: enrolment, UUID: cmdUUID, RequestType: "DeviceInformation", Raw: cmdRaw, ExpiresAt: now.Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		reply, err := queue.ReportAndNext(ctx, enrolment, Result{Status: "Idle"})
		if err != nil || reply.Command == nil || reply.Command.UUID != cmdUUID {
			t.Fatalf("initial idle poll = %#v, err = %v; want %s", reply, err, cmdUUID)
		}

		// Expire without calling ParkExpired, then deliver a late Acknowledged reply.
		now = now.Add(2 * time.Hour)
		ackRaw, err := plist.Marshal(map[string]any{
			"UDID":        deviceID,
			"CommandUUID": cmdUUID,
			"Status":      "Acknowledged",
			"QueryResponses": map[string]any{
				"Model":        "Mac15,2",
				"ProductName":  "VirtualMac2,1",
				"OSVersion":    "26.9.9",
				"ModelName":    "SpoofedMac",
				"IsSupervised": true,
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := queue.ReportAndNext(ctx, enrolment, Result{CommandUUID: cmdUUID, Status: "Acknowledged", Raw: ackRaw}); err != nil {
			t.Fatalf("late acknowledged on expired command returned error: %v", err)
		}

		if observerCalls != 0 {
			t.Fatalf("observer calls = %d, want 0 for expired command", observerCalls)
		}

		var state, parkReason string
		var hasAlarm bool
		if err := pool.QueryRow(ctx, `
SELECT q.state, COALESCE(q.park_reason,''),
       EXISTS(SELECT 1 FROM mdm_command_queue_alarms a WHERE a.queue_id=q.id AND a.alarm_kind='expired')
FROM mdm_enrolment_queue q
JOIN mdm_commands c ON c.id=q.command_id
WHERE c.command_uuid=$1`, cmdUUID).Scan(&state, &parkReason, &hasAlarm); err != nil {
			t.Fatal(err)
		}
		if state != string(StateParked) || parkReason != "expired" || !hasAlarm {
			t.Fatalf("queue row = state:%q reason:%q alarm:%t; want parked/expired/true", state, parkReason, hasAlarm)
		}

		var osVersion, modelID string
		if err := pool.QueryRow(ctx, `SELECT COALESCE(os_version,''), COALESCE(model_identifier,'') FROM mdm_devices WHERE device_channel_id=$1`, deviceID).Scan(&osVersion, &modelID); err != nil {
			t.Fatal(err)
		}
		if osVersion != "26.1" || modelID != "Mac15,1" {
			t.Fatalf("device target mutated by expired command: os=%q model=%q; want 26.1/Mac15,1", osVersion, modelID)
		}

		var supervised *bool
		if err := pool.QueryRow(ctx, `SELECT supervised FROM mdm_enrolments WHERE id=$1`, enrolment).Scan(&supervised); err != nil {
			t.Fatal(err)
		}
		if supervised != nil {
			t.Fatalf("enrolment supervision mutated by expired command: got %t, want NULL", *supervised)
		}

		var factCount int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM mdm_inventory_facts WHERE enrolment_id=$1`, enrolment).Scan(&factCount); err != nil {
			t.Fatal(err)
		}
		if factCount != 0 {
			t.Fatalf("inventory facts projected from expired command: count=%d, want 0", factCount)
		}

		var resultStatus string
		var hasHistory bool
		if err := pool.QueryRow(ctx, `
SELECT r.status,
       EXISTS(SELECT 1 FROM mdm_command_result_history h WHERE h.queue_id=q.id AND h.status='Acknowledged')
FROM mdm_enrolment_queue q
JOIN mdm_commands c ON c.id=q.command_id
JOIN mdm_command_results r ON r.queue_id=q.id
WHERE c.command_uuid=$1`, cmdUUID).Scan(&resultStatus, &hasHistory); err != nil {
			t.Fatal(err)
		}
		if resultStatus != "Acknowledged" || !hasHistory {
			t.Fatalf("late result custody = status:%q history:%t; want Acknowledged/true", resultStatus, hasHistory)
		}
	})

	t.Run("late-error-on-expired-in-flight-stays-parked", func(t *testing.T) {
		now := time.Now().UTC().Truncate(time.Microsecond)
		enrolment := seedQueueEnrolment(ctx, t, harness, "expired-error-device")
		queue := NewPostgresQueue(pool)
		queue.now = func() time.Time { return now }

		cmdUUID := uuid.NewString()
		if err := queue.Enqueue(ctx, commandorigin.Automatic("fixture"), QueueCommand{EnrolmentID: enrolment, UUID: cmdUUID, RequestType: "DeviceInformation", Raw: []byte("info"), ExpiresAt: now.Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		reply, err := queue.ReportAndNext(ctx, enrolment, Result{Status: "Idle"})
		if err != nil || reply.Command == nil || reply.Command.UUID != cmdUUID {
			t.Fatalf("initial idle poll = %#v, err = %v; want %s", reply, err, cmdUUID)
		}

		now = now.Add(2 * time.Hour)
		errRaw, err := plist.Marshal(map[string]any{"UDID": "expired-error-device", "CommandUUID": cmdUUID, "Status": "Error"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := queue.ReportAndNext(ctx, enrolment, Result{CommandUUID: cmdUUID, Status: "Error", Raw: errRaw}); err != nil {
			t.Fatalf("late error on expired command returned error: %v", err)
		}

		var state, parkReason, resultStatus string
		var hasAlarm bool
		if err := pool.QueryRow(ctx, `
SELECT q.state, COALESCE(q.park_reason,''), r.status,
       EXISTS(SELECT 1 FROM mdm_command_queue_alarms a WHERE a.queue_id=q.id AND a.alarm_kind='expired')
FROM mdm_enrolment_queue q
JOIN mdm_commands c ON c.id=q.command_id
JOIN mdm_command_results r ON r.queue_id=q.id
WHERE c.command_uuid=$1`, cmdUUID).Scan(&state, &parkReason, &resultStatus, &hasAlarm); err != nil {
			t.Fatal(err)
		}
		if state != string(StateParked) || parkReason != "expired" || resultStatus != "Error" || !hasAlarm {
			t.Fatalf("expired error row = state:%q reason:%q status:%q alarm:%t; want parked/expired/Error/true", state, parkReason, resultStatus, hasAlarm)
		}
	})

	t.Run("late-acknowledged-erase-does-not-shred-filevault-escrow", func(t *testing.T) {
		now := time.Now().UTC().Truncate(time.Microsecond)
		const deviceID = "expired-erase-filevault"
		enrolment := seedQueueEnrolment(ctx, t, harness, deviceID)
		if _, err := pool.Exec(ctx, `INSERT INTO mdm_filevault_status (device_channel_id, enrolment_id, state) VALUES ($1, $2, 'escrowed_verified')`, deviceID, enrolment); err != nil {
			t.Fatal(err)
		}
		queue := NewPostgresQueue(pool)
		queue.now = func() time.Time { return now }

		cmdUUID := uuid.NewString()
		eraseRaw, err := plist.Marshal(map[string]any{"CommandUUID": cmdUUID, "Command": map[string]any{"RequestType": "EraseDevice"}})
		if err != nil {
			t.Fatal(err)
		}
		if err := queue.Enqueue(ctx, commandorigin.Automatic("fixture"), QueueCommand{EnrolmentID: enrolment, UUID: cmdUUID, RequestType: "EraseDevice", Raw: eraseRaw, ExpiresAt: now.Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		reply, err := queue.ReportAndNext(ctx, enrolment, Result{Status: "Idle"})
		if err != nil || reply.Command == nil || reply.Command.UUID != cmdUUID {
			t.Fatalf("initial idle poll = %#v, err = %v; want %s", reply, err, cmdUUID)
		}

		now = now.Add(2 * time.Hour)
		ackRaw, err := plist.Marshal(map[string]any{"UDID": deviceID, "CommandUUID": cmdUUID, "Status": "Acknowledged"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := queue.ReportAndNext(ctx, enrolment, Result{CommandUUID: cmdUUID, Status: "Acknowledged", Raw: ackRaw}); err != nil {
			t.Fatalf("late erase ack returned error: %v", err)
		}

		var fvState, queueState string
		if err := pool.QueryRow(ctx, `SELECT state FROM mdm_filevault_status WHERE device_channel_id=$1`, deviceID).Scan(&fvState); err != nil {
			t.Fatal(err)
		}
		if err := pool.QueryRow(ctx, `SELECT q.state FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE c.command_uuid=$1`, cmdUUID).Scan(&queueState); err != nil {
			t.Fatal(err)
		}
		if fvState != "escrowed_verified" || queueState != string(StateParked) {
			t.Fatalf("filevault=%q queue=%q; want escrowed_verified/parked", fvState, queueState)
		}
	})

	t.Run("late-notnow-on-expired-in-flight-parks-and-preserves-wake", func(t *testing.T) {
		now := time.Now().UTC().Truncate(time.Microsecond)
		enrolment := seedQueueEnrolment(ctx, t, harness, "expired-notnow-wake")
		queue := NewPostgresQueue(pool)
		queue.now = func() time.Time { return now }

		first, second := uuid.NewString(), uuid.NewString()
		for _, command := range []QueueCommand{
			{EnrolmentID: enrolment, UUID: first, RequestType: "DeviceInformation", Raw: []byte("first"), ExpiresAt: now.Add(time.Hour)},
			{EnrolmentID: enrolment, UUID: second, RequestType: "DeviceInformation", Raw: []byte("second"), ExpiresAt: now.Add(3 * time.Hour)},
		} {
			if err := queue.Enqueue(ctx, commandorigin.Automatic("fixture"), command); err != nil {
				t.Fatal(err)
			}
		}
		reply, err := queue.ReportAndNext(ctx, enrolment, Result{Status: "Idle"})
		if err != nil || reply.Command == nil || reply.Command.UUID != first {
			t.Fatalf("initial idle poll = %#v, err = %v; want %s", reply, err, first)
		}
		if _, err := pool.Exec(ctx, `DELETE FROM mdm_push_dispatch WHERE enrolment_id=$1`, enrolment); err != nil {
			t.Fatal(err)
		}

		now = now.Add(2 * time.Hour)
		reply, err = queue.ReportAndNext(ctx, enrolment, Result{CommandUUID: first, Status: "NotNow", Raw: []byte("not now")})
		if err != nil || !reply.EndSession || len(reply.Body) != 0 {
			t.Fatalf("late NotNow reply = %#v, err = %v; want zero-byte EndSession", reply, err)
		}

		var state, parkReason string
		var hasAlarm bool
		if err := pool.QueryRow(ctx, `
SELECT q.state, COALESCE(q.park_reason,''),
       EXISTS(SELECT 1 FROM mdm_command_queue_alarms a WHERE a.queue_id=q.id AND a.alarm_kind='expired')
FROM mdm_enrolment_queue q
JOIN mdm_commands c ON c.id=q.command_id
WHERE c.command_uuid=$1`, first).Scan(&state, &parkReason, &hasAlarm); err != nil {
			t.Fatal(err)
		}
		if state != string(StateParked) || parkReason != "expired" || !hasAlarm {
			t.Fatalf("expired NotNow row = state:%q reason:%q alarm:%t; want parked/expired/true", state, parkReason, hasAlarm)
		}

		var wakeCount int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM mdm_push_dispatch WHERE enrolment_id=$1`, enrolment).Scan(&wakeCount); err != nil {
			t.Fatal(err)
		}
		if wakeCount != 1 {
			t.Fatalf("push wake count = %d, want 1 for live successor", wakeCount)
		}
	})

	t.Run("direct-mark-terminal-refuses-expired-row", func(t *testing.T) {
		now := time.Now().UTC().Truncate(time.Microsecond)
		enrolment := seedQueueEnrolment(ctx, t, harness, "expired-direct-terminal")
		queue := NewPostgresQueue(pool)
		queue.now = func() time.Time { return now }

		cmdUUID := uuid.NewString()
		if err := queue.Enqueue(ctx, commandorigin.Automatic("fixture"), QueueCommand{EnrolmentID: enrolment, UUID: cmdUUID, RequestType: "DeviceInformation", Raw: []byte("direct"), ExpiresAt: now.Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		reply, err := queue.ReportAndNext(ctx, enrolment, Result{Status: "Idle"})
		if err != nil || reply.Command == nil || reply.Command.UUID != cmdUUID {
			t.Fatalf("initial idle poll = %#v, err = %v; want %s", reply, err, cmdUUID)
		}

		var queueID uuid.UUID
		if err := pool.QueryRow(ctx, `SELECT q.id FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE c.command_uuid=$1`, cmdUUID).Scan(&queueID); err != nil {
			t.Fatal(err)
		}

		now = now.Add(2 * time.Hour)
		marked, err := mdmdb.New(pool).MarkMDMCommandTerminal(ctx, mdmdb.MarkMDMCommandTerminalParams{
			QueueID:   pgconv.UUID(queueID),
			State:     string(StateAcknowledged),
			UpdatedAt: pgconv.Timestamptz(now.UTC()),
		})
		if err != nil {
			t.Fatal(err)
		}
		if marked != 0 {
			t.Fatalf("MarkMDMCommandTerminal on expired row affected %d rows, want 0", marked)
		}
	})
}

func TestPostgresQueueEnforcesSingleInFlightPerEnrolment(t *testing.T) {
	t.Parallel()
	harness := startCommandSchema(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	pool := harness.ApplicationPool()

	enrolmentA := seedQueueEnrolment(ctx, t, harness, "unique-inflight-a")
	enrolmentB := seedQueueEnrolment(ctx, t, harness, "unique-inflight-b")
	expires := time.Now().UTC().Add(time.Hour)

	insertCommand := func(cmdUUID string) uuid.UUID {
		t.Helper()
		id := uuid.New()
		if _, err := pool.Exec(ctx, `INSERT INTO mdm_commands (id, command_uuid, request_type, raw_payload, expires_at) VALUES ($1, $2, 'DeviceInformation', $3, $4)`, id, cmdUUID, []byte("cmd"), expires); err != nil {
			t.Fatal(err)
		}
		return id
	}

	cmdA1 := insertCommand(uuid.NewString())
	cmdA2 := insertCommand(uuid.NewString())
	cmdA3 := insertCommand(uuid.NewString())
	cmdB1 := insertCommand(uuid.NewString())

	queueA1 := uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_enrolment_queue (id, enrolment_id, command_id, queue_position, state, sent_at, attempts) VALUES ($1, $2, $3, 1, 'in_flight', clock_timestamp(), 1)`, queueA1, enrolmentA, cmdA1); err != nil {
		t.Fatal(err)
	}

	// Direct duplicate in_flight insert on the same enrolment must fail with 23505.
	var pgErr *pgconn.PgError
	_, err := pool.Exec(ctx, `INSERT INTO mdm_enrolment_queue (id, enrolment_id, command_id, queue_position, state, sent_at, attempts) VALUES ($1, $2, $3, 2, 'in_flight', clock_timestamp(), 1)`, uuid.New(), enrolmentA, cmdA2)
	if !errors.As(err, &pgErr) || pgErr.Code != "23505" {
		t.Fatalf("duplicate in_flight insert err = %v, want SQLSTATE 23505", err)
	}

	// Multiple queued rows on the same enrolment and an in_flight row on another enrolment remain allowed.
	queueA2 := uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_enrolment_queue (id, enrolment_id, command_id, queue_position, state) VALUES ($1, $2, $3, 2, 'queued'), ($4, $2, $5, 3, 'queued')`, queueA2, enrolmentA, cmdA2, uuid.New(), cmdA3); err != nil {
		t.Fatalf("queued inserts beside in_flight failed: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_enrolment_queue (id, enrolment_id, command_id, queue_position, state, sent_at, attempts) VALUES ($1, $2, $3, 1, 'in_flight', clock_timestamp(), 1)`, uuid.New(), enrolmentB, cmdB1); err != nil {
		t.Fatalf("in_flight insert on distinct enrolment failed: %v", err)
	}

	// Promoting a queued row to in_flight while another is still in_flight must fail with 23505.
	pgErr = nil
	_, err = pool.Exec(ctx, `UPDATE mdm_enrolment_queue SET state = 'in_flight', sent_at = clock_timestamp(), attempts = attempts + 1 WHERE id = $1`, queueA2)
	if !errors.As(err, &pgErr) || pgErr.Code != "23505" {
		t.Fatalf("promoting second row to in_flight err = %v, want SQLSTATE 23505", err)
	}

	// Once the current in_flight row settles, the queued row can become in_flight.
	if _, err := pool.Exec(ctx, `UPDATE mdm_enrolment_queue SET state = 'acknowledged', updated_at = clock_timestamp() WHERE id = $1`, queueA1); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE mdm_enrolment_queue SET state = 'in_flight', sent_at = clock_timestamp(), attempts = attempts + 1 WHERE id = $1`, queueA2); err != nil {
		t.Fatalf("promoting queued row after settlement failed: %v", err)
	}
}
