//go:build !no_testdb

package command

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"math/big"
	"testing"
	"time"

	"github.com/google/uuid"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/obs/obstest"
	"github.com/micromdm/nanomdm/mdm"
	"github.com/micromdm/plist"
)

// This observer creates an actual lifecycle race after real resolution, never
// substitutes a canned service error. ReportAndNext rechecks the real signer.
type resolutionObservation struct {
	*PostgresQueue
	after func()
}

func (s resolutionObservation) ResolveEnrolment(ctx context.Context, certificate *x509.Certificate, enrolment *mdm.Enrollment) (uuid.UUID, error) {
	id, err := s.PostgresQueue.ResolveEnrolment(ctx, certificate, enrolment)
	if err == nil {
		s.after()
	}
	return id, err
}

func TestConnectObservationPostgresBranches(t *testing.T) {
	h := startCommandSchema(t)
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	id := seedQueueEnrolment(ctx, t, h, "private-udid-marker")
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, publicKey, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	seedCertificateAssociation(ctx, t, h, "private-udid-marker", certificate)
	queue := NewPostgresQueue(h.ApplicationPool())
	exec := func(t *testing.T, sql string, args ...any) {
		t.Helper()
		if _, err := h.MigrationPool().Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	installFailure := func(t *testing.T, retryOnly bool) func() {
		t.Helper()
		condition := "true"
		if retryOnly {
			condition = "nextval('observation_attempts')>1"
		}
		exec(t, `CREATE SEQUENCE observation_attempts; GRANT USAGE ON SEQUENCE observation_attempts TO brewmdm_app; CREATE FUNCTION observation_fail_connect() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF `+condition+` THEN RAISE EXCEPTION 'private-error-marker'; END IF; RETURN NEW; END $$; CREATE TRIGGER observation_fail_connect BEFORE INSERT OR UPDATE ON mdm_enrolment_connects FOR EACH ROW EXECUTE FUNCTION observation_fail_connect()`)
		return func() {
			exec(t, `DROP TRIGGER observation_fail_connect ON mdm_enrolment_connects; DROP FUNCTION observation_fail_connect(); DROP SEQUENCE observation_attempts`)
		}
	}
	cases := []struct {
		name, status, command           string
		want                            int
		causes                          []string
		cancel, retire, fail, retryFail bool
	}{
		{name: "resolution unavailable", status: "Idle", want: 503, causes: []string{"connect-resolution-unavailable"}, cancel: true},
		{name: "report unauthenticated", status: "Idle", want: 400, causes: []string{"connect-report-unauthenticated"}, retire: true},
		{name: "report unavailable", status: "Idle", want: 503, causes: []string{"connect-report-unavailable"}, fail: true},
		{name: "unknown command recovered", status: "Acknowledged", command: "private-token-marker", want: 200, causes: []string{"connect-obsolete-result"}},
		{name: "unknown command retry fails", status: "Acknowledged", command: "private-token-marker", want: 503, causes: []string{"connect-obsolete-result", "connect-report-unavailable"}, retryFail: true},
		{name: "unknown status omitted", status: "private-token-marker", command: "private-token-marker", want: 503, causes: []string{"connect-report-unavailable"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			exec(t, `DELETE FROM mdm_enrolment_connects WHERE enrolment_id=$1`, id)
			if tc.fail || tc.retryFail {
				undo := installFailure(t, tc.retryFail)
				defer undo()
			}
			var service ProtocolService = queue
			if tc.retire {
				service = resolutionObservation{PostgresQueue: queue, after: func() {
					exec(t, `UPDATE mdm_enrolments SET enabled=false,token_update_tally=0,topic=NULL,push_magic=NULL,token_hex=NULL WHERE id=$1`, id)
				}}
				defer exec(t, `UPDATE mdm_enrolments SET enabled=true,token_update_tally=1,topic='topic',push_magic='magic',token_hex='00' WHERE id=$1`, id)
			}
			runCtx, signals := obstest.CaptureDeviceSignals(ctx, t)
			if tc.cancel {
				var stop context.CancelFunc
				runCtx, stop = context.WithCancel(runCtx)
				stop()
			}
			raw := connectObservationBody(t, tc.status, tc.command)
			r := serveObservedConnect(runCtx, t, HandlerConfig{Verifier: observationVerifier{certificate: certificate}, Service: service}, bytes.NewReader(raw), "PUT", mdmboundary.ConnectPath)
			requireConnectResponse(t, r, tc.want)
			signals.RequireCauses(t, "mdm-connect", tc.causes...)
			if tc.status != "private-token-marker" {
				signals.RequireSpanField(t, "brewmdm.mdm.returned_status", tc.status)
			}
			assertConnectPrivate(t, signals, raw, certificate.Raw, []byte(id.String()))
		})
	}

	// Exercise real queue delivery and all five returned statuses. Nothing in the
	// observation code touches result receipt, queue ordering or secret custody.
	for _, status := range []string{"Acknowledged", "Error", "CommandFormatError", "NotNow", "Idle"} {
		t.Run(status, func(t *testing.T) {
			commandID := uuid.NewString()
			raw, err := plist.Marshal(map[string]any{"CommandUUID": commandID, "Command": map[string]any{"RequestType": "DeviceInformation", "Queries": []string{"Model"}}})
			if err != nil {
				t.Fatal(err)
			}
			if err := queue.Enqueue(ctx, commandorigin.Automatic("fixture"), QueueCommand{EnrolmentID: id, UUID: commandID, RequestType: "DeviceInformation", Raw: raw, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
				t.Fatal(err)
			}
			defer exec(t, `DELETE FROM mdm_enrolment_queue WHERE enrolment_id=$1`, id)
			runCtx, signals := obstest.CaptureDeviceSignals(ctx, t)
			requestBody := connectObservationBody(t, status, "")
			r := serveObservedConnect(runCtx, t, HandlerConfig{Verifier: observationVerifier{certificate: certificate}, Service: queue}, bytes.NewReader(requestBody), "PUT", mdmboundary.ConnectPath)
			if r.Code != 200 || r.Body.Len() == 0 {
				t.Fatalf("queue delivery failed: status=%d bytes=%d", r.Code, r.Body.Len())
			}
			signals.RequireCauses(t, "mdm-connect")
			signals.RequireSpanField(t, "brewmdm.mdm.returned_status", status)
			signals.RequireSpanField(t, "brewmdm.mdm.delivered_request_type", "DeviceInformation")
			assertConnectPrivate(t, signals, requestBody, r.Body.Bytes(), certificate.Raw, []byte(id.String()), []byte(commandID))
		})
	}
	// Poisoned queue metadata may still be delivered by the existing queue, but
	// can never become an arbitrary telemetry field. No protocol policy changes.
	t.Run("unknown delivery type omitted", func(t *testing.T) {
		commandID := uuid.NewString()
		if err := queue.Enqueue(ctx, commandorigin.Automatic("fixture"), QueueCommand{EnrolmentID: id, UUID: commandID, RequestType: "private-token-marker", Raw: []byte("private-machineinfo-marker"), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		runCtx, signals := obstest.CaptureDeviceSignals(ctx, t)
		r := serveObservedConnect(runCtx, t, HandlerConfig{Verifier: observationVerifier{certificate: certificate}, Service: queue}, bytes.NewReader(connectObservationBody(t, "Idle", "")), "PUT", mdmboundary.ConnectPath)
		if r.Code != 200 || r.Body.String() != "private-machineinfo-marker" {
			t.Fatal("telemetry altered unknown command delivery")
		}
		assertConnectPrivate(t, signals, certificate.Raw, []byte(commandID), []byte(id.String()))
	})
}
