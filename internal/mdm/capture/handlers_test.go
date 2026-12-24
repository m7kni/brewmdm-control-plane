package capture_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/capture"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/checkin"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/nanomdm/test/protocol"
	"github.com/micromdm/plist"
)

// Consume the automatic queries already queued by TokenUpdate before adding a
// capture-specific command. The persisted UUID and bytes must match the signed
// delivery; no unknown command is discarded. Each one is answered with a signed
// terminal Error, never an acknowledgement: Capture accepts any signed
// Acknowledged DeviceInformation of the witnessed generation, inner UDID or
// not, so an acknowledged drain would itself complete the pair and leave the
// COMMIT-refusal, no-witness and staleness assertions measuring the wrong
// command. Callers still prove that this drain wrote no evidence.
func consumeCaptureInitialQueries(ctx context.Context, t *testing.T, pool *pgxpool.Pool, enrolment uuid.UUID, channel string, send func(map[string]any) []byte) {
	t.Helper()
	rows, err := pool.Query(ctx, `SELECT c.command_uuid,c.raw_payload FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE q.enrolment_id=$1 AND q.state='queued' ORDER BY q.queue_position`, enrolment)
	if err != nil {
		t.Fatal(err)
	}
	type pending struct {
		uuid string
		raw  []byte
	}
	var commands []pending
	for rows.Next() {
		var item pending
		if err := rows.Scan(&item.uuid, &item.raw); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		commands = append(commands, item)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(commands) == 0 {
		return
	}
	delivered := send(map[string]any{"UDID": channel, "Status": "Idle"})
	for _, item := range commands {
		var envelope struct {
			CommandUUID string
			Command     struct {
				RequestType string
				Queries     []string
			}
		}
		if err := plist.Unmarshal(delivered, &envelope); err != nil || envelope.CommandUUID != item.uuid || envelope.Command.RequestType != "DeviceInformation" || len(envelope.Command.Queries) == 0 || !bytes.Equal(delivered, item.raw) {
			t.Fatal("signed delivery did not match the persisted initial DeviceInformation query")
		}
		delivered = send(map[string]any{"UDID": channel, "Status": "Error", "CommandUUID": item.uuid, "ErrorChain": []any{map[string]any{"ErrorCode": 12021, "ErrorDomain": "MCMDMErrorDomain"}}})
		var committed bool
		if err := pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_command_results r JOIN mdm_commands c ON c.id=r.command_id JOIN mdm_enrolment_queue q ON q.id=r.queue_id WHERE r.enrolment_id=$1 AND c.command_uuid=$2 AND c.request_type='DeviceInformation' AND r.status='Error' AND q.state='failed')`, enrolment, item.uuid).Scan(&committed); err != nil || !committed {
			t.Fatal("initial query Error result did not commit as a failed queue entry")
		}
	}
	if len(delivered) != 0 {
		t.Fatal("initial query Error result delivered an unexpected command")
	}
}

// The single pair's device-information.plist must be the redacted form of the
// reply the test meant to capture, not of any other DeviceInformation result.
func assertCapturedReply(t *testing.T, directory string, want map[string]any) {
	t.Helper()
	entries, err := os.ReadDir(directory)
	if err != nil || len(entries) != 1 {
		t.Fatal("one arming reservation expected")
	}
	data, err := os.ReadFile(filepath.Join(directory, entries[0].Name(), "device-information.plist")) // #nosec G304 -- Read generated evidence beneath this test's private temporary directory.
	if err != nil {
		t.Fatal(err)
	}
	assertRedactedShape(t, want, data)
}

func captureFixtureCommand(t *testing.T, commandID, requestType string) []byte {
	t.Helper()
	raw, err := plist.Marshal(map[string]any{"CommandUUID": commandID, "Command": map[string]any{"RequestType": requestType}})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestRealHandlersCaptureOnlyOneNewMatchingAcknowledgedPair(t *testing.T) {
	testRealHandlersCapturePair(t, false)
}

func TestRealHandlersCaptureTargetExistingWithPrehistory(t *testing.T) {
	testRealHandlersCapturePair(t, true)
}

func testRealHandlersCapturePair(t *testing.T, targeted bool) {
	previousSHA := capture.BuildSourceSHA
	capture.BuildSourceSHA = strings.Repeat("a", 40)
	t.Cleanup(func() { capture.BuildSourceSHA = previousSHA })
	var logs bytes.Buffer
	previousLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previousLogger) })
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	harness := testdb.StartWithSchema(t, source)
	directory := t.TempDir()
	if err := os.Chmod(directory, 0700); err != nil { // #nosec G302 -- Private test directory requires owner traversal, unlike a regular file.
		t.Fatal(err)
	}
	settings := capture.Settings{Until: time.Now().Add(30 * time.Minute).Truncate(time.Second), Directory: directory}
	var evidence *capture.Capture
	t.Cleanup(func() { _ = evidence.Close() })
	verifier, err := mdmboundary.NewSignatureVerifier(5 * time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	checkinService := checkin.NewPostgresService(harness.ApplicationPool(), nil)
	checkinService.RequireIssuedIdentity()
	reject := false
	queue := command.NewPostgresQueue(harness.ApplicationPool(), func(context.Context, pgx.Tx, *mdmboundary.TargetMutationScope, uuid.UUID, command.Result) error {
		if reject {
			return errors.New("fixture rollback")
		}
		return nil
	}).WithRequireIssuedIdentity(true)
	mux := http.NewServeMux()
	mux.Handle(mdmboundary.CheckInPath, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		checkin.NewHandler(checkin.HandlerConfig{Verifier: verifier, Service: checkinService, Capture: evidence}).ServeHTTP(w, r)
	}))
	mux.Handle(mdmboundary.ConnectPath, command.NewHandler(command.HandlerConfig{Verifier: verifier, Service: queue}))
	server := httptest.NewServer(mux)
	defer server.Close()

	transport := func() *protocol.Transport {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "capture test identity"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
		der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		certDigest := sha256.Sum256(cert.Raw)
		challenge := sha256.Sum256(append([]byte("capture issued:"), cert.Raw...))
		for _, statement := range []struct {
			sql  string
			args []any
		}{
			{`INSERT INTO mdm_scep_challenges(digest,expires_at,consumed_at) VALUES($1,clock_timestamp()+interval '1 hour',clock_timestamp())`, []any{challenge[:]}},
			{`INSERT INTO mdm_issued_profile_rights(challenge_sha256,rights_mask) VALUES($1,1)`, []any{challenge[:]}},
			{`INSERT INTO mdm_scep_identities(certificate_sha256,certificate_der,expires_at) VALUES($1,$2,$3)`, []any{certDigest[:], cert.Raw, cert.NotAfter}},
			{`INSERT INTO mdm_issued_profile_identities(certificate_sha256,challenge_sha256) VALUES($1,$2)`, []any{certDigest[:], challenge[:]}},
		} {
			if _, err := harness.MigrationPool().Exec(ctx, statement.sql, statement.args...); err != nil {
				t.Fatal(err)
			}
		}
		return protocol.NewTransport(protocol.WithSignMessage(), protocol.WithIdentityProvider(func(context.Context) (*x509.Certificate, crypto.PrivateKey, error) { return cert, key, nil }), protocol.WithMDMURLs(server.URL+mdmboundary.ConnectPath, server.URL+mdmboundary.CheckInPath), protocol.WithClient(server.Client()))
	}
	send := func(transport *protocol.Transport, checkIn bool, body map[string]any, want int) []byte {
		t.Helper()
		raw, err := plist.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		var response *http.Response
		if checkIn {
			response, err = transport.DoCheckIn(ctx, bytes.NewReader(raw))
		} else {
			response, err = transport.DoReportResultsAndFetchNext(ctx, bytes.NewReader(raw))
		}
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = response.Body.Close() }()
		if response.StatusCode != want {
			t.Fatalf("handler status=%d want=%d", response.StatusCode, want)
		}
		data, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	countFiles := func(want int) {
		t.Helper()
		count := 0
		if err := filepath.WalkDir(directory, func(_ string, entry os.DirEntry, err error) error {
			if err == nil && !entry.IsDir() {
				count++
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if count != want {
			t.Fatalf("capture files=%d want=%d", count, want)
		}
	}
	auth := func(id string) map[string]any {
		return map[string]any{"MessageType": "Authenticate", "UDID": id, "SerialNumber": "secret-serial-123", "IMEI": "secret-imei-456", "MEID": "secret-meid-789", "DeviceName": "secret-device-name", "ProductName": "iPhone17,1", "OSVersion": "27.0", "BuildVersion": "24A123", "Model": "iPhone17,1", "Token": []byte("secret-auth-token"), "IdentityCertificate": []byte("secret-certificate")}
	}
	enroll := func(id string, transport *protocol.Transport) uuid.UUID {
		send(transport, true, auth(id), 200)
		send(transport, true, map[string]any{"MessageType": "TokenUpdate", "UDID": id, "Topic": "com.apple.mgmt.capture-test", "PushMagic": "fixture-magic", "Token": []byte{1}}, 200)
		var enrolment uuid.UUID
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT id FROM mdm_enrolments WHERE normalised_id=$1`, id).Scan(&enrolment); err != nil {
			t.Fatal(err)
		}
		return enrolment
	}
	existing := transport()
	if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id) VALUES('existing-channel')`); err != nil {
		t.Fatal(err)
	}
	enroll("existing-channel", existing)
	countFiles(0)
	user := transport()
	userAuthenticate := auth("user-device")
	userAuthenticate["UserID"] = "fixture-user-channel"
	send(user, true, userAuthenticate, 200)
	countFiles(0)
	issue := func(id string, enrolment uuid.UUID, transport *protocol.Transport, requestType string) string {
		t.Helper()
		consumeCaptureInitialQueries(ctx, t, harness.ApplicationPool(), enrolment, id, func(body map[string]any) []byte {
			return send(transport, false, body, 200)
		})
		commandID := uuid.NewString()
		raw := captureFixtureCommand(t, commandID, requestType)
		if err := queue.Enqueue(ctx, commandorigin.Automatic("fixture"), command.QueueCommand{EnrolmentID: enrolment, UUID: commandID, RequestType: requestType, Raw: raw, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		if body := send(transport, false, map[string]any{"UDID": id, "Status": "Idle"}, 200); !bytes.Equal(body, raw) {
			t.Fatal("command was not delivered over handler")
		}
		return commandID
	}
	nativeReply, err := os.ReadFile("../command/testdata/results/apple/information.device/example2.plist")
	if err != nil {
		t.Fatal(err)
	}
	info := func(id, commandID, status string) map[string]any {
		var reply map[string]any
		if err := plist.Unmarshal(nativeReply, &reply); err != nil {
			t.Fatal(err)
		}
		reply["UDID"], reply["CommandUUID"], reply["Status"] = id, commandID, status
		query := reply["QueryResponses"].(map[string]any)
		query["UDID"] = id
		query["EnrollmentID"] = "secret-reply-enrollment"
		query["UnlockToken"] = []byte("secret-unlock-token")
		query["DeviceCertificate"] = []byte("secret-reply-certificate")
		query["UnfamiliarExtension"] = "unlisted-sensitive-extension"
		query["UnrecognisedContainer"] = []any{"unlisted-array-identity"}
		return reply
	}
	var previousID uuid.UUID
	var previousTransport *protocol.Transport
	var previousCommand string
	if targeted {
		previousTransport = transport()
		previousID = enroll("secret-first-udid", previousTransport)
		previousCommand = issue("secret-first-udid", previousID, previousTransport, "DeviceInformation")
		send(previousTransport, false, info("secret-first-udid", previousCommand, "Acknowledged"), 200)
		send(previousTransport, true, map[string]any{"MessageType": "CheckOut", "UDID": "secret-first-udid"}, 200)
		countFiles(0)
		settings, err = capture.LoadSettings(func(key string) (string, bool) {
			values := map[string]string{"BREWMDM_MDM_CAPTURE_UNTIL": settings.Until.Format(time.RFC3339), "BREWMDM_MDM_CAPTURE_DIR": directory, "BREWMDM_MDM_CAPTURE_ENROLMENT_ID": previousID.String()}
			value, ok := values[key]
			return value, ok
		}, time.Now())
		if err != nil {
			t.Fatal(err)
		}
	}
	evidence, err = capture.New(settings, harness.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	queue.WithCapture(evidence)
	// The existing channel is re-enrolled from a new profile without CheckOut:
	// apply the Owner release effect first (BMC-0323 channel binding).
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE mdm_enrolments SET enabled=false,checked_out=true,token_update_tally=0,topic=NULL,push_magic=NULL,token_hex=NULL,updated_at=clock_timestamp() WHERE device_channel_id='existing-channel' AND NOT checked_out`); err != nil {
		t.Fatal(err)
	}
	enroll("existing-channel", transport())
	// The user-device channel has no device enrolment yet and its identity is
	// inside the first-enrolment window (BMC-0324): only its own lineage may
	// Authenticate again.
	send(user, true, userAuthenticate, 200)
	freshUser := auth("fresh-user-device")
	freshUser["UserID"] = "fixture-fresh-user"
	send(transport(), true, freshUser, 200)
	countFiles(0)
	first, second := transport(), transport()
	firstID := enroll("secret-first-udid", first)
	secondID := enroll("secret-second-udid", second)
	if targeted {
		if firstID != previousID {
			t.Fatal("reenrolment replaced existing UUID")
		}
		var history int
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_issued_access_rights_archive WHERE enrolment_id=$1`, firstID).Scan(&history); err != nil || history < 1 {
			t.Fatal("reenrolment lost issuance history")
		}
		var priorFacts int
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_inventory_facts WHERE enrolment_id=$1`, firstID).Scan(&priorFacts); err != nil || priorFacts < 1 {
			t.Fatal("reenrolment lost inventory history")
		}
		send(previousTransport, true, auth("secret-first-udid"), 400)
		send(previousTransport, false, map[string]any{"UDID": "secret-first-udid", "Status": "Idle"}, 400)
	}
	countFiles(0)
	secondCommand := issue("secret-second-udid", secondID, second, "DeviceInformation")
	send(second, false, info("secret-second-udid", secondCommand, "Acknowledged"), 200)
	countFiles(0)
	errorCommand := issue("secret-first-udid", firstID, first, "DeviceInformation")
	send(first, false, info("secret-first-udid", errorCommand, "Error"), 200)
	countFiles(0)
	unrelated := issue("secret-first-udid", firstID, first, "ProfileList")
	send(first, false, info("secret-first-udid", unrelated, "Acknowledged"), 200)
	countFiles(0)
	mismatch := issue("secret-first-udid", firstID, first, "DeviceInformation")
	mismatched := info("secret-first-udid", mismatch, "Acknowledged")
	mismatched["QueryResponses"].(map[string]any)["UDID"] = "foreign-query-udid"
	send(first, false, mismatched, 200)
	countFiles(0)
	matching := issue("secret-first-udid", firstID, first, "DeviceInformation")
	reply := info("secret-first-udid", matching, "Acknowledged")
	send(second, false, reply, 400)
	countFiles(0)
	reject = true
	send(first, false, reply, 503)
	countFiles(0)
	reject = false
	competingCommand := issue("secret-second-udid", secondID, second, "DeviceInformation")
	competingReply := info("secret-second-udid", competingCommand, "Acknowledged")
	// Release matching retries and the other device's acknowledgements
	// together. Real queue row locks, the post-commit hook and Capture's
	// mutex must still yield one matching pair, never a mixed-device pair.
	parallelContext, cancelParallel := context.WithTimeout(ctx, 10*time.Second)
	defer cancelParallel()
	start := make(chan struct{})
	outcomes := make(chan error, 4)
	for _, item := range []struct {
		transport *protocol.Transport
		body      map[string]any
	}{{first, reply}, {second, competingReply}, {first, reply}, {second, competingReply}} {
		raw, err := plist.Marshal(item.body)
		if err != nil {
			t.Fatal(err)
		}
		go func(transport *protocol.Transport, raw []byte) {
			<-start
			response, err := transport.DoReportResultsAndFetchNext(parallelContext, bytes.NewReader(raw))
			if err == nil {
				_, err = io.Copy(io.Discard, response.Body)
				_ = response.Body.Close()
				if response.StatusCode != http.StatusOK {
					err = fmt.Errorf("simultaneous handler status = %d", response.StatusCode)
				}
			}
			outcomes <- err
		}(item.transport, raw)
	}
	close(start)
	for range 4 {
		select {
		case err := <-outcomes:
			if err != nil {
				t.Fatal(err)
			}
		case <-parallelContext.Done():
			t.Fatal("simultaneous real-handler pairing exceeded its bound")
		}
	}
	countFiles(3)
	send(first, false, reply, 200)
	countFiles(3)
	another := issue("secret-first-udid", firstID, first, "DeviceInformation")
	send(first, false, info("secret-first-udid", another, "Acknowledged"), 200)
	countFiles(3)

	entries, err := os.ReadDir(directory)
	if err != nil || len(entries) != 1 {
		t.Fatal("one arming reservation expected")
	}
	pairDirectory := filepath.Join(directory, entries[0].Name())
	files, err := os.ReadDir(pairDirectory)
	if err != nil || len(files) != 3 {
		t.Fatal("exactly two plists and provenance expected")
	}
	allWritten := append([]byte(nil), logs.Bytes()...)
	provenanceBytes, err := os.ReadFile(filepath.Join(pairDirectory, "provenance.json")) // #nosec G304 -- Read generated evidence beneath this test's private temporary directory.
	if err != nil {
		t.Fatal(err)
	}
	var provenance struct {
		SourceSHA                                 string `json:"sourceSha"`
		CaptureTime, AuthenticateTime, ArmedUntil time.Time
		Files                                     map[string]struct {
			SHA256       string
			RedactedKeys []string
		}
	}
	if err := json.Unmarshal(provenanceBytes, &provenance); err != nil {
		t.Fatal(err)
	}
	if provenance.SourceSHA != capture.BuildSourceSHA || provenance.CaptureTime.IsZero() || provenance.AuthenticateTime.IsZero() || !provenance.ArmedUntil.Equal(settings.Until) || len(provenance.Files) != 2 {
		t.Fatal("provenance identity/time/file set incorrect")
	}
	for _, file := range files {
		name := filepath.Join(pairDirectory, file.Name())
		stat, err := os.Stat(name)
		if err != nil || stat.Mode().Perm() != 0600 {
			t.Fatal("capture file not 0600")
		}
		data, err := os.ReadFile(name) // #nosec G304 -- Name comes from ReadDir of this test's generated capture directory.
		if err != nil {
			t.Fatal(err)
		}
		allWritten = append(allWritten, data...)
		if file.Name() == "provenance.json" {
			continue
		}
		sum := sha256.Sum256(data)
		if provenance.Files[file.Name()].SHA256 != hex.EncodeToString(sum[:]) || len(provenance.Files[file.Name()].RedactedKeys) == 0 {
			t.Fatal("missing hash or redacted-key provenance")
		}
		input := auth("secret-first-udid")
		if file.Name() == "device-information.plist" {
			input = reply
		}
		assertRedactedShape(t, input, data)
	}
	for _, secret := range []string{"secret-first-udid", "secret-second-udid", "secret-serial-123", "secret-imei-456", "secret-meid-789", "secret-device-name", "secret-auth-token", "secret-certificate", "secret-unlock-token", "secret-reply-certificate", "secret-reply-enrollment", "58:fe:f7:70:9d:9e", "58:fe:f5:80:29:f3", "V2UVOT7J157L7C1FLLSAABSOV4", "8901 0030 0000 0336 1196", "6905 4911 1205 0650 3488", "89049032004008882600004821436874", "+12018675309", "+14152739164", "EB91134A-B155-4DAB-9D35-CB2EAF82615D", "FDG4225C-L9OY-89BM-JF38-36JR4JOL76B3", "unlisted-sensitive-extension", "unlisted-array-identity"} {
		if bytes.Contains(allWritten, []byte(secret)) || bytes.Contains(allWritten, []byte(base64.StdEncoding.EncodeToString([]byte(secret)))) {
			t.Fatal("capture files or logs leaked a fixture secret")
		}
	}
	// Same-expiry restart refuses an existing reservation even for a third new
	// channel. It does not delete or overwrite the first pair.
	restarted, err := capture.New(settings, harness.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = restarted.Close() }()
	restartHandler := checkin.NewHandler(checkin.HandlerConfig{Verifier: verifier, Service: checkinService, Capture: restarted})
	mux.Handle("/restart", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.URL.Path = mdmboundary.CheckInPath
		restartHandler.ServeHTTP(w, r)
	}))
	third := transport()
	raw, err := plist.Marshal(auth("third-channel"))
	if err != nil {
		t.Fatal(err)
	}
	signature, err := third.SignMessage(ctx, raw)
	if err != nil {
		t.Fatal(err)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPut, server.URL+"/restart", bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Mdm-Signature", signature)
	response, err := server.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != 200 {
		t.Fatal("capture restart changed authentication")
	}
	countFiles(3)
	if bytes.Contains(logs.Bytes(), []byte("third-channel")) || bytes.Contains(logs.Bytes(), []byte("secret-")) {
		t.Fatal("capture failure logs leaked a fixture identifier or secret")
	}
}

func assertRedactedShape(t *testing.T, input map[string]any, redacted []byte) {
	t.Helper()
	raw, err := plist.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	var before, after map[string]any
	if plist.Unmarshal(raw, &before) != nil || plist.Unmarshal(redacted, &after) != nil {
		t.Fatal("capture plist decode failed")
	}
	var compare func(any, any, string)
	compare = func(original, current any, key string) {
		t.Helper()
		if reflect.TypeOf(original) != reflect.TypeOf(current) {
			t.Fatalf("type changed for %s", key)
		}
		switch typed := original.(type) {
		case map[string]any:
			other := current.(map[string]any)
			if len(typed) != len(other) {
				t.Fatal("key presence changed")
			}
			for name, value := range typed {
				got, ok := other[name]
				if !ok {
					t.Fatal("key removed")
				}
				compare(value, got, name)
			}
		case []any:
			other := current.([]any)
			if len(typed) != len(other) {
				t.Fatal("array presence changed")
			}
			for index, value := range typed {
				compare(value, other[index], "")
			}
		case string:
			// The commissioned contract is the test oracle, not the production
			// classifier. Explicit native sensitive-value assertions above are
			// an independent witness that unknown strings cannot be kept.
			switch key {
			case "ProductName", "OSVersion", "BuildVersion", "Model", "MessageType":
				if original != current {
					t.Fatalf("contracted kept value %s changed", key)
				}
			default:
				if !strings.HasPrefix(current.(string), "hmac-sha256:") || original == current {
					t.Errorf("uncontracted string %s was not tagged", key)
				}
			}
		case []byte:
			if !bytes.HasPrefix(current.([]byte), []byte("hmac-sha256:")) || bytes.Equal(typed, current.([]byte)) {
				t.Errorf("data value %s was not tagged", key)
			}
		default:
			if !reflect.DeepEqual(original, current) {
				t.Fatalf("non-string fact %s changed", key)
			}
		}
	}
	compare(before, after, "")
}
