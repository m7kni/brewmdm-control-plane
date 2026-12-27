package httpapi

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/endpointlogstream"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	contract "github.com/m7kni/brewmdm-protocol/go/endpointlogstream"
)

// beforeLogCommit runs the fixture's class change after service admission,
// without substituting the transaction or inserting a production hook.
type beforeLogCommit struct {
	endpointlogstream.Repository
	before func()
}

func (r beforeLogCommit) Commit(ctx context.Context, custody endpointlogstream.Custody, batch endpointlogstream.Batch, receipt endpointlogstream.Receipt) (endpointlogstream.Receipt, bool, error) {
	r.before()
	return r.Repository.Commit(ctx, custody, batch, receipt)
}

func TestAgentEndpointLogStreamResolveCauses(t *testing.T) {
	t.Parallel()
	harness := startLedgerSchemaHarness(t)
	pool := harness.ApplicationPool()
	ctx := t.Context()
	actor, sessionID := uuid.NewString(), uuid.NewString()
	if _, err := pool.Exec(ctx, `WITH person AS (INSERT INTO users(id,state,created_at) VALUES($1,'active',clock_timestamp()) RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, actor); err != nil {
		t.Fatal(err)
	}
	tokenDigest := sha256.Sum256([]byte("fixture-owner-token"))
	csrfDigest := sha256.Sum256([]byte("fixture-owner-csrf"))
	if _, err := pool.Exec(ctx, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,created_at,last_seen_at,idle_expires_at,absolute_expires_at)
		VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),clock_timestamp(),'infinity'::timestamptz,'infinity'::timestamptz)`, sessionID, actor, tokenDigest[:], csrfDigest[:]); err != nil {
		t.Fatal(err)
	}
	testdb.SignIn(ctx, t, pool, sessionID)
	owner := auth.Session{ID: sessionID, UserID: actor, Scope: auth.GeneralSession}
	type scenario struct {
		name, cause, class, mutation string
		want                         int
		changeToAudit                bool
	}
	cases := []scenario{
		{name: "legacy-diagnostic", cause: "invalid-response", class: "diagnostic", want: http.StatusOK},
		{name: "legacy-audit", cause: "invalid-report", class: "audit", mutation: "dependency-event", want: http.StatusOK},
	}
	for _, cause := range []string{"resolve-content-type", "resolve-content-encoding", "resolve-cache-control", "resolve-wire-contract"} {
		cases = append(cases,
			scenario{name: "diagnostic-" + cause, cause: cause, class: "diagnostic", want: http.StatusOK},
			scenario{name: "audit-" + cause, cause: cause, class: "audit", want: http.StatusBadRequest},
		)
	}
	cases = append(cases, []scenario{
		{name: "class-changes-after-admission", cause: "resolve-wire-contract", class: "diagnostic", want: http.StatusBadRequest, changeToAudit: true},
		{name: "wrong-event", cause: "resolve-content-encoding", class: "diagnostic", mutation: "dependency-event", want: http.StatusBadRequest},
		{name: "missing-stage", cause: "resolve-content-type", class: "diagnostic", mutation: "missing-stage", want: http.StatusBadRequest},
		{name: "wrong-stage", cause: "resolve-content-type", class: "diagnostic", mutation: "wrong-stage", want: http.StatusBadRequest},
		{name: "wrong-component", cause: "resolve-content-type", class: "diagnostic", mutation: "wrong-component", want: http.StatusBadRequest},
		{name: "extra-disposition", cause: "resolve-content-type", class: "diagnostic", mutation: "extra-disposition", want: http.StatusBadRequest},
		{name: "wrong-severity", cause: "resolve-content-type", class: "diagnostic", mutation: "wrong-severity", want: http.StatusBadRequest},
		{name: "in-band-class", cause: "resolve-content-type", class: "diagnostic", mutation: "in-band-class", want: http.StatusBadRequest},
		{name: "unknown", cause: "resolve-unregistered", class: "diagnostic", want: http.StatusBadRequest},
		{name: "wrong-device-bearer", cause: "resolve-content-type", class: "diagnostic", mutation: "wrong-device-bearer", want: http.StatusBadRequest},
	}...)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			deviceKey := key
			if tc.mutation == "wrong-device-bearer" {
				deviceKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
			}
			publicKey, err := deviceKey.PublicKey.ECDH()
			if err != nil {
				t.Fatal(err)
			}
			token, deviceID := seedAgentEndpointLogStreamDeviceWithKey(ctx, t, harness, publicKey.Bytes())
			if _, err := pool.Exec(ctx, `INSERT INTO endpoint_log_stream_configurations
				(device_id,state,retention_class,issued_at,expires_at,revision,configured_by_user_id,configured_at)
				VALUES($1,'enabled',$2,clock_timestamp(),clock_timestamp()+interval '10 minutes',1,$3,clock_timestamp())`, deviceID, tc.class, actor); err != nil {
				t.Fatal(err)
			}
			repo := endpointlogstream.NewPostgresRepository(pool)
			commits := 0
			observed := beforeLogCommit{Repository: repo, before: func() {
				commits++
				if tc.changeToAudit {
					result, err := pool.Exec(ctx, `UPDATE endpoint_log_stream_configurations SET retention_class='audit',revision=revision+1 WHERE device_id=$1 AND retention_class='diagnostic'`, deviceID)
					if err != nil || result.RowsAffected() != 1 {
						t.Fatalf("change the admitted configuration: %v (%d rows)", err, result.RowsAffected())
					}
				}
			}}
			service := endpointlogstream.New(repo, endpointlogstream.P1363Verifier{}, observed)
			router := agentLogRouterWith(t, NewAgentSessionAuthorizer(pool), service)
			batchID := uuid.New()
			raw := signedResolveCauseBatch(t, key, batchID, tc.cause, tc.mutation)
			request := httptest.NewRequest(http.MethodPost, "/agent/v1/endpoint-log-stream/batches", bytes.NewReader(gzipBytes(t, raw)))
			request.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(token))
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Content-Encoding", "gzip")
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != tc.want {
				t.Errorf("signed mixed batch status=%d body=%q, want %d", response.Code, response.Body.String(), tc.want)
			}
			accepted := tc.want == http.StatusOK
			if commits > 1 || (commits == 1) != (accepted || tc.changeToAudit) {
				t.Errorf("commit attempts=%d, want one only for an admitted batch", commits)
			}
			var batches, records, refusals, audits int
			if err := pool.QueryRow(ctx, `SELECT
				(SELECT count(*) FROM endpoint_log_stream_batches WHERE batch_id=$2),
				(SELECT count(*) FROM endpoint_log_stream_records WHERE device_id=$1),
				(SELECT count(*) FROM endpoint_log_stream_refused_receipts WHERE batch_id=$2),
				(SELECT count(*) FROM endpoint_log_stream_audit_events WHERE device_id=$1 AND event='batch-accepted')`, deviceID, batchID).Scan(&batches, &records, &refusals, &audits); err != nil {
				t.Fatal(err)
			}
			if !accepted {
				if batches != 0 || records != 0 || refusals != 0 || audits != 0 || bytes.Contains(response.Body.Bytes(), []byte(`"streamReceiptId"`)) {
					t.Fatalf("refusal left batches=%d records=%d refusals=%d success audits=%d body=%q", batches, records, refusals, audits, response.Body.String())
				}
				return
			}
			var receipt struct {
				BatchID, FirstSequence, LastSequence, StreamReceiptID, Disposition string
			}
			if err := json.Unmarshal(response.Body.Bytes(), &receipt); err != nil || receipt.BatchID != batchID.String() || receipt.Disposition != "accepted" || receipt.FirstSequence != "1" || receipt.LastSequence != "2" || receipt.StreamReceiptID == "" {
				t.Errorf("invalid acceptance receipt: %s (%v)", response.Body.String(), err)
			}
			if batches != 1 || records != 2 || refusals != 0 || audits != 1 {
				t.Fatalf("acceptance left batches=%d records=%d refusals=%d success audits=%d", batches, records, refusals, audits)
			}
			var payload []byte
			var class, receiptID, queryCause string
			var unrelated bool
			if err := pool.QueryRow(ctx, `SELECT payload,retention_class,receipt_id::text,
				(SELECT cause FROM endpoint_log_stream_records WHERE device_id=$1 AND event<>'daemon-started'),
				EXISTS(SELECT 1 FROM endpoint_log_stream_records WHERE device_id=$1 AND event='daemon-started' AND cause IS NULL)
				FROM endpoint_log_stream_batches WHERE batch_id=$2`, deviceID, batchID).Scan(&payload, &class, &receiptID, &queryCause, &unrelated); err != nil {
				t.Fatal(err)
			}
			wantQueryCause := tc.cause
			if strings.HasPrefix(tc.cause, "resolve-") {
				wantQueryCause = "invalid-response" // The existing owner query vocabulary is unchanged.
			}
			if !bytes.Equal(payload, raw) || class != tc.class || receiptID != receipt.StreamReceiptID || !unrelated || queryCause != wantQueryCause {
				t.Fatalf("wrong persisted payload, class, receipt or projection: exact payload=%t class=%q receipt=%q unrelated=%t cause=%q", bytes.Equal(payload, raw), class, receiptID, unrelated, queryCause)
			}
			from := time.Unix(1785542400, 0).UTC()
			got, err := service.Query(ctx, owner, endpointlogstream.Query{DeviceID: deviceID, From: from, To: from.Add(time.Minute), Cause: wantQueryCause})
			if err != nil || len(got.Records) != 1 || got.Records[0].Cause != wantQueryCause || got.Records[0].DeviceID != deviceID {
				t.Fatalf("entitled owner cause filter: %+v (%v), want one %q cause", got, err, wantQueryCause)
			}
		})
	}
}

func signedResolveCauseBatch(t *testing.T, key *ecdsa.PrivateKey, batchID uuid.UUID, cause, mutation string) []byte {
	t.Helper()
	attr := func(key, value string) map[string]any {
		return map[string]any{"key": key, "value": map[string]any{"stringValue": value}}
	}
	event, component, stage := "endpoint-update-poll-failed", "daemon", "resolve"
	switch mutation {
	case "dependency-event":
		event = "dependency-edges-publication-failed"
	case "wrong-component":
		component = "containment"
	case "wrong-stage":
		stage = "session"
	}
	details := []any{attr("brewmdm.component", component), attr("brewmdm.event", event)}
	if mutation != "missing-stage" && cause != "invalid-report" {
		details = append(details, attr("brewmdm.stage", stage))
	}
	details = append(details, attr("brewmdm.cause", cause))
	if mutation == "extra-disposition" {
		details = append(details, attr("brewmdm.disposition", "failed"))
	}
	severityNumber, severityText := 17, "ERROR"
	if mutation == "wrong-severity" {
		severityNumber, severityText = 9, "INFO"
	}
	records := []any{
		map[string]any{"timeUnixNano": "1785542400000000000", "severityNumber": 9, "severityText": "INFO", "attributes": []any{attr("brewmdm.component", "daemon"), attr("brewmdm.event", "daemon-started")}},
		map[string]any{"timeUnixNano": "1785542401000000000", "severityNumber": severityNumber, "severityText": severityText, "attributes": details},
	}
	return signedEndpointLogHTTPFixture(t, key, batchID, records, mutation == "in-band-class")
}

func signedEndpointLogHTTPFixture(t *testing.T, key *ecdsa.PrivateKey, batchID uuid.UUID, records []any, inBandClass bool) []byte {
	t.Helper()
	encode := func(v any) []byte {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	attr := func(key, value string) map[string]any {
		return map[string]any{"key": key, "value": map[string]any{"stringValue": value}}
	}
	resources := []any{map[string]any{
		"resource":  map[string]any{"attributes": []any{attr("service.name", "brewmdm.endpoint"), attr("service.namespace", "uk.brewmdm"), attr("telemetry.sdk.name", "brewmdm"), attr("telemetry.sdk.language", "swift")}},
		"scopeLogs": []any{map[string]any{"scope": map[string]any{}, "logRecords": records}},
	}}
	count := uint64(len(records))
	countText := strconv.FormatUint(count, 10)
	loss := []any{}
	payloadDigest, lossDigest := sha256.Sum256(encode(resources)), sha256.Sum256(encode(loss))
	var signed bytes.Buffer
	for _, field := range [][]byte{[]byte(contract.BatchSchemaIDV1), batchID[:], binary.BigEndian.AppendUint64(nil, 1), binary.BigEndian.AppendUint64(nil, count), binary.BigEndian.AppendUint64(nil, count), lossDigest[:], payloadDigest[:]} {
		// All frames have fixed, small lengths in this fixture.
		signed.Write(binary.BigEndian.AppendUint16(nil, uint16(len(field)))) // #nosec G115 -- fixed fixture frames.
		signed.Write(field)
	}
	digest := sha256.Sum256(signed.Bytes())
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	order := key.Params().N
	if s.Cmp(new(big.Int).Rsh(new(big.Int).Set(order), 1)) > 0 {
		s.Sub(order, s)
	}
	signature := make([]byte, 64)
	r.FillBytes(signature[:32])
	s.FillBytes(signature[32:])
	envelope := map[string]any{
		"schemaId": contract.BatchSchemaIDV1, "protocolVersion": 1,
		"batchId": batchID.String(), "firstSequence": "1", "lastSequence": countText, "recordCount": countText,
		"resourceLogs": resources, "lossIntervals": loss,
		"uncompressedPayloadSha256": base64.RawURLEncoding.EncodeToString(payloadDigest[:]),
		"lossLedgerSha256":          base64.RawURLEncoding.EncodeToString(lossDigest[:]),
		"signature":                 map[string]any{"purpose": "endpoint-log-batch-v1", "domain": "brewmdm endpoint-log-batch v1", "algorithm": "p256-sha256-p1363", "value": base64.RawURLEncoding.EncodeToString(signature)},
	}
	if inBandClass {
		envelope["retentionClass"] = "diagnostic"
	}
	return encode(envelope)
}
