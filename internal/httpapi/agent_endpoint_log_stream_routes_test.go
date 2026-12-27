package httpapi

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/endpointlogstream"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	contract "github.com/m7kni/brewmdm-protocol/go/endpointlogstream"
)

type logAuthority struct{}

func (logAuthority) Authorize(context.Context, endpoint.SessionTokenDigest) (string, error) {
	return "00000000-0000-0000-0000-000000000001", nil
}

type logAuthorityFailure struct{ err error }

func (a logAuthorityFailure) Authorize(context.Context, endpoint.SessionTokenDigest) (string, error) {
	return "", a.err
}

type logService struct {
	accepted    []byte
	acceptCalls int
	disposition string
	acceptErr   error
	incomplete  bool
	resolveErr  error
}

func (s *logService) Accept(_ context.Context, _ []byte, raw []byte) (endpointlogstream.Receipt, bool, error) {
	s.acceptCalls++
	s.accepted = append([]byte(nil), raw...)
	if s.acceptErr != nil {
		return endpointlogstream.Receipt{}, false, s.acceptErr
	}
	if s.incomplete {
		return endpointlogstream.Receipt{}, false, nil
	}
	disposition := s.disposition
	if disposition == "" {
		disposition = "accepted"
	}
	return endpointlogstream.Receipt{BatchID: "00000000-0000-0000-0000-000000000002", FirstSequence: "1", LastSequence: "1", StreamReceiptID: "00000000-0000-0000-0000-000000000003", ReceivedAt: time.Unix(1, 0), Disposition: disposition}, false, nil
}

func TestAgentEndpointLogStreamRoutePreservesRefusedReceiptAndTransientFailure(t *testing.T) {
	t.Parallel()
	service := &logService{disposition: "refused"}
	response := performAgentLogBatch(t, service)
	if response.Code != http.StatusOK || !bytes.Contains(response.Body.Bytes(), []byte(`"disposition":"refused"`)) {
		t.Fatalf("refused status=%d body=%s", response.Code, response.Body.String())
	}

	service = &logService{acceptErr: endpointlogstream.ErrUnavailable}
	response = performAgentLogBatch(t, service)
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("transient status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestAgentEndpointLogStreamRouteClassifiesAuthorityAndTerminalAdmissionFailures(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name string
		err  error
		want int
	}{
		{name: "authority lost", err: endpointlogstream.ErrAuthority, want: http.StatusUnauthorized},
		{name: "invalid payload", err: endpointlogstream.ErrInvalid, want: http.StatusBadRequest},
		{name: "signature or digest refused", err: endpointlogstream.ErrRefused, want: http.StatusBadRequest},
	} {
		t.Run(test.name, func(t *testing.T) {
			response := performAgentLogBatch(t, &logService{acceptErr: test.err})
			if response.Code != test.want {
				t.Fatalf("failure %v status=%d body=%q, want %d", test.err, response.Code, response.Body.String(), test.want)
			}
		})
	}
}

// revokingPostgresLogAuthority delegates the production pre-body check, then
// performs the only test-only action: revoking the database session in the
// interleaving before Service.Accept resolves custody. It deliberately does
// not substitute any authorization or custody rule.
type revokingPostgresLogAuthority struct {
	authority *PostgresAgentSessionAuthorizer
	pool      *pgxpool.Pool
	deviceID  string
	checked   bool
}

func (a *revokingPostgresLogAuthority) Authorize(ctx context.Context, token endpoint.SessionTokenDigest) (string, error) {
	deviceID, err := a.authority.Authorize(ctx, token)
	if err != nil {
		return "", err
	}
	a.checked = true
	if _, err := a.pool.Exec(ctx, "UPDATE device_sessions SET status='revoked', revoked_at=clock_timestamp() WHERE device_id=$1", a.deviceID); err != nil {
		return "", ErrAgentSessionUnavailable
	}
	return deviceID, nil
}

func TestAgentEndpointLogStreamRouteReturns401WhenRealCustodyIsRevokedAfterAdmission(t *testing.T) {
	t.Parallel()
	harness := startLedgerSchemaHarness(t)
	ctx := context.Background()

	token, deviceID := seedAgentEndpointLogStreamDevice(ctx, t, harness)
	repository := endpointlogstream.NewPostgresRepository(harness.ApplicationPool())
	authority := &revokingPostgresLogAuthority{
		authority: NewAgentSessionAuthorizer(harness.ApplicationPool()),
		pool:      harness.ApplicationPool(),
		deviceID:  deviceID,
	}
	router := agentLogRouterWith(t, authority, endpointlogstream.New(repository, endpointlogstream.P1363Verifier{}, repository))
	request := httptest.NewRequest(http.MethodPost, "/agent/v1/endpoint-log-stream/batches", bytes.NewReader(gzipBytes(t, []byte(`{"invalid":true}`))))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Content-Encoding", "gzip")
	request.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(token))
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if !authority.checked || response.Code != http.StatusUnauthorized {
		t.Fatalf("revoked-after-admission checked=%v status=%d body=%q, want production admission then 401", authority.checked, response.Code, response.Body.String())
	}

	var batches, refusals int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT
		(SELECT count(*) FROM endpoint_log_stream_batches),
		(SELECT count(*) FROM endpoint_log_stream_refused_receipts)`).Scan(&batches, &refusals); err != nil {
		t.Fatalf("read revoked-after-admission effects: %v", err)
	}
	if batches != 0 || refusals != 0 {
		t.Fatalf("revoked-after-admission effects batches=%d refusals=%d, want none", batches, refusals)
	}
}

func seedAgentEndpointLogStreamDevice(ctx context.Context, t *testing.T, harness *testdb.Harness) ([]byte, string) {
	t.Helper()
	return seedAgentEndpointLogStreamDeviceWithKey(ctx, t, harness, append([]byte{4}, bytes.Repeat([]byte{1}, 64)...))
}

func seedAgentEndpointLogStreamDeviceWithKey(ctx context.Context, t *testing.T, harness *testdb.Harness, publicKey []byte) ([]byte, string) {
	t.Helper()
	deviceID := uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(state) VALUES('active') RETURNING id),
owner AS (INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person RETURNING user_id AS id)
INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix) SELECT $1,$2,'test','active',clock_timestamp(),owner.id,'macos','/opt/homebrew' FROM owner`, deviceID, "endpoint log "+deviceID); err != nil {
		t.Fatalf("seed endpoint: %v", err)
	}
	return seedAgentEndpointLogStreamSession(ctx, t, harness, deviceID, publicKey), deviceID
}

func seedAgentEndpointLogStreamSession(ctx context.Context, t *testing.T, harness *testdb.Harness, deviceID string, publicKey []byte) []byte {
	t.Helper()
	keyID, challengeID, sessionID := uuid.NewString(), uuid.NewString(), uuid.NewString()
	token := sha256.Sum256([]byte("endpoint-log-session-" + sessionID))
	digest := sha256.Sum256(token[:])
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_keys(id,device_id,generation,public_key,status,created_at) VALUES($1,$2,1,$3,'active',clock_timestamp())`, keyID, deviceID, publicKey); err != nil {
		t.Fatalf("seed device key: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_authentication_challenges(id,device_id,key_id,challenge_digest,body_digest,purpose,status,issued_at,expires_at,consumed_at) VALUES($1,$2,$3,$4,$5,'device-session','consumed',clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp())`, challengeID, deviceID, keyID, []byte("challenge"), []byte("body")); err != nil {
		t.Fatalf("seed challenge: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_sessions(id,device_id,key_id,authentication_challenge_id,token_digest,status,created_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,$3,$4,$5,'active',clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`, sessionID, deviceID, keyID, challengeID, digest[:]); err != nil {
		t.Fatalf("seed device session: %v", err)
	}
	return token[:]
}

func TestAgentEndpointLogStreamRouteRejectsMalformedAuthenticatedRequestBeforeAdmission(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name            string
		contentType     string
		contentEncoding string
		idempotency     string
	}{
		{name: "noncanonical content type", contentType: "application/json; charset=utf-8", contentEncoding: "gzip"},
		{name: "stacked content encoding", contentType: "application/json", contentEncoding: "gzip, gzip"},
		{name: "forbidden idempotency key", contentType: "application/json", contentEncoding: "gzip", idempotency: "unexpected"},
	} {
		t.Run(test.name, func(t *testing.T) {
			service := &logService{}
			router := agentLogRouter(t, service)
			request := httptest.NewRequest(http.MethodPost, "/agent/v1/endpoint-log-stream/batches", bytes.NewReader(gzipBytes(t, []byte(`{"batch":true}`))))
			request.Header.Set("Content-Type", test.contentType)
			request.Header.Set("Content-Encoding", test.contentEncoding)
			request.Header.Set("Authorization", agentLogBearer())
			if test.idempotency != "" {
				request.Header.Set("Idempotency-Key", test.idempotency)
			}
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != http.StatusBadRequest || service.acceptCalls != 0 || len(service.accepted) != 0 {
				t.Fatalf("malformed request status=%d calls=%d body=%q", response.Code, service.acceptCalls, response.Body.String())
			}
		})
	}
}

func TestAgentEndpointLogStreamRouteDistinguishesBearerRefusalAndConfigurationAuthorityUnavailable(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name      string
		authority AgentSessionAuthorizer
		bearer    string
		want      int
	}{
		{name: "missing bearer", authority: logAuthority{}, want: http.StatusUnauthorized},
		{name: "invalid bearer", authority: logAuthority{}, bearer: "Bearer invalid", want: http.StatusUnauthorized},
		{name: "unavailable authority", authority: logAuthorityFailure{err: ErrAgentSessionUnavailable}, bearer: agentLogBearer(), want: http.StatusServiceUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			service := &logService{}
			router := agentLogRouterWith(t, test.authority, service)
			request := httptest.NewRequest(http.MethodGet, "/agent/v1/endpoint-log-stream/configuration", nil)
			if test.bearer != "" {
				request.Header.Set("Authorization", test.bearer)
			}
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != test.want {
				t.Fatalf("authority status=%d body=%q, want %d", response.Code, response.Body.String(), test.want)
			}
		})
	}
}

func TestAgentEndpointLogStreamBatchReturns503WhenAuthorityIsUnavailable(t *testing.T) {
	t.Parallel()
	service := &logService{}
	router := agentLogRouterWith(t, logAuthorityFailure{err: ErrAgentSessionUnavailable}, service)
	request := httptest.NewRequest(http.MethodPost, "/agent/v1/endpoint-log-stream/batches", bytes.NewReader(gzipBytes(t, []byte(`{"batch":true}`))))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Content-Encoding", "gzip")
	request.Header.Set("Authorization", agentLogBearer())
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable || service.acceptCalls != 0 {
		t.Fatalf("unavailable batch authority status=%d calls=%d body=%q, want %d and no admission", response.Code, service.acceptCalls, response.Body.String(), http.StatusServiceUnavailable)
	}
}

func TestAgentEndpointLogStreamRouteEnforcesExactCompressedAndDecompressedBounds(t *testing.T) {
	t.Parallel()
	limit := int(contract.EndpointLogStreamV1OuterIngressBytes)
	tests := []struct {
		name string
		body []byte
		want int
	}{
		{name: "compressed exact", body: gzipBytesWithExactCompressedLength(t, limit), want: http.StatusOK},
		{name: "compressed over", body: gzipBytesWithExactCompressedLength(t, limit+1), want: http.StatusBadRequest},
		{name: "decompressed exact", body: gzipBytes(t, bytes.Repeat([]byte{'x'}, limit)), want: http.StatusOK},
		{name: "decompressed over", body: gzipBytes(t, bytes.Repeat([]byte{'x'}, limit+1)), want: http.StatusBadRequest},
		{name: "invalid gzip", body: []byte("not gzip"), want: http.StatusBadRequest},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			service := &logService{}
			router := agentLogRouter(t, service)
			request := httptest.NewRequest(http.MethodPost, "/agent/v1/endpoint-log-stream/batches", bytes.NewReader(test.body))
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Content-Encoding", "gzip")
			request.Header.Set("Authorization", agentLogBearer())
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != test.want {
				t.Fatalf("boundary status=%d body=%q, want %d", response.Code, response.Body.String(), test.want)
			}
			if test.want != http.StatusOK && service.acceptCalls != 0 {
				t.Fatalf("rejected boundary admitted %d times", service.acceptCalls)
			}
		})
	}
}

func TestAgentEndpointLogStreamRouteDoesNotAcknowledgeIncompleteRepositoryReceipt(t *testing.T) {
	t.Parallel()
	response := performAgentLogBatch(t, &logService{incomplete: true})
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("incomplete receipt status=%d body=%s, want %d", response.Code, response.Body.String(), http.StatusServiceUnavailable)
	}
}

func TestAgentEndpointLogStreamConfigurationReturns503ForUnavailableStorage(t *testing.T) {
	t.Parallel()
	service := &logService{resolveErr: endpointlogstream.ErrUnavailable}
	router := agentLogRouter(t, service)
	request := httptest.NewRequest(http.MethodGet, "/agent/v1/endpoint-log-stream/configuration", nil)
	request.Header.Set("Authorization", agentLogBearer())
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("unavailable configuration status=%d body=%s, want %d", response.Code, response.Body.String(), http.StatusServiceUnavailable)
	}
}
func (s *logService) Resolve(context.Context, string) (endpointlogstream.Configuration, error) {
	if s.resolveErr != nil {
		return endpointlogstream.Configuration{}, s.resolveErr
	}
	return endpointlogstream.Configuration{DeviceID: "00000000-0000-0000-0000-000000000001", State: "disabled", RetentionClass: "diagnostic", IssuedAt: time.Unix(1, 0), ExpiresAt: time.Unix(2, 0)}, nil
}

func TestAgentEndpointLogStreamRouteRequiresSingletonGzipAndRejectsTrailingMembers(t *testing.T) {
	t.Parallel()
	service := &logService{}
	router := agentLogRouter(t, service)
	request := httptest.NewRequest(http.MethodPost, "/agent/v1/endpoint-log-stream/batches", bytes.NewReader(gzipBytes(t, []byte(`{"batch":true}`))))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Content-Encoding", "gzip")
	request.Header.Set("Authorization", agentLogBearer())
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || string(service.accepted) != `{"batch":true}` || response.Header().Get("Content-Encoding") != "" {
		t.Fatalf("accepted status=%d body=%s raw=%q encoding=%q", response.Code, response.Body.String(), service.accepted, response.Header().Get("Content-Encoding"))
	}

	concatenated := append(gzipBytes(t, []byte(`{}`)), gzipBytes(t, []byte(`{}`))...)
	request = httptest.NewRequest(http.MethodPost, "/agent/v1/endpoint-log-stream/batches", bytes.NewReader(concatenated))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Content-Encoding", "gzip")
	request.Header.Set("Authorization", agentLogBearer())
	response = httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("concatenated status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestAgentEndpointLogStreamConfigurationUsesCustodiedDeviceAndPinnedShape(t *testing.T) {
	t.Parallel()
	router := agentLogRouter(t, &logService{})
	request := httptest.NewRequest(http.MethodGet, "/agent/v1/endpoint-log-stream/configuration", nil)
	request.Header.Set("Authorization", agentLogBearer())
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" || response.Body.String() != "{\"schemaId\":\"urn:brewmdm:protocol:endpoint-log-stream-configuration:v1\",\"protocolVersion\":1,\"state\":\"disabled\",\"issuedAt\":1,\"expiresAt\":2,\"retentionClass\":\"diagnostic\"}\n" {
		t.Fatalf("configuration status=%d headers=%v body=%s", response.Code, response.Header(), response.Body.String())
	}
}

func agentLogRouter(t *testing.T, service *logService) chi.Router {
	t.Helper()
	return agentLogRouterWith(t, logAuthority{}, service)
}

func agentLogRouterWith(t *testing.T, authority AgentSessionAuthorizer, service AgentEndpointLogStreamService) chi.Router {
	t.Helper()
	router := chi.NewRouter()
	if err := MountAgentEndpointLogStreamRoutes(router, AgentEndpointLogStreamRoutesConfig{Authority: authority, Service: service}); err != nil {
		t.Fatal(err)
	}
	return router
}
func performAgentLogBatch(t *testing.T, service *logService) *httptest.ResponseRecorder {
	t.Helper()
	router := agentLogRouter(t, service)
	request := httptest.NewRequest(http.MethodPost, "/agent/v1/endpoint-log-stream/batches", bytes.NewReader(gzipBytes(t, []byte(`{"batch":true}`))))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Content-Encoding", "gzip")
	request.Header.Set("Authorization", agentLogBearer())
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	return response
}
func agentLogBearer() string {
	return "Bearer " + base64.RawURLEncoding.EncodeToString(make([]byte, 32))
}
func gzipBytes(t *testing.T, raw []byte) []byte {
	t.Helper()
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	if _, err := writer.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return compressed.Bytes()
}

func gzipBytesWithExactCompressedLength(t *testing.T, target int) []byte {
	t.Helper()
	// Build an incompressible payload and pad the gzip "extra" field until the
	// encoded body is exactly target bytes. How much framing deflate adds to
	// incompressible input is not contractual and differs between Go releases,
	// so the payload size is solved for rather than assumed -- a fixed margin
	// here silently stopped fitting when the toolchain moved from Go 1.26 to
	// 1.27. The extra field caps at 65535 bytes, so aim for the middle of that
	// range and leave the final few bytes to the convergence loop below.
	const extraTarget = 32768
	rawLength := target - extraTarget
	var raw []byte
	var base []byte
	extraLength := 0
	for attempt := 0; attempt < 8; attempt++ {
		if rawLength <= 0 || rawLength > target {
			t.Fatalf("target compressed length %d cannot carry an incompressible payload", target)
		}
		raw = incompressibleBytes(rawLength)
		base = gzipBytesWithExtra(t, raw, 0)
		extraLength = target - len(base) - 2
		if extraLength >= 0 && extraLength <= 65535 {
			break
		}
		rawLength += extraLength - extraTarget
	}
	if extraLength < 0 || extraLength > 65535 {
		t.Fatalf("cannot fit exact compressed length %d: base=%d extra=%d", target, len(base), extraLength)
	}
	for attempt := 0; attempt < 4; attempt++ {
		compressed := gzipBytesWithExtra(t, raw, extraLength)
		if len(compressed) == target {
			return compressed
		}
		extraLength += target - len(compressed)
		if extraLength < 0 || extraLength > 65535 {
			t.Fatalf("cannot construct gzip body of %d bytes", target)
		}
	}
	t.Fatalf("gzip body length did not converge to %d bytes", target)
	return nil
}

func incompressibleBytes(length int) []byte {
	raw := make([]byte, length)
	state := uint32(0x12345678)
	for i := range raw {
		state ^= state << 13
		state ^= state >> 17
		state ^= state << 5
		raw[i] = byte(state & 0xff)
	}
	return raw
}

func gzipBytesWithExtra(t *testing.T, raw []byte, extraLength int) []byte {
	t.Helper()
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	writer.Extra = make([]byte, extraLength)
	if _, err := writer.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return compressed.Bytes()
}
