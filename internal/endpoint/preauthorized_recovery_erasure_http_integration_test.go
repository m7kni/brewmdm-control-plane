package endpoint_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/commandanalyticsexport"
	"github.com/m7kni/brewmdm-control-plane/internal/compliance"
	"github.com/m7kni/brewmdm-control-plane/internal/device"
	"github.com/m7kni/brewmdm-control-plane/internal/devicemeta"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/export"
	"github.com/m7kni/brewmdm-control-plane/internal/externaldevicemetadata"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/oidc"
	"github.com/m7kni/brewmdm-control-plane/internal/ownerread"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/externaldevicemetadatadb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

const erasureHTTPTestOrigin = "https://console.example.test"

type erasureHTTPReady struct{}

func (erasureHTTPReady) Ready(context.Context) error { return nil }

type erasureNoopPolicyActivation struct{}

func (erasureNoopPolicyActivation) Activate(context.Context, policy.ActivationRequest) (policy.ActivationReceipt, error) {
	return policy.ActivationReceipt{}, nil
}

type erasureHTTPActor struct {
	userID     uuid.UUID
	identityID uuid.UUID
	sessionID  uuid.UUID
	token      []byte
	csrf       []byte
}

// End-to-end proof through the mounted OIDC-only HTTP router (#255, #2514 AC3/AC4):
// active devices, wrong confirmation names, stale sessions (403 step-up-required),
// non-Owner/non-Admin roles, mixed bearer and browser credentials, and open pre-authorised recovery are
// all refused without mutation. After in-place step-up and maintenance recovery
// closure, POST /api/v1/devices/{deviceId}/erase deletes the device from all read
// models and CSV exports, emits one device.erased audit event, preserves prior
// audit history and raw audit exports, and leaves unrelated devices untouched.
func TestDeviceErasureHTTPRouteEnforcesStepUpRecoveryAndReadAbsence(t *testing.T) {
	t.Parallel()
	for _, scenario := range []string{"retired", "repair-revoked"} {
		t.Run(scenario, func(t *testing.T) {
			ctx := t.Context()
			fixture, ownerSvc, prepare, authorizations := newPreparedLifecycleEnvironment(t, 3)
			pool := fixture.harness.ApplicationPool()
			coordinate := lifecycleCoordinate(t, authorizations[0])
			receipt, _ := enrolLifecycleEndpoint(t, fixture, prepare, coordinate, 0xb5)
			deviceID, name := receipt.DeviceID, receipt.DeviceName
			oldID, successorID := authorizations[0].ID, authorizations[1].ID

			var provider *erasureHTTPProviderFixture
			var priorInventoryID string
			var retainedEvidence func() func([]byte)
			var checkResponse func([]byte)
			wantErasureAudit := `{"serialNumber": null, "schemaVersion": 1}`
			switch scenario {
			case "retired":
				retainedEvidence = seedErasureSecurityEvidence(t, fixture, receipt, coordinate)
				provider = seedErasureHTTPProvider(t, fixture, deviceID)
				priorInventoryID = seedErasureInventoryHistory(t, fixture, deviceID)
				wantErasureAudit = `{"serialNumber": "` + erasureProviderSerial + `", "schemaVersion": 1}`
				retire := device.NewOwnerRetirementService(pool, audit.NewPostgresAppender(), command.NewStore(pool), 1)
				if _, err := retire.Retire(ctx, device.OwnerRetirementRequest{
					OwnerUserID: fixture.session.UserID, SessionID: fixture.session.ID, DeviceIDs: []string{deviceID},
					IdempotencyDigest: fixedDigest(0xb6), RequestFingerprint: fixedDigest(0xb7),
				}); err != nil {
					t.Fatalf("retire synthetic endpoint: %v", err)
				}
			case "repair-revoked":
				revokeLifecycleEndpoint(t, fixture, deviceID, 0xb6)
				recordSignedRepair(t, fixture, coordinate, successorID, deviceID)
			}

			unrelatedID := uuid.NewString()
			if _, err := pool.Exec(ctx, `INSERT INTO managed_endpoints
				(id,name,platform,homebrew_prefix,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,last_seen_at,first_authoritative_activity_at)
				SELECT $1,name,platform,homebrew_prefix,endpoint_update_variant,'active',$2,statement_timestamp(),statement_timestamp(),statement_timestamp()
				FROM managed_endpoints WHERE id=$3`, unrelatedID, fixture.session.UserID, deviceID); err != nil {
				t.Fatalf("seed unrelated endpoint with the same name: %v", err)
			}

			unrelatedBefore := endpointRow(t, fixture, unrelatedID)
			exportState := persistDeviceAuditExport(t, fixture, deviceID)
			exportedBefore := exportState()
			priorAudit := deviceAuditCount(t, fixture, deviceID)
			if priorAudit == 0 {
				t.Fatal("the synthetic endpoint has no audit history to keep")
			}

			authStore := auth.NewStore(pool)
			appender := audit.NewPostgresAppender()
			exporter, err := export.NewService(pool)
			if err != nil {
				t.Fatal(err)
			}
			reportSessions, err := httpapi.NewReportBrowserSessions(authStore, pool)
			if err != nil {
				t.Fatal(err)
			}
			exportRouter := chi.NewRouter()
			if err := export.MountHTTPRoutes(exportRouter, export.HTTPConfig{
				Sessions: reportSessions, Service: exporter, ExpectedOrigin: erasureHTTPTestOrigin,
			}); err != nil {
				t.Fatalf("mount fleet export routes: %v", err)
			}
			reads := ownerread.NewService(pool, 50, 1<<20)
			details, err := devicemeta.NewService(pool, devicemeta.Limits{
				PageItems: 10, CursorUTF8Bytes: 1024, ResponseBytes: 1 << 20,
				CustodianLabelUTF8Bytes: 128, NoteBodyUTF8Bytes: 512, DetailImportRows: 10,
			})
			if err != nil {
				t.Fatal(err)
			}
			router, err := httpapi.NewRouter(httpapi.RouterConfig{
				ReleaseVersion:       "test",
				Ready:                erasureHTTPReady{},
				OIDCSessionAuthority: true,
				BrowserSessions:      authStore,
				// Mount the startup-bound routes without contacting a provider.
				OIDC: &oidc.HTTPRoutesConfig{
					Sessions: authStore, ExpectedOrigin: erasureHTTPTestOrigin,
					Configuration:  oidc.NewPostgresHTTPConfiguration(pool),
					Authentication: new(oidc.StartupBoundAuthenticationFactory),
				},
				ExternalDeviceMetadata: &httpapi.ExternalDeviceMetadataRoutesConfig{
					Sessions: authStore, Service: externaldevicemetadatadb.NewReadService(pool),
					ExpectedOrigin: erasureHTTPTestOrigin, ResponseBytes: 1 << 20,
				},
				DeviceErasure: &httpapi.DeviceErasureRoutesConfig{
					Sessions:       authStore,
					Service:        device.NewErasureService(pool, appender),
					ExpectedOrigin: erasureHTTPTestOrigin,
				},
				DeviceDetails: &httpapi.DeviceDetailsRoutesConfig{
					Sessions: authStore, Service: details, ExpectedOrigin: erasureHTTPTestOrigin,
					ResponseBytes: 1 << 20, AttachmentBytes: 1024,
				},
				FleetDepth: &httpapi.FleetDepthRoutesConfig{
					Sessions: authStore, Reads: reads, ExpectedOrigin: erasureHTTPTestOrigin,
					CursorUTF8Bytes: 4096, ResponseBytes: 1 << 20,
				},
				OwnerWaveTwo: &httpapi.OwnerWaveTwoRoutesConfig{
					Sessions:        authStore,
					Reads:           reads,
					Activation:      erasureNoopPolicyActivation{},
					Compliance:      compliance.NewService(pool, appender),
					ExpectedOrigin:  erasureHTTPTestOrigin,
					CursorUTF8Bytes: 4096,
					ResponseBytes:   1 << 20,
				},
			})
			if err != nil {
				t.Fatalf("NewRouter: %v", err)
			}

			actorRole := "owner"
			if scenario == "repair-revoked" {
				actorRole = "admin"
			}
			ownerActor, connectionID := seedFirstOIDCHTTPActor(t, fixture, actorRole)
			operatorActor := seedSiblingOIDCHTTPActor(t, fixture, connectionID, "operator")
			var checkAttachment func(string, bool)
			if scenario == "retired" {
				checkAttachment = seedErasureHTTPAttachment(t, fixture, ownerActor, deviceID)
				priorAudit++ // The upload appended one event before erasure.
			}
			readHistory := func() string {
				return erasureEnrolmentAuditHistory(t, fixture, oldID, deviceID)
			}
			auditBefore := readHistory()

			postErase := func(actor erasureHTTPActor, targetID, confirm string, adjust func(*http.Request)) *httptest.ResponseRecorder {
				t.Helper()
				body, err := json.Marshal(map[string]string{"confirmDeviceName": confirm})
				if err != nil {
					t.Fatal(err)
				}
				request := httptest.NewRequest(http.MethodPost, "/api/v1/devices/"+targetID+"/erase", bytes.NewReader(body))
				request.Header.Set("Content-Type", "application/json")
				request.Header.Set("Origin", erasureHTTPTestOrigin)
				request.Header.Set("Sec-Fetch-Site", "same-origin")
				request.Header.Set("Sec-Fetch-Mode", "cors")
				csrf := base64.RawURLEncoding.EncodeToString(actor.csrf)
				request.Header.Set("X-CSRF-Token", csrf)
				request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: base64.RawURLEncoding.EncodeToString(actor.token), Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
				request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: csrf, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
				if adjust != nil {
					adjust(request)
				}
				recorder := httptest.NewRecorder()
				router.ServeHTTP(recorder, request)
				return recorder
			}

			readThrough := func(handler http.Handler, actor erasureHTTPActor, path string, csv bool) *httptest.ResponseRecorder {
				t.Helper()
				request := httptest.NewRequestWithContext(ctx, http.MethodGet, path, nil)
				request.Header.Set("Sec-Fetch-Site", "same-origin")
				request.Header.Set("Sec-Fetch-Mode", "cors")
				if csv {
					request.Header.Set("Accept", "text/csv")
				}
				csrf := base64.RawURLEncoding.EncodeToString(actor.csrf)
				request.Header.Set("X-CSRF-Token", csrf)
				request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: base64.RawURLEncoding.EncodeToString(actor.token), Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
				request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: csrf, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
				recorder := httptest.NewRecorder()
				handler.ServeHTTP(recorder, request)
				if checkResponse != nil {
					checkResponse(recorder.Body.Bytes())
				}
				return recorder
			}
			getRead := func(actor erasureHTTPActor, path string, csv bool) *httptest.ResponseRecorder {
				return readThrough(router, actor, path, csv)
			}
			const inventoryHistory = "/inventory/homebrew/history"
			oldDevicePath := "/api/v1/devices/" + deviceID
			if priorInventoryID != "" {
				got := getRead(ownerActor, oldDevicePath+inventoryHistory, false)
				if got.Code != http.StatusOK || !strings.Contains(got.Body.String(), priorInventoryID) {
					t.Fatalf("original device history was not visible to its CSV source: HTTP %d", got.Code)
				}
			}

			var checkCommand func(bool)
			if provider != nil {
				commandRouter := chi.NewRouter()
				if err := httpapi.MountOwnerCommandRoutes(commandRouter, httpapi.OwnerCommandRoutesConfig{
					Sessions: authStore, Service: command.NewStore(pool, appender), ExpectedOrigin: erasureHTTPTestOrigin, RequestBytes: 4096,
				}); err != nil {
					t.Fatal("mount owner commands")
				}
				checkCommand = seedErasureSharedCommand(t, fixture, ownerActor.userID.String(), receipt, coordinate.fingerprint, unrelatedID, func() *httptest.ResponseRecorder {
					return readThrough(commandRouter, ownerActor, "/api/v1/commands", false)
				})
				checkCommand(false)
			}

			// Establish that the previous import was visible on this endpoint before erasure.
			var priorImport externaldevicemetadata.DeviceMetadataView
			if provider != nil {
				got := getRead(ownerActor, provider.devicePath, false)
				if got.Code != http.StatusOK {
					t.Fatalf("GET previous endpoint metadata = %d %s", got.Code, got.Body.String())
				}
				if err := json.Unmarshal(got.Body.Bytes(), &priorImport); err != nil {
					t.Fatal(err)
				}
				if priorImport.Agent == nil || priorImport.Agent.ObservationID != provider.observationID ||
					priorImport.External == nil || priorImport.External.Record.ExternalDeviceID != erasureProviderExternalID ||
					priorImport.External.Record.DisplayName == nil || *priorImport.External.Record.DisplayName != erasureProviderOldName ||
					priorImport.Correlation == nil || priorImport.Correlation.EndpointID.String() != deviceID ||
					priorImport.Correlation.Status != externaldevicemetadata.CorrelationHigh {
					t.Fatalf("previous endpoint metadata did not expose the linked inventory: %s", got.Body.String())
				}
			}

			// Verify target is visible in HTTP read models and CSV export before erasure.
			if got := getRead(ownerActor, "/api/v1/devices/"+deviceID, false); got.Code != http.StatusOK {
				t.Fatalf("GET target before erasure = %d %s, want 200", got.Code, got.Body.String())
			}
			if got := getRead(ownerActor, "/api/v1/devices", false); got.Code != http.StatusOK || !strings.Contains(got.Body.String(), deviceID) || !strings.Contains(got.Body.String(), unrelatedID) {
				t.Fatalf("GET devices before erasure = %d body=%s", got.Code, got.Body.String())
			}
			if got := getRead(ownerActor, "/api/v1/devices", true); got.Code != http.StatusOK || !strings.Contains(got.Body.String(), deviceID) || !strings.Contains(got.Body.String(), unrelatedID) {
				t.Fatalf("GET devices CSV before erasure = %d body=%s", got.Code, got.Body.String())
			}

			var fleetExportID, outcomeExportID string
			if provider != nil {
				seedErasureHTTPExportOperation(t, fixture, receipt)
				outcome, err := exporter.Create(ctx, ownerActor.userID.String(), "retired-outcome-before-erasure", export.OperationsOutcomes)
				if err != nil {
					t.Fatalf("materialize operation outcomes before erasure: %v", err)
				}
				outcomeExportID = outcome.ID
				for _, format := range []string{"json", "csv"} {
					got := readThrough(exportRouter, ownerActor, "/api/v1/exports/"+outcomeExportID+"/"+format, false)
					if got.Code != http.StatusOK || !strings.Contains(got.Body.String(), deviceID) {
						t.Fatalf("retained %s operation outcomes did not contain the synthetic endpoint before erasure: HTTP %d", format, got.Code)
					}
				}
				job, err := exporter.Create(ctx, ownerActor.userID.String(), "retired-fleet-before-erasure", export.Devices)
				if err != nil {
					t.Fatalf("materialize fleet before erasure: %v", err)
				}
				fleetExportID = job.ID
				for _, format := range []string{"json", "csv"} {
					got := readThrough(exportRouter, ownerActor, "/api/v1/exports/"+fleetExportID+"/"+format, false)
					if got.Code != http.StatusOK || !strings.Contains(got.Body.String(), deviceID) || !strings.Contains(got.Body.String(), erasureProviderSerial) {
						t.Fatalf("retained %s fleet export did not contain the synthetic device and serial before erasure: %d %s", format, got.Code, got.Body.String())
					}
				}
			}

			snapshot := func() string {
				t.Helper()
				return preservedRecoveryHistory(t, fixture, oldID) + exportState() + deviceAuthorityRows(t, fixture, deviceID)
			}
			before := snapshot()

			// 1. Stale OIDC Owner session is refused with 403 step-up-required.
			if _, err := fixture.harness.MigrationPool().Exec(ctx, `UPDATE sessions SET fresh_at = clock_timestamp() - make_interval(secs => $2) WHERE id = $1`, ownerActor.sessionID, (authz.FreshnessWindow + time.Minute).Seconds()); err != nil {
				t.Fatal(err)
			}
			staleResp := postErase(ownerActor, deviceID, name, nil)
			if staleResp.Code != http.StatusForbidden || !strings.Contains(staleResp.Body.String(), `"error":"step-up-required"`) {
				t.Fatalf("stale OIDC Owner erasure = %d %s, want 403 step-up-required", staleResp.Code, staleResp.Body.String())
			}

			// 2. Non-Owner/non-Admin Operator with fresh OIDC proof is refused 403 forbidden (not step-up-required).
			operatorResp := postErase(operatorActor, deviceID, name, nil)
			if operatorResp.Code != http.StatusForbidden || !strings.Contains(operatorResp.Body.String(), `"error":"forbidden"`) {
				t.Fatalf("Operator erasure = %d %s, want 403 forbidden", operatorResp.Code, operatorResp.Body.String())
			}

			// 3. Complete in-place OIDC step-up on the exact same Owner session.
			var proofGen int64
			if err := pool.QueryRow(ctx, `SELECT proof_generation FROM sessions WHERE id = $1`, ownerActor.sessionID).Scan(&proofGen); err != nil {
				t.Fatal(err)
			}
			if err := store.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
				now, err := store.DatabaseNow(ctx, tx)
				if err != nil {
					return err
				}
				return auth.RecordIdentityProviderStepUpTx(ctx, tx, ownerActor.userID, ownerActor.sessionID, ownerActor.identityID, proofGen, now)
			}); err != nil {
				t.Fatalf("record in-place OIDC step-up: %v", err)
			}

			// 4. An Authorization header mixed with browser credentials is refused 400.
			bearerResp := postErase(ownerActor, deviceID, name, func(r *http.Request) {
				r.Header.Set("Authorization", "Bearer synthetic-agent-credential")
			})
			if bearerResp.Code != http.StatusBadRequest {
				t.Fatalf("bearer header erasure = %d %s, want 400", bearerResp.Code, bearerResp.Body.String())
			}

			// 5. Active unrelated device and mismatched confirmation name are refused 409.
			if got := postErase(ownerActor, unrelatedID, name, nil); got.Code != http.StatusConflict {
				t.Fatalf("active device erasure = %d %s, want 409", got.Code, got.Body.String())
			}
			if got := postErase(ownerActor, deviceID, name+" ", nil); got.Code != http.StatusConflict {
				t.Fatalf("mismatched confirmation erasure = %d %s, want 409", got.Code, got.Body.String())
			}

			// 6. Retired/repair-revoked pre-authorised device BEFORE maintenance recovery closure is refused 409 with recovery-open cause.
			recoveryOpenResp := postErase(ownerActor, deviceID, name, nil)
			if recoveryOpenResp.Code != http.StatusConflict || !strings.Contains(recoveryOpenResp.Body.String(), "Pre-authorised enrolment recovery is still open") {
				t.Fatalf("erasure before recovery closure = %d %s, want 409 recovery-open", recoveryOpenResp.Code, recoveryOpenResp.Body.String())
			}

			if snapshot() != before || endpointRow(t, fixture, unrelatedID) != unrelatedBefore || erasedEvents(t, fixture) != 0 {
				t.Fatal("a refused HTTP erasure changed endpoint, recovery, receipt or audit state")
			}
			if checkAttachment != nil {
				checkAttachment("after refusal", false)
				checkCommand(false)
			}

			// End recovery through maintenance only.
			agePreauthorizedClaim(t, fixture, receipt.ClaimID)
			if scenario == "repair-revoked" {
				if _, err := ownerSvc.Revoke(ctx, fixture.session, successorID); err != nil {
					t.Fatalf("revoke unused successor: %v", err)
				}
			}
			sweepTransientRetention(t, fixture, uuid.NewString())
			sweepTransientRetention(t, fixture, uuid.NewString())
			if use, repair, closed := recoveryDependencies(t, fixture, oldID, deviceID); use || repair || !closed {
				t.Fatalf("maintenance did not end recovery: use=%t repair=%t closed=%t", use, repair, closed)
			}

			// Both current links are cleared by the erasure function. Contend on
			// the second channel alone and require rollback of the entire call.
			if scenario == "repair-revoked" {
				for _, channel := range []string{"erase-a", "erase-b"} {
					if _, err := pool.Exec(ctx, `INSERT INTO mdm_devices(device_channel_id) VALUES($1)`, channel); err != nil {
						t.Fatal(err)
					}
					if _, err := pool.Exec(ctx, `INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES($1,$2,$3,'high','high','{}',$4,clock_timestamp())`, uuid.New(), channel, deviceID, make([]byte, 32)); err != nil {
						t.Fatal(err)
					}
				}
				holder, err := pool.Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = holder.Rollback(context.Background()) }()
				if err := mdm.LockDeviceChannel(ctx, holder, "erase-b"); err != nil {
					t.Fatal(err)
				}
				if got := postErase(ownerActor, deviceID, name, nil); got.Code != http.StatusServiceUnavailable {
					t.Fatalf("erasure under channel lock HTTP %d", got.Code)
				}
				var linked int
				if err := pool.QueryRow(ctx, `SELECT count(*) FROM mdm_agent_device_correlations WHERE agent_device_id=$1 AND status='high'`, deviceID).Scan(&linked); err != nil || linked != 2 || erasedEvents(t, fixture) != 0 {
					t.Fatalf("contested erasure retained %d links: %v", linked, err)
				}
				if err := holder.Commit(ctx); err != nil {
					t.Fatal(err)
				}
			}

			var checkAnalytics func(bool)
			if provider != nil {
				checkAnalytics = seedErasureAnalytics(t, fixture, ownerActor.userID.String(), deviceID, unrelatedID)
				// Fail the last write after the purge, not an early eligibility check.
				failure := &erasureHTTPFailingAppender{}
				failing := device.NewErasureService(pool, failure)
				if _, err := failing.Erase(ctx, device.ErasureRequest{
					UserID: ownerActor.userID.String(), SessionID: ownerActor.sessionID.String(), DeviceID: deviceID, ConfirmDeviceName: name,
				}); !errors.Is(err, device.ErrDeviceErasureUnavailable) || !failure.called || erasedEvents(t, fixture) != 0 {
					t.Fatal("erasure did not reach and roll back the failing audit write")
				}
				checkAttachment("after audit rollback", false)
				checkAnalytics(false)
				if got := getRead(ownerActor, provider.listPath, false); got.Code != http.StatusOK || !strings.Contains(got.Body.String(), erasureProviderOldName) {
					t.Fatal("failed erasure lost the prior provider observation")
				}
				for _, format := range []string{"json", "csv"} {
					var retained bool
					if err := pool.QueryRow(ctx, `SELECT position($2::bytea IN content)>0 FROM materialized_export_artifacts WHERE export_id=$1 AND format=$3`, fleetExportID, []byte(deviceID), format).Scan(&retained); err != nil || !retained {
						t.Fatalf("failed erasure lost %s fleet bytes: %v", format, err)
					}
				}
			}

			// 7. Confirmed HTTP erasure succeeds after recovery closure.
			okResp := postErase(ownerActor, deviceID, name, nil)
			if okResp.Code != http.StatusOK || okResp.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("HTTP erasure after recovery closure = %d cache-control=%q body=%s", okResp.Code, okResp.Header().Get("Cache-Control"), okResp.Body.String())
			}
			if scenario == "repair-revoked" {
				var cleared int
				if err := pool.QueryRow(ctx, `SELECT count(*) FROM mdm_agent_device_correlations WHERE device_channel_id IN ('erase-a','erase-b') AND status='uncorrelated' AND agent_device_id IS NULL`).Scan(&cleared); err != nil || cleared != 2 {
					t.Fatalf("erasure cleared %d links: %v", cleared, err)
				}
			}
			var erased struct {
				DeviceID       string `json:"deviceId"`
				ErasedByUserID string `json:"erasedByUserId"`
				ErasedAt       string `json:"erasedAt"`
			}
			if err := json.Unmarshal(okResp.Body.Bytes(), &erased); err != nil {
				t.Fatalf("decode erasure response: %v", err)
			}
			if erased.DeviceID != deviceID || erased.ErasedByUserID != ownerActor.userID.String() {
				t.Fatalf("erasure response = %#v", erased)
			}
			if _, err := time.Parse(time.RFC3339Nano, erased.ErasedAt); err != nil {
				t.Fatalf("erasedAt %q is not RFC3339: %v", erased.ErasedAt, err)
			}

			if retainedEvidence != nil {
				checkResponse = retainedEvidence()
				checkCommand(true)
			}

			// 8. Erased device is verifiably gone from HTTP detail read, list read, and CSV export; unrelated device stays.
			if got := getRead(ownerActor, "/api/v1/devices/"+deviceID, false); got.Code != http.StatusNotFound {
				t.Fatalf("GET erased device = %d %s, want 404", got.Code, got.Body.String())
			}
			if got := getRead(ownerActor, "/api/v1/devices", false); got.Code != http.StatusOK || strings.Contains(got.Body.String(), deviceID) || !strings.Contains(got.Body.String(), unrelatedID) {
				t.Fatalf("GET devices after erasure = %d body=%s", got.Code, got.Body.String())
			}
			if got := getRead(ownerActor, "/api/v1/devices", true); got.Code != http.StatusOK || strings.Contains(got.Body.String(), deviceID) || !strings.Contains(got.Body.String(), unrelatedID) {
				t.Fatalf("GET devices CSV after erasure = %d body=%s", got.Code, got.Body.String())
			}

			if fleetExportID != "" {
				fresh, err := exporter.Create(ctx, ownerActor.userID.String(), "retired-fleet-after-erasure", export.Devices)
				if err != nil {
					t.Fatalf("materialize fleet after erasure: %v", err)
				}
				for _, format := range []string{"json", "csv"} {
					got := readThrough(exportRouter, ownerActor, "/api/v1/exports/"+fleetExportID+"/"+format, false)
					if got.Code != http.StatusNotFound || strings.Contains(got.Body.String(), deviceID) || strings.Contains(got.Body.String(), erasureProviderSerial) {
						t.Errorf("retained %s fleet export is not gone after erasure: %d %s", format, got.Code, got.Body.String())
					}
					got = readThrough(exportRouter, ownerActor, "/api/v1/exports/"+fresh.ID+"/"+format, false)
					if got.Code != http.StatusOK || !strings.Contains(got.Body.String(), unrelatedID) || strings.Contains(got.Body.String(), deviceID) || strings.Contains(got.Body.String(), erasureProviderSerial) {
						t.Errorf("fresh %s fleet export after erasure = %d %s", format, got.Code, got.Body.String())
					}
				}
				freshOutcomes, err := exporter.Create(ctx, ownerActor.userID.String(), "retired-outcome-after-erasure", export.OperationsOutcomes)
				if err != nil {
					t.Fatalf("materialize operation outcomes after erasure: %v", err)
				}
				for _, format := range []string{"json", "csv"} {
					got := readThrough(exportRouter, ownerActor, "/api/v1/exports/"+outcomeExportID+"/"+format, false)
					if got.Code != http.StatusNotFound || strings.Contains(got.Body.String(), deviceID) {
						t.Errorf("retained %s operation outcomes still downloadable after erasure: HTTP %d, want 404", format, got.Code)
					}
					got = readThrough(exportRouter, ownerActor, "/api/v1/exports/"+freshOutcomes.ID+"/"+format, false)
					if got.Code != http.StatusOK || strings.Contains(got.Body.String(), deviceID) {
						t.Errorf("fresh %s operation outcomes after erasure: HTTP %d or contains erased endpoint", format, got.Code)
					}
				}
				var downloads int
				if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_events
					WHERE event_type='export.downloaded' AND subject_id=$1 AND actor_user_id=$2`, fleetExportID, ownerActor.userID).Scan(&downloads); err != nil || downloads != 2 {
					t.Errorf("retained fleet export has %d successful download events, want the two before erasure (err=%v)", downloads, err)
				}
			}

			// 9. Audit trail, raw audit export, historical use, and unrelated endpoint integrity.
			var actor, subject, data string
			if err := pool.QueryRow(ctx, `SELECT actor_user_id::text, subject_id::text, data::text
				FROM audit_events WHERE event_type='device.erased'`).Scan(&actor, &subject, &data); err != nil {
				t.Fatalf("read erasure audit event: %v", err)
			}
			if actor != ownerActor.userID.String() || subject != deviceID || data != wantErasureAudit {
				t.Fatalf("erasure audit = actor %s subject %s data %s", actor, subject, data)
			}
			if got := deviceAuditCount(t, fixture, deviceID); got != priorAudit+1 {
				t.Fatalf("audit events naming the device = %d, want %d", got, priorAudit+1)
			}
			if exportState() != exportedBefore || endpointRow(t, fixture, unrelatedID) != unrelatedBefore {
				t.Fatal("erasure changed the retained audit export or the unrelated endpoint")
			}
			if checkAttachment != nil {
				checkAttachment("after confirmed erasure", true)
			}

			// 10. Repeated erasure returns 404 and appends no second audit event.
			if repeat := postErase(ownerActor, deviceID, name, nil); repeat.Code != http.StatusNotFound {
				t.Fatalf("repeated HTTP erasure = %d %s, want 404", repeat.Code, repeat.Body.String())
			}
			if erasedEvents(t, fixture) != 1 {
				t.Fatal("repeated HTTP erasure appended another audit event")
			}

			if provider != nil {
				checkAnalytics(true)
				for _, suffix := range []string{"", "?status=uncorrelated"} {
					got := getRead(ownerActor, provider.listPath+suffix, false)
					var page externaldevicemetadata.ExternalDevicePage
					if got.Code != http.StatusOK || json.Unmarshal(got.Body.Bytes(), &page) != nil || len(page.Items) != 0 {
						t.Errorf("prior provider record served before re-import: %d %s", got.Code, got.Body.String())
					}
				}
				// Erasure removes the whole content of an export that names the
				// device: one with the device taken out was never downloadable.
				var leaked, kept int
				if err := pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE position($1::bytea IN content)>0 OR position($2::bytea IN content)>0),
					count(*) FILTER (WHERE export_id IN ($3,$4))
					FROM materialized_export_artifacts`, []byte(deviceID), []byte(erasureProviderSerial), fleetExportID, outcomeExportID).Scan(&leaked, &kept); err != nil || leaked != 0 || kept != 0 {
					t.Errorf("retained export bytes: leaked=%d kept=%d err=%v", leaked, kept, err)
				}
				// Re-import before any re-enrolment. The provider can publish a new
				// observation, not create an enrolled BrewMDM endpoint.
				runID := provider.sync(t, erasureProviderNewName)
				got := getRead(ownerActor, provider.listPath, false)
				requireFreshErasureImport(t, got, priorImport, runID)
				if got := getRead(ownerActor, provider.devicePath, false); got.Code != http.StatusNotFound {
					t.Fatalf("GET erased endpoint metadata after re-import = %d %s, want 404", got.Code, got.Body.String())
				}
				got = getRead(ownerActor, "/api/v1/devices", false)
				var fleet ownerread.DevicePage
				if got.Code != http.StatusOK {
					t.Fatalf("GET fleet after re-import = %d %s", got.Code, got.Body.String())
				}
				if err := json.Unmarshal(got.Body.Bytes(), &fleet); err != nil {
					t.Fatal(err)
				}
				if len(fleet.Items) != 1 || fleet.Items[0].ID != unrelatedID || fleet.NextCursor != nil {
					t.Fatalf("provider re-import altered the enrolled fleet: %s", got.Body.String())
				}
			}

			// The unrelated active endpoint still holds the name. Release it only after checking erasure left it untouched.
			tag, err := fixture.harness.AdminPool().Exec(ctx, `UPDATE managed_endpoints SET name = name || '-unrelated'
				WHERE id = $1 AND name = $2 AND status = 'active'`, unrelatedID, name)
			if err != nil || tag.RowsAffected() != 1 {
				t.Fatalf("rename unrelated active endpoint: rows=%d err=%v", tag.RowsAffected(), err)
			}

			// Re-enrol the same name and public key under a fresh authorisation.
			// The public key is identical, but none of these device-facing reads should return key material.
			next := lifecycleCoordinateWithKey(t, authorizations[2], coordinate.deviceKey)
			rejoined, _ := enrolLifecycleEndpoint(t, fixture, prepare, next, 0xc5)
			if rejoined.DeviceName != name || rejoined.DeviceID == deviceID || rejoined.KeyID == receipt.KeyID || rejoined.ClaimID == receipt.ClaimID {
				t.Fatal("re-enrolment did not create a fresh device, key and claim for the same name")
			}
			if provider != nil {
				// A later provider refresh must not attach old data to the new enrolment
				// just because the name and public key were reused.
				runID := provider.sync(t, erasureProviderNewName)
				requireFreshErasureImport(t, getRead(ownerActor, provider.listPath, false), priorImport, runID)
				metadataPath := strings.Replace(provider.devicePath, deviceID, rejoined.DeviceID, 1)
				got := getRead(ownerActor, metadataPath, false)
				var metadata externaldevicemetadata.DeviceMetadataView
				if got.Code != http.StatusOK || json.Unmarshal(got.Body.Bytes(), &metadata) != nil || metadata.EndpointID.String() != rejoined.DeviceID ||
					metadata.Agent != nil || metadata.External != nil || metadata.Correlation != nil {
					t.Fatalf("new enrolment inherited agent or provider observations: HTTP %d", got.Code)
				}
				for _, path := range []string{oldDevicePath, provider.devicePath, oldDevicePath + "/details", oldDevicePath + inventoryHistory} {
					if got := getRead(ownerActor, path, false); got.Code != http.StatusNotFound {
						t.Errorf("old route %s resolved after re-enrolment: HTTP %d", path, got.Code)
					}
				}
				retainedEvidence() // The spent authorisation and security audit survive even after key reuse.
			}
			if deviceAuditCount(t, fixture, deviceID) != priorAudit+1 || readHistory() != auditBefore || exportState() != exportedBefore {
				t.Fatal("re-enrolment changed the erased device's audit or the original authorising Owner's attribution")
			}

			newDevicePath := "/api/v1/devices/" + rejoined.DeviceID
			got := getRead(ownerActor, newDevicePath, false)
			var newDevice ownerread.Device
			if got.Code != http.StatusOK || json.Unmarshal(got.Body.Bytes(), &newDevice) != nil || newDevice.ID != rejoined.DeviceID ||
				newDevice.Facts != nil || newDevice.SourceVersions != nil || newDevice.RetiredAt != nil ||
				newDevice.ApprovingOwnerUserID != nil || newDevice.EnrollmentApprovalSource != "preauthorized" || strings.Contains(got.Body.String(), deviceID) {
				t.Fatalf("re-enrolled device detail did not start clean: HTTP %d", got.Code)
			}
			got = getRead(ownerActor, newDevicePath+inventoryHistory, false)
			var history ownerread.InventoryHistoryPage
			if got.Code != http.StatusOK || json.Unmarshal(got.Body.Bytes(), &history) != nil || history.DeviceID != rejoined.DeviceID || len(history.Items) != 0 || history.NextCursor != nil {
				t.Fatalf("fresh device inventory history would export old observations: HTTP %d", got.Code)
			}
			got = getRead(ownerActor, newDevicePath+"/details", false)
			var newDetails devicemeta.DeviceDetails
			if got.Code != http.StatusOK || json.Unmarshal(got.Body.Bytes(), &newDetails) != nil || newDetails.DeviceID != rejoined.DeviceID ||
				newDetails.SerialNumber != nil || newDetails.UpdatedAt != nil {
				t.Fatalf("fresh device details contained prior metadata: HTTP %d", got.Code)
			}
			if got := getRead(ownerActor, "/api/v1/devices", true); got.Code != http.StatusOK || strings.Contains(got.Body.String(), deviceID) ||
				!strings.Contains(got.Body.String(), rejoined.DeviceID) || !strings.Contains(got.Body.String(), unrelatedID) {
				t.Fatalf("fleet CSV missed the new or surviving device or returned the erased identity: HTTP %d", got.Code)
			}
			got = getRead(ownerActor, "/api/v1/device-details/export", false)
			if got.Code != http.StatusOK || !strings.Contains(got.Body.String(), `"`+name+`"`) || !strings.Contains(got.Body.String(), `"`+name+`-unrelated"`) ||
				strings.Contains(got.Body.String(), erasureProviderSerial) || strings.Contains(got.Body.String(), deviceID) {
				t.Fatalf("device details CSV did not contain clean new and surviving records: HTTP %d", got.Code)
			}
		})
	}
}

// The original authorising Owner and all device audit rows are immutable.
func erasureEnrolmentAuditHistory(t *testing.T, fixture *preauthorizedEnrollmentFixture, authorizationID, deviceID string) string {
	t.Helper()
	var history string
	var attributed bool
	if err := fixture.harness.ApplicationPool().QueryRow(t.Context(), `SELECT
		COALESCE(jsonb_agg(to_jsonb(e) ORDER BY e.id), '[]'::jsonb)::text,
		COALESCE(bool_or(e.event_type=$4 AND e.subject_id=$1 AND e.actor_user_id=$3), false)
		FROM audit_events e WHERE (e.subject_id=$1 AND e.event_type=$4)
		OR ((e.subject_id=$2 OR e.actor_device_id=$2) AND e.event_type<>'device.erased')`,
		authorizationID, deviceID, fixture.session.UserID, string(audit.DeviceEnrollmentPreauthorizationMinted)).Scan(&history, &attributed); err != nil || !attributed {
		t.Fatalf("read unchanged device audit and authorising Owner attribution: attributed=%t err=%v", attributed, err)
	}
	return history
}

func seedErasureInventoryHistory(t *testing.T, fixture *preauthorizedEnrollmentFixture, deviceID string) string {
	t.Helper()
	id := uuid.NewString()
	if _, err := fixture.harness.ApplicationPool().Exec(t.Context(), `WITH descriptor AS (
		INSERT INTO homebrew_inventory_evidence_descriptors(device_id,evidence_digest,codec,raw_byte_length,created_at)
		VALUES ($1,$3,'gzip',1,statement_timestamp()) RETURNING device_id,evidence_digest,created_at
	)
	INSERT INTO homebrew_inventory_observations
		(device_id,observation_id,collected_at,accepted_at,last_seen_collected_at,last_seen_accepted_at,
		 agent_version,homebrew_version,content_hash,evidence_digest,became_current,projection_outcome)
	SELECT device_id,$2,created_at,created_at,created_at,created_at,'1.0.0','1.0.0','synthetic',evidence_digest,true,'baseline'
	FROM descriptor`, deviceID, id, fixedDigest(0xd2)); err != nil {
		t.Fatalf("seed the original device's inventory history: %v", err)
	}
	return id
}

type erasureHTTPFailingAppender struct {
	preauthorizedFailingAppender
	called bool
}

func (a *erasureHTTPFailingAppender) Append(ctx context.Context, tx audit.Transaction, entry audit.Entry) error {
	a.called = true
	return a.preauthorizedFailingAppender.Append(ctx, tx, entry)
}

func seedErasureHTTPAttachment(t *testing.T, fixture *preauthorizedEnrollmentFixture, actor erasureHTTPActor, deviceID string) func(string, bool) {
	t.Helper()
	ctx, pool := t.Context(), fixture.harness.ApplicationPool()
	service, err := devicemeta.NewService(pool, devicemeta.Limits{
		PageItems: 10, CursorUTF8Bytes: 1024, ResponseBytes: 4096,
		CustodianLabelUTF8Bytes: 128, NoteBodyUTF8Bytes: 512,
		AttachmentBytes: 1024, AttachmentsPerDevice: 2,
	})
	if err != nil {
		t.Fatal("construct device attachment service")
	}
	session := auth.Session{ID: actor.sessionID.String(), UserID: actor.userID.String(), Scope: auth.GeneralSession}
	upload := devicemeta.AttachmentUpload{FileName: "retirement-fixture.txt", MediaType: "text/plain", Content: []byte("synthetic attachment for erasure")}
	attachment, err := service.AddAttachment(ctx, session, deviceID, upload)
	if err != nil {
		t.Fatal("store synthetic attachment through the device metadata service")
	}

	checkFile := func(phase string, erased bool) {
		t.Helper()
		var storedDeviceID, fileName string
		var content []byte
		// Look up by attachment id alone so losing the endpoint cannot mask a retained row.
		err := pool.QueryRow(ctx, `SELECT device_id::text, file_name, content FROM device_attachments WHERE id=$1`, attachment.ID).
			Scan(&storedDeviceID, &fileName, &content)
		if erased {
			if !errors.Is(err, pgx.ErrNoRows) {
				t.Fatalf("attachment row not confirmed absent %s", phase)
			}
		} else if err != nil || storedDeviceID != deviceID || fileName != upload.FileName || !bytes.Equal(content, upload.Content) {
			t.Fatalf("stored attachment name or bytes missing or changed %s", phase)
		}
	}

	digest := sha256.Sum256(upload.Content)
	wantChecksum := hex.EncodeToString(digest[:])
	readAudit := func(phase string) string {
		t.Helper()
		var row string
		var matches bool
		// Exact payload equality excludes the filename, content and any other attachment fields.
		err := pool.QueryRow(ctx, `SELECT to_jsonb(e)::text, data = jsonb_build_object(
			'schemaVersion', 1, 'attachmentId', $3::text, 'byteSize', $4::bigint, 'sha256', $5::text, 'sessionId', $6::text)
			FROM audit_events e WHERE event_type='device.attachment.added' AND subject_id=$1 AND actor_user_id=$2`,
			deviceID, actor.userID, attachment.ID, int64(len(upload.Content)), wantChecksum, session.ID).Scan(&row, &matches)
		if err != nil || !matches {
			t.Fatalf("attachment audit missing or not limited to the permitted fields %s", phase)
		}
		return row
	}
	checkFile("before erasure", false)
	before := readAudit("before erasure")
	return func(phase string, erased bool) {
		t.Helper()
		checkFile(phase, erased)
		if readAudit(phase) != before {
			t.Fatalf("original attachment audit event changed %s", phase)
		}
	}
}

func seedErasureAnalytics(t *testing.T, fixture *preauthorizedEnrollmentFixture, actor, target, other string) func(bool) {
	t.Helper()
	pool, ctx := fixture.harness.ApplicationPool(), t.Context()
	service, err := commandanalyticsexport.NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{target, other} {
		if _, err := pool.Exec(ctx, `INSERT INTO command_analytics_windows(device_id,window_started_at,window_ended_at,truncated,accepted_at)
			VALUES ($1,statement_timestamp()-interval '1 hour',statement_timestamp(),false,statement_timestamp())`, id); err != nil {
			t.Fatal(err)
		}
	}
	var checks []func(bool)
	for _, format := range []commandanalyticsexport.Format{commandanalyticsexport.JSON, commandanalyticsexport.CSV} {
		for _, ids := range [][]string{{target}, {target, other}, {other}} {
			artifact, err := service.Export(ctx, actor, commandanalyticsexport.Scope{DeviceIDs: ids}, format)
			if err != nil || artifact.RowCount != len(ids) {
				t.Fatalf("seed analytics: rows=%d err=%v", artifact.RowCount, err)
			}
			read := func() ([]byte, string) {
				var content []byte
				var receipt string
				if err := pool.QueryRow(ctx, `SELECT a.content,to_jsonb(r)::text FROM command_analytics_export_artifacts a JOIN command_analytics_export_bulk_reads r ON r.artifact_id=a.id WHERE a.id=$1`, artifact.ID).Scan(&content, &receipt); err != nil {
					t.Fatal(err)
				}
				return content, receipt
			}
			_, original := read()
			checks = append(checks, func(erased bool) {
				content, receipt := read()
				if receipt != original {
					t.Error("analytics bulk-read audit changed")
				}
				if !erased || ids[0] == other {
					if !bytes.Equal(content, artifact.Content) {
						t.Error("unaffected analytics content changed")
					}
				} else if bytes.Contains(content, []byte(target)) || (len(ids) == 2 && !bytes.Contains(content, []byte(other))) || (len(ids) == 1 && len(content) != 0) {
					t.Errorf("%s analytics content not disposed by exact device", format)
				}
			})
		}
	}
	return func(erased bool) {
		for _, check := range checks {
			check(erased)
		}
	}
}

func seedErasureHTTPExportOperation(t *testing.T, fixture *preauthorizedEnrollmentFixture, receipt endpoint.EnrollmentReceipt) {
	t.Helper()
	// A completed console operation is erasable; it retains a device-specific
	// outcome in fleet snapshots even though the endpoint no longer checks in.
	if _, err := fixture.harness.ApplicationPool().Exec(t.Context(), `WITH operation AS (
		INSERT INTO operations (id,creator_kind,creator_user_id,command_kind,package_kind,package_identity,
			target_snapshot_digest,target_snapshot_json,request_digest,request_json,protocol_version,created_at,expires_at)
		VALUES ($1,'console-user',$2,'homebrew-install','formula','homebrew/core/fixture-erasure',
			$5,'{}',$6,'{}',1,statement_timestamp(),statement_timestamp()+interval '1 hour')
		RETURNING id
	)
	INSERT INTO operation_targets (operation_id,endpoint_id,active_key_id,active_key_fingerprint,authority_version,
		policy_effective_revision,policy_envelope_digest,state,next_eligible_at,created_at,terminal_at,terminal_disposition)
	SELECT operation.id,$3,$4,$5,$7,0,$5,'cancelled',statement_timestamp(),statement_timestamp(),statement_timestamp(),'cancelled'
	FROM operation`, uuid.New(), fixture.session.UserID, receipt.DeviceID, receipt.KeyID, fixedDigest(0xe1), fixedDigest(0xe2), receipt.DeviceAuthorityVersion); err != nil {
		t.Fatalf("seed synthetic terminal operation outcome: %v", err)
	}
}

const (
	erasureProviderExternalID = "fixture-returning-provider-identity"
	erasureProviderSerial     = "FIXTURE-RETURNING-SERIAL"
	erasureProviderOldName    = "fixture-erased-provider-display"
	erasureProviderNewName    = "fixture-new-provider-display"
)

type erasureHTTPProviderFixture struct {
	store                                   *externaldevicemetadatadb.Store
	providerID, connectionID, observationID uuid.UUID
	listPath, devicePath                    string
}

func seedErasureHTTPProvider(t *testing.T, fixture *preauthorizedEnrollmentFixture, deviceID string) *erasureHTTPProviderFixture {
	t.Helper()
	ctx := t.Context()
	pool := fixture.harness.ApplicationPool()
	providerID, connectionID, observationID := uuid.New(), uuid.New(), uuid.New()
	// Only the saved-connection row shape is needed. The fake never resolves the placeholder bytes.
	if _, err := pool.Exec(ctx, `INSERT INTO external_device_metadata_provider_configurations
		(id, provider_kind, tenant_id, client_id, secret_reference, secret_version, enabled, revision, created_at, updated_at,
		 connection_id, cadence_seconds, sealed_credential)
		VALUES ($1, $2, $3, $4, 'settings:intune', 1, true, 1, statement_timestamp(), statement_timestamp(), $5, 3600, $6)`,
		providerID, externaldevicemetadata.ProviderKindMicrosoftIntuneGraph, uuid.New(), uuid.New(), connectionID, []byte{1}); err != nil {
		t.Fatalf("seed synthetic provider connection: %v", err)
	}
	const facts = `{"hashRevision":"brewmdm.device-facts/v1","collectedAt":"2026-10-01T12:00:00Z",
		"operatingSystem":{"name":"macOS","version":"26.1","build":"25B78"},
		"hardware":{"modelIdentifier":"Mac15,6","marketingName":null,"architecture":"arm64","chip":null,"physicalMemoryBytes":null,"storageCapacityBytes":null,"storageFreeBytes":null,"serialNumber":"` + erasureProviderSerial + `"},
		"runtime":{"uptimeSeconds":null,"lastBootAt":null,"locale":null,"timeZone":null},
		"security":{"systemIntegrityProtectionEnabled":null,"fileVaultEnabled":null,"gatekeeperEnabled":null,"firewallEnabled":null,"secureBoot":null,"xprotectVersion":null}}`
	if _, err := pool.Exec(ctx, `WITH observation AS (
		INSERT INTO device_fact_observations (id, device_id, collected_at, accepted_at, content_digest, facts)
		VALUES ($1, $2, statement_timestamp(), statement_timestamp(), $3, $4::jsonb)
		RETURNING id, device_id, collected_at, accepted_at
	)
	INSERT INTO device_fact_heads (device_id, observation_id, collected_at, accepted_at)
	SELECT device_id, id, collected_at, accepted_at FROM observation`, observationID, deviceID, fixedDigest(0xd1), facts); err != nil {
		t.Fatalf("seed agent facts for the previous association: %v", err)
	}
	provider := &erasureHTTPProviderFixture{
		store: externaldevicemetadatadb.New(pool), providerID: providerID, connectionID: connectionID, observationID: observationID,
		listPath:   "/api/v1/external-device-metadata/providers/" + providerID.String() + "/devices",
		devicePath: "/api/v1/devices/" + deviceID + "/external-device-metadata?providerConfigurationId=" + providerID.String(),
	}
	provider.sync(t, erasureProviderOldName)
	return provider
}

func (fixture erasureHTTPProviderFixture) sync(t *testing.T, displayName string) uuid.UUID {
	t.Helper()
	runID := uuid.New()
	provider := erasureHTTPInventory{providerID: fixture.providerID, displayName: displayName}
	if err := fixture.store.SyncConnection(t.Context(), provider, fixture.providerID, fixture.connectionID, uuid.New(), runID, time.Now().UTC()); err != nil {
		t.Fatalf("publish synthetic provider inventory: %v", err)
	}
	return runID
}

func requireFreshErasureImport(t *testing.T, got *httptest.ResponseRecorder, before externaldevicemetadata.DeviceMetadataView, runID uuid.UUID) {
	t.Helper()
	if got.Code != http.StatusOK {
		t.Fatalf("GET provider inventory after re-import = %d %s", got.Code, got.Body.String())
	}
	var page externaldevicemetadata.ExternalDevicePage
	if err := json.Unmarshal(got.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 1 {
		t.Fatalf("provider inventory after re-import does not contain exactly one record: %s", got.Body.String())
	}
	item := page.Items[0]
	old := before.External.Record
	if item.Record.ExternalDeviceID != old.ExternalDeviceID || item.Record.ID == uuid.Nil || item.Record.ID == old.ID ||
		item.Record.SnapshotID == old.SnapshotID || item.Record.SyncRunID != runID ||
		item.Record.SerialNumber == nil || *item.Record.SerialNumber != erasureProviderSerial ||
		item.Record.DisplayName == nil || *item.Record.DisplayName != erasureProviderNewName {
		t.Fatalf("provider did not publish a fresh observation for the same identity: %s", got.Body.String())
	}
	if item.Correlation.Status != externaldevicemetadata.CorrelationUncorrelated || item.Correlation.Confidence != externaldevicemetadata.ConfidenceNone ||
		item.Correlation.EndpointID != uuid.Nil || item.Correlation.ExternalRecordID != item.Record.ID || item.Correlation.ID == before.Correlation.ID {
		t.Fatalf("provider re-import did not start uncorrelated: %s", got.Body.String())
	}
	for _, oldValue := range []string{before.EndpointID.String(), before.Agent.ObservationID.String(), old.ID.String(), old.SnapshotID.String(), old.SyncRunID.String(), erasureProviderOldName} {
		if strings.Contains(got.Body.String(), oldValue) {
			t.Fatalf("provider re-import returned old endpoint or metadata history: %s", got.Body.String())
		}
	}
}

type erasureHTTPInventory struct {
	providerID  uuid.UUID
	displayName string
}

func (erasureHTTPInventory) Kind() string {
	return externaldevicemetadata.ProviderKindMicrosoftIntuneGraph
}

func (p erasureHTTPInventory) Inventory(_ context.Context, snapshotID, runID uuid.UUID, at time.Time) ([]externaldevicemetadata.ExternalDeviceRecord, error) {
	serial, model, osName, version := erasureProviderSerial, "Mac15,6", "macOS", "26.1"
	return []externaldevicemetadata.ExternalDeviceRecord{{
		ID: uuid.New(), ProviderConfigurationID: p.providerID, ProviderKind: p.Kind(),
		ExternalDeviceID: erasureProviderExternalID, SnapshotID: snapshotID, SyncRunID: runID, RetrievedAt: at,
		SerialNumber: &serial, Model: &model, OperatingSystem: &osName, OSVersion: &version,
		DisplayName: &p.displayName, GroupMembershipState: externaldevicemetadata.GroupMembershipNotCollected,
	}}, nil
}

func seedFirstOIDCHTTPActor(t *testing.T, fixture *preauthorizedEnrollmentFixture, role string) (erasureHTTPActor, uuid.UUID) {
	t.Helper()
	ctx := t.Context()
	pool := fixture.harness.ApplicationPool()
	userID := uuid.New()
	if _, err := pool.Exec(ctx, `WITH person AS (INSERT INTO users(id,state,created_at) VALUES ($1,'active',clock_timestamp()) RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, userID, role); err != nil {
		t.Fatalf("seed OIDC %s: %v", role, err)
	}
	identityID := testdb.EnsureIdentity(ctx, t, pool, userID)
	var connectionID uuid.UUID
	if err := pool.QueryRow(ctx, `SELECT connection_id FROM oidc_identities WHERE id = $1`, identityID).Scan(&connectionID); err != nil {
		t.Fatal(err)
	}
	return mintOIDCHTTPActor(t, pool, userID, identityID), connectionID
}

func seedSiblingOIDCHTTPActor(t *testing.T, fixture *preauthorizedEnrollmentFixture, connectionID uuid.UUID, role string) erasureHTTPActor {
	t.Helper()
	ctx := t.Context()
	pool := fixture.harness.ApplicationPool()
	userID := uuid.New()
	if _, err := pool.Exec(ctx, `WITH person AS (INSERT INTO users(id,state,created_at) VALUES ($1,'active',clock_timestamp()) RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, userID, role); err != nil {
		t.Fatalf("seed sibling OIDC %s: %v", role, err)
	}
	var identityID uuid.UUID
	if err := pool.QueryRow(ctx, `INSERT INTO oidc_identities (connection_id, issuer, subject, user_id)
		VALUES ($1, 'https://issuer.testdb.invalid', $2, $3) RETURNING id`, connectionID, "subject-"+userID.String(), userID).Scan(&identityID); err != nil {
		t.Fatalf("seed sibling OIDC identity: %v", err)
	}
	return mintOIDCHTTPActor(t, pool, userID, identityID)
}

func mintOIDCHTTPActor(t *testing.T, pool interface {
	BeginTx(context.Context, pgx.TxOptions) (pgx.Tx, error)
}, userID, identityID uuid.UUID) erasureHTTPActor {
	t.Helper()
	ctx := t.Context()
	tx, err := pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	minted, err := auth.MintOIDCGeneralSessionV1(ctx, tx, userID, identityID, rand.Reader)
	if err != nil {
		t.Fatalf("mint OIDC general session: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return erasureHTTPActor{
		userID:     userID,
		identityID: identityID,
		sessionID:  uuid.MustParse(minted.Session.ID),
		token:      minted.Credentials.SessionToken,
		csrf:       minted.Credentials.CSRFToken,
	}
}
