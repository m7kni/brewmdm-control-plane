package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrolmentlife"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

type lifecycleRouteService struct {
	approvedRequest, approvedTarget uuid.UUID
	calls                           int
	platforms                       []enrol.Platform
	misname                         bool
	result                          enrolmentlife.IssueResult
	retirement                      enrolmentlife.RetirementReceipt
	retirements                     []enrolmentlife.RetirementRequest
	release                         enrolmentlife.ReleaseReceipt
	releases                        []enrolmentlife.ReleaseRequest
	holdEnd                         enrolmentlife.HoldEndReceipt
	holdEnds                        []enrolmentlife.HoldEndRequest
	issues                          []enrolmentlife.IssueRequest
	delegated                       []bool
	listers                         []auth.Session
	listed                          []enrolmentlife.IssuedProfile
	err                             error
}

func (s *lifecycleRouteService) Issue(ctx context.Context, r enrolmentlife.IssueRequest) (enrolmentlife.IssueResult, error) {
	s.calls++
	s.issues = append(s.issues, r)
	_, delegated := auth.AdmittedAgent(ctx)
	s.delegated = append(s.delegated, delegated)
	s.platforms = append(s.platforms, r.Platform)
	s.result.Receipt.IssuedByOwnerUserID = r.OwnerUserID
	result := s.result
	result.Platform = r.Platform
	if s.misname {
		result.Platform = enrol.PlatformIOS
		if r.Platform == enrol.PlatformIOS {
			result.Platform = enrol.PlatformMacOS
		}
	}
	result.Profile = bytes.Clone(s.result.Profile)
	return result, s.err
}
func (s *lifecycleRouteService) ListIssued(_ context.Context, actor auth.Session) ([]enrolmentlife.IssuedProfile, error) {
	s.calls++
	s.listers = append(s.listers, actor)
	return s.listed, s.err
}
func (s *lifecycleRouteService) ApproveRebind(_ context.Context, _ enrolmentlife.IssueRequest, target, id uuid.UUID) error {
	s.approvedRequest, s.approvedTarget = id, target
	return s.err
}

func (*lifecycleRouteService) RenewIdentity(context.Context, enrolmentlife.IssueRequest, uuid.UUID) (uuid.UUID, error) {
	return uuid.New(), nil
}

func (s *lifecycleRouteService) Retire(_ context.Context, r enrolmentlife.RetirementRequest) (enrolmentlife.RetirementReceipt, error) {
	s.calls++
	s.retirements = append(s.retirements, r)
	result := s.retirement
	result.RetiredByOwnerUserID = r.OwnerUserID
	return result, s.err
}

func (s *lifecycleRouteService) Release(_ context.Context, r enrolmentlife.ReleaseRequest) (enrolmentlife.ReleaseReceipt, error) {
	s.calls++
	s.releases = append(s.releases, r)
	result := s.release
	result.ReleasedByOwnerUserID = r.OwnerUserID
	return result, s.err
}

func (s *lifecycleRouteService) EndFirstEnrolmentHold(_ context.Context, r enrolmentlife.HoldEndRequest) (enrolmentlife.HoldEndReceipt, error) {
	s.calls++
	s.holdEnds = append(s.holdEnds, r)
	result := s.holdEnd
	result.EndedByOwnerUserID = r.OwnerUserID
	return result, s.err
}

func TestMDMEnrolmentLifecycleBrowserValidationAndOneTimeDelivery(t *testing.T) {
	t.Parallel()
	session := auth.Session{ID: uuid.NewString(), UserID: uuid.NewString(), Scope: auth.GeneralSession}
	sessionToken := bytes.Repeat([]byte{0x11}, int(browserauth.BrowserAuthGeneralSessionTokenBytes))
	csrf := bytes.Repeat([]byte{0x22}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes))
	profile := []byte("synthetic-cms-payload")
	digest := sha256.Sum256(profile)
	now := time.Now().UTC()
	service := &lifecycleRouteService{result: enrolmentlife.IssueResult{SchemaVersion: 1, Delivery: "issued", Profile: profile, Receipt: enrolmentlife.IssueReceipt{IssuanceID: uuid.New(), ProfileUUID: uuid.New(), MDMUUID: uuid.New(), SCEPUUID: uuid.New(), ProfileSHA256: hex.EncodeToString(digest[:]), AccessRights: 8191, IssuedAt: now, ExpiresAt: now.Add(15 * time.Minute)}}}
	authCalls := 0
	router := chi.NewRouter()
	if err := MountMDMEnrolmentLifecycleRoutes(router, MDMEnrolmentLifecycleRoutesConfig{ExpectedOrigin: ownerEnrollmentTestOrigin, Service: service, Sessions: ownerEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
		authCalls++
		return session, nil
	})}); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, body string
		edit       func(*http.Request)
		want       int
	}{
		{"issued-macOS", `{"platform":"macOS"}`, nil, 201},
		{"issued-iOS", `{"platform":"iOS"}`, nil, 201},
		{"unnamed-platform", "{}", nil, 400},
		{"lowercase-platform", `{"platform":"macos"}`, nil, 400},
		{"model-family-is-not-a-platform", `{"platform":"iPhone"}`, nil, 400},
		{"issued-tvOS", `{"platform":"tvOS"}`, nil, 201},
		{"watchOS-pairing-not-served", `{"platform":"watchOS"}`, nil, 400},
		{"issued-visionOS", `{"platform":"visionOS"}`, nil, 201},
		{"unknown-platform", `{"platform":"audioOS"}`, nil, 400},
		{"empty-platform", `{"platform":""}`, nil, 400},
		{"non-string-platform", `{"platform":1}`, nil, 400},
		{"null-platform", `{"platform":null}`, nil, 400},
		{"unknown-key", `{"platform":"macOS","challenge":"no"}`, nil, 400},
		{"duplicate-key", `{"platform":"macOS","platform":"iOS"}`, nil, 400},
		{"null", "null", nil, 400},
		{"trailing", `{"platform":"macOS"} {}`, nil, 400},
		{"large", strings.Repeat(" ", 4096) + `{"platform":"macOS"}`, nil, 400},
		{"query", `{"platform":"macOS"}`, func(r *http.Request) { r.URL.RawQuery = "a=b" }, 400},
		{"origin", `{"platform":"macOS"}`, func(r *http.Request) { r.Header.Set("Origin", "https://other.invalid") }, 400},
		{"short-key", `{"platform":"macOS"}`, func(r *http.Request) { r.Header.Set("Idempotency-Key", "short") }, 400},
		{"duplicate-header", `{"platform":"macOS"}`, func(r *http.Request) { r.Header.Add("Content-Type", "application/json") }, 400},
		{"missing-csrf", `{"platform":"macOS"}`, func(r *http.Request) { r.Header.Del("X-CSRF-Token") }, 401},
	} {
		t.Run(c.name, func(t *testing.T) {
			beforeAuth, beforeService := authCalls, service.calls
			req := ownerEnrollmentRequest(http.MethodPost, "/api/v1/mdm/enrolment-profiles", c.body, sessionToken, csrf)
			req.Header.Set("Idempotency-Key", "synthetic-key-00000001")
			if c.edit != nil {
				c.edit(req)
			}
			response := httptest.NewRecorder()
			router.ServeHTTP(response, req)
			if response.Code != c.want || response.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("status=%d cache=%s", response.Code, response.Header().Get("Cache-Control"))
			}
			if c.want >= 400 && (authCalls != beforeAuth || service.calls != beforeService) {
				t.Fatal("invalid request reached authority or service")
			}
			if c.want == 201 {
				named := enrol.Platform(strings.TrimSuffix(strings.TrimPrefix(c.body, `{"platform":"`), `"}`))
				if service.platforms[len(service.platforms)-1] != named || !strings.Contains(response.Body.String(), `"platform":"`+string(named)+`"`) {
					t.Fatalf("issued %s profile not named: service saw %v body %s", named, service.platforms, response.Body.String())
				}
			}
		})
	}
	// A service answer for another platform than the one requested is never
	// delivered: the downloaded file must be the platform the owner named.
	service.misname = true
	req := ownerEnrollmentRequest(http.MethodPost, "/api/v1/mdm/enrolment-profiles", `{"platform":"macOS"}`, sessionToken, csrf)
	req.Header.Set("Idempotency-Key", "synthetic-key-00000001")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, req)
	if response.Code != 503 || strings.Contains(response.Body.String(), "synthetic-cms-payload") {
		t.Fatalf("misnamed platform delivery status=%d", response.Code)
	}
	service.misname = false
	service.result.Delivery = "not-reissued"
	service.result.Profile = nil
	req = ownerEnrollmentRequest(http.MethodPost, "/api/v1/mdm/enrolment-profiles", `{"platform":"iOS"}`, sessionToken, csrf)
	req.Header.Set("Idempotency-Key", "synthetic-key-00000001")
	response = httptest.NewRecorder()
	router.ServeHTTP(response, req)
	if response.Code != 200 || !strings.Contains(response.Body.String(), `"profile":null`) || !strings.Contains(response.Body.String(), `"delivery":"not-reissued"`) || !strings.Contains(response.Body.String(), `"platform":"iOS"`) {
		t.Fatal("replay did not return receipt-only response")
	}
	service.result.Profile = []byte("must-not-leak")
	req = ownerEnrollmentRequest(http.MethodPost, "/api/v1/mdm/enrolment-profiles", `{"platform":"macOS"}`, sessionToken, csrf)
	req.Header.Set("Idempotency-Key", "synthetic-key-00000001")
	response = httptest.NewRecorder()
	router.ServeHTTP(response, req)
	if response.Code != 503 || strings.Contains(response.Body.String(), "must-not-leak") {
		t.Fatal("malformed secret-bearing replay was not refused")
	}
}

func TestMDMEnrolmentRetirementBrowserRouteReturnsClosedReceipt(t *testing.T) {
	t.Parallel()
	session := auth.Session{ID: uuid.NewString(), UserID: uuid.NewString(), Scope: auth.GeneralSession}
	sessionToken := bytes.Repeat([]byte{0x11}, int(browserauth.BrowserAuthGeneralSessionTokenBytes))
	csrf := bytes.Repeat([]byte{0x22}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes))
	target := uuid.New()
	service := &lifecycleRouteService{retirement: enrolmentlife.RetirementReceipt{RetirementID: uuid.New(), TargetEnrolmentID: target, EnrolmentIDs: []uuid.UUID{target}, RetiredAt: time.Now().UTC(), PublicState: "retired", IdentityDisposition: "retired-enrolment-denied", IdentityCount: 1, LineageCount: 1}}
	router := chi.NewRouter()
	if err := MountMDMEnrolmentLifecycleRoutes(router, MDMEnrolmentLifecycleRoutesConfig{ExpectedOrigin: ownerEnrollmentTestOrigin, Service: service, Sessions: ownerEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) { return session, nil })}); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []bool{false, true} {
		if invalid {
			service.retirement.IdentityDisposition = "revoked"
		}
		req := ownerEnrollmentRequest(http.MethodPost, "/api/v1/mdm/enrolment-retirements", `{"enrolmentId":"`+target.String()+`"}`, sessionToken, csrf)
		req.Header.Set("Idempotency-Key", "synthetic-key-00000001")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, req)
		expected := http.StatusOK
		if invalid {
			expected = http.StatusServiceUnavailable
		}
		if response.Code != expected || response.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("retirement HTTP=%d expected=%d", response.Code, expected)
		}
		if !invalid && (!strings.Contains(response.Body.String(), `"identityDisposition":"retired-enrolment-denied"`) || !strings.Contains(response.Body.String(), `"schemaVersion":1`)) {
			t.Fatal("retirement response omitted its fixed disposition")
		}
	}
}

func TestMDMEnrolmentLifecycleReceiptOnlyContract(t *testing.T) {
	t.Parallel()
	session := auth.Session{ID: uuid.NewString(), UserID: uuid.NewString(), Scope: auth.GeneralSession}
	sessionToken := bytes.Repeat([]byte{0x11}, int(browserauth.BrowserAuthGeneralSessionTokenBytes))
	csrf := bytes.Repeat([]byte{0x22}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes))
	target := uuid.NewString()
	for name, path := range map[string]string{
		"retirement": "/api/v1/mdm/enrolment-retirements",
		"release":    "/api/v1/mdm/enrolment-channel-releases",
	} {
		t.Run(name, func(t *testing.T) {
			service := &lifecycleRouteService{err: enrolmentlife.ErrConflict}
			router := chi.NewRouter()
			sessions := ownerEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) { return session, nil })
			if err := MountMDMEnrolmentLifecycleRoutes(router, MDMEnrolmentLifecycleRoutesConfig{ExpectedOrigin: ownerEnrollmentTestOrigin, Service: service, Sessions: sessions}); err != nil {
				t.Fatal(err)
			}
			send := func(field string) int {
				body := `{"enrolmentId":"` + target + `"` + field + `}`
				req := ownerEnrollmentRequest(http.MethodPost, path, body, sessionToken, csrf)
				req.Header.Set("Idempotency-Key", "synthetic-receipt-key-01")
				response := httptest.NewRecorder()
				router.ServeHTTP(response, req)
				return response.Code
			}
			if ordinary, recovery := send(""), send(`,"receiptOnly":true`); ordinary != http.StatusConflict || recovery != http.StatusConflict {
				t.Fatalf("ordinary HTTP=%d receipt-only HTTP=%d, want service conflicts", ordinary, recovery)
			}
			if invalid := send(`,"receiptOnly":"true"`); invalid != http.StatusBadRequest || service.calls != 2 {
				t.Fatalf("invalid receipt-only type HTTP=%d with %d service calls", invalid, service.calls)
			}
			var ordinary, recovery enrolmentlife.IssueRequest
			if name == "retirement" {
				ordinary, recovery = service.retirements[0].IssueRequest, service.retirements[1].IssueRequest
			} else {
				ordinary, recovery = service.releases[0].IssueRequest, service.releases[1].IssueRequest
			}
			if ordinary.ReceiptOnly || !recovery.ReceiptOnly || ordinary.IdempotencyDigest != recovery.IdempotencyDigest || ordinary.RequestFingerprint != recovery.RequestFingerprint {
				t.Fatal("receipt-only mode must preserve the original key and target binding")
			}
		})
	}
}

func TestMDMEnrolmentChannelReleaseRouteEnforcesOwnerHeaderContracts(t *testing.T) {
	t.Parallel()
	session := auth.Session{ID: uuid.NewString(), UserID: uuid.NewString(), Scope: auth.GeneralSession}
	sessionToken := bytes.Repeat([]byte{0x11}, int(browserauth.BrowserAuthGeneralSessionTokenBytes))
	csrf := bytes.Repeat([]byte{0x22}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes))
	target := uuid.New()
	service := &lifecycleRouteService{release: enrolmentlife.ReleaseReceipt{ReleaseID: uuid.New(), TargetEnrolmentID: target, ReleasedAt: time.Now().UTC(), EnrolmentCount: 2, PublicState: "released"}}
	router := chi.NewRouter()
	if err := MountMDMEnrolmentLifecycleRoutes(router, MDMEnrolmentLifecycleRoutesConfig{ExpectedOrigin: ownerEnrollmentTestOrigin, Service: service, Sessions: ownerEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
		return session, nil
	})}); err != nil {
		t.Fatal(err)
	}
	body := `{"enrolmentId":"` + target.String() + `"}`
	t.Run("approve return", func(t *testing.T) {
		id := uuid.MustParse("33333333-3333-4333-8333-333333333333")
		approve := func() *httptest.ResponseRecorder {
			req := ownerEnrollmentRequest(http.MethodPost, "/api/v1/mdm/enrolment-rebind-requests/"+id.String()+"/approve", body, sessionToken, csrf)
			req.Header.Set("Idempotency-Key", id.String())
			response := httptest.NewRecorder()
			router.ServeHTTP(response, req)
			return response
		}
		response := approve()
		if response.Code != http.StatusOK || service.approvedRequest != id || service.approvedTarget != target {
			t.Fatalf("approval HTTP %d", response.Code)
		}
		fixture, err := os.ReadFile("testdata/mdm-enrolment-read/approval.json")
		if err != nil || !bytes.Equal(bytes.TrimSpace(fixture), bytes.TrimSpace(response.Body.Bytes())) {
			t.Fatalf("approval response differs from the console fixture: %v", err)
		}
		service.err = &enrolmentlife.RateLimitedError{RetryAfter: 3}
		limited := approve()
		service.err = nil
		if limited.Code != http.StatusTooManyRequests || limited.Header().Get("Retry-After") != "3" {
			t.Fatalf("approval limit HTTP %d, retry %q", limited.Code, limited.Header().Get("Retry-After"))
		}
	})
	send := func(mutate func(*http.Request)) *httptest.ResponseRecorder {
		req := ownerEnrollmentRequest(http.MethodPost, "/api/v1/mdm/enrolment-channel-releases", body, sessionToken, csrf)
		req.Header.Set("Idempotency-Key", "synthetic-release-key-0001")
		if mutate != nil {
			mutate(req)
		}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, req)
		return response
	}
	for name, mutate := range map[string]func(*http.Request){
		"missing idempotency key": func(r *http.Request) { r.Header.Del("Idempotency-Key") },
		"short idempotency key":   func(r *http.Request) { r.Header.Set("Idempotency-Key", "short") },
		"missing CSRF header":     func(r *http.Request) { r.Header.Del("X-CSRF-Token") },
		"query string":            func(r *http.Request) { r.URL.RawQuery = "x=1" },
	} {
		if response := send(mutate); response.Code != http.StatusBadRequest && response.Code != http.StatusUnauthorized && response.Code != http.StatusForbidden {
			t.Fatalf("%s: HTTP=%d, want refusal", name, response.Code)
		}
	}
	if len(service.releases) != 0 {
		t.Fatalf("refused requests reached the release service: %d", len(service.releases))
	}
	response := send(nil)
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" || !strings.Contains(response.Body.String(), `"publicState":"released"`) {
		t.Fatalf("release HTTP=%d body=%s", response.Code, response.Body.String())
	}
	if len(service.releases) != 1 || service.releases[0].EnrolmentID != target || service.releases[0].OwnerUserID.String() != session.UserID {
		t.Fatalf("release service saw %+v", service.releases)
	}
	digest, fingerprint := enrolmentlife.ReleaseDigests("synthetic-release-key-0001", target)
	retireDigest, _ := enrolmentlife.Digests("synthetic-release-key-0001", &target)
	if service.releases[0].IdempotencyDigest != digest || service.releases[0].RequestFingerprint != fingerprint || digest == retireDigest {
		t.Fatal("release did not use its own idempotency namespace")
	}
	for err, want := range map[error]int{enrolmentlife.ErrForbidden: http.StatusForbidden, enrolmentlife.ErrConflict: http.StatusConflict} {
		service.err = err
		if response := send(nil); response.Code != want {
			t.Fatalf("service error %v HTTP=%d want=%d", err, response.Code, want)
		}
	}
}
