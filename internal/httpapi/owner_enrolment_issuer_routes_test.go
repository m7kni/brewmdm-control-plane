package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrolissuer"
)

// The CA challenge and the path of the CA's URL may reach the service as
// input and nowhere else: no response, error or log line.
const (
	enrolmentIssuerChallengeCanary = "CA-CHALLENGE-CANARY-route-41c8"
	enrolmentIssuerPathCanary      = "URL-PATH-CANARY-route-9e02"
	enrolmentIssuerBase            = "/api/v1/mdm/enrolment-issuer"
)

type enrolmentIssuerFake struct {
	err       error
	calls     []string
	saved     []enrolissuer.Input
	discarded []uuid.UUID
	result    string
	view      enrolissuer.View
	status    enrolissuer.Status
	chain     []byte
	due       enrolissuer.RevocationPage
	after     string
}

func (f *enrolmentIssuerFake) Status(context.Context, auth.Session) (enrolissuer.Status, error) {
	f.calls = append(f.calls, "status")
	return f.status, f.err
}

func (f *enrolmentIssuerFake) SaveDraft(_ context.Context, _ auth.Session, input enrolissuer.Input) (enrolissuer.View, error) {
	f.calls, f.saved = append(f.calls, "save"), append(f.saved, input)
	return f.view, f.err
}

func (f *enrolmentIssuerFake) Test(context.Context, auth.Session) (string, error) {
	f.calls = append(f.calls, "test")
	return f.result, f.err
}

func (f *enrolmentIssuerFake) Activate(context.Context, auth.Session) (string, enrolissuer.View, error) {
	f.calls = append(f.calls, "activate")
	return f.result, f.view, f.err
}

func (f *enrolmentIssuerFake) DiscardDraft(_ context.Context, _ auth.Session, draft uuid.UUID) (enrolissuer.View, error) {
	f.calls, f.discarded = append(f.calls, "discard"), append(f.discarded, draft)
	return f.view, f.err
}

func (f *enrolmentIssuerFake) Deactivate(context.Context, auth.Session) (enrolissuer.View, error) {
	f.calls = append(f.calls, "deactivate")
	return f.view, f.err
}

func (f *enrolmentIssuerFake) Chain(context.Context, auth.Session) ([]byte, error) {
	f.calls = append(f.calls, "chain")
	return f.chain, f.err
}

func (f *enrolmentIssuerFake) RevocationsDue(_ context.Context, _ auth.Session, after string) (enrolissuer.RevocationPage, error) {
	f.calls, f.after = append(f.calls, "revocations-due"), after
	return f.due, f.err
}

func enrolmentIssuerLimits(t *testing.T) adminapi.EnrolmentIssuerLimits {
	t.Helper()
	limits, err := adminapi.EnrolmentIssuerLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	return limits
}

func enrolmentIssuerConfig(t *testing.T, service OwnerEnrolmentIssuerService) OwnerEnrolmentIssuerRoutesConfig {
	t.Helper()
	return OwnerEnrolmentIssuerRoutesConfig{Sessions: baselineSessions{}, Service: service, ExpectedOrigin: baselineOrigin, Limits: enrolmentIssuerLimits(t)}
}

func mountEnrolmentIssuer(t *testing.T, config OwnerEnrolmentIssuerRoutesConfig) chi.Router {
	t.Helper()
	router := chi.NewRouter()
	if err := MountOwnerEnrolmentIssuerRoutes(router, config); err != nil {
		t.Fatal(err)
	}
	return router
}

func enrolmentIssuerFixture(state enrolissuer.State) enrolissuer.View {
	view := enrolissuer.View{
		ID: "22222222-2222-4222-8222-222222222222", State: state, DisplayName: "Corporate device CA", URLScheme: "https", URLHost: "ca.example.test",
		TrustAnchorSubject: "CN=Operator Root", TrustAnchorSHA256: strings.Repeat("ab", 32), Intermediates: 1,
		TrustNotAfter: time.Date(2031, 1, 2, 3, 4, 5, 0, time.UTC), SavedAt: time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC),
	}
	if state != enrolissuer.StateDraft {
		view.ActivatedAt = time.Date(2026, 12, 21, 9, 5, 0, 0, time.UTC)
	}
	return view
}

func enrolmentIssuerBody() string {
	return `{"displayName":"Corporate device CA","url":"https://ca.example.test/scep/` + enrolmentIssuerPathCanary + `","caIdentifier":"devices",` +
		`"challenge":"` + enrolmentIssuerChallengeCanary + `","caCertificatesPem":"synthetic chain text"}`
}

func assertNoEnrolmentIssuerCanary(t *testing.T, surface, data string) {
	t.Helper()
	if strings.Contains(data, enrolmentIssuerChallengeCanary) || strings.Contains(data, enrolmentIssuerPathCanary) || strings.Contains(data, "CANARY") {
		t.Errorf("%s carries the challenge or the URL", surface)
	}
}

// Not parallel: it captures the process log to show nothing is written there.
func TestOwnerEnrolmentIssuerSaveIsWriteOnly(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	defer slog.SetDefault(previous)

	fake := &enrolmentIssuerFake{view: enrolmentIssuerFixture(enrolissuer.StateDraft)}
	router := mountEnrolmentIssuer(t, enrolmentIssuerConfig(t, fake))
	target := enrolmentIssuerBase + "/external"
	base := enrolmentIssuerBody()
	response := serveBaseline(router, serviceCertificateRequest(http.MethodPut, target, base))
	want := enrolissuer.Input{
		DisplayName: "Corporate device CA", URL: "https://ca.example.test/scep/" + enrolmentIssuerPathCanary, CAIdentifier: "devices",
		Challenge: enrolmentIssuerChallengeCanary, CACertificatesPEM: "synthetic chain text",
	}
	if response.Code != http.StatusOK || len(fake.saved) != 1 || fake.saved[0] != want {
		t.Fatalf("save = %d %s %+v", response.Code, response.Body.String(), fake.calls)
	}
	assertNoEnrolmentIssuerCanary(t, "save response", response.Body.String())
	var saved map[string]any
	if response.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(response.Body.Bytes(), &saved) != nil ||
		saved["state"] != "draft" || saved["urlHost"] != "ca.example.test" || saved["urlScheme"] != "https" || saved["trustAnchorSubject"] != "CN=Operator Root" || saved["trustAnchorSha256"] != strings.Repeat("ab", 32) ||
		saved["trustNotAfter"] != "2031-01-02T03:04:05Z" || saved["savedAt"] != "2026-12-21T09:00:00Z" || saved["intermediates"] != float64(1) {
		t.Fatalf("save response = %v %s", response.Header(), response.Body.String())
	}
	for _, absent := range []string{"url", "challenge", "caIdentifier", "caCertificatesPem", "activatedAt"} {
		if _, present := saved[absent]; present {
			t.Errorf("save response carries %s", absent)
		}
	}

	// The challenge and the CA identifier are optional: a blank challenge
	// keeps the stored one, which is the service's to decide.
	optional := `{"displayName":"Corporate device CA","url":"https://ca.example.test/scep","caCertificatesPem":"synthetic chain text"}`
	if response := serveBaseline(router, serviceCertificateRequest(http.MethodPut, target, optional)); response.Code != http.StatusOK || len(fake.saved) != 2 || fake.saved[1].Challenge != "" || fake.saved[1].CAIdentifier != "" {
		t.Fatalf("save without a challenge = %d %s", response.Code, response.Body.String())
	}

	// Every refusal answers with the closed failure vocabulary, never input.
	for name, body := range map[string]string{
		"unknown key":      strings.Replace(base, `"caIdentifier"`, `"timeoutSeconds":5,"caIdentifier"`, 1),
		"case variant":     strings.Replace(base, `"challenge"`, `"Challenge"`, 1),
		"null":             strings.Replace(base, `"caIdentifier":"devices"`, `"caIdentifier":null`, 1),
		"challenge number": strings.Replace(base, `"`+enrolmentIssuerChallengeCanary+`"`, `42`, 1),
		"duplicate key":    strings.Replace(base, `"caIdentifier":"devices"`, `"caIdentifier":"devices","caIdentifier":"other"`, 1),
		"no display name":  strings.Replace(base, `"displayName":"Corporate device CA",`, ``, 1),
		"no chain":         strings.Replace(base, `,"caCertificatesPem":"synthetic chain text"`, ``, 1),
		"array":            `[` + base + `]`,
		"trailing":         base + `{}`,
		"empty":            ``,
	} {
		before := len(fake.calls)
		response := serveBaseline(router, serviceCertificateRequest(http.MethodPut, target, body))
		if response.Code != http.StatusBadRequest || len(fake.calls) != before {
			t.Errorf("%s: status %d, service called %d", name, response.Code, len(fake.calls)-before)
		}
		assertNoEnrolmentIssuerCanary(t, name+" response", response.Body.String())
	}
	for name, mutate := range map[string]func(*http.Request){
		"idempotency key":  func(r *http.Request) { r.Header.Set("Idempotency-Key", "0123456789abcdef0123") },
		"query":            func(r *http.Request) { r.URL.RawQuery = "challenge=" + enrolmentIssuerChallengeCanary },
		"foreign origin":   func(r *http.Request) { r.Header.Set("Origin", "https://evil.test") },
		"no csrf":          func(r *http.Request) { r.Header.Del("X-CSRF-Token") },
		"authorization":    func(r *http.Request) { r.Header.Set("Authorization", "Bearer x") },
		"content encoding": func(r *http.Request) { r.Header.Set("Content-Encoding", "gzip") },
		"form body":        func(r *http.Request) { r.Header.Set("Content-Type", "application/x-www-form-urlencoded") },
	} {
		before := len(fake.calls)
		response := serveBaseline(router, serviceCertificateRequest(http.MethodPut, target, base, mutate))
		if response.Code < 400 || len(fake.calls) != before {
			t.Errorf("%s: status %d", name, response.Code)
		}
		assertNoEnrolmentIssuerCanary(t, name+" response", response.Body.String())
	}
	oversized := strings.Replace(base, "synthetic chain text", strings.Repeat("c", int(enrolmentIssuerLimits(t).RequestBytes)), 1) // #nosec G115 -- the limits reader bounds requestBytes below MaxInt32.
	if response := serveBaseline(router, serviceCertificateRequest(http.MethodPut, target, oversized)); response.Code != http.StatusBadRequest {
		t.Errorf("oversized body status %d", response.Code)
	}

	// Service errors map to closed failures that name nothing submitted.
	for err, status := range map[error]int{
		enrolissuer.ErrForbidden: http.StatusForbidden, enrolissuer.ErrInvalid: http.StatusBadRequest, enrolissuer.ErrNotFound: http.StatusNotFound,
		enrolissuer.ErrConflict: http.StatusConflict, enrolissuer.ErrUnavailable: http.StatusServiceUnavailable,
		errors.New(enrolmentIssuerChallengeCanary): http.StatusServiceUnavailable,
	} {
		fake.err = err
		response := serveBaseline(router, serviceCertificateRequest(http.MethodPut, target, base))
		if response.Code != status {
			t.Errorf("%v: status %d, want %d", err, response.Code, status)
		}
		assertNoEnrolmentIssuerCanary(t, "failure response", response.Body.String())
	}
	// A refused field is named, never valued.
	fake.err = &enrolissuer.InvalidError{Parameter: "url"}
	named := serveBaseline(router, serviceCertificateRequest(http.MethodPut, target, base))
	if named.Code != http.StatusBadRequest || !strings.Contains(named.Body.String(), `"parameter":"url"`) {
		t.Errorf("named refusal = %d %s", named.Code, named.Body.String())
	}
	assertNoEnrolmentIssuerCanary(t, "named refusal", named.Body.String())
	fake.err = &enrolissuer.InvalidError{Parameter: "caCertificatesPem.publicKey", UnsupportedKeyAt: 2}
	rejected := serveBaseline(router, serviceCertificateRequest(http.MethodPut, target, base))
	var refusal struct{ Parameter, Cause string }
	if rejected.Code != http.StatusBadRequest || json.Unmarshal(rejected.Body.Bytes(), &refusal) != nil ||
		refusal.Parameter != "caCertificatesPem.publicKey" || refusal.Cause != fake.err.Error() || !strings.Contains(refusal.Cause, "Certificate 2") {
		t.Errorf("key refusal = %d %s", rejected.Code, rejected.Body.String())
	}
	assertNoEnrolmentIssuerCanary(t, "key refusal", rejected.Body.String())
	assertNoEnrolmentIssuerCanary(t, "logs", logs.String())
}

func TestOwnerEnrolmentIssuerStatusSaysWhereIdentitiesComeFrom(t *testing.T) {
	t.Parallel()
	fake := &enrolmentIssuerFake{}
	config := enrolmentIssuerConfig(t, fake)
	root := &x509.Certificate{Raw: []byte("synthetic root"), Subject: pkix.Name{CommonName: "Built-in root"}, NotAfter: time.Date(2036, 1, 2, 3, 4, 5, 0, time.UTC)}
	// The intermediate ends first, so it decides when the hierarchy does.
	config.BuiltInChain = []*x509.Certificate{
		{Raw: []byte("synthetic issuer"), Subject: pkix.Name{CommonName: "Built-in issuer"}, NotAfter: time.Date(2032, 1, 2, 3, 4, 5, 0, time.UTC)},
		{Raw: []byte("synthetic intermediate"), Subject: pkix.Name{CommonName: "Built-in intermediate"}, NotAfter: time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)},
		root,
	}
	router := mountEnrolmentIssuer(t, config)
	type document struct {
		Format        string            `json:"format"`
		NewIdentities map[string]string `json:"newIdentities"`
		BuiltIn       map[string]string `json:"builtIn"`
		Draft         map[string]any    `json:"draft"`
		Active        map[string]any    `json:"active"`
		Health        map[string]any    `json:"health"`
	}
	read := func() (document, string) {
		t.Helper()
		response := serveBaseline(router, baselineGet(enrolmentIssuerBase))
		var out document
		if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(response.Body.Bytes(), &out) != nil || out.Format != EnrolmentIssuerFormat {
			t.Fatalf("status = %d %s", response.Code, response.Body.String())
		}
		return out, response.Body.String()
	}

	builtIn, raw := read()
	if builtIn.NewIdentities["scep"] != "built-in" || builtIn.NewIdentities["acme"] != "built-in" || builtIn.Draft != nil || builtIn.Active != nil || builtIn.Health != nil ||
		strings.Contains(raw, `"draft"`) || strings.Contains(raw, `"health"`) {
		t.Fatalf("status with no issuer = %s", raw)
	}
	fingerprint := sha256.Sum256(root.Raw)
	if len(builtIn.BuiltIn) != 4 || builtIn.BuiltIn["issuerSubject"] != "CN=Built-in issuer" || builtIn.BuiltIn["rootSubject"] != "CN=Built-in root" ||
		builtIn.BuiltIn["rootSha256"] != hex.EncodeToString(fingerprint[:]) || builtIn.BuiltIn["notAfter"] != "2030-01-02T03:04:05Z" {
		t.Fatalf("built-in CA = %s", raw)
	}

	draft := enrolmentIssuerFixture(enrolissuer.StateDraft)
	fake.status = enrolissuer.Status{Draft: &draft}
	if drafted, raw := read(); drafted.NewIdentities["scep"] != "built-in" || drafted.Draft["state"] != "draft" || drafted.Active != nil || drafted.Health != nil {
		t.Fatalf("status with a draft = %s", raw)
	}

	active := enrolmentIssuerFixture(enrolissuer.StateActive)
	fake.status = enrolissuer.Status{Active: &active, Unavailable: true, Health: enrolissuer.Health{
		LastIssuedAt: time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC), LastIssuedLifetime: 365 * 24 * time.Hour,
		LastFailureAt: time.Date(2026, 12, 21, 11, 0, 0, 0, time.UTC), LastFailureCause: enrolissuer.CodeTimeout, ConsecutiveFailures: 3,
	}}
	external, raw := read()
	if external.NewIdentities["scep"] != "external" || external.NewIdentities["acme"] != "built-in" || external.Active["state"] != "active" || external.Active["activatedAt"] != "2026-12-21T09:05:00Z" ||
		external.Health["unavailable"] != true || external.Health["consecutiveFailures"] != float64(3) || external.Health["lastFailureCause"] != "timeout" ||
		external.Health["lastIssuedAt"] != "2026-12-21T10:00:00Z" || external.Health["lastIssuedLifetimeSeconds"] != float64(365*24*60*60) || external.Health["lastFailureAt"] != "2026-12-21T11:00:00Z" {
		t.Fatalf("status with an active issuer = %s", raw)
	}

	// Each chain is named once its first expiry is inside the saved warning.
	fake.status = enrolissuer.Status{Draft: &draft, Active: &active, ExpiryWarningDays: 30, ExpiryWarningUntil: time.Date(2030, 1, 2, 3, 4, 4, 0, time.UTC)}
	if _, raw := read(); !strings.Contains(raw, `"expiryWarningDays":30`) || !strings.Contains(raw, `"chainWarnings":[]`) {
		t.Fatalf("status outside the expiry warning = %s", raw)
	}
	fake.status.ExpiryWarningUntil = time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	if _, raw := read(); !strings.Contains(raw, `"chainWarnings":["built-in"]`) {
		t.Fatalf("status with a built-in intermediate inside the warning = %s", raw)
	}
	fake.status.ExpiryWarningUntil = active.TrustNotAfter
	if _, raw := read(); !strings.Contains(raw, `"chainWarnings":["active","built-in","draft"]`) {
		t.Fatalf("status inside the expiry warning = %s", raw)
	}

	if response := serveBaseline(router, baselineGet(enrolmentIssuerBase+"?include=challenge")); response.Code != http.StatusBadRequest {
		t.Errorf("status with a query = %d", response.Code)
	}
	fake.err = enrolissuer.ErrForbidden
	if response := serveBaseline(router, baselineGet(enrolmentIssuerBase)); response.Code != http.StatusForbidden {
		t.Errorf("forbidden status = %d", response.Code)
	}
}

func TestOwnerEnrolmentIssuerRevocationsDue(t *testing.T) {
	t.Parallel()
	fake := &enrolmentIssuerFake{}
	router := mountEnrolmentIssuer(t, enrolmentIssuerConfig(t, fake))
	target := enrolmentIssuerBase + "/external/revocations-due"
	if response := serveBaseline(router, baselineGet(target)); response.Code != http.StatusOK || strings.TrimSpace(response.Body.String()) != `{"items":[]}` || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("empty list = %d %s", response.Code, response.Body.String())
	}

	digest := sha256.Sum256([]byte("synthetic leaf"))
	fake.due = enrolissuer.RevocationPage{Next: "next-cursor", Items: []enrolissuer.RevocationDue{{
		SHA256: digest, Serial: []byte{0x0a, 0xff}, IssuerID: uuid.MustParse("22222222-2222-4222-8222-222222222222"), IssuerName: "Corporate device CA",
		ExpiresAt: time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC), Reason: enrolissuer.RevocationSuperseded,
	}}}
	response := serveBaseline(router, baselineGet(target+"?after=last-cursor"))
	want := `{"items":[{"certificateSha256":"` + hex.EncodeToString(digest[:]) + `","serialNumber":"0aff","issuer":{"id":"22222222-2222-4222-8222-222222222222","displayName":"Corporate device CA"},"expiresAt":"2027-01-02T03:04:05Z","reason":"superseded"}],"next":"next-cursor"}`
	if response.Code != http.StatusOK || strings.TrimSpace(response.Body.String()) != want || fake.after != "last-cursor" {
		t.Fatalf("list = %d %s after %q, want %s", response.Code, response.Body.String(), fake.after, want)
	}

	calls := len(fake.calls)
	for _, query := range []string{"?after=", "?after=a&after=b", "?limit=5", "?after=a&limit=5", "?after=%zz"} {
		if response := serveBaseline(router, baselineGet(target+query)); response.Code != http.StatusBadRequest {
			t.Errorf("%s = %d", query, response.Code)
		}
	}
	if len(fake.calls) != calls {
		t.Error("a refused query reached the service")
	}
	fake.err = &enrolissuer.InvalidError{Parameter: "after"}
	if response := serveBaseline(router, baselineGet(target+"?after=stale")); response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), `"parameter":"after"`) {
		t.Errorf("refused cursor = %d %s", response.Code, response.Body.String())
	}
	fake.err = enrolissuer.ErrForbidden
	if response := serveBaseline(router, baselineGet(target)); response.Code != http.StatusForbidden {
		t.Errorf("forbidden list = %d", response.Code)
	}
}

func TestOwnerEnrolmentIssuerTestActivationAndChain(t *testing.T) {
	t.Parallel()
	fake := &enrolmentIssuerFake{result: enrolissuer.CodeCAUntrusted, view: enrolmentIssuerFixture(enrolissuer.StateDraft), chain: []byte("synthetic chain text\n")}
	router := mountEnrolmentIssuer(t, enrolmentIssuerConfig(t, fake))
	test, activation, chain := enrolmentIssuerBase+"/external/test", enrolmentIssuerBase+"/external/activation", enrolmentIssuerBase+"/external/chain"

	// The connection test answers its result code and nothing else.
	response := serveBaseline(router, serviceCertificateRequest(http.MethodPost, test, `{}`))
	var tested map[string]any
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &tested) != nil || len(tested) != 1 || tested["result"] != "ca-untrusted" || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("test = %d %s", response.Code, response.Body.String())
	}

	// A failed test is an answer, not an error: nothing was activated.
	response = serveBaseline(router, serviceCertificateRequest(http.MethodPost, activation, `{}`))
	var failed struct {
		Result string         `json:"result"`
		Issuer map[string]any `json:"issuer"`
	}
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &failed) != nil || failed.Result != "ca-untrusted" || failed.Issuer["state"] != "draft" {
		t.Fatalf("failed activation = %d %s", response.Code, response.Body.String())
	}
	fake.result, fake.view = enrolissuer.ResultOK, enrolmentIssuerFixture(enrolissuer.StateActive)
	response = serveBaseline(router, serviceCertificateRequest(http.MethodPost, activation, `{}`))
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"result":"ok"`) || !strings.Contains(response.Body.String(), `"state":"active"`) {
		t.Fatalf("activation = %d %s", response.Code, response.Body.String())
	}

	fake.view = enrolmentIssuerFixture(enrolissuer.StateRetired)
	response = serveBaseline(router, serviceCertificateRequest(http.MethodDelete, activation, ``))
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"state":"retired"`) {
		t.Fatalf("deactivation = %d %s", response.Code, response.Body.String())
	}

	const draftID = "22222222-2222-4222-8222-222222222222"
	discard := enrolmentIssuerBase + "/external/drafts/" + draftID
	response = serveBaseline(router, serviceCertificateRequest(http.MethodDelete, discard, ``))
	if response.Code != http.StatusNoContent || response.Body.Len() != 0 || response.Header().Get("Cache-Control") != "no-store" ||
		len(fake.discarded) != 1 || fake.discarded[0] != uuid.MustParse(draftID) {
		t.Fatalf("discard = %d %v %q %+v", response.Code, response.Header(), response.Body.String(), fake.discarded)
	}

	response = serveBaseline(router, baselineGet(chain))
	if response.Code != http.StatusOK || response.Body.String() != "synthetic chain text\n" || response.Header().Get("Content-Type") != "application/x-pem-file" ||
		response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("chain = %d %v %s", response.Code, response.Header(), response.Body.String())
	}
	if want := []string{"test", "activate", "activate", "deactivate", "discard", "chain"}; strings.Join(fake.calls, ",") != strings.Join(want, ",") {
		t.Fatalf("calls = %v", fake.calls)
	}

	// Each action takes exactly the body it documents.
	for name, request := range map[string]*http.Request{
		"test with a member":        serviceCertificateRequest(http.MethodPost, test, `{"issuer":"draft"}`),
		"test with no body":         serviceCertificateRequest(http.MethodPost, test, ``),
		"test with a query":         serviceCertificateRequest(http.MethodPost, test+"?dry=1", `{}`),
		"activation with a member":  serviceCertificateRequest(http.MethodPost, activation, `{"force":true}`),
		"activation with an array":  serviceCertificateRequest(http.MethodPost, activation, `[]`),
		"deactivation with a body":  serviceCertificateRequest(http.MethodDelete, activation, `{}`),
		"deactivation with a query": serviceCertificateRequest(http.MethodDelete, activation+"?force=1", ``),
		"discard with non-uuid":     serviceCertificateRequest(http.MethodDelete, enrolmentIssuerBase+"/external/drafts/not-a-uuid", ``),
		"discard with uppercase":    serviceCertificateRequest(http.MethodDelete, enrolmentIssuerBase+"/external/drafts/AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA", ``),
		"discard with a body":       serviceCertificateRequest(http.MethodDelete, discard, `{}`),
		"discard with a query":      serviceCertificateRequest(http.MethodDelete, discard+"?force=1", ``),
		"discard with a key":        serviceCertificateRequest(http.MethodDelete, discard, ``, func(r *http.Request) { r.Header.Set("Idempotency-Key", "0123456789abcdef0123") }),
		"discard from other origin": serviceCertificateRequest(http.MethodDelete, discard, ``, func(r *http.Request) { r.Header.Set("Origin", "https://evil.test") }),
		"chain with a query":        baselineGet(chain + "?format=der"),
		"test from another origin":  serviceCertificateRequest(http.MethodPost, test, `{}`, func(r *http.Request) { r.Header.Set("Origin", "https://evil.test") }),
		"activation with a key":     serviceCertificateRequest(http.MethodPost, activation, `{}`, func(r *http.Request) { r.Header.Set("Idempotency-Key", "0123456789abcdef0123") }),
	} {
		before := len(fake.calls)
		if response := serveBaseline(router, request); response.Code != http.StatusBadRequest || len(fake.calls) != before {
			t.Errorf("%s: status %d, service called %d", name, response.Code, len(fake.calls)-before)
		}
	}

	// Service refusals keep their meaning on every action.
	for err, status := range map[error]int{enrolissuer.ErrForbidden: http.StatusForbidden, enrolissuer.ErrNotFound: http.StatusNotFound, enrolissuer.ErrConflict: http.StatusConflict, enrolissuer.ErrUnavailable: http.StatusServiceUnavailable} {
		fake.err = err
		for name, request := range map[string]*http.Request{
			"test":         serviceCertificateRequest(http.MethodPost, test, `{}`),
			"activation":   serviceCertificateRequest(http.MethodPost, activation, `{}`),
			"deactivation": serviceCertificateRequest(http.MethodDelete, activation, ``),
			"discard":      serviceCertificateRequest(http.MethodDelete, discard, ``),
			"chain":        baselineGet(chain),
		} {
			if response := serveBaseline(router, request); response.Code != status {
				t.Errorf("%s with %v: status %d, want %d", name, err, response.Code, status)
			}
		}
	}
}

func TestOwnerEnrolmentIssuerRoutesNeedASession(t *testing.T) {
	t.Parallel()
	fake := &enrolmentIssuerFake{}
	config := enrolmentIssuerConfig(t, fake)
	config.Sessions = baselineSessions{reject: true}
	router := mountEnrolmentIssuer(t, config)
	for name, request := range map[string]*http.Request{
		"status":       baselineGet(enrolmentIssuerBase),
		"save":         serviceCertificateRequest(http.MethodPut, enrolmentIssuerBase+"/external", enrolmentIssuerBody()),
		"test":         serviceCertificateRequest(http.MethodPost, enrolmentIssuerBase+"/external/test", `{}`),
		"activation":   serviceCertificateRequest(http.MethodPost, enrolmentIssuerBase+"/external/activation", `{}`),
		"deactivation": serviceCertificateRequest(http.MethodDelete, enrolmentIssuerBase+"/external/activation", ``),
		"discard":      serviceCertificateRequest(http.MethodDelete, enrolmentIssuerBase+"/external/drafts/22222222-2222-4222-8222-222222222222", ``),
		"chain":        baselineGet(enrolmentIssuerBase + "/external/chain"),
	} {
		response := serveBaseline(router, request)
		if response.Code != http.StatusUnauthorized || len(fake.calls) != 0 {
			t.Errorf("%s: status %d, service calls %v", name, response.Code, fake.calls)
		}
		assertNoEnrolmentIssuerCanary(t, name+" response", response.Body.String())
	}
}

func TestOwnerEnrolmentIssuerMountNeedsItsDependencies(t *testing.T) {
	t.Parallel()
	good := enrolmentIssuerConfig(t, &enrolmentIssuerFake{})
	if err := MountOwnerEnrolmentIssuerRoutes(chi.NewRouter(), good); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*OwnerEnrolmentIssuerRoutesConfig){
		"no limits":   func(c *OwnerEnrolmentIssuerRoutesConfig) { c.Limits = adminapi.EnrolmentIssuerLimits{} },
		"no service":  func(c *OwnerEnrolmentIssuerRoutesConfig) { c.Service = nil },
		"no sessions": func(c *OwnerEnrolmentIssuerRoutesConfig) { c.Sessions = nil },
		"http origin": func(c *OwnerEnrolmentIssuerRoutesConfig) { c.ExpectedOrigin = "http://example.test" },
	} {
		config := good
		mutate(&config)
		if err := MountOwnerEnrolmentIssuerRoutes(chi.NewRouter(), config); err == nil {
			t.Errorf("%s: mount accepted", name)
		}
	}
}

func TestOwnerEnrolmentIssuerRoutesAreDocumentedWithWriteOnlySecrets(t *testing.T) {
	t.Parallel()
	config := enrolmentIssuerConfig(t, &enrolmentIssuerFake{})
	router, err := NewRouter(RouterConfig{ReleaseVersion: "test-release", Ready: ownerBaselineOpenAPIReadiness{}, OwnerEnrolmentIssuer: &config})
	if err != nil {
		t.Fatal(err)
	}
	response := serveBaseline(router, baselineGet("/api/v1/openapi.json"))
	var document struct {
		Paths      map[string]map[string]json.RawMessage `json:"paths"`
		Components struct {
			Schemas map[string]json.RawMessage `json:"schemas"`
		} `json:"components"`
	}
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &document) != nil {
		t.Fatalf("openapi = %d", response.Code)
	}
	for _, route := range [][2]string{
		{enrolmentIssuerBase, "get"}, {enrolmentIssuerBase + "/external", "put"}, {enrolmentIssuerBase + "/external/test", "post"},
		{enrolmentIssuerBase + "/external/activation", "post"}, {enrolmentIssuerBase + "/external/activation", "delete"},
		{enrolmentIssuerBase + "/external/drafts/{draftId}", "delete"}, {enrolmentIssuerBase + "/external/chain", "get"},
	} {
		if document.Paths[route[0]][route[1]] == nil {
			t.Errorf("%s %s undocumented", route[1], route[0])
		}
	}
	var save struct {
		RequestBody struct {
			Content map[string]struct {
				Schema struct {
					Properties map[string]struct {
						WriteOnly bool `json:"writeOnly"`
					} `json:"properties"`
				} `json:"schema"`
			} `json:"content"`
		} `json:"requestBody"`
	}
	if err := json.Unmarshal(document.Paths[enrolmentIssuerBase+"/external"]["put"], &save); err != nil {
		t.Fatal(err)
	}
	properties := save.RequestBody.Content["application/json"].Schema.Properties
	if !properties["challenge"].WriteOnly || !properties["url"].WriteOnly || len(properties) != 5 {
		t.Errorf("save schema = %+v", properties)
	}
	for _, name := range []string{"MDMEnrolmentIssuerV1", "MDMEnrolmentIssuerStatusV1"} {
		schema := string(document.Components.Schemas[name])
		if schema == "" || strings.Contains(schema, `"challenge"`) || strings.Contains(schema, `"url"`) || strings.Contains(schema, `"caIdentifier"`) {
			t.Errorf("%s is missing or exposes a write-only field: %s", name, schema)
		}
	}
	// The connection test documents exactly the codes the service can answer.
	result := string(document.Paths[enrolmentIssuerBase+"/external/test"]["post"])
	for _, code := range []string{
		enrolissuer.ResultOK, enrolissuer.CodeDNS, enrolissuer.CodeConnect, enrolissuer.CodeTLS, enrolissuer.CodeTimeout,
		enrolissuer.CodeHTTPStatus, enrolissuer.CodeNotSCEP, enrolissuer.CodeCapabilities, enrolissuer.CodeCAUntrusted,
	} {
		if !strings.Contains(result, `"`+code+`"`) {
			t.Errorf("connection test result %q undocumented", code)
		}
	}
	for _, code := range []string{enrolissuer.CodeRejected, enrolissuer.CodePending, enrolissuer.CodeBadReply, enrolissuer.CodeLeafKey} {
		if strings.Contains(result, `"`+code+`"`) {
			t.Errorf("connection test documents %q, which it cannot answer", code)
		}
	}
}
