package httpapi

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	"math"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrolissuer"
)

// EnrolmentIssuerFormat names the owner status document.
const EnrolmentIssuerFormat = "brewmdm.mdm-enrolment-issuer.v1"

// OwnerEnrolmentIssuerService is the owner surface of the external enrolment
// identity issuer. No method returns the CA challenge or the connection URL,
// and the connection test answers a result code only.
type OwnerEnrolmentIssuerService interface {
	Status(context.Context, auth.Session) (enrolissuer.Status, error)
	SaveDraft(context.Context, auth.Session, enrolissuer.Input) (enrolissuer.View, error)
	Test(context.Context, auth.Session) (string, error)
	Activate(context.Context, auth.Session) (string, enrolissuer.View, error)
	DiscardDraft(context.Context, auth.Session, uuid.UUID) (enrolissuer.View, error)
	Deactivate(context.Context, auth.Session) (enrolissuer.View, error)
	Chain(context.Context, auth.Session) ([]byte, error)
	RevocationsDue(ctx context.Context, session auth.Session, after string) (enrolissuer.RevocationPage, error)
}

// OwnerEnrolmentIssuerRoutesConfig is the seam production composition fills.
type OwnerEnrolmentIssuerRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	Service        OwnerEnrolmentIssuerService
	ExpectedOrigin string
	// Limits is api/enrolment-issuer-limits.v1.json; requestBytes caps every
	// request body.
	Limits adminapi.EnrolmentIssuerLimits
	// BuiltInChain is the built-in CA's public hierarchy, issuing certificate
	// first and root last. It is empty when this server could not load it, and
	// the status then leaves the built-in CA out.
	BuiltInChain []*x509.Certificate
}

type ownerEnrolmentIssuerRoutes struct {
	browser      ownerEnrollmentRoutes
	service      OwnerEnrolmentIssuerService
	requestBytes int64
	builtIn      *enrolmentIssuerBuiltIn
	// builtInUntil is the first expiry in the built-in CA's hierarchy.
	builtInUntil time.Time
}

// MountOwnerEnrolmentIssuerRoutes mounts the status read, the write-only
// draft save, the connection test, activation and its withdrawal, the chain
// download and the list of certificates to revoke at the operator's CA.
func MountOwnerEnrolmentIssuerRoutes(router chi.Router, config OwnerEnrolmentIssuerRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) ||
		config.Limits.RequestBytes == 0 || config.Limits.RequestBytes >= math.MaxInt32 {
		return errors.New("owner enrolment issuer route dependencies are required")
	}
	routes := ownerEnrolmentIssuerRoutes{
		browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}, service: config.Service,
		requestBytes: int64(config.Limits.RequestBytes), // #nosec G115 -- checked below MaxInt32 above.
	}
	routes.builtIn, routes.builtInUntil = enrolmentIssuerBuiltInOf(config.BuiltInChain)
	router.Method(http.MethodGet, "/api/v1/mdm/enrolment-issuer", agentOperation{authz.EndpointSecretsManage, routes.status})
	router.Method(http.MethodPut, "/api/v1/mdm/enrolment-issuer/external", agentOperation{authz.EndpointSecretsManage, routes.save})
	router.Method(http.MethodPost, "/api/v1/mdm/enrolment-issuer/external/test", agentOperation{authz.EndpointSecretsManage, routes.test})
	router.Method(http.MethodPost, "/api/v1/mdm/enrolment-issuer/external/activation", agentOperation{authz.EndpointSecretsManage, routes.activate})
	router.Method(http.MethodDelete, "/api/v1/mdm/enrolment-issuer/external/activation", agentOperation{authz.EndpointSecretsManage, routes.deactivate})
	router.Method(http.MethodDelete, "/api/v1/mdm/enrolment-issuer/external/drafts/{draftId}", agentOperation{authz.EndpointSecretsManage, routes.discardDraft})
	router.Method(http.MethodGet, "/api/v1/mdm/enrolment-issuer/external/chain", agentOperation{authz.EndpointSecretsManage, routes.chain})
	router.Method(http.MethodGet, "/api/v1/mdm/enrolment-issuer/external/revocations-due", agentOperation{authz.EndpointSecretsManage, routes.revocationsDue})
	return nil
}

type enrolmentIssuerView struct {
	ID                 string `json:"id"`
	State              string `json:"state"`
	DisplayName        string `json:"displayName"`
	URLScheme          string `json:"urlScheme"`
	URLHost            string `json:"urlHost"`
	TrustAnchorSubject string `json:"trustAnchorSubject"`
	TrustAnchorSHA256  string `json:"trustAnchorSha256"`
	Intermediates      int    `json:"intermediates"`
	TrustNotAfter      string `json:"trustNotAfter"`
	SavedAt            string `json:"savedAt"`
	ActivatedAt        string `json:"activatedAt,omitempty"`
}

type enrolmentIssuerHealth struct {
	Unavailable               bool   `json:"unavailable"`
	ConsecutiveFailures       uint64 `json:"consecutiveFailures"`
	LastIssuedAt              string `json:"lastIssuedAt,omitempty"`
	LastIssuedLifetimeSeconds int64  `json:"lastIssuedLifetimeSeconds,omitempty"`
	LastFailureAt             string `json:"lastFailureAt,omitempty"`
	LastFailureCause          string `json:"lastFailureCause,omitempty"`
}

// enrolmentIssuerSources says where a new identity of each kind comes from
// now. ACME identities are hardware-attested and stay on the built-in CA.
type enrolmentIssuerSources struct {
	SCEP string `json:"scep"`
	ACME string `json:"acme"`
}

// enrolmentIssuerBuiltIn describes the built-in CA by its public certificates.
type enrolmentIssuerBuiltIn struct {
	IssuerSubject string `json:"issuerSubject"`
	RootSubject   string `json:"rootSubject"`
	RootSHA256    string `json:"rootSha256"`
	NotAfter      string `json:"notAfter"`
}

func enrolmentIssuerBuiltInOf(chain []*x509.Certificate) (*enrolmentIssuerBuiltIn, time.Time) {
	if len(chain) == 0 || slices.Contains(chain, nil) {
		return nil, time.Time{}
	}
	certificate, root := chain[0], chain[len(chain)-1]
	notAfter := certificate.NotAfter
	for _, link := range chain[1:] {
		if link.NotAfter.Before(notAfter) {
			notAfter = link.NotAfter
		}
	}
	fingerprint := sha256.Sum256(root.Raw)
	return &enrolmentIssuerBuiltIn{
		IssuerSubject: certificate.Subject.String(), RootSubject: root.Subject.String(),
		RootSHA256: hex.EncodeToString(fingerprint[:]), NotAfter: enrolmentIssuerTime(notAfter),
	}, notAfter
}

type enrolmentIssuerStatus struct {
	Format        string                  `json:"format"`
	NewIdentities enrolmentIssuerSources  `json:"newIdentities"`
	BuiltIn       *enrolmentIssuerBuiltIn `json:"builtIn,omitempty"`
	Draft         *enrolmentIssuerView    `json:"draft,omitempty"`
	Active        *enrolmentIssuerView    `json:"active,omitempty"`
	Health        *enrolmentIssuerHealth  `json:"health,omitempty"`
	// ExpiryWarningDays is the saved certificate expiry warning, and
	// ChainWarnings names the chains whose first expiry falls inside it.
	ExpiryWarningDays int64    `json:"expiryWarningDays"`
	ChainWarnings     []string `json:"chainWarnings"`
}

type enrolmentIssuerRevocation struct {
	CertificateSHA256 string                       `json:"certificateSha256"`
	SerialNumber      string                       `json:"serialNumber"`
	Issuer            enrolmentIssuerRevocationFor `json:"issuer"`
	ExpiresAt         string                       `json:"expiresAt"`
	Reason            string                       `json:"reason"`
}

type enrolmentIssuerRevocationFor struct {
	ID          string `json:"id"`
	DisplayName string `json:"displayName"`
}

func enrolmentIssuerTime(value time.Time) string {
	if value.IsZero() {
		return ""
	}
	return value.UTC().Format(time.RFC3339)
}

func enrolmentIssuerViewOf(view *enrolissuer.View) *enrolmentIssuerView {
	if view == nil {
		return nil
	}
	return &enrolmentIssuerView{
		ID: view.ID, State: string(view.State), DisplayName: view.DisplayName, URLScheme: view.URLScheme, URLHost: view.URLHost,
		TrustAnchorSubject: view.TrustAnchorSubject, TrustAnchorSHA256: view.TrustAnchorSHA256, Intermediates: view.Intermediates, TrustNotAfter: enrolmentIssuerTime(view.TrustNotAfter),
		SavedAt: enrolmentIssuerTime(view.SavedAt), ActivatedAt: enrolmentIssuerTime(view.ActivatedAt),
	}
}

func (x ownerEnrolmentIssuerRoutes) validMutation(request *http.Request) bool {
	return request != nil && request.Body != nil && request.URL.RawQuery == "" && !request.URL.ForceQuery && x.browser.validSchemaRequest(request) &&
		!headerPresent(request, "Content-Encoding") && !headerPresent(request, "Authorization") && !headerPresent(request, "Idempotency-Key")
}

func (x ownerEnrolmentIssuerRoutes) readBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, x.requestBytes))
	if err != nil {
		clear(raw)
		return nil, false
	}
	return raw, true
}

// emptyObject admits a mutation whose body is the empty JSON object: the
// request names nothing, because there is one draft and one active issuer.
func (x ownerEnrolmentIssuerRoutes) emptyObject(w http.ResponseWriter, r *http.Request) bool {
	if !x.validMutation(r) {
		return false
	}
	raw, ok := x.readBody(w, r)
	return ok && strictBaselineObject(raw, nil, nil)
}

func (x ownerEnrolmentIssuerRoutes) status(w http.ResponseWriter, r *http.Request) {
	if !(mdmLayerRoutes{}).readRequest(r) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := x.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	status, err := x.service.Status(r.Context(), session)
	if err != nil {
		x.failure(w, err)
		return
	}
	out := enrolmentIssuerStatus{
		Format: EnrolmentIssuerFormat, NewIdentities: enrolmentIssuerSources{SCEP: "built-in", ACME: "built-in"},
		BuiltIn: x.builtIn, Draft: enrolmentIssuerViewOf(status.Draft), Active: enrolmentIssuerViewOf(status.Active),
		ExpiryWarningDays: status.ExpiryWarningDays, ChainWarnings: []string{},
	}
	for name, issuer := range map[string]*enrolissuer.View{"active": status.Active, "draft": status.Draft} {
		if issuer != nil && !issuer.TrustNotAfter.After(status.ExpiryWarningUntil) {
			out.ChainWarnings = append(out.ChainWarnings, name)
		}
	}
	if x.builtIn != nil && !x.builtInUntil.After(status.ExpiryWarningUntil) {
		out.ChainWarnings = append(out.ChainWarnings, "built-in")
	}
	slices.Sort(out.ChainWarnings)
	if status.Active != nil {
		out.NewIdentities.SCEP = "external"
		out.Health = &enrolmentIssuerHealth{
			Unavailable: status.Unavailable, ConsecutiveFailures: status.Health.ConsecutiveFailures,
			LastIssuedAt: enrolmentIssuerTime(status.Health.LastIssuedAt), LastIssuedLifetimeSeconds: int64(status.Health.LastIssuedLifetime / time.Second),
			LastFailureAt: enrolmentIssuerTime(status.Health.LastFailureAt), LastFailureCause: status.Health.LastFailureCause,
		}
	}
	writeNoStoreJSON(w, http.StatusOK, out)
}

// save stores a draft. The challenge is read once into the request and handed
// to the service, which seals it with the URL; no response, error or log line
// carries either, and the response is the value-free view.
func (x ownerEnrolmentIssuerRoutes) save(w http.ResponseWriter, r *http.Request) {
	if !x.validMutation(r) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	raw, ok := x.readBody(w, r)
	defer clear(raw)
	if !ok || !baselineJSONHasNoNull(raw) || !strictBaselineObject(raw, []string{"displayName", "url", "caCertificatesPem"}, []string{"caIdentifier", "challenge"}) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	var body struct {
		DisplayName       string `json:"displayName"`
		URL               string `json:"url"`
		CAIdentifier      string `json:"caIdentifier"`
		Challenge         string `json:"challenge"`
		CACertificatesPEM string `json:"caCertificatesPem"`
	}
	if !decodeBaselineStrings(raw, &body) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := x.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	view, err := x.service.SaveDraft(r.Context(), session, enrolissuer.Input{
		DisplayName: body.DisplayName, URL: body.URL, CAIdentifier: body.CAIdentifier, Challenge: body.Challenge, CACertificatesPEM: body.CACertificatesPEM,
	})
	if err != nil {
		x.failure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, enrolmentIssuerViewOf(&view))
}

// test runs the connection test and answers its result code.
func (x ownerEnrolmentIssuerRoutes) test(w http.ResponseWriter, r *http.Request) {
	if !x.emptyObject(w, r) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := x.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	result, err := x.service.Test(r.Context(), session)
	if err != nil {
		x.failure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, map[string]string{"result": result})
}

// activate tests the draft and activates it when the test passes. A failed
// test is a normal answer: the result code says why nothing changed.
func (x ownerEnrolmentIssuerRoutes) activate(w http.ResponseWriter, r *http.Request) {
	if !x.emptyObject(w, r) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := x.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	result, view, err := x.service.Activate(r.Context(), session)
	if err != nil {
		x.failure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, struct {
		Result string               `json:"result"`
		Issuer *enrolmentIssuerView `json:"issuer"`
	}{result, enrolmentIssuerViewOf(&view)})
}

func (x ownerEnrolmentIssuerRoutes) deactivate(w http.ResponseWriter, r *http.Request) {
	if !x.validMutation(r) || !emptyBody(r) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := x.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	view, err := x.service.Deactivate(r.Context(), session)
	if err != nil {
		x.failure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, enrolmentIssuerViewOf(&view))
}

func (x ownerEnrolmentIssuerRoutes) discardDraft(w http.ResponseWriter, r *http.Request) {
	rawDraftID := chi.URLParam(r, "draftId")
	if !x.validMutation(r) || !emptyBody(r) || !canonicalid.Valid(rawDraftID) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	draftID, err := uuid.Parse(rawDraftID)
	if err != nil {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := x.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	if _, err := x.service.DiscardDraft(r.Context(), session, draftID); err != nil {
		x.failure(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

// chain downloads the uploaded chain as PEM, anchor first.
func (x ownerEnrolmentIssuerRoutes) chain(w http.ResponseWriter, r *http.Request) {
	if !(mdmLayerRoutes{}).readRequest(r) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := x.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	chain, err := x.service.Chain(r.Context(), session)
	if err != nil {
		x.failure(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(chain) // #nosec G705 -- stored CA certificates in PEM, served with nosniff as a certificate file.
}

// revocationsDue lists the certificates an Owner should revoke at their own
// CA, one page at a time. The only query it takes is one page cursor.
func (x ownerEnrolmentIssuerRoutes) revocationsDue(w http.ResponseWriter, r *http.Request) {
	after, ok := revocationsDueCursor(r)
	if !ok {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := x.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	page, err := x.service.RevocationsDue(r.Context(), session, after)
	if err != nil {
		x.failure(w, err)
		return
	}
	items := make([]enrolmentIssuerRevocation, 0, len(page.Items))
	for _, due := range page.Items {
		items = append(items, enrolmentIssuerRevocation{
			CertificateSHA256: hex.EncodeToString(due.SHA256[:]), SerialNumber: hex.EncodeToString(due.Serial),
			Issuer:    enrolmentIssuerRevocationFor{ID: due.IssuerID.String(), DisplayName: due.IssuerName},
			ExpiresAt: enrolmentIssuerTime(due.ExpiresAt), Reason: due.Reason,
		})
	}
	writeNoStoreJSON(w, http.StatusOK, struct {
		Items []enrolmentIssuerRevocation `json:"items"`
		Next  string                      `json:"next,omitempty"`
	}{items, page.Next})
}

// revocationsDueCursor admits a read with no query, or with exactly one
// non-empty after value.
func revocationsDueCursor(r *http.Request) (string, bool) {
	if r == nil || r.URL == nil {
		return "", false
	}
	after := ""
	if r.URL.RawQuery != "" {
		query, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil || len(query) != 1 || len(query["after"]) != 1 || query["after"][0] == "" {
			return "", false
		}
		after = query["after"][0]
	}
	bare := r.Clone(r.Context())
	bare.URL.RawQuery = ""
	return after, (mdmLayerRoutes{}).readRequest(bare)
}

func (x ownerEnrolmentIssuerRoutes) failure(w http.ResponseWriter, err error) {
	var invalid *enrolissuer.InvalidError
	switch {
	case errors.Is(err, enrolissuer.ErrForbidden):
		writeFailure(w, FailureSet{Authorization: err})
	case errors.As(err, &invalid):
		// Named, never valued.
		writeFailure(w, FailureSet{Schema: invalid, Parameter: invalid.Parameter})
	case errors.Is(err, enrolissuer.ErrInvalid):
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
	case errors.Is(err, enrolissuer.ErrNotFound):
		writeFailure(w, FailureSet{Resource: err})
	case errors.Is(err, enrolissuer.ErrConflict):
		writeFailure(w, FailureSet{State: err})
	default:
		writeFailure(w, FailureSet{Dependency: enrolissuer.ErrUnavailable})
	}
}
