package enrolissuer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
)

// Config is what composition supplies.
type Config struct {
	Store   Store
	Custody Custody
	// Limits is api/enrolment-issuer-limits.v1.json.
	Limits adminapi.EnrolmentIssuerLimits
	// OwnOrigins are this instance's own origins. An issuer URL may not name
	// one of them.
	OwnOrigins []string
}

// Service is the Owner surface of the external issuer. No method returns the
// CA challenge or the connection URL.
type Service struct {
	store    Store
	custody  Custody
	limits   adminapi.EnrolmentIssuerLimits
	origins  []string
	upstream *upstream
	now      func() time.Time
	// allowLoopback is set only by this package's tests.
	allowLoopback bool
}

// New builds the service. It makes no outbound call.
func New(config Config) (*Service, error) {
	return newService(config, false)
}

func newService(config Config, allowLoopback bool) (*Service, error) {
	limits := config.Limits
	if config.Store == nil || config.Custody == nil || limits.RequestBytes == 0 || limits.DisplayNameCharacters == 0 || limits.URLBytes == 0 ||
		limits.CAIdentifierBytes == 0 || limits.ChallengeBytes == 0 || limits.ChainCertificates == 0 || limits.CertificateBytes == 0 ||
		limits.UpstreamTimeoutSeconds == 0 || limits.UpstreamResponseBytes == 0 || limits.UpstreamConcurrentRequests == 0 ||
		limits.TokenAttemptIntervalSeconds == 0 || limits.CACertificateCacheSeconds == 0 || limits.LeafLifetimeDaysMinimum == 0 ||
		limits.LeafClockSkewSeconds == 0 || limits.RevocationsPage == 0 || limits.FailuresBeforeUnavailable == 0 {
		return nil, errors.New("enrolment issuer store, custody and limits are required")
	}
	return &Service{
		store: config.Store, custody: config.Custody, limits: limits, origins: append([]string(nil), config.OwnOrigins...),
		upstream: &upstream{client: newHTTPClient(limits, allowLoopback), limits: limits, now: time.Now},
		now:      time.Now, allowLoopback: allowLoopback,
	}, nil
}

// View is the value-free description of one issuer.
type View struct {
	ID          string
	State       State
	DisplayName string
	URLScheme   string
	URLHost     string
	// TrustAnchorSubject is the subject of the uploaded root, as its
	// certificate states it.
	TrustAnchorSubject string
	TrustAnchorSHA256  string
	Intermediates      int
	TrustNotAfter      time.Time
	SavedAt            time.Time
	ActivatedAt        time.Time
}

// Status is what the Owner sees: the draft, the active issuer and how the
// active one's CA has been answering.
type Status struct {
	Draft  *View
	Active *View
	Health Health
	// Unavailable: the CA failed the last several attempts in a row, so new
	// enrolments are expected to fail until it answers again.
	Unavailable bool
	// ExpiryWarningDays is the saved certificate expiry warning, and
	// ExpiryWarningUntil is that many days from now: a chain that ends by then
	// needs replacing.
	ExpiryWarningDays  int64
	ExpiryWarningUntil time.Time
}

func viewOf(issuer *Issuer) *View {
	if issuer == nil {
		return nil
	}
	fingerprint := sha256.Sum256(issuer.TrustAnchor)
	subject := ""
	if anchor, err := x509.ParseCertificate(issuer.TrustAnchor); err == nil {
		subject = anchor.Subject.String()
	}
	return &View{
		ID: issuer.ID.String(), State: issuer.State, DisplayName: issuer.DisplayName, URLScheme: issuer.URLScheme, URLHost: issuer.URLHost,
		TrustAnchorSubject: subject, TrustAnchorSHA256: hex.EncodeToString(fingerprint[:]), Intermediates: len(issuer.Intermediates),
		TrustNotAfter: issuer.TrustNotAfter, SavedAt: issuer.SavedAt, ActivatedAt: issuer.ActivatedAt,
	}
}

func (service *Service) timeout() time.Duration {
	return time.Duration(service.limits.UpstreamTimeoutSeconds) * time.Second // #nosec G115 -- the limits reader keeps it below MaxInt32.
}

// open reads an issuer's connection out of custody for one use.
func (service *Service) open(ctx context.Context, issuer Issuer) (Connection, error) {
	return decodeConnection(service.custody.OpenMDMEnrolmentIssuerConnection(ctx, issuer.ID.String(), issuer.Connection))
}

// openInTx is open for a caller that already holds a database transaction.
func (service *Service) openInTx(ctx context.Context, tx pgx.Tx, issuer Issuer) (Connection, error) {
	return decodeConnection(service.custody.OpenMDMEnrolmentIssuerConnectionInTx(ctx, tx, issuer.ID.String(), issuer.Connection))
}

func decodeConnection(plaintext []byte, err error) (Connection, error) {
	if err != nil {
		return Connection{}, ErrUnavailable
	}
	defer clear(plaintext)
	var connection Connection
	decoder := json.NewDecoder(bytes.NewReader(plaintext))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&connection) != nil || connection.URL == "" || connection.Challenge == "" {
		return Connection{}, ErrUnavailable
	}
	return connection, nil
}

// Status reads the draft and the active issuer.
func (service *Service) Status(ctx context.Context, session auth.Session) (Status, error) {
	snapshot, err := service.store.Read(ctx, session)
	if err != nil {
		return Status{}, err
	}
	return Status{
		Draft: viewOf(snapshot.Draft), Active: viewOf(snapshot.Active), Health: snapshot.Health,
		Unavailable:       snapshot.Active != nil && snapshot.Health.ConsecutiveFailures >= service.limits.FailuresBeforeUnavailable,
		ExpiryWarningDays: snapshot.ExpiryWarningDays, ExpiryWarningUntil: service.now().UTC().AddDate(0, 0, int(snapshot.ExpiryWarningDays)),
	}, nil
}

// RevocationPage is one page of the certificates to revoke at the operator's
// CA. Next is the cursor of the following page, empty on the last one.
type RevocationPage struct {
	Items []RevocationDue
	Next  string
}

// RevocationsDue lists every certificate an operator's CA issued that is not
// expired and that BrewMDM no longer accepts, or never did.
func (service *Service) RevocationsDue(ctx context.Context, session auth.Session, after string) (RevocationPage, error) {
	var cursor *RevocationCursor
	if after != "" {
		parsed, ok := parseRevocationCursor(after)
		if !ok {
			return RevocationPage{}, invalid("after")
		}
		cursor = &parsed
	}
	size := int(service.limits.RevocationsPage) // #nosec G115 -- the limits reader keeps it below MaxInt32.
	items, err := service.store.RevocationsDue(ctx, session, cursor, size+1)
	if err != nil {
		return RevocationPage{}, err
	}
	page := RevocationPage{Items: items}
	if len(items) > size {
		page.Items = items[:size]
		last := page.Items[size-1]
		page.Next = strconv.FormatInt(last.ExpiresAt.UnixMicro(), 10) + "." + hex.EncodeToString(last.SHA256[:])
	}
	return page, nil
}

// parseRevocationCursor reads a page's Next: the expiry in microseconds, which
// is what the database keeps, then the certificate digest.
func parseRevocationCursor(value string) (RevocationCursor, bool) {
	moment, digest, found := strings.Cut(value, ".")
	micros, err := strconv.ParseInt(moment, 10, 64)
	raw, digestErr := hex.DecodeString(digest)
	if !found || err != nil || digestErr != nil || micros <= 0 || len(moment) > 17 || len(raw) != sha256.Size {
		return RevocationCursor{}, false
	}
	return RevocationCursor{ExpiresAt: time.UnixMicro(micros).UTC(), SHA256: [32]byte(raw)}, true
}

// SaveDraft validates and stores a draft. A draft changes nothing about how
// identities are issued until it is activated. A blank challenge keeps the
// stored one: the draft's, or the active issuer's when there is no draft.
func (service *Service) SaveDraft(ctx context.Context, session auth.Session, input Input) (View, error) {
	if err := service.store.Authorize(ctx, session); err != nil {
		return View{}, err
	}
	if !validDisplayName(input.DisplayName, service.limits) {
		return View{}, invalid("displayName")
	}
	target, ok := parseConnectionURL(input.URL, service.limits, service.origins, service.allowLoopback)
	if !ok {
		return View{}, invalid("url")
	}
	if !validCAIdentifier(input.CAIdentifier, service.limits) {
		return View{}, invalid("caIdentifier")
	}
	chain, err := parseChain(input.CACertificatesPEM, service.limits, service.now())
	if err != nil {
		return View{}, err
	}
	challenge := input.Challenge
	if challenge == "" {
		snapshot, err := service.store.Read(ctx, session)
		if err != nil {
			return View{}, err
		}
		stored := snapshot.Draft
		if stored == nil {
			stored = snapshot.Active
		}
		if stored == nil {
			return View{}, invalid("challenge")
		}
		connection, err := service.open(ctx, *stored)
		if err != nil {
			return View{}, err
		}
		challenge = connection.Challenge
	}
	if !validChallenge(challenge, service.limits) {
		return View{}, invalid("challenge")
	}
	id := uuid.New()
	plaintext, err := json.Marshal(Connection{URL: target.String(), CAIdentifier: input.CAIdentifier, Challenge: challenge})
	if err != nil {
		return View{}, ErrUnavailable
	}
	defer clear(plaintext)
	sealed, err := service.custody.SealMDMEnrolmentIssuerConnection(ctx, id.String(), plaintext)
	if err != nil {
		return View{}, ErrUnavailable
	}
	draft := Issuer{
		ID: id, State: StateDraft, DisplayName: input.DisplayName, URLScheme: target.Scheme, URLHost: strings.ToLower(target.Host),
		Connection: sealed, TrustAnchor: chain.anchor.Raw, TrustNotAfter: chain.notAfter,
	}
	for _, intermediate := range chain.intermediates {
		draft.Intermediates = append(draft.Intermediates, intermediate.Raw)
	}
	saved, err := service.store.SaveDraft(ctx, session, draft)
	if err != nil {
		return View{}, err
	}
	return *viewOf(&saved), nil
}

// probe asks the issuer's CA for its capabilities and certificates and
// checks them against the uploaded anchor. It requests no certificate.
func (service *Service) probe(ctx context.Context, issuer Issuer) (string, error) {
	anchor, err := storedTrust(issuer)
	if err != nil {
		return "", ErrUnavailable
	}
	connection, err := service.open(ctx, issuer)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, service.timeout())
	defer cancel()
	_, err = service.upstream.discover(ctx, connection, anchor)
	var failure *Failure
	switch {
	case err == nil:
		return ResultOK, nil
	case errors.As(err, &failure):
		return failure.Code, nil
	default:
		return "", ErrUnavailable
	}
}

// Test runs the connection test against the draft, or against the active
// issuer when there is no draft, and answers a result code only.
func (service *Service) Test(ctx context.Context, session auth.Session) (string, error) {
	snapshot, err := service.store.Read(ctx, session)
	if err != nil {
		return "", err
	}
	target := snapshot.Draft
	if target == nil {
		target = snapshot.Active
	}
	if target == nil {
		return "", ErrNotFound
	}
	return service.probe(ctx, *target)
}

// Activate tests the draft and, only when the test passes, makes it the
// active issuer. From then on new SCEP identities come from its CA; identities
// already issued are untouched. A failed test changes nothing and answers its
// result code.
func (service *Service) Activate(ctx context.Context, session auth.Session) (string, View, error) {
	if err := service.store.Authorize(ctx, session); err != nil {
		return "", View{}, err
	}
	snapshot, err := service.store.Read(ctx, session)
	if err != nil {
		return "", View{}, err
	}
	if snapshot.Draft == nil {
		return "", View{}, ErrConflict
	}
	result, err := service.probe(ctx, *snapshot.Draft)
	if err != nil {
		return "", View{}, err
	}
	if result != ResultOK {
		return result, *viewOf(snapshot.Draft), nil
	}
	activated, _, err := service.store.Activate(ctx, session, snapshot.Draft.ID)
	if err != nil {
		return "", View{}, err
	}
	return ResultOK, *viewOf(&activated), nil
}

// DiscardDraft removes the named draft issuer without touching the active
// issuer. It returns ErrConflict when there is no draft or it was replaced.
func (service *Service) DiscardDraft(ctx context.Context, session auth.Session, draft uuid.UUID) (View, error) {
	if draft == uuid.Nil {
		return View{}, invalid("draftId")
	}
	discarded, err := service.store.DiscardDraft(ctx, session, draft)
	if err != nil {
		return View{}, err
	}
	return *viewOf(&discarded), nil
}

// Deactivate retires the active issuer. New identities return to the built-in
// CA; identities its CA already issued keep working until they are renewed.
func (service *Service) Deactivate(ctx context.Context, session auth.Session) (View, error) {
	retired, err := service.store.Retire(ctx, session)
	if err != nil {
		return View{}, err
	}
	return *viewOf(&retired), nil
}

// Chain answers the uploaded chain as PEM, anchor first: the active issuer's,
// or the draft's when none is active.
func (service *Service) Chain(ctx context.Context, session auth.Session) ([]byte, error) {
	snapshot, err := service.store.Read(ctx, session)
	if err != nil {
		return nil, err
	}
	target := snapshot.Active
	if target == nil {
		target = snapshot.Draft
	}
	if target == nil {
		return nil, ErrNotFound
	}
	out := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: target.TrustAnchor})
	for _, intermediate := range target.Intermediates {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: intermediate})...)
	}
	return out, nil
}
