package accountdriven

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/machineinfo"
	"github.com/m7kni/brewmdm-control-plane/internal/oidc"
	limits "github.com/m7kni/brewmdm-protocol/go/accountdriven"
)

// AuthenticationPattern is the closed route template used for telemetry.
const AuthenticationPattern = AuthenticationPath + "/{reference}"

// Provider uses the instance sign-in client without creating a console session.
type Provider interface {
	Ready(context.Context) bool
	Begin(context.Context, uuid.UUID, string) (oidc.AuthorizationRequest, error)
	Complete(context.Context, uuid.UUID, string, string, string, func(pgx.Tx, oidc.EnrolmentIdentity) error) error
	Cancel(context.Context, uuid.UUID, string, string) error
	Recheck(context.Context, pgx.Tx, uuid.UUID, uuid.UUID) error
}

// Config binds all four paths to the same origin, provider and authority.
type Config struct {
	Pool     *pgxpool.Pool
	Verifier *machineinfo.Verifier
	Provider Provider
	Issuer   enrol.AccountDrivenIssuer
	Manager  *brewcrypto.InstanceDEKManager
	Offer    OfferSource
	OfferTx  func(context.Context, *pgxpool.Pool, pgx.Tx) (Offer, error)
	Origin   string
}

// Handler publishes discovery, signed device enrolment and the browser exchange.
type Handler struct {
	Config
	discovery *DiscoveryHandler
	host      string
}

type requestProof struct {
	Family               Family
	Mode                 Mode
	Body, Signer, Anchor [sha256.Size]byte
}

// NewHandler validates dependencies without contacting the identity provider.
func NewHandler(config Config) (*Handler, error) {
	if config.Pool == nil || config.Verifier == nil || config.Provider == nil || config.Issuer.Signer == nil {
		return nil, errors.New("account-driven enrolment requires an issuer, verifier, provider and store")
	}
	discovery, err := NewDiscoveryHandler(config.Origin, config.Offer)
	if err != nil {
		return nil, err
	}
	origin, err := url.Parse(config.Origin)
	if err != nil {
		return nil, errInvalidOrigin
	}
	config.Origin = strings.TrimSuffix(config.Origin, "/")
	return &Handler{Config: config, discovery: discovery, host: origin.Host}, nil
}

// Prepare push credential material before opening the issuance transaction.
// The issuer rechecks the selected credential in that transaction.
func (h *Handler) preparedIssuer(ctx context.Context) (enrol.AccountDrivenIssuer, error) {
	issuer := h.Issuer
	if issuer.Organization != nil {
		issuer.Profile.Organization = issuer.Organization(ctx)
		issuer.Organization = nil
	}
	if issuer.RequiredAppID != nil {
		issuer.Profile.RequiredAppIDForMDM = issuer.RequiredAppID(ctx)
		issuer.RequiredAppID = nil
	}
	if issuer.Profile.PushCertificate == nil {
		push, err := enrol.PrepareAccountDrivenPush(ctx, h.Pool, h.Manager)
		if err != nil {
			return enrol.AccountDrivenIssuer{}, err
		}
		issuer.Push = push
	}
	return issuer, nil
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if !strings.EqualFold(r.Host, h.host) || r.URL.RawPath != "" {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	timeout := 30 * time.Second
	if r.URL.Path == EmployeeCallbackPath {
		timeout = 45 * time.Second
	}
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()
	r = r.WithContext(ctx)
	if !h.Provider.Ready(ctx) {
		if r.URL.Path == DiscoveryPath {
			w.WriteHeader(http.StatusNotFound)
		} else {
			stage := "challenge"
			switch {
			case r.URL.Path == EmployeeCallbackPath:
				stage = "callback"
			case IsAuthenticationPath(r.URL.Path):
				stage = "start"
			case len(r.Header.Values("Authorization")) != 0:
				stage = "issuance"
			}
			h.deny(w, r, stage, "unavailable", http.StatusServiceUnavailable)
		}
		return
	}
	switch {
	case r.URL.Path == DiscoveryPath:
		h.discovery.ServeHTTP(w, r)
	case r.Method == http.MethodPost && r.URL.Path == EnrollmentPath:
		h.enrol(w, r)
	case r.Method == http.MethodGet && IsAuthenticationPath(r.URL.Path):
		h.begin(w, r)
	case r.Method == http.MethodGet && r.URL.Path == EmployeeCallbackPath:
		h.callback(w, r)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func newSecret() (string, [sha256.Size]byte) {
	var raw [limits.AccountDrivenV1TokenBytes]byte
	_, _ = rand.Read(raw[:])
	defer clear(raw[:])
	return base64.RawURLEncoding.EncodeToString(raw[:]), sha256.Sum256(raw[:])
}

func secretDigest(value string) ([sha256.Size]byte, bool) {
	encoding := base64.RawURLEncoding.Strict()
	if len(value) != encoding.EncodedLen(int(limits.AccountDrivenV1TokenBytes)) {
		return [sha256.Size]byte{}, false
	}
	decoded, err := encoding.DecodeString(value)
	defer clear(decoded)
	return sha256.Sum256(decoded), err == nil && len(decoded) == int(limits.AccountDrivenV1TokenBytes)
}

// IsAuthenticationPath admits one canonical, unpadded reference and no suffix.
func IsAuthenticationPath(path string) bool {
	ref, found := strings.CutPrefix(path, AuthenticationPath+"/")
	_, valid := secretDigest(ref)
	return found && valid
}

func (h *Handler) deny(w http.ResponseWriter, r *http.Request, stage, reason string, status int) {
	// Rollbacks, including expired sign-in transactions, cannot swallow refusals.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
	defer cancel()
	if err := h.refuse(ctx, stage, reason); err != nil {
		status = http.StatusServiceUnavailable
	}
	w.WriteHeader(status)
}

func (h *Handler) failure(w http.ResponseWriter, r *http.Request, stage string, err error) {
	switch {
	case errors.Is(err, errRateLimited), errors.Is(err, oidc.ErrAdmissionExhausted):
		h.deny(w, r, stage, "rate-limited", http.StatusTooManyRequests)
	case errors.Is(err, errRefused):
		status := http.StatusForbidden
		if stage == "issuance" {
			status = http.StatusUnauthorized
		}
		var refusal ceremonyRefusal
		if errors.As(err, &refusal) {
			ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
			defer cancel()
			if err := h.refuseForActor(ctx, stage, refusal.reason, refusal.actor); err != nil {
				status = http.StatusServiceUnavailable
			}
			w.WriteHeader(status)
			return
		}
		h.deny(w, r, stage, "verification-failed", status)
	default:
		h.deny(w, r, stage, "unavailable", http.StatusServiceUnavailable)
	}
}

func (h *Handler) enrol(w http.ResponseWriter, r *http.Request) {
	auth := r.Header.Values("Authorization")
	stage := "challenge"
	if len(auth) > 0 {
		stage = "issuance"
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		h.deny(w, r, stage, "verification-failed", http.StatusBadRequest)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, int64(limits.AccountDrivenV1RequestBodyBytes)))
	defer clear(body)
	if err != nil {
		h.deny(w, r, stage, "verification-failed", http.StatusBadRequest)
		return
	}
	ctx := r.Context()
	claims, err := h.Verifier.VerifyAccountDriven(ctx, body)
	if err != nil {
		switch {
		case errors.Is(err, machineinfo.ErrAccountDrivenFamily):
			h.deny(w, r, stage, "mode-off", http.StatusForbidden)
		case errors.Is(err, machineinfo.ErrUnavailable):
			h.failure(w, r, stage, err)
		default:
			h.deny(w, r, stage, "verification-failed", http.StatusBadRequest)
		}
		return
	}
	offer, err := h.Offer(ctx)
	if err != nil || !offer.valid() {
		h.deny(w, r, stage, "unavailable", http.StatusServiceUnavailable)
		return
	}
	mode, ok := offer.Select(claims.Family, true)
	if !ok {
		h.deny(w, r, stage, "mode-off", http.StatusForbidden)
		return
	}
	proof := requestProof{Family: Family(claims.Family), Mode: mode, Body: sha256.Sum256(body), Signer: claims.SignerSHA256, Anchor: claims.AnchorSHA256}
	if len(auth) == 0 {
		reference, digest := newSecret()
		if err := h.challenge(ctx, proof, digest); err != nil {
			h.failure(w, r, stage, err)
			return
		}
		w.Header().Set("WWW-Authenticate", `Bearer method="apple-as-web", url="`+h.Origin+AuthenticationPath+"/"+reference+`"`)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	scheme, bearer, _ := strings.Cut(auth[0], " ")
	digest, ok := secretDigest(bearer)
	if len(auth) != 1 || !strings.EqualFold(scheme, "Bearer") || !ok {
		h.deny(w, r, stage, "verification-failed", http.StatusUnauthorized)
		return
	}
	profile, err := h.redeem(ctx, proof, digest)
	defer clear(profile)
	if err != nil {
		h.failure(w, r, stage, err)
		return
	}
	w.Header().Set("Content-Type", "application/x-apple-aspen-config")
	_, _ = w.Write(profile)
}
