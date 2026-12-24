package enrol

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"reflect"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/clientaddr"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adebridge"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/aderefusal"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/machineinfo"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

type ADEHTTPConfig struct {
	Pool        *pgxpool.Pool
	Core        *adebridge.BridgeCore
	Preparation *ade.CredentialPreparation
	Verifier    *machineinfo.Verifier
	Manager     *brewcrypto.InstanceDEKManager
	Topic       string
	Profile     Config
	Signer      ProfileSigner
	// Minimum is the macOS floor gate, composed on the SAME pool, preparation
	// and verifier.
	Minimum *ADEMinimumOS
	// PlatformSSO is the optional Setup Assistant Platform SSO requirement,
	// composed on the SAME pool, preparation and verifier, with its AuthURL on
	// the enrolment profile's server host. Nil leaves it off.
	PlatformSSO *ADEPlatformSSO
	// PlatformSSOSource reads the operator policy for a production request.
	// An empty policy admits ordinary enrolment, not stale continuations.
	PlatformSSOSource func(context.Context) (*ADEPlatformSSO, error)
	// Organization optionally answers the organisation name each issued profile
	// shows, read per request while no transaction is held. Nil, or an empty
	// answer, leaves it out.
	Organization func(context.Context) string
}

type adeHTTPHandler struct {
	config  ADEHTTPConfig
	maximum int
	// webStarts counts web sign-in starts per serial number, per process.
	webStarts *clientaddr.Limiter
}

// NewADEHTTPHandler is static composition only: no token or public-leaf load.
// The outer runtime installs the original operation deadline before reading.
// No provider profile is configured: each request admits only the locally
// defined profile its device's synced readback names (see assignedADEProfile).
func NewADEHTTPHandler(c ADEHTTPConfig) (http.Handler, error) {
	if c.Pool == nil || c.Manager == nil || c.Preparation == nil || !c.Preparation.MatchesConfiguration(c.Pool, c.Preparation.InstanceID()) || !c.Core.MatchesPool(c.Pool) || !c.Core.MatchesPreparation(c.Preparation) || !c.Core.MatchesVerifier(c.Verifier) {
		return nil, ErrIdentityRefused
	}
	if !c.Minimum.matches(c.Pool, c.Preparation, c.Verifier) {
		return nil, ErrIdentityRefused
	}
	maximum, err := c.Verifier.MaximumBodyBytes()
	if err != nil {
		return nil, err
	}
	if c.Profile.Variant.Mode != ModeADE || !c.Profile.Variant.valid() || c.Profile.Identifier == "" || c.Profile.AssignedManagedAppleID != "" || c.Profile.RequiredAppIDForMDM != 0 || len(c.Profile.SigningChain) == 0 {
		return nil, ErrIdentityRefused
	}
	copyURL := func(u *url.URL, path string) *url.URL {
		if u == nil || u.Scheme != "https" || u.Host == "" || u.Opaque != "" || u.User != nil || u.Path != path || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
			return nil
		}
		v := *u
		return &v
	}
	c.Profile.CheckInURL = copyURL(c.Profile.CheckInURL, checkInPath)
	c.Profile.ServerURL = copyURL(c.Profile.ServerURL, connectPath)
	c.Profile.SCEPURL = copyURL(c.Profile.SCEPURL, scepPath)
	if c.Profile.CheckInURL == nil || c.Profile.ServerURL == nil || c.Profile.SCEPURL == nil || c.Profile.CheckInURL.Host != c.Profile.ServerURL.Host || c.Profile.ServerURL.Host != c.Profile.SCEPURL.Host {
		return nil, ErrIdentityRefused
	}
	if c.PlatformSSO != nil && (!c.PlatformSSO.matches(c.Pool, c.Preparation, c.Verifier) || c.PlatformSSO.authHost() != c.Profile.ServerURL.Host) {
		return nil, ErrIdentityRefused
	}
	chain := c.Profile.SigningChain
	c.Profile.SigningChain = nil
	for _, certificate := range chain {
		cloned, e := identityCertificate(certificate)
		if e != nil {
			return nil, ErrIdentityRefused
		}
		c.Profile.SigningChain = append(c.Profile.SigningChain, cloned)
	}
	value := reflect.ValueOf(c.Signer)
	if !value.IsValid() {
		return nil, ErrIdentityRefused
	}
	switch value.Kind() {
	case reflect.Pointer, reflect.Interface, reflect.Func, reflect.Map, reflect.Slice, reflect.Chan:
		if value.IsNil() {
			return nil, ErrIdentityRefused
		}
	}
	// Never retain a caller-supplied leaf or output ID snapshot.
	c.Profile.PushCertificate = nil
	c.Profile.Issuance = ProfileIssuance{}
	c.Profile.ProfileUUID = ""
	c.Profile.MDMUUID = ""
	c.Profile.SCEPUUID = ""
	return &adeHTTPHandler{config: c, maximum: maximum, webStarts: clientaddr.NewLimiter(adeWebStartsPerSerial, adeWebStartWindowSeconds, adeWebStartSerials)}, nil
}

func (h *adeHTTPHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	// Every refusal records one closed step and cause on a step span, the
	// brewmdm.refusals counter and one warn log, then answers with the same
	// bare status as before. Never the serial, UDID, MachineInfo or any
	// credential.
	var refusal obs.Cause
	refuse := func(step obs.Step, cause obs.Cause, status int) {
		refusal = cause
		recordADEEnrolRefusal(r.Context(), obs.Refusal{Step: step, Cause: cause}, status)
		w.WriteHeader(status)
	}
	fail := func(step obs.Step, err error, status int) {
		reason := adeEnrolRefusal(step, err)
		refusal = reason.Cause
		recordADEEnrolRefusalOf(r.Context(), reason, status, err)
		w.WriteHeader(status)
	}
	if r.Method != http.MethodPost || r.URL.Path != "/mdm/v1/ade/enroll" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.Fragment != "" {
		refuse(obs.StepADEEnrolRequest, obs.CauseADEEnrolRequestInvalid, http.StatusBadRequest)
		return
	}
	if !boundedIdentityContext(r.Context()) {
		refuse(obs.StepADEEnrolRequest, obs.CauseADEEnrolContextUnbounded, http.StatusServiceUnavailable)
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, int64(h.maximum)+1))
	defer clear(raw)
	if r.Context().Err() != nil {
		refuse(obs.StepADEEnrolRequest, obs.CauseADEEnrolRequestCancelled, http.StatusServiceUnavailable)
		return
	}
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &tooLarge):
		refuse(obs.StepADEEnrolRequest, obs.CauseADEEnrolBodyTooLarge, http.StatusBadRequest)
		return
	case err != nil:
		refuse(obs.StepADEEnrolRequest, obs.CauseADEEnrolBodyReadFailed, http.StatusBadRequest)
		return
	case len(raw) == 0:
		refuse(obs.StepADEEnrolRequest, obs.CauseADEEnrolBodyEmpty, http.StatusBadRequest)
		return
	case len(raw) > h.maximum:
		refuse(obs.StepADEEnrolRequest, obs.CauseADEEnrolBodyTooLarge, http.StatusBadRequest)
		return
	}
	claims, err := h.config.Verifier.Verify(r.Context(), raw)
	if err != nil {
		if errors.Is(err, machineinfo.ErrUnavailable) || r.Context().Err() != nil {
			fail(obs.StepADEEnrolMachineInfo, err, http.StatusServiceUnavailable)
		} else {
			fail(obs.StepADEEnrolMachineInfo, err, http.StatusBadRequest)
		}
		return
	}
	// The macOS floor runs before any push-input load, reservation or issue.
	observation, err := h.config.Minimum.observe(r.Context(), claims)
	if err != nil {
		if errors.Is(err, machineinfo.ErrUnavailable) || r.Context().Err() != nil {
			fail(obs.StepADEEnrolMinimumOS, err, http.StatusServiceUnavailable)
		} else {
			fail(obs.StepADEEnrolMinimumOS, err, http.StatusBadRequest)
		}
		return
	}
	defer func() { aderefusal.RecordEnrol(r.Context(), h.config.Pool, h.config.Verifier, claims, refusal) }()
	admitted, refusal := h.config.Minimum.admit(w, r, observation)
	if !admitted {
		return
	}
	// The Platform SSO requirement runs after the floor (Apple: a software
	// update is required first), still before any push input or issue.
	gate := h.config.PlatformSSO
	if h.config.PlatformSSOSource != nil {
		gate, err = h.config.PlatformSSOSource(r.Context())
		if err != nil || (gate != nil && (!gate.matches(h.config.Pool, h.config.Preparation, h.config.Verifier) || gate.authHost() != h.config.Profile.ServerURL.Host)) {
			refuse(obs.StepADEEnrolPlatformSSO, obs.CauseADEEnrolPlatformSSOUnavailable, http.StatusServiceUnavailable)
			return
		}
	}
	admission, admitted, refusal := gate.admit(w, r, claims)
	if !admitted {
		return
	}
	h.issue(w, r, claims, admission, uuid.Nil, refuse, fail)
}
func (h *adeHTTPHandler) issue(w http.ResponseWriter, r *http.Request, claims machineinfo.VerifiedClaims, admission platformSSOAdmission, attempt uuid.UUID, refuse func(obs.Step, obs.Cause, int), fail func(obs.Step, error, int)) {
	push, err := prepareCurrentADEPushInputs(r.Context(), h.config.Pool, h.config.Manager, h.config.Topic)
	if err != nil {
		fail(obs.StepADEEnrolPushPrepare, err, http.StatusServiceUnavailable)
		return
	}
	c := h.config.Profile
	c.PushCertificate = push.PublicCertificate()
	ids := make([]string, 3)
	for n := range ids {
		id, e := uuid.NewRandom()
		if e != nil {
			refuse(obs.StepADEEnrolIssuerNew, obs.CauseADEEnrolIdentifierGeneration, http.StatusServiceUnavailable)
			return
		}
		ids[n] = id.String()
	}
	c.Organization = ""
	if h.config.Organization != nil {
		c.Organization = h.config.Organization(r.Context())
	}
	c.ProfileUUID = ids[0]
	c.MDMUUID = ids[1]
	c.SCEPUUID = ids[2]
	issuer, err := NewADEIssuer(h.config.Pool, h.config.Core, h.config.Preparation, h.config.Verifier, c, h.config.Signer, push)
	if err != nil {
		fail(obs.StepADEEnrolIssuerNew, err, http.StatusServiceUnavailable)
		return
	}
	issuer.platformSSO = admission
	issuer.signInAttempt = attempt
	// Issue rechecks the authenticated attempt and rolls back its
	// reservation before returning. Never replay the callback.
	var profile Profile
	var platform Platform
	err = runADETransaction(r.Context(), attempt, func() error {
		var issueErr error
		profile, platform, issueErr = issuer.Issue(r.Context(), claims)
		return issueErr
	})
	defer clear(profile.Payload)
	defer clear(profile.Signed)
	switch {
	case errors.Is(err, errSignInRequired) && attempt == uuid.Nil:
		// Requiring sign-in is not a failed sign-in attempt. Record the
		// response without overwriting the device's last enrolment refusal.
		recordADEEnrolRefusalOf(r.Context(), adeEnrolRefusal(obs.StepADEEnrolProfileSelect, err), http.StatusForbidden, err)
		w.WriteHeader(http.StatusForbidden)
		return
	case err != nil:
		fail(obs.StepADEEnrolCommit, err, http.StatusServiceUnavailable)
		return
	case len(profile.Signed) == 0:
		refuse(obs.StepADEEnrolProfileSign, obs.CauseADEEnrolProfileGeneration, http.StatusServiceUnavailable)
		return
	case r.Context().Err() != nil:
		refuse(obs.StepADEEnrolCommit, obs.CauseADEEnrolRequestCancelled, http.StatusServiceUnavailable)
		return
	}
	admitADEEnrolment(w, r, profile, platform)
}

// admitADEEnrolment answers an admitted ADE enrolment with its signed profile
// and logs one info line naming the closed platform it was issued for. The log
// carries no serial, identity or profile byte.
func admitADEEnrolment(w http.ResponseWriter, r *http.Request, profile Profile, platform Platform) {
	obs.RecordADEEnrolAdmitted(r.Context(), closedADEEnrolPlatform(platform))
	w.Header().Set("Content-Type", "application/x-apple-aspen-config")
	_, _ = w.Write(profile.Signed)
}

// closedADEEnrolPlatform maps an enrolment platform to the closed telemetry
// value. One iOS value covers iPhone and iPad. Anything else maps to the empty
// value, which records nothing.
func closedADEEnrolPlatform(platform Platform) obs.ADEEnrolPlatform {
	switch platform {
	case PlatformMacOS:
		return obs.ADEEnrolPlatformMacOS
	case PlatformIOS:
		return obs.ADEEnrolPlatformIOS
	}
	return ""
}
