package enrol

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/machineinfo"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pssopolicy"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

// PlatformSSORequiredCode is Apple's ErrorCodePlatformSSORequired code for the
// ADE MachineInfo response (macOS 26+, mdm/errors/psso.required.yaml).
const PlatformSSORequiredCode = "com.apple.psso.required"

// PlatformSSOAuthenticatePath is the device-facing path prefix of every
// AuthURL this server issues. The rest of the path is the challenge's
// single-use start reference.
const PlatformSSOAuthenticatePath = "/mdm/v1/ade/psso/authenticate/"

// PlatformSSOStartPattern is the route template; unlike the actual URL it
// contains no secret and may be used in telemetry.
const PlatformSSOStartPattern = string(obs.RouteADEPlatformSSOStart)

// IsPlatformSSOStartPath reports whether the decoded path names one canonical
// start reference on the device origin.
func IsPlatformSSOStartPath(path string) bool {
	reference, ok := strings.CutPrefix(path, PlatformSSOAuthenticatePath)
	if !ok {
		return false
	}
	secret, ok := platformSSOSecret(reference)
	clear(secret)
	return ok
}

// platformSSOCallback is the authentication session callback Apple defines:
// scheme apple-remotemanagement-user-login, network location
// authentication-results, and an access-token query item.
const platformSSOCallback = "apple-remotemanagement-user-login://authentication-results"

// platformSSOBindingCookie carries the browser binding the start handler sets
// when it admits a start reference. CompletePlatformSSO requires it, so an
// attempt completes only in the browser session that opened the AuthURL. The
// __Host- prefix makes it host-only, Secure and Path=/: the authenticator's own
// callback route must be on the AuthURL host.
const platformSSOBindingCookie = "__Host-brewmdm-psso-binding"

const platformSSOPolicyVersion = "brewmdm.ade.platform-sso.policy.v1"

var (
	platformSSOLimits = pssopolicy.LimitsV1()
	// The lifetime covers the whole exchange, including the downloads, browser
	// authentication and second MachineInfo request.
	platformSSOChallengeLifetime = time.Duration(platformSSOLimits.ChallengeSeconds) * time.Second
	platformSSOSecretLength      = base64.RawURLEncoding.EncodedLen(platformSSOLimits.SecretBytes)
)

// errPlatformSSOUnavailable: a dependency the requirement reads could not
// answer. It is never read as "not required" or as an admission.
var errPlatformSSOUnavailable = errors.New("ADE Platform SSO: dependency unavailable")

// PlatformSSOPolicy is the operator's Setup Assistant Platform SSO
// requirement. It is provider-agnostic: it names the locally defined macOS ADE
// profiles whose devices must register, and the references Apple's
// psso.required response carries. BrewMDM serves none of the referenced
// artefacts; the device verifies the package signature and, when PinningCerts
// is set, pins the manifest connection.
type PlatformSSOPolicy struct {
	// Profiles are provider profile UUIDs on this instance's ADE server. A Mac
	// whose current synced assignment names one of them is required to
	// register; any other device enrols as before.
	Profiles []string
	// ProfileURL is the https URL of a profile carrying the
	// ExtensibleSingleSignOn payload (with EnableRegistrationDuringSetup).
	ProfileURL string
	// Provider selects the tenant trusted by the browser exchange. A change
	// invalidates the old challenge even if the artifact URLs stay the same.
	Provider string
	// ManifestURL is the https URL of the manifest of the signed package that
	// installs the app containing the SSO extension into /Applications.
	ManifestURL string
	// PinningCerts are optional DER certificates the device pins when it
	// fetches ManifestURL.
	PinningCerts [][]byte
	// PinningRevocationCheckRequired requires a positive revocation response
	// for a pinned connection. It is only meaningful with PinningCerts.
	PinningRevocationCheckRequired bool
}

// PlatformSSOAuthenticator is the identity provider seam. The AuthURL a
// device opens in its ASWebAuthenticationSession is this server's own
// single-use start reference; once that start is admitted, the authenticator
// authenticates the person by whatever means its provider needs (redirects,
// its own callback route) and then calls CompletePlatformSSO with the same
// attempt, which mints the continuation and answers Apple's callback. The
// authenticator owns every response until then, and never sees the start
// reference, the continuation or any device identifier.
//
// The attempt id is not a credential. The start response sets a host-only
// browser binding cookie, and CompletePlatformSSO refuses a request that does
// not carry it, so an attempt id that leaks (in a provider state parameter or
// a log) cannot be completed from another browser. The authenticator's
// callback must therefore come back to the AuthURL host as a top-level GET
// (the cookie is SameSite=Lax).
type PlatformSSOAuthenticator interface {
	StartPlatformSSO(ctx context.Context, w http.ResponseWriter, attempt uuid.UUID)
}

// ADEPlatformSSO is the Setup Assistant Platform SSO requirement at the ADE
// MachineInfo POST. The handler calls it once, after the macOS floor admits
// and before push inputs, reservation or profile issue. It is off unless it is
// composed: a nil gate admits ordinary enrolment and refuses Authorization
// because there is no policy under which to accept a continuation.
//
// For a Mac whose current synced assignment names a required profile:
//   - a request with an Authorization header must carry one Bearer
//     continuation minted for this serial, UDID, profile and policy, not yet
//     redeemed and not expired. It is checked here and spent by the issuer in
//     the transaction that commits the issuance, so a failure before that
//     commit leaves it for the device's retry. Any other Authorization is a
//     401. An Authorization header decides the request whatever the
//     MachineInfo says about the capability: a refused continuation is a 401,
//     never a fresh challenge.
//   - otherwise a MachineInfo that advertises MDM_CAN_REQUEST_PSSO_CONFIG gets
//     a fresh challenge and Apple's 403 com.apple.psso.required response;
//   - a MachineInfo that does not advertise it enrols without Setup Assistant
//     registration (docs/design/ade-platform-sso-enrolment.md, D2), unless a
//     challenge is live for that serial: a request that dropped the capability
//     mid-exchange is refused with 401, never admitted.
type ADEPlatformSSO struct {
	owner         *ADEPlatformSSO
	pool          *pgxpool.Pool
	preparation   *ade.CredentialPreparation
	verifier      *machineinfo.Verifier
	authenticator PlatformSSOAuthenticator
	unavailable   bool
	authBase      string
	profiles      map[string]struct{}
	policy        PlatformSSOPolicy
	digest        [sha256.Size]byte
	random        io.Reader
}

// NewADEPlatformSSO is static composition only. authHost is the device-facing
// host every AuthURL names; the ADE handler requires it to be the enrolment
// profile's server host.
func NewADEPlatformSSO(pool *pgxpool.Pool, preparation *ade.CredentialPreparation, verifier *machineinfo.Verifier, policy PlatformSSOPolicy, authHost string, authenticator PlatformSSOAuthenticator) (*ADEPlatformSSO, error) {
	return newADEPlatformSSO(pool, preparation, verifier, policy, authHost, authenticator, false)
}

// NewUnavailableADEPlatformSSO retains the selected profiles when their
// operator configuration is incomplete, without challenging those Macs or
// changing ordinary enrolment for other devices.
func NewUnavailableADEPlatformSSO(pool *pgxpool.Pool, preparation *ade.CredentialPreparation, verifier *machineinfo.Verifier, profiles []string, authHost string, authenticator PlatformSSOAuthenticator) (*ADEPlatformSSO, error) {
	return newADEPlatformSSO(pool, preparation, verifier, PlatformSSOPolicy{Profiles: profiles}, authHost, authenticator, true)
}

func newADEPlatformSSO(pool *pgxpool.Pool, preparation *ade.CredentialPreparation, verifier *machineinfo.Verifier, policy PlatformSSOPolicy, authHost string, authenticator PlatformSSOAuthenticator, unavailable bool) (*ADEPlatformSSO, error) {
	if pool == nil || verifier == nil || preparation == nil || !preparation.MatchesConfiguration(pool, preparation.InstanceID()) || nilInterface(authenticator) {
		return nil, ErrIdentityRefused
	}
	base := url.URL{Scheme: "https", Host: authHost, Path: PlatformSSOAuthenticatePath}
	if authHost == "" || strings.ContainsAny(authHost, "/?#@ ") {
		return nil, ErrIdentityRefused
	}
	if parsed, err := url.Parse(base.String()); err != nil || parsed.Host != authHost || parsed.Hostname() == "" {
		return nil, ErrIdentityRefused
	}
	copied, profiles, err := validPlatformSSOPolicy(policy, unavailable)
	if err != nil {
		return nil, err
	}
	g := &ADEPlatformSSO{pool: pool, preparation: preparation, verifier: verifier, authenticator: authenticator, unavailable: unavailable, authBase: base.String(), profiles: profiles, policy: copied, random: rand.Reader}
	g.digest = platformSSOPolicyDigest(copied, authHost)
	g.owner = g
	return g, nil
}

// nilInterface reports a nil interface or an interface holding a nil
// pointer, func, map, slice or channel.
func nilInterface(value any) bool {
	v := reflect.ValueOf(value)
	if !v.IsValid() {
		return true
	}
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface, reflect.Func, reflect.Map, reflect.Slice, reflect.Chan:
		return v.IsNil()
	}
	return false
}

// validPlatformSSOPolicy refuses anything Apple's schema would not accept or
// that this server cannot bind, and returns a deep copy.
func validPlatformSSOPolicy(policy PlatformSSOPolicy, unavailable bool) (PlatformSSOPolicy, map[string]struct{}, error) {
	refused := func() (PlatformSSOPolicy, map[string]struct{}, error) {
		return PlatformSSOPolicy{}, nil, ErrIdentityRefused
	}
	if len(policy.Profiles) == 0 || len(policy.Profiles) > platformSSOLimits.Profiles {
		return refused()
	}
	profiles := make(map[string]struct{}, len(policy.Profiles))
	for _, profile := range policy.Profiles {
		if !pssopolicy.ValidIdentifier(profile) {
			return refused()
		}
		if _, duplicate := profiles[profile]; duplicate {
			return refused()
		}
		profiles[profile] = struct{}{}
	}
	if !unavailable && (!pssopolicy.ValidArtifactURL(policy.ProfileURL) || !pssopolicy.ValidArtifactURL(policy.ManifestURL)) {
		return refused()
	}
	if len(policy.PinningCerts) > platformSSOLimits.PinCertificates || (policy.PinningRevocationCheckRequired && len(policy.PinningCerts) == 0) {
		return refused()
	}
	copied := PlatformSSOPolicy{Profiles: slices.Clone(policy.Profiles), ProfileURL: policy.ProfileURL, Provider: policy.Provider, ManifestURL: policy.ManifestURL, PinningRevocationCheckRequired: policy.PinningRevocationCheckRequired}
	slices.Sort(copied.Profiles)
	for _, der := range policy.PinningCerts {
		if _, err := x509.ParseCertificate(der); err != nil {
			return refused()
		}
		copied.PinningCerts = append(copied.PinningCerts, slices.Clone(der))
	}
	return copied, profiles, nil
}

// platformSSOPolicyDigest binds a challenge to every reference and selector
// the device was sent, and to the AuthURL host. A policy change refuses every
// outstanding start and continuation.
func platformSSOPolicyDigest(policy PlatformSSOPolicy, authHost string) [sha256.Size]byte {
	h := sha256.New()
	field := func(b []byte) {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(b)))
		h.Write(n[:])
		h.Write(b)
	}
	field([]byte(platformSSOPolicyVersion))
	field([]byte(authHost))
	field([]byte(policy.Provider))
	field([]byte(strconv.Itoa(len(policy.Profiles))))
	for _, profile := range policy.Profiles {
		field([]byte(profile))
	}
	field([]byte(policy.ProfileURL))
	field([]byte(policy.ManifestURL))
	field([]byte(strconv.Itoa(len(policy.PinningCerts))))
	for _, der := range policy.PinningCerts {
		field(der)
	}
	field([]byte(strconv.FormatBool(policy.PinningRevocationCheckRequired)))
	var digest [sha256.Size]byte
	copy(digest[:], h.Sum(nil))
	return digest
}

func (g *ADEPlatformSSO) matches(pool *pgxpool.Pool, preparation *ade.CredentialPreparation, verifier *machineinfo.Verifier) bool {
	return g != nil && g.owner == g && g.pool == pool && g.preparation == preparation && g.verifier == verifier && g.authenticator != nil && g.random != nil
}

// authHost is the host every AuthURL this gate issues names.
func (g *ADEPlatformSSO) authHost() string {
	u, err := url.Parse(g.authBase)
	if err != nil {
		return ""
	}
	return u.Host
}

type platformSSOVerdict int

const (
	platformSSOAdmit platformSSOVerdict = iota
	platformSSOChallenge
	platformSSORefuse
)

type platformSSOOutcome struct {
	verdict   platformSSOVerdict
	cause     obs.Cause
	authURL   string
	admission platformSSOAdmission
}

// platformSSOAdmission is what an admitted Mac's requirement was decided for:
// the ADE server and the provider profile its synced assignment named (empty
// when it named none). The issuer compares it with the profile it reserves
// under the bridge's assignment fence and refuses on any difference, so an
// assignment that moves between the two reads never issues under a profile
// the requirement did not evaluate, and a continuation redeemed for one
// profile never authorises another.
type platformSSOAdmission struct {
	evaluated       bool
	server, profile string
	// continuation is set when a Bearer continuation admitted the request.
	continuation *platformSSOContinuation
}

// matches reports whether an issuance under server and profile is the one the
// requirement admitted. An admission that evaluated nothing (requirement off,
// or not a Mac) constrains nothing.
func (a platformSSOAdmission) matches(server, profile string) bool {
	return !a.evaluated || (a.server == server && a.profile == profile)
}

// platformSSOContinuation is the Bearer continuation that admitted a request,
// as its digest, with the device and policy it must have been minted for. The
// admission carries it to the issuer unspent.
type platformSSOContinuation struct {
	digest, policy [sha256.Size]byte
	serial, udid   string
}

// platformSSOExecutor is a pool or a transaction.
type platformSSOExecutor interface {
	Exec(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error)
}

// redeem spends the continuation that admitted this request, if one did,
// inside the issuer's transaction: it is spent only when the issuance
// commits, and of two requests racing one continuation the second waits for
// the first to commit and then finds it spent. An admission without one
// redeems nothing.
func (a platformSSOAdmission) redeem(ctx context.Context, tx pgx.Tx) error {
	if a.continuation == nil {
		return nil
	}
	redeemed, err := redeemPlatformSSOContinuation(ctx, tx, a.server, a.profile, *a.continuation)
	if err != nil {
		return adeFail(obs.StepADEEnrolPlatformSSO, obs.CauseADEEnrolPlatformSSOUnavailable, err)
	}
	if !redeemed {
		return identityRefused(obs.StepADEEnrolPlatformSSO, obs.CauseADEEnrolPlatformSSOContinuationRefused)
	}
	return nil
}

// decide reads the signed MachineInfo the SAME verifier rechecks, the device's
// current synced assignment and, only for a required device, the challenge
// row. It writes nothing for an admitted device the policy does not select.
func (g *ADEPlatformSSO) decide(ctx context.Context, claims machineinfo.VerifiedClaims, authorization []string) (platformSSOOutcome, error) {
	if err := g.verifier.Recheck(ctx, claims); err != nil {
		return platformSSOOutcome{}, err
	}
	capability := claims.SetupObservations().CanRequestPSSOConfig
	return g.decideFor(ctx, platformSSORequest{product: claims.Metadata().Product, serial: claims.Serial(), udid: claims.UDID(), capable: capability.Present && capability.Value, authorization: authorization})
}

// platformSSORequest is what decide reads from one rechecked MachineInfo
// request.
type platformSSORequest struct {
	product, serial, udid string
	capable               bool
	authorization         []string
}

// decideFor is the requirement for one request. Apple's psso.required
// response is macOS only: an iPhone or iPad, or a product no platform
// classifies, is never challenged, whatever profile its assignment names, and
// the issuer's own platform admission decides it.
func (g *ADEPlatformSSO) decideFor(ctx context.Context, req platformSSORequest) (platformSSOOutcome, error) {
	serial, udid, authorization := req.serial, req.udid, req.authorization
	refused := platformSSOOutcome{verdict: platformSSORefuse, cause: obs.CauseADEEnrolPlatformSSOContinuationRefused}
	if device, known := adeDevicePlatform(req.product); !known || device != PlatformMacOS {
		if len(authorization) != 0 {
			return refused, nil
		}
		return platformSSOOutcome{verdict: platformSSOAdmit}, nil
	}
	server, profile, assigned, err := g.assignment(ctx, serial)
	if err != nil {
		return platformSSOOutcome{}, err
	}
	// Every admission of a Mac names what it decided for: the issuer refuses
	// to issue under any other server or profile (none, when unassigned).
	admitted := platformSSOOutcome{verdict: platformSSOAdmit, admission: platformSSOAdmission{evaluated: true, server: server, profile: profile}}
	if _, required := g.profiles[profile]; !assigned || !required {
		// A stale bearer must never degrade to an ordinary enrolment after
		// a device moves out of the required assignment.
		if len(authorization) != 0 {
			return refused, nil
		}
		return admitted, nil
	}
	if g.unavailable && (req.capable || len(authorization) != 0) {
		return platformSSOOutcome{}, errPlatformSSOUnavailable
	}
	if !pssopolicy.ValidIdentifier(udid) {
		return platformSSOOutcome{verdict: platformSSORefuse, cause: obs.CauseADEEnrolPlatformSSOContinuationRefused}, nil
	}
	if len(authorization) != 0 {
		token, ok := platformSSOBearer(authorization)
		if !ok {
			return platformSSOOutcome{verdict: platformSSORefuse, cause: obs.CauseADEEnrolPlatformSSOContinuationInvalid}, nil
		}
		continuation := platformSSOContinuation{digest: sha256.Sum256(token), policy: g.digest, serial: serial, udid: udid}
		clear(token)
		live, err := g.continuationLive(ctx, server, profile, continuation)
		if err != nil {
			return platformSSOOutcome{}, err
		}
		if !live {
			return platformSSOOutcome{verdict: platformSSORefuse, cause: obs.CauseADEEnrolPlatformSSOContinuationRefused}, nil
		}
		// Checked, not spent: the issuer redeems it when the issuance commits.
		admitted.admission.continuation = &continuation
		return admitted, nil
	}
	if req.capable {
		if provider, ok := g.authenticator.(interface{ Ready(context.Context) bool }); ok && !provider.Ready(ctx) {
			return platformSSOOutcome{}, errPlatformSSOUnavailable
		}
		start, err := g.issue(ctx, server, serial, udid, profile)
		if err != nil {
			return platformSSOOutcome{}, err
		}
		return platformSSOOutcome{verdict: platformSSOChallenge, cause: obs.CauseADEEnrolPlatformSSORequired, authURL: g.authBase + start}, nil
	}
	live, err := g.outstanding(ctx, server, serial)
	if err != nil {
		return platformSSOOutcome{}, err
	}
	if live {
		return platformSSOOutcome{verdict: platformSSORefuse, cause: obs.CauseADEEnrolPlatformSSOChallengeOutstanding}, nil
	}
	obs.Logger(ctx).InfoContext(ctx, "ADE enrolment continued without Setup Assistant Platform SSO", "brewmdm.psso.reason", "capability-not-advertised")
	return admitted, nil
}

// assignment is the candidate check the issuer's profile admission makes, as
// in the macOS floor: only an identity refusal is "not assigned" (the request
// continues to the issuer, which refuses it); any other failure is an error.
func (g *ADEPlatformSSO) assignment(ctx context.Context, serial string) (server, profile string, assigned bool, err error) {
	if serial == "" {
		return "", "", false, nil
	}
	prepared, err := g.preparation.Prepare(ctx)
	if err != nil {
		return "", "", false, errPlatformSSOUnavailable
	}
	defer prepared.Close()
	server = prepared.Facts().ServerID
	profile, err = assignedADEProfile(ctx, g.pool, server, serial, PlatformMacOS)
	switch {
	case err == nil:
		return server, profile, true, nil
	case errors.Is(err, ErrIdentityRefused):
		return server, "", false, nil
	}
	return "", "", false, errPlatformSSOUnavailable
}

// platformSSOBearer admits exactly one "Bearer <continuation>" header whose
// token has the exact shape this server mints. The scheme is
// case-insensitive (RFC 6750); nothing else is.
func platformSSOBearer(values []string) ([]byte, bool) {
	if len(values) != 1 {
		return nil, false
	}
	scheme, token, found := strings.Cut(values[0], " ")
	if !found || !strings.EqualFold(scheme, "Bearer") {
		return nil, false
	}
	return platformSSOSecret(token)
}

// platformSSOSecret decodes one start reference or continuation.
func platformSSOSecret(token string) ([]byte, bool) {
	if len(token) != platformSSOSecretLength {
		return nil, false
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(token)
	if err != nil || len(decoded) != platformSSOLimits.SecretBytes {
		return nil, false
	}
	return decoded, true
}

func (g *ADEPlatformSSO) secret() (string, [sha256.Size]byte, error) {
	b := make([]byte, platformSSOLimits.SecretBytes)
	defer clear(b)
	if _, err := io.ReadFull(g.random, b); err != nil {
		return "", [sha256.Size]byte{}, errPlatformSSOUnavailable
	}
	return base64.RawURLEncoding.EncodeToString(b), sha256.Sum256(b), nil
}

// issue replaces the device's challenge with a fresh one and returns its start
// reference. Any earlier start or continuation for the serial stops working.
func (g *ADEPlatformSSO) issue(ctx context.Context, server, serial, udid, profile string) (string, error) {
	start, startDigest, err := g.secret()
	if err != nil {
		return "", err
	}
	attempt, err := uuid.NewRandom()
	if err != nil {
		return "", errPlatformSSOUnavailable
	}
	tag, err := g.pool.Exec(ctx, `WITH t AS (SELECT clock_timestamp() AS at)
INSERT INTO mdm_ade_psso_challenges (server_id, serial_number, udid, profile_uuid, policy_sha256, attempt_id, start_sha256, state, issued_at, expires_at)
SELECT $1, $2, $3, $4, $5, $6, $7, 'issued', t.at, t.at + ($8::integer * interval '1 second') FROM t
ON CONFLICT (server_id, serial_number) DO UPDATE SET udid = EXCLUDED.udid, profile_uuid = EXCLUDED.profile_uuid,
 policy_sha256 = EXCLUDED.policy_sha256, attempt_id = EXCLUDED.attempt_id, start_sha256 = EXCLUDED.start_sha256,
 continuation_sha256 = NULL, state = 'issued', issued_at = EXCLUDED.issued_at, expires_at = EXCLUDED.expires_at,
 started_at = NULL, authenticated_at = NULL, redeemed_at = NULL`,
		server, serial, udid, profile, g.digest[:], attempt, startDigest[:], int(platformSSOChallengeLifetime/time.Second))
	if err != nil || tag.RowsAffected() != 1 {
		return "", errPlatformSSOUnavailable
	}
	return start, nil
}

// continuationLive reports, without spending it, whether a continuation is
// authenticated, unredeemed and unexpired for exactly this device, current
// assignment and policy.
func (g *ADEPlatformSSO) continuationLive(ctx context.Context, server, profile string, c platformSSOContinuation) (bool, error) {
	var live bool
	if err := g.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM mdm_ade_psso_challenges
 WHERE continuation_sha256 = $1 AND state = 'authenticated' AND expires_at > clock_timestamp()
   AND server_id = $2 AND serial_number = $3 AND udid = $4 AND profile_uuid = $5 AND policy_sha256 = $6)`,
		c.digest[:], server, c.serial, c.udid, profile, c.policy[:]).Scan(&live); err != nil {
		return false, errPlatformSSOUnavailable
	}
	return live, nil
}

// redeemPlatformSSOContinuation spends one authenticated continuation,
// atomically, when it was minted for exactly this device, assignment and
// policy and has not expired. The issuer runs it in its transaction.
func redeemPlatformSSOContinuation(ctx context.Context, q platformSSOExecutor, server, profile string, c platformSSOContinuation) (bool, error) {
	tag, err := q.Exec(ctx, `UPDATE mdm_ade_psso_challenges SET state = 'redeemed', redeemed_at = clock_timestamp()
 WHERE continuation_sha256 = $1 AND state = 'authenticated' AND expires_at > clock_timestamp()
   AND server_id = $2 AND serial_number = $3 AND udid = $4 AND profile_uuid = $5 AND policy_sha256 = $6`,
		c.digest[:], server, c.serial, c.udid, profile, c.policy[:])
	if err != nil {
		return false, errPlatformSSOUnavailable
	}
	return tag.RowsAffected() == 1, nil
}

// outstanding reports a live, unredeemed challenge for the serial.
func (g *ADEPlatformSSO) outstanding(ctx context.Context, server, serial string) (bool, error) {
	var live bool
	if err := g.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM mdm_ade_psso_challenges
 WHERE server_id = $1 AND serial_number = $2 AND state IN ('issued', 'started', 'authenticated') AND expires_at > clock_timestamp())`, server, serial).Scan(&live); err != nil {
		return false, errPlatformSSOUnavailable
	}
	return live, nil
}

// admit reports whether the enrolment may continue to issue, and what the
// issuer must issue under for that admission to hold. When it returns false
// it has already written the whole response: Apple's 403 challenge, a bare
// 401 refusal or a bare 503.
func (g *ADEPlatformSSO) admit(w http.ResponseWriter, r *http.Request, claims machineinfo.VerifiedClaims) (platformSSOAdmission, bool, obs.Cause) {
	ctx := r.Context()
	authorization := r.Header.Values("Authorization")
	if g == nil {
		if len(authorization) != 0 {
			g.record(ctx, obs.CauseADEEnrolPlatformSSOContinuationRefused, http.StatusUnauthorized)
			w.WriteHeader(http.StatusUnauthorized)
			return platformSSOAdmission{}, false, obs.CauseADEEnrolPlatformSSOContinuationRefused
		}
		return platformSSOAdmission{}, true, ""
	}
	outcome, err := g.decide(ctx, claims, authorization)
	if err != nil {
		g.record(ctx, obs.CauseADEEnrolPlatformSSOUnavailable, http.StatusServiceUnavailable)
		w.WriteHeader(http.StatusServiceUnavailable)
		return platformSSOAdmission{}, false, obs.CauseADEEnrolPlatformSSOUnavailable
	}
	switch outcome.verdict {
	case platformSSOAdmit:
		return outcome.admission, true, ""
	case platformSSOChallenge:
		body, err := json.Marshal(g.required(outcome.authURL))
		if err != nil {
			g.record(ctx, obs.CauseADEEnrolPlatformSSOUnavailable, http.StatusServiceUnavailable)
			w.WriteHeader(http.StatusServiceUnavailable)
			return platformSSOAdmission{}, false, obs.CauseADEEnrolPlatformSSOUnavailable
		}
		g.record(ctx, outcome.cause, http.StatusForbidden)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write(body)
		return platformSSOAdmission{}, false, outcome.cause
	}
	g.record(ctx, outcome.cause, http.StatusUnauthorized)
	w.WriteHeader(http.StatusUnauthorized)
	return platformSSOAdmission{}, false, outcome.cause
}

// required is Apple's ErrorCodePlatformSSORequired body: code and details
// only; description and message are optional and omitted.
func (g *ADEPlatformSSO) required(authURL string) schema.ErrorPssoRequired {
	pkg := schema.ErrorPssoRequiredDetailsPackage{ManifestURL: g.policy.ManifestURL}
	if len(g.policy.PinningCerts) != 0 {
		pkg.PinningCerts = g.policy.PinningCerts
		revocation := g.policy.PinningRevocationCheckRequired
		pkg.PinningRevocationCheckRequired = &revocation
	}
	return schema.ErrorPssoRequired{Code: PlatformSSORequiredCode, Details: schema.ErrorPssoRequiredDetails{ProfileURL: g.policy.ProfileURL, Package: pkg, AuthURL: authURL}}
}

// record emits one closed cause on the span, counter and log: never the
// serial, UDID, start reference, continuation or any URL.
func (g *ADEPlatformSSO) record(ctx context.Context, cause obs.Cause, status int) {
	recordADEEnrolRefusal(ctx, obs.Refusal{Step: obs.StepADEEnrolPlatformSSO, Cause: cause}, status)
}

// AuthenticationStartHandler serves GET PlatformSSOAuthenticatePath<start>,
// the AuthURL a challenged device opens. A live, unstarted challenge is
// started once and handed to the authenticator; anything else is a bare 403.
//
// Starting rotates the browser secret. The row's start_sha256 stops holding
// the start reference's digest (which may sit in an ingress log, since it is
// in the URL path) and holds the digest of a fresh browser binding, set only
// in a Set-Cookie header. The start reference can never start again, and only
// the browser holding the binding can complete the attempt.
func (g *ADEPlatformSSO) AuthenticationStartHandler() http.Handler {
	return platformSSOStartHandler{g: g}
}

type platformSSOStartHandler struct{ g *ADEPlatformSSO }

func (h platformSSOStartHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	g := h.g
	refuse := func(cause obs.Cause, status int) {
		g.record(r.Context(), cause, status)
		w.WriteHeader(status)
	}
	if g == nil || g.owner != g || g.unavailable {
		refuse(obs.CauseADEEnrolPlatformSSOUnavailable, http.StatusServiceUnavailable)
		return
	}
	reference, prefixed := strings.CutPrefix(r.URL.Path, PlatformSSOAuthenticatePath)
	if r.Method != http.MethodGet || !prefixed || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.Fragment != "" || r.URL.RawPath != "" {
		refuse(obs.CauseADEEnrolPlatformSSOStartRefused, http.StatusForbidden)
		return
	}
	if !boundedIdentityContext(r.Context()) {
		refuse(obs.CauseADEEnrolContextUnbounded, http.StatusServiceUnavailable)
		return
	}
	start, ok := platformSSOSecret(reference)
	if !ok {
		refuse(obs.CauseADEEnrolPlatformSSOStartRefused, http.StatusForbidden)
		return
	}
	digest := sha256.Sum256(start)
	clear(start)
	binding, bindingDigest, err := g.secret()
	if err != nil {
		refuse(obs.CauseADEEnrolPlatformSSOUnavailable, http.StatusServiceUnavailable)
		return
	}
	var attempt uuid.UUID
	err = g.pool.QueryRow(r.Context(), `UPDATE mdm_ade_psso_challenges SET state = 'started', started_at = clock_timestamp(), start_sha256 = $3
 WHERE start_sha256 = $1 AND state = 'issued' AND expires_at > clock_timestamp() AND policy_sha256 = $2
 RETURNING attempt_id`, digest[:], g.digest[:], bindingDigest[:]).Scan(&attempt)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		refuse(obs.CauseADEEnrolPlatformSSOStartRefused, http.StatusForbidden)
		return
	case err != nil:
		refuse(obs.CauseADEEnrolPlatformSSOUnavailable, http.StatusServiceUnavailable)
		return
	}
	http.SetCookie(w, platformSSOBindingCookieFor(binding, int(platformSSOChallengeLifetime/time.Second)))
	g.authenticator.StartPlatformSSO(r.Context(), w, attempt)
}

// platformSSOBindingCookieFor is the browser binding cookie: host-only,
// Secure, HttpOnly and SameSite=Lax, so the provider's top-level GET callback
// carries it and no script or other host can read it. maxAge -1 deletes it.
func platformSSOBindingCookieFor(value string, maxAge int) *http.Cookie {
	return &http.Cookie{Name: platformSSOBindingCookie, Value: value, Path: "/", MaxAge: maxAge, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode}
}

// platformSSOBrowserBinding decodes the one browser binding cookie a
// completion must carry. None, two, or a value of any other shape is refused.
func platformSSOBrowserBinding(r *http.Request) ([sha256.Size]byte, bool) {
	cookies := r.CookiesNamed(platformSSOBindingCookie)
	if len(cookies) != 1 {
		return [sha256.Size]byte{}, false
	}
	binding, ok := platformSSOSecret(cookies[0].Value)
	if !ok {
		return [sha256.Size]byte{}, false
	}
	defer clear(binding)
	return sha256.Sum256(binding), true
}

// CanCompletePlatformSSO checks the browser binding and attempt before the
// adapter exchanges an authorization code. Completion checks them again.
func (g *ADEPlatformSSO) CanCompletePlatformSSO(r *http.Request, attempt uuid.UUID) bool {
	if g == nil || g.owner != g || g.unavailable || !boundedIdentityContext(r.Context()) {
		g.record(r.Context(), obs.CauseADEEnrolPlatformSSOUnavailable, http.StatusServiceUnavailable)
		return false
	}
	binding, ok := platformSSOBrowserBinding(r)
	if !ok {
		g.record(r.Context(), obs.CauseADEEnrolPlatformSSOCompletionRefused, http.StatusForbidden)
		return false
	}
	var live bool
	err := g.pool.QueryRow(r.Context(), `SELECT EXISTS (SELECT 1 FROM mdm_ade_psso_challenges
 WHERE attempt_id = $1 AND state = 'started' AND expires_at > clock_timestamp() AND policy_sha256 = $2 AND start_sha256 = $3)`, attempt, g.digest[:], binding[:]).Scan(&live)
	if err != nil {
		g.record(r.Context(), obs.CauseADEEnrolPlatformSSOUnavailable, http.StatusServiceUnavailable)
		return false
	}
	if !live {
		g.record(r.Context(), obs.CauseADEEnrolPlatformSSOCompletionRefused, http.StatusForbidden)
	}
	return live
}

// CompletePlatformSSO is called by the authenticator once the person is
// authenticated for a started attempt, with the request the browser sent
// (the provider's callback). It mints the attempt's one continuation and
// answers Apple's authentication session with the 308 callback redirect
// carrying it as access-token. A request without the browser binding the
// start set, or an attempt that is not started, already completed, expired or
// from another policy, is a bare 403, so a second completion never yields a
// second continuation and a refused one leaves the attempt to its own browser.
func (g *ADEPlatformSSO) CompletePlatformSSO(w http.ResponseWriter, r *http.Request, attempt uuid.UUID) {
	w.Header().Set("Cache-Control", "no-store")
	if g == nil || g.owner != g || g.unavailable {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	publish, err := g.settlePlatformSSO(w, r, attempt, g.pool)
	if errors.Is(err, pgx.ErrNoRows) {
		w.WriteHeader(http.StatusForbidden)
	} else if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
	} else {
		publish()
	}
}

// SettlePlatformSSOInTx stages the continuation in the authenticator's
// admission transaction. Call the returned publisher only after commit.
// pgx.ErrNoRows means the attempt is no longer admissible.
func (g *ADEPlatformSSO) SettlePlatformSSOInTx(w http.ResponseWriter, r *http.Request, attempt uuid.UUID, tx pgx.Tx) (func(), error) {
	if g == nil || g.owner != g || g.unavailable || tx == nil {
		return nil, errors.New("Platform SSO settlement unavailable")
	}
	return g.settlePlatformSSO(w, r, attempt, tx)
}

func (g *ADEPlatformSSO) settlePlatformSSO(w http.ResponseWriter, r *http.Request, attempt uuid.UUID, executor platformSSOExecutor) (func(), error) {
	ctx := r.Context()
	binding, bound := platformSSOBrowserBinding(r)
	if !bound {
		g.record(ctx, obs.CauseADEEnrolPlatformSSOCompletionRefused, http.StatusForbidden)
		return nil, pgx.ErrNoRows
	}
	continuation, digest, err := g.secret()
	if err != nil {
		g.record(ctx, obs.CauseADEEnrolPlatformSSOUnavailable, http.StatusServiceUnavailable)
		return nil, err
	}
	tag, err := executor.Exec(ctx, `UPDATE mdm_ade_psso_challenges SET state = 'authenticated', authenticated_at = clock_timestamp(), continuation_sha256 = $2
 WHERE attempt_id = $1 AND state = 'started' AND expires_at > clock_timestamp() AND policy_sha256 = $3 AND start_sha256 = $4`, attempt, digest[:], g.digest[:], binding[:])
	switch {
	case err != nil:
		g.record(ctx, obs.CauseADEEnrolPlatformSSOUnavailable, http.StatusServiceUnavailable)
		return nil, err
	case tag.RowsAffected() != 1:
		g.record(ctx, obs.CauseADEEnrolPlatformSSOCompletionRefused, http.StatusForbidden)
		return nil, pgx.ErrNoRows
	}
	return func() {
		http.SetCookie(w, platformSSOBindingCookieFor("", -1))
		w.Header().Set("Location", platformSSOCallback+"?"+url.Values{"access-token": {continuation}}.Encode())
		w.Header().Set("Content-Length", "0")
		w.WriteHeader(http.StatusPermanentRedirect)
	}, nil
}
