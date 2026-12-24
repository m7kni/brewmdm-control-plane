package enrol

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"net/url"
	"reflect"
	"regexp"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adebridge"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/machineinfo"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/updateenforcement"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

// ADEIssuer owns the outer transaction and bearer-profile delivery. The
// provider profile is the one the device's synced readback names, admitted
// only when it is defined locally for the authenticated ADE server and its
// platform matches the device; it never comes from process configuration.
// Root composition supplies an already-resolved, no-pool signer and push cert.
type ADEIssuer struct {
	signInAttempt uuid.UUID
	owner         *ADEIssuer
	pool          *pgxpool.Pool
	core          *adebridge.BridgeCore
	preparation   *ade.CredentialPreparation
	verifier      *machineinfo.Verifier
	config        Config
	signer        ProfileSigner
	push          *PreparedADEPushInputs
	// platformSSO is what the Platform SSO requirement admitted this request
	// for; the zero value (requirement off) constrains nothing.
	platformSSO platformSSOAdmission
}

func NewADEIssuer(pool *pgxpool.Pool, core *adebridge.BridgeCore, prep *ade.CredentialPreparation, v *machineinfo.Verifier, config Config, signer ProfileSigner, push *PreparedADEPushInputs) (*ADEIssuer, error) {
	if push == nil || !push.valid(push.ctx, pool) || config.PushCertificate == nil || !bytes.Equal(config.PushCertificate.Raw, push.leaf.Raw) || prep == nil || !prep.MatchesConfiguration(pool, prep.InstanceID()) || !core.MatchesPool(pool) || !core.MatchesPreparation(prep) || !core.MatchesVerifier(v) || v == nil || v.PolicyID() == "" {
		return nil, identityRefused(obs.StepADEEnrolIssuerNew, obs.CauseADEEnrolIssuerDependencies)
	}
	value := reflect.ValueOf(signer)
	if !value.IsValid() {
		return nil, identityRefused(obs.StepADEEnrolIssuerNew, obs.CauseADEEnrolIssuerSignerMissing)
	}
	switch value.Kind() {
	case reflect.Pointer, reflect.Interface, reflect.Func, reflect.Map, reflect.Slice, reflect.Chan:
		if value.IsNil() {
			return nil, identityRefused(obs.StepADEEnrolIssuerNew, obs.CauseADEEnrolIssuerSignerMissing)
		}
	}
	if config.Variant.Mode != ModeADE || !config.Variant.valid() || config.Identifier == "" || config.ProfileUUID == "" || config.MDMUUID == "" || config.SCEPUUID == "" || config.AssignedManagedAppleID != "" || config.RequiredAppIDForMDM != 0 {
		return nil, identityRefused(obs.StepADEEnrolIssuerNew, obs.CauseADEEnrolIssuerConfiguration)
	}
	// Keep no aliases to root's mutable URLs/certificate object. No DB/key load,
	// claims-derived configuration, or synthetic challenge is used by construction.
	copyURL := func(u *url.URL, path string) *url.URL {
		if u == nil || u.Scheme != "https" || u.Host == "" || u.Opaque != "" || u.User != nil || u.Path != path || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
			return nil
		}
		c := *u
		return &c
	}
	config.CheckInURL = copyURL(config.CheckInURL, checkInPath)
	config.ServerURL = copyURL(config.ServerURL, connectPath)
	config.SCEPURL = copyURL(config.SCEPURL, scepPath)
	if config.CheckInURL == nil || config.ServerURL == nil || config.SCEPURL == nil || config.CheckInURL.Host != config.ServerURL.Host || config.ServerURL.Host != config.SCEPURL.Host || config.PushCertificate == nil {
		return nil, identityRefused(obs.StepADEEnrolIssuerNew, obs.CauseADEEnrolIssuerConfiguration)
	}
	cert, err := x509.ParseCertificate(bytes.Clone(config.PushCertificate.Raw))
	if err != nil {
		return nil, identityRefused(obs.StepADEEnrolIssuerNew, obs.CauseADEEnrolIssuerPushCertificate)
	}
	config.PushCertificate = cert
	if _, err = topicFromPushCertificate(cert); err != nil {
		return nil, identityRefused(obs.StepADEEnrolIssuerNew, obs.CauseADEEnrolIssuerPushCertificate)
	}
	if len(config.SigningChain) == 0 {
		return nil, identityRefused(obs.StepADEEnrolIssuerNew, obs.CauseADEEnrolIssuerSigningChain)
	}
	chain := make([]*x509.Certificate, len(config.SigningChain))
	for n, certificate := range config.SigningChain {
		if certificate == nil {
			return nil, identityRefused(obs.StepADEEnrolIssuerNew, obs.CauseADEEnrolIssuerSigningChain)
		}
		chain[n], err = x509.ParseCertificate(bytes.Clone(certificate.Raw))
		if err != nil {
			return nil, identityRefused(obs.StepADEEnrolIssuerNew, obs.CauseADEEnrolIssuerSigningChain)
		}
	}
	config.SigningChain = chain
	config.Issuance = ProfileIssuance{}
	i := &ADEIssuer{pool: pool, core: core, preparation: prep, verifier: v, config: config, signer: signer, push: push}
	i.owner = i
	return i, nil
}

// Issue admits one verified device and returns its signed enrolment profile
// with the closed platform the profile was issued for, which is the platform the
// device's assigned ADE profile names.
func (i *ADEIssuer) Issue(ctx context.Context, claims machineinfo.VerifiedClaims) (out Profile, issued Platform, err error) {
	if i == nil || i.owner != i || !i.push.valid(ctx, i.pool) || !boundedIdentityContext(ctx) || !i.core.MatchesPool(i.pool) || !i.core.MatchesPreparation(i.preparation) || !i.core.MatchesVerifier(i.verifier) {
		return Profile{}, "", identityRefused(obs.StepADEEnrolIssuerAdmit, obs.CauseADEEnrolIssuerNotReady)
	}
	if err = i.verifier.Recheck(ctx, claims); err != nil {
		return Profile{}, "", identityRefusedFrom(obs.StepADEEnrolIssuerAdmit, err)
	}
	prepared, err := i.preparation.Prepare(ctx)
	if err != nil {
		return Profile{}, "", adeStage(obs.StepADEEnrolCredential, err)
	}
	defer prepared.Close()
	facts := prepared.Facts()
	// An assignment refusal also carries how old the serial's synced readback
	// was. Registered before the transaction, so it runs after the rollback has
	// released the connection. Evidence only: it never changes a decision.
	defer func() {
		err = withADEReadback(ctx, i.pool, facts.ServerID, claims.Serial(), err)
	}()
	// The signed MachineInfo product names the device platform. It only
	// narrows admission: a profile for another platform is refused.
	device, known := adeDevicePlatform(claims.Metadata().Product)
	if !known {
		return Profile{}, "", identityRefused(obs.StepADEEnrolProfileSelect, obs.CauseADEEnrolDevicePlatformUnknown)
	}
	// Candidate only, read before the transaction so the core's sync-state
	// fence stays its first lock. The core and the checks below re-prove this
	// exact profile under the fence; a readback that moves meanwhile refuses.
	intendedProfile, err := assignedADEProfile(ctx, i.pool, facts.ServerID, claims.Serial(), device)
	if err != nil {
		return Profile{}, "", adeStage(obs.StepADEEnrolAssignmentRead, err)
	}
	tx, err := i.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return Profile{}, "", adeStage(obs.StepADEEnrolBridgeReserve, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	bridge := &adeBridgeTx{Tx: tx}
	defer func() {
		if err != nil && bridge.rollback != "" {
			err = adeBridgeRollback{err, bridge.rollback}
		}
	}()
	reservation, err := i.core.BeginReservation(ctx, bridge, prepared, claims, intendedProfile)
	if err != nil {
		return Profile{}, "", adeStage(obs.StepADEEnrolBridgeReserve, err)
	}
	// The core has re-proved intendedProfile under the sync-state fence it
	// now holds to commit. The Platform SSO requirement was decided by an
	// earlier read: issue only under the server and profile it evaluated.
	if !i.platformSSO.matches(facts.ServerID, intendedProfile) {
		return Profile{}, "", identityRefused(obs.StepADEEnrolPlatformSSO, obs.CauseADEEnrolPlatformSSOAssignmentChanged)
	}
	// Fixed singleton-coordinate then ORIGINAL custody-ID locks, after the
	// core's actor/resource prefix and before signing/constraint flush.
	if err = i.push.compare(ctx, tx, true); err != nil {
		return Profile{}, "", adeStage(obs.StepADEEnrolPushPrepare, err)
	}
	// Lock the reserved profile in the authenticated current server's
	// provider-profile library and recheck its platform under that lock.
	var requireSignIn bool
	var profileImage []byte
	var platform string
	err = tx.QueryRow(ctx, `SELECT to_jsonb(p),platform,definition ? 'configuration_web_url' OR EXISTS(SELECT 1 FROM mdm_ade_sign_in_policies si WHERE si.server_id=p.server_id AND si.profile_uuid=p.profile_uuid) FROM mdm_ade_profiles p WHERE server_id=$1 AND profile_uuid=$2 FOR SHARE`, facts.ServerID, intendedProfile).Scan(&profileImage, &platform, &requireSignIn)
	if errors.Is(err, pgx.ErrNoRows) {
		return Profile{}, "", identityRefused(obs.StepADEEnrolProfileSelect, obs.CauseADEEnrolProfileNotDefined)
	}
	if err != nil {
		return Profile{}, "", adeStage(obs.StepADEEnrolProfileSelect, err)
	}
	if requireSignIn != (i.signInAttempt != uuid.Nil) {
		return Profile{}, "", adeFail(obs.StepADEEnrolProfileSelect, obs.CauseADEEnrolSignInRequired, errSignInRequired)
	}
	profilePlatform, known := adeProfilePlatform(platform)
	if !known || profilePlatform != device {
		return Profile{}, "", identityRefused(obs.StepADEEnrolProfileSelect, obs.CauseADEEnrolProfilePlatform)
	}
	var issuedAt time.Time
	if err = tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&issuedAt); err != nil {
		return Profile{}, "", adeStage(obs.StepADEEnrolIssuanceReserve, err)
	}
	if !issuerPushCurrent(i.config.PushCertificate, issuedAt) {
		return Profile{}, "", identityRefused(obs.StepADEEnrolIssuanceReserve, obs.CauseADEEnrolPushCertificateNotCurrent)
	}
	issuance, digest, err := ReserveDeviceProfile(ctx, tx, AccessRights, issuedAt)
	if err != nil {
		return Profile{}, "", adeStage(obs.StepADEEnrolIssuanceReserve, err)
	}
	if issuance.acme && !acmeADEEligible(device, claims.Metadata()) {
		return Profile{}, "", identityRefused(obs.StepADEEnrolProfileSelect, obs.CauseADEEnrolProfilePlatform)
	}
	if err = i.core.RecordReservation(ctx, bridge, reservation, digest, issuance.accessRights, issuedAt); err != nil {
		return Profile{}, "", adeStage(obs.StepADEEnrolIssuanceReserve, err)
	}
	config := i.config
	config.Issuance = issuance
	// The ADE profile Apple assigned decides the platform, so one runtime
	// enrols both Macs and iPhones/iPads.
	config.Variant.Platform = profilePlatform
	if device == PlatformIOS {
		config.Variant.returnEscrow, err = reserveADEReturnEscrow(ctx, tx, digest, claims.Metadata())
		if err != nil {
			return Profile{}, "", adeStage(obs.StepADEEnrolIssuanceReserve, err)
		}
	}
	// Declare the exact native bytes before the signer receives a mutable buffer.
	topic, err := config.validate()
	if err != nil {
		return Profile{}, "", adeFail(obs.StepADEEnrolProfileSign, obs.CauseADEEnrolProfileConfiguration, err)
	}
	expected, err := marshalPlist(profileDictionary(config, mdmPayloadEntries(config, topic)))
	if err != nil {
		return Profile{}, "", adeFail(obs.StepADEEnrolProfileSign, obs.CauseADEEnrolProfileGeneration, err)
	}
	defer clear(expected)
	profile, err := Generate(ctx, config, i.signer)
	// Retain private delivery bytes, not aliases a signer may reuse. Verification
	// below always observes the exact bytes that the owned commit can release.
	owned := Profile{Payload: bytes.Clone(profile.Payload), Signed: bytes.Clone(profile.Signed)}
	clear(profile.Payload)
	clear(profile.Signed)
	profile = owned
	committed := false
	defer func() {
		if !committed {
			clear(profile.Payload)
			clear(profile.Signed)
		}
	}()
	if err != nil {
		return Profile{}, "", identityRefused(obs.StepADEEnrolProfileSign, obs.CauseADEEnrolProfileGeneration)
	}
	if !bytes.Equal(profile.Payload, expected) || !VerifyProfile(profile, i.config.SigningChain, issuedAt) {
		return Profile{}, "", identityRefused(obs.StepADEEnrolProfileSign, obs.CauseADEEnrolProfileVerification)
	}
	if err = RetainRenewalProfile(ctx, tx, digest, config); err != nil {
		return Profile{}, "", adeStage(obs.StepADEEnrolIssuanceReserve, err)
	}
	// The Platform SSO continuation that admitted this request, if one did, is
	// spent here, in the transaction that commits the issuance: any failure
	// before the commit leaves it for the device's retry.
	if err = i.platformSSO.redeem(ctx, tx); err != nil {
		return Profile{}, "", adeStage(obs.StepADEEnrolPlatformSSO, err)
	}
	if requireSignIn {
		evidence := claims.Evidence()
		var actor uuid.UUID
		var at time.Time
		err := tx.QueryRow(ctx, `UPDATE mdm_ade_sign_in_attempts SET state='issued',machineinfo_cms=NULL,challenge_sha256=$2,issued_at=clock_timestamp()
 WHERE id=$1 AND state='authenticated' AND expires_at>clock_timestamp() AND server_id=$3 AND profile_uuid=$4 AND machineinfo_sha256=$5 RETURNING user_id,issued_at`, i.signInAttempt, digest[:], facts.ServerID, intendedProfile, evidence.CMSDigest[:]).Scan(&actor, &at)
		if errors.Is(err, pgx.ErrNoRows) {
			return Profile{}, "", adeFail(obs.StepADEEnrolIssuanceReserve, obs.CauseADEEnrolSignInRequired, errSignInRequired)
		}
		if err != nil {
			return Profile{}, "", adeStage(obs.StepADEEnrolIssuanceReserve, err)
		}
		if err = audit.NewPostgresAppender().Append(ctx, tx, audit.ADEWebResult(actor, i.signInAttempt, "", at)); err != nil {
			return Profile{}, "", adeStage(obs.StepADEEnrolIssuanceReserve, err)
		}
	}
	if _, err = tx.Exec(ctx, `SET CONSTRAINTS ALL IMMEDIATE`); err != nil {
		return Profile{}, "", adeStage(obs.StepADEEnrolCommit, err)
	}
	// Fixed predeclared native postimages; the core independently binds the
	// immutable reservation/deadline and SAME verifier's original claims.
	var exact bool
	var now time.Time
	err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_scep_challenges s JOIN mdm_issued_profile_rights r ON r.challenge_sha256=s.digest JOIN mdm_ade_profile_provenance p ON p.challenge_sha256=s.digest
 WHERE s.digest=$1 AND s.consumed_at IS NULL AND r.rights_mask=$2 AND r.issued_at=$3 AND p.reserved_at=$3 AND p.pending_deadline=s.expires_at AND p.intended_profile_uuid=$4 AND p.server_id=$5)
 AND NOT EXISTS(SELECT 1 FROM mdm_issued_profile_identities WHERE challenge_sha256=$1)
 AND EXISTS(SELECT 1 FROM mdm_ade_profiles p WHERE server_id=$5 AND profile_uuid=$4 AND to_jsonb(p)=$6::jsonb),clock_timestamp()`, digest[:], issuance.accessRights, issuedAt, intendedProfile, facts.ServerID, profileImage).Scan(&exact, &now)
	if err != nil {
		return Profile{}, "", adeStage(obs.StepADEEnrolCommit, err)
	}
	if !exact {
		return Profile{}, "", identityRefused(obs.StepADEEnrolCommit, obs.CauseADEEnrolIssuanceRecordChanged)
	}
	if !issuerPushCurrent(i.config.PushCertificate, now) {
		return Profile{}, "", identityRefused(obs.StepADEEnrolCommit, obs.CauseADEEnrolPushCertificateNotCurrent)
	}
	// Held-only original-image comparison. No late row selection, lock,
	// decrypt, resolver or pool call may follow the core's last authority tail.
	if err = i.push.compare(ctx, tx, false); err != nil {
		return Profile{}, "", adeStage(obs.StepADEEnrolPushPrepare, err)
	}
	if err = i.core.RecheckInitial(ctx, bridge, prepared, digest); err != nil {
		return Profile{}, "", identityRefusedFrom(obs.StepADEEnrolCommit, err)
	}
	if ctx.Err() != nil {
		return Profile{}, "", identityRefused(obs.StepADEEnrolCommit, obs.CauseADEEnrolRequestCancelled)
	}
	// The constraint flush and core tail may consume certificate validity. This
	// last read opens no relation or selector; verification uses only the frozen
	// public authority and private output, never the signer or a material getter.
	if err = tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return Profile{}, "", adeStage(obs.StepADEEnrolCommit, err)
	}
	if !issuerPushCurrent(i.config.PushCertificate, now) {
		return Profile{}, "", identityRefused(obs.StepADEEnrolCommit, obs.CauseADEEnrolPushCertificateNotCurrent)
	}
	if !VerifyProfile(profile, i.config.SigningChain, now) {
		return Profile{}, "", identityRefused(obs.StepADEEnrolCommit, obs.CauseADEEnrolProfileVerification)
	}
	if ctx.Err() != nil {
		return Profile{}, "", identityRefused(obs.StepADEEnrolCommit, obs.CauseADEEnrolRequestCancelled)
	}
	if err = tx.Commit(ctx); err != nil {
		return Profile{}, "", adeStage(obs.StepADEEnrolCommit, err)
	}
	committed = true
	return profile, profilePlatform, nil
}
func issuerPushCurrent(c *x509.Certificate, now time.Time) bool {
	return c != nil && !now.Before(c.NotBefore) && now.Before(c.NotAfter)
}

// adeProfilePlatform maps a stored ADE profile platform to the enrolment
// profile platform. Anything else is refused.
func adeProfilePlatform(platform string) (Platform, bool) {
	switch platform {
	case "macos":
		return PlatformMacOS, true
	case "ios", "ipados":
		return PlatformIOS, true
	}
	return "", false
}

// Early Apple silicon models used family names. Later ones use MacN,M.
// Signed metadata only narrows admission. The challenge still needs fresh
// evidence from Apple for the actual device and key.
var acmeMacProduct = regexp.MustCompile(`^(Mac([1-9][0-9]+),[0-9]+|MacBookAir10,1|MacBookPro17,1|MacBookPro18,[1-4]|Macmini9,1|iMac21,[12])$`)

// Apple's ACME payload requires A11 Bionic or later for attestation. iPhone10
// starts at A11 and iPad8 at A12X; earlier iPads can run iPadOS 16 or later
// but cannot attest. The model gate is not a substitute for Apple evidence.
var acmeMobileProduct = regexp.MustCompile(`^(iPhone[1-9][0-9]+|iPad([89]|[1-9][0-9]+)),[0-9]+$`)

func acmeADEEligible(device Platform, metadata machineinfo.Metadata) bool {
	minimum := "16.0"
	switch device {
	case PlatformMacOS:
		if !acmeMacProduct.MatchString(metadata.Product) {
			return false
		}
		minimum = "14.0"
	case PlatformIOS:
		if !acmeMobileProduct.MatchString(metadata.Product) {
			return false
		}
	default:
		return false
	}
	comparison, err := updateenforcement.CompareVersions(metadata.OSVersion, minimum)
	return err == nil && comparison >= 0
}
