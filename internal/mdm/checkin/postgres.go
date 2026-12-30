package checkin

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"regexp"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adebridge"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/aderefusal"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/platform"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
	"github.com/micromdm/nanomdm/mdm"
	"github.com/micromdm/plist"
)

var errIssuedRightsProvenance = mdmboundary.ErrIssuedRightsProvenance

// PostgresService is the concrete check-in lifecycle adapter. Its storage is
// exclusively the generated mdmdb contract. Secret-bearing signed operations
// require closed operation-local preparation; this service owns their commit.
type PostgresService struct {
	pool                  *pgxpool.Pool
	now                   func() time.Time
	requireIssuedIdentity bool
	watchEnrollmentURL    string
	declarative           declarative.Engine
	adeCore               *adebridge.BridgeCore
	credentials           *ade.CredentialPreparation
	escrow                *EscrowPreparation
	accountConfiguration  AccountConfigurationQueuer
	releasePolicy         releasePolicy
	// automaticReleaseSource, when set, is the runtime automatic-release
	// setting read per TokenUpdate (WithAutomaticReleaseSource).
	automaticReleaseSource func(context.Context, pgx.Tx) bool
}

// AccountConfigurationQueuer is the managed local administrator
// (BMC-0206.06). PrepareAccountConfiguration runs before the activating
// TokenUpdate transaction opens. It first checks, read-only, whether the
// device channel can get a creation at all, and returns a nil hook (sealing
// nothing) when it cannot; otherwise it seals a password through the pool and
// returns the hook that queues AccountConfiguration inside that transaction,
// reporting whether it queued one.
type AccountConfigurationQueuer interface {
	PrepareAccountConfiguration(ctx context.Context, deviceChannel string) (func(context.Context, pgx.Tx, uuid.UUID) (bool, error), error)
}

// WithAccountConfiguration enables the managed local administrator: an ADE
// Mac awaiting configuration gets its AccountConfiguration queued in the
// activating TokenUpdate, before DeviceConfigured releases Setup Assistant.
func (service *PostgresService) WithAccountConfiguration(queuer AccountConfigurationQueuer) {
	service.accountConfiguration = queuer
}

// NewPostgresService retains the non-ADE lifecycle adapter. Legacy custody is
// not a secret-operation grant; runtime must use NewADEPostgresService for those.
func NewPostgresService(pool *pgxpool.Pool, _ mdmboundary.EscrowCustody) *PostgresService {
	return &PostgresService{pool: pool, now: time.Now}
}

// RequireIssuedIdentity enables the production SCEP issuance and binding boundary.
func (service *PostgresService) RequireIssuedIdentity() { service.requireIssuedIdentity = true }

// WithDeclarativeEngine enables DDM without changing the pre-enablement path.
func (service *PostgresService) WithDeclarativeEngine(engine declarative.Engine) {
	if concrete, ok := engine.(*declarative.PostgresEngine); ok && concrete == nil {
		engine = nil
	}
	service.declarative = engine
}

func (service *PostgresService) Authenticate(ctx context.Context, message *mdm.Authenticate) error {
	if service.adeCore != nil || message == nil {
		return ErrUnauthenticated
	}
	channel, err := mdmboundary.ResolveEnrolmentChannel(&message.Enrollment)
	if err != nil || service.pool == nil {
		return ErrUnauthenticated
	}
	tx, err := service.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := mdmboundary.LockEnrolmentChange(ctx, tx, channel.DeviceChannelID); err != nil {
		return err
	}
	if err := requireActiveChannel(ctx, tx, channel.DeviceChannelID); err != nil {
		return err
	}
	queries := mdmdb.New(service.pool).WithTx(tx)
	now := pgconv.Timestamptz(service.now().UTC())
	scope, err := mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{DeviceChannelIDs: []string{channel.DeviceChannelID}})
	if err != nil {
		return err
	}
	if channel.IsUserEnrollment() && message.SerialNumber != "" {
		return ErrUnauthenticated
	}
	if err := refuseUserEnrollmentNamespaceCollision(ctx, tx, channel); err != nil {
		return err
	}
	if err := queries.EnsureMDMDevice(ctx, channel.DeviceChannelID); err != nil {
		return err
	}
	if err := recordChannelNamespace(ctx, tx, channel); err != nil {
		return err
	}
	if _, err := queries.GetMDMPhysicalTargetForUpdate(ctx, channel.DeviceChannelID); err != nil {
		return err
	}
	generation, err := queries.RotateMDMAuthenticationGeneration(ctx, channel.DeviceChannelID)
	if err != nil {
		return err
	}
	if err := validationtarget.ClearUnboundOSObservation(ctx, tx, channel.DeviceChannelID); err != nil {
		return err
	}
	if err := archiveIssuedRightsForAuthenticate(ctx, tx, channel.DeviceChannelID, now); err != nil {
		return err
	}
	if err := recordAuthenticateTarget(ctx, tx, queries, channel.DeviceChannelID, message.Raw, generation, now); err != nil {
		return err
	}
	if err := invalidateCheckedOutLayerEffectsForChannel(ctx, tx, scope, channel.DeviceChannelID); err != nil {
		return err
	}
	if err := oweDeclarativeSyncAfterCheckOut(ctx, tx, channel.DeviceChannelID, generation); err != nil {
		return err
	}
	if _, err := queries.DisableMDMDeviceEnrolmentsForAuthenticate(ctx, mdmdb.DisableMDMDeviceEnrolmentsForAuthenticateParams{DeviceChannelID: channel.DeviceChannelID, LastSeenAt: now, UpdatedAt: now}); err != nil {
		return err
	}
	erased, err := eraseAcknowledgedForChannel(ctx, tx, channel.DeviceChannelID)
	if err != nil {
		return err
	}
	if err := releaseWithdrawalResultsForChannel(ctx, tx, channel.DeviceChannelID); err != nil {
		return err
	}
	if _, err := queries.ClearMDMQueueForAuthenticate(ctx, channel.DeviceChannelID); err != nil {
		return err
	}
	if erased {
		if err := forgetErasedEffectsForChannel(ctx, tx, scope, channel.DeviceChannelID); err != nil {
			return err
		}
	}
	voided, err := voidReturnToServicePlansForAuthenticate(ctx, tx, channel.DeviceChannelID)
	if err != nil {
		return err
	}
	if _, err := queries.DeleteMDMBootstrapEscrowForAuthenticate(ctx, channel.DeviceChannelID); err != nil {
		return err
	}
	if _, err := queries.DeleteMDMUnlockEscrowForAuthenticate(ctx, channel.DeviceChannelID); err != nil {
		return err
	}
	if _, err := queries.DeleteMDMCertificateAssociationsForAuthenticate(ctx, channel.DeviceChannelID); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `SET CONSTRAINTS ALL IMMEDIATE`); err != nil {
		return err
	}
	if err = voided.compare(ctx, tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// AuthenticateWithCertificate is the actual handler transaction: it replaces
// the device channel signer only after clearing old lifecycle state, leaving
// no interval in which another valid identity can claim the channel.
func (service *PostgresService) AuthenticateWithCertificate(ctx context.Context, certificate *x509.Certificate, message *mdm.Authenticate) error {
	_, err := service.AuthenticateWithCertificateOutcome(ctx, certificate, message)
	return err
}

func (service *PostgresService) AuthenticateWithCertificateOutcome(ctx context.Context, certificate *x509.Certificate, message *mdm.Authenticate) (result mdmboundary.AuthenticateOutcome, failure error) {
	if service.pool == nil || certificate == nil || message == nil {
		return mdmboundary.AuthenticateOutcome{}, ErrUnauthenticated
	}
	channel, err := mdmboundary.ResolveEnrolmentChannel(&message.Enrollment)
	if err != nil {
		return mdmboundary.AuthenticateOutcome{}, ErrUnauthenticated
	}
	digest := sha256.Sum256(certificate.Raw)
	var operation *checkinADE
	if service.adeCore != nil {
		operation, err = service.prepareCheckinADE(ctx, digest)
		if err != nil {
			return mdmboundary.AuthenticateOutcome{}, err
		}
		defer operation.close()
		if operation.challenge != [32]byte{} && (channel.Type != "device" || channel.UserChannelID != "") {
			return mdmboundary.AuthenticateOutcome{}, ErrUnauthenticated
		}
	}
	tx, err := service.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return mdmboundary.AuthenticateOutcome{}, err
	}
	if operation != nil && operation.challenge != [32]byte{} {
		defer func() {
			aderefusal.RecordBridge(service.pool, operation.challenge, "authenticate", channel.DeviceChannelID, message.Raw, failure)
		}()
	}
	defer func() { _ = tx.Rollback(ctx) }()
	// Only a device channel enrolling from a freshly issued, non-ADE profile
	// may bring a retired channel back (reinstatement.go).
	reinstatable := service.requireIssuedIdentity && channel.Type == "device" && channel.UserChannelID == "" &&
		(operation == nil || operation.challenge == [32]byte{})
	var scope *mdmboundary.TargetMutationScope
	if operation != nil {
		scope, err = service.lockCheckinADE(ctx, tx, operation, digest, channel.DeviceChannelID, reinstatable)
	} else {
		err = lockAuthenticateDeviceChannel(ctx, tx, channel.DeviceChannelID, digest[:], reinstatable, false)
		if err == nil {
			scope, err = mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{DeviceChannelIDs: []string{channel.DeviceChannelID}, CertificateSHA256: [][]byte{digest[:]}, RequireIssuedIdentity: service.requireIssuedIdentity})
		}
		if err == nil {
			err = rejectUnconfiguredADE(ctx, tx, digest[:])
		}
	}
	if err != nil {
		return mdmboundary.AuthenticateOutcome{}, err
	}
	if channel.IsUserEnrollment() {
		if message.SerialNumber != "" {
			return mdmboundary.AuthenticateOutcome{}, ErrUnauthenticated
		}
		if err := refuseDeviceEnrolmentInUserNamespace(ctx, tx, digest); err != nil {
			return mdmboundary.AuthenticateOutcome{}, err
		}
	}
	if err = refuseUserEnrollmentNamespaceCollision(ctx, tx, channel); err != nil {
		return mdmboundary.AuthenticateOutcome{}, err
	}
	if service.requireIssuedIdentity {
		matches, matchErr := mdmboundary.MatchesAttestedUDID(ctx, tx, digest[:], message.UDID)
		if matchErr != nil {
			return mdmboundary.AuthenticateOutcome{}, matchErr
		}
		if !matches {
			return mdmboundary.AuthenticateOutcome{}, ErrUnauthenticated
		}
		if err := requirePairedWatchChannel(ctx, tx, channel, digest, message.Raw); err != nil {
			return mdmboundary.AuthenticateOutcome{}, err
		}
	}
	if operation != nil && operation.challenge == [32]byte{} {
		renewed, handled, renewErr := attachIdentityRenewal(ctx, tx, channel, certificate, digest)
		if handled {
			if renewErr != nil {
				return mdmboundary.AuthenticateOutcome{}, renewErr
			}
			if err = service.recheckCheckinADE(ctx, tx, operation, digest, channel.DeviceChannelID); err != nil {
				return mdmboundary.AuthenticateOutcome{}, err
			}
			if err = tx.Commit(ctx); err != nil {
				return mdmboundary.AuthenticateOutcome{}, err
			}
			return renewed, nil
		}
	}
	var profileReturn uuid.UUID
	if service.requireIssuedIdentity {
		profileReturn, err = service.beginProfileReturn(ctx, tx, channel, digest, message.SerialNumber)
		if err != nil {
			return mdmboundary.AuthenticateOutcome{}, err
		}
	}
	if profileReturn == uuid.Nil && service.requireIssuedIdentity && (operation == nil || operation.challenge == [32]byte{}) {
		if err = refuseForeignLineageRebind(ctx, tx, channel.DeviceChannelID, digest, service.now().UTC()); err != nil {
			return mdmboundary.AuthenticateOutcome{}, err
		}
		if err = authoriseEnrolmentReturn(ctx, tx, channel.DeviceChannelID, digest); err != nil {
			return mdmboundary.AuthenticateOutcome{}, err
		}
	}
	queries := mdmdb.New(tx)
	outcome := mdmboundary.AuthenticateOutcome{Witness: mdmboundary.AuthenticationWitness{DeviceChannelID: channel.DeviceChannelID, SignerSHA256: digest}}
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_devices WHERE device_channel_id=$1) OR EXISTS(SELECT 1 FROM mdm_certificate_auth_associations WHERE device_channel_id=$1)`, channel.DeviceChannelID).Scan(&outcome.KnownChannel); err != nil {
		return mdmboundary.AuthenticateOutcome{}, err
	}
	err = tx.QueryRow(ctx, `SELECT id FROM mdm_enrolments WHERE normalised_id=$1 AND device_channel_id=$2 AND user_channel_id IS NULL`, channel.NormalisedID, channel.DeviceChannelID).Scan(&outcome.Witness.EnrolmentID)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return mdmboundary.AuthenticateOutcome{}, err
	}
	if operation != nil && operation.challenge != [32]byte{} {
		disposition, coreErr := service.authenticateADELocked(ctx, tx, operation, digest, channel.DeviceChannelID, message.Raw)
		if coreErr != nil {
			return mdmboundary.AuthenticateOutcome{}, coreErr
		}
		if disposition != adebridge.AuthNew {
			generation, generationErr := mdmboundary.ReadAuthenticationGeneration(ctx, tx, channel.DeviceChannelID)
			if generationErr != nil {
				return mdmboundary.AuthenticateOutcome{}, generationErr
			}
			outcome.Witness.Generation = generation
			if err = service.recheckCheckinADE(ctx, tx, operation, digest, channel.DeviceChannelID); err != nil {
				return mdmboundary.AuthenticateOutcome{}, err
			}
			if err = tx.Commit(ctx); err != nil {
				return mdmboundary.AuthenticateOutcome{}, err
			}
			return outcome, nil
		}
	}
	if reinstatable {
		if err := reinstateRetiredDeviceChannel(ctx, tx, channel.DeviceChannelID, digest[:]); err != nil {
			return mdmboundary.AuthenticateOutcome{}, err
		}
	}
	if err := queries.EnsureMDMDevice(ctx, channel.DeviceChannelID); err != nil {
		return mdmboundary.AuthenticateOutcome{}, err
	}
	if err := recordChannelNamespace(ctx, tx, channel); err != nil {
		return mdmboundary.AuthenticateOutcome{}, err
	}
	if _, err := queries.GetMDMPhysicalTargetForUpdate(ctx, channel.DeviceChannelID); err != nil {
		return mdmboundary.AuthenticateOutcome{}, err
	}
	if service.requireIssuedIdentity {
		accepted, bindErr := bindFreshMDMIdentityForAuthenticate(ctx, tx, channel.DeviceChannelID, digest[:])
		if bindErr != nil {
			return mdmboundary.AuthenticateOutcome{}, bindErr
		}
		if !accepted {
			return mdmboundary.AuthenticateOutcome{}, ErrUnauthenticated
		}
	}
	now := pgconv.Timestamptz(service.now().UTC())
	producedGeneration, err := queries.RotateMDMAuthenticationGeneration(ctx, channel.DeviceChannelID)
	if err != nil || !producedGeneration.Valid || uuid.UUID(producedGeneration.Bytes) == uuid.Nil {
		if err == nil {
			err = ErrUnauthenticated
		}
		return mdmboundary.AuthenticateOutcome{}, err
	}
	if err := validationtarget.ClearUnboundOSObservation(ctx, tx, channel.DeviceChannelID); err != nil {
		return mdmboundary.AuthenticateOutcome{}, err
	}
	if err := archiveIssuedRightsForAuthenticate(ctx, tx, channel.DeviceChannelID, now); err != nil {
		return mdmboundary.AuthenticateOutcome{}, err
	}
	if service.requireIssuedIdentity {
		if err := revokeSupersededProfileIdentities(ctx, tx, channel.DeviceChannelID, digest[:], now); err != nil {
			return mdmboundary.AuthenticateOutcome{}, err
		}
	}
	// A User Enrollment has no serial number to record (the guard above refused
	// any claim of one), so its row is never written with an identifier.
	if !channel.IsUserEnrollment() {
		if err := queries.RecordMDMAuthenticateSerial(ctx, mdmdb.RecordMDMAuthenticateSerialParams{DeviceChannelID: channel.DeviceChannelID, SerialNumber: pgconv.EmptyToNullText(message.SerialNumber), UpdatedAt: now}); err != nil {
			return mdmboundary.AuthenticateOutcome{}, err
		}
	}
	if err := invalidateCheckedOutLayerEffectsForChannel(ctx, tx, scope, channel.DeviceChannelID); err != nil {
		return mdmboundary.AuthenticateOutcome{}, err
	}
	if err := oweDeclarativeSyncAfterCheckOut(ctx, tx, channel.DeviceChannelID, producedGeneration); err != nil {
		return mdmboundary.AuthenticateOutcome{}, err
	}
	if _, err := queries.DisableMDMDeviceEnrolmentsForAuthenticate(ctx, mdmdb.DisableMDMDeviceEnrolmentsForAuthenticateParams{DeviceChannelID: channel.DeviceChannelID, LastSeenAt: now, UpdatedAt: now}); err != nil {
		return mdmboundary.AuthenticateOutcome{}, err
	}
	erased, err := eraseAcknowledgedForChannel(ctx, tx, channel.DeviceChannelID)
	if err != nil {
		return mdmboundary.AuthenticateOutcome{}, err
	}
	if err := releaseWithdrawalResultsForChannel(ctx, tx, channel.DeviceChannelID); err != nil {
		return mdmboundary.AuthenticateOutcome{}, err
	}
	if _, err := queries.ClearMDMQueueForAuthenticate(ctx, channel.DeviceChannelID); err != nil {
		return mdmboundary.AuthenticateOutcome{}, err
	}
	if erased {
		if err := forgetErasedEffectsForChannel(ctx, tx, scope, channel.DeviceChannelID); err != nil {
			return mdmboundary.AuthenticateOutcome{}, err
		}
	}
	voided, err := voidReturnToServicePlansForAuthenticate(ctx, tx, channel.DeviceChannelID)
	if err != nil {
		return mdmboundary.AuthenticateOutcome{}, err
	}
	if _, err := queries.DeleteMDMBootstrapEscrowForAuthenticate(ctx, channel.DeviceChannelID); err != nil {
		return mdmboundary.AuthenticateOutcome{}, err
	}
	if _, err := queries.DeleteMDMUnlockEscrowForAuthenticate(ctx, channel.DeviceChannelID); err != nil {
		return mdmboundary.AuthenticateOutcome{}, err
	}
	if _, err := queries.DeleteMDMCertificateAssociationsForAuthenticate(ctx, channel.DeviceChannelID); err != nil {
		return mdmboundary.AuthenticateOutcome{}, err
	}
	if err := recordAuthenticateTarget(ctx, tx, queries, channel.DeviceChannelID, message.Raw, producedGeneration, now); err != nil {
		return mdmboundary.AuthenticateOutcome{}, err
	}
	if err := queries.InsertMDMCertificateAssociation(ctx, mdmdb.InsertMDMCertificateAssociationParams{DeviceChannelID: channel.DeviceChannelID, CertificateSha256: digest[:], CreatedAt: now}); err != nil {
		return mdmboundary.AuthenticateOutcome{}, userEnrollmentFenceRefusal(err)
	}
	outcome.Witness.Generation = producedGeneration
	if operation != nil && operation.challenge != [32]byte{} {
		if _, err = tx.Exec(ctx, `INSERT INTO mdm_ade_bridge_authentications(challenge_sha256,certificate_sha256,device_channel_id,authentication_generation,authenticated_at) VALUES($1,$2,$3,$4,$5)`, operation.challenge[:], digest[:], channel.DeviceChannelID, producedGeneration, now); err != nil {
			return mdmboundary.AuthenticateOutcome{}, err
		}
	}
	if _, err = tx.Exec(ctx, `SET CONSTRAINTS ALL IMMEDIATE`); err != nil {
		return mdmboundary.AuthenticateOutcome{}, err
	}
	if profileReturn != uuid.Nil {
		if err = bindProfileReturn(ctx, tx, profileReturn, digest, producedGeneration); err != nil {
			return mdmboundary.AuthenticateOutcome{}, err
		}
	}
	if err = voided.compare(ctx, tx); err != nil {
		return mdmboundary.AuthenticateOutcome{}, err
	}
	// The new closed owner has the real signed/DER contract. Do not retrofit
	// it onto the legacy non-ADE adapter's existing programmatic contract;
	// that adapter already refuses persisted ADE provenance above.
	if service.adeCore != nil {
		if err = recheckNativeAuthenticate(ctx, tx, channel.DeviceChannelID, certificate.Raw, producedGeneration); err != nil {
			return mdmboundary.AuthenticateOutcome{}, err
		}
	}
	if operation != nil {
		if err = service.recheckCheckinADE(ctx, tx, operation, digest, channel.DeviceChannelID); err != nil {
			return mdmboundary.AuthenticateOutcome{}, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return mdmboundary.AuthenticateOutcome{}, err
	}
	return outcome, nil
}

var authenticateVersion = regexp.MustCompile(`^[0-9]+(\.[0-9]+){0,2}$`)

func recordAuthenticateTarget(ctx context.Context, tx pgx.Tx, queries *mdmdb.Queries, deviceID string, raw []byte, generation pgtype.UUID, now pgtype.Timestamptz) error {
	// Raw includes additional Apple facts not typed by NanoMDM. Bound before parsing.
	if len(raw) == 0 || len(raw) > 1<<20 {
		return nil
	}
	var facts map[string]any
	if err := plist.Unmarshal(raw, &facts); err != nil {
		return nil
	}
	productValue, productPresent := facts["ProductName"]
	modelValue, modelPresent := facts["Model"]
	versionValue, versionPresent := facts["OSVersion"]
	if !productPresent && !modelPresent && !versionPresent {
		return nil
	}
	physical, err := queries.GetMDMPhysicalTargetForUpdate(ctx, deviceID)
	if err != nil {
		return err
	}
	params := mdmdb.RecordMDMAuthenticateTargetParams{DeviceChannelID: deviceID, Platform: physical.Platform, ModelFamily: physical.ModelFamily, ModelIdentifier: physical.ModelIdentifier, OperatingSystem: physical.OperatingSystem, UpdatedAt: now}
	p, family, known := platform.ClassifyModelFamily(physical.ModelFamily.String)
	known = known && physical.Platform.Valid && physical.Platform.String == p
	osName := platform.OperatingSystem(p)
	if physical.ModelIdentifier.Valid && physical.ModelIdentifier.String != "" {
		ip, f, _, ok := platform.ClassifyProduct(physical.ModelIdentifier.String, "")
		known = known && ok && ip == p && f == family
	}
	known = known && (!physical.OperatingSystem.Valid || physical.OperatingSystem.String == "" || physical.OperatingSystem.String == osName)
	if !known {
		params.Platform, params.ModelFamily = pgtype.Text{}, pgtype.Text{}
	} else if physical.OsVersion.Valid && len(physical.OsVersion.String) <= 128 && authenticateVersion.MatchString(physical.OsVersion.String) {
		params.OsVersion = physical.OsVersion
	}
	identityUsable := known
	if productPresent || modelPresent {
		product, productString := productValue.(string)
		model, modelString := modelValue.(string)
		ip, f, identifier, ok := platform.ClassifyProduct(product, model)
		// Only genuine ProductName absence permits the legacy Mac Model fallback.
		ok = ok && (!productPresent || productString && product != "") && (!modelPresent || modelString && len(model) <= 255)
		identityUsable = ok
		if !ok {
			params.Platform, params.ModelFamily, params.OsVersion = pgtype.Text{}, pgtype.Text{}, pgtype.Text{}
		} else {
			unchanged := known && ip == p && f == family && (!physical.ModelIdentifier.Valid || physical.ModelIdentifier.String == "" || physical.ModelIdentifier.String == identifier)
			params.Platform, params.ModelFamily, params.ModelIdentifier = pgconv.EmptyToNullText(ip), pgconv.EmptyToNullText(f), pgconv.EmptyToNullText(identifier)
			osName = platform.OperatingSystem(ip)
			params.OperatingSystem = pgconv.EmptyToNullText(osName)
			if !unchanged {
				params.OsVersion = pgtype.Text{}
			}
		}
	}
	if versionPresent {
		params.OsVersion = pgtype.Text{}
		version, ok := versionValue.(string)
		if identityUsable && ok && len(version) <= 128 && authenticateVersion.MatchString(version) {
			params.OsVersion = pgconv.EmptyToNullText(version)
		}
	}
	if err := queries.RecordMDMAuthenticateTarget(ctx, params); err != nil {
		return err
	}
	if err := validationtarget.ClearUnboundOSObservation(ctx, tx, deviceID); err != nil {
		return err
	}
	if versionPresent && params.OsVersion.Valid {
		return validationtarget.RecordOSObservation(ctx, tx, deviceID, params.OsVersion.String, uuid.UUID(generation.Bytes), "authenticate", uuid.UUID(generation.Bytes), now.Time)
	}
	return nil
}

func (service *PostgresService) AuthorizeCertificate(ctx context.Context, certificate *x509.Certificate, enrolment *mdm.Enrollment) error {
	return service.authorizeCertificate(ctx, certificate, enrolment, false)
}

// AuthorizeTokenUpdate permits the first token before an enrolment row exists.
func (service *PostgresService) AuthorizeTokenUpdate(ctx context.Context, certificate *x509.Certificate, enrolment *mdm.Enrollment) error {
	return service.authorizeCertificate(ctx, certificate, enrolment, true)
}

// AuthorizeSetBootstrapToken permits escrow after Authenticate and before the
// first TokenUpdate creates an enabled enrolment.
func (service *PostgresService) AuthorizeSetBootstrapToken(ctx context.Context, certificate *x509.Certificate, enrolment *mdm.Enrollment) error {
	return service.authorizeCertificate(ctx, certificate, enrolment, true)
}

func (service *PostgresService) authorizeCertificate(ctx context.Context, certificate *x509.Certificate, enrolment *mdm.Enrollment, provisional bool) error {
	if service.pool == nil || certificate == nil || enrolment == nil {
		return ErrUnauthenticated
	}
	channel, err := mdmboundary.ResolveEnrolmentChannel(enrolment)
	if err != nil {
		return ErrUnauthenticated
	}
	digest := sha256.Sum256(certificate.Raw)
	if provisional {
		_, err = mdmdb.New(service.pool).GetMDMAuthenticatedDeviceCertificate(ctx, mdmdb.GetMDMAuthenticatedDeviceCertificateParams{NormalisedID: channel.NormalisedID, DeviceChannelID: channel.DeviceChannelID, CertificateSha256: digest[:]})
	} else {
		_, err = mdmdb.New(service.pool).GetMDMEnrolmentForCertificate(ctx, mdmdb.GetMDMEnrolmentForCertificateParams{NormalisedID: channel.NormalisedID, CertificateSha256: digest[:]})
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrUnauthenticated
	}
	return err
}

// TokenUpdateWithCertificate carries the request signer into the mutation
// transaction. The device-channel lock serializes Authenticate replacement
// through commit, so rights can only come from this exact request identity.
func (service *PostgresService) TokenUpdateWithCertificate(ctx context.Context, certificate *x509.Certificate, message *mdm.TokenUpdate) error {
	if service.escrow != nil {
		return service.tokenUpdateOwned(ctx, certificate, message)
	}
	if message == nil || len(message.UnlockToken) != 0 {
		return mdmboundary.ErrEscrowUnavailable
	}
	if service.pool == nil || certificate == nil || message.Topic == "" || message.PushMagic == "" || len(message.Token) == 0 {
		return ErrInvalidTokenUpdate
	}
	channel, err := mdmboundary.ResolveEnrolmentChannel(&message.Enrollment)
	if err != nil {
		return ErrInvalidTokenUpdate
	}
	tx, err := service.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := mdmboundary.LockEnrolmentChange(ctx, tx, channel.DeviceChannelID); err != nil {
		return err
	}
	if err := requireActiveChannel(ctx, tx, channel.DeviceChannelID); err != nil {
		return err
	}
	queries := mdmdb.New(service.pool).WithTx(tx)
	now := pgconv.Timestamptz(service.now().UTC())
	certificateDigest := sha256.Sum256(certificate.Raw)
	if _, err := mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{DeviceChannelIDs: []string{channel.DeviceChannelID}, CertificateSHA256: [][]byte{certificateDigest[:]}, RequireIssuedIdentity: true}); err != nil {
		if errors.Is(err, mdmboundary.ErrEnrolmentRetired) {
			return ErrUnauthenticated
		}
		return err
	}
	if err := rejectUnconfiguredADE(ctx, tx, certificateDigest[:]); err != nil {
		return err
	}
	// Only the signed, owned TokenUpdate transaction may finish a return.
	if id, err := profileReturnForSigner(ctx, tx, certificateDigest); err != nil {
		return err
	} else if id != uuid.Nil {
		return ErrUnauthenticated
	}
	if err := refuseUserEnrollmentNamespaceCollision(ctx, tx, channel); err != nil {
		return err
	}
	var issuedKind string
	var issuedRights int64
	err = tx.QueryRow(ctx, `
		SELECT rights.rights_kind, rights.rights_mask
		FROM mdm_certificate_auth_associations AS association
		JOIN mdm_scep_identities AS identity
		  ON identity.certificate_sha256 = association.certificate_sha256
		 AND identity.device_channel_id = association.device_channel_id
		JOIN mdm_issued_profile_identities AS issued_identity
		  ON issued_identity.certificate_sha256 = identity.certificate_sha256
		JOIN mdm_issued_profile_rights AS rights
		  ON rights.challenge_sha256 = issued_identity.challenge_sha256
		WHERE association.device_channel_id = $1
		  AND association.certificate_sha256 = $2
		  AND identity.revoked_at IS NULL
		  AND identity.expires_at > clock_timestamp()`, channel.DeviceChannelID, certificateDigest[:]).Scan(&issuedKind, &issuedRights)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrUnauthenticated
	}
	if err != nil {
		return err
	}
	if err := queries.EnsureMDMDevice(ctx, channel.DeviceChannelID); err != nil {
		return err
	}
	physical, err := queries.GetMDMPhysicalTargetForUpdate(ctx, channel.DeviceChannelID)
	if err != nil {
		return err
	}
	if err := refuseUnsupportedAppleFamilyChannel(physical.Platform.String, channel); err != nil {
		return err
	}
	if channel.UserChannelID != "" {
		var priorCreated pgtype.Timestamptz
		priorErr := tx.QueryRow(ctx, `SELECT created_at FROM mdm_users WHERE user_channel_id=$1`, channel.UserChannelID).Scan(&priorCreated)
		if priorErr != nil && !errors.Is(priorErr, pgx.ErrNoRows) {
			return priorErr
		}
		created, userErr := queries.UpsertMDMUser(ctx, mdmdb.UpsertMDMUserParams{UserChannelID: channel.UserChannelID, DeviceChannelID: channel.DeviceChannelID, ShortName: pgconv.EmptyToNullText(message.UserShortName), LongName: pgconv.EmptyToNullText(message.UserLongName), UpdatedAt: now})
		if userErr != nil {
			return userErr
		}
		if !finiteProducerTime(created) || priorErr == nil && !created.Time.Equal(priorCreated.Time) {
			return ErrUnauthenticated
		}
	}
	choice := pgconv.UUID(uuid.New())
	var previousID pgtype.UUID
	var previousCreated pgtype.Timestamptz
	var previousTally int32
	priorErr := tx.QueryRow(ctx, `SELECT id,created_at,token_update_tally FROM mdm_enrolments WHERE normalised_id=$1`, channel.NormalisedID).Scan(&previousID, &previousCreated, &previousTally)
	if priorErr != nil && !errors.Is(priorErr, pgx.ErrNoRows) {
		return priorErr
	}
	if priorErr == nil {
		choice = previousID
	}
	updated, err := queries.UpsertMDMEnrolmentTokenUpdate(ctx, mdmdb.UpsertMDMEnrolmentTokenUpdateParams{
		ID: choice, NormalisedID: channel.NormalisedID, DeviceChannelID: channel.DeviceChannelID, UserChannelID: pgconv.EmptyToNullText(channel.UserChannelID), EnrolmentType: channel.Type,
		Topic: pgconv.EmptyToNullText(message.Topic), PushMagic: pgconv.EmptyToNullText(message.PushMagic), TokenHex: pgconv.EmptyToNullText(message.Token.String()), LastSeenAt: now,
		AccessRights: []byte("[]"), ServerCapabilities: []byte("[]"), DdmClientCapabilities: []byte("{}"), UpdatedAt: now,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrUnauthenticated
		}
		return userEnrollmentFenceRefusal(err)
	}
	if !nonzeroProducerID(updated.ID) || updated.ID != choice || !finiteProducerTime(updated.CreatedAt) || updated.TokenUpdateTally != previousTally+1 || priorErr == nil && !updated.CreatedAt.Time.Equal(previousCreated.Time) {
		return ErrUnauthenticated
	}
	// Kind and mask are immutable provenance from the profile this exact
	// request identity was issued. Later TokenUpdates never replace them. The
	// database refuses a fixed User Enrolment kind on any other target.
	if _, err := tx.Exec(ctx, `
	INSERT INTO mdm_issued_access_rights (enrolment_id, rights_kind, rights_mask, issued_at)
	VALUES ($1, $2, $3, $4)
	ON CONFLICT (enrolment_id) DO NOTHING`, updated.ID, issuedKind, issuedRights, now); err != nil {
		return userEnrollmentFenceRefusal(err)
	}
	if updated.TokenUpdateTally == 1 {
		enrolment := uuid.UUID(updated.ID.Bytes)
		if err := inventory.EnqueueEnrolmentInformation(ctx, tx, enrolment, now.Time); err != nil {
			return err
		}
		if priorErr == nil {
			if err := wakeStandingLayerAssignments(ctx, tx, enrolment); err != nil {
				return err
			}
			if err := wakeOwedDeclarativeSync(ctx, tx, enrolment); err != nil {
				return err
			}
		}
	}
	return tx.Commit(ctx)
}

func lockMDMDeviceChannel(ctx context.Context, tx pgx.Tx, deviceChannelID string) error {
	if err := mdmboundary.LockDeviceChannel(ctx, tx, deviceChannelID); err != nil {
		return err
	}
	return requireActiveChannel(ctx, tx, deviceChannelID)
}

func requireActiveChannel(ctx context.Context, tx pgx.Tx, deviceChannelID string) error {
	if err := mdmboundary.RequireActiveDeviceChannel(ctx, tx, deviceChannelID); err != nil {
		if errors.Is(err, mdmboundary.ErrEnrolmentRetired) {
			return ErrUnauthenticated
		}
		return err
	}
	return nil
}

func bindFreshMDMIdentityForAuthenticate(ctx context.Context, tx pgx.Tx, deviceChannelID string, certificateDigest []byte) (bool, error) {
	var accepted bool
	err := tx.QueryRow(ctx, `
		UPDATE mdm_scep_identities AS identity
		SET device_channel_id = $1
		WHERE identity.certificate_sha256 = $2
		  AND identity.revoked_at IS NULL
		  AND identity.expires_at > clock_timestamp()
		  AND EXISTS (
		      SELECT 1 FROM mdm_issued_profile_identities AS issued
		      WHERE issued.certificate_sha256 = identity.certificate_sha256
		  )
		  AND (
		      identity.device_channel_id IS NULL
		      OR (
		          identity.device_channel_id = $1
		          AND EXISTS (
		              SELECT 1 FROM mdm_certificate_auth_associations AS association
		              WHERE association.device_channel_id = $1
		                AND association.certificate_sha256 = identity.certificate_sha256
		          )
		          AND NOT EXISTS (
		              SELECT 1
		              FROM mdm_issued_access_rights AS rights
		              JOIN mdm_enrolments AS enrolment ON enrolment.id = rights.enrolment_id
		              WHERE enrolment.device_channel_id = $1
		          )
		      )
		  )
		RETURNING true`, deviceChannelID, certificateDigest).Scan(&accepted)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return accepted, err
}

func archiveIssuedRightsForAuthenticate(ctx context.Context, tx pgx.Tx, deviceChannelID string, archivedAt pgtype.Timestamptz) error {
	return mdmboundary.ArchiveIssuedRights(ctx, tx, deviceChannelID, archivedAt.Time)
}

func revokeSupersededProfileIdentities(ctx context.Context, tx pgx.Tx, deviceChannelID string, incomingDigest []byte, revokedAt pgtype.Timestamptz) error {
	_, err := tx.Exec(ctx, `
		UPDATE mdm_scep_identities AS identity
		SET revoked_at = $3
		WHERE identity.certificate_sha256 <> $2
		  AND identity.revoked_at IS NULL
		  AND EXISTS (
		      SELECT 1
		      FROM mdm_issued_profile_identities AS candidate
		      WHERE candidate.certificate_sha256 = identity.certificate_sha256
		        AND candidate.challenge_sha256 IN (
		            SELECT current_identity.challenge_sha256
		            FROM mdm_certificate_auth_associations AS association
		            JOIN mdm_issued_profile_identities AS current_identity
		              ON current_identity.certificate_sha256 = association.certificate_sha256
		            WHERE association.device_channel_id = $1
		        )
		  )`, deviceChannelID, incomingDigest, revokedAt)
	return err
}

func (*PostgresService) CheckOut(context.Context, *mdm.CheckOut) error { return ErrUnauthenticated }

func (service *PostgresService) CheckOutWithCertificate(ctx context.Context, witness *x509.Certificate, message *mdm.CheckOut) error {
	if service.pool == nil || witness == nil || message == nil {
		return ErrUnauthenticated
	}
	der := append([]byte(nil), witness.Raw...)
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		return ErrUnauthenticated
	}
	channel, err := mdmboundary.ResolveEnrolmentChannel(&message.Enrollment)
	if err != nil {
		return ErrUnauthenticated
	}
	digest := sha256.Sum256(der)
	if service.adeCore != nil {
		operation, discoverErr := readCheckinADE(ctx, service.pool, digest)
		if discoverErr != nil {
			return discoverErr
		}
		if operation.challenge != [32]byte{} {
			if channel.Type != "device" || channel.UserChannelID != "" {
				return ErrUnauthenticated
			}
			return service.checkOutADE(ctx, operation, digest, der, channel.DeviceChannelID)
		}
	}
	id, err := mdmdb.New(service.pool).GetMDMEnabledEnrolmentIDByNormalisedID(ctx, channel.NormalisedID)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrUnauthenticated
	}
	if err != nil {
		return errors.Join(mdmboundary.ErrEnrolmentFenceUnavailable, err)
	}
	tx, err := service.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return errors.Join(mdmboundary.ErrEnrolmentFenceUnavailable, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := mdmboundary.LockCheckOutChange(ctx, tx, channel.DeviceChannelID); err != nil {
		return err
	}
	var currentChannel string
	if err := tx.QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, id).Scan(&currentChannel); err != nil {
		return errors.Join(mdmboundary.ErrEnrolmentFenceUnavailable, err)
	}
	if currentChannel != channel.DeviceChannelID {
		return mdmboundary.ErrEnrolmentFenceUnavailable
	}
	scope, err := mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{uuid.UUID(id.Bytes)}, CertificateSHA256: [][]byte{digest[:]}, RequireIssuedIdentity: service.requireIssuedIdentity})
	if errors.Is(err, mdmboundary.ErrEnrolmentRetired) {
		return ErrUnauthenticated
	}
	if err != nil {
		return errors.Join(mdmboundary.ErrEnrolmentFenceUnavailable, err)
	}
	// Never let unconfigured or newly discovered ADE provenance fall through
	// to the manual disable path.
	if err = rejectUnconfiguredADE(ctx, tx, digest[:]); err != nil {
		return err
	}
	params := mdmdb.GetMDMCheckOutSignerParams{EnrolmentID: id, NormalisedID: channel.NormalisedID, DeviceChannelID: channel.DeviceChannelID, UserChannelID: pgconv.EmptyToNullText(channel.UserChannelID), EnrolmentType: channel.Type, CertificateSha256: digest[:], CertificateDer: der, RequireIssuedIdentity: service.requireIssuedIdentity}
	queries := mdmdb.New(tx)
	validTime := func() bool {
		now := service.now()
		return !now.Before(certificate.NotBefore) && now.Before(certificate.NotAfter)
	}
	if !validTime() {
		return ErrUnauthenticated
	}
	if _, err := queries.GetMDMCheckOutSigner(ctx, params); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrUnauthenticated
		}
		return err
	}
	checkedOutAt := pgconv.Timestamptz(service.now().UTC())
	updated, err := queries.DisableMDMEnrolmentForCheckOut(ctx, mdmdb.DisableMDMEnrolmentForCheckOutParams{EnrolmentID: id, NormalisedID: channel.NormalisedID, DeviceChannelID: channel.DeviceChannelID, UserChannelID: pgconv.EmptyToNullText(channel.UserChannelID), EnrolmentType: channel.Type, CertificateSha256: digest[:], CertificateDer: der, RequireIssuedIdentity: service.requireIssuedIdentity, UpdatedAt: checkedOutAt})
	if err != nil {
		return err
	}
	if updated != 1 {
		return ErrUnauthenticated
	}
	// Only this signed transition is evidence of a manual CheckOut. Owner
	// release and retirement also disable the row, and ADE has its own event.
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_signed_checkout_events(enrolment_id, occurred_at) VALUES ($1, $2)`, id, checkedOutAt); err != nil {
		return err
	}
	if err := invalidateCheckedOutLayerEffects(ctx, tx, scope, uuid.UUID(id.Bytes)); err != nil {
		return err
	}
	if !validTime() {
		return ErrUnauthenticated
	}
	if _, err := queries.GetMDMCheckOutSignerAfterMutation(ctx, mdmdb.GetMDMCheckOutSignerAfterMutationParams(params)); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrUnauthenticated
		}
		return err
	}
	return tx.Commit(ctx)
}

func (*PostgresService) SetBootstrapToken(context.Context, *mdm.SetBootstrapToken) error {
	return ErrUnauthenticated
}

func (*PostgresService) GetBootstrapToken(context.Context, *mdm.GetBootstrapToken) ([]byte, error) {
	return nil, ErrUnauthenticated
}

func (*PostgresService) GetToken(context.Context, *mdm.GetToken) ([]byte, error) { return nil, nil }

type declarationAdmissionKey struct{}

type declarationAdmission struct {
	enrolment  uuid.UUID
	generation uuid.UUID
	recordSent func(context.Context)
}

// Use the same admission predicate as AuthorizeCertificate. Observe the
// generation in the same snapshot as admission, not in a later service read:
// even the same certificate can Authenticate again while the fetch waits.
func (service *PostgresService) authorizeConfigurationFetch(ctx context.Context, certificate *x509.Certificate, enrolment *mdm.Enrollment) (declarationAdmission, error) {
	if service.pool == nil || certificate == nil || enrolment == nil {
		return declarationAdmission{}, ErrUnauthenticated
	}
	channel, err := mdmboundary.ResolveEnrolmentChannel(enrolment)
	if err != nil {
		return declarationAdmission{}, ErrUnauthenticated
	}
	digest := sha256.Sum256(certificate.Raw)
	var admission declarationAdmission
	err = pgx.BeginTxFunc(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		id, err := mdmdb.New(tx).GetMDMEnrolmentForCertificate(ctx, mdmdb.GetMDMEnrolmentForCertificateParams{NormalisedID: channel.NormalisedID, CertificateSha256: digest[:]})
		if err != nil {
			return err
		}
		generation, err := mdmboundary.ReadAuthenticationGeneration(ctx, tx, channel.DeviceChannelID)
		if err != nil {
			return err
		}
		admission.enrolment = uuid.UUID(id.Bytes)
		if generation.Valid {
			admission.generation = uuid.UUID(generation.Bytes)
		}
		return nil
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return declarationAdmission{}, ErrUnauthenticated
	}
	return admission, err
}

func (service *PostgresService) DeclarativeManagement(ctx context.Context, enrolment *mdm.Enrollment, endpoint string, data []byte) ([]byte, string, error) {
	if endpoint == "status" {
		return nil, "", ErrUnauthenticated
	}
	return service.DeclarativeManagementWithCertificate(ctx, nil, enrolment, endpoint, data)
}

func (service *PostgresService) DeclarativeManagementWithCertificate(ctx context.Context, certificate *x509.Certificate, enrolment *mdm.Enrollment, endpoint string, data []byte) ([]byte, string, error) {
	var der []byte
	if certificate != nil {
		der = append([]byte(nil), certificate.Raw...)
	}
	if endpoint == "status" && len(der) == 0 {
		return nil, "", ErrUnauthenticated
	}
	if service.declarative == nil {
		return nil, "", nil
	}
	if service.pool == nil || enrolment == nil {
		return nil, "", errors.New("declarative check-in storage is unavailable")
	}
	channel, err := mdmboundary.ResolveEnrolmentChannel(enrolment)
	if err != nil {
		return nil, "", err
	}
	admission, _ := ctx.Value(declarationAdmissionKey{}).(*declarationAdmission)
	var deferDispatch func(func(context.Context))
	if admission == nil {
		id, err := mdmdb.New(service.pool).GetMDMEnabledEnrolmentIDByNormalisedID(ctx, channel.NormalisedID)
		if err != nil {
			return nil, "", err
		}
		admission = &declarationAdmission{enrolment: uuid.UUID(id.Bytes)}
	} else {
		deferDispatch = func(record func(context.Context)) { admission.recordSent = record }
	}
	// A DeclarativeManagement check-in (tokens, declaration fetch or status
	// report) is device contact, as a command poll is: it counts for last
	// contact and for contact after an accepted push, even when the report
	// is later refused.
	if err := command.RecordConnect(ctx, service.pool, admission.enrolment, service.now()); err != nil {
		return nil, "", err
	}
	response, err := service.declarative.Serve(ctx, declarative.Request{
		EnrolmentID: admission.enrolment, Channel: channel, Endpoint: endpoint, Data: append([]byte(nil), data...), SignerCertificateDER: der,
		RequireIssuedIdentity: service.requireIssuedIdentity, AuthenticationGeneration: admission.generation, DeferDispatch: deferDispatch,
	})
	return response.Body, response.ContentType, err
}

func escrowParams(id uuid.UUID, deviceChannelID, kind string, sealed mdmboundary.EscrowCiphertext, now pgtype.Timestamptz) (mdmdb.UpsertMDMDeviceEscrowParams, error) {
	if sealed.DEKGeneration != 1 || sealed.AADVersion != 1 {
		return mdmdb.UpsertMDMDeviceEscrowParams{}, mdmboundary.ErrEscrowUnavailable
	}
	return mdmdb.UpsertMDMDeviceEscrowParams{
		ID:              pgconv.UUID(id),
		DeviceChannelID: deviceChannelID,
		TokenKind:       kind,
		DekGeneration:   int32(sealed.DEKGeneration), // #nosec G115 -- the equality check above proves the value is 1.
		AadVersion:      int16(sealed.AADVersion),    // #nosec G115 -- the equality check above proves the value is 1.
		Nonce:           sealed.Nonce,
		Ciphertext:      sealed.Ciphertext,
		Tag:             sealed.Tag,
		UpdatedAt:       now,
	}, nil
}

// Stable UUIDs bind the encryption manager to the actual row identity across
// token replacement. The purpose separates bootstrap and unlock on one device.
func escrowRecordID(kind, deviceChannelID string) uuid.UUID {
	return uuid.NewHash(sha256.New(), uuid.NameSpaceURL, []byte("https://brewmdm.app/mdm/escrow/"+kind+"/"+deviceChannelID), 8)
}

// enrolmentForVerifiedClient resolves the device channel of an issued TLS
// identity for logging only. A body we cannot read says nothing about a user
// channel. A missing, expired, retired or unbound identity stays anonymous.
func (service *PostgresService) enrolmentForVerifiedClient(ctx context.Context, certificate *x509.Certificate) uuid.UUID {
	if service.pool == nil || certificate == nil || len(certificate.Raw) == 0 {
		return uuid.Nil
	}
	digest := sha256.Sum256(certificate.Raw)
	queries := mdmdb.New(service.pool)
	channel, err := queries.GetMDMSCEPIdentity(ctx, digest[:])
	if err != nil || !channel.Valid || channel.String == "" {
		return uuid.Nil
	}
	id, err := queries.GetMDMEnrolmentForCertificate(ctx, mdmdb.GetMDMEnrolmentForCertificateParams{NormalisedID: channel.String, CertificateSha256: digest[:]})
	if err != nil || !id.Valid {
		return uuid.Nil
	}
	return uuid.UUID(id.Bytes)
}
