package servicecert

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/configvariable"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// Capabilities. The configuration holds the CA challenge, so saving and
// reading one needs the administrative endpoint-secret custody capability, and
// saving in a browser also needs a confirmed Owner or Admin session. Queueing a
// delivery or recording a revocation needs operations.create and administrative
// authority, with no proof-age window (owner decision P4, #1550).
const (
	configurationCapability = authz.EndpointSecretsManage
	deliveryCapability      = authz.OperationsCreate
)

// PlaceholderBody is the only body a service-certificate InstallProfile ever
// stores. The command queue materialises the real profile at delivery.
var PlaceholderBody = []byte("BREWMDM-SEALED:InstallProfile")

// Custody opens the sealed challenge and the assigned user's verified contact.
// internal/crypto.InstanceDEKManager implements it.
type Custody interface {
	configvariable.EmailOpener
	SealMDMServiceCertificateChallenge(context.Context, string, []byte) (brewcrypto.SealedMDMServiceCertificateChallenge, error)
	OpenMDMServiceCertificateChallenge(context.Context, string, brewcrypto.SealedMDMServiceCertificateChallenge) ([]byte, error)
}

// Service stores configurations and queues, reconciles and renews deliveries.
type Service struct {
	pool           *pgxpool.Pool
	custody        Custody
	limits         adminapi.ServiceCertificateLimits
	instanceOrigin string
	builtIn        *BuiltInCA
	// installRight is the issued-rights bit a device channel needs for
	// InstallProfile, derived from the generated schema.
	installRight int64
}

// NewService wires the service; all dependencies are required.
func NewService(pool *pgxpool.Pool, custody Custody, limits adminapi.ServiceCertificateLimits, instanceOrigin string) (*Service, error) {
	if pool == nil || custody == nil || limits.RequestBytes == 0 || limits.CommandTTLSeconds == 0 || instanceOrigin == "" {
		return nil, errors.New("service certificate dependencies are required")
	}
	// The renewal sweep filters on one bit for every platform, so the generated
	// schema must map InstallProfile to the same bit on each of them.
	installRight := int64(0)
	for _, target := range SaveTargets() {
		right, err := schema.RequiredAccessRight("InstallProfile", target)
		if err != nil {
			return nil, err
		}
		bit := int64(0)
		for index := range 62 {
			if schema.AllowsAccessRight(int64(1)<<index, right) {
				bit = int64(1) << index
				break
			}
		}
		if bit == 0 || installRight != 0 && bit != installRight {
			return nil, errors.New("service certificate install right is unmapped")
		}
		installRight = bit
	}
	return &Service{pool: pool, custody: custody, limits: limits, instanceOrigin: instanceOrigin, installRight: installRight}, nil
}

// Limits exposes the bounds the routes enforce on request size.
func (s *Service) Limits() adminapi.ServiceCertificateLimits { return s.limits }

func sessionIdentity(session auth.Session) (uuid.UUID, uuid.UUID, bool) {
	actor, actorErr := canonicalid.Read(session.UserID)
	sessionID, sessionErr := canonicalid.Read(session.ID)
	ok := session.Scope == auth.GeneralSession && actorErr == nil && sessionErr == nil && actor.String() == session.UserID && sessionID.String() == session.ID
	return actor, sessionID, ok
}

// authority is the session authority a service certificate operation needs.
type authority int

const (
	// readAuthority is the capability read; an agent grant may hold it.
	readAuthority authority = iota
	// routineNativeAuthority is a write by an Owner or Admin on the signed-in
	// session: deliveries and revocations (owner decision P4, #1550).
	routineNativeAuthority
	// stepUpNativeAuthority adds the passkey window: a configuration save
	// seals the SCEP challenge or ACME client identifier, or binds the sealed
	// one to the new settings, so it is a secret-bearing upload and keeps the
	// step-up (owner decision P4, #1550).
	stepUpNativeAuthority
)

func authorize(ctx context.Context, tx pgx.Tx, session auth.Session, capability authz.Capability, mode authority) (uuid.UUID, time.Time, error) {
	if session.AgentGrant != nil {
		if err := auth.RequireAgentGrant(ctx, tx, session, capability, mode != readAuthority); err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return uuid.Nil, time.Time{}, ErrForbidden
			}
			return uuid.Nil, time.Time{}, ErrUnavailable
		}
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return uuid.Nil, time.Time{}, ErrUnavailable
		}
		return uuid.MustParse(session.UserID), now, nil
	}
	actor, sessionID, ok := sessionIdentity(session)
	if !ok {
		return uuid.Nil, time.Time{}, ErrForbidden
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return uuid.Nil, time.Time{}, ErrUnavailable
	}
	// The native predicate takes the principal's row locks first; the
	// capability check then reads under the same locks.
	switch mode {
	case stepUpNativeAuthority:
		if auth.RequireFreshNativeAdministrativeSession(ctx, tx, actor, sessionID, now) != nil {
			return uuid.Nil, time.Time{}, ErrForbidden
		}
		err = auth.RequireFreshSessionCapability(ctx, tx, actor, sessionID, now, capability)
	case routineNativeAuthority:
		if auth.RequireNativeAdministrativeSession(ctx, tx, actor, sessionID, now) != nil {
			return uuid.Nil, time.Time{}, ErrForbidden
		}
		err = auth.RequireRoutineSessionCapability(ctx, tx, actor, sessionID, now, capability)
	default:
		err = auth.RequireSessionCapabilityRead(ctx, tx, actor, sessionID, now, capability)
	}
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return uuid.Nil, time.Time{}, ErrForbidden
	}
	if err != nil {
		return uuid.Nil, time.Time{}, ErrUnavailable
	}
	return actor, now, nil
}

func recheckCertificateAgent(ctx context.Context, tx pgx.Tx, session auth.Session, capability authz.Capability, mode authority) error {
	if session.AgentGrant == nil {
		return nil
	}
	_, _, err := authorize(ctx, tx, session, capability, mode)
	return err
}

func appendAudit(ctx context.Context, tx pgx.Tx, entry audit.Entry, err error) error {
	if err != nil || audit.NewPostgresAppender().Append(ctx, tx, entry) != nil {
		return ErrUnavailable
	}
	return nil
}

// decodeSettings reads a stored settings document strictly.
func decodeSettings(raw []byte) (Settings, error) {
	var settings Settings
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&settings) != nil {
		return Settings{}, ErrUnavailable
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return Settings{}, ErrUnavailable
	}
	return settings, nil
}

// Summary is the value-free projection of a configuration revision. It never
// carries the challenge; ChallengeConfigured only states that one is held.
type Summary struct {
	ID                string `json:"id"`
	Slug              string `json:"slug"`
	Revision          int64  `json:"revision"`
	ProfileIdentifier string `json:"profileIdentifier"`
	// Channel is the MDM channel the latest revision is delivered on:
	// ChannelDevice or ChannelUser.
	Channel             string           `json:"channel"`
	Settings            Settings         `json:"settings"`
	ChallengeConfigured bool             `json:"challengeConfigured"`
	RecoveryBoundary    string           `json:"recoveryBoundary,omitempty"`
	UpdatedAt           time.Time        `json:"updatedAt"`
	Deliveries          []Delivery       `json:"deliveries"`
	GroupAssignment     *GroupAssignment `json:"groupAssignment,omitempty"`
}

// Delivery states a configuration's current status on one enrolment. A
// user-channel delivery's EnrolmentID is the user-channel enrolment;
// DeviceEnrolmentID is the device enrolment of the same Mac.
type Delivery struct {
	EnrolmentID       string     `json:"enrolmentId"`
	DeviceName        string     `json:"deviceName,omitempty"`
	ObservedAt        *time.Time `json:"observedAt,omitempty"`
	Channel           string     `json:"channel"`
	DeviceEnrolmentID string     `json:"deviceEnrolmentId,omitempty"`
	State             string     `json:"state"`
	Generation        int        `json:"generation"`
	Revision          int64      `json:"revision"`
	InstalledRevision int64      `json:"installedRevision,omitempty"`
	InstalledAt       *time.Time `json:"installedAt,omitempty"`
	RenewalDueAt      *time.Time `json:"renewalDueAt,omitempty"`
	ExpiresAt         *time.Time `json:"expiresAt,omitempty"`
	// NextRetryAt is the earliest time the sweep can retry a failed action.
	NextRetryAt *time.Time `json:"nextRetryAt,omitempty"`
	// OutstandingBuiltIn reports issuance independently of installation.
	OutstandingBuiltIn bool `json:"outstandingBuiltIn,omitempty"`
	// RevokedAt is when an Owner revoked built-in leaves or recorded an external revocation.
	RevokedAt *time.Time `json:"revokedAt,omitempty"`
	// AcknowledgementRequired states that delivering the latest revision to
	// this device leaves the recovery boundary its installed revision declared,
	// so the Deliver request must carry a fresh acknowledgement.
	AcknowledgementRequired bool `json:"acknowledgementRequired,omitempty"`
}

// Delivery states.
const (
	StateInstallPending = "install-pending"
	StateInstalled      = "installed"
	StateInstallFailed  = "install-failed"
	StateRenewalDue     = "renewal-due"
	StateRenewalPending = "renewal-pending"
	StateRenewalFailed  = "renewal-failed"
	// StateIssuerUnavailable is a latest delivery the device failed because
	// the external CA could not be reached or gave no usable answer.
	StateIssuerUnavailable = "issuer-unavailable"
	StateExpired           = "expired"
	// StateRevoked covers issued built-in and installed external certificates.
	// A revoked certificate is not renewed automatically; the Owner delivers
	// again.
	StateRevoked           = "revoked"
	StateAwaitingInstall   = "awaiting-install"
	StateWaitingForChannel = "waiting-for-channel"
	StateWithdrawalPending = "withdrawal-pending"
	StateWithdrawalFailed  = "withdrawal-failed"
	StateWithdrawn         = "withdrawn"
	StateWithdrawalHeld    = "withdrawal-held"
)

// Save stores a new immutable revision of the configuration named slug,
// creating it if needed. A new challenge is sealed outside every transaction
// under a fresh record id; without one the revision keeps the current
// challenge reference.
func (s *Service) Save(ctx context.Context, session auth.Session, slug string, input Input) (Summary, error) {
	defer clear(input.Challenge)
	if s == nil || !ValidSlug(slug, s.limits) {
		return Summary{}, ErrInvalid
	}
	if input.BuiltIn {
		if s.builtIn == nil || input.CAURL != "" && input.CAURL != s.builtIn.deviceOrigin+input.builtInPath() {
			return Summary{}, ErrInvalid
		}
		if input.IssuerProtocol() == IssuerACME && s.builtIn.acme == nil {
			return Summary{}, ErrUnavailable
		}
		input.CAURL = s.builtIn.deviceOrigin + input.builtInPath()
		input.IssuerOwner = "BrewMDM"
	}
	groups, err := parseGroupIDs(input.GroupIDs)
	if err != nil {
		return Summary{}, err
	}
	if err := Validate(input.Settings, s.limits, s.instanceOrigin); err != nil {
		return Summary{}, err
	}
	// The generated schema must admit every payload for a Mac and an iPhone
	// device channel, or for the macOS user channel; a delivery checks again
	// against its actual target.
	for _, target := range SaveTargetsFor(input.Settings) {
		if !renders(slug, input.Settings, DeviceFacts{EnrolmentID: "x", SerialNumber: "x", HardwareUDID: "x", UserShortName: "x", UserEmail: "x@example.invalid"}, target) {
			return Summary{}, ErrInvalid
		}
	}
	settingsJSON, err := json.Marshal(input.Settings)
	if err != nil || uint64(len(settingsJSON)) > s.limits.SettingsBytes {
		return Summary{}, ErrInvalid
	}
	for range 8 {
		var exists bool
		var expected int64
		var previous *Settings
		if err := store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
			if _, _, err := authorize(ctx, tx, session, configurationCapability, stepUpNativeAuthority); err != nil {
				return err
			}
			var count int64
			err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_service_certificate_configurations WHERE slug=$1),
COALESCE((SELECT MAX(r.revision) FROM mdm_service_certificate_revisions r JOIN mdm_service_certificate_configurations c ON c.id=r.configuration_id WHERE c.slug=$1),0)+1,
(SELECT COUNT(*) FROM mdm_service_certificate_configurations)`, slug).Scan(&exists, &expected, &count)
			if err != nil {
				return ErrUnavailable
			}
			if !exists && count >= 0 && uint64(count) >= s.limits.Configurations { // #nosec G115 -- count is a non-negative COUNT(*).
				return ErrLimit
			}
			if expected > 1 {
				var raw []byte
				if err := tx.QueryRow(ctx, `SELECT r.settings FROM mdm_service_certificate_revisions r JOIN mdm_service_certificate_configurations c ON c.id=r.configuration_id WHERE c.slug=$1 AND r.revision=$2`, slug, expected-1).Scan(&raw); err != nil {
					return ErrUnavailable
				}
				settings, err := decodeSettings(raw)
				if err != nil {
					return err
				}
				previous = &settings
			}
			return nil
		}); err != nil {
			return Summary{}, err
		}
		// The previous revision read here is the one insertRevision appends to:
		// a concurrent save moves the revision and this loop reads it again.
		if err := ValidateInput(input, previous, s.limits, s.instanceOrigin); err != nil {
			return Summary{}, err
		}
		challengeID := uuid.Nil
		var sealed brewcrypto.SealedMDMServiceCertificateChallenge
		if len(input.Challenge) > 0 {
			challengeID = uuid.New()
			sealed, err = s.custody.SealMDMServiceCertificateChallenge(ctx, challengeID.String(), input.Challenge)
			if err != nil {
				return Summary{}, ErrUnavailable
			}
		}
		summary, err := s.insertRevision(ctx, session, slug, expected, settingsJSON, challengeID, sealed, groups)
		if errors.Is(err, errRevisionMoved) {
			continue
		}
		return summary, err
	}
	return Summary{}, ErrUnavailable
}

var errRevisionMoved = errors.New("service certificate revision moved")

func (s *Service) insertRevision(ctx context.Context, session auth.Session, slug string, expected int64, settingsJSON []byte, challengeID uuid.UUID, sealed brewcrypto.SealedMDMServiceCertificateChallenge, groups []uuid.UUID) (Summary, error) {
	var summary Summary
	err := store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		actor, now, err := authorize(ctx, tx, session, configurationCapability, stepUpNativeAuthority)
		if err != nil {
			return err
		}
		if groups != nil {
			if _, _, err := authorize(ctx, tx, session, deliveryCapability, routineNativeAuthority); err != nil {
				return err
			}
			var found int
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM device_groups WHERE id=ANY($1::uuid[])`, groups).Scan(&found); err != nil {
				return ErrUnavailable
			}
			if found != len(groups) {
				return ErrTarget
			}
		}
		if expected == 1 {
			// Creating a configuration serialises on one advisory lock and
			// recounts under it, so concurrent saves of new names cannot pass
			// the limit together.
			if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('mdm_service_certificate_configurations'))`); err != nil {
				return ErrUnavailable
			}
			var count int64
			var exists bool
			if err := tx.QueryRow(ctx, `SELECT COUNT(*),EXISTS(SELECT 1 FROM mdm_service_certificate_configurations WHERE slug=$1) FROM mdm_service_certificate_configurations`, slug).Scan(&count, &exists); err != nil {
				return ErrUnavailable
			}
			if !exists && count >= 0 && uint64(count) >= s.limits.Configurations { // #nosec G115 -- count is a non-negative COUNT(*).
				return ErrLimit
			}
			if _, err := tx.Exec(ctx, `INSERT INTO mdm_service_certificate_configurations(id,slug,created_by_user_id,created_at) VALUES($1,$2,$3,$4) ON CONFLICT (slug) DO NOTHING`, uuid.New(), slug, actor, now); err != nil {
				return ErrUnavailable
			}
		}
		var configurationID uuid.UUID
		if err := tx.QueryRow(ctx, `SELECT id FROM mdm_service_certificate_configurations WHERE slug=$1`, slug).Scan(&configurationID); err != nil {
			return ErrUnavailable
		}
		var next int64
		var current *uuid.UUID
		if err := tx.QueryRow(ctx, `SELECT COALESCE(MAX(revision),0)+1,(SELECT challenge_id FROM mdm_service_certificate_revisions WHERE configuration_id=$1 ORDER BY revision DESC LIMIT 1) FROM mdm_service_certificate_revisions WHERE configuration_id=$1`, configurationID).Scan(&next, &current); err != nil {
			return ErrUnavailable
		}
		if next != expected {
			return errRevisionMoved
		}
		settings, err := decodeSettings(settingsJSON)
		if err != nil {
			return err
		}
		issuer := "external"
		replaced := challengeID != uuid.Nil
		if settings.BuiltIn {
			var ready bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM mdm_service_ca_issuers WHERE state='active')`).Scan(&ready); err != nil || !ready {
				return ErrUnavailable
			}
			issuer = "built-in"
		} else if replaced {
			if _, err := tx.Exec(ctx, `INSERT INTO mdm_service_certificate_challenges(id,dek_generation,aad_version,nonce,ciphertext,tag,created_by_user_id,created_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`,
				challengeID, int32(sealed.DEKGeneration), int16(sealed.AADVersion), sealed.Nonce, sealed.Ciphertext, sealed.Tag, actor, now); err != nil { // #nosec G115 -- the table checks both equal 1.
				return ErrUnavailable
			}
		} else {
			if current == nil {
				return ErrInvalid
			}
			challengeID = *current
		}
		// The (configuration, revision) key serialises concurrent saves: the
		// loser sees a unique violation, rolls back and seals again.
		if _, err := tx.Exec(ctx, `INSERT INTO mdm_service_certificate_revisions(configuration_id,revision,challenge_id,settings,created_by_user_id,created_at,group_ids,issuer) VALUES($1,$2,NULLIF($3::uuid,'00000000-0000-0000-0000-000000000000'),$4,$5,$6,$7,$8)`,
			configurationID, next, challengeID, settingsJSON, actor, now, groups, issuer); err != nil {
			if uniqueViolation(err) {
				return errRevisionMoved
			}
			return ErrUnavailable
		}
		entry, entryErr := audit.NewMDMServiceCertificateConfigurationSavedEvent(actor.String(), configurationID.String(), next, replaced)
		if err := appendAudit(ctx, tx, entry, entryErr); err != nil {
			return err
		}
		summary = Summary{ID: configurationID.String(), Slug: slug, Revision: next, ProfileIdentifier: ProfileIdentifier(slug), Channel: settings.DeliveryChannel(), Settings: settings,
			ChallengeConfigured: !settings.BuiltIn, RecoveryBoundary: settings.RecoveryBoundary(), UpdatedAt: now.UTC(), Deliveries: []Delivery{}}
		summary.GroupAssignment, err = readGroupAssignment(ctx, tx, configurationID)
		if err != nil {
			return err
		}
		if groups != nil {
			if err := recheckCertificateAgent(ctx, tx, session, deliveryCapability, routineNativeAuthority); err != nil {
				return err
			}
		}
		return recheckCertificateAgent(ctx, tx, session, configurationCapability, stepUpNativeAuthority)
	})
	return summary, err
}

// List returns every configuration's latest revision with its delivery states.
func (s *Service) List(ctx context.Context, session auth.Session) ([]Summary, error) {
	if s == nil {
		return nil, ErrUnavailable
	}
	var summaries []Summary
	err := store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		_, now, err := authorize(ctx, tx, session, configurationCapability, readAuthority)
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT c.id,c.slug,r.revision,r.settings,r.created_at FROM mdm_service_certificate_configurations c
JOIN LATERAL (SELECT revision,settings,created_at FROM mdm_service_certificate_revisions WHERE configuration_id=c.id ORDER BY revision DESC LIMIT 1) r ON true
ORDER BY c.slug LIMIT $1`, int64(s.limits.Configurations)) // #nosec G115 -- bounded below MaxInt32 by the limits reader.
		if err != nil {
			return ErrUnavailable
		}
		for rows.Next() {
			var summary Summary
			var id uuid.UUID
			var raw []byte
			if err := rows.Scan(&id, &summary.Slug, &summary.Revision, &raw, &summary.UpdatedAt); err != nil {
				rows.Close()
				return ErrUnavailable
			}
			settings, err := decodeSettings(raw)
			if err != nil {
				rows.Close()
				return err
			}
			summary.ID, summary.Settings, summary.ProfileIdentifier, summary.ChallengeConfigured = id.String(), settings, ProfileIdentifier(summary.Slug), !settings.BuiltIn
			summary.Channel = settings.DeliveryChannel()
			summary.RecoveryBoundary, summary.UpdatedAt = settings.RecoveryBoundary(), summary.UpdatedAt.UTC()
			summaries = append(summaries, summary)
		}
		if rows.Err() != nil {
			return ErrUnavailable
		}
		for index := range summaries {
			configuration := uuid.MustParse(summaries[index].ID)
			assignment, err := readGroupAssignment(ctx, tx, configuration)
			if err != nil {
				return err
			}
			summaries[index].GroupAssignment = assignment
			deliveries, err := deliveryStates(ctx, tx, configuration, now, s.policy())
			if err != nil {
				return err
			}
			summaries[index].Deliveries = deliveries
		}
		return nil
	})
	if summaries == nil && err == nil {
		summaries = []Summary{}
	}
	return summaries, err
}

// liveOutcome derives a pending delivery's outcome from its queue entry
// without writing. Only acknowledgement means installed. Failure, parking,
// cancellation or a missing queue entry settles it as failed.
const lateGroupAcknowledgementSQL = `d.group_action IS NOT NULL AND q.state='parked' AND q.sent_at IS NOT NULL AND res.status='Acknowledged'`

const liveOutcomeSQL = `CASE WHEN ` + lateGroupAcknowledgementSQL + ` THEN 'installed' WHEN d.outcome<>'pending' THEN d.outcome
WHEN q.id IS NULL OR q.state IN ('failed','parked','cancelled') THEN 'failed'
WHEN q.state='acknowledged' THEN 'installed' ELSE 'pending' END`

const liveOutcomeAtSQL = `CASE WHEN ` + lateGroupAcknowledgementSQL + ` THEN res.received_at WHEN d.outcome<>'pending' THEN d.outcome_at WHEN q.id IS NULL THEN d.created_at
WHEN q.state IN ('failed','parked','cancelled','acknowledged') THEN q.updated_at ELSE NULL END`

type deliveryRow struct {
	enrolment               uuid.UUID
	generation              int
	revision                int64
	reason, outcome, action string
	outcomeAt               *time.Time
	validity, renewal       int64
	settings                []byte
	// issuerFault: the device's Error result names an external CA failure,
	// recorded when the delivery settled or read live while it is unsettled.
	issuerFault bool
	// revokedAt is set when an Owner recorded this generation revoked.
	revokedAt *time.Time
	// notBefore and notAfter are the signed built-in leaf's validity or,
	// for an external CA, the matched device-reported validity.
	notBefore, notAfter *time.Time
	policy              renewalPolicy
}

// renewalPolicy is the limits file's renewal timing: the retry interval, the
// least age before a generation renews, the cap on the window as a share of
// the observed lifetime, and the slack that ties a reported certificate to
// the install that issued it.
type renewalPolicy struct {
	retry, minimumAge, slack time.Duration
	windowPercent            int64
}

func (s *Service) policy() renewalPolicy {
	return renewalPolicy{
		retry:         s.retry(),
		minimumAge:    time.Duration(s.limits.RenewalMinimumAgeSeconds) * time.Second, // #nosec G115 -- bounded below MaxInt32 by the limits reader.
		slack:         time.Duration(s.limits.IssuanceSlackSeconds) * time.Second,     // #nosec G115 -- bounded below MaxInt32 by the limits reader.
		windowPercent: int64(s.limits.RenewalWindowLifetimePercent),                   // #nosec G115 -- bounded below 100 by the limits reader.
	}
}

// renewalTimes is when an installed generation renews and expires. With
// certificate dates the window is the configured one capped at a share of
// that certificate's lifetime, before its not-after; otherwise the stated
// validity decides. A generation never renews sooner than the minimum age.
//
// With certificate dates the floor is at most the share of the time from
// install to not-after that lies outside the capped window, so even a short
// certificate can renew before expiry. Inverted dates are never matched, so
// the stated validity applies, in Go and in the Reconcile query alike.
func (p renewalPolicy) renewalTimes(installedAt time.Time, validityDays, windowDays int64, notBefore, notAfter *time.Time) (due, expires time.Time) {
	due, expires = installedAt.Add(days(validityDays-windowDays)), installedAt.Add(days(validityDays))
	floorAge := p.minimumAge
	if notBefore != nil && notAfter != nil && notAfter.After(*notBefore) {
		window := days(windowDays)
		if p.windowPercent > 0 {
			window = min(window, percentOf(notAfter.Sub(*notBefore), p.windowPercent))
		}
		expires = notAfter.UTC()
		due = expires.Add(-window)
		floorAge = min(floorAge, max(percentOf(notAfter.Sub(installedAt), 100-p.windowPercent), 0))
	}
	if floor := installedAt.Add(floorAge); due.Before(floor) {
		due = floor
	}
	return due, expires
}

// percentOf is d * percent / 100 without overflowing time.Duration: a
// ten-year lifetime in nanoseconds times a percentage exceeds int64.
func percentOf(d time.Duration, percent int64) time.Duration {
	return d/100*time.Duration(percent) + d%100*time.Duration(percent)/100
}

// observedCertificateSQL selects one current certificate for delivery d:
// a parsed identity on the same enrolment, with the requested common name,
// reported after install, with valid dates and issued within the install's
// issuance slack. Until Reconcile records the first match's issuer, the
// first expiry wins. Once pinned, only that issuer can match. The pin is a
// reported issuer name for renewal scheduling, not a CA trust decision.
// A user-channel identity can only match that channel's declarative status.
// outcome and outcomeAt are the settled or live queue outcome expressions.
func (p renewalPolicy) observedCertificateSQL(outcome, outcomeAt string) string {
	slack := strconv.FormatInt(int64(p.slack/time.Second), 10)
	return `SELECT c.not_before,c.not_after,NULLIF(c.issuer,'') AS issuer FROM mdm_device_certificates c
 WHERE r.issuer='external' AND (` + outcome + `)='installed' AND d.identity_common_name IS NOT NULL AND c.enrolment_id=d.enrolment_id AND c.state='parsed'
   AND c.is_identity IS TRUE AND c.common_name=d.identity_common_name AND c.observed_at>=(` + outcomeAt + `)
   AND c.not_before BETWEEN (` + outcomeAt + `)-make_interval(secs => ` + slack + `) AND (` + outcomeAt + `)+make_interval(secs => ` + slack + `)
   AND (d.observed_issuer IS NULL OR c.issuer=d.observed_issuer)
   AND c.not_after > c.not_before AND ` + inventory.CurrentCertificatePredicate("c") + `
 ORDER BY c.not_after ASC, c.not_before DESC, c.source, c.item_key LIMIT 1`
}

// issuedValidityJoinSQL uses only the installed delivery's own built-in
// leaf. A different generation can still be outstanding. Keep expired
// and revoked dates for readback, and never guess if an exact match is not
// unique. Group once rather than looking up the issuance ledger per delivery.
func issuedValidityJoinSQL(outcome string) string {
	return `LEFT JOIN (
 SELECT configuration_id,enrolment_id,revision,generation,min(not_before) AS not_before,min(not_after) AS not_after
 FROM mdm_service_ca_issued_certificates
 GROUP BY configuration_id,enrolment_id,revision,generation HAVING count(*)=1
) issued ON r.issuer='built-in' AND (` + outcome + `)='installed'
 AND (issued.configuration_id,issued.enrolment_id,issued.revision,issued.generation)=(d.configuration_id,d.enrolment_id,d.revision,d.generation)`
}

// retry is the interval after which the renewal sweep re-queues a failed
// delivery.
func (s *Service) retry() time.Duration {
	return time.Duration(s.limits.RenewalRetrySeconds) * time.Second // #nosec G115 -- bounded below MaxInt32 by the limits reader.
}

// A built-in leaf can be in use even if the InstallProfile reply never
// arrives. Match the issuing delivery, not the configuration's current issuer.
const outstandingBuiltInSQL = `EXISTS(SELECT 1 FROM mdm_service_ca_issued_certificates l
 WHERE l.enrolment_id=d.enrolment_id AND l.configuration_id=d.configuration_id
 AND l.generation=d.generation AND l.revision=d.revision
 AND l.revoked_at IS NULL AND l.not_after>clock_timestamp())`

// deliveryStates reads every enrolment's state for one configuration. A
// settled delivery carries its recorded issuer cause; an unsettled one is
// classified from the device's Error result the queue still holds.
func deliveryStates(ctx context.Context, tx pgx.Tx, configuration uuid.UUID, now time.Time, policy renewalPolicy) ([]Delivery, error) {
	rows, err := tx.Query(ctx, `SELECT d.enrolment_id,d.generation,d.revision,d.reason,COALESCE(d.group_action,''),`+liveOutcomeSQL+`,`+liveOutcomeAtSQL+`,
(r.settings->>'validityDays')::bigint,(r.settings->>'renewalWindowDays')::bigint,r.settings,
d.issuer_fault,CASE WHEN d.outcome='pending' AND res.status='Error' THEN res.raw_payload END,v.recorded_at,
COALESCE(issued.not_before,cert.not_before),COALESCE(issued.not_after,cert.not_after),`+outstandingBuiltInSQL+`
FROM mdm_service_certificate_deliveries d
JOIN mdm_service_certificate_revisions r ON r.configuration_id=d.configuration_id AND r.revision=d.revision
LEFT JOIN mdm_enrolment_queue q ON q.id=d.queue_id
LEFT JOIN mdm_command_results res ON res.queue_id=d.queue_id
LEFT JOIN mdm_service_certificate_revocations v ON v.configuration_id=d.configuration_id AND v.enrolment_id=d.enrolment_id AND v.generation=d.generation
`+issuedValidityJoinSQL(liveOutcomeSQL)+`
LEFT JOIN LATERAL (`+policy.observedCertificateSQL(liveOutcomeSQL, liveOutcomeAtSQL)+`) cert ON true
WHERE d.configuration_id=$1 ORDER BY d.enrolment_id,d.generation`, configuration)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	byEnrolment := map[uuid.UUID][]deliveryRow{}
	outstanding := map[uuid.UUID]bool{}
	var order []uuid.UUID
	for rows.Next() {
		var row deliveryRow
		var errorResult []byte
		var recordedFault, issued bool
		if err := rows.Scan(&row.enrolment, &row.generation, &row.revision, &row.reason, &row.action, &row.outcome, &row.outcomeAt, &row.validity, &row.renewal, &row.settings, &recordedFault, &errorResult, &row.revokedAt, &row.notBefore, &row.notAfter, &issued); err != nil {
			return nil, ErrUnavailable
		}
		if issued {
			outstanding[row.enrolment] = true
		}
		row.policy = policy
		row.issuerFault = row.outcome == "failed" && (recordedFault || issuerUnavailable(errorResult))
		if _, seen := byEnrolment[row.enrolment]; !seen {
			order = append(order, row.enrolment)
		}
		byEnrolment[row.enrolment] = append(byEnrolment[row.enrolment], row)
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	latest, err := latestSettings(ctx, tx, configuration)
	if err != nil {
		return nil, err
	}
	roster, err := groupRoster(ctx, tx, configuration)
	if err != nil {
		return nil, err
	}
	channels, err := deliveryChannels(ctx, tx, order)
	if err != nil {
		return nil, err
	}
	userScope := make(map[string]bool)
	for _, target := range roster {
		if target.Channel == ChannelUser {
			userScope[target.DeviceEnrolmentID] = true
		}
	}
	deliveries := make([]Delivery, 0, len(order)+len(roster))
	for _, enrolment := range order {
		history := byEnrolment[enrolment]
		delivery := stateOf(history, now, policy.retry)
		delivery.OutstandingBuiltIn = outstanding[enrolment]
		channel := channels[enrolment]
		delivery.Channel, delivery.DeviceEnrolmentID, delivery.DeviceName = channel.channel, channel.device, channel.name
		_, scoped := roster[enrolment]
		scoped = scoped || userScope[channel.device]
		delete(roster, enrolment)
		if scoped && delivery.State == StateWithdrawalFailed {
			// A failed removal no longer wanted does not replace renewal evidence.
			for i := len(history) - 2; i >= 0; i-- {
				if history[i].action != groupWithdraw {
					previous := stateOf(history[:i+1], now, policy.retry)
					delivery.State, delivery.NextRetryAt = previous.State, previous.NextRetryAt
					if delivery.RevokedAt != nil {
						delivery.State, delivery.NextRetryAt = StateRevoked, nil
					}
					break
				}
			}
		}
		if !scoped && history[len(history)-1].action == groupInstall && delivery.InstalledAt == nil && delivery.RevokedAt == nil {
			delivery.NextRetryAt = nil
			if delivery.State != StateInstallPending {
				delivery.State = StateWithdrawn
			}
		}
		if installed := installedRow(history); installed != nil {
			previous, err := decodeSettings(installed.settings)
			if err != nil {
				return nil, err
			}
			delivery.AcknowledgementRequired = LeavesRecoveryBoundary(&previous, latest)
			if !scoped && installed.action != "" && previous.SoleManagementRoute && delivery.RevokedAt == nil {
				delivery.State = StateWithdrawalHeld
			}
		}
		deliveries = append(deliveries, delivery)
	}
	for _, target := range roster {
		deliveries = append(deliveries, target)
	}
	sortDeliveries(deliveries)
	return deliveries, nil
}

type deliveryChannel struct{ channel, device, name string }

// deliveryChannels names each enrolment's channel and, for a user channel,
// the newest device enrolment of the same device channel.
func deliveryChannels(ctx context.Context, tx pgx.Tx, enrolments []uuid.UUID) (map[uuid.UUID]deliveryChannel, error) {
	result := make(map[uuid.UUID]deliveryChannel, len(enrolments))
	if len(enrolments) == 0 {
		return result, nil
	}
	rows, err := tx.Query(ctx, `SELECT e.id,e.user_channel_id IS NOT NULL,de.id::text,`+deviceNameSQL+`
FROM mdm_enrolments e LEFT JOIN LATERAL (
 SELECT owner.id,owner.device_channel_id FROM mdm_enrolments owner WHERE owner.device_channel_id=e.device_channel_id
 AND owner.user_channel_id IS NULL AND owner.enrolment_type='device' AND (e.user_channel_id IS NOT NULL OR owner.id=e.id)
 ORDER BY (owner.enabled AND NOT owner.checked_out) DESC,owner.updated_at DESC,owner.id DESC LIMIT 1
) de ON true WHERE e.id=ANY($1::uuid[])`, enrolments)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	for rows.Next() {
		var id uuid.UUID
		var user bool
		var device *string
		var name string
		if err := rows.Scan(&id, &user, &device, &name); err != nil {
			return nil, ErrUnavailable
		}
		channel := deliveryChannel{channel: ChannelDevice, name: name}
		if user {
			channel.channel = ChannelUser
			if device != nil {
				channel.device = *device
			}
		}
		result[id] = channel
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	return result, nil
}

func latestSettings(ctx context.Context, tx pgx.Tx, configuration uuid.UUID) (Settings, error) {
	var raw []byte
	if err := tx.QueryRow(ctx, `SELECT settings FROM mdm_service_certificate_revisions WHERE configuration_id=$1 ORDER BY revision DESC LIMIT 1`, configuration).Scan(&raw); err != nil {
		return Settings{}, ErrUnavailable
	}
	return decodeSettings(raw)
}

// pairRevokedSQL is true when the pair named by the two column expressions
// stands revoked: an Owner recorded a revocation and no Owner delivery has
// installed since. A renewal never clears it, even one the device installed
// after the record (a renewal already sent when the revocation was recorded),
// so only the Owner's decision to deliver again resumes renewal.
func pairRevokedSQL(configuration, enrolment string) string {
	return `EXISTS(SELECT 1 FROM mdm_service_certificate_revocations v WHERE v.configuration_id=` + configuration + ` AND v.enrolment_id=` + enrolment + `
  AND NOT EXISTS(SELECT 1 FROM mdm_service_certificate_deliveries o WHERE o.configuration_id=v.configuration_id AND o.enrolment_id=v.enrolment_id
    AND o.reason='install' AND o.group_action IS NULL AND o.outcome='installed' AND o.generation>v.generation))`
}

// revocationOf is the revocation the pair stands under, or nil: the newest
// recorded one, unless an Owner delivery installed after it.
func revocationOf(history []deliveryRow) *deliveryRow {
	var revoked *deliveryRow
	for index := range history {
		if history[index].revokedAt != nil {
			revoked = &history[index]
		}
	}
	if revoked == nil {
		return nil
	}
	for _, row := range history {
		if row.reason == "install" && row.action == "" && row.outcome == "installed" && row.generation > revoked.generation {
			return nil
		}
	}
	return revoked
}

// installedRow is the newest installed generation of one Mac's history: the
// certificate and networks in service.
func installedRow(history []deliveryRow) *deliveryRow {
	for index := len(history) - 1; index >= 0; index-- {
		if history[index].outcome == "installed" && history[index].outcomeAt != nil {
			if history[index].action == groupWithdraw {
				return nil
			}
			return &history[index]
		}
	}
	return nil
}

func days(count int64) time.Duration { return time.Duration(count) * 24 * time.Hour }

// stateOf reduces one enrolment's generations (ascending) to its state. The
// last installed generation is the certificate in service: a pending or
// failed renewal never takes it away. A revoked certificate reads as revoked
// and an expired one as expired whatever the latest attempt's cause; a failed
// latest attempt with a certificate still installed and not revoked carries
// the time the sweep retries it.
func stateOf(history []deliveryRow, now time.Time, retry time.Duration) Delivery {
	latest := history[len(history)-1]
	result := Delivery{EnrolmentID: latest.enrolment.String(), Generation: latest.generation, Revision: latest.revision, ObservedAt: latest.outcomeAt}
	installed := installedRow(history)
	expired := false
	if installed != nil {
		at := installed.outcomeAt.UTC()
		due, expires := installed.policy.renewalTimes(at, installed.validity, installed.renewal, installed.notBefore, installed.notAfter)
		result.InstalledRevision, result.InstalledAt, result.RenewalDueAt, result.ExpiresAt = installed.revision, &at, &due, &expires
		expired = !now.Before(expires)
	}
	// The pair stands revoked until an Owner delivery installs. While it
	// does, the state reads revoked unless the newest attempt is an Owner
	// delivery made after the record, whose own failure is then the
	// actionable state.
	revocation := revocationOf(history)
	revoked := revocation != nil
	ownerAfterRevocation := revoked && latest.reason == "install" && latest.action == "" && latest.generation > revocation.generation
	if revoked {
		at := revocation.revokedAt.UTC()
		result.RevokedAt, result.RenewalDueAt = &at, nil
	}
	if latest.outcome == "failed" && (latest.action == groupWithdraw || !revoked && (installed != nil || latest.action == groupInstall)) {
		result.NextRetryAt = retryAt(latest.outcomeAt, retry)
	}
	switch {
	case latest.action == groupWithdraw && latest.outcome == "installed":
		result.State = StateWithdrawn
	case latest.action == groupWithdraw && latest.outcome == "pending":
		result.State = StateWithdrawalPending
	case latest.action == groupWithdraw:
		result.State = StateWithdrawalFailed
	case latest.outcome == "pending" && latest.reason == "install" && (!revoked || ownerAfterRevocation):
		result.State = StateInstallPending
	case latest.outcome == "pending" && revoked:
		// A renewal queued before the revocation is refused when the device
		// fetches it: the pair reads revoked, not renewal-pending.
		result.State = StateRevoked
	case latest.outcome == "pending":
		result.State = StateRenewalPending
	case revoked && !ownerAfterRevocation:
		result.State = StateRevoked
	case installed == nil && latest.issuerFault:
		result.State = StateIssuerUnavailable
	case installed == nil:
		result.State = StateInstallFailed
	case ownerAfterRevocation && latest.outcome == "failed" && latest.issuerFault:
		result.State = StateIssuerUnavailable
	case ownerAfterRevocation && latest.outcome == "failed":
		result.State = StateInstallFailed
	case revoked:
		result.State = StateRevoked
	case expired:
		result.State = StateExpired
	case latest.outcome == "failed" && latest.issuerFault:
		result.State = StateIssuerUnavailable
	case latest.outcome == "failed":
		result.State = StateRenewalFailed
	case !now.Before(*result.RenewalDueAt):
		result.State = StateRenewalDue
	default:
		result.State = StateInstalled
	}
	return result
}

// Deliver queues an install of the configuration's latest revision to one
// enrolment of a Mac, iPhone or iPad outside group publication. Renewal
// re-installs the revision already installed. When the latest revision leaves the recovery boundary the
// device's installed revision declared, the request must carry a fresh
// acknowledgement.
func (s *Service) Deliver(ctx context.Context, session auth.Session, slug, enrolmentID string, acknowledged bool) (Delivery, error) {
	enrolment, err := canonicalid.Read(enrolmentID)
	if s == nil || !ValidSlug(slug, s.limits) || err != nil {
		return Delivery{}, ErrInvalid
	}
	var result Delivery
	err = store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		// Authority before target scope (AGENT-NOTES "Profile mutation
		// authority and target ordering"), then the database-time authority
		// check again after the target wait.
		if _, _, err := authorize(ctx, tx, session, deliveryCapability, routineNativeAuthority); err != nil {
			return err
		}
		if _, err := mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{enrolment}}); errors.Is(err, pgx.ErrNoRows) {
			return ErrTarget
		} else if err != nil {
			return ErrUnavailable
		}
		actor, now, err := authorize(ctx, tx, session, deliveryCapability, routineNativeAuthority)
		if err != nil {
			return err
		}
		var configuration uuid.UUID
		var revision int64
		var raw []byte
		err = tx.QueryRow(ctx, `SELECT c.id,r.revision,r.settings FROM mdm_service_certificate_configurations c
JOIN LATERAL (SELECT revision,settings FROM mdm_service_certificate_revisions WHERE configuration_id=c.id ORDER BY revision DESC LIMIT 1) r ON true WHERE c.slug=$1`, slug).Scan(&configuration, &revision, &raw)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return ErrUnavailable
		}
		latest, err := decodeSettings(raw)
		if err != nil {
			return err
		}
		// A user-channel configuration delivered to a Mac's device enrolment
		// goes to that Mac's user channel; the user-channel enrolment holds
		// the delivery, its renewals and its revocation.
		target, err := channelTarget(ctx, tx, enrolment, latest.DeliveryChannel())
		if err != nil {
			return err
		}
		if target != enrolment {
			if _, err := mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{target}}); errors.Is(err, pgx.ErrNoRows) {
				return ErrNoUserChannel
			} else if err != nil {
				return ErrUnavailable
			}
			enrolment = target
		}
		before, err := deliveryStates(ctx, tx, configuration, now, s.policy())
		if err != nil {
			return err
		}
		for _, delivery := range before {
			if delivery.EnrolmentID == enrolment.String() && delivery.AcknowledgementRequired && !acknowledged {
				return ErrAcknowledgementRequired
			}
		}
		if err := s.queue(ctx, tx, configuration, revision, enrolment, "install", "", &actor, commandorigin.Personal(actor, session.AgentUseID(), deliveryCapability), now); err != nil {
			return err
		}
		entry, entryErr := audit.NewMDMServiceCertificateDeliveryRequestedEvent(actor.String(), configuration.String(), revision, enrolment.String())
		if err := appendAudit(ctx, tx, entry, entryErr); err != nil {
			return err
		}
		deliveries, err := deliveryStates(ctx, tx, configuration, now, s.policy())
		if err != nil {
			return err
		}
		for _, delivery := range deliveries {
			if delivery.EnrolmentID == enrolment.String() {
				result = delivery
			}
		}
		return recheckCertificateAgent(ctx, tx, session, deliveryCapability, routineNativeAuthority)
	})
	return result, err
}

// ErrNotInstalled means there is neither an outstanding built-in leaf nor
// an installed generation still eligible for a revocation record.
var ErrNotInstalled = errors.New("service certificate has no revocable generation")

// Revoke revokes outstanding built-in leaves and records external CA
// revocation for installed certificates. It stops renewal without changing
// the device and needs the same authority as a delivery.
func (s *Service) Revoke(ctx context.Context, session auth.Session, slug, enrolmentID string) (Delivery, error) {
	enrolment, err := canonicalid.Read(enrolmentID)
	if s == nil || !ValidSlug(slug, s.limits) || err != nil {
		return Delivery{}, ErrInvalid
	}
	var result Delivery
	err = store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		// Authority before target scope (AGENT-NOTES "Profile mutation
		// authority and target ordering"), then the database-time authority
		// check again after the target wait. The target scope is the lock
		// Deliver and the renewal sweep take for the same enrolment, so a
		// revocation and a renewal queue never interleave.
		if _, _, err := authorize(ctx, tx, session, deliveryCapability, routineNativeAuthority); err != nil {
			return err
		}
		if _, err := mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{enrolment}}); errors.Is(err, pgx.ErrNoRows) {
			return ErrNotInstalled
		} else if err != nil {
			return ErrUnavailable
		}
		actor, now, err := authorize(ctx, tx, session, deliveryCapability, routineNativeAuthority)
		if err != nil {
			return err
		}
		var configuration uuid.UUID
		err = tx.QueryRow(ctx, `SELECT id FROM mdm_service_certificate_configurations WHERE slug=$1`, slug).Scan(&configuration)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return ErrUnavailable
		}
		// Settle the pair so an install the device just answered counts.
		if err := settle(ctx, tx, configuration, enrolment); err != nil {
			return err
		}
		var generation int
		var revision int64
		// Anchor the record to the newest eligible generation so a late
		// acknowledgement of the revoked leaf cannot restart renewal.
		err = tx.QueryRow(ctx, `SELECT d.generation,d.revision
FROM mdm_service_certificate_deliveries d WHERE d.configuration_id=$1 AND d.enrolment_id=$2
 AND (`+outstandingBuiltInSQL+` OR (`+activeInstallSQL+` AND NOT `+pairRevokedSQL("d.configuration_id", "d.enrolment_id")+`))
 ORDER BY d.generation DESC LIMIT 1`, configuration, enrolment).Scan(&generation, &revision)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotInstalled
		}
		if err != nil {
			return ErrUnavailable
		}
		if _, err := tx.Exec(ctx, `INSERT INTO mdm_service_certificate_revocations(id,configuration_id,enrolment_id,generation,recorded_by_user_id,recorded_at) VALUES($1,$2,$3,$4,$5,$6)`,
			uuid.New(), configuration, enrolment, generation, actor, now); err != nil {
			if uniqueViolation(err) {
				return ErrNotInstalled
			}
			return ErrUnavailable
		}
		if err := revokeServiceLeaves(ctx, tx, configuration, enrolment, actor); err != nil {
			return err
		}
		entry, entryErr := audit.NewMDMServiceCertificateRevocationRecordedEvent(actor.String(), configuration.String(), revision, enrolment.String(), int64(generation))
		if err := appendAudit(ctx, tx, entry, entryErr); err != nil {
			return err
		}
		deliveries, err := deliveryStates(ctx, tx, configuration, now, s.policy())
		if err != nil {
			return err
		}
		for _, delivery := range deliveries {
			if delivery.EnrolmentID == enrolment.String() {
				result = delivery
			}
		}
		return recheckCertificateAgent(ctx, tx, session, deliveryCapability, routineNativeAuthority)
	})
	return result, err
}

// renders reports whether a configuration's profile can be built for target
// with the device's values: every payload and key is admitted by the generated
// Apple schema (supervision, OS version) and every template
// variable resolves. The probe challenge is a fixed placeholder.
func renders(slug string, settings Settings, device DeviceFacts, target schema.Target) bool {
	return renderProbe(slug, settings, device, target) == nil
}

func renderProbe(slug string, settings Settings, device DeviceFacts, target schema.Target) error {
	_, err := RenderProfile(RenderInput{Slug: slug, Settings: settings, Challenge: []byte("validation"), Device: device, DeliveryID: uuid.New(), Target: target})
	return err
}

// eligibleTarget re-proves a target is an enabled Mac, iPhone or iPad device
// channel of a device enrolment (supervised or not; User Enrollment is not
// admitted) with the issued right to install profiles. The enrolment identity is
// the device channel's MDM identity; the service identity this delivers is a
// separate certificate from the configured service CA.
func eligibleTarget(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID) (schema.Target, DeviceFacts, error) {
	return eligibleTargetFor(ctx, tx, enrolment, "InstallProfile")
}

func eligibleTargetFor(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, requestType string) (schema.Target, DeviceFacts, error) {
	var rights *int64
	var channel string
	var serial, udid, shortName *string
	// A device enrolment holds its own issued rights. A macOS user channel
	// rides the device enrolment of the same device channel: that enrolment
	// must be current and its issued rights decide.
	err := tx.QueryRow(ctx, `SELECT e.device_channel_id,r.rights_mask,d.serial_number,d.hardware_udid,u.short_name
FROM mdm_enrolments e JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id
JOIN LATERAL (SELECT owner.id FROM mdm_enrolments owner WHERE owner.device_channel_id=e.device_channel_id AND owner.user_channel_id IS NULL
  AND owner.enrolment_type='device' AND owner.enabled AND NOT owner.checked_out AND (e.user_channel_id IS NOT NULL OR owner.id=e.id)
  ORDER BY owner.updated_at DESC,owner.id DESC LIMIT 1) device_enrolment ON true
JOIN mdm_issued_access_rights r ON r.enrolment_id=device_enrolment.id
LEFT JOIN mdm_users u ON u.user_channel_id=e.user_channel_id AND u.device_channel_id=e.device_channel_id
WHERE e.id=$1 AND e.enabled AND NOT e.checked_out
  AND ((e.enrolment_type='device' AND e.user_channel_id IS NULL) OR (e.enrolment_type='user' AND e.user_channel_id IS NOT NULL AND d.platform='macos'))`, enrolment).Scan(&channel, &rights, &serial, &udid, &shortName)
	if errors.Is(err, pgx.ErrNoRows) {
		return schema.Target{}, DeviceFacts{}, ErrTarget
	}
	if err != nil {
		return schema.Target{}, DeviceFacts{}, ErrUnavailable
	}
	if err := mdmboundary.RequireActiveDeviceChannel(ctx, tx, channel); errors.Is(err, mdmboundary.ErrEnrolmentRetired) {
		return schema.Target{}, DeviceFacts{}, ErrTarget
	} else if err != nil {
		return schema.Target{}, DeviceFacts{}, ErrUnavailable
	}
	target, err := validationtarget.Read(ctx, mdmdb.New(tx), enrolment)
	if errors.Is(err, pgx.ErrNoRows) {
		return schema.Target{}, DeviceFacts{}, ErrTarget
	}
	if err != nil {
		return schema.Target{}, DeviceFacts{}, ErrUnavailable
	}
	if target.Platform != "macos" && target.Platform != "ios" || target.Channel != ChannelDevice && (target.Channel != ChannelUser || target.Platform != "macos") {
		return schema.Target{}, DeviceFacts{}, ErrTarget
	}
	right, err := schema.RequiredAccessRight(requestType, target)
	if err != nil || rights == nil || !schema.AllowsAccessRight(*rights, right) {
		return schema.Target{}, DeviceFacts{}, ErrTarget
	}
	facts := DeviceFacts{EnrolmentID: enrolment.String()}
	if serial != nil {
		facts.SerialNumber = *serial
	}
	if udid != nil {
		facts.HardwareUDID = *udid
	}
	if target.Channel == ChannelUser && shortName != nil {
		facts.UserShortName = *shortName
	}
	return target, facts, nil
}

func namesEmail(template string) bool { return strings.Contains(template, VariableUserEmail) }

// fillDirectoryEmail runs only after target eligibility and channel checks.
// Do not open a contact on behalf of configurations that do not use it.
func (s *Service) fillDirectoryEmail(ctx context.Context, tx pgx.Tx, settings Settings, challenge []byte, device *DeviceFacts) error {
	if settings.DeliveryChannel() != ChannelUser || device.UserShortName == "" ||
		!settingsUseTemplate(settings, namesEmail) && (settings.IssuerProtocol() != IssuerACME || !namesEmail(string(challenge))) {
		return nil
	}
	var channel string
	if err := tx.QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1 AND enrolment_type='user' AND enabled AND NOT checked_out`, device.EnrolmentID).Scan(&channel); err != nil {
		return ErrUnavailable
	}
	endpoint, err := configvariable.Endpoint(ctx, tx, channel)
	if err != nil {
		return ErrUnavailable
	}
	bounded, cancel := context.WithTimeout(ctx, custodyTimeout)
	defer cancel()
	device.UserEmail, err = configvariable.AssignedEmail(bounded, tx, s.custody, endpoint, &device.UserShortName)
	if err != nil {
		return ErrUnavailable
	}
	return nil
}

// openRevisionSecret opens the sealed challenge or client identifier of one
// revision, bounded as at delivery. The caller clears it; it is never stored,
// logged or returned.
func (s *Service) openRevisionSecret(ctx context.Context, tx pgx.Tx, configuration uuid.UUID, revision int64) ([]byte, error) {
	var challengeID uuid.UUID
	var sealed brewcrypto.SealedMDMServiceCertificateChallenge
	if err := tx.QueryRow(ctx, `SELECT ch.id,ch.dek_generation,ch.aad_version,ch.nonce,ch.ciphertext,ch.tag FROM mdm_service_certificate_revisions r
JOIN mdm_service_certificate_challenges ch ON ch.id=r.challenge_id WHERE r.configuration_id=$1 AND r.revision=$2`, configuration, revision).
		Scan(&challengeID, &sealed.DEKGeneration, &sealed.AADVersion, &sealed.Nonce, &sealed.Ciphertext, &sealed.Tag); err != nil {
		return nil, ErrUnavailable
	}
	bounded, cancel := context.WithTimeout(ctx, custodyTimeout)
	defer cancel()
	secret, err := s.custody.OpenMDMServiceCertificateChallenge(bounded, challengeID.String(), sealed)
	if err != nil {
		return nil, ErrUnavailable
	}
	return secret, nil
}

// channelTarget is the enrolment a delivery on channel goes to when the Owner
// names enrolment. The device channel takes a device enrolment as it is. The
// user channel takes a macOS user-channel enrolment as it is, or resolves a
// Mac's device enrolment to its one current user channel: none is
// ErrNoUserChannel and several is ErrUserChannelAmbiguous. A User Enrollment,
// an iPhone or iPad, or a channel that does not match is ErrTarget.
func channelTarget(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, channel string) (uuid.UUID, error) {
	var user bool
	var kind, platform string
	err := tx.QueryRow(ctx, `SELECT e.user_channel_id IS NOT NULL,e.enrolment_type,COALESCE(d.platform,'') FROM mdm_enrolments e JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id WHERE e.id=$1`, enrolment).Scan(&user, &kind, &platform)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, ErrTarget
	}
	if err != nil {
		return uuid.Nil, ErrUnavailable
	}
	switch {
	case channel == ChannelDevice && !user:
		return enrolment, nil
	case channel == ChannelUser && user && kind == "user" && platform == "macos":
		return enrolment, nil
	case channel != ChannelUser || user || kind != "device" || platform != "macos":
		return uuid.Nil, ErrTarget
	}
	rows, err := tx.Query(ctx, `SELECT u.id FROM mdm_enrolments d JOIN mdm_enrolments u ON u.device_channel_id=d.device_channel_id
WHERE d.id=$1 AND u.user_channel_id IS NOT NULL AND u.enrolment_type='user' AND u.enabled AND NOT u.checked_out
ORDER BY u.id LIMIT 2`, enrolment)
	if err != nil {
		return uuid.Nil, ErrUnavailable
	}
	users, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return uuid.Nil, ErrUnavailable
	}
	switch len(users) {
	case 0:
		return uuid.Nil, ErrNoUserChannel
	case 1:
		return users[0], nil
	default:
		return uuid.Nil, ErrUserChannelAmbiguous
	}
}

// queue inserts a placeholder and its delivery row under the target mutation
// scope. For a manual delivery the
// revision must render for the actual target, so a payload or key Apple's
// schema refuses for that target (its OS version or supervision) or a template
// value the device does not report is refused here rather than parked at
// delivery. Automatic delivery relies on the fetch-time render.
func (s *Service) queue(ctx context.Context, tx pgx.Tx, configuration uuid.UUID, revision int64, enrolment uuid.UUID, reason, action string, actor *uuid.UUID, origin commandorigin.Origin, now time.Time) error {
	requestType, body := "InstallProfile", PlaceholderBody
	if action == groupWithdraw {
		requestType, body = "RemoveProfile", []byte(mdmcommand.ScopedServiceCertificateRemoval)
	}
	target, device, err := eligibleTargetFor(ctx, tx, enrolment, requestType)
	if err != nil {
		return err
	}
	var slug string
	var raw []byte
	if err := tx.QueryRow(ctx, `SELECT c.slug,r.settings FROM mdm_service_certificate_configurations c JOIN mdm_service_certificate_revisions r ON r.configuration_id=c.id WHERE c.id=$1 AND r.revision=$2`, configuration, revision).Scan(&slug, &raw); err != nil {
		return ErrUnavailable
	}
	settings, err := decodeSettings(raw)
	if err != nil {
		return err
	}
	// A revision is delivered only on the channel it names.
	if settings.DeliveryChannel() != target.Channel {
		return ErrTarget
	}
	// Automatic work can settle as failed at fetch and back off instead of
	// filling the sweep with the same ineligible renders.
	if reason == "install" && action == "" {
		probe := []byte("validation")
		// External ACME identifiers are sealed templates. Resolve them here
		// so the Owner learns about missing target values before queuing.
		// Built-in ACME mints its identifier only when the device fetches
		// this delivery, so its revision has no secret to open.
		if !settings.BuiltIn && settings.IssuerProtocol() == IssuerACME {
			identifier, err := s.openRevisionSecret(ctx, tx, configuration, revision)
			if err != nil {
				return err
			}
			defer clear(identifier)
			probe = identifier
		}
		if err := s.fillDirectoryEmail(ctx, tx, settings, probe, &device); err != nil {
			return err
		}
		profile, err := RenderProfile(RenderInput{Slug: slug, Settings: settings, Challenge: probe, Device: device, DeliveryID: uuid.New(), Target: target})
		clear(profile)
		if err != nil {
			if errors.Is(err, errUnresolvedTemplate) {
				return ErrTemplateUnresolved
			}
			return ErrTarget
		}
	}
	// Settle this pair first: an install the device already answered is no
	// longer pending, whether or not the renewal sweep has run since.
	if err := settle(ctx, tx, configuration, enrolment); err != nil {
		return err
	}
	var pending bool
	var generation int
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_service_certificate_deliveries WHERE configuration_id=$1 AND enrolment_id=$2 AND outcome='pending'),
COALESCE((SELECT MAX(generation) FROM mdm_service_certificate_deliveries WHERE configuration_id=$1 AND enrolment_id=$2),0)+1`, configuration, enrolment).Scan(&pending, &generation); err != nil {
		return ErrUnavailable
	}
	if pending {
		return ErrConflict
	}
	commandID, queueID, deliveryID, commandUUID := uuid.New(), uuid.New(), uuid.New(), uuid.NewString()
	var position int64
	if err := tx.QueryRow(ctx, `SELECT COALESCE(MAX(queue_position),0)+1 FROM mdm_enrolment_queue WHERE enrolment_id=$1`, enrolment).Scan(&position); err != nil {
		return ErrUnavailable
	}
	ttl := time.Duration(s.limits.CommandTTLSeconds) * time.Second // #nosec G115 -- bounded below MaxInt32 by the limits reader.
	if err := commandorigin.Insert(ctx, tx, origin, commandID, commandUUID, requestType, body, now.Add(ttl)); err != nil {
		return ErrUnavailable
	}
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) VALUES($1,$2,$3,$4,'queued')`, queueID, enrolment, commandID, position); err != nil {
		return ErrUnavailable
	}
	var identity *string
	if action != groupWithdraw {
		identity = identityCommonName(settings, device)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_service_certificate_deliveries(id,configuration_id,revision,enrolment_id,generation,reason,queue_id,command_uuid,requested_by_user_id,created_at,identity_common_name,group_action) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,NULLIF($12,''))`,
		deliveryID, configuration, revision, enrolment, generation, reason, queueID, commandUUID, actor, now, identity, action); err != nil {
		if uniqueViolation(err) {
			return ErrConflict
		}
		return ErrUnavailable
	}
	return nil
}

// identityCommonName is the common name the identity requests on this target:
// the first CN subject attribute resolved with the device's values, or nil
// when the subject has none or a value is not reported. For external CAs,
// renewal matches it against the certificates the device reports. An
// email-derived common name is never stored.
func identityCommonName(settings Settings, device DeviceFacts) *string {
	for _, attribute := range settings.Subject {
		if attribute.Type != "CN" {
			continue
		}
		if namesEmail(attribute.Value) {
			return nil
		}
		value, ok := expand(attribute.Value, device)
		if !ok || value == "" {
			return nil
		}
		return &value
	}
	return nil
}

func uniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}
