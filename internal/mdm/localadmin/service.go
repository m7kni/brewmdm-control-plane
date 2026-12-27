// Package localadmin holds the ADE managed local administrator: the per-ADE
// profile policy, and custody of the administrator's password. The server
// generates and seals every password; the connect queue builds
// AccountConfiguration (account creation while Setup Assistant awaits
// configuration) and SetAutoAdminPassword (rotation) only at delivery, from
// the sealed custody record, as Apple's salted SHA-512 PBKDF2 hash. The
// durable command body is always the BREWMDM-SEALED placeholder (fragment
// 1044), so no password or hash is stored outside its sealed custody row.
// There is no new privileged helper: both are MDM commands Apple delivers.
package localadmin

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

var (
	ErrInvalid     = errors.New("managed administrator request is invalid")
	ErrForbidden   = errors.New("managed administrator authority required")
	ErrConflict    = errors.New("managed administrator request conflicts with current custody")
	ErrNotFound    = errors.New("managed administrator custody not found")
	ErrIneligible  = errors.New("managed administrator target is ineligible")
	ErrUnavailable = errors.New("managed administrator custody unavailable")
)

// StatusCapability gates the value-free policy and custody reads.
const StatusCapability = authz.FleetRead

// PasswordCapability gates browser password reveals and rotations. A policy
// save still requires the structural Owner check.
const PasswordCapability = authz.DeviceSecretsReveal

// Rotation blockers a status read reports, each value-free.
const (
	// BlockedNoManagedAccount: this enrolment's AccountConfiguration never
	// created a managed administrator (a Mac set up before enrolment, migrated
	// or enrolled without a policy). Apple's SetAutoAdminPassword only changes
	// an administrator MDM created during ADE, so this is unsupported.
	BlockedNoManagedAccount = "no-managed-account"
	// BlockedChangeOpen: a creation or rotation is still pending.
	BlockedChangeOpen = "change-open"
	// BlockedAccountUnknown: the device's own DeviceInformation
	// AutoSetupAdminAccounts answer, from its current Authenticate generation,
	// does not name exactly one account with the managed short name.
	BlockedAccountUnknown = "account-guid-unknown"
	// BlockedGenerationUnknown: no current Authenticate generation is recorded,
	// so no version could ever be proved current.
	BlockedGenerationUnknown = "generation-unknown"
	// BlockedRotationNotConfirmed reports a refused or unanswered automatic
	// rotation. It does not prevent a new authorised manual request.
	BlockedRotationNotConfirmed = "rotation-not-confirmed"
)

// Service is managed administrator policy and custody. It is also the connect
// queue's materialiser and result observer for AccountConfiguration and
// SetAutoAdminPassword.
type Service struct {
	displays *brewcrypto.TxCipherFactory
	pool     *pgxpool.Pool
	custody  mdmboundary.EscrowCustody
	appender audit.Appender
}

func NewService(pool *pgxpool.Pool, custody mdmboundary.EscrowCustody, appender audit.Appender) *Service {
	return &Service{pool: pool, custody: custody, appender: appender}
}

var (
	_ mdmcommand.SecretMaterialiser   = (*Service)(nil)
	_ mdmcommand.SecretResultObserver = (*Service)(nil)
)

func databaseNow(ctx context.Context, tx pgx.Tx) (time.Time, error) {
	return store.DatabaseNow(ctx, tx)
}

func sessionIdentity(session auth.Session) (uuid.UUID, uuid.UUID, error) {
	actor, sessionID, err := auth.OperationIdentity(session)
	if err != nil {
		return uuid.Nil, uuid.Nil, ErrForbidden
	}
	return actor, sessionID, nil
}

// requireOwner is the fresh Owner predicate for a policy save and the
// unchanged structural Owner authority for an admitted agent.
func requireOwner(ctx context.Context, tx pgx.Tx, actor, sessionID uuid.UUID) error {
	if sessionID == uuid.Nil {
		err := auth.RequireAgentOperation(ctx, tx, actor, "", true)
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrForbidden
		}
		return err
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return err
	}
	if err = auth.RequireFreshNativeAdministrativeSession(ctx, tx, actor, sessionID, now); err != nil {
		return ErrForbidden
	}
	return nil
}

// requirePasswordAuthority rechecks the password capability and enrolment scope
// in the transaction. Browsers need fresh proof; agents need the explicit
// Device secrets grant.
func requirePasswordAuthority(ctx context.Context, tx pgx.Tx, actor, sessionID, enrolment uuid.UUID) error {
	var err error
	if sessionID == uuid.Nil {
		err = auth.RequireAgentOperation(ctx, tx, actor, PasswordCapability, true)
	} else {
		now, clockErr := store.DatabaseNow(ctx, tx)
		if clockErr != nil {
			return clockErr
		}
		err = auth.RequireTargetedSessionCapability(ctx, tx, actor, sessionID, now, PasswordCapability, true, devicescope.Target{Kind: devicescope.TargetEnrolment, ID: enrolment})
	}
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return ErrForbidden
	}
	return err
}

func requireRead(ctx context.Context, tx pgx.Tx, actor, sessionID uuid.UUID) error {
	var err error
	if sessionID == uuid.Nil {
		session, ok := auth.AdmittedAgent(ctx)
		if !ok || session.UserID != actor.String() {
			return ErrForbidden
		}
		err = auth.RequireAgentDeviceSecrets(ctx, tx, session, StatusCapability, false)
	} else {
		now, clockErr := store.DatabaseNow(ctx, tx)
		if clockErr != nil {
			return clockErr
		}
		err = auth.RequireSessionCapabilityRead(ctx, tx, actor, sessionID, now, StatusCapability)
	}
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return ErrForbidden
	}
	return err
}

// Credential is one value-free custody version.
type Credential struct {
	CredentialID      uuid.UUID  `json:"credentialId"`
	Operation         string     `json:"operation"`
	State             string     `json:"state"`
	GenerationCurrent bool       `json:"generationCurrent"`
	Revealable        bool       `json:"revealable"`
	RequestedAt       time.Time  `json:"requestedAt"`
	ResolvedAt        *time.Time `json:"resolvedAt"`
}

// Status is one enrolment's managed administrator projection. It never
// carries a password or hash. Account is the managed administrator the
// enrolment's AccountConfiguration created (or tried to), with the primary
// account role it chose. CredentialID is the enrolment's current version when
// it belongs to the device's current Authenticate generation, and
// RotationDueAt is the earliest age or disclosure deadline for a version
// that may still be the login password. Credentials lists every version of the enrolment
// whose password the Mac holds or may hold, then the newest failed ones.
type Status struct {
	EnrolmentID   uuid.UUID    `json:"enrolmentId"`
	Account       *Account     `json:"account"`
	CredentialID  *uuid.UUID   `json:"currentCredentialId"`
	RotationDueAt *time.Time   `json:"rotationDueAt"`
	RotationDue   bool         `json:"rotationDue"`
	RotationBlock *string      `json:"rotationBlockedReason"`
	Credentials   []Credential `json:"credentials"`
}

// Status returns the value-free custody projection for one enrolment. Every
// version it reads is the enrolment's own. The current version, the open
// change and the creation are read directly, never from a window: no amount
// of history can hide the password the Mac relies on. Every version the Mac
// holds or may hold is listed (each needed a command sent to the Mac, and a
// superseded one may still be the secure-token password); failed versions,
// which the Mac never held, are a bounded history.
func (s *Service) Status(ctx context.Context, session auth.Session, enrolment uuid.UUID) (Status, error) {
	if s == nil || s.pool == nil || enrolment == uuid.Nil {
		return Status{}, ErrInvalid
	}
	actor, sessionID, err := sessionIdentity(session)
	if err != nil {
		return Status{}, err
	}
	out := Status{EnrolmentID: enrolment, Credentials: []Credential{}}
	err = store.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := requireRead(ctx, tx, actor, sessionID); err != nil {
			return err
		}
		facts, err := enrolmentFacts(ctx, tx, enrolment)
		if err != nil {
			return err
		}
		scope := enrolmentScope(facts, enrolment)
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		current, err := readVersions(ctx, tx, scope, 2, selectCurrent, uuid.Nil, false)
		if err != nil {
			return err
		}
		if len(current) > 1 {
			return ErrUnavailable
		}
		if len(current) == 1 && current[0].fresh() {
			id := current[0].id
			out.CredentialID = &id
		}
		held, err := readVersions(ctx, tx, scope, noLimit, selectHeld, uuid.Nil, false)
		if err != nil {
			return err
		}
		failed, err := readVersions(ctx, tx, scope, MaximumListedFailedVersions, selectFailed, uuid.Nil, false)
		if err != nil {
			return err
		}
		listed := slices.Concat(held, failed)
		newestFirst(listed)
		for _, v := range listed {
			state := v.disclosureState(listed)
			if state == StateUncertain && out.CredentialID != nil && *out.CredentialID == v.id {
				out.CredentialID = nil
			}
			out.Credentials = append(out.Credentials, Credential{CredentialID: v.id, Operation: v.operation, State: state, GenerationCurrent: v.fresh(), Revealable: v.revealable(), RequestedAt: v.requestedAt, ResolvedAt: v.resolvedAt})
		}
		block, _, err := rotationEligibility(ctx, tx, facts, enrolment, false)
		if err != nil {
			return err
		}
		if out.CredentialID != nil || block == "" {
			timing, err := runtimesettings.ReadLocalAdminRotationTiming(ctx, runtimesettings.NewStore(s.pool, runtimesettings.Shipped), tx)
			if err != nil {
				return err
			}
			if due, _ := rotationDeadline(held, timing); !due.IsZero() {
				out.RotationDueAt, out.RotationDue = &due, !now.Before(due)
			}
		}
		if block == "" {
			attempt, err := latestAutomaticAttempt(ctx, tx, facts, enrolment)
			if err != nil {
				return err
			}
			if unconfirmedAttempt(attempt, held) {
				block = BlockedRotationNotConfirmed
			}
		}
		if block != "" {
			out.RotationBlock = &block
		}
		// The account is read directly too, and only for the enrolment that is
		// active on the device now.
		if facts.Generation.Valid && facts.ActiveEnrolment == enrolment {
			created, found, err := readCreation(ctx, tx, facts, enrolment)
			if err != nil {
				return err
			}
			if found {
				account := created.account
				out.Account = &account
			}
		}
		return nil
	})
	if err != nil {
		return Status{}, err
	}
	return out, nil
}

// enrolmentFacts resolves an enrolment named by a request to its device
// channel and reads that channel's facts. Only a device-channel enrolment has
// managed administrator custody.
func enrolmentFacts(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID) (deviceFacts, error) {
	var channel string
	if err := tx.QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1 AND user_channel_id IS NULL`, enrolment).Scan(&channel); errors.Is(err, pgx.ErrNoRows) {
		return deviceFacts{}, ErrNotFound
	} else if err != nil {
		return deviceFacts{}, err
	}
	return readDeviceFacts(ctx, tx, channel)
}

// rotationEligibility returns the blocker for a rotation on this enrolment,
// or the creation whose account the rotation names. The open change is read
// directly and device-wide (the one-open-change index is per device); lock
// takes it FOR UPDATE.
func rotationEligibility(ctx context.Context, tx pgx.Tx, facts deviceFacts, enrolment uuid.UUID, lock bool) (string, version, error) {
	if !facts.Generation.Valid || facts.ActiveEnrolment != enrolment {
		return BlockedGenerationUnknown, version{}, nil
	}
	open, err := readVersions(ctx, tx, deviceScope(facts), maximumSettleVersions, selectPending, uuid.Nil, lock)
	if err != nil {
		return "", version{}, err
	}
	for _, v := range open {
		if v.effective() == StatePending {
			return BlockedChangeOpen, version{}, nil
		}
	}
	found, ok, err := readCreation(ctx, tx, facts, enrolment)
	if err != nil {
		return "", version{}, err
	}
	if state := found.effective(); !ok || state != StateCurrent && state != StateUncertain && state != StateSuperseded {
		return BlockedNoManagedAccount, version{}, nil
	}
	if _, ok, err := readAccountGUID(ctx, tx, facts, enrolment, found.account.ShortName); err != nil {
		return "", version{}, err
	} else if !ok {
		return BlockedAccountUnknown, version{}, nil
	}
	return "", found, nil
}

// readCreation reads the AccountConfiguration version that names this
// enrolment's managed administrator: the one from the device's current
// Authenticate generation (a wiped Mac that ran Setup Assistant again), else
// the enrolment's latest one (a Mac that re-enrolled without a wipe keeps the
// account). Whether that account still exists on the Mac is proved only by a
// current-generation DeviceInformation answer naming it (readAccountGUID).
func readCreation(ctx context.Context, tx pgx.Tx, facts deviceFacts, enrolment uuid.UUID) (version, bool, error) {
	var id uuid.UUID
	err := tx.QueryRow(ctx, `SELECT id FROM mdm_ade_local_admin_custody WHERE enrolment_id=$1 AND device_channel_id=$3 AND operation='create'
ORDER BY authentication_generation IS NOT DISTINCT FROM $2::uuid DESC, requested_at DESC, id DESC LIMIT 1`, enrolment, facts.Generation, facts.Channel).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return version{}, false, nil
	}
	if err != nil {
		return version{}, false, err
	}
	found, err := readVersions(ctx, tx, enrolmentScope(facts, enrolment), 1, selectOne, id, false)
	if err != nil {
		return version{}, false, err
	}
	if len(found) != 1 {
		return version{}, false, ErrNotFound
	}
	return found[0], true, nil
}

// Receipt is the value-free queued-rotation receipt.
type Receipt struct {
	EnrolmentID  uuid.UUID `json:"enrolmentId"`
	CredentialID uuid.UUID `json:"credentialId"`
	CommandUUID  uuid.UUID `json:"commandUuid"`
	Operation    string    `json:"operation"`
	State        string    `json:"state"`
	RequestedAt  time.Time `json:"requestedAt"`
}

// RequestRotation queues one SetAutoAdminPassword for the managed
// administrator this enrolment's AccountConfiguration created. An authorised
// browser session must still be fresh, including after transaction locks and on
// receipt replay. The server generates and seals the new password before the
// transaction opens; the account is named by the GUID the device itself
// reported for the managed short name. A refused rotation leaves the version
// it replaces current and revealable; an unanswered sent rotation leaves both
// versions uncertain and revealable. A repeated
// Idempotency-Key returns the original receipt; the same key with a different
// request conflicts.
func (s *Service) RequestRotation(ctx context.Context, session auth.Session, enrolment uuid.UUID, key string) (Receipt, error) {
	if s == nil || s.pool == nil || s.custody == nil || s.appender == nil || enrolment == uuid.Nil || !adminapi.MDMIdempotencyKeyOK(key) {
		return Receipt{}, ErrInvalid
	}
	actor, sessionID, err := sessionIdentity(session)
	if err != nil {
		return Receipt{}, err
	}
	if err = func() error {
		tx, err := s.pool.Begin(ctx)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback(ctx) }()
		return requirePasswordAuthority(ctx, tx, actor, sessionID, enrolment)
	}(); err != nil {
		return Receipt{}, err
	}
	// The receipt table is shared with other remote operations; the domain
	// prefix keeps the namespaces disjoint.
	digest := auth.OperationDigest(session, "brewmdm.mdm-ade-local-admin/v1:"+actor.String()+":"+key)
	fingerprint := sha256.Sum256([]byte("rotate:" + enrolment.String()))
	secret, err := s.prepareRotationSecret(ctx)
	if err != nil {
		return Receipt{}, err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return Receipt{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err = mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{enrolment}}); errors.Is(err, pgx.ErrNoRows) {
		return Receipt{}, ErrConflict
	} else if err != nil {
		return Receipt{}, err
	}
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "brewmdm.mdm-ade-local-admin-receipt/v1:"+hex.EncodeToString(digest[:])); err != nil {
		return Receipt{}, err
	}
	if err = requirePasswordAuthority(ctx, tx, actor, sessionID, enrolment); err != nil {
		return Receipt{}, err
	}
	var storedFingerprint, storedBody []byte
	err = tx.QueryRow(ctx, `SELECT request_fingerprint,response_json FROM mdm_remote_operation_receipts WHERE idempotency_digest=$1 AND actor_user_id=$2`, digest[:], actor).Scan(&storedFingerprint, &storedBody)
	if err == nil {
		if !bytes.Equal(fingerprint[:], storedFingerprint) {
			return Receipt{}, ErrConflict
		}
		var replay Receipt
		if err = json.Unmarshal(storedBody, &replay); err != nil {
			return Receipt{}, err
		}
		if err = tx.Commit(ctx); err != nil {
			return Receipt{}, err
		}
		return replay, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return Receipt{}, err
	}
	facts, err := activeRotationFacts(ctx, tx, enrolment)
	if err != nil {
		return Receipt{}, err
	}
	// Row locks may outlast the freshness window: re-prove after them.
	if err = requirePasswordAuthority(ctx, tx, actor, sessionID, enrolment); err != nil {
		return Receipt{}, err
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return Receipt{}, err
	}
	if err = s.settle(ctx, tx, facts, now); err != nil {
		return Receipt{}, err
	}
	result, err := s.queueRotation(ctx, tx, facts, enrolment, secret, pgtype.UUID{Bytes: actor, Valid: true}, "", now)
	if err != nil {
		return Receipt{}, err
	}
	body, err := json.Marshal(result)
	if err != nil {
		return Receipt{}, err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO mdm_remote_operation_receipts(idempotency_digest,actor_user_id,request_fingerprint,response_json,created_at) VALUES($1,$2,$3,$4,$5)`, digest[:], actor, fingerprint[:], body, now); err != nil {
		return Receipt{}, err
	}
	if err = requirePasswordAuthority(ctx, tx, actor, sessionID, enrolment); err != nil {
		return Receipt{}, err
	}
	if err = tx.Commit(ctx); err != nil {
		return Receipt{}, err
	}
	return result, nil
}

// activeRotationFacts is shared by both producers after LockTargetMutationScope,
// which already holds the device channel and enrolment row locks.
func activeRotationFacts(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID) (deviceFacts, error) {
	var channel string
	if err := tx.QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1 AND user_channel_id IS NULL`, enrolment).Scan(&channel); errors.Is(err, pgx.ErrNoRows) {
		return deviceFacts{}, ErrNotFound
	} else if err != nil {
		return deviceFacts{}, err
	}
	if err := mdmboundary.RequireActiveDeviceChannel(ctx, tx, channel); errors.Is(err, mdmboundary.ErrEnrolmentRetired) {
		return deviceFacts{}, ErrConflict
	} else if err != nil {
		return deviceFacts{}, err
	}
	var platform pgtype.Text
	if err := tx.QueryRow(ctx, `SELECT d.platform FROM mdm_enrolments e JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id WHERE e.id=$1 AND e.enabled AND NOT e.checked_out`, enrolment).Scan(&platform); errors.Is(err, pgx.ErrNoRows) {
		return deviceFacts{}, ErrConflict
	} else if err != nil {
		return deviceFacts{}, err
	}
	if !platform.Valid || platform.String != "macos" {
		return deviceFacts{}, ErrIneligible
	}
	return readDeviceFacts(ctx, tx, channel)
}

func (s *Service) prepareRotationSecret(ctx context.Context) (heldSecret, error) {
	password, err := generatePassword(rand.Reader)
	if err != nil {
		return heldSecret{}, ErrUnavailable
	}
	defer clear(password)
	id := uuid.New()
	sealed, err := sealPassword(ctx, s.custody, id, password)
	if err != nil {
		return heldSecret{}, ErrUnavailable
	}
	return heldSecret{id: id, sealed: sealed}, nil
}

// queueRotation uses the same eligibility and custody whether the trigger is
// manual or automatic. Its caller holds the mutation scope and settles any old command.
func (s *Service) queueRotation(ctx context.Context, tx pgx.Tx, facts deviceFacts, enrolment uuid.UUID, secret heldSecret, actor pgtype.UUID, automaticReason string, now time.Time) (Receipt, error) {
	block, created, err := rotationEligibility(ctx, tx, facts, enrolment, true)
	if err != nil {
		return Receipt{}, err
	}
	switch block {
	case "":
	case BlockedChangeOpen:
		return Receipt{}, ErrConflict
	default:
		return Receipt{}, ErrIneligible
	}
	guid, ok, err := readAccountGUID(ctx, tx, facts, enrolment, created.account.ShortName)
	if err != nil {
		return Receipt{}, err
	}
	if !ok {
		return Receipt{}, ErrIneligible
	}
	channel, credential, sealed := facts.Channel, secret.id, secret.sealed
	var server, profile string
	if err = tx.QueryRow(ctx, `SELECT server_id, profile_uuid FROM mdm_ade_local_admin_custody WHERE id=$1 AND enrolment_id=$2 AND device_channel_id=$3`, created.id, enrolment, channel).Scan(&server, &profile); err != nil {
		return Receipt{}, err
	}
	// The interval in force for the next due date is the policy's current one
	// when the profile still has a policy.
	days := created.rotationDays
	if err = tx.QueryRow(ctx, `SELECT rotation_interval_days FROM mdm_ade_local_admin_policies WHERE server_id=$1 AND profile_uuid=$2`, server, profile).Scan(&days); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return Receipt{}, err
	}
	commandID, commandUUID := uuid.New(), uuid.New()
	var origin commandorigin.Origin
	if actor.Valid {
		origin = commandorigin.Personal(actor.Bytes, auth.AdmittedUse(ctx), PasswordCapability)
	} else {
		origin = commandorigin.Automatic("scheduled password rotation")
	}
	if err = enqueuePlaceholder(ctx, tx, enrolment, commandID, commandUUID, commandSetAutoAdminPassword, now, origin); err != nil {
		return Receipt{}, err
	}
	account := created.account
	if _, err = tx.Exec(ctx, `INSERT INTO mdm_ade_local_admin_custody(id,device_channel_id,enrolment_id,authentication_generation,operation,state,command_id,server_id,profile_uuid,
  admin_short_name,admin_full_name,admin_hidden,primary_account,rotation_interval_days,account_guid,dek_generation,aad_version,nonce,ciphertext,tag,requested_by,requested_at,updated_at,automatic_rotation_reason)
VALUES($1,$2,$3,$4,'rotate','pending',$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$20,NULLIF($21,''))`,
		credential, channel, enrolment, facts.Generation, commandID, server, profile,
		account.ShortName, account.FullName, account.Hidden, account.PrimaryAccount, days, guid,
		sealed.DEKGeneration, sealed.AADVersion, sealed.Nonce, sealed.Ciphertext, sealed.Tag, actor, now, automaticReason); err != nil {
		return Receipt{}, err
	}
	var entry audit.Entry
	if automaticReason == "" {
		entry, err = audit.NewMDMLocalAdminRotationRequested(actor.Bytes, enrolment, credential, commandUUID, now)
	} else {
		entry, err = audit.NewMDMLocalAdminAutomaticRotation(audit.Server(), enrolment, credential, commandUUID, automaticReason, now)
	}
	if err != nil {
		return Receipt{}, err
	}
	if err = s.appender.Append(ctx, tx, entry); err != nil {
		return Receipt{}, err
	}
	return Receipt{EnrolmentID: enrolment, CredentialID: credential, CommandUUID: commandUUID, Operation: OperationRotate, State: StatePending, RequestedAt: now.UTC()}, nil
}

// Reveal is the one response that carries a password. It is never cached,
// logged or stored.
type Reveal struct {
	EnrolmentID       uuid.UUID `json:"enrolmentId"`
	CredentialID      uuid.UUID `json:"credentialId"`
	ShortName         string    `json:"adminShortName"`
	Password          string    `json:"password"`
	State             string    `json:"state"`
	GenerationCurrent bool      `json:"generationCurrent"`
}

// ValidReasonCode admits only the closed reveal reason vocabulary.
func ValidReasonCode(reason string) bool {
	return audit.ValidMDMSecretRevealReason(reason)
}

// Reveal returns one revealable version's password to an authorised caller.
// The password is opened before the authoritative transaction and
// returned only after that transaction re-proves authority, re-reads the
// version and commits its value-free audit event; any refusal returns nothing
// and audits nothing.
func (s *Service) Reveal(ctx context.Context, session auth.Session, enrolment, credential uuid.UUID, reasonCode string) (Reveal, error) {
	if s == nil || s.pool == nil || s.custody == nil || s.appender == nil || enrolment == uuid.Nil || credential == uuid.Nil || !ValidReasonCode(reasonCode) {
		return Reveal{}, ErrInvalid
	}
	actor, sessionID, err := sessionIdentity(session)
	if err != nil {
		return Reveal{}, err
	}
	held, err := func() (heldSecret, error) {
		tx, err := s.pool.Begin(ctx)
		if err != nil {
			return heldSecret{}, err
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if err = requirePasswordAuthority(ctx, tx, actor, sessionID, enrolment); err != nil {
			return heldSecret{}, err
		}
		v, channel, err := revealableVersion(ctx, tx, enrolment, credential)
		if err != nil {
			return heldSecret{}, err
		}
		return readSealed(ctx, tx, v.id, enrolment, channel)
	}()
	if errors.Is(err, pgx.ErrNoRows) {
		return Reveal{}, ErrNotFound
	}
	if err != nil {
		return Reveal{}, err
	}
	password, err := openPassword(ctx, s.custody, held.id, held.sealed)
	if err != nil {
		return Reveal{}, ErrUnavailable
	}
	defer clear(password)
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return Reveal{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	// Serialise disclosure with updates to the same device's custody.
	if _, err = mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{enrolment}}); err != nil {
		return Reveal{}, err
	}
	if err = requirePasswordAuthority(ctx, tx, actor, sessionID, enrolment); err != nil {
		return Reveal{}, err
	}
	v, channel, err := revealableVersion(ctx, tx, enrolment, credential)
	if err != nil {
		return Reveal{}, err
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return Reveal{}, err
	}
	state := v.disclosureState(nil)
	if v.fresh() && state == StateCurrent {
		heldVersions, err := readVersions(ctx, tx, versionScope{channel: channel, enrolment: enrolment}, noLimit, selectHeld, uuid.Nil, false)
		if err != nil {
			return Reveal{}, err
		}
		state = v.disclosureState(heldVersions)
	}
	if v.fresh() && (state == StateCurrent || state == StatePending || state == StateUncertain) {
		// Only a successful, audited reveal arms a timer. A pending command's
		// marker only takes effect if it becomes current or uncertain.
		if _, err = tx.Exec(ctx, `UPDATE mdm_ade_local_admin_custody SET first_revealed_at=$3
WHERE enrolment_id=$1 AND id=$2 AND first_revealed_at IS NULL`, enrolment, credential, now); err != nil {
			return Reveal{}, err
		}
	}
	entry, err := audit.NewMDMLocalAdminPasswordRevealed(actor, enrolment, credential, state, v.fresh(), reasonCode, now)
	if err != nil {
		return Reveal{}, err
	}
	if err = s.appender.Append(ctx, tx, entry); err != nil {
		return Reveal{}, err
	}
	if err = requirePasswordAuthority(ctx, tx, actor, sessionID, enrolment); err != nil {
		return Reveal{}, err
	}
	if err = tx.Commit(ctx); err != nil {
		return Reveal{}, err
	}
	return Reveal{EnrolmentID: enrolment, CredentialID: credential, ShortName: v.account.ShortName, Password: string(password), State: state, GenerationCurrent: v.fresh()}, nil
}

// revealableVersion reads one version of exactly this enrolment and refuses
// one the device never held. A version of another enrolment, even on the
// same device channel, is not found: an earlier enrolment's versions are
// revealable only through that enrolment, and audited under it.
func revealableVersion(ctx context.Context, tx pgx.Tx, enrolment, credential uuid.UUID) (version, string, error) {
	facts, err := enrolmentFacts(ctx, tx, enrolment)
	if err != nil {
		return version{}, "", err
	}
	found, err := readVersions(ctx, tx, enrolmentScope(facts, enrolment), 1, selectOne, credential, false)
	if err != nil {
		return version{}, "", err
	}
	if len(found) != 1 || found[0].enrolment != enrolment {
		return version{}, "", ErrNotFound
	}
	if !found[0].revealable() {
		return version{}, "", ErrConflict
	}
	return found[0], facts.Channel, nil
}

// disclosureState is shared by the status, reveal and audit views. A change
// that may have reached the Mac leaves either password possible.
func (v version) disclosureState(versions []version) string {
	state := v.effective()
	if !v.fresh() {
		return state
	}
	if v.requesterClosed && state == StatePending {
		return StateUncertain
	}
	if state == StateCurrent {
		for _, other := range versions {
			if !other.fresh() || other.requestedAt.Before(v.requestedAt) {
				continue
			}
			switch other.effective() {
			case StateUncertain:
				return StateUncertain
			case StatePending:
				if other.requesterClosed {
					return StateUncertain
				}
			}
		}
	}
	return state
}
