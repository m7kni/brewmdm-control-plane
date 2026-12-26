package activationlock

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/micromdm/plist"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

var (
	ErrForbidden   = errors.New("activation lock authority is missing")
	ErrConflict    = errors.New("activation lock request conflicts with current state")
	ErrNotFound    = errors.New("activation lock custody not found")
	ErrIneligible  = errors.New("activation lock target is ineligible")
	ErrUnavailable = errors.New("activation lock custody unavailable")
)

// StatusCapability gates the value-free custody status.
const StatusCapability = authz.FleetRead

// RevealCapability gates a bypass-code reveal (Owner, Admin or delegated custom
// role with fleet.read); each reveal also needs the session's shared step-up
// window and enrolment scope. The Activation Lock policy stays Owner-only under
// fresh native Owner step-up.
const RevealCapability = authz.DeviceSecretsReveal

// LockCapability gates locking one device to the organisation. It is the
// authority to change the mdm.ade.activationLock setting, which locks every
// device that enrols (owner decision, 2026-12-22).
const LockCapability = runtimesettings.WriteCapability

// policyCommandTTL matches the ordinary one-week MDM command lifetime.
const policyCommandTTL = 7 * 24 * time.Hour

// Status is the per-device Activation Lock projection. It never carries the
// code. The DeviceInformation report is separate from the Mac observation.
type Status struct {
	ServerCode     *ServerStatus `json:"serverCode,omitempty"`
	ServerEligible bool          `json:"serverEligible,omitempty"`
	// ServerUnavailable says why an iPhone or iPad cannot take an
	// organisation-linked request now. It is absent when the device can, when a
	// settled request already answers, and for any other platform.
	ServerUnavailable ServerUnavailableReason `json:"serverUnavailable,omitempty"`
	EnrolmentID       uuid.UUID               `json:"enrolmentId"`
	Custody           string                  `json:"custody"`
	Platform          *string                 `json:"platform"`
	WindowStartedAt   *time.Time              `json:"windowStartedAt"`
	WindowEndsAt      *time.Time              `json:"windowEndsAt"`
	LastRequestedAt   *time.Time              `json:"lastRequestedAt"`
	MissedAt          *time.Time              `json:"missedAt"`
	EscrowedAt        *time.Time              `json:"escrowedAt"`
	// EscrowCurrent is true only when the escrowed code came from the
	// device's current Authenticate generation; an earlier generation's code
	// is kept (it may still be the only one) but is no longer current.
	EscrowCurrent            bool            `json:"escrowCurrent"`
	ActivationLockEnabled    *bool           `json:"activationLockEnabled"`
	ActivationLockObservedAt *time.Time      `json:"activationLockObservedAt"`
	MacObservation           *MacObservation `json:"macObservation"`
}

// Reveal is the one response that carries a code. It is never cached, logged
// or stored.
type Reveal struct {
	EnrolmentID uuid.UUID `json:"enrolmentId"`
	BypassCode  string    `json:"bypassCode"`
	EscrowedAt  time.Time `json:"escrowedAt"`
	// EscrowCurrent is false when the code came from an earlier Authenticate
	// generation: the device has since been erased or re-enrolled and may hold
	// a different code that has not been fetched yet.
	EscrowCurrent bool `json:"escrowCurrent"`
}

type PolicyReceipt struct {
	EnrolmentID            uuid.UUID `json:"enrolmentId"`
	CommandUUID            uuid.UUID `json:"commandUuid"`
	AllowedWhileSupervised bool      `json:"allowedWhileSupervised"`
	State                  string    `json:"state"`
	RequestedAt            time.Time `json:"requestedAt"`
}

type Service struct {
	provider     ServerProvider
	serverReveal bool
	pool         *pgxpool.Pool
	custody      mdmboundary.EscrowCustody
	appender     audit.Appender
	// enrolmentLocks is shared by the copies a Service hands out.
	enrolmentLocks *enrolmentLockTries
}

func NewService(pool *pgxpool.Pool, custody mdmboundary.EscrowCustody, appender audit.Appender) *Service {
	return &Service{pool: pool, custody: custody, appender: appender, enrolmentLocks: newEnrolmentLockTries()}
}

func sessionIdentity(session auth.Session) (uuid.UUID, uuid.UUID, error) {
	actor, err := canonicalid.Read(session.UserID)
	if err != nil {
		return uuid.Nil, uuid.Nil, ErrForbidden
	}
	sessionID, err := canonicalid.Read(session.ID)
	if err != nil || session.Scope != auth.GeneralSession {
		return uuid.Nil, uuid.Nil, ErrForbidden
	}
	return actor, sessionID, nil
}

// requireOwnerStepUp is the existing fresh native Owner predicate (the
// passkey-backed Owner credential that minted the session, locked through
// commit). It gates the Owner-only Activation Lock policy.
func requireOwnerStepUp(ctx context.Context, tx pgx.Tx, actor, sessionID uuid.UUID) error {
	if sessionID == uuid.Nil {
		return requireDeviceSecrets(ctx, tx, actor, "")
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return err
	}
	if err = auth.RequireFreshNativeOwnerSession(ctx, tx, actor, sessionID, now); err != nil {
		return ErrForbidden
	}
	return nil
}

// requireLockAuthority is the check a change of the mdm.ade.activationLock
// setting makes: LockCapability on the live signed-in session, with no step-up.
func requireLockAuthority(ctx context.Context, tx pgx.Tx, actor, sessionID uuid.UUID) error {
	if sessionID == uuid.Nil {
		return requireDeviceSecrets(ctx, tx, actor, LockCapability)
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return err
	}
	if err = auth.RequireSessionCapability(ctx, tx, actor, sessionID, now, LockCapability); errors.Is(err, auth.ErrSessionUnavailable) {
		return ErrForbidden
	}
	return err
}

// requireRevealWindow decides a reveal on the session's shared step-up window
// (#1550 AC7, elevated mode): device-secrets.reveal with an identity-provider
// proof inside the window. Its rows stay locked until the transaction ends. A
// proof that is only too old marks the request step-up-required. The capability
// check decides which sessions qualify (#1668): this function adds no rule of
// its own.
func requireRevealWindow(ctx context.Context, tx pgx.Tx, actor, sessionID, enrolment uuid.UUID) error {
	if sessionID == uuid.Nil {
		return requireDeviceSecrets(ctx, tx, actor, RevealCapability)
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return err
	}
	if err = auth.RequireTargetedSessionCapability(ctx, tx, actor, sessionID, now, RevealCapability, true, devicescope.Target{Kind: devicescope.TargetEnrolment, ID: enrolment}); err != nil {
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrForbidden
		}
		return err
	}
	return nil
}

func requireDeviceSecrets(ctx context.Context, tx pgx.Tx, actor uuid.UUID, capability authz.Capability) error {
	err := auth.RequireAgentOperation(ctx, tx, actor, capability, true)
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return ErrForbidden
	}
	return err
}

// Status returns the value-free custody projection for one enrolment's device.
func (s *Service) Status(ctx context.Context, session auth.Session, enrolment uuid.UUID) (Status, error) {
	if s == nil || s.pool == nil || enrolment == uuid.Nil {
		return Status{}, ErrInvalid
	}
	out := Status{EnrolmentID: enrolment, Custody: "not-watched"}
	err := store.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		if session.AgentGrant != nil {
			err = auth.RequireAgentDeviceSecrets(ctx, tx, session, StatusCapability, false)
		} else {
			actor, sid, identityErr := sessionIdentity(session)
			if identityErr != nil {
				return identityErr
			}
			err = auth.RequireSessionCapabilityRead(ctx, tx, actor, sid, now, StatusCapability)
		}
		if err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrForbidden
			}
			return err
		}
		var channel, devicePlatform string
		var target macObservationTarget
		if err = tx.QueryRow(ctx, `SELECT device_channel_id,COALESCE(platform,''),enabled AND NOT checked_out,
       channel='device' AND enrollment<>'user',supervision_known,supervised,ade
FROM mdm_enrolment_validation_target WHERE enrolment_id=$1`, enrolment).Scan(
			&channel, &devicePlatform, &target.active, &target.deviceEnrolment, &target.supervisionKnown, &target.supervised, &target.ade); errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		var platform, state string
		var started, ends time.Time
		var fresh bool
		// Custody for an earlier Authenticate generation is stale: the device
		// has a new code that nothing has fetched yet, so it reads as pending
		// with no window, request or miss until the sweep restarts it.
		err = tx.QueryRow(ctx, `SELECT c.platform,c.authentication_generation IS NOT DISTINCT FROM d.authentication_generation,c.state,
  c.window_started_at,c.window_ends_at,c.last_requested_at,c.missed_at
FROM mdm_activation_lock_custody c JOIN mdm_devices d ON d.device_channel_id=c.device_channel_id WHERE c.device_channel_id=$1`, channel).
			Scan(&platform, &fresh, &state, &started, &ends, &out.LastRequestedAt, &out.MissedAt)
		switch {
		case err == nil && fresh:
			started, ends = started.UTC(), ends.UTC()
			out.Custody, out.Platform, out.WindowStartedAt, out.WindowEndsAt = state, &platform, &started, &ends
		case err == nil:
			out.Custody, out.Platform, out.LastRequestedAt, out.MissedAt = "pending", &platform, nil, nil
		case !errors.Is(err, pgx.ErrNoRows):
			return err
		}
		var escrowed time.Time
		if err = tx.QueryRow(ctx, `SELECT x.escrowed_at,x.authentication_generation IS NOT DISTINCT FROM d.authentication_generation
FROM mdm_activation_lock_bypass_escrow x JOIN mdm_devices d ON d.device_channel_id=x.device_channel_id WHERE x.device_channel_id=$1`, channel).Scan(&escrowed, &out.EscrowCurrent); err == nil {
			escrowed = escrowed.UTC()
			out.EscrowedAt = &escrowed
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if err = s.serverStatus(ctx, tx, &out, devicePlatform); err != nil {
			return err
		}
		if devicePlatform == "macos" {
			out.MacObservation, err = s.readMacObservation(ctx, tx, enrolment, target)
		} else {
			out.ActivationLockEnabled, out.ActivationLockObservedAt, err = readDeviceInformationLock(ctx, tx, enrolment)
		}
		if err != nil {
			return err
		}
		for _, t := range []*time.Time{out.LastRequestedAt, out.MissedAt} {
			if t != nil {
				*t = t.UTC()
			}
		}
		return nil
	})
	if err != nil {
		return Status{}, err
	}
	return out, nil
}

func readDeviceInformationLock(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID) (*bool, *time.Time, error) {
	var raw []byte
	var observed time.Time
	err := tx.QueryRow(ctx, `SELECT value,observed_at FROM mdm_inventory_facts WHERE enrolment_id=$1 AND request_type='DeviceInformation' AND path='DeviceInformation/QueryResponses/IsActivationLockEnabled'`, enrolment).Scan(&raw, &observed)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	var enabled *bool
	if json.Unmarshal(raw, &enabled) != nil || enabled == nil {
		return nil, nil, nil
	}
	observed = observed.UTC()
	return enabled, &observed, nil
}

// ValidReasonCode admits only the closed reveal reason vocabulary.
func ValidReasonCode(reason string) bool {
	return audit.ValidMDMSecretRevealReason(reason)
}

// RevealInWindow reveals the escrowed code on the session's shared step-up
// window (requireRevealWindow). The window is proved before any custody work, the code is
// opened holding no connection, and the authoritative transaction proves the
// window again under locks, pins the escrow row, appends the code-free audit
// event (which records the window as the step-up) and proves the window once
// more immediately before its commit. Ended elevated access or a proof that
// ages out in between refuses the reveal and audits nothing.
func (s *Service) RevealInWindow(ctx context.Context, session auth.Session, enrolment uuid.UUID, reasonCode string) (Reveal, error) {
	if s == nil || s.pool == nil || s.custody == nil || s.appender == nil || enrolment == uuid.Nil || !ValidReasonCode(reasonCode) {
		return Reveal{}, ErrInvalid
	}
	actor, sessionID, err := auth.OperationIdentity(session)
	if err != nil {
		return Reveal{}, ErrForbidden
	}
	stepUp := audit.MDMSecretRevealStepUpWindow
	if session.AgentGrant != nil {
		stepUp = audit.MDMSecretRevealAgentCredential
	}
	var held heldEscrow
	err = store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := requireRevealWindow(ctx, tx, actor, sessionID, enrolment); err != nil {
			return err
		}
		channel, err := enrolmentChannel(ctx, tx, enrolment)
		if err != nil {
			return err
		}
		held, err = s.readHeldEscrow(ctx, tx, channel, enrolment)
		return err
	})
	if err != nil {
		return Reveal{}, err
	}
	code, err := s.openHeld(ctx, held)
	if err != nil {
		return Reveal{}, ErrUnavailable
	}
	defer clear(code)
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return Reveal{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err = requireRevealWindow(ctx, tx, actor, sessionID, enrolment); err != nil {
		return Reveal{}, err
	}
	channel, err := enrolmentChannel(ctx, tx, enrolment)
	if err != nil {
		return Reveal{}, err
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return Reveal{}, err
	}
	escrowCurrent, err := s.recordReveal(ctx, tx, actor, enrolment, channel, reasonCode, stepUp, held.id, now)
	if err != nil {
		return Reveal{}, err
	}
	if err = requireRevealWindow(ctx, tx, actor, sessionID, enrolment); err != nil {
		return Reveal{}, err
	}
	if err = tx.Commit(ctx); err != nil {
		return Reveal{}, err
	}
	return Reveal{EnrolmentID: enrolment, BypassCode: string(code), EscrowedAt: held.escrowed, EscrowCurrent: escrowCurrent}, nil
}

// enrolmentChannel resolves an enrolment of any state: an unenrolled,
// Activation-Locked device is the case custody exists for.
func enrolmentChannel(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID) (string, error) {
	var channel string
	err := tx.QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, enrolment).Scan(&channel)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNotFound
	}
	return channel, err
}

// recordReveal pins the channel's escrow row, which must still be the one
// opened, and appends the reveal's audit event naming the step-up that
// authorised it. It reports whether the code is from the device's current
// Authenticate generation.
func (s *Service) recordReveal(ctx context.Context, tx pgx.Tx, actor, enrolment uuid.UUID, channel, reasonCode, stepUp string, opened uuid.UUID, now time.Time) (bool, error) {
	if s.serverReveal {
		var current bool
		var generation uuid.UUID
		err := tx.QueryRow(ctx, `SELECT authentication_generation,escrow_current FROM mdm_activation_lock_server_code_status($1) WHERE server_code_id=$2`, enrolment, opened).Scan(&generation, &current)
		if errors.Is(err, pgx.ErrNoRows) {
			return false, ErrConflict
		}
		if err != nil {
			return false, err
		}
		entry, err := audit.NewMDMActivationLockServerReveal(actor, enrolment, opened, generation, current, reasonCode, stepUp, now)
		if err != nil {
			return false, err
		}
		return current, s.appender.Append(ctx, tx, entry)
	}
	// The escrow row is pinned; its generation's currency is read against the
	// device row as of this statement (an Authenticate racing the reveal
	// commits after it and is audited by the next reveal).
	var current uuid.UUID
	var escrowGeneration uuid.NullUUID
	var escrowCurrent bool
	err := tx.QueryRow(ctx, `SELECT x.id,x.authentication_generation,x.authentication_generation IS NOT DISTINCT FROM d.authentication_generation
FROM mdm_activation_lock_bypass_escrow x JOIN mdm_devices d ON d.device_channel_id=x.device_channel_id
WHERE x.device_channel_id=$1 FOR SHARE OF x`, channel).Scan(&current, &escrowGeneration, &escrowCurrent)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, ErrNotFound
	}
	if err != nil {
		return false, err
	}
	if current != opened {
		// A newer code replaced the one opened; the caller begins again.
		return false, ErrConflict
	}
	entry, err := audit.NewMDMActivationLockBypassRevealed(actor, enrolment, opened, escrowGeneration, escrowCurrent, reasonCode, stepUp, now)
	if err != nil {
		return false, err
	}
	return escrowCurrent, s.appender.Append(ctx, tx, entry)
}

type heldEscrow struct {
	id       uuid.UUID
	sealed   mdmboundary.EscrowCiphertext
	escrowed time.Time
}

// readHeldEscrow reads the channel's sealed code.
func (s *Service) readHeldEscrow(ctx context.Context, tx pgx.Tx, channel string, enrolment uuid.UUID) (heldEscrow, error) {
	if s.serverReveal {
		env, err := ReadServerEnvelope(ctx, tx, enrolment)
		return heldEscrow{id: env.ID, sealed: env.Sealed, escrowed: env.SealedAt}, err
	}
	var held heldEscrow
	var generation int32
	var aad int16
	err := tx.QueryRow(ctx, `SELECT id,dek_generation,aad_version,nonce,ciphertext,tag,escrowed_at FROM mdm_activation_lock_bypass_escrow WHERE device_channel_id=$1`, channel).
		Scan(&held.id, &generation, &aad, &held.sealed.Nonce, &held.sealed.Ciphertext, &held.sealed.Tag, &held.escrowed)
	if errors.Is(err, pgx.ErrNoRows) {
		return heldEscrow{}, ErrNotFound
	}
	if err != nil {
		return heldEscrow{}, err
	}
	if generation != 1 || aad != 1 {
		return heldEscrow{}, ErrUnavailable
	}
	held.sealed.DEKGeneration, held.sealed.AADVersion = 1, 1
	held.escrowed = held.escrowed.UTC()
	return held, nil
}

// SetPolicy queues Settings MDMOptions.ActivationLockAllowedWhileSupervised for
// a supervised device under fresh native Owner step-up. Allowing user-linked
// Activation Lock is refused until a bypass code is escrowed: Apple requires
// the server to "fetch a bypass code that the device creates and store it
// before allowing the user to turn on Activation Lock".
func (s *Service) SetPolicy(ctx context.Context, session auth.Session, enrolment uuid.UUID, allowed bool, key string) (PolicyReceipt, error) {
	if s == nil || s.pool == nil || s.appender == nil || enrolment == uuid.Nil || !adminapi.MDMIdempotencyKeyLengthOK(len(key)) || strings.ContainsFunc(key, func(c rune) bool { return c < '!' || c > '~' }) {
		return PolicyReceipt{}, ErrInvalid
	}
	actor, sessionID, err := auth.OperationIdentity(session)
	if err != nil {
		return PolicyReceipt{}, ErrForbidden
	}
	encoded, err := json.Marshal(struct {
		Enrolment uuid.UUID
		Allowed   bool
	}{enrolment, allowed})
	if err != nil {
		return PolicyReceipt{}, err
	}
	fingerprint := sha256.Sum256(encoded)
	digest := auth.OperationDigest(session, "brewmdm.mdm-activation-lock-policy/v1:"+actor.String()+":"+key)
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return PolicyReceipt{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	requireOwner := func() error { return requireOwnerStepUp(ctx, tx, actor, sessionID) }
	if err = requireOwner(); err != nil {
		return PolicyReceipt{}, err
	}
	if _, err = mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{enrolment}}); errors.Is(err, pgx.ErrNoRows) {
		return PolicyReceipt{}, ErrNotFound
	} else if err != nil {
		return PolicyReceipt{}, err
	}
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "brewmdm.mdm-activation-lock-policy-receipt/v1:"+hex.EncodeToString(digest[:])); err != nil {
		return PolicyReceipt{}, err
	}
	if err = requireOwner(); err != nil {
		return PolicyReceipt{}, err
	}
	var storedFingerprint, storedBody []byte
	err = tx.QueryRow(ctx, `SELECT request_fingerprint,response_json FROM mdm_remote_operation_receipts WHERE idempotency_digest=$1 AND actor_user_id=$2`, digest[:], actor).Scan(&storedFingerprint, &storedBody)
	if err == nil {
		if !bytes.Equal(fingerprint[:], storedFingerprint) {
			return PolicyReceipt{}, ErrConflict
		}
		var result PolicyReceipt
		if err = json.Unmarshal(storedBody, &result); err != nil {
			return PolicyReceipt{}, err
		}
		if err = tx.Commit(ctx); err != nil {
			return PolicyReceipt{}, err
		}
		return result, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return PolicyReceipt{}, err
	}
	var channel string
	if err = tx.QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, enrolment).Scan(&channel); err != nil {
		return PolicyReceipt{}, err
	}
	if err = mdmboundary.RequireActiveDeviceChannel(ctx, tx, channel); errors.Is(err, mdmboundary.ErrEnrolmentRetired) {
		return PolicyReceipt{}, ErrConflict
	} else if err != nil {
		return PolicyReceipt{}, err
	}
	var rights int64
	err = tx.QueryRow(ctx, `SELECT r.rights_mask FROM mdm_enrolments e JOIN mdm_issued_access_rights r ON r.enrolment_id=e.id WHERE e.id=$1 AND e.device_channel_id=$2 AND e.enabled AND NOT e.checked_out FOR UPDATE OF e`, enrolment, channel).Scan(&rights)
	if errors.Is(err, pgx.ErrNoRows) {
		return PolicyReceipt{}, ErrConflict
	}
	if err != nil {
		return PolicyReceipt{}, err
	}
	if err = requireOwner(); err != nil {
		return PolicyReceipt{}, err
	}
	target, err := validationtarget.Read(ctx, mdmdb.New(tx), enrolment)
	if err != nil {
		return PolicyReceipt{}, err
	}
	if !policyEligible(target, rights) {
		return PolicyReceipt{}, ErrIneligible
	}
	if allowed {
		var escrowed bool
		// Only a code from the device's current Authenticate generation
		// counts: a re-enrolled device has a new code.
		if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_activation_lock_bypass_escrow x JOIN mdm_devices d ON d.device_channel_id=x.device_channel_id
WHERE x.device_channel_id=$1 AND x.authentication_generation IS NOT DISTINCT FROM d.authentication_generation)`, channel).Scan(&escrowed); err != nil {
			return PolicyReceipt{}, err
		}
		if !escrowed {
			return PolicyReceipt{}, ErrConflict
		}
	}
	commandID, commandUUID := uuid.New(), uuid.New()
	raw, err := plist.Marshal(map[string]any{"CommandUUID": commandUUID.String(), "Command": map[string]any{
		"RequestType": "Settings",
		"Settings":    []map[string]any{{"Item": "MDMOptions", "MDMOptions": map[string]any{"ActivationLockAllowedWhileSupervised": allowed}}},
	}})
	if err != nil {
		return PolicyReceipt{}, err
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return PolicyReceipt{}, err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at,requested_by_user_id,request_authority,agent_use_id) VALUES($1,$2,'Settings',$3,$4,$5,'secret-owner',$6)`, commandID, commandUUID.String(), raw, now.Add(policyCommandTTL), actor, session.AgentUseID()); err != nil {
		return PolicyReceipt{}, err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) SELECT $1,$2,$3,COALESCE(MAX(queue_position),0)+1,'queued' FROM mdm_enrolment_queue WHERE enrolment_id=$2`, uuid.New(), enrolment, commandID); err != nil {
		return PolicyReceipt{}, err
	}
	entry, err := audit.NewMDMActivationLockPolicyRequested(actor, enrolment, commandUUID, allowed, now)
	if err != nil {
		return PolicyReceipt{}, err
	}
	if err = s.appender.Append(ctx, tx, entry); err != nil {
		return PolicyReceipt{}, err
	}
	result := PolicyReceipt{EnrolmentID: enrolment, CommandUUID: commandUUID, AllowedWhileSupervised: allowed, State: "queued", RequestedAt: now.UTC()}
	body, err := json.Marshal(result)
	if err != nil {
		return PolicyReceipt{}, err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO mdm_remote_operation_receipts(idempotency_digest,actor_user_id,request_fingerprint,response_json,created_at) VALUES($1,$2,$3,$4,$5)`, digest[:], actor, fingerprint[:], body, now); err != nil {
		return PolicyReceipt{}, err
	}
	if err = requireOwner(); err != nil {
		return PolicyReceipt{}, err
	}
	if err = tx.Commit(ctx); err != nil {
		return PolicyReceipt{}, err
	}
	return result, nil
}

// policyEligible: the option only matters on a supervised device channel, and
// every key on the generated path plus the issued AllowSettings right must
// admit it for the persisted target.
func policyEligible(target schema.Target, rights int64) bool {
	if (target.Platform != "ios" && target.Platform != "macos") || target.Channel != "device" || target.Scope != "system" || target.Enrollment == "user" || !target.SupervisionKnown || !target.Supervised {
		return false
	}
	for _, key := range []string{"Settings.MDMOptions", "Settings.MDMOptions.Item", "Settings.MDMOptions.MDMOptions", "Settings.MDMOptions.MDMOptions.ActivationLockAllowedWhileSupervised"} {
		if schema.ValidateKey(schema.FamilyCommand, "Settings", key, target) != nil {
			return false
		}
	}
	return schema.CheckAccessRight(rights, "AllowSettings") == nil
}

// ForServerReveal selects server custody on a request-local copy. Unqualified
// reveals always use the device code, even when only a server code exists.
func (s Service) ForServerReveal() *Service {
	s.serverReveal = true
	return &s
}

func (s *Service) openHeld(ctx context.Context, held heldEscrow) ([]byte, error) {
	if s.serverReveal {
		return OpenServerEnvelope(ctx, s.custody, ServerEnvelope{ID: held.id, Sealed: held.sealed})
	}
	return open(ctx, s.custody, held.id, held.sealed)
}
