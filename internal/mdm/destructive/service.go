package destructive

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
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adesync"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/iosdestructive"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
	"github.com/m7kni/brewmdm-control-plane/internal/store/txentry"
	"github.com/micromdm/plist"
)

// Receipt is the secret-free queued-command receipt.
type Receipt struct {
	EnrolmentID uuid.UUID `json:"enrolmentId"`
	CommandUUID uuid.UUID `json:"commandUuid"`
	Command     string    `json:"command"`
	State       string    `json:"state"`
	RequestedAt time.Time `json:"requestedAt"`
	// OSFactNote is iosdestructive.OSFactStaleAtSend when a Lock or Erase was
	// queued without a fresh OS fact. It is kept on the stored receipt and is
	// not part of the response body.
	OSFactNote string `json:"-"`
}

// storedReceipt is the persisted form of a Receipt, with its operation note.
type storedReceipt struct {
	Receipt
	OSFactNote string `json:"osFactNote,omitempty"`
}

// sealTimeout bounds each separate envelope transaction. Enqueue releases all
// queue/target/authority resources before entering envelope custody.
const sealTimeout = 10 * time.Second

// osFactPollInterval is how often a refresh wait rereads the observation.
const osFactPollInterval = 250 * time.Millisecond

type Service struct {
	pool                 *pgxpool.Pool
	appender             audit.Appender
	factory              *brewcrypto.TxCipherFactory
	profileReturn        profileReturnRuntime
	adeReturnCredentials *ade.CredentialPreparation
	adeEnrollmentURL     string
	// osFactWait bounds the wait for a stale OS fact's refresh.
	osFactWait time.Duration
}

// NewService's cipher factory enables Mac Lock custody and binds configured
// ADE return custody to the same instance.
func NewService(pool *pgxpool.Pool, appender audit.Appender, factory *brewcrypto.TxCipherFactory) *Service {
	return &Service{pool: pool, appender: appender, factory: factory, osFactWait: iosdestructive.Limits().RefreshWait()}
}

// Enqueue queues one destructive command for one active device-channel
// enrolment. It re-proves device.destructive and the command's session
// policy inside the transaction after each authority-sensitive lock. The
// confirmation must match the command or ADE return phrase exactly. A browser's typed serial
// is checked on the locked target, not used to find one. A repeated
// Idempotency-Key returns the original receipt; any changed field, including
// a changed PIN, conflicts. The PIN enters the fingerprint only as a digest
// keyed by the instance DEK and bound to this actor and key, so the stored
// fingerprint cannot be tested against guessed PINs.
func (s *Service) Enqueue(ctx context.Context, session auth.Session, enrolment uuid.UUID, r Request, key string) (Receipt, error) {
	if s == nil || s.pool == nil || s.appender == nil || enrolment == uuid.Nil || !ValidRequest(r) || !adminapi.MDMIdempotencyKeyLengthOK(len(key)) || strings.ContainsFunc(key, func(c rune) bool { return c < '!' || c > '~' }) {
		return Receipt{}, ErrInvalid
	}
	phrase := ConfirmationPhrase(r.Command, enrolment)
	if r.ReturnToService != nil {
		phrase = ReturnToServiceConfirmationPhrase(enrolment)
	}
	if r.Confirmation != phrase || r.ConfirmationSerial != "" && !validConfirmationSerial(r.ConfirmationSerial) {
		return Receipt{}, ErrConfirmation
	}
	actor, sessionID, err := auth.OperationIdentity(session)
	if err != nil {
		return Receipt{}, ErrForbidden
	}
	// The receipt table is shared with remote operations and Lost Mode; the
	// domain prefix keeps the idempotency namespaces disjoint. RTS fingerprints
	// use only the request fields, including the profile reference, not its bytes.
	digest := auth.OperationDigest(session, "brewmdm.mdm-destructive/v1:"+actor.String()+":"+key)
	var pinDigest [32]byte
	if r.PIN != "" {
		// Use the command's authority contract, but release its locks and pool
		// slot before opening custody. The queue transaction re-proves authority
		// after any custody wait.
		if err = s.preflightAuthority(ctx, actor, sessionID, r.Command); err != nil {
			return Receipt{}, err
		}
		if pinDigest, err = s.pinDigest(ctx, digest[:], r.PIN); err != nil {
			return Receipt{}, err
		}
	}
	encoded, err := json.Marshal(struct {
		Enrolment              uuid.UUID
		Command, Confirmation  string
		Message, PhoneNumber   string
		PINPresent             bool
		PINDigest              [32]byte
		PreserveDataPlan       bool
		DisallowProximitySetup bool
		ConfirmationSerial     string                 `json:",omitempty"`
		ReturnToService        *ReturnToServiceIntent `json:",omitempty"`
	}{enrolment, r.Command, r.Confirmation, r.Message, r.PhoneNumber, r.PIN != "", pinDigest, r.PreserveDataPlan, r.DisallowProximitySetup, r.ConfirmationSerial, r.ReturnToService})
	clear(pinDigest[:])
	if err != nil {
		return Receipt{}, err
	}
	fingerprint := sha256.Sum256(encoded)
	clear(encoded)
	if r.ReturnToService != nil {
		// No OS refresh, fallback to ordinary erase or wait for new evidence.
		// Open usable ADE custody outside the transaction and only after
		// checking the operator's authority. The write transaction rechecks it.
		bounded, cancel := context.WithTimeout(ctx, sealTimeout)
		defer cancel()
		var prepared *ade.PreparedCredential
		if s.adeReturnCredentials != nil && r.ReturnToService.Mode == ReturnToServiceADE {
			if err := s.preflightAuthority(bounded, actor, sessionID, r.Command); err != nil {
				return Receipt{}, err
			}
			prepared, _ = s.adeReturnCredentials.Prepare(bounded)
			defer prepared.Close()
		}
		return s.enqueue(bounded, actor, sessionID, enrolment, r, digest, fingerprint, nil, prepared, nil)
	}
	if r.Command == CommandDeviceLock || r.Command == CommandEraseDevice {
		if s.requestOSFactRefresh(ctx, actor, sessionID, enrolment, r, digest) {
			s.awaitOSFact(ctx, enrolment)
		}
		if ctx.Err() != nil {
			// The operator confirmed this command and the device may be
			// lost: a dropped connection ends the refresh, whether it was
			// still being set up or already being waited on, not the
			// command. The queue transaction still re-proves authority.
			bounded, cancel := context.WithTimeout(context.WithoutCancel(ctx), sealTimeout)
			defer cancel()
			ctx = bounded
		}
	}
	return s.enqueue(ctx, actor, sessionID, enrolment, r, digest, fingerprint, nil, nil, nil)
}

// requestOSFactRefresh queues a DeviceInformation refresh when an iOS Lock or
// Erase would otherwise rest on an unfresh OS fact, and reports whether an
// answer is worth waiting for. It commits before any wait, so no lock or pool
// slot is held meanwhile. Every failure here means "do not wait": the queue
// transaction re-proves authority and eligibility and reports the real error,
// and a refresh fault must never stand between an operator and a Lock.
func (s *Service) requestOSFactRefresh(ctx context.Context, actor, sessionID, enrolment uuid.UUID, r Request, digest [32]byte) bool {
	// A stalled pool or database must not hold the confirmed command back: the
	// refresh gets the same bound as the wait that follows it.
	ctx, cancel := context.WithTimeout(ctx, s.osFactWait)
	defer cancel()
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err = mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{enrolment}}); err != nil {
		return false
	}
	if requireCommandAuthority(ctx, tx, actor, sessionID, r.Command) != nil {
		return false
	}
	var replay bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_remote_operation_receipts WHERE idempotency_digest=$1 AND actor_user_id=$2)`, digest[:], actor).Scan(&replay); err != nil || replay {
		return false
	}
	var channel string
	if err = tx.QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, enrolment).Scan(&channel); err != nil {
		return false
	}
	if mdmboundary.LockDeviceChannel(ctx, tx, channel) != nil {
		return false
	}
	var locked int
	if err = tx.QueryRow(ctx, `SELECT 1 FROM mdm_enrolments WHERE id=$1 AND device_channel_id=$2 AND enabled AND NOT checked_out FOR UPDATE`, enrolment, channel).Scan(&locked); err != nil {
		return false
	}
	if requireConfirmationSerial(ctx, tx, channel, r.ConfirmationSerial) != nil {
		return false
	}
	preflight, err := iosdestructive.ReadPreflight(ctx, tx, r.Command, enrolment)
	if err != nil || preflight.OSFact == iosdestructive.OSFactFresh {
		return false
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return false
	}
	expected, err := inventory.EnqueueOSFactRefresh(ctx, tx, enrolment, now)
	if err != nil || requireCommandAuthority(ctx, tx, actor, sessionID, r.Command) != nil || tx.Commit(ctx) != nil {
		return false
	}
	return expected
}

// requireConfirmationSerial checks the channel protected by LockTargetMutationScope.
// The serial is evidence of what the operator saw, never a routing key. Even
// an exact match is insufficient if another active channel shows that serial.
func requireConfirmationSerial(ctx context.Context, tx pgx.Tx, channel, typed string) error {
	if typed == "" { // The existing agent/API confirmation uses only the exact enrolment.
		return nil
	}
	var current *string
	var duplicate bool
	err := tx.QueryRow(ctx, `SELECT device.serial_number, EXISTS (
		SELECT 1 FROM mdm_devices other
		JOIN mdm_enrolments e ON e.device_channel_id=other.device_channel_id
		WHERE other.device_channel_id<>device.device_channel_id AND e.enabled AND NOT e.checked_out
		AND lower(other.serial_number COLLATE "C")=lower(device.serial_number COLLATE "C")
	) FROM mdm_devices device WHERE device.device_channel_id=$1`, channel).Scan(&current, &duplicate)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && (current == nil || *current != typed || duplicate) {
		return ErrConfirmation
	}
	return err
}

// awaitOSFact returns when the observation is fresh, the bounded wait ends or
// the request is cancelled. It holds no lock and decides nothing. The bound is
// a context deadline, so a polling read stalled on a pool connection or on
// PostgreSQL ends with the wait instead of outliving it; the caller's own
// context is left untouched for the queue transaction.
func (s *Service) awaitOSFact(ctx context.Context, enrolment uuid.UUID) {
	waitCtx, cancel := context.WithTimeout(ctx, s.osFactWait)
	defer cancel()
	ticker := time.NewTicker(osFactPollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-waitCtx.Done():
			return
		case <-ticker.C:
			if fact, err := iosdestructive.ReadOSFact(waitCtx, s.pool, enrolment); err == nil && fact == iosdestructive.OSFactFresh {
				return
			}
		}
	}
}

// macLockPreparation is operation-local material, never an authority lease.
// The second queue transaction must re-prove authority, target eligibility and
// rights, and rebuild the exact request for these fixed command/queue identities.
// Only ciphertext and in-memory comparison digests survive envelope custody.
type macLockPreparation struct {
	commandID, queueID, commandUUID uuid.UUID
	enrolment                       uuid.UUID
	channel                         string
	target                          MacTarget
	rights                          int64
	fingerprint, queued, delivered  [32]byte
	sealed                          brewcrypto.SealedEndpointSecret
}

func (s *Service) enqueue(ctx context.Context, actor, sessionID, enrolment uuid.UUID, r Request, digest, fingerprint [32]byte, prepared *macLockPreparation, adePrepared *ade.PreparedCredential, profilePush *enrol.PreparedADEPushInputs) (Receipt, error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return Receipt{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if adePrepared != nil {
		if err := adesync.HoldBridgeAssignmentFence(ctx, tx, adePrepared.Facts().ServerID); err != nil {
			return Receipt{}, ErrUnavailable
		}
	}
	if _, err = mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{enrolment}}); errors.Is(err, pgx.ErrNoRows) {
		return Receipt{}, ErrConflict
	} else if err != nil {
		return Receipt{}, err
	}
	profileMode := r.ReturnToService != nil && r.ReturnToService.Mode == ReturnToServiceProfile
	issue := profileIssueRequest(actor, sessionID, digest, fingerprint)
	requireAuthority := func() error {
		if err := requireCommandAuthority(ctx, tx, actor, sessionID, r.Command); err != nil {
			return err
		}
		if profileMode && s.profileReturn.issuer != nil {
			return requireProfileIssuer(ctx, tx, issue)
		}
		return nil
	}
	if err = requireAuthority(); err != nil {
		return Receipt{}, err
	}
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "brewmdm.mdm-destructive-receipt/v1:"+hex.EncodeToString(digest[:])); err != nil {
		return Receipt{}, err
	}
	if err = requireAuthority(); err != nil {
		return Receipt{}, err
	}
	var storedFingerprint, storedBody []byte
	err = tx.QueryRow(ctx, `SELECT request_fingerprint,response_json FROM mdm_remote_operation_receipts WHERE idempotency_digest=$1 AND actor_user_id=$2`, digest[:], actor).Scan(&storedFingerprint, &storedBody)
	if err == nil {
		if profileMode && s.profileReturn.issuer == nil {
			return Receipt{}, ErrUnavailable
		}
		if !bytes.Equal(fingerprint[:], storedFingerprint) {
			return Receipt{}, ErrConflict
		}
		var stored storedReceipt
		if err = json.Unmarshal(storedBody, &stored); err != nil {
			return Receipt{}, err
		}
		if err = tx.Commit(ctx); err != nil {
			return Receipt{}, err
		}
		stored.Receipt.OSFactNote = stored.OSFactNote
		return stored.Receipt, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return Receipt{}, err
	}
	var channel string
	if err = tx.QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, enrolment).Scan(&channel); errors.Is(err, pgx.ErrNoRows) {
		return Receipt{}, ErrConflict
	} else if err != nil {
		return Receipt{}, err
	}
	if err = mdmboundary.LockDeviceChannel(ctx, tx, channel); err != nil {
		return Receipt{}, err
	}
	if err = mdmboundary.RequireActiveDeviceChannel(ctx, tx, channel); errors.Is(err, mdmboundary.ErrEnrolmentRetired) {
		return Receipt{}, ErrConflict
	} else if err != nil {
		return Receipt{}, err
	}
	var rights *int64
	err = tx.QueryRow(ctx, `SELECT r.rights_mask FROM mdm_enrolments e LEFT JOIN mdm_issued_access_rights r ON r.enrolment_id=e.id WHERE e.id=$1 AND e.device_channel_id=$2 AND e.enabled AND NOT e.checked_out FOR UPDATE OF e`, enrolment, channel).Scan(&rights)
	if errors.Is(err, pgx.ErrNoRows) {
		return Receipt{}, ErrConflict
	}
	if err != nil {
		return Receipt{}, err
	}
	if rights == nil && r.ReturnToService == nil {
		return Receipt{}, ErrConflict
	}
	// Row locks may block longer than the freshness window. Use database time
	// again only after every target and queue-position lock is held.
	if err = requireAuthority(); err != nil {
		return Receipt{}, err
	}
	if err = requireConfirmationSerial(ctx, tx, channel, r.ConfirmationSerial); err != nil {
		return Receipt{}, err
	}
	commandID, queueID, commandUUID := uuid.New(), uuid.New(), uuid.New()
	if prepared != nil {
		commandID, queueID, commandUUID = prepared.commandID, prepared.queueID, prepared.commandUUID
	}
	var mac MacTarget
	var queued, sealedSource []byte
	defer func() { clear(sealedSource) }()
	var options audit.MDMDestructiveOptions
	var osFactNote string
	var handoff *adeReturnHandoff
	var profile *profileReturnHandoff
	if profileMode && s.profileReturn.issuer != nil {
		if profilePush == nil {
			// The push envelope uses the pool. Release the connection and locks
			// before preparing its public certificate, then repeat all admission
			// checks. Receipt replay above needs no access to push custody.
			if err = tx.Rollback(ctx); err != nil {
				return Receipt{}, err
			}
			profilePush, err = enrol.PrepareAccountDrivenPush(ctx, s.pool, s.profileReturn.manager)
			if err != nil || profilePush == nil {
				return Receipt{}, ErrUnavailable
			}
			return s.enqueue(ctx, actor, sessionID, enrolment, r, digest, fingerprint, nil, nil, profilePush)
		}
		profile, queued, options, err = s.admitProfileReturn(ctx, tx, enrolment, channel, commandID, queueID, commandUUID, rights, r, issue, profilePush)
	} else if r.ReturnToService != nil {
		handoff, queued, options, err = s.admitADEReturn(ctx, tx, enrolment, channel, commandUUID, rights, r, adePrepared)
	} else {
		target, readErr := validationtarget.Read(ctx, mdmdb.New(tx), enrolment)
		if readErr != nil {
			return Receipt{}, readErr
		}
		switch target.OS {
		case "iOS":
			queued, options, osFactNote, err = buildIOS(ctx, tx, enrolment, channel, commandUUID, r)
		case "macOS":
			var appleSilicon *bool
			if err = tx.QueryRow(ctx, `SELECT apple_silicon FROM mdm_devices WHERE device_channel_id=$1`, channel).Scan(&appleSilicon); err != nil {
				return Receipt{}, err
			}
			mac = MacTarget{Target: target, AppleSilicon: appleSilicon}
			if err = RequireMacIssuedAccessRight(r.Command, mac, *rights); err != nil {
				return Receipt{}, errors.Join(ErrIneligible, err)
			}
			var body MacBody
			if r.Command == CommandDeviceLock {
				body, err = BuildMacDeviceLock(mac, commandUUID, r)
			} else {
				body, err = BuildMacEraseDevice(mac, commandUUID, r)
			}
			if err == nil {
				queued = body.Queued
				if body.Options.PINIncluded {
					sealedSource = body.Delivered
				} else {
					clear(body.Delivered)
				}
				options = audit.MDMDestructiveOptions{Platform: audit.DestructivePlatformMacOS, Command: r.Command, MessageIncluded: body.Options.MessageIncluded, PhoneNumberIncluded: body.Options.PhoneNumberIncluded, PINIncluded: body.Options.PINIncluded,
					ObliterationBehavior: notApplicable(body.Options.Obliteration), ReturnToService: audit.DestructiveNotApplicable, UnlockTokenSource: audit.DestructiveNotApplicable}
			}
		default:
			err = refuse(iosdestructive.CodeUnsupportedPlatform)
		}
	}
	if err != nil {
		var refusal *iosdestructive.Refusal
		if errors.As(err, &refusal) {
			return Receipt{}, errors.Join(ErrIneligible, err)
		}
		return Receipt{}, err
	}
	if sealedSource != nil {
		if prepared == nil {
			prepared = &macLockPreparation{
				commandID: commandID, queueID: queueID, commandUUID: commandUUID,
				enrolment: enrolment, channel: channel, target: mac, rights: *rights,
				fingerprint: fingerprint, queued: sha256.Sum256(queued), delivered: sha256.Sum256(sealedSource),
			}
			// No effects have been written. Finish the entire queue transaction,
			// including its pool slot and canonical locks, BEFORE opening custody.
			if err = tx.Rollback(ctx); err != nil {
				return Receipt{}, err
			}
			prepared.sealed, err = s.seal(ctx, queueID, sealedSource)
			clear(sealedSource)
			if err != nil {
				return Receipt{}, ErrUnavailable
			}
			return s.enqueue(ctx, actor, sessionID, enrolment, r, digest, fingerprint, prepared, nil, nil)
		}
		// Fresh locked reads and the rebuilt body must match this preparation;
		// it cannot be reused for another request, record, or target snapshot.
		if prepared.enrolment != enrolment || prepared.channel != channel || prepared.fingerprint != fingerprint ||
			prepared.target.Target != mac.Target || prepared.target.AppleSilicon == nil || mac.AppleSilicon == nil || *prepared.target.AppleSilicon != *mac.AppleSilicon ||
			prepared.rights != *rights || prepared.queued != sha256.Sum256(queued) || prepared.delivered != sha256.Sum256(sealedSource) {
			return Receipt{}, ErrConflict
		}
	} else if prepared != nil {
		return Receipt{}, ErrConflict
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return Receipt{}, err
	}
	var agentUse uuid.NullUUID
	if sessionID == uuid.Nil {
		admitted, _ := auth.AdmittedAgent(ctx) // requireAuthority already checked this actor.
		agentUse = admitted.AgentUseID()
	}
	expires := now.Add(mdmcommand.DefaultCommandTTL)
	if profile != nil {
		expires = profile.receipt.ExpiresAt
	}
	if _, err = tx.Exec(ctx, `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at,agent_use_id,requested_by_user_id,request_authority) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, commandID, commandUUID.String(), r.Command, queued, expires, agentUse, actor, authz.DeviceDestructive); err != nil {
		return Receipt{}, err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) SELECT $1,$2,$3,COALESCE(MAX(queue_position),0)+1,'queued' FROM mdm_enrolment_queue WHERE enrolment_id=$2`, queueID, enrolment, commandID); err != nil {
		return Receipt{}, err
	}
	if profile != nil {
		if err = profile.insert(ctx, tx, actor, sessionID, agentUse, now); err != nil {
			return Receipt{}, err
		}
	}
	if handoff != nil {
		if err = handoff.insert(ctx, tx, commandID, enrolment, channel, actor, sessionID, agentUse, now); err != nil {
			return Receipt{}, err
		}
	}
	if prepared != nil {
		sealed := prepared.sealed
		if _, err = tx.Exec(ctx, `INSERT INTO mdm_sealed_command_bodies(queue_id,command_id,dek_generation,aad_version,nonce,ciphertext,tag) VALUES($1,$2,$3,$4,$5,$6,$7)`, queueID, commandID, sealed.DEKGeneration, sealed.AADVersion, sealed.Nonce, sealed.Ciphertext, sealed.Tag); err != nil {
			return Receipt{}, err
		}
	}
	// Authority has locked either the exact grant use or the persisted session.
	if sessionID == uuid.Nil {
		options.SessionKind = audit.DestructiveAgentCredential
	} else {
		var viaOIDC bool
		if err = tx.QueryRow(ctx, `SELECT oidc_identity_id IS NOT NULL FROM sessions WHERE id=$1 AND user_id=$2`, sessionID, actor).Scan(&viaOIDC); err != nil {
			return Receipt{}, err
		}
		options.SessionKind = audit.DestructiveSessionCredential
		if viaOIDC {
			options.SessionKind = audit.DestructiveSessionOIDC
		}
	}
	entry, err := audit.NewMDMDestructiveCommandRequested(actor, enrolment, commandUUID, options, now)
	if err != nil {
		return Receipt{}, err
	}
	if err = s.appender.Append(ctx, tx, entry); err != nil {
		return Receipt{}, err
	}
	result := Receipt{EnrolmentID: enrolment, CommandUUID: commandUUID, Command: r.Command, State: "queued", RequestedAt: now.UTC(), OSFactNote: osFactNote}
	body, err := json.Marshal(storedReceipt{Receipt: result, OSFactNote: osFactNote})
	if err != nil {
		return Receipt{}, err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO mdm_remote_operation_receipts(idempotency_digest,actor_user_id,request_fingerprint,response_json,created_at) VALUES($1,$2,$3,$4,$5)`, digest[:], actor, fingerprint[:], body, now); err != nil {
		return Receipt{}, err
	}
	if profile != nil {
		if err = checkADEReturnCurrentness(ctx, tx, profile.receipt.ExpiresAt, profile.observation, profile.certificateExpires); err != nil {
			return Receipt{}, err
		}
	}
	if handoff != nil {
		if err = recheckADEReturnEvidence(ctx, tx, adePrepared, handoff.observation, handoff.certificateExpires); err != nil {
			return Receipt{}, err
		}
	}
	if err = requireAuthority(); err != nil {
		return Receipt{}, err
	}
	if err = tx.Commit(ctx); err != nil {
		return Receipt{}, err
	}
	return result, nil
}

func notApplicable(value string) string {
	if value == "" {
		return audit.DestructiveNotApplicable
	}
	return value
}

// buildIOS runs the iOS preflight inside the locked transaction and builds the
// queued body. A ClearPasscode body is a secret-free placeholder: the
// UnlockToken is added only at delivery, from the current epoch's escrow. The
// returned note records a Lock or Erase queued without a fresh OS fact.
func buildIOS(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, channel string, commandUUID uuid.UUID, r Request) ([]byte, audit.MDMDestructiveOptions, string, error) {
	if r.PIN != "" {
		return nil, audit.MDMDestructiveOptions{}, "", refuse(iosdestructive.CodeOptionUnavailable)
	}
	preflight, err := iosdestructive.ReadPreflight(ctx, tx, r.Command, enrolment)
	if err != nil {
		return nil, audit.MDMDestructiveOptions{}, "", err
	}
	if preflight.DeviceChannelID != channel {
		return nil, audit.MDMDestructiveOptions{}, "", refuse(iosdestructive.CodeEnrolmentInactive)
	}
	var osFactNote string
	if preflight.OSFact != iosdestructive.OSFactFresh && (r.Command == CommandDeviceLock || r.Command == CommandEraseDevice) {
		osFactNote = iosdestructive.OSFactStaleAtSend
	}
	var raw []byte
	var options iosdestructive.AuditOptions
	switch r.Command {
	case CommandDeviceLock:
		raw, options, err = iosdestructive.BuildDeviceLock(preflight.Target, commandUUID, iosdestructive.LockRequest{Message: r.Message, PhoneNumber: r.PhoneNumber})
	case CommandEraseDevice:
		// RTS is a separate intent and cannot reach this ordinary erase builder.
		raw, options, err = iosdestructive.BuildEraseDevice(preflight.Target, commandUUID, iosdestructive.EraseRequest{PreserveDataPlan: r.PreserveDataPlan, DisallowProximitySetup: r.DisallowProximitySetup})
	case CommandClearPasscode:
		if preflight.UnlockEscrowID != UnlockEscrowRecordID(channel) {
			return nil, audit.MDMDestructiveOptions{}, "", refuse(iosdestructive.CodeUnlockTokenUnavailable)
		}
		raw, err = ClearPasscodePlaceholder(commandUUID)
		options = iosdestructive.AuditOptions{Command: CommandClearPasscode, UnlockTokenSource: iosdestructive.UnlockTokenFromEscrow}
	default:
		err = refuse(iosdestructive.CodeInvalidRequest)
	}
	if err != nil {
		return nil, audit.MDMDestructiveOptions{}, "", err
	}
	return raw, audit.MDMDestructiveOptions{
		Platform: audit.DestructivePlatformIOS, Command: options.Command,
		MessageIncluded: options.MessageIncluded, PhoneNumberIncluded: options.PhoneNumberIncluded,
		PreserveDataPlan: options.PreserveDataPlan, DisallowProximitySetup: options.DisallowProximitySetup,
		ObliterationBehavior: audit.DestructiveNotApplicable,
		ReturnToService:      notApplicable(options.ReturnToService),
		UnlockTokenSource:    notApplicable(options.UnlockTokenSource),
	}, osFactNote, nil
}

// ClearPasscodePlaceholder is the queued ClearPasscode payload. It carries no
// UnlockToken and is never sent: delivery replaces it with the materialised
// body or parks the command.
func ClearPasscodePlaceholder(commandUUID uuid.UUID) ([]byte, error) {
	if commandUUID == uuid.Nil {
		return nil, refuse(iosdestructive.CodeInvalidRequest)
	}
	return plist.Marshal(map[string]any{"CommandUUID": commandUUID.String(), "Command": map[string]any{"RequestType": CommandClearPasscode}})
}

// pinDigest keys the PIN to this request's idempotency digest under the
// instance DEK, outside the request transaction. Without a cipher factory no
// PIN-bearing request can be fingerprinted, so it is unavailable.
func (s *Service) pinDigest(ctx context.Context, binding []byte, pin string) ([32]byte, error) {
	if s.factory == nil {
		return [32]byte{}, ErrUnavailable
	}
	bounded, cancel := context.WithTimeout(ctx, sealTimeout)
	defer cancel()
	secret := []byte(pin)
	defer clear(secret)
	var digest [32]byte
	err := txentry.WithinEnvelopeResources(bounded, s.pool, s.factory.InstanceID(), func(scope *txentry.EnvelopeScope) error {
		cipher, e := s.factory.Open(bounded, scope)
		if e != nil {
			return e
		}
		defer cipher.Close()
		digest, e = cipher.MDMDestructivePINDigest(bounded, scope, binding, secret)
		return e
	})
	if err != nil {
		return [32]byte{}, ErrUnavailable
	}
	return digest, nil
}

func (s *Service) seal(ctx context.Context, queueID uuid.UUID, body []byte) (brewcrypto.SealedEndpointSecret, error) {
	if s.factory == nil {
		return brewcrypto.SealedEndpointSecret{}, ErrUnavailable
	}
	bounded, cancel := context.WithTimeout(ctx, sealTimeout)
	defer cancel()
	var sealed brewcrypto.SealedEndpointSecret
	err := txentry.WithinEnvelopeResources(bounded, s.pool, s.factory.InstanceID(), func(scope *txentry.EnvelopeScope) error {
		cipher, e := s.factory.Open(bounded, scope)
		if e != nil {
			return e
		}
		defer cipher.Close()
		sealed, e = cipher.SealMDMEscrow(bounded, scope, queueID.String(), body)
		return e
	})
	if err != nil {
		return brewcrypto.SealedEndpointSecret{}, ErrUnavailable
	}
	return sealed, nil
}

// preflightAuthority finishes (including releasing its connection) before any
// PIN custody work. It applies the same policy as the queue transaction.
func (s *Service) preflightAuthority(ctx context.Context, actor, sessionID uuid.UUID, command string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	return requireCommandAuthority(ctx, tx, actor, sessionID, command)
}

func requireCommandAuthority(ctx context.Context, tx pgx.Tx, actor, sessionID uuid.UUID, command string) error {
	if sessionID == uuid.Nil {
		err := auth.RequireAgentOperation(ctx, tx, actor, authz.DeviceDestructive, false)
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrForbidden
		}
		return err
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return err
	}
	// Only Lock can omit identity-provider step-up.
	// It still needs the same live device.destructive authority as Erase.
	if command == CommandDeviceLock {
		err = auth.RequireRoutineSessionCapability(ctx, tx, actor, sessionID, now, authz.DeviceDestructive)
	} else {
		err = auth.RequireFreshSessionCapability(ctx, tx, actor, sessionID, now, authz.DeviceDestructive)
	}
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return ErrForbidden
	}
	return err
}
