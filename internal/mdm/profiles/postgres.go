package profiles

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// PostgresStore owns profile storage and imperative queue insertion. The same
// transaction rechecks fresh OperationsCreate authority before it writes.
type PostgresStore struct {
	pool            *pgxpool.Pool
	appender        audit.Appender
	routing         RoutingConfig
	dispatchCustody *brewcrypto.InstanceDEKManager
	// patcherNeedsReview is WithPatcherReview's check. Without one, no patcher
	// preferences are sent except the return to ignore-all.
	patcherNeedsReview func(context.Context, pgx.Tx, uuid.UUID) (bool, error)
}

type RoutingConfig struct {
	DDMStatusSubscriptionsEnabled bool
	DeclarativeEnabled            bool
	ProfileHostReady              bool
	ProfileOrigin                 string
	// PatcherSendAllowed reports whether a publication's queued preferences may
	// leave for a Mac: with titles those that let its title be updated, otherwise
	// the ignore-all ones. Without it none do.
	PatcherSendAllowed func(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, publication int64, titles bool) (bool, error)
}

func NewPostgresStore(pool *pgxpool.Pool, appender audit.Appender, routing ...RoutingConfig) *PostgresStore {
	if pool == nil || appender == nil {
		return nil
	}
	var configured RoutingConfig
	if len(routing) == 1 {
		configured = routing[0]
	}
	return &PostgresStore{pool: pool, appender: appender, routing: configured}
}

// WithPatcherReview sets the check for an App Auto-Patch assignment that covers a
// Mac and needs a new review. Queued preferences are not sent while it holds.
func (store *PostgresStore) WithPatcherReview(needed func(context.Context, pgx.Tx, uuid.UUID) (bool, error)) *PostgresStore {
	store.patcherNeedsReview = needed
	return store
}

// WithDispatchCustody opens retained personalised files only after the
// download transaction admits the settings reader, device and secret grant.
func (store *PostgresStore) WithDispatchCustody(custody *brewcrypto.InstanceDEKManager) *PostgresStore {
	store.dispatchCustody = custody
	return store
}

func (store *PostgresStore) Target(ctx context.Context, session auth.Session, enrolmentID string) (schema.Target, error) {
	if store == nil || store.pool == nil {
		return schema.Target{}, ErrInvalidDelivery
	}
	enrolment, err := parseUUID(enrolmentID)
	if err != nil {
		return schema.Target{}, ErrInvalidDelivery
	}
	var target schema.Target
	err = storepkg.WithTx(ctx, store.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := requireCapability(ctx, tx, session, authz.OperationsCreate, false); err != nil {
			return err
		}
		row, err := mdmdb.New(store.pool).WithTx(tx).GetMDMProfileDeliveryTarget(ctx, pgconv.UUID(enrolment))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil || row.OperatingSystem == "" || row.OsVersion == "" {
			return ErrInvalidDelivery
		}
		target, err = validationtarget.Read(ctx, mdmdb.New(tx), enrolment)
		return err
	})
	return target, err
}

func (store *PostgresStore) StoreAndEnqueue(ctx context.Context, session auth.Session, validator *Validator, raw []byte, enrolmentID, commandUUID string, payload []byte, idempotencyKey string) (Delivery, error) {
	if validator == nil {
		return Delivery{}, ErrInvalidDelivery
	}
	if err := validateRawUpload(validator, raw); err != nil {
		return Delivery{}, err
	}
	return store.storeAndEnqueue(ctx, session, validator, raw, enrolmentID, commandUUID, payload, idempotencyKey, "raw_upload", "upload")
}

func (store *PostgresStore) storeAndEnqueue(ctx context.Context, session auth.Session, validator *Validator, raw []byte, enrolmentID, commandUUID string, payload []byte, idempotencyKey, source, operation string, finish ...func(pgx.Tx, Delivery, bool) error) (Delivery, error) {
	return store.storeProfileWithMode(ctx, session, validator, raw, enrolmentID, commandUUID, payload, idempotencyKey, source, operation, "", false, finish...)
}

func (store *PostgresStore) storeCustomPreference(ctx context.Context, session auth.Session, validator *Validator, raw []byte, enrolmentID, commandUUID string, payload []byte, idempotencyKey string) (Delivery, error) {
	return store.storeProfileWithMode(ctx, session, validator, raw, enrolmentID, commandUUID, payload, idempotencyKey, "raw_upload", "upload", "", true)
}

func (store *PostgresStore) storeProfile(ctx context.Context, session auth.Session, validator *Validator, raw []byte, enrolmentID, commandUUID string, payload []byte, idempotencyKey, source, operation, visibleName string, finish ...func(pgx.Tx, Delivery, bool) error) (Delivery, error) {
	return store.storeProfileWithMode(ctx, session, validator, raw, enrolmentID, commandUUID, payload, idempotencyKey, source, operation, visibleName, false, finish...)
}

func (store *PostgresStore) storeProfileWithMode(ctx context.Context, session auth.Session, validator *Validator, raw []byte, enrolmentID, commandUUID string, payload []byte, idempotencyKey, source, operation, visibleName string, typedCustomPreference bool, finish ...func(pgx.Tx, Delivery, bool) error) (Delivery, error) {
	if store == nil || store.pool == nil || validator == nil || !canonicalid.Valid(enrolmentID) || !canonicalid.Valid(commandUUID) || len(raw) == 0 || len(payload) == 0 || !adminapi.MDMIdempotencyKeyLongEnough(len(idempotencyKey)) || (source != "raw_upload" && source != "editor_pppc" && source != "editor_filevault" && source != "editor_sysext") {
		return Delivery{}, ErrInvalidDelivery
	}
	enrolment, _ := parseUUID(enrolmentID)
	if session.AgentGrant != nil {
		idempotencyKey = session.AgentGrant.TokenID.String() + "\x00" + idempotencyKey
	}
	custom := source == "raw_upload" && !typedCustomPreference && (visibleName != "" || !FromSettingsForm(raw))
	requireUpload := func(tx pgx.Tx) error {
		if custom {
			return RequireCustomProfileAuthority(ctx, tx, session)
		}
		if session.AgentGrant == nil {
			if source == "raw_upload" {
				return requireBrowserCapability(ctx, tx, session, func(userID, sessionID uuid.UUID, now time.Time) error {
					return auth.RequireRoutineRawProfileSession(ctx, tx, userID, sessionID, now)
				})
			}
			return requireCapability(ctx, tx, session, authz.OperationsCreate, true)
		}
		return RequireAgentProfileAuthority(ctx, tx, session)
	}
	idempotencyDigest := profileDeliveryDigest("brewmdm.mdm-profile-delivery-idempotency/v1", []byte(idempotencyKey))
	requestFingerprint := profileRequestFingerprint(enrolment, sha256.Sum256(raw), source, operation, session.UserID)
	if visibleName != "" {
		requestFingerprint = profileRequestFingerprint(enrolment, sha256.Sum256(raw), source, operation, session.UserID, "interactive", visibleName)
	}
	profileID := uuid.New()
	var delivery Delivery
	err := storepkg.WithTx(ctx, store.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		// Match layer authoring and retirement: session authority precedes the
		// target prefix. Retain the database-time recheck after target waits.
		if err := requireUpload(tx); err != nil {
			return err
		}
		scope, err := mdm.LockTargetMutationScope(ctx, tx, mdm.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{enrolment}})
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if err := requireUpload(tx); err != nil {
			return err
		}
		if err := RequireAssignmentScope(ctx, tx, session, enrolment); err != nil {
			return err
		}
		if source == "editor_filevault" {
			if err := requireFileVaultEditorOwnerTx(ctx, tx, session); err != nil {
				return err
			}
		}
		if err := lockProfileDeviceChannel(ctx, tx, enrolment); err != nil {
			return err
		}
		if err := lockProfileDigest(ctx, tx, idempotencyDigest); err != nil {
			return ErrInvalidDelivery
		}
		queries := mdmdb.New(store.pool).WithTx(tx)
		var replayFingerprint []byte
		var replayResponse []byte
		err = tx.QueryRow(ctx, `SELECT request_fingerprint,response FROM mdm_profile_intent_receipts WHERE idempotency_digest=$1`, idempotencyDigest[:]).Scan(&replayFingerprint, &replayResponse)
		if err == nil {
			if !bytes.Equal(replayFingerprint, requestFingerprint[:]) {
				return ErrConflict
			}
			var owner string
			if err := tx.QueryRow(ctx, `SELECT assignment.owner FROM mdm_profile_assignments assignment JOIN mdm_profile_intent_receipts receipt ON receipt.assignment_id=assignment.id WHERE receipt.idempotency_digest=$1 FOR SHARE OF assignment`, idempotencyDigest[:]).Scan(&owner); err != nil {
				return err
			}
			if owner != "direct" {
				return ErrConflict
			}
			if err := json.Unmarshal(replayResponse, &delivery); err != nil || delivery.AssignmentID == "" {
				return ErrInvalidDelivery
			}
			if len(finish) == 1 {
				return finish[0](tx, delivery, true)
			}
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return ErrInvalidDelivery
		}
		var currentTarget schema.Target
		var capabilities []byte
		var ddmEnabled bool
		var rights int64
		err = tx.QueryRow(ctx, `SELECT `+routeFactsSQL+`::text::bytea,
rights.rights_mask
FROM mdm_enrolments enrolment
JOIN mdm_devices device ON device.device_channel_id=enrolment.device_channel_id
JOIN mdm_issued_access_rights rights ON rights.enrolment_id=enrolment.id
WHERE enrolment.id=$1 AND enrolment.enabled AND NOT enrolment.checked_out
`, enrolment).Scan(&ddmEnabled, &capabilities, &rights)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return ErrInvalidDelivery
		}
		currentTarget, err = validationtarget.Read(ctx, queries, enrolment)
		if err != nil {
			return ErrInvalidDelivery
		}
		// Reserve layer identities before target-key validation: target
		// incompatibility must not turn an authenticated conflict into 400.
		if !HasAttachedCMSSignature(raw) {
			if envelope, parseErr := parseProfilePlist(raw); parseErr == nil && strings.HasPrefix(envelope.identifier, "com.brewmdm.layer.") {
				return ErrConflict
			}
		}
		profile, err := validator.Validate(raw, currentTarget)
		if err != nil {
			return err
		}
		if session.AgentGrant != nil {
			if err := RequireAgentProfileAuthority(ctx, tx, session); err != nil {
				return err
			}
		}
		if source == "editor_sysext" && (len(profile.PayloadTypes) != 1 || profile.PayloadTypes[0] != schema.GeneratedSystemExtensionsEditorDescriptor.PayloadType) {
			return ErrInvalidProfile
		}
		if reservedDirectProfileIdentifier(profile.ProfileIdentifier) {
			if strings.HasPrefix(profile.ProfileIdentifier, "com.brewmdm.layer.") {
				return ErrConflict
			}
			return ErrInvalidProfile
		}
		if profile.patcherPayload {
			return ErrInvalidProfile
		}
		// lockProfileAuthorityRows includes the editor document. Schedules and
		// layered edits take the identifier before that row too.
		if err := LockLibraryIdentifier(ctx, tx, profile.ProfileIdentifier); err != nil {
			return err
		}
		if err := lockProfileAuthorityRows(ctx, tx, enrolment, profile.ProfileIdentifier); err != nil {
			return err
		}
		if err := requireUpload(tx); err != nil {
			return err
		}
		if source == "raw_upload" {
			if !custom {
				if typedCustomPreference {
					if err := RequireReplaceAuthorityForCustomPreference(ctx, tx, session, profile.ProfileIdentifier); err != nil {
						return err
					}
				} else if err := RequireReplaceAuthority(ctx, tx, session, profile.ProfileIdentifier); err != nil {
					return err
				}
			}
			if err := RequireLocalDeviceProfileEditAuthorityTx(ctx, tx, session, profile.ProfileIdentifier, enrolment); err != nil {
				return err
			}
			var editorOwned bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(
SELECT 1 FROM mdm_profile_documents document
JOIN mdm_profile_assignments assignment ON assignment.id=document.assignment_id
WHERE assignment.enrolment_id=$1 AND assignment.profile_identifier=$2
)`, enrolment, profile.ProfileIdentifier).Scan(&editorOwned); err != nil {
				return ErrInvalidDelivery
			}
			if editorOwned {
				return ErrConflict
			}
		} else {
			// Isolate the new immutable document kind without changing any
			// pre-existing raw/PPPC ownership rule or permission boundary.
			var existingSource string
			err := tx.QueryRow(ctx, `SELECT profile.source FROM mdm_profile_documents document JOIN mdm_profile_document_revisions revision ON revision.id=document.current_revision_id JOIN mdm_profiles profile ON profile.id=revision.profile_id WHERE document.enrolment_id=$1 AND document.profile_identifier=$2`, enrolment, profile.ProfileIdentifier).Scan(&existingSource)
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
			if err == nil && ((existingSource == "editor_sysext" && source != "editor_sysext") || (source == "editor_sysext" && existingSource != "editor_sysext")) {
				return ErrConflict
			}
			var rawIdentity bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_profile_assignments assignment WHERE assignment.enrolment_id=$1 AND assignment.profile_identifier=$2 AND NOT EXISTS(SELECT 1 FROM mdm_profile_documents document WHERE document.assignment_id=assignment.id))`, enrolment, profile.ProfileIdentifier).Scan(&rawIdentity); err != nil {
				return err
			}
			if rawIdentity {
				return ErrConflict
			}
		}
		if visibleName != "" {
			if err := requireInteractiveLayerCoexistenceTx(ctx, tx, scope, enrolment, profile); err != nil {
				return err
			}
		}
		authorisedSetDigest, err := profileAuthorityForPresentation(ctx, tx, validator, enrolment, profile, currentTarget, visibleName != "")
		if err != nil {
			return err
		}
		if err := lockProfileDigest(ctx, tx, profile.RawSHA256); err != nil {
			return ErrInvalidDelivery
		}
		if source == "editor_filevault" {
			var collision bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_profiles WHERE profile_uuid=$1 AND (profile_identifier<>$2 OR raw_sha256<>$3 OR raw_profile<>$4))`, mustUUID(profile.ProfileUUID), profile.ProfileIdentifier, profile.RawSHA256[:], profile.Raw).Scan(&collision); err != nil {
				return err
			}
			if collision {
				return ErrInvalidDelivery
			}
		}
		existing, err := queries.GetMDMProfileByRawSHA256(ctx, profile.RawSHA256[:])
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			if err := queries.CreateMDMProfile(ctx, mdmdb.CreateMDMProfileParams{ID: pgconv.UUID(profileID), ProfileIdentifier: profile.ProfileIdentifier, ProfileUuid: pgconv.UUID(mustUUID(profile.ProfileUUID)), DisplayName: profile.DisplayName, RawProfile: append([]byte(nil), profile.Raw...), RawSha256: profile.RawSHA256[:], PayloadTypes: append([]string(nil), profile.PayloadTypes...), Source: source}); err != nil {
				return classifyProfileError(err)
			}
			if source == "raw_upload" {
				author, _ := parseUUID(session.UserID)
				if err := RecordLibraryRevision(ctx, tx, profileID, author); err != nil {
					return err
				}
			}
		case err != nil:
			return ErrInvalidDelivery
		case !bytes.Equal(existing.RawProfile, profile.Raw):
			return ErrInvalidDelivery
		case source == "editor_sysext" && existing.Source != "editor_sysext":
			return ErrConflict
		default:
			profileID = fromPGUUID(existing.ID)
		}
		now, err := storepkg.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrInvalidDelivery
		}
		input := RouteInputs{VisibleName: visibleName, Target: currentTarget, DDMEnabled: ddmEnabled, DeclarativeRouteEnabled: store.routing.DeclarativeEnabled, Capabilities: declarative.ParseClientCapabilities(capabilities), ProfileHostReady: store.routing.ProfileHostReady}
		decision, err := input.selectForProfile(profile.Raw)
		if err != nil {
			return ErrInvalidDelivery
		}
		if !decision.Persistable {
			return ErrProfileHostUnavailable
		}
		if decision.Route == RouteImperative {
			if err := schema.Validate(schema.FamilyCommand, "InstallProfile", currentTarget); err != nil {
				return ErrForbidden
			}
			right, err := schema.RequiredAccessRight("InstallProfile", currentTarget)
			if err != nil || right != "AllowInstallationRemoval" || !schema.AllowsAccessRight(rights, right) {
				return ErrForbidden
			}
			var withdrawing bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM mdm_profile_assignments WHERE enrolment_id=$1 AND profile_identifier=$2 AND (desired_route='declarative' OR effective_route='declarative'))`, enrolment, profile.ProfileIdentifier).Scan(&withdrawing); err != nil {
				return ErrInvalidDelivery
			}
			if withdrawing {
				if err := schema.Validate(schema.FamilyCommand, "ProfileList", currentTarget); err != nil {
					return ErrForbidden
				}
				inspection, err := schema.RequiredAccessRight("ProfileList", currentTarget)
				if err != nil || inspection != "AllowInspection" || !schema.AllowsAccessRight(rights, inspection) {
					return ErrForbidden
				}
			}
		} else if err := schema.Validate(schema.FamilyCommand, "DeclarativeManagement", currentTarget); err != nil {
			return ErrForbidden
		}
		delivery, err = store.persistValidatedIntentTx(ctx, tx, scope, session, profile, profileID, enrolment, commandUUID, payload, idempotencyDigest, requestFingerprint, authorisedSetDigest, input, decision, now, source)
		if err == nil && len(finish) == 1 {
			err = finish[0](tx, delivery, false)
		}
		return err
	})
	return delivery, err
}

func lockProfileAuthorityRows(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, identifier string) error {
	if _, _, err := loadProfileAssignment(ctx, tx, enrolment, identifier); err != nil {
		return err
	}
	for _, query := range []string{
		`SELECT document.id FROM mdm_profile_documents document WHERE document.enrolment_id=$1 AND document.profile_identifier=$2 FOR UPDATE OF document`,
		`SELECT action.id FROM mdm_profile_route_actions action JOIN mdm_profile_assignments assignment ON assignment.id=action.assignment_id WHERE assignment.enrolment_id=$1 AND assignment.profile_identifier=$2 AND action.state='pending' FOR UPDATE OF action`,
		`SELECT queue.id FROM mdm_enrolment_queue queue JOIN mdm_profile_command_ownership ownership ON ownership.queue_id=queue.id JOIN mdm_profile_assignments assignment ON assignment.id=ownership.assignment_id WHERE assignment.enrolment_id=$1 AND assignment.profile_identifier=$2 AND queue.state IN('queued','in_flight') FOR UPDATE OF queue`,
	} {
		rows, err := tx.Query(ctx, query, enrolment, identifier)
		if err != nil {
			return err
		}
		for rows.Next() {
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

func profileAuthorityUnion(ctx context.Context, tx pgx.Tx, validator *Validator, enrolment uuid.UUID, incoming Profile, target schema.Target) ([sha256.Size]byte, error) {
	return profileAuthoritySet(ctx, tx, validator, enrolment, uuid.Nil, incoming.RawSHA256, &target, false)
}

func profileAuthorityForPresentation(ctx context.Context, tx pgx.Tx, validator *Validator, enrolment uuid.UUID, incoming Profile, target schema.Target, interactive bool) ([sha256.Size]byte, error) {
	if !interactive {
		return profileAuthorityUnion(ctx, tx, validator, enrolment, incoming, target)
	}
	return profileAuthoritySet(ctx, tx, validator, enrolment, uuid.Nil, incoming.RawSHA256, &target, true)
}

// storedProfileDigest checks immutable bytes. Only an installation needs
// its payloads checked against a target.
func storedProfileDigest(validator *Validator, raw, digest []byte, installTarget *schema.Target) ([sha256.Size]byte, error) {
	if installTarget == nil {
		if !matchesProfileDigest(raw, digest) {
			return [sha256.Size]byte{}, ErrInvalidDelivery
		}
		return [sha256.Size]byte(digest), nil
	}
	profile, err := validator.Validate(raw, *installTarget)
	if err != nil || !bytes.Equal(profile.RawSHA256[:], digest) {
		return [sha256.Size]byte{}, ErrInvalidDelivery
	}
	return profile.RawSHA256, nil
}

// With resolvedFor, profileAuthoritySet recomputes the set a generation's receipt was
// issued over. Observing the blocking predecessor absent clears it from the
// live set, but the receipt counted it, so only that generation's own absent
// observation keeps it here.
func profileAuthoritySet(ctx context.Context, tx pgx.Tx, validator *Validator, enrolment, resolvedFor uuid.UUID, incoming [sha256.Size]byte, installTarget *schema.Target, interactive bool) ([sha256.Size]byte, error) {
	sets, err := profileAuthoritySets(ctx, tx, validator, resolvedFor, []authorityIntent{{enrolment: enrolment, incoming: incoming, installTarget: installTarget, interactive: interactive}})
	return sets[enrolment], err
}

// authorityIntent is one enrolment's change, and the file it concerns.
type authorityIntent struct {
	enrolment     uuid.UUID
	incoming      [sha256.Size]byte
	installTarget *schema.Target
	interactive   bool
}

// profileAuthoritySets digests, for each enrolment, the incoming file and every
// profile that it holds or may still receive. Its statements do not grow with
// the enrolments, and one file is validated once for each kind of target.
func profileAuthoritySets(ctx context.Context, tx pgx.Tx, validator *Validator, resolvedFor uuid.UUID, intents []authorityIntent) (map[uuid.UUID][sha256.Size]byte, error) {
	enrolments := make([]uuid.UUID, len(intents))
	for i, intent := range intents {
		enrolments[i] = intent.enrolment
	}
	// Interactive admission and composition both exclude overlapping material
	// under the same target scope. The offer receipt does not authorise layer
	// bytes, and unrelated layer revisions must not invalidate offer recovery.
	// A rollout profile has its own authority, a reserved identifier and one
	// private preference domain. Counting it would void every earlier receipt.
	rows, err := tx.Query(ctx, `WITH scoped_assignments AS (
 SELECT id,enrolment_id,owner='layer' AS layer,generation,desired_profile_id,effective_profile_id,blocking_predecessor_queue_id
 FROM mdm_profile_assignments WHERE enrolment_id=ANY($1::uuid[]) AND owner<>'patcher'
), held(enrolment_id,layer,profile_id) AS (
 SELECT enrolment_id,layer,desired_profile_id FROM scoped_assignments
 UNION SELECT enrolment_id,layer,effective_profile_id FROM scoped_assignments
 UNION SELECT assignment.enrolment_id,assignment.layer,ownership.profile_id FROM scoped_assignments assignment
  JOIN mdm_profile_command_ownership ownership ON ownership.queue_id=assignment.blocking_predecessor_queue_id
 UNION SELECT assignment.enrolment_id,assignment.layer,ownership.profile_id FROM mdm_profile_command_ownership ownership
  JOIN scoped_assignments assignment ON assignment.id=ownership.assignment_id
  JOIN mdm_enrolment_queue queue ON queue.id=ownership.queue_id
  WHERE queue.state IN ('queued','in_flight')
 UNION SELECT assignment.enrolment_id,assignment.layer,action.profile_id FROM mdm_profile_route_actions action
  JOIN scoped_assignments assignment ON assignment.id=action.assignment_id AND assignment.generation=action.generation
  WHERE assignment.id=$2 AND action.action='predecessor_observation'
  AND action.state='acknowledged' AND action.profile_list_ownership='absent'
)
SELECT held.enrolment_id,held.layer,profile.id,profile.raw_sha256 FROM held JOIN mdm_profiles profile ON profile.id=held.profile_id`, enrolments, resolvedFor)
	if err != nil {
		return nil, ErrInvalidDelivery
	}
	type member struct {
		layer  bool
		id     uuid.UUID
		digest [sha256.Size]byte
	}
	members := map[uuid.UUID][]member{}
	var enrolment uuid.UUID
	var item member
	var digest []byte
	if _, err := pgx.ForEachRow(rows, []any{&enrolment, &item.layer, &item.id, &digest}, func() error {
		if copy(item.digest[:], digest) != sha256.Size {
			return ErrInvalidDelivery
		}
		members[enrolment] = append(members[enrolment], item)
		return nil
	}); err != nil {
		return nil, ErrInvalidDelivery
	}
	counted, files := make([][][sha256.Size]byte, len(intents)), map[[sha256.Size]byte]uuid.UUID{}
	targets := map[[sha256.Size]byte]map[schema.Target]bool{}
	for i, intent := range intents {
		for _, held := range members[intent.enrolment] {
			if intent.interactive && held.layer {
				continue
			}
			counted[i] = append(counted[i], held.digest)
			files[held.digest] = held.id
			if intent.installTarget == nil {
				continue
			}
			if targets[held.digest] == nil {
				targets[held.digest] = map[schema.Target]bool{}
			}
			targets[held.digest][*intent.installTarget] = true
		}
	}
	// Each file is read, validated and let go before the next one, because Macs
	// that hold layered profiles may each hold files of their own.
	rows, err = tx.Query(ctx, `SELECT raw_sha256,raw_profile FROM mdm_profiles WHERE id=ANY($1::uuid[])`, slices.Collect(maps.Values(files)))
	if err != nil {
		return nil, ErrInvalidDelivery
	}
	var raw []byte
	found, err := pgx.ForEachRow(rows, []any{&digest, &raw}, func() error {
		if len(digest) != sha256.Size {
			return ErrInvalidDelivery
		}
		installTargets := targets[[sha256.Size]byte(digest)]
		if len(installTargets) == 0 {
			_, err := storedProfileDigest(nil, raw, digest, nil)
			return err
		}
		for target := range installTargets {
			if _, err := storedProfileDigest(validator, raw, digest, &target); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil || found.RowsAffected() != int64(len(files)) {
		return nil, ErrInvalidDelivery
	}
	sets := make(map[uuid.UUID][sha256.Size]byte, len(intents))
	for i, intent := range intents {
		digests := append(counted[i], intent.incoming)
		slices.SortFunc(digests, func(a, b [sha256.Size]byte) int { return bytes.Compare(a[:], b[:]) })
		hash := sha256.New()
		domain := "brewmdm.profile-authority-set.v1\x00"
		if intent.interactive {
			domain = "brewmdm.interactive-profile-authority-set.v1\x00"
		}
		_, _ = hash.Write([]byte(domain))
		for _, held := range slices.Compact(digests) {
			_, _ = hash.Write(held[:])
		}
		sets[intent.enrolment] = [sha256.Size]byte(hash.Sum(nil))
	}
	return sets, nil
}

// RemoveAndEnqueue separates assigned-profile removal from arbitrary
// RemoveProfile, which can remove the enrolment profile itself.
func (store *PostgresStore) RemoveAndEnqueue(ctx context.Context, session auth.Session, enrolmentID, payloadIdentifier, commandUUID string, payload []byte, idempotencyKey string) (Removal, error) {
	if store == nil || store.pool == nil || store.appender == nil || !canonicalid.Valid(enrolmentID) || !canonicalid.Valid(commandUUID) || !validPayloadIdentifier(payloadIdentifier) || len(payload) == 0 || !adminapi.MDMIdempotencyKeyLongEnough(len(idempotencyKey)) {
		return Removal{}, ErrInvalidDelivery
	}
	enrolment, _ := parseUUID(enrolmentID)
	userID, userErr := parseUUID(session.UserID)
	if session.AgentGrant != nil {
		if userErr != nil {
			return Removal{}, ErrForbidden
		}
		idempotencyKey = session.AgentGrant.TokenID.String() + "\x00" + idempotencyKey
	} else {
		_, sessionErr := parseUUID(session.ID)
		if session.Scope != authz.GeneralSession || userErr != nil || sessionErr != nil {
			return Removal{}, ErrForbidden
		}
	}
	idempotencyDigest := profileDeliveryDigest("brewmdm.mdm-profile-removal-idempotency/v1", []byte(idempotencyKey))
	requestFingerprint := removalRequestFingerprint(enrolment, payloadIdentifier, session.UserID)
	commandID, queueID := uuid.New(), uuid.New()
	var removal Removal
	err := storepkg.WithTx(ctx, store.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		// Match layer authoring and retirement: session authority precedes the
		// target prefix. Retain the database-time recheck after target waits.
		if err := requireProfileRemovalAuthority(ctx, tx, session); err != nil {
			return err
		}
		scope, err := mdm.LockTargetMutationScope(ctx, tx, mdm.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{enrolment}})
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if err := requireProfileRemovalAuthority(ctx, tx, session); err != nil {
			return err
		}
		if err := lockProfileDeviceChannel(ctx, tx, enrolment); err != nil {
			return err
		}
		var target schema.Target
		var rights int64
		err = tx.QueryRow(ctx, `SELECT r.rights_mask
FROM mdm_enrolments AS e
JOIN mdm_devices AS d ON d.device_channel_id = e.device_channel_id
JOIN mdm_issued_access_rights AS r ON r.enrolment_id = e.id
WHERE e.id = $1 AND e.enabled AND NOT e.checked_out
`, enrolment).Scan(&rights)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return ErrInvalidDelivery
		}
		target, err = validationtarget.Read(ctx, mdmdb.New(tx), enrolment)
		if err != nil {
			return ErrInvalidDelivery
		}
		right, err := schema.RequiredAccessRight("RemoveProfile", target)
		if err != nil || right != "AllowInstallationRemoval" || !schema.AllowsAccessRight(rights, right) {
			return ErrForbidden
		}
		if strings.HasPrefix(payloadIdentifier, "com.brewmdm.layer.") {
			return ErrConflict
		}
		if err := lockProfileDigest(ctx, tx, idempotencyDigest); err != nil {
			return ErrInvalidDelivery
		}
		if err := RequireAssignmentScope(ctx, tx, session, enrolment); err != nil {
			return err
		}
		// The adapter and fallback use separate transactions. Re-read exact
		// claim ownership under this transaction's own target lock.
		if err := GuardDirectProfileRemoval(ctx, tx, scope, session, enrolment, payloadIdentifier); err != nil {
			return err
		}
		assignment, exists, err := loadProfileAssignment(ctx, tx, enrolment, payloadIdentifier)
		if err != nil {
			return err
		}
		now, err := storepkg.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrInvalidDelivery
		}
		if exists {
			if reservedAssignedProfileWithdrawalIdentifier(payloadIdentifier) {
				return ErrForbidden
			}
			if err := lockProfileAuthorityRows(ctx, tx, enrolment, payloadIdentifier); err != nil {
				return err
			}
			removal, err = store.removeAssignmentTx(ctx, tx, scope, session, assignment, enrolment, payloadIdentifier, commandUUID, payload, idempotencyDigest, requestFingerprint, now)
			return err
		}
		if reservedUnassignedProfileRemovalIdentifier(payloadIdentifier) {
			return ErrForbidden
		}
		// An unassigned profile removal is routine but requires an Owner or Admin.
		if err := auth.RequireActorAdministrative(ctx, tx, session, now, auth.SignedIn); err != nil {
			return ErrForbidden
		}
		row := tx.QueryRow(ctx, `SELECT receipt.request_fingerprint, receipt.enrolment_id, command.command_uuid,
receipt.created_at
FROM mdm_profile_removal_receipts AS receipt
JOIN mdm_commands AS command ON command.id = receipt.command_id
WHERE receipt.idempotency_digest = $1`, idempotencyDigest[:])
		var fingerprint []byte
		var receiptEnrolment pgtype.UUID
		var replayedUUID string
		var requestedAt pgtype.Timestamptz
		err = row.Scan(&fingerprint, &receiptEnrolment, &replayedUUID, &requestedAt)
		if err == nil {
			if !bytes.Equal(fingerprint, requestFingerprint[:]) || fromPGUUID(receiptEnrolment) != enrolment {
				return ErrConflict
			}
			removal = Removal{EnrolmentID: enrolmentID, PayloadIdentifier: payloadIdentifier, CommandUUID: replayedUUID, RequestedAt: requestedAt.Time.UTC(), State: string(mdmcommand.StateQueued)}
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return ErrInvalidDelivery
		}
		queries := mdmdb.New(store.pool).WithTx(tx)
		if _, err := queries.LockMDMEnrolmentQueuePosition(ctx, pgconv.UUID(enrolment)); err != nil {
			return classifyProfileError(err)
		}
		position, err := queries.NextMDMQueuePosition(ctx, pgconv.UUID(enrolment))
		if err != nil {
			return classifyProfileError(err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at,requested_by_user_id,request_authority,agent_use_id)
 VALUES($1,$2,'RemoveProfile',$3,$4,$5,'native_owner',$6)`, commandID, commandUUID, payload, now.Add(mdmcommand.DefaultCommandTTL), userID, session.AgentUseID()); err != nil {
			return classifyProfileError(err)
		}
		if err := queries.EnqueueMDMCommandForEnrolment(ctx, mdmdb.EnqueueMDMCommandForEnrolmentParams{QueueID: pgconv.UUID(queueID), EnrolmentID: pgconv.UUID(enrolment), CommandID: pgconv.UUID(commandID), QueuePosition: int64(position)}); err != nil {
			return classifyProfileError(err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO mdm_profile_removal_receipts (
idempotency_digest, request_fingerprint, enrolment_id, command_id, created_at
) VALUES ($1, $2, $3, $4, $5)`, idempotencyDigest[:], requestFingerprint[:], enrolment, commandID, now); err != nil {
			return ErrInvalidDelivery
		}
		entry, err := audit.NewMDMProfileRemovalRequested(userID.String(), enrolmentID, payloadIdentifier, commandUUID, now)
		if err != nil {
			return ErrInvalidDelivery
		}
		if err := store.appender.Append(ctx, tx, entry); err != nil {
			return ErrInvalidDelivery
		}
		if err := auth.RecordAgentResource(ctx, tx, commandUUID); err != nil {
			return ErrInvalidDelivery
		}
		removal = Removal{EnrolmentID: enrolmentID, PayloadIdentifier: payloadIdentifier, CommandUUID: commandUUID, RequestedAt: now.UTC(), State: string(mdmcommand.StateQueued)}
		return nil
	})
	return removal, err
}

func lockProfileDeviceChannel(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID) error {
	var channel string
	if err := tx.QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, enrolment).Scan(&channel); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	return mdm.LockDeviceChannel(ctx, tx, channel)
}

func lockProfileDigest(ctx context.Context, tx pgx.Tx, digest [sha256.Size]byte) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, hex.EncodeToString(digest[:]))
	return err
}

func profileDeliveryDigest(domain string, value []byte) [sha256.Size]byte {
	hash := sha256.New()
	_, _ = hash.Write([]byte(domain))
	_, _ = hash.Write([]byte{0})
	_, _ = hash.Write(value)
	var digest [sha256.Size]byte
	copy(digest[:], hash.Sum(nil))
	return digest
}

func profileRequestFingerprint(enrolment uuid.UUID, rawDigest [sha256.Size]byte, authority ...string) [sha256.Size]byte {
	framed := make([]byte, 0, len(enrolment.String())+1+len(rawDigest))
	framed = append(framed, enrolment.String()...)
	framed = append(framed, 0)
	framed = append(framed, rawDigest[:]...)
	for _, field := range authority {
		framed = append(framed, 0)
		framed = append(framed, field...)
	}
	return profileDeliveryDigest("brewmdm.mdm-profile-delivery-request/v1", framed)
}

func removalRequestFingerprint(enrolment uuid.UUID, payloadIdentifier string, actors ...string) [sha256.Size]byte {
	framed := make([]byte, 0, len(enrolment)+8+len(payloadIdentifier))
	framed = append(framed, enrolment[:]...)
	var length [8]byte
	binary.BigEndian.PutUint64(length[:], uint64(len(payloadIdentifier)))
	framed = append(framed, length[:]...)
	framed = append(framed, payloadIdentifier...)
	for _, actor := range actors {
		framed = append(framed, 0)
		framed = append(framed, actor...)
	}
	return profileDeliveryDigest("brewmdm.mdm-profile-removal-request/v1", framed)
}

func (store *PostgresStore) ListForEnrolment(ctx context.Context, session auth.Session, enrolmentID string) ([]Delivery, error) {
	if store == nil || store.pool == nil {
		return nil, ErrInvalidDelivery
	}
	enrolment, err := parseUUID(enrolmentID)
	if err != nil {
		return nil, ErrInvalidDelivery
	}
	var deliveries []Delivery
	err = storepkg.WithTx(ctx, store.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		admin, err := dispatchAccess(ctx, tx, session, enrolment, false)
		if err != nil {
			return err
		}
		rows, err := mdmdb.New(store.pool).WithTx(tx).ListMDMProfileDeliveriesForEnrolment(ctx, pgconv.UUID(enrolment))
		if err != nil {
			return classifyProfileError(err)
		}
		documents := map[string]string{}
		documentRows, err := tx.Query(ctx, `SELECT assignment_id::text,id::text FROM mdm_profile_documents WHERE enrolment_id=$1 AND assignment_id IS NOT NULL`, enrolment)
		if err != nil {
			return err
		}
		for documentRows.Next() {
			var assignment, document string
			if err := documentRows.Scan(&assignment, &document); err != nil {
				documentRows.Close()
				return err
			}
			documents[assignment] = document
		}
		err = documentRows.Err()
		documentRows.Close()
		if err != nil {
			return err
		}
		// The same protocol limit governs uploads and the console download.
		validator := &Validator{maxProfileBytes: int(adminapi.MustMDMSettingsLimitsV1().ProfileUploadBytes)} // #nosec G115 -- the limits reader caps it at 16 MiB.
		downloads, err := store.downloadableDeliveries(ctx, tx, enrolment, validator, admin)
		if err != nil {
			return err
		}
		deliveries = make([]Delivery, 0, len(rows))
		for _, row := range rows {
			delivery := Delivery{ID: fromPGUUID(row.ID).String(), ProfileID: fromPGUUID(row.ProfileID).String(), ProfileIdentifier: row.ProfileIdentifier, ProfileUUID: fromPGUUID(row.ProfileUuid).String(), DisplayName: row.DisplayName, PayloadTypes: append([]string(nil), row.PayloadTypes...), CommandUUID: row.CommandUuid, Source: row.Source, RequestedAt: row.RequestedAt.Time.UTC()}
			if row.State.Valid {
				delivery.State = row.State.String
			}
			if row.SentAt.Valid {
				sentAt := row.SentAt.Time.UTC()
				delivery.SentAt = &sentAt
			}
			evidence := downloads[fromPGUUID(row.ID)]
			delivery.DownloadAvailable = evidence != ""
			if evidence == downloadEvidenceFetch {
				delivery.DownloadEvidence = evidence
			}
			if row.Status.Valid {
				delivery.Status = row.Status.String
				if row.ReceivedAt.Valid {
					receivedAt := row.ReceivedAt.Time.UTC()
					delivery.ResultReceivedAt = &receivedAt
				}
			}
			// An ACK only confirms the sync command. Show the configuration's
			// refusal on the matching delivery without rewriting command history.
			if row.DeclarationRefusal.Valid {
				delivery.State = "failed"
				delivery.Status = row.DeclarationRefusal.String
			}
			if row.AssignmentID.Valid {
				delivery.AssignmentID = fromPGUUID(row.AssignmentID).String()
				delivery.DocumentID = documents[delivery.AssignmentID]
				delivery.Generation = row.Generation.Int64
				delivery.SelectedRoute = row.DesiredRoute.String
				delivery.TransitionState = row.TransitionState.String
			}
			if row.EffectiveProfileID.Valid {
				delivery.EffectiveProfileID = fromPGUUID(row.EffectiveProfileID).String()
			}
			if row.EffectiveRoute.Valid {
				delivery.EffectiveRoute = row.EffectiveRoute.String
			}
			if row.ProfileDeclarationID.Valid {
				delivery.DeclarationID = fromPGUUID(row.ProfileDeclarationID).String()
			}
			deliveries = append(deliveries, delivery)
		}
		return nil
	})
	return deliveries, err
}

func requireCapability(ctx context.Context, tx pgx.Tx, session auth.Session, capability authz.Capability, fresh bool) error {
	if session.AgentGrant != nil {
		if fresh || capability != authz.OperationsRead {
			return ErrForbidden
		}
		err := auth.RequireAgentGrant(ctx, tx, session, capability, false)
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrForbidden
		}
		return err
	}
	return requireBrowserCapability(ctx, tx, session, func(userID, sessionID uuid.UUID, now time.Time) error {
		if fresh {
			return auth.RequireRoutineSessionCapability(ctx, tx, userID, sessionID, now, capability)
		}
		return auth.RequireSessionCapabilityRead(ctx, tx, userID, sessionID, now, capability)
	})
}

func requireBrowserCapability(ctx context.Context, tx pgx.Tx, session auth.Session, authorize func(userID, sessionID uuid.UUID, now time.Time) error) error {
	userID, userErr := parseUUID(session.UserID)
	sessionID, sessionErr := parseUUID(session.ID)
	if session.Scope != authz.GeneralSession || userErr != nil || sessionErr != nil {
		return ErrForbidden
	}
	now, err := storepkg.DatabaseNow(ctx, tx)
	if err != nil {
		return ErrInvalidDelivery
	}
	err = authorize(userID, sessionID, now)
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return ErrForbidden
	}
	if err != nil {
		return fmt.Errorf("resolve profile capability: %w", ErrInvalidDelivery)
	}
	return nil
}

func parseUUID(value string) (uuid.UUID, error) {
	return canonicalid.ParseOr(value, ErrInvalidDelivery)
}

func mustUUID(value string) uuid.UUID { parsed, _ := parseUUID(value); return parsed }
func fromPGUUID(value pgtype.UUID) uuid.UUID {
	if !value.Valid {
		return uuid.Nil
	}
	return uuid.UUID(value.Bytes)
}

func classifyProfileError(err error) error {
	var constraint *pgconn.PgError
	if errors.As(err, &constraint) && constraint.Code == "23505" {
		return ErrConflict
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("persist MDM profile: %w", ErrInvalidDelivery)
	}
	return nil
}

// RequireAssignmentScope checks the current enrolment under the write
// transaction's target lock, after any wait since HTTP admission.
func RequireAssignmentScope(ctx context.Context, tx pgx.Tx, session auth.Session, enrolment uuid.UUID) error {
	now, err := storepkg.DatabaseNow(ctx, tx)
	if err != nil {
		return err
	}
	actor, err := auth.ResolveActorForSession(ctx, tx, session, now, authz.OperationsCreate, auth.LockNone)
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return ErrForbidden
	}
	if err != nil {
		return err
	}
	decision, err := auth.Decide(ctx, tx, actor, auth.OperationFor("mdm.profiles.assign", authz.OperationsCreate),
		devicescope.Target{Kind: devicescope.TargetEnrolment, ID: enrolment})
	if err != nil {
		return err
	}
	if decision.Result != auth.Permit {
		return ErrForbidden
	}
	return nil
}
