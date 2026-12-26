package layercompose

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/filevault"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layering"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// q4AssignmentID keeps the existing profile endpoints tied to one device
// assignment across uploads, editor revisions, and removals.
func q4AssignmentID(enrolment uuid.UUID, identifier string) uuid.UUID {
	return uuid.NewSHA1(uuid.NameSpaceURL, []byte("brewmdm.layer.q4.v1:"+enrolment.String()+":"+identifier))
}

func (a *Authoring) UpsertProfile(ctx context.Context, session auth.Session, enrolmentID string, raw []byte, source, key, fingerprintExtra string, finish func(pgx.Tx, profiles.Delivery, bool) error) (profiles.Delivery, error) {
	return a.upsertProfile(ctx, session, enrolmentID, raw, source, key, fingerprintExtra, false, finish)
}

// UpsertCustomPreference persists a server-validated typed custom preference
// profile on operations.create without broadening FromSettingsForm for raw
// profile uploads.
func (a *Authoring) UpsertCustomPreference(ctx context.Context, session auth.Session, enrolmentID string, raw []byte, key string) (profiles.Delivery, error) {
	return a.upsertProfile(ctx, session, enrolmentID, raw, "raw_upload", key, "", true, nil)
}

func (a *Authoring) upsertProfile(ctx context.Context, session auth.Session, enrolmentID string, raw []byte, source, key, fingerprintExtra string, typedCustomPreference bool, finish func(pgx.Tx, profiles.Delivery, bool) error) (profiles.Delivery, error) {
	var result profiles.Delivery
	enrolment, err := canonicalid.Read(enrolmentID)
	if a == nil || a.pool == nil || a.validator == nil || err != nil || !validKey(key) || (source != "raw_upload" && source != "editor_pppc" && source != "editor_filevault" && source != "editor_sysext") || len(raw) == 0 {
		return result, profiles.ErrInvalidDelivery
	}
	if session.AgentGrant != nil && source == "editor_filevault" && finish == nil {
		return result, profiles.ErrForbidden
	}
	if source == "raw_upload" {
		if err := a.refuseRawFileVaultProfile(raw); err != nil {
			return result, profileAdapterError(err)
		}
	}
	profile, err := a.validator.ValidateForLayer(raw)
	if err != nil || reservedIdentifier(profile.ProfileIdentifier) || profile.DisplayName == "" || utf8.RuneCountInString(profile.DisplayName) > 1024 {
		return result, profiles.ErrInvalidProfile
	}
	if source == "editor_sysext" && (len(profile.PayloadTypes) != 1 || profile.PayloadTypes[0] != schema.GeneratedSystemExtensionsEditorDescriptor.PayloadType) {
		return result, profiles.ErrInvalidProfile
	}
	actor, sessionID, err := profileActorIDs(session)
	if err != nil {
		return result, profiles.ErrForbidden
	}
	if session.AgentGrant != nil {
		key = session.AgentGrant.TokenID.String() + "\x00" + key
	}
	digest, fingerprint, err := mutationDigests("q4-upsert", key, actor, struct {
		Enrolment uuid.UUID
		RawDigest [32]byte
		Source    string
		Extra     string
	}{enrolment, sha256.Sum256(raw), source, fingerprintExtra})
	if err != nil {
		return result, profiles.ErrInvalidDelivery
	}
	// Raw saves and restores follow FromSettingsForm regardless of origin.
	// Typed custom preferences stay on operations.create through their own
	// validated server path.
	custom := source == "raw_upload" && !typedCustomPreference && !profiles.FromSettingsForm(raw)
	requireUpload := func(tx pgx.Tx) error {
		if custom {
			return profiles.RequireCustomProfileAuthority(ctx, tx, session)
		}
		return requireProfileAuthor(ctx, tx, session, actor, sessionID, source == "raw_upload")
	}
	err = store.WithTx(ctx, a.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		// Match retirement: lock session authority before the target. Keep
		// the check below as well, with fresh database time after target waits.
		if err := requireUpload(tx); err != nil {
			return profileAdapterError(err)
		}
		scope, err := mdm.LockTargetMutationScope(ctx, tx, mdm.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{enrolment}})
		if errors.Is(err, pgx.ErrNoRows) {
			return profiles.ErrNotFound
		} else if err != nil {
			return err
		}
		if err := requireUpload(tx); err != nil {
			return profileAdapterError(err)
		}
		if err := profiles.RequireAssignmentScope(ctx, tx, session, enrolment); err != nil {
			return err
		}
		var channel string
		if err := tx.QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, enrolment).Scan(&channel); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return profiles.ErrNotFound
			}
			return err
		}
		if err := mdm.LockDeviceChannel(ctx, tx, channel); err != nil {
			return err
		}
		if session.AgentGrant != nil && source != "editor_filevault" {
			if err := profiles.RequireAgentProfileAuthority(ctx, tx, session); err != nil {
				return err
			}
		}
		if source == "editor_filevault" {
			if err := requireFileVaultEditorAuthor(ctx, tx, session); err != nil {
				return profileAdapterError(err)
			}
			if err := guardFileVaultSingletonTx(ctx, tx, enrolment, q4AssignmentID(enrolment, profile.ProfileIdentifier)); err != nil {
				return profileAdapterError(err)
			}
		}
		var target schema.Target
		var rights int64
		err = tx.QueryRow(ctx, `SELECT rights.rights_mask
FROM mdm_enrolments enrolment JOIN mdm_devices device ON device.device_channel_id=enrolment.device_channel_id
JOIN mdm_issued_access_rights rights ON rights.enrolment_id=enrolment.id
WHERE enrolment.id=$1 AND enrolment.enabled AND NOT enrolment.checked_out FOR UPDATE OF enrolment,device`, enrolment).Scan(&rights)
		if errors.Is(err, pgx.ErrNoRows) {
			return profiles.ErrNotFound
		}
		if err != nil {
			return err
		}
		target, err = validationtarget.Read(ctx, mdmdb.New(tx), enrolment)
		if err != nil {
			return err
		}
		if _, err := a.validator.Validate(raw, target); err != nil {
			return err
		}
		if source == "editor_filevault" && (target.OS != "macOS" || target.Channel != "device" || target.Enrollment == "user") {
			return profiles.ErrForbidden
		}
		if err := schema.Validate(schema.FamilyCommand, "InstallProfile", target); err != nil {
			return profiles.ErrForbidden
		}
		if !schema.AllowsAccessRight(rights, "AllowInstallationRemoval") {
			return profiles.ErrForbidden
		}
		if err := lockDigest(ctx, tx, digest); err != nil {
			return err
		}
		if err := profiles.LockLibraryIdentifier(ctx, tx, profile.ProfileIdentifier); err != nil {
			return err
		}
		if err := profiles.RequireLocalDeviceProfileEditAuthorityTx(ctx, tx, session, profile.ProfileIdentifier, enrolment); err != nil {
			return err
		}
		id := q4AssignmentID(enrolment, profile.ProfileIdentifier)
		var current int64
		err = tx.QueryRow(ctx, `SELECT current_revision FROM mdm_layer_assignments WHERE id=$1 AND authoring_kind='profile' AND selector_kind='device' AND enrolment_id=$2 FOR UPDATE`, id, enrolment).Scan(&current)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if current > 0 {
			var currentIdentifier *string
			var currentTypes []string
			var currentAbsent []string
			err = tx.QueryRow(ctx, `SELECT profile.profile_identifier,profile.payload_types,revision.absent_keys FROM mdm_layer_assignment_revisions revision LEFT JOIN mdm_profiles profile ON profile.id=revision.profile_id WHERE revision.assignment_id=$1 AND revision.revision=$2 AND revision.state='claim'`, id, current).Scan(&currentIdentifier, &currentTypes, &currentAbsent)
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
			if err == nil {
				if currentIdentifier != nil && reservedIdentifier(*currentIdentifier) {
					return profiles.ErrInvalidDelivery
				}
				for _, key := range currentAbsent {
					if !strings.HasPrefix(key, "opaque/profile/") {
						continue
					}
					identifier, decodeErr := url.PathUnescape(strings.TrimPrefix(key, "opaque/profile/"))
					if decodeErr == nil && reservedIdentifier(identifier) {
						return profiles.ErrConflict
					}
				}
				for _, payloadType := range currentTypes {
					if payloadType == "com.apple.mdm" || payloadType == "com.apple.security.scep" {
						return profiles.ErrInvalidDelivery
					}
				}
			}
		}
		replayed, err := readRevisionReceipt(ctx, tx, digest, fingerprint)
		if errors.Is(err, pgx.ErrNoRows) && session.AgentGrant != nil {
			var original []byte
			err = tx.QueryRow(ctx, `SELECT assignment_id,revision,request_fingerprint FROM mdm_agent_profile_noop_receipts WHERE idempotency_digest=$1`, digest[:]).Scan(&replayed.AssignmentID, &replayed.Revision, &original)
			if err == nil && !bytes.Equal(original, fingerprint[:]) {
				return profiles.ErrConflict
			}
		}
		if err == nil {
			var profileID uuid.UUID
			var createdAt time.Time
			if err := tx.QueryRow(ctx, `SELECT profile_id,created_at FROM mdm_layer_assignment_revisions WHERE assignment_id=$1 AND revision=$2`, replayed.AssignmentID, replayed.Revision).Scan(&profileID, &createdAt); err != nil {
				return err
			}
			result = q4Delivery(profile, profileID, replayed.AssignmentID, replayed.Revision, source, createdAt)
			if finish != nil {
				return finish(tx, result, true)
			}
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return profileAdapterError(err)
		}
		if source == "raw_upload" && !custom {
			if typedCustomPreference {
				if err := profiles.RequireReplaceAuthorityForCustomPreference(ctx, tx, session, profile.ProfileIdentifier); err != nil {
					return err
				}
			} else if err := profiles.RequireReplaceAuthority(ctx, tx, session, profile.ProfileIdentifier); err != nil {
				return err
			}
		}
		if current > 0 {
			// Only a receipt replay can reuse a restore destination. An
			// identical upload under a new key is still a new restore.
			if fingerprintExtra == "restore-backup" {
				return profiles.ErrConflict
			}
			var documentOwned bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_profile_documents WHERE layer_assignment_id=$1)`, id).Scan(&documentOwned); err != nil {
				return err
			}
			if (source == "raw_upload" && documentOwned) || ((source == "editor_pppc" || source == "editor_filevault" || source == "editor_sysext") && !documentOwned) {
				return profiles.ErrConflict
			}
			// New-kind isolation is additive: existing raw/PPPC ownership
			// rules remain, and neither can replace a sysext document.
			if documentOwned {
				var kind string
				if err := tx.QueryRow(ctx, `SELECT editor_kind FROM mdm_profile_documents WHERE layer_assignment_id=$1`, id).Scan(&kind); err != nil {
					return err
				}
				if (kind == "sysext" && source != "editor_sysext") || (source == "editor_sysext" && kind != "sysext") {
					return profiles.ErrConflict
				}
			}
		}
		if source == "raw_upload" && len(profile.PayloadTypes) == 1 && profile.PayloadTypes[0] == "com.apple.TCC.configuration-profile-policy" {
			if err := refuseDuplicateDevicePPPC(ctx, tx, enrolment, id, raw); err != nil {
				return err
			}
		}
		if current > 0 && (session.AgentGrant != nil || source == "raw_upload") {
			var currentProfileID uuid.UUID
			var currentAt time.Time
			var previousRaw []byte
			err := tx.QueryRow(ctx, `SELECT p.id,r.created_at,p.raw_profile FROM mdm_layer_assignment_revisions r JOIN mdm_profiles p ON p.id=r.profile_id
WHERE r.assignment_id=$1 AND r.revision=$2 AND r.state='claim'`, id, current).Scan(&currentProfileID, &currentAt, &previousRaw)
			switch {
			case errors.Is(err, pgx.ErrNoRows):
				if session.AgentGrant == nil {
					break
				}
				// A retracted assignment can be claimed again, as an Owner can.
				var state string
				if err := tx.QueryRow(ctx, `SELECT state FROM mdm_layer_assignment_revisions WHERE assignment_id=$1 AND revision=$2`, id, current).Scan(&state); err != nil {
					return err
				}
				if state != "retracted" {
					return profiles.ErrConflict
				}
			case err != nil:
				return err
			case bytes.Equal(previousRaw, raw):
				if err := guardDeviceIdentity(ctx, tx, enrolment, &currentProfileID, nil, id); err != nil {
					return profileAdapterError(err)
				}
				if source == "raw_upload" {
					if err := profiles.RetryIdenticalLayerUploadTx(ctx, tx, scope, enrolment, id, current, session); err != nil {
						return err
					}
				}
				if session.AgentGrant == nil {
					break // Keep the existing browser revision and receipt path.
				}
				result = q4Delivery(profile, currentProfileID, id, current, source, currentAt)
				if _, err := tx.Exec(ctx, `INSERT INTO mdm_agent_profile_noop_receipts(idempotency_digest,request_fingerprint,assignment_id,revision,agent_use_id) VALUES($1,$2,$3,$4,$5)`, digest[:], fingerprint[:], id, current, session.AgentGrant.UseID); err != nil {
					return err
				}
				if err := recordAgentProfileEffect(ctx, tx, id); err != nil {
					return err
				}
				// The current revision already carries these bytes, so an
				// editor completes as it does for a receipt replay: it reads
				// its existing document instead of writing a new revision.
				if finish != nil {
					return finish(tx, result, true)
				}
				return nil
			}
			if session.AgentGrant != nil {
				if err := profiles.RequireAgentProfileAuthority(ctx, tx, session); err != nil {
					return err
				}
			}
		}
		author, _, _ := authorIDs(session)
		profileID, err := a.insertProfileSource(ctx, tx, raw, enrolment, source, author)
		if err != nil {
			return profileAdapterError(err)
		}
		if err := guardDeviceIdentity(ctx, tx, enrolment, profileID, nil, id); err != nil {
			return profileAdapterError(err)
		}
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		next := current + 1
		if current == 0 {
			if _, err := tx.Exec(ctx, `INSERT INTO mdm_layer_assignments(id,authoring_kind,selector_kind,enrolment_id,display_name,current_revision,created_by_user_id,created_at) VALUES($1,'profile','device',$2,$3,1,$4,$5)`, id, enrolment, profile.DisplayName, actor, now); err != nil {
				return err
			}
		}
		if session.AgentGrant != nil {
			_, err = tx.Exec(ctx, `INSERT INTO mdm_layer_assignment_revisions(assignment_id,revision,state,profile_id,actor_user_id,agent_use_id,idempotency_digest,request_fingerprint,created_at) VALUES($1,$2,'claim',$3,$4,$5,$6,$7,$8)`, id, next, profileID, actor, session.AgentGrant.UseID, digest[:], fingerprint[:], now)
		} else {
			err = insertRevision(ctx, tx, id, next, "claim", profileID, nil, actor, sessionID, digest, fingerprint, now)
		}
		if err != nil {
			return err
		}
		if current > 0 {
			if _, err := tx.Exec(ctx, `UPDATE mdm_layer_assignments SET current_revision=$2 WHERE id=$1`, id, next); err != nil {
				return err
			}
		}
		if err := auditAssignmentChange(ctx, tx, session, id, next, "claim", now); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO mdm_layer_triggers(kind,enrolment_id,assignment_id) VALUES('assignment',$1,$2)`, enrolment, id); err != nil {
			return err
		}
		if err := recordAgentProfileEffect(ctx, tx, id); err != nil {
			return err
		}
		result = q4Delivery(profile, *profileID, id, next, source, now)
		if finish != nil {
			return finish(tx, result, false)
		}
		return nil
	})
	return result, profileAdapterError(err)
}

// Device claim writers hold the device channel lock. Check current claims
// inside that lock and before storing either the source bytes or a receipt.
// Only PPPC has independently overlapping present claims: opaque profiles
// already use the profile identifier guard, and raw FileVault is refused.
func refuseDuplicateDevicePPPC(ctx context.Context, tx pgx.Tx, enrolment, assignment uuid.UUID, raw []byte) error {
	incoming, err := profiles.DecodeLayerPPPC(raw)
	if err != nil {
		return err
	}
	values := make(map[string]json.RawMessage, len(incoming))
	for _, entry := range incoming {
		values[entry.Key] = entry.Value
	}
	rows, err := tx.Query(ctx, `SELECT a.id, r.revision, p.raw_profile
FROM mdm_layer_assignments a
JOIN mdm_layer_assignment_revisions r ON r.assignment_id=a.id AND r.revision=a.current_revision
JOIN mdm_profiles p ON p.id=r.profile_id
WHERE a.selector_kind='device' AND a.enrolment_id=$1 AND a.authoring_kind='profile'
  AND a.id<>$2 AND r.state='claim' AND p.payload_types=ARRAY['com.apple.TCC.configuration-profile-policy']::text[]
ORDER BY a.id`, enrolment, assignment)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id uuid.UUID
		var revision int64
		var other []byte
		if err := rows.Scan(&id, &revision, &other); err != nil {
			return err
		}
		entries, err := profiles.DecodeLayerPPPC(other)
		if err != nil {
			// A malformed historical claim has no comparable value. The
			// composer remains responsible for rejecting its generation.
			continue
		}
		for _, entry := range entries {
			// DecodeLayerPPPC renders each entry as stable JSON from its plist fields.
			if bytes.Equal(values[entry.Key], entry.Value) {
				return &profiles.ErrDuplicateLayerClaim{Key: entry.Key, Claimant: layering.Source{
					AssignmentID: id.String(), Revision: revision, AuthoringKind: "profile", SelectorKind: "device", SelectorID: enrolment.String(),
				}}
			}
		}
	}
	return rows.Err()
}

func (a *Authoring) insertProfileSource(ctx context.Context, tx pgx.Tx, raw []byte, enrolment uuid.UUID, source string, author uuid.UUID) (*uuid.UUID, error) {
	if source == "raw_upload" {
		return a.insertProfile(ctx, tx, raw, uuid.Nil, enrolment, uuid.Nil, author, true)
	}
	profile, err := a.validator.ValidateForLayer(raw)
	if err != nil {
		return nil, err
	}
	id := uuid.New()
	_, err = tx.Exec(ctx, `INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,display_name,raw_profile,raw_sha256,payload_types,source) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, id, profile.ProfileIdentifier, profile.ProfileUUID, profile.DisplayName, profile.Raw, profile.RawSHA256[:], profile.PayloadTypes, source)
	if err != nil {
		return nil, err
	}
	return &id, nil
}

func q4Delivery(profile profiles.Profile, profileID, assignmentID uuid.UUID, revision int64, source string, now time.Time) profiles.Delivery {
	return profiles.Delivery{ProfileID: profileID.String(), ProfileIdentifier: profile.ProfileIdentifier, ProfileUUID: profile.ProfileUUID, DisplayName: profile.DisplayName, PayloadTypes: append([]string(nil), profile.PayloadTypes...), Source: source, RequestedAt: now.UTC(), State: "evaluation_pending", LayerAssignmentID: assignmentID.String(), LayerRevision: revision}
}

func profileAdapterError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, ErrForbidden):
		return profiles.ErrForbidden
	case errors.Is(err, ErrConflict):
		return profiles.ErrConflict
	case errors.Is(err, ErrNotFound):
		return profiles.ErrNotFound
	case errors.Is(err, ErrInvalid):
		return profiles.ErrInvalidDelivery
	default:
		return err
	}
}

func (a *Authoring) RetractProfile(ctx context.Context, session auth.Session, enrolmentID, identifier, key string) (profiles.Removal, bool, error) {
	var result profiles.Removal
	enrolment, err := canonicalid.Read(enrolmentID)
	if a == nil || a.pool == nil || err != nil || identifier == "" || !validKey(key) {
		return result, false, profiles.ErrInvalidDelivery
	}
	actor, sessionID, err := profileActorIDs(session)
	if err != nil {
		return result, false, profiles.ErrForbidden
	}
	if session.AgentGrant != nil {
		key = session.AgentGrant.TokenID.String() + "\x00" + key
	}
	digest, fingerprint, err := mutationDigests("q4-retract", key, actor, struct {
		Enrolment  uuid.UUID
		Identifier string
	}{enrolment, identifier})
	if err != nil {
		return result, false, profiles.ErrInvalidDelivery
	}
	found := false
	err = store.WithTx(ctx, a.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		// Match retirement: lock session authority before the target. Keep
		// the check below as well, with fresh database time after target waits.
		if err := requireProfileAuthor(ctx, tx, session, actor, sessionID, false); err != nil {
			return profileAdapterError(err)
		}
		scope, err := mdm.LockTargetMutationScope(ctx, tx, mdm.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{enrolment}})
		if errors.Is(err, pgx.ErrNoRows) {
			return profiles.ErrNotFound
		} else if err != nil {
			return err
		}
		if err := requireProfileAuthor(ctx, tx, session, actor, sessionID, false); err != nil {
			return profileAdapterError(err)
		}
		if err := profiles.RequireAssignmentScope(ctx, tx, session, enrolment); err != nil {
			return err
		}
		var channel string
		if err := tx.QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, enrolment).Scan(&channel); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return profiles.ErrNotFound
			}
			return err
		}
		if err := mdm.LockDeviceChannel(ctx, tx, channel); err != nil {
			return err
		}
		var target schema.Target
		var rights int64
		err = tx.QueryRow(ctx, `SELECT rights.rights_mask FROM mdm_enrolments enrolment JOIN mdm_devices device ON device.device_channel_id=enrolment.device_channel_id JOIN mdm_issued_access_rights rights ON rights.enrolment_id=enrolment.id WHERE enrolment.id=$1 AND enrolment.enabled AND NOT enrolment.checked_out FOR UPDATE OF enrolment,device`, enrolment).Scan(&rights)
		if errors.Is(err, pgx.ErrNoRows) {
			return profiles.ErrNotFound
		}
		if err != nil {
			return err
		}
		target, err = validationtarget.Read(ctx, mdmdb.New(tx), enrolment)
		if err != nil {
			return err
		}
		if err := schema.Validate(schema.FamilyCommand, "RemoveProfile", target); err != nil || !schema.AllowsAccessRight(rights, "AllowInstallationRemoval") {
			return profiles.ErrForbidden
		}
		if err := authorizeFileVaultClaimTx(ctx, tx, actor, sessionID, enrolment, q4AssignmentID(enrolment, identifier), uuid.Nil, nil, true); err != nil {
			return profileAdapterError(err)
		}
		if err := lockDigest(ctx, tx, digest); err != nil {
			return err
		}
		if err := requireProfileAuthor(ctx, tx, session, actor, sessionID, false); err != nil {
			return profileAdapterError(err)
		}
		replayed, err := readRevisionReceipt(ctx, tx, digest, fingerprint)
		if err == nil {
			var createdAt time.Time
			if err := tx.QueryRow(ctx, `SELECT created_at FROM mdm_layer_assignment_revisions WHERE assignment_id=$1 AND revision=$2`, replayed.AssignmentID, replayed.Revision).Scan(&createdAt); err != nil {
				return err
			}
			found = true
			result = profiles.Removal{EnrolmentID: enrolmentID, PayloadIdentifier: identifier, RequestedAt: createdAt.UTC(), State: "evaluation_pending", LayerAssignmentID: replayed.AssignmentID.String(), LayerRevision: replayed.Revision}
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return profileAdapterError(err)
		}
		if err := profiles.GuardDirectProfileRemoval(ctx, tx, scope, session, enrolment, identifier); err != nil {
			return err
		}
		var directActive bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_profile_assignments direct WHERE direct.enrolment_id=$1 AND direct.profile_identifier=$2 AND direct.owner='direct' AND (direct.desired_present OR direct.transition_state<>'absent' OR direct.blocking_predecessor_queue_id IS NOT NULL OR EXISTS(SELECT 1 FROM mdm_profile_command_ownership ownership JOIN mdm_enrolment_queue queue ON queue.id=ownership.queue_id WHERE ownership.assignment_id=direct.id AND queue.state IN('queued','in_flight'))))`, enrolment, identifier).Scan(&directActive); err != nil {
			return err
		}
		if directActive {
			return nil
		}
		id := q4AssignmentID(enrolment, identifier)
		var current int64
		if err := tx.QueryRow(ctx, `SELECT assignment.current_revision FROM mdm_layer_assignments assignment JOIN mdm_layer_assignment_revisions revision ON revision.assignment_id=assignment.id AND revision.revision=assignment.current_revision JOIN mdm_profiles profile ON profile.id=revision.profile_id WHERE assignment.id=$1 AND assignment.authoring_kind='profile' AND assignment.selector_kind='device' AND assignment.enrolment_id=$2 AND revision.state='claim' AND profile.profile_identifier=$3 FOR UPDATE OF assignment`, id, enrolment, identifier).Scan(&current); errors.Is(err, pgx.ErrNoRows) {
			rows, queryErr := tx.Query(ctx, `SELECT assignment.id,assignment.current_revision FROM mdm_layer_assignments assignment JOIN mdm_layer_assignment_revisions revision ON revision.assignment_id=assignment.id AND revision.revision=assignment.current_revision JOIN mdm_profiles profile ON profile.id=revision.profile_id WHERE assignment.authoring_kind='profile' AND assignment.selector_kind='device' AND assignment.enrolment_id=$1 AND revision.state='claim' AND profile.profile_identifier=$2 ORDER BY assignment.id LIMIT 2 FOR UPDATE OF assignment`, enrolment, identifier)
			if queryErr != nil {
				return queryErr
			}
			count := 0
			for rows.Next() {
				count++
				if scanErr := rows.Scan(&id, &current); scanErr != nil {
					rows.Close()
					return scanErr
				}
			}
			queryErr = rows.Err()
			rows.Close()
			if queryErr != nil {
				return queryErr
			}
			if count > 1 {
				return profiles.ErrConflict
			}
			if count == 0 {
				return nil
			}
		} else if err != nil {
			return err
		}
		var currentIdentifier string
		var currentTypes []string
		var currentAbsent []string
		err = tx.QueryRow(ctx, `SELECT profile.profile_identifier,profile.payload_types,revision.absent_keys FROM mdm_layer_assignment_revisions revision JOIN mdm_profiles profile ON profile.id=revision.profile_id WHERE revision.assignment_id=$1 AND revision.revision=$2 AND revision.state='claim'`, id, current).Scan(&currentIdentifier, &currentTypes, &currentAbsent)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if currentIdentifier != identifier {
			return nil
		}
		if err := requireProfileAuthor(ctx, tx, session, actor, sessionID, false); err != nil {
			return profileAdapterError(err)
		}
		if reservedIdentifier(currentIdentifier) {
			return profiles.ErrInvalidDelivery
		}
		if invalidHistoricalAbsentKeys(currentAbsent) {
			return profiles.ErrConflict
		}
		for _, payloadType := range currentTypes {
			if payloadType == "com.apple.mdm" || payloadType == "com.apple.security.scep" {
				return profiles.ErrInvalidDelivery
			}
		}
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		next := current + 1
		if session.AgentGrant != nil {
			_, err = tx.Exec(ctx, `INSERT INTO mdm_layer_assignment_revisions(assignment_id,revision,state,actor_user_id,agent_use_id,idempotency_digest,request_fingerprint,created_at) VALUES($1,$2,'retracted',$3,$4,$5,$6,$7)`, id, next, actor, session.AgentGrant.UseID, digest[:], fingerprint[:], now)
		} else {
			err = insertRevision(ctx, tx, id, next, "retracted", nil, nil, actor, sessionID, digest, fingerprint, now)
		}
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE mdm_layer_assignments SET current_revision=$2 WHERE id=$1`, id, next); err != nil {
			return err
		}
		if err := auditAssignmentChange(ctx, tx, session, id, next, "retracted", now); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO mdm_layer_triggers(kind,enrolment_id,assignment_id) VALUES('assignment',$1,$2)`, enrolment, id); err != nil {
			return err
		}
		found = true
		result = profiles.Removal{EnrolmentID: enrolmentID, PayloadIdentifier: identifier, RequestedAt: now.UTC(), State: "evaluation_pending", LayerAssignmentID: id.String(), LayerRevision: next}
		return nil
	})
	return result, found, profileAdapterError(err)
}

func (a *Authoring) ListProfiles(ctx context.Context, session auth.Session, enrolmentID string) ([]profiles.Delivery, error) {
	enrolment, err := canonicalid.Read(enrolmentID)
	if a == nil || a.pool == nil || err != nil {
		return nil, profiles.ErrInvalidDelivery
	}
	actor, sessionID, err := profileActorIDs(session)
	if err != nil {
		return nil, profiles.ErrForbidden
	}
	var result []profiles.Delivery
	err = store.WithTx(ctx, a.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		if session.AgentGrant != nil {
			err = auth.RequireAgentGrant(ctx, tx, session, authz.OperationsRead, false)
		} else {
			err = auth.RequireSessionCapabilityRead(ctx, tx, actor, sessionID, now, authz.OperationsRead)
		}
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return profiles.ErrForbidden
		} else if err != nil {
			return err
		}
		// Keep the device assignment list and add only standing revisions that
		// the latest evaluation explicitly rejected for this device.
		rows, err := tx.Query(ctx, `WITH rejection AS (
 SELECT claim."assignmentId" AS assignment_id,claim.revision,claim.reason
 FROM mdm_layer_device_state head
 JOIN mdm_layer_evaluations evaluation ON evaluation.id=head.latest_evaluation_id AND evaluation.enrolment_id=head.enrolment_id
 CROSS JOIN LATERAL jsonb_to_recordset(evaluation.rejection_claimants) AS claim("assignmentId" uuid,revision bigint,reason text)
 WHERE head.enrolment_id=$1 AND evaluation.status='rejected-compile-invalid' AND claim.reason IN ($2,$3,$4)
), candidates AS (
 SELECT id FROM mdm_layer_assignments WHERE selector_kind='device' AND enrolment_id=$1
 UNION
 SELECT assignment_id FROM rejection
)
SELECT assignment.id,assignment.current_revision,COALESCE(profile.id::text,''),COALESCE(profile.profile_identifier,document.profile_identifier),COALESCE(profile.profile_uuid::text,''),COALESCE(profile.display_name,document_revision.filevault_display_name,assignment.display_name),COALESCE(profile.payload_types,ARRAY[]::text[]),COALESCE(profile.source,'editor_filevault'),revision.created_at,COALESCE(document.id::text,''),
 EXISTS(SELECT 1 FROM mdm_layer_generation_entries entry WHERE entry.enrolment_id=assignment.enrolment_id AND entry.generation=head.accepted_generation AND entry.source_assignment_id=assignment.id AND entry.source_revision=revision.revision),
 COALESCE(evaluation.status='conflict' AND evaluation.claim_inputs @> jsonb_build_array(jsonb_build_object('assignmentId',assignment.id,'revision',revision.revision)),false),
 rejection.reason,conflict.canonical_key,conflict.claimants
FROM candidates
JOIN mdm_layer_assignments assignment ON assignment.id=candidates.id
JOIN mdm_layer_assignment_revisions revision ON revision.assignment_id=assignment.id AND revision.revision=assignment.current_revision
LEFT JOIN rejection ON rejection.assignment_id=assignment.id AND rejection.revision=revision.revision
LEFT JOIN mdm_profiles profile ON profile.id=revision.profile_id
LEFT JOIN mdm_profile_documents document ON document.layer_assignment_id=assignment.id
LEFT JOIN mdm_profile_document_revisions document_revision ON document_revision.id=document.current_revision_id
LEFT JOIN mdm_layer_device_state head ON head.enrolment_id=$1
LEFT JOIN mdm_layer_evaluations evaluation ON evaluation.id=head.latest_evaluation_id AND evaluation.enrolment_id=head.enrolment_id
LEFT JOIN LATERAL (SELECT c.canonical_key,c.claimants FROM mdm_layer_conflicts c WHERE c.evaluation_id=evaluation.id ORDER BY c.canonical_key LIMIT 1) conflict ON evaluation.status='conflict'
WHERE assignment.authoring_kind='profile' AND (assignment.enrolment_id=$1 OR rejection.reason IS NOT NULL)
 AND revision.state='claim' AND (profile.id IS NOT NULL OR (document.editor_kind='filevault' AND revision.absent_keys=ARRAY['filevault']::text[]))
ORDER BY revision.created_at DESC,assignment.id`, enrolment, profiles.ProfileUUIDReusedCause, profiles.ProfileInvalidForTargetCause, profiles.InteractiveProfileOverlapCause)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var assignmentID uuid.UUID
			var profileID, profileUUID string
			var delivery profiles.Delivery
			var selected, withheld bool
			var rejectionReason, conflictKey *string
			var claimants []byte
			if err := rows.Scan(&assignmentID, &delivery.LayerRevision, &profileID, &delivery.ProfileIdentifier, &profileUUID, &delivery.DisplayName, &delivery.PayloadTypes, &delivery.Source, &delivery.RequestedAt, &delivery.DocumentID, &selected, &withheld, &rejectionReason, &conflictKey, &claimants); err != nil {
				return err
			}
			delivery.LayerAssignmentID = assignmentID.String()
			delivery.ProfileID = profileID
			delivery.ProfileUUID = profileUUID
			delivery.RequestedAt = delivery.RequestedAt.UTC()
			delivery.State = "evaluation_pending"
			// The latest conflict does not invalidate an already selected
			// revision, nor does it prove anything about an unexamined one.
			if rejectionReason != nil {
				delivery.State, delivery.RejectionReason = "rejected", *rejectionReason
			} else if selected {
				delivery.State = "evaluation_selected"
			} else if withheld {
				delivery.State = "evaluation_withheld"
				if conflictKey != nil {
					conflict := &layering.Conflict{Key: *conflictKey}
					if err := json.Unmarshal(claimants, &conflict.Claimants); err != nil {
						return err
					}
					delivery.LayerConflict = conflict
				}
			}
			result = append(result, delivery)
		}
		return rows.Err()
	})
	return result, err
}

// ExcludeFileVault writes a singleton tombstone, not a retraction or a profile.
// Its document callback and receipt are in the same authorised transaction.
func (a *Authoring) ExcludeFileVault(ctx context.Context, session auth.Session, enrolmentID, identifier, displayName, key, extra string, finish func(pgx.Tx, profiles.Delivery, bool) error) (profiles.Delivery, error) {
	var result profiles.Delivery
	enrolment, err := canonicalid.Read(enrolmentID)
	if a == nil || a.pool == nil || err != nil || !validKey(key) || !validDisplayName(displayName) || identifier == "" || reservedIdentifier(identifier) || finish == nil {
		return result, profiles.ErrInvalidDelivery
	}
	actor, sessionID, err := profileActorIDs(session)
	if err != nil {
		return result, profiles.ErrForbidden
	}
	digest, fingerprint, err := mutationDigests("q4-filevault-exclude", agentScopedKey(session, key), actor, struct {
		Enrolment                      uuid.UUID
		Identifier, DisplayName, Extra string
	}{enrolment, identifier, displayName, extra})
	if err != nil {
		return result, profiles.ErrInvalidDelivery
	}
	err = store.WithTx(ctx, a.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		// FileVault exclusion uses the same authority-before-target prefix; the
		// repeated confirmation check must still observe expiry during a wait.
		if err := requireFileVaultEditorAuthor(ctx, tx, session); err != nil {
			return profileAdapterError(err)
		}
		if _, err := mdm.LockTargetMutationScope(ctx, tx, mdm.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{enrolment}}); errors.Is(err, pgx.ErrNoRows) {
			return profiles.ErrNotFound
		} else if err != nil {
			return err
		}
		if err := requireFileVaultEditorAuthor(ctx, tx, session); err != nil {
			return err
		}
		if err := profiles.RequireAssignmentScope(ctx, tx, session, enrolment); err != nil {
			return err
		}
		if err := lockAuthoringChannel(ctx, tx, enrolment); err != nil {
			return err
		}
		var rights int64
		err := tx.QueryRow(ctx, `SELECT r.rights_mask FROM mdm_enrolments e JOIN mdm_issued_access_rights r ON r.enrolment_id=e.id WHERE e.id=$1 AND e.enabled AND NOT e.checked_out AND NOT EXISTS(SELECT 1 FROM mdm_enrolments newer WHERE newer.device_channel_id=e.device_channel_id AND newer.user_channel_id IS NULL AND newer.enabled AND NOT newer.checked_out AND (newer.updated_at,newer.id)>(e.updated_at,e.id)) FOR UPDATE OF e`, enrolment).Scan(&rights)
		if errors.Is(err, pgx.ErrNoRows) {
			return profiles.ErrNotFound
		}
		if err != nil {
			return err
		}
		target, err := validationtarget.Read(ctx, mdmdb.New(tx), enrolment)
		if err != nil {
			return err
		}
		if target.OS != "macOS" || target.Channel != "device" || target.Enrollment == "user" || !schema.AllowsAccessRight(rights, "AllowInstallationRemoval") {
			return profiles.ErrForbidden
		}
		if err := schema.Validate(schema.FamilyCommand, "RemoveProfile", target); err != nil {
			return profiles.ErrForbidden
		}
		id := q4AssignmentID(enrolment, identifier)
		if err := guardFileVaultSingletonTx(ctx, tx, enrolment, id); err != nil {
			return err
		}
		if err := guardOneDeviceIdentity(ctx, tx, enrolment, identifier, id); err != nil {
			return err
		}
		if err := lockDigest(ctx, tx, digest); err != nil {
			return err
		}
		if err := profiles.LockLibraryIdentifier(ctx, tx, identifier); err != nil {
			return err
		}
		if err := profiles.RequireLocalDeviceProfileEditAuthorityTx(ctx, tx, session, identifier, enrolment); err != nil {
			return err
		}
		var current int64
		err = tx.QueryRow(ctx, `SELECT current_revision FROM mdm_layer_assignments WHERE id=$1 AND authoring_kind='profile' AND selector_kind='device' AND enrolment_id=$2 FOR UPDATE`, id, enrolment).Scan(&current)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if current > 0 {
			var owned bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_profile_documents WHERE layer_assignment_id=$1 AND enrolment_id=$2 AND profile_identifier=$3 AND editor_kind='filevault')`, id, enrolment, identifier).Scan(&owned); err != nil {
				return err
			}
			if !owned {
				return profiles.ErrConflict
			}
		}
		makeDelivery := func(revision int64, now time.Time) profiles.Delivery {
			return profiles.Delivery{ProfileIdentifier: identifier, DisplayName: displayName, PayloadTypes: []string{}, Source: "editor_filevault", RequestedAt: now.UTC(), State: "evaluation_pending", LayerAssignmentID: id.String(), LayerRevision: revision}
		}
		replay, err := readRevisionReceipt(ctx, tx, digest, fingerprint)
		if err == nil {
			var created time.Time
			if err := tx.QueryRow(ctx, `SELECT created_at FROM mdm_layer_assignment_revisions WHERE assignment_id=$1 AND revision=$2 AND profile_id IS NULL AND absent_keys=ARRAY['filevault']::text[]`, replay.AssignmentID, replay.Revision).Scan(&created); err != nil {
				return err
			}
			result = makeDelivery(replay.Revision, created)
			return finish(tx, result, true)
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		if current == 0 {
			if _, err := tx.Exec(ctx, `INSERT INTO mdm_layer_assignments(id,authoring_kind,selector_kind,enrolment_id,display_name,current_revision,created_by_user_id,created_at) VALUES($1,'profile','device',$2,$3,1,$4,$5)`, id, enrolment, displayName, actor, now); err != nil {
				return err
			}
		}
		next := current + 1
		if err := insertAuthoredRevision(ctx, tx, session, id, next, "claim", nil, []string{"filevault"}, actor, sessionID, digest, fingerprint, now); err != nil {
			return err
		}
		if current > 0 {
			if _, err := tx.Exec(ctx, `UPDATE mdm_layer_assignments SET current_revision=$2 WHERE id=$1`, id, next); err != nil {
				return err
			}
		}
		if err := auditAssignmentChange(ctx, tx, session, id, next, "claim", now); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO mdm_layer_triggers(kind,enrolment_id,assignment_id) VALUES('assignment',$1,$2)`, enrolment, id); err != nil {
			return err
		}
		if err := recordAgentProfileEffect(ctx, tx, id); err != nil {
			return err
		}
		result = makeDelivery(next, now)
		return finish(tx, result, false)
	})
	return result, profileAdapterError(err)
}

func requireFileVaultEditorAuthor(ctx context.Context, tx pgx.Tx, session auth.Session) error {
	err := filevault.RequireEditorOwner(ctx, tx, session)
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return ErrForbidden
	}
	return err
}

var _ profiles.LayerProfileAdapter = (*Authoring)(nil)

func profileActorIDs(session auth.Session) (uuid.UUID, uuid.UUID, error) {
	if session.AgentGrant == nil {
		return sessionIDs(session)
	}
	user, err := canonicalid.Read(session.UserID)
	return user, uuid.Nil, err
}
func requireProfileAuthor(ctx context.Context, tx pgx.Tx, session auth.Session, actor, sid uuid.UUID, rawUpload bool) error {
	var err error
	switch {
	case session.AgentGrant != nil:
		err = auth.RequireAgentGrant(ctx, tx, session, authz.OperationsCreate, true)
	case rawUpload:
		now, clockErr := store.DatabaseNow(ctx, tx)
		if clockErr != nil {
			return clockErr
		}
		err = auth.RequireRoutineRawProfileSession(ctx, tx, actor, sid, now)
	default:
		return requireFresh(ctx, tx, actor, sid, authz.OperationsCreate)
	}
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return ErrForbidden
	}
	return err
}

// recordAgentProfileEffect links the layer assignment an admitted agent use
// wrote to that use. One use holds one effect row, so a use that writes
// several assignments keeps the first; a browser call records nothing.
func recordAgentProfileEffect(ctx context.Context, tx pgx.Tx, assignment uuid.UUID) error {
	actor, ok := auth.AdmittedAgent(ctx)
	if !ok {
		return nil
	}
	_, err := tx.Exec(ctx, `INSERT INTO api_agent_resource_effects(use_event_id,resource_id) VALUES ($1,$2) ON CONFLICT (use_event_id) DO NOTHING`, actor.AgentGrant.UseID, assignment)
	return err
}

// Record the author's decision before composition chooses a delivery route.
// Replays return the original revision without adding another event.
func auditAssignmentChange(ctx context.Context, tx pgx.Tx, session auth.Session, assignment uuid.UUID, revision int64, state string, now time.Time) error {
	entry, err := audit.NewMDMProfileAssignmentChanged(session.UserID, assignment, revision, state, now)
	if err != nil {
		return err
	}
	if session.AgentGrant != nil {
		ctx = audit.WithAgentUse(ctx, session.AgentGrant.UseID)
	}
	return audit.NewPostgresAppender().Append(ctx, tx, entry)
}
