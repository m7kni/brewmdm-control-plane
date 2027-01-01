package profiles

import (
	"bytes"
	"context"
	"errors"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

// LibraryReplacement is a storage receipt for a new revision of a library
// profile. It does not deliver the file or change an assignment by itself.
// Workloads lists the group assignments that publish an earlier revision of
// this profile, and StandingAssignments the standing selectors pinned to one.
// The console republishes each workload with the new revision; with
// Reinstall, targets that already hold an earlier revision move to it, and
// without it they keep their exact earlier revision. A standing selector's
// pin is a floor: it serves later revisions without a re-pin, and Reinstall
// moves the devices that hold an earlier one. To roll back, upload a new
// revision.
type LibraryReplacement struct {
	ProfileID           string   `json:"profileId"`
	Revision            int      `json:"revision"`
	PreviousProfileID   string   `json:"previousProfileId"`
	Reinstall           bool     `json:"reinstall"`
	Workloads           []string `json:"workloads"`
	StandingAssignments []string `json:"standingAssignments"`
}

// Replace stores a new revision of an existing library profile. The file must
// keep the profile's PayloadIdentifier; the target is never chosen again.
// expectedRevision is the revision the caller saw, so a stale page cannot
// replace a newer revision.
func (service *Service) Replace(ctx context.Context, session auth.Session, libraryProfileID string, raw []byte, expectedRevision int, reinstall bool, key string) (LibraryReplacement, error) {
	if service == nil || service.validator == nil || !adminapi.MDMIdempotencyKeyLengthOK(len(key)) || expectedRevision < 1 {
		return LibraryReplacement{}, ErrInvalidDelivery
	}
	id, err := canonicalid.Read(libraryProfileID)
	if err != nil {
		return LibraryReplacement{}, ErrInvalidDelivery
	}
	if err := validateRawUpload(service.validator, raw); err != nil {
		return LibraryReplacement{}, err
	}
	profile, err := service.validator.ValidateForLayer(raw)
	if err != nil {
		return LibraryReplacement{}, err
	}
	if profile.DisplayName == "" || utf8.RuneCountInString(profile.DisplayName) > maxRawProfileDisplayNameRunes {
		return LibraryReplacement{}, ErrInvalidProfile
	}
	store, ok := service.store.(interface {
		replaceLibraryProfile(context.Context, auth.Session, uuid.UUID, Profile, int, bool, string) (LibraryReplacement, error)
	})
	if !ok {
		return LibraryReplacement{}, ErrInvalidDelivery
	}
	return store.replaceLibraryProfile(ctx, session, id, profile, expectedRevision, reinstall, key)
}

func (store *PostgresStore) replaceLibraryProfile(ctx context.Context, session auth.Session, library uuid.UUID, profile Profile, expectedRevision int, reinstall bool, key string) (LibraryReplacement, error) {
	if store == nil || store.pool == nil {
		return LibraryReplacement{}, ErrInvalidDelivery
	}
	// The key is scoped to this operation, the library profile and the actor,
	// so a retry lands on the same immutable row without a delivery receipt.
	digest := profileDeliveryDigest("brewmdm.mdm-library-profile-replace/v1", []byte(session.UserID+"\x00"+library.String()+"\x00"+libraryOperationKey(session, key)))
	id := uuid.NewSHA1(uuid.NameSpaceOID, digest[:])
	requireUpload := func(tx pgx.Tx) error { return RequireCustomProfileAuthority(ctx, tx, session) }
	var result LibraryReplacement
	err := storepkg.WithTx(ctx, store.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := requireUpload(tx); err != nil {
			return err
		}
		// Only a library revision names a library profile. Delivery copies,
		// editor documents and compiled rows are not replaceable here.
		var identifier string
		if err := tx.QueryRow(ctx, `SELECT profile_identifier FROM mdm_profile_library_revisions WHERE profile_id=$1`, library).Scan(&identifier); errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		if profile.ProfileIdentifier != identifier {
			return ErrInvalidProfile
		}
		// Import takes the same two locks in the same order.
		if err := lockProfileDigest(ctx, tx, digest); err != nil {
			return err
		}
		if err := lockProfileDigest(ctx, tx, profileDeliveryDigest("brewmdm.mdm-library-profile-identifier/v1", []byte(identifier))); err != nil {
			return err
		}
		if err := requireUpload(tx); err != nil {
			return err
		}
		var existing []byte
		err := tx.QueryRow(ctx, `SELECT p.raw_profile FROM mdm_profiles p
JOIN mdm_profile_library_revisions r ON r.profile_id=p.id AND r.profile_identifier=$2
WHERE p.id=$1`, id, identifier).Scan(&existing)
		if err == nil {
			if !bytes.Equal(existing, profile.Raw) {
				return ErrConflict
			}
			result, err = readLibraryReplacement(ctx, tx, id, identifier)
			return err
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		var archived bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_profiles WHERE profile_identifier=$1 AND archived_at IS NOT NULL)`, identifier).Scan(&archived); err != nil {
			return err
		}
		if archived {
			return ErrConflict
		}
		var current int
		var currentDigest []byte
		if err := tx.QueryRow(ctx, `SELECT r.revision, p.raw_sha256 FROM mdm_profile_library_revisions r
JOIN mdm_profiles p ON p.id=r.profile_id
WHERE r.profile_identifier=$1 ORDER BY r.revision DESC LIMIT 1`, identifier).Scan(&current, &currentDigest); err != nil {
			return err
		}
		if current != expectedRevision || bytes.Equal(currentDigest, profile.RawSHA256[:]) {
			return ErrConflict
		}
		// A target that already installed one file under this PayloadUUID
		// refuses different bytes under it, so say so before storing.
		var reused bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_profiles WHERE profile_identifier=$1 AND profile_uuid=$2 AND raw_sha256<>$3)`, identifier, profile.ProfileUUID, profile.RawSHA256[:]).Scan(&reused); err != nil {
			return err
		}
		if reused {
			return ErrProfileUUIDReused
		}
		if _, err := tx.Exec(ctx, `INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,display_name,raw_profile,raw_sha256,payload_types,source,author_user_id)
VALUES($1,$2,$3,$4,$5,$6,$7,'raw_upload',$8)`, id, profile.ProfileIdentifier, profile.ProfileUUID, profile.DisplayName, profile.Raw, profile.RawSHA256[:], profile.PayloadTypes, session.UserID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO mdm_profile_library_revisions(profile_id,profile_identifier,revision,reinstall,author_user_id)
VALUES($1,$2,$3,$4,$5)`, id, identifier, current+1, reinstall, session.UserID); err != nil {
			return err
		}
		if reinstall {
			// Devices that already hold the file are composed again, so the
			// standing selectors serve the reinstall without waiting for a re-pin.
			// The rows lock in enrolment order, the order other writers take them.
			if _, err := tx.Exec(ctx, `UPDATE mdm_layer_device_state SET dirty_seq=dirty_seq+1,updated_at=clock_timestamp()
WHERE enrolment_id IN (SELECT state.enrolment_id FROM mdm_layer_device_state state
 WHERE state.enrolment_id IN (SELECT unit.enrolment_id FROM mdm_layer_units unit
  JOIN mdm_profile_library_revisions held ON held.profile_id=unit.profile_id WHERE held.profile_identifier=$1)
 ORDER BY state.enrolment_id FOR UPDATE)`, identifier); err != nil {
				return err
			}
		}
		result, err = readLibraryReplacement(ctx, tx, id, identifier)
		return err
	})
	if err != nil {
		return LibraryReplacement{}, err
	}
	return result, nil
}

// readLibraryReplacement reads the stored revision and the assignments that
// still serve an earlier revision, so a replayed request reports current state.
func readLibraryReplacement(ctx context.Context, tx pgx.Tx, id uuid.UUID, identifier string) (LibraryReplacement, error) {
	result := LibraryReplacement{ProfileID: id.String(), Workloads: []string{}, StandingAssignments: []string{}}
	if err := tx.QueryRow(ctx, `SELECT r.revision, r.reinstall, COALESCE(previous.profile_id::text, '')
FROM mdm_profile_library_revisions r
LEFT JOIN mdm_profile_library_revisions previous ON previous.profile_identifier=r.profile_identifier AND previous.revision=r.revision-1
WHERE r.profile_id=$1`, id).Scan(&result.Revision, &result.Reinstall, &result.PreviousProfileID); err != nil {
		return LibraryReplacement{}, err
	}
	workloads, err := tx.Query(ctx, `SELECT h.workload_id::text FROM mdm_cohort_desired_heads h
JOIN mdm_cohort_desired_revisions r ON r.id=h.revision_id AND r.kind='profile'
JOIN mdm_profile_library_revisions library ON library.profile_id::text=r.body #>> '{proposal,sourceId}'
WHERE library.profile_identifier=$1 AND library.revision<$2
  AND NOT EXISTS(SELECT 1 FROM mdm_configuration_withdrawal_receipts withdrawal WHERE withdrawal.publication_id=h.publication_id)
ORDER BY h.workload_id`, identifier, result.Revision)
	if err != nil {
		return LibraryReplacement{}, err
	}
	result.Workloads, err = pgx.CollectRows(workloads, pgx.RowTo[string])
	if err != nil {
		return LibraryReplacement{}, err
	}
	standing, err := tx.Query(ctx, `SELECT a.id::text FROM mdm_layer_assignments a
JOIN mdm_layer_assignment_revisions r ON r.assignment_id=a.id AND r.revision=a.current_revision
JOIN mdm_profile_library_revisions library ON library.profile_id=r.profile_id
WHERE a.selector_kind='all-devices' AND a.cohort_workload_id IS NULL AND r.state='claim'
  AND library.profile_identifier=$1 AND library.revision<$2
ORDER BY a.id`, identifier, result.Revision)
	if err != nil {
		return LibraryReplacement{}, err
	}
	result.StandingAssignments, err = pgx.CollectRows(standing, pgx.RowTo[string])
	if err != nil {
		return LibraryReplacement{}, err
	}
	return result, nil
}

// RestoreLibraryProfile keeps earlier installations in place. A historical
// file goes through the same validation, authority and revision fence as an
// upload. Its bytes never travel through the browser.
func (service *Service) RestoreLibraryProfile(ctx context.Context, session auth.Session, libraryID, sourceID string, expected int, key string) (LibraryReplacement, error) {
	store, ok := service.store.(*PostgresStore)
	if !ok {
		return LibraryReplacement{}, ErrInvalidDelivery
	}
	id, err := canonicalid.Read(sourceID)
	if err != nil {
		return LibraryReplacement{}, ErrInvalidDelivery
	}
	var raw []byte
	err = storepkg.WithTx(ctx, store.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := RequireCustomProfileAuthority(ctx, tx, session); err != nil {
			return err
		}
		err := tx.QueryRow(ctx, `SELECT source.raw_profile FROM mdm_profiles source JOIN mdm_profile_library_revisions current ON current.profile_identifier=source.profile_identifier
 WHERE source.id=$1 AND source.source='raw_upload' AND source.archived_at IS NULL AND current.profile_id=$2`, id, libraryID).Scan(&raw)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	})
	if err != nil {
		return LibraryReplacement{}, err
	}
	return service.Replace(ctx, session, libraryID, raw, expected, false, key)
}
