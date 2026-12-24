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
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

const maxRawProfileDisplayNameRunes = 1024

// LibraryImport is a storage receipt, not a deployment or an assignment.
type LibraryImport struct {
	ProfileID string `json:"profileId"`
}

// Import stores a raw profile before a target is known. The existing group
// publisher and composer still check scope and device compatibility later.
func (service *Service) Import(ctx context.Context, session auth.Session, raw []byte, key string) (LibraryImport, error) {
	if service == nil || service.validator == nil || !adminapi.MDMIdempotencyKeyLengthOK(len(key)) {
		return LibraryImport{}, ErrInvalidDelivery
	}
	if err := validateRawUpload(service.validator, raw); err != nil {
		return LibraryImport{}, err
	}
	profile, err := service.validator.ValidateForLayer(raw)
	if err != nil {
		return LibraryImport{}, err
	}
	if profile.DisplayName == "" || utf8.RuneCountInString(profile.DisplayName) > maxRawProfileDisplayNameRunes {
		return LibraryImport{}, ErrInvalidProfile
	}
	store, ok := service.store.(interface {
		storeLibraryProfile(context.Context, auth.Session, Profile, string) (LibraryImport, error)
	})
	if !ok {
		return LibraryImport{}, ErrInvalidDelivery
	}
	return store.storeLibraryProfile(ctx, session, profile, key)
}

func (store *PostgresStore) storeLibraryProfile(ctx context.Context, session auth.Session, profile Profile, key string) (LibraryImport, error) {
	if store == nil || store.pool == nil {
		return LibraryImport{}, ErrInvalidDelivery
	}
	// Keep retries on the same immutable row without reusing a delivery receipt.
	// The key is scoped to this operation and the current actor.
	digest := profileDeliveryDigest("brewmdm.mdm-library-profile-import/v1", []byte(session.UserID+"\x00"+libraryOperationKey(session, key)))
	id := uuid.NewSHA1(uuid.NameSpaceOID, digest[:])
	requireUpload := func(tx pgx.Tx) error { return RequireCustomProfileAuthority(ctx, tx, session) }
	err := storepkg.WithTx(ctx, store.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := requireUpload(tx); err != nil {
			return err
		}
		if err := lockProfileDigest(ctx, tx, digest); err != nil {
			return err
		}
		identifier := profileDeliveryDigest("brewmdm.mdm-library-profile-identifier/v1", []byte(profile.ProfileIdentifier))
		if err := lockProfileDigest(ctx, tx, identifier); err != nil {
			return err
		}
		if err := requireUpload(tx); err != nil {
			return err
		}
		var raw []byte
		var source string
		err := tx.QueryRow(ctx, `SELECT raw_profile, source FROM mdm_profiles WHERE id=$1`, id).Scan(&raw, &source)
		if err == nil {
			if source != "raw_upload" || !bytes.Equal(raw, profile.Raw) {
				return ErrConflict
			}
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_profiles WHERE profile_identifier=$1)`, profile.ProfileIdentifier).Scan(&exists); err != nil {
			return err
		}
		if exists {
			return ErrConflict
		}
		if _, err := tx.Exec(ctx, `INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,display_name,raw_profile,raw_sha256,payload_types,source,author_user_id)
VALUES($1,$2,$3,$4,$5,$6,$7,'raw_upload',$8)`, id, profile.ProfileIdentifier, profile.ProfileUUID, profile.DisplayName, profile.Raw, profile.RawSHA256[:], profile.PayloadTypes, session.UserID); err != nil {
			return err
		}
		// The imported file is revision 1 of the library profile.
		_, err = tx.Exec(ctx, `INSERT INTO mdm_profile_library_revisions(profile_id,profile_identifier,revision,reinstall,author_user_id)
VALUES($1,$2,1,true,$3)`, id, profile.ProfileIdentifier, session.UserID)
		return err
	})
	if err != nil {
		return LibraryImport{}, err
	}
	return LibraryImport{ProfileID: id.String()}, nil
}
