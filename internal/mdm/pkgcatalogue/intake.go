package pkgcatalogue

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

// PackageInspection previews the signed metadata without adding it to the catalogue.
type PackageInspection struct {
	InstallerIdentifier string                   `json:"installerIdentifier"`
	PublisherTeamID     string                   `json:"publisherTeamId"`
	PackageSHA256       string                   `json:"packageSha256"`
	Bundles             []flatpkg.BundleMetadata `json:"bundles"`
}

// PackageIntake names the previewed bytes and the inventory choice confirmed by the operator.
type PackageIntake struct {
	DisplayName string
	Target      flatpkg.Target
	SHA256      [sha256.Size]byte
}

func (s *Service) withIntake(ctx context.Context, session auth.Session, body io.Reader, length int64, declared *[sha256.Size]byte, use func(actor, time.Time, *quarantine) error) error {
	who, err := browserActor(session)
	if err != nil {
		return err
	}
	if body == nil {
		return ErrInvalid
	}
	if !s.admissionEnabled() {
		return ErrAdmissionUnavailable
	}
	var now time.Time
	if err := storepkg.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		var err error
		now, err = who.requireSoftware(ctx, tx)
		return err
	}); err != nil {
		return err
	}
	if length > s.maxBytes {
		return RefusedError{Reason: "size"}
	}
	q, err := s.store.receive(body, s.maxBytes)
	if errors.Is(err, errTooLarge) {
		return RefusedError{Reason: "size"}
	}
	if err != nil {
		return err
	}
	defer q.discard()
	if declared != nil && *declared != q.digest {
		return RefusedError{Reason: "declared-digest"}
	}
	return use(who, now, q)
}

func intakeVerdictError(err error) error {
	if reason := flatpkg.ReasonOf(err); reason != "" {
		return RefusedError{Reason: reason}
	}
	return err
}

// InspectPackage verifies and discards an upload. It does not admit a revision.
func (s *Service) InspectPackage(ctx context.Context, session auth.Session, body io.Reader, length int64, digest *[sha256.Size]byte) (PackageInspection, error) {
	var out PackageInspection
	err := s.withIntake(ctx, session, body, length, digest, func(who actor, now time.Time, q *quarantine) error {
		v, bundles, err := flatpkg.Inspect(q.file, q.size, s.currentPolicy(ctx), now)
		if err != nil {
			return intakeVerdictError(err)
		}
		return storepkg.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
			if _, err := who.requireSoftware(ctx, tx); err != nil {
				return err
			}
			out = PackageInspection{InstallerIdentifier: v.InstallerIdentifier, PublisherTeamID: v.SignerTeamID, PackageSHA256: hex.EncodeToString(q.digest[:]), Bundles: bundles}
			return nil
		})
	})
	return out, err
}

// CreateItemFromPackage re-verifies the same bytes and atomically adds the item and its first, unapproved revision.
func (s *Service) CreateItemFromPackage(ctx context.Context, session auth.Session, input PackageIntake, body io.Reader) (Item, bool, error) {
	if !validText(input.DisplayName) || !validText(input.Target.BundleIdentifier) ||
		(input.Target.VersionField != flatpkg.ShortVersionField && input.Target.VersionField != flatpkg.BundleVersionField) {
		return Item{}, false, ErrInvalid
	}
	input.Target.VersionField = versionFieldFor(input.Target.BundleIdentifier, input.Target.VersionField)
	var item Item
	var created bool
	err := s.withIntake(ctx, session, body, -1, &input.SHA256, func(who actor, now time.Time, q *quarantine) error {
		v, err := flatpkg.Verify(q.file, q.size, s.currentPolicy(ctx), input.Target, now)
		if err != nil {
			return intakeVerdictError(err)
		}
		// A failure after this leaves at most an unreferenced verified object.
		if err := q.share(); err != nil {
			return err
		}
		return storepkg.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.Serializable}, func(tx pgx.Tx) error {
			at, err := who.requireSoftware(ctx, tx)
			if err != nil {
				return err
			}
			item, created, err = s.createItemTx(ctx, tx, who, at, ItemInput{DisplayName: input.DisplayName,
				InstallerIdentifier: v.InstallerIdentifier, PublisherTeamID: v.SignerTeamID,
				TargetBundleIdentifier: input.Target.BundleIdentifier, TargetVersionField: input.Target.VersionField})
			if err != nil {
				return err
			}
			id := uuid.MustParse(item.ID)
			if !created {
				first, err := readRevision(ctx, tx, id, "r.revision_number = $2", 1)
				if errors.Is(err, ErrNotFound) {
					return ErrConflict
				}
				if err != nil {
					return err
				}
				if first.PackageSHA256 != hex.EncodeToString(q.digest[:]) || first.PackageSize != q.size {
					return ErrConflict
				}
				return nil
			}
			if err := q.publish(); err != nil {
				return err
			}
			return s.recordRevision(ctx, tx, who, at, id, uuid.New(), 1, q, v, nil, nil, nil, nil, nil)
		})
	})
	if err != nil {
		return Item{}, false, err
	}
	return item, created, nil
}
