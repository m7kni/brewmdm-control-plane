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
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/thirdpartypatcher"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

// RouteDefinitions marks a files-only item. The ordinary catalogue routes never
// show, assign or promote one; the patcher rollout alone delivers it.
const RouteDefinitions = "definitions"

const definitionsDisplayName = "App Auto-Patch definitions"

// ReviewedDefinitionFile is one file the package must install, by full path.
type ReviewedDefinitionFile struct {
	Path   string `json:"path"`
	Size   int    `json:"size"`
	SHA256 string `json:"sha256"`
}

// DefinitionsPackage is one admitted definitions package.
type DefinitionsPackage struct {
	ItemID              string    `json:"itemId"`
	RevisionID          string    `json:"revisionId"`
	Number              int64     `json:"number"`
	InstallerIdentifier string    `json:"installerIdentifier"`
	InstallerVersion    string    `json:"installerVersion"`
	PublisherTeamID     string    `json:"publisherTeamId"`
	SignerCommonName    string    `json:"signerCommonName"`
	PackageSHA256       string    `json:"packageSha256"`
	PackageSize         int64     `json:"packageSize"`
	AdmittedAt          time.Time `json:"admittedAt"`
	AdmittedByUserID    string    `json:"admittedByUserId"`
	Approval            *Approval `json:"approval"`
	// Current means the package holds exactly the files under review now. A
	// later review leaves older packages listed but no longer sent.
	Current bool `json:"current"`
}

// Definitions is the reviewed file tree and the packages admitted for it.
type Definitions struct {
	Admission Admission                `json:"admission"`
	Source    string                   `json:"source"`
	Files     []ReviewedDefinitionFile `json:"files"`
	Packages  []DefinitionsPackage     `json:"packages"`
	Truncated bool                     `json:"truncated"`
}

// ReadDefinitions lists the admitted definitions packages, newest first, with
// the files a package must hold.
func (s *Service) ReadDefinitions(ctx context.Context, session auth.Session) (Definitions, error) {
	who, err := browserActor(session)
	if err != nil {
		return Definitions{}, err
	}
	page, err := pageBound()
	if err != nil {
		return Definitions{}, err
	}
	review := s.definitionSource()
	out := Definitions{Admission: s.admission(ctx), Source: review.Source, Packages: []DefinitionsPackage{}}
	for _, file := range review.Files {
		out.Files = append(out.Files, ReviewedDefinitionFile{Path: review.Root + file.Path, Size: file.Size, SHA256: file.SHA256})
	}
	err = storepkg.WithTx(ctx, s.pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if _, err := who.requireRead(ctx, tx); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, definitionsPackageSQL+` ORDER BY r.admitted_at DESC, r.id DESC LIMIT $3`, review.FileMatch(), len(review.Files), page+1)
		if err != nil {
			return err
		}
		packages, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (DefinitionsPackage, error) { return scanDefinitionsPackage(row) })
		if err != nil {
			return err
		}
		if len(packages) > page {
			packages, out.Truncated = packages[:page], true
		}
		out.Packages = append(out.Packages, packages...)
		return nil
	})
	if err != nil {
		return Definitions{}, err
	}
	return out, nil
}

// AdmitDefinitions verifies an uploaded definitions package as the catalogue
// verifies any package, then requires its signed payload to install exactly the
// reviewed files and nothing else. It records an unapproved revision, which
// sends nothing. The same bytes return the revision already recorded.
func (s *Service) AdmitDefinitions(ctx context.Context, session auth.Session, body io.Reader, length int64, declared *[sha256.Size]byte) (DefinitionsPackage, bool, error) {
	var out DefinitionsPackage
	created := false
	err := s.withIntake(ctx, session, body, length, declared, func(who actor, now time.Time, q *quarantine) error {
		verdict, installed, err := flatpkg.VerifyFiles(q.file, q.size, s.currentPolicy(ctx), now)
		if err != nil {
			return intakeVerdictError(err)
		}
		review := s.definitionSource()
		files, matches := reviewedFiles(review, installed)
		if !matches {
			return s.refuseDefinitions(ctx, who, verdict.InstallerIdentifier, flatpkg.ReasonTarget, q.digest[:])
		}
		var item definitionsItem
		if err := storepkg.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
			item, err = readDefinitionsItem(ctx, tx, verdict.InstallerIdentifier)
			return err
		}); err != nil {
			return err
		}
		if item.id != uuid.Nil && item.team != verdict.SignerTeamID {
			return s.refuseDefinitions(ctx, who, verdict.InstallerIdentifier, flatpkg.ReasonPublisher, q.digest[:])
		}
		// The object is durable before any row can name it. A failure after this
		// point leaves at most an unreferenced verified object.
		if err := q.publish(); err != nil {
			return err
		}
		return storepkg.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.Serializable}, func(tx pgx.Tx) error {
			at, err := who.requireSoftware(ctx, tx)
			if err != nil {
				return err
			}
			item, err := readDefinitionsItem(ctx, tx, verdict.InstallerIdentifier)
			if err != nil {
				return err
			}
			if item.id != uuid.Nil && item.team != verdict.SignerTeamID {
				return ErrConflict
			}
			newItem := item.id == uuid.Nil
			if newItem {
				if item.id, err = s.createDefinitionsItem(ctx, tx, who, at, verdict); err != nil {
					return err
				}
			}
			out, err = readDefinitionsPackage(ctx, tx, review, item.id, "r.package_sha256", q.digest[:])
			if err == nil {
				if out.PackageSize != q.size {
					return ErrConflict
				}
				return nil
			}
			if !errors.Is(err, ErrNotFound) {
				return err
			}
			var number int64
			if err := tx.QueryRow(ctx, `SELECT COALESCE(MAX(revision_number), 0) + 1 FROM mdm_package_catalogue_revisions WHERE item_id = $1`, item.id).Scan(&number); err != nil {
				return err
			}
			id := uuid.New()
			if err := s.recordRevision(ctx, tx, who, at, item.id, id, number, q, verdict, nil, nil, nil, nil, files); err != nil {
				return err
			}
			// A new item is already the use's resource.
			if !newItem {
				if err := auth.RecordAgentResource(ctx, tx, id.String()); err != nil {
					return err
				}
			}
			created = true
			out, err = readDefinitionsPackage(ctx, tx, review, item.id, "r.id", id)
			return err
		})
	})
	if err != nil {
		return DefinitionsPackage{}, false, err
	}
	return out, created, nil
}

// ApproveDefinitions records the one approval of the named package. The request
// names its exact digest. An assignment recorded afterwards uses the package; one
// recorded before does not change.
func (s *Service) ApproveDefinitions(ctx context.Context, session auth.Session, itemID, revisionID uuid.UUID, digest [sha256.Size]byte) (DefinitionsPackage, error) {
	who, err := browserActor(session)
	if err != nil {
		return DefinitionsPackage{}, err
	}
	if itemID == uuid.Nil || revisionID == uuid.Nil {
		return DefinitionsPackage{}, ErrInvalid
	}
	review := s.definitionSource()
	var out DefinitionsPackage
	err = storepkg.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := who.requireSoftware(ctx, tx)
		if err != nil {
			return err
		}
		var retired bool
		err = tx.QueryRow(ctx, `SELECT retired_at IS NOT NULL FROM mdm_package_catalogue_items WHERE id=$1 AND delivery_route='definitions' FOR UPDATE`, itemID).Scan(&retired)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if out, err = readDefinitionsPackage(ctx, tx, review, itemID, "r.id", revisionID); err != nil {
			return err
		}
		if retired || out.PackageSHA256 != hex.EncodeToString(digest[:]) {
			return ErrConflict
		}
		if out.Approval != nil {
			return nil
		}
		if !out.Current {
			return ErrConflict
		}
		if err := auth.RecordAgentResource(ctx, tx, revisionID.String()); err != nil {
			return err
		}
		if err := s.approveLocked(ctx, tx, who, now, itemID, revisionID, digest); err != nil {
			return err
		}
		out, err = readDefinitionsPackage(ctx, tx, review, itemID, "r.id", revisionID)
		return err
	})
	if err != nil {
		return DefinitionsPackage{}, err
	}
	return out, nil
}

// reviewedFiles returns the record of the installed files when they are exactly
// the reviewed ones: same paths and bytes, owned by root:wheel, with the script
// the patcher runs executable.
func reviewedFiles(review thirdpartypatcher.DefinitionPayload, installed []flatpkg.PackagedFile) ([]map[string]any, bool) {
	if len(installed) == 0 || len(installed) != len(review.Files) {
		return nil, false
	}
	byPath := make(map[string]flatpkg.PackagedFile, len(installed))
	for _, file := range installed {
		byPath[file.Path] = file
	}
	record := make([]map[string]any, 0, len(review.Files))
	for index, want := range review.Files {
		got, present := byPath[review.Root+want.Path]
		// The first reviewed file is the script itself.
		executable := index != 0 || got.Mode&0o100 != 0
		if !present || !executable || got.UID != 0 || got.GID != 0 || got.Size != want.Size || hex.EncodeToString(got.SHA256[:]) != want.SHA256 {
			return nil, false
		}
		record = append(record, map[string]any{"path": want.Path, "size": got.Size, "sha256": want.SHA256, "uid": got.UID, "gid": got.GID, "mode": got.Mode})
	}
	return record, true
}

type definitionsItem struct {
	id   uuid.UUID
	team string
}

// readDefinitionsItem finds the live definitions item for an installer
// identifier. No live item is the zero value, and a live app is a conflict. A
// retired item holds nothing.
func readDefinitionsItem(ctx context.Context, tx pgx.Tx, installer string) (definitionsItem, error) {
	var item definitionsItem
	var usable bool
	err := tx.QueryRow(ctx, `SELECT id,publisher_team_id,delivery_route='definitions'
 FROM mdm_package_catalogue_items WHERE installer_identifier=$1 AND retired_at IS NULL`, installer).Scan(&item.id, &item.team, &usable)
	if errors.Is(err, pgx.ErrNoRows) {
		return definitionsItem{}, nil
	}
	if err != nil {
		return definitionsItem{}, err
	}
	if !usable {
		return definitionsItem{}, ErrConflict
	}
	return item, nil
}

func (s *Service) createDefinitionsItem(ctx context.Context, tx pgx.Tx, who actor, at time.Time, verdict flatpkg.Verdict) (uuid.UUID, error) {
	id := uuid.New()
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_package_catalogue_items(id,display_name,installer_identifier,publisher_team_id,target_bundle_identifier,target_version_field,created_by_user_id,created_at,delivery_route)
 VALUES ($1,$2,$3,$4,NULL,NULL,$5,$6,'definitions')`, id, definitionsDisplayName, verdict.InstallerIdentifier, verdict.SignerTeamID, who.user, at); err != nil {
		return uuid.Nil, mapUnique(err)
	}
	if err := auth.RecordAgentResource(ctx, tx, id.String()); err != nil {
		return uuid.Nil, err
	}
	return id, s.append(ctx, tx, audit.MDMPackageCatalogue{Event: audit.MDMPackageCatalogueItemCreated, Actor: who.user, Session: who.session, AgentCredential: who.token, Item: id,
		InstallerIdentifier: verdict.InstallerIdentifier, PublisherTeamID: verdict.SignerTeamID, DeliveryRoute: RouteDefinitions, At: at})
}

// refuseDefinitions records the refusal against the item the package names. With
// no such item there is nothing to record it against, as for a first intake.
func (s *Service) refuseDefinitions(ctx context.Context, who actor, installer, reason string, digest []byte) error {
	var item definitionsItem
	if err := storepkg.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		var err error
		item, err = readDefinitionsItem(ctx, tx, installer)
		return err
	}); err != nil {
		return err
	}
	if item.id == uuid.Nil {
		return RefusedError{Reason: reason}
	}
	return s.refuse(ctx, who, item.id, reason, digest)
}

// $1 and $2 are the reviewed files and their number.
const definitionsPackageSQL = `SELECT r.item_id,r.id,r.revision_number,i.installer_identifier,r.installer_version,r.signer_team_id,r.signer_common_name,
 encode(r.package_sha256,'hex'),r.package_size,r.admitted_at,r.admitted_by_user_id,r.approved_at,r.approved_by_user_id,
 i.retired_at IS NULL AND r.retired_at IS NULL AND r.definition_files @> $1::jsonb AND jsonb_array_length(r.definition_files)=$2
 FROM mdm_package_catalogue_revisions r JOIN mdm_package_catalogue_items i ON i.id=r.item_id AND i.delivery_route='definitions'`

func scanDefinitionsPackage(row pgx.Row) (DefinitionsPackage, error) {
	var out DefinitionsPackage
	var item, revision, admittedBy uuid.UUID
	var approvedAt *time.Time
	var approvedBy *uuid.UUID
	if err := row.Scan(&item, &revision, &out.Number, &out.InstallerIdentifier, &out.InstallerVersion, &out.PublisherTeamID, &out.SignerCommonName,
		&out.PackageSHA256, &out.PackageSize, &out.AdmittedAt, &admittedBy, &approvedAt, &approvedBy, &out.Current); err != nil {
		return DefinitionsPackage{}, err
	}
	out.ItemID, out.RevisionID, out.AdmittedByUserID = item.String(), revision.String(), admittedBy.String()
	if approvedAt != nil && approvedBy != nil {
		out.Approval = &Approval{At: *approvedAt, ByUserID: approvedBy.String()}
	}
	return out, nil
}

// readDefinitionsPackage reads one package of the item by a fixed column name.
func readDefinitionsPackage(ctx context.Context, tx pgx.Tx, review thirdpartypatcher.DefinitionPayload, item uuid.UUID, column string, value any) (DefinitionsPackage, error) {
	out, err := scanDefinitionsPackage(tx.QueryRow(ctx, definitionsPackageSQL+` WHERE r.item_id=$3 AND `+column+`=$4`, review.FileMatch(), len(review.Files), item, value))
	if errors.Is(err, pgx.ErrNoRows) {
		return DefinitionsPackage{}, ErrNotFound
	}
	return out, err
}
