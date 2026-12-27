package declarative

import (
	"context"
	"errors"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

const watchEnrollmentType = "com.apple.configuration.watch.enrollment"

// WatchPhoneEligible checks the phone's current Watch enrollment assignment.
// The caller must hold the phone's target mutation scope and prove its current
// identity. Retained declarations from an earlier generation cannot authorize
// pairing. Any referenced enrollment TLS anchor must be a servable asset.
func WatchPhoneEligible(ctx context.Context, tx pgx.Tx, phone uuid.UUID, enrollmentURL string) (bool, error) {
	if enrollmentURL == "" {
		return false, nil
	}
	q := mdmdb.New(tx)
	id := pgconv.ZeroToNullUUID(phone)
	row, err := q.GetMDMDeclarationValidationTarget(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if row.Channel != "device" || row.EnrolmentType != "device" || !row.SupervisionKnown || !row.Supervised || row.SharedIpad || row.ModelFamily.String != "iPhone" {
		return false, nil
	}
	if _, err := q.GetMDMEnrolmentDeclarativeState(ctx, id); errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	basis, err := readServedEligibility(ctx, q, id)
	if errors.Is(err, errEligibilityUnavailable) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	rows, err := eligibleRows(ctx, q, id, basis)
	if errors.Is(err, errEligibilityUnavailable) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return hasWatchEnrollment(rows, enrollmentURL), nil
}

func hasWatchEnrollment(rows []mdmdb.GetMDMDeclarativeManifestRow, enrollmentURL string) bool {
	anchors := make(map[string]bool)
	activated := make(map[string]bool)
	for _, row := range rows {
		switch row.DeclarationType {
		case "com.apple.asset.credential.certificate":
			anchors[row.Identifier] = true
		case "com.apple.activation.simple":
			payload, err := decodeDeclarationPayload(row.Payload)
			if err != nil {
				continue
			}
			standard, _ := payload["StandardConfigurations"].([]any)
			for _, reference := range standard {
				if identifier, ok := reference.(string); ok {
					activated[identifier] = true
				}
			}
		}
	}
	return slices.ContainsFunc(rows, func(row mdmdb.GetMDMDeclarativeManifestRow) bool {
		if row.DeclarationType != watchEnrollmentType || !activated[row.Identifier] {
			return false
		}
		payload, err := decodeDeclarationPayload(row.Payload)
		if err != nil || payload["EnrollmentProfileURL"] != enrollmentURL {
			return false
		}
		references, _ := payload["AnchorCertificateAssetReferences"].([]any)
		for _, reference := range references {
			anchor, ok := reference.(string)
			if !ok || !anchors[anchor] {
				return false
			}
		}
		return true
	})
}
