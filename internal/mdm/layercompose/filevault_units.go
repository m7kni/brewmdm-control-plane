package layercompose

import (
	"context"
	"crypto/sha256"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layering"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
)

func bindFileVaultClaims(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, claims []layerClaim) error {
	for i := range claims {
		claim := &claims[i]
		if claim.profileID != nil {
			var document, key uuid.UUID
			var bound bool
			var err error
			// A claim read with its profile's source needs no second look to know
			// that the profile isn't a FileVault document.
			if claim.profileSource == "" || claim.profileSource == "editor_filevault" {
				document, key, bound, err = profiles.FileVaultSourceBindingTx(ctx, tx, enrolment, claim.id, *claim.profileID, claim.revision)
			}
			if errors.Is(err, profiles.ErrInvalidProfile) {
				claim.filevaultInvalid = true
				continue
			}
			if err != nil {
				return err
			}
			if bound {
				claim.documentID = &document
				claim.escrowKeyID = key
			} else {
				for _, payload := range claim.payloadTypes {
					if payload == "com.apple.security.FDERecoveryKeyEscrow" || payload == "com.apple.security.FDERecoveryRedirect" || payload == "com.apple.MCX.FileVault2" {
						claim.filevaultInvalid = true
					}
				}
			}
		} else {
			for _, key := range claim.absent {
				if key != "filevault" {
					continue
				}
				var document uuid.UUID
				err := tx.QueryRow(ctx, `SELECT d.id FROM mdm_profile_documents d JOIN mdm_profile_document_revisions r ON r.id=d.current_revision_id WHERE d.layer_assignment_id=$1 AND d.enrolment_id=$2 AND d.editor_kind='filevault' AND r.profile_id IS NULL AND r.canonical_payload->>'mode'='exclude'`, claim.id, enrolment).Scan(&document)
				if errors.Is(err, pgx.ErrNoRows) {
					claim.filevaultInvalid = true
					continue
				}
				if err != nil {
					return err
				}
				claim.documentID = &document
				if len(claim.absent) != 1 {
					claim.filevaultInvalid = true
				}
			}
		}
		if claim.documentID != nil && claim.selector != "device" {
			claim.filevaultInvalid = true
		}
	}
	return nil
}

// Keep source row/provenance intact; only the delivery-candidate view receives
// compiled bytes. The same view flows through protected validation and publish.
func compileFileVaultCandidates(enrolment uuid.UUID, winners []layering.Selected, sources map[string]layerClaim) (map[string]layerClaim, error) {
	compiled := make(map[string]layerClaim, len(sources))
	for id, claim := range sources {
		compiled[id] = claim
	}
	for _, winner := range winners {
		if winner.Key != "filevault" || winner.Desired != "present" {
			continue
		}
		claim, ok := compiled[winner.Source.AssignmentID]
		if !ok || claim.documentID == nil || claim.filevaultInvalid {
			return nil, profiles.ErrInvalidProfile
		}
		raw, delivered, err := profiles.CompileFileVault(enrolment, *claim.documentID, claim.escrowKeyID, claim.raw)
		if err != nil {
			return nil, err
		}
		digest := sha256.Sum256(raw)
		claim.raw = raw
		claim.rawDigest = digest[:]
		claim.profileUUID = delivered.String()
		compiled[winner.Source.AssignmentID] = claim
	}
	return compiled, nil
}
