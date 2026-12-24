package cohort

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
)

type nativeReceipt struct {
	ID                    string  `json:"id"`
	Outbox                string  `json:"outbox_id"`
	Workload              string  `json:"workload_id"`
	Enrolment             string  `json:"enrolment_id"`
	Generation            string  `json:"authentication_generation"`
	Kind                  Kind    `json:"kind"`
	Operation             string  `json:"operation"`
	Predecessor           *string `json:"predecessor_id"`
	AssignmentID          *string `json:"assignment_id"`
	AssignmentRevision    *int64  `json:"assignment_revision"`
	DeclarationID         *string `json:"declaration_id"`
	DeclarationRevisionID *string `json:"declaration_revision_id"`
	DeliveryID            *string `json:"delivery_id"`
	CommandID             *string `json:"command_id"`
	QueueID               *string `json:"queue_id"`
	MaterialDigest        string  `json:"material_digest"`
}

func loadNativeReceipt(ctx context.Context, tx pgx.Tx, id *string) (*nativeReceipt, error) {
	if id == nil {
		return nil, nil
	}
	var raw []byte
	if err := tx.QueryRow(ctx, `SELECT to_jsonb(n) FROM mdm_cohort_native_receipts n WHERE id=$1`, *id).Scan(&raw); err != nil {
		return nil, err
	}
	var n nativeReceipt
	if json.Unmarshal(raw, &n) != nil {
		return nil, ErrUnavailable
	}
	return &n, nil
}

// Native effects and their typed custody receipt commit with the current exact
// target head. No history search can substitute another publication's grant.
func (s *Service) applyWithReceipt(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, authority *mdm.AcceptedCohortAuthority, body Body, head *targetHead, item string, present bool) (uuid.UUID, error) {
	previous, err := loadNativeReceipt(ctx, tx, head.Receipt)
	if err != nil {
		return uuid.Nil, err
	}
	n := nativeReceipt{ID: uuid.NewString(), Outbox: item, Workload: head.Workload, Enrolment: head.Enrolment, Generation: head.Generation, Kind: body.Proposal.Kind, Operation: "include", MaterialDigest: body.Proposal.Revision}
	if !present {
		n.Operation = "withdraw"
	}
	if previous != nil {
		n.Predecessor = &previous.ID
	}
	native := uuid.Nil
	if present && configurationKind(body.Proposal.Kind) {
		if err = s.nativeConfigurationGuard(ctx, tx, body, head, previous); err != nil {
			return native, err
		}
	}
	switch body.Proposal.Kind {
	case DeclarationWorkload, UpdateWorkload:
		if s.materializer.Declarations == nil {
			return native, ErrUnavailable
		}
		var oldAssignment, oldDeclaration *uuid.UUID
		if previous != nil && previous.AssignmentID != nil {
			a, d := uuid.MustParse(*previous.AssignmentID), uuid.MustParse(*previous.DeclarationID)
			oldAssignment, oldDeclaration = &a, &d
		}
		declaration, revision := uuid.MustParse(body.DeclarationID), uuid.MustParse(body.DeclarationRevisionID)
		assignment, err := s.materializer.Declarations.MaterialiseExactCohortTx(ctx, tx, scope, authority, oldAssignment, oldDeclaration, declaration, revision)
		if err != nil {
			return native, err
		}
		if assignment != uuid.Nil {
			a, d, r := assignment.String(), declaration.String(), revision.String()
			if !present && previous != nil {
				d = *previous.DeclarationID
				r = *previous.DeclarationRevisionID
			}
			n.AssignmentID = &a
			n.DeclarationID = &d
			n.DeclarationRevisionID = &r
			native = uuid.MustParse(d)
		} else {
			n.Operation = "already-absent"
		}
	case ProfileWorkload:
		if s.materializer.Profiles == nil {
			return native, ErrUnavailable
		}
		prior := uuid.Nil
		if previous != nil && previous.AssignmentID != nil {
			prior = uuid.MustParse(*previous.AssignmentID)
			var revision int64
			var owned bool
			err = tx.QueryRow(ctx, `SELECT current_revision,cohort_workload_id=$2 AND enrolment_id=$3 FROM mdm_layer_assignments WHERE id=$1 FOR UPDATE`, prior, head.Workload, head.Enrolment).Scan(&revision, &owned)
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return native, err
			}
			if err != nil || !owned || previous.AssignmentRevision == nil || revision != *previous.AssignmentRevision {
				return native, ErrConflict
			}
		}
		native, err = s.materializer.Profiles.MaterialiseCohortTx(ctx, tx, scope, authority, prior, item)
		if err != nil {
			return native, err
		}
		if native == uuid.Nil {
			n.Operation = "already-absent"
		} else {
			a := native.String()
			var revision int64
			if err = tx.QueryRow(ctx, `SELECT current_revision FROM mdm_layer_assignments WHERE id=$1`, native).Scan(&revision); err != nil {
				return native, err
			}
			n.AssignmentID = &a
			n.AssignmentRevision = &revision
		}
	case AppWorkload:
		if s.materializer.Applications == nil {
			return native, ErrUnavailable
		}
		reuse := false
		prior := uuid.Nil
		if previous != nil && previous.DeliveryID != nil {
			prior = uuid.MustParse(*previous.DeliveryID)
			if present && previous.Generation == head.Generation {
				reuse, err = qualifyAppReuse(ctx, tx, *previous, body)
				if err != nil {
					return native, err
				}
			}
		}
		if reuse {
			native = prior
			n.Operation = "reuse"
		} else {
			if prior != uuid.Nil {
				if err = s.materializer.Applications.WithdrawCohortTx(ctx, tx, scope, authority, prior); err != nil {
					return native, err
				}
			}
			if present {
				// Still-live older or operator commands must not enqueue opposing installs.
				var conflict bool
				if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_enterprise_application_deliveries d JOIN mdm_commands c ON c.command_uuid=d.command_uuid JOIN mdm_enrolment_queue q ON q.command_id=c.id AND q.enrolment_id=d.enrolment_id WHERE d.enrolment_id=$1 AND d.bundle_identifier=$2 AND q.state IN ('queued','in_flight') AND (d.package_sha256<>$3 OR d.expected_version<>$4 OR d.package_url<>$5))`, head.Enrolment, body.Application.BundleIdentifier, body.Application.Package.SHA256[:], body.Application.ExpectedVersion, body.Application.Package.URL).Scan(&conflict); err != nil {
					return native, err
				}
				if conflict {
					return native, ErrConflict
				}
				delivery, e := s.materializer.Applications.MaterialiseCohortTx(ctx, tx, scope, authority)
				if e != nil {
					return native, e
				}
				native = uuid.MustParse(delivery.ID)
			} else {
				native = prior
			}
		}
		if native == uuid.Nil {
			n.Operation = "already-absent"
		} else {
			var delivery, command, queue string
			if err = tx.QueryRow(ctx, `SELECT d.id::text,c.id::text,q.id::text FROM mdm_enterprise_application_deliveries d JOIN mdm_commands c ON c.command_uuid=d.command_uuid JOIN mdm_enrolment_queue q ON q.command_id=c.id AND q.enrolment_id=d.enrolment_id WHERE d.id=$1 AND d.enrolment_id=$2 FOR UPDATE OF d,q`, native, head.Enrolment).Scan(&delivery, &command, &queue); err != nil {
				if errors.Is(err, pgx.ErrNoRows) && !present && previous != nil && previous.DeliveryID != nil && previous.CommandID != nil && previous.QueueID != nil {
					delivery = *previous.DeliveryID
					command = *previous.CommandID
					queue = *previous.QueueID
					n.Operation = "already-absent"
				} else {
					return native, err
				}
			}
			n.DeliveryID = &delivery
			n.CommandID = &command
			n.QueueID = &queue
		}
	default:
		return native, ErrInvalid
	}
	// Expiry/capability may have changed while waiting on a native lock. The
	// whole savepoint (including effect) rolls back when this fresh check fails.
	if _, err = mdm.RequireAcceptedCohortAuthorityTx(ctx, tx, scope, uuid.MustParse(item)); err != nil {
		return native, err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO mdm_cohort_native_receipts SELECT (jsonb_populate_record(NULL::mdm_cohort_native_receipts,$1)).*`, mustJSON(n)); err != nil {
		return native, err
	}
	tag, err := tx.Exec(ctx, `UPDATE mdm_cohort_target_heads SET native_receipt_id=$1 WHERE workload_id=$2 AND enrolment_id=$3 AND authority_outbox_id=$4`, n.ID, head.Workload, head.Enrolment, item)
	if err != nil {
		return native, err
	}
	if tag.RowsAffected() != 1 {
		return native, ErrConflict
	}
	return native, nil
}
func qualifyAppReuse(ctx context.Context, tx pgx.Tx, n nativeReceipt, body Body) (bool, error) {
	if n.DeliveryID == nil || n.CommandID == nil || n.QueueID == nil || body.Application == nil {
		return false, ErrConflict
	}
	chunks := []string{}
	for _, v := range body.Application.Package.Chunks {
		chunks = append(chunks, hex.EncodeToString(v[:]))
	}
	var state, verification string
	var matching, executable bool
	err := tx.QueryRow(ctx, `SELECT q.state,d.verification_state,d.package_sha256=$5 AND d.package_url=$6 AND d.package_size=$7 AND d.bundle_identifier=$8 AND d.expected_version=$9 AND COALESCE(d.chunk_size,0)=$10 AND d.chunk_sha256s=$11::jsonb,c.expires_at>clock_timestamp() FROM mdm_enterprise_application_deliveries d JOIN mdm_commands c ON c.command_uuid=d.command_uuid JOIN mdm_enrolment_queue q ON q.command_id=c.id AND q.enrolment_id=d.enrolment_id WHERE d.id=$1 AND c.id=$2 AND q.id=$3 AND d.enrolment_id=$4 FOR UPDATE OF d,q`, *n.DeliveryID, *n.CommandID, *n.QueueID, n.Enrolment, body.Application.Package.SHA256[:], body.Application.Package.URL, body.Application.Package.Size, body.Application.BundleIdentifier, body.Application.ExpectedVersion, body.Application.Package.ChunkSize, mustJSON(chunks)).Scan(&state, &verification, &matching, &executable)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !matching || verification == "not-installed" {
		return false, nil
	}
	var resultStatus *string
	resultErr := tx.QueryRow(ctx, `SELECT status FROM mdm_command_results WHERE queue_id=$1 AND command_id=$2 AND enrolment_id=$3 FOR UPDATE`, *n.QueueID, *n.CommandID, n.Enrolment).Scan(&resultStatus)
	if resultErr != nil && !errors.Is(resultErr, pgx.ErrNoRows) {
		return false, resultErr
	}
	if (state == "queued" || state == "in_flight") && (verification != "pending" || resultStatus != nil && *resultStatus != "NotNow") {
		return false, ErrConflict
	}
	switch state {
	case "queued":
		return executable, nil
	case "in_flight":
		return true, nil
	case "failed", "parked", "cancelled":
		return false, nil
	case "acknowledged":
		if resultStatus == nil || verification == "pending" {
			return false, ErrConflict
		}
		return *resultStatus == "Acknowledged", nil
	default:
		return false, ErrConflict
	}
}
