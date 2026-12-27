package pkgcatalogue

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

// RetireItem stops delivery for every revision without changing its history.
func (s *Service) RetireItem(ctx context.Context, session auth.Session, item uuid.UUID) (Item, error) {
	out, _, err := s.retire(ctx, session, item, uuid.Nil, [sha256.Size]byte{})
	return out, err
}

// RetireRevision stops delivery for one explicitly confirmed immutable revision.
func (s *Service) RetireRevision(ctx context.Context, session auth.Session, item, revision uuid.UUID, digest [sha256.Size]byte) (Revision, error) {
	if revision == uuid.Nil {
		return Revision{}, ErrInvalid
	}
	_, out, err := s.retire(ctx, session, item, revision, digest)
	return out, err
}

type optionalRetirement struct {
	enrolment, offer uuid.UUID
	removesFiles     bool
}

type retirementTargets struct {
	enrolments []uuid.UUID
	optional   []optionalRetirement
}

func discoverRetirement(ctx context.Context, tx pgx.Tx, item, revision uuid.UUID) (retirementTargets, error) {
	var out retirementTargets
	rows, err := tx.Query(ctx, `SELECT DISTINCT q.enrolment_id
 FROM mdm_package_catalogue_delivery_owners own
 JOIN mdm_enterprise_application_deliveries d ON d.id=own.delivery_id
 JOIN mdm_commands c ON c.command_uuid=d.command_uuid AND c.request_type='InstallEnterpriseApplication'
 JOIN mdm_enrolment_queue q ON q.command_id=c.id AND q.enrolment_id=d.enrolment_id
 WHERE own.item_id=$1 AND ($2::uuid IS NULL OR own.revision_id=$2) AND q.state IN ('queued','in_flight')`, item, pgconv.ZeroToNullUUID(revision))
	if err != nil {
		return out, err
	}
	out.enrolments, err = pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return out, err
	}
	// Discover the actual reserved assignments, not the offer's current group
	// or current capabilities. Either half may survive a change of eligibility.
	rows, err = tx.Query(ctx, `SELECT a.enrolment_id, o.id,
 bool_or(COALESCE(r.payload #> '{UninstallBehavior,Remove}' <> 'false'::jsonb,false))
 FROM mdm_self_service_offers o
 JOIN mdm_declarations d ON d.identifier IN ($3::text || o.id::text, $3::text || o.id::text || '.activation')
 JOIN mdm_declaration_assignments a ON a.declaration_id=d.id AND a.cohort_workload_id IS NULL
 LEFT JOIN mdm_declaration_revisions r ON r.id=d.current_revision_id
 WHERE o.item_id=$1 AND ($2::uuid IS NULL OR o.revision_id=$2)
 GROUP BY a.enrolment_id, o.id ORDER BY a.enrolment_id,o.id`, item, pgconv.ZeroToNullUUID(revision), declarative.OptionalPackagePrefix)
	if err != nil {
		return out, err
	}
	out.optional, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (optionalRetirement, error) {
		var opt optionalRetirement
		err := row.Scan(&opt.enrolment, &opt.offer, &opt.removesFiles)
		return opt, err
	})
	if err != nil {
		return out, err
	}
	for _, opt := range out.optional {
		out.enrolments = append(out.enrolments, opt.enrolment)
	}
	return out, nil
}

func (s *Service) retire(ctx context.Context, session auth.Session, item, revision uuid.UUID, digest [sha256.Size]byte) (Item, Revision, error) {
	who, err := browserActor(session)
	if err != nil {
		return Item{}, Revision{}, err
	}
	if item == uuid.Nil {
		return Item{}, Revision{}, ErrInvalid
	}
	// Do not discover or lock device targets for an unauthorised caller.
	// This preliminary transaction retains no authority locks across the
	// target prefix in the operation transaction below.
	if err := storepkg.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		_, err := who.requireFresh(ctx, tx)
		return err
	}); err != nil {
		return Item{}, Revision{}, err
	}
	var outItem Item
	var outRevision Revision
	err = storepkg.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		discovered, err := discoverRetirement(ctx, tx, item, revision)
		if err != nil {
			return err
		}
		scope, err := mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: discovered.enrolments})
		if err != nil {
			return err
		}
		if _, err := who.requireFresh(ctx, tx); err != nil {
			return err
		}
		if _, err := loadTarget(ctx, tx, item, true); err != nil {
			return err
		}
		now, err := who.requireFresh(ctx, tx)
		if err != nil {
			return err
		}
		readItem := func() error {
			outItem, err = scanItem(tx.QueryRow(ctx, `SELECT `+itemColumns+itemFrom+` WHERE i.id=$1`, item))
			return err
		}
		if err := readItem(); err != nil {
			return err
		}
		if revision == uuid.Nil && outItem.RetiredAt != nil {
			return nil
		}
		if revision != uuid.Nil {
			outRevision, err = readRevision(ctx, tx, item, `r.id=$2`, revision)
			if err != nil {
				return err
			}
			if outRevision.PackageSHA256 != hex.EncodeToString(digest[:]) {
				return ErrConflict
			}
			if outRevision.RetiredAt != nil {
				return nil
			}
			if outItem.RetiredAt != nil {
				return ErrConflict
			}
		}
		// The item lock makes this the final set. A writer on an undiscovered
		// target can win before we took it. Never acquire a target lock here.
		current, err := discoverRetirement(ctx, tx, item, revision)
		if err != nil {
			return err
		}
		if err := scope.Require(tx, current.enrolments); err != nil {
			return ErrConflict
		}
		for _, opt := range current.optional {
			if opt.removesFiles {
				return ErrConflict
			}
		}
		fact := audit.MDMPackageCatalogue{Event: audit.MDMPackageCatalogueItemRetired, Actor: who.user, Session: who.session,
			AgentCredential: who.token, Item: item, Revision: revision, At: now}
		if session.AgentGrant != nil {
			fact.AgentUse = session.AgentGrant.UseID
		}
		resource := item
		if revision == uuid.Nil {
			_, err = tx.Exec(ctx, `UPDATE mdm_package_catalogue_items SET retired_at=$2, active_revision_id=NULL WHERE id=$1`, item, now)
		} else {
			resource = revision
			fact.Event = audit.MDMPackageCatalogueRevisionRetired
			if _, err := tx.Exec(ctx, `UPDATE mdm_package_catalogue_items SET active_revision_id=NULL WHERE id=$1 AND active_revision_id=$2`, item, revision); err != nil {
				return err
			}
			_, err = tx.Exec(ctx, `UPDATE mdm_package_catalogue_revisions SET retired_at=$3 WHERE item_id=$1 AND id=$2`, item, revision, now)
		}
		if err != nil {
			return err
		}
		if err := s.cancelRetiredInstalls(ctx, tx, item, revision, who.user, now); err != nil {
			return err
		}
		engine := declarative.NewPostgresEngine(s.pool, false).WithStatusSubscriptionsEnabled(true)
		for _, opt := range current.optional {
			if err := engine.WithdrawOptionalPackageTx(ctx, tx, scope, opt.enrolment, opt.offer); err != nil {
				return err
			}
		}
		if err := auth.RecordAgentResource(ctx, tx, resource.String()); err != nil {
			return err
		}
		if err := s.append(ctx, tx, fact); err != nil {
			return err
		}
		if revision == uuid.Nil {
			return readItem()
		}
		outRevision, err = readRevision(ctx, tx, item, `r.id=$2`, revision)
		return err
	})
	if err != nil {
		return Item{}, Revision{}, err
	}
	return outItem, outRevision, nil
}

func (s *Service) cancelRetiredInstalls(ctx context.Context, tx pgx.Tx, item, revision, actor uuid.UUID, now time.Time) error {
	rows, err := tx.Query(ctx, `UPDATE mdm_enrolment_queue q SET state='cancelled',updated_at=$3
 FROM mdm_commands c JOIN mdm_enterprise_application_deliveries d ON d.command_uuid=c.command_uuid
 JOIN mdm_package_catalogue_delivery_owners own ON own.delivery_id=d.id
 WHERE own.item_id=$1 AND ($2::uuid IS NULL OR own.revision_id=$2)
 AND q.command_id=c.id AND q.enrolment_id=d.enrolment_id AND c.request_type='InstallEnterpriseApplication'
 AND c.expires_at>$3 AND `+command.PendingCancellationSQL+` RETURNING q.id,q.enrolment_id`, item, pgconv.ZeroToNullUUID(revision), now)
	if err != nil {
		return err
	}
	type cancelledInstall struct{ queue, enrolment uuid.UUID }
	cancelled, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (cancelledInstall, error) {
		var c cancelledInstall
		err := row.Scan(&c.queue, &c.enrolment)
		return c, err
	})
	if err != nil {
		return err
	}
	for _, c := range cancelled {
		entry, err := audit.NewMDMCommandCancelled(actor, c.enrolment, c.queue, now)
		if err != nil {
			return err
		}
		if err := s.appender.Append(ctx, tx, entry); err != nil {
			return err
		}
	}
	return nil
}
