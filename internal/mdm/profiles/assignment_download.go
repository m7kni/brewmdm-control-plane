package profiles

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

// AssignmentDownload identifies a profile revision by its historical delivery evidence.
type AssignmentDownload struct {
	AssignmentID uuid.UUID `json:"assignmentId"`
	Revision     int64     `json:"revision"`
	ProfileID    uuid.UUID `json:"profileId"`
	DisplayName  string    `json:"displayName"`
}

// A retry or deferred install can have no delivery row. Use the generation
// recorded when the command was queued, even if the assignment has moved on.
const assignmentDispatchSQL = `SELECT o.assignment_id,o.generation,p.id,p.display_name,p.profile_identifier,p.raw_profile,p.raw_sha256,c.command_uuid,c.raw_payload,
 q.id,c.id,q.enrolment_id,q.attempts,f.queue_id IS NOT NULL
FROM mdm_profile_assignments a
JOIN mdm_profile_command_ownership o ON o.assignment_id=a.id
JOIN mdm_profile_route_actions r ON r.id=o.action_id AND r.assignment_id=a.id AND r.generation=o.generation AND r.profile_id=o.profile_id AND r.action='install'
JOIN mdm_profiles p ON p.id=o.profile_id AND p.profile_identifier=a.profile_identifier
JOIN mdm_enrolment_queue q ON q.id=o.queue_id AND q.enrolment_id=a.enrolment_id AND q.sent_at IS NOT NULL
JOIN mdm_commands c ON c.id=q.command_id AND c.command_uuid=o.command_uuid AND c.request_type='InstallProfile'
LEFT JOIN mdm_profile_dispatch_files f ON f.queue_id=q.id AND f.attempt=q.attempts
WHERE a.enrolment_id=$1 AND octet_length(p.raw_profile)<=$2`

const assignmentDispatchOrder = ` ORDER BY q.sent_at DESC,q.id`

func (store *PostgresStore) assignmentDownloadCandidate(rows pgx.Rows) (AssignmentDownload, sentProfile, bool, error) {
	var item AssignmentDownload
	var p sentProfile
	if err := rows.Scan(&item.AssignmentID, &item.Revision, &item.ProfileID, &item.DisplayName, &p.identifier, &p.raw, &p.digest, &p.commandUUID, &p.command,
		&p.binding.Queue, &p.binding.Command, &p.binding.Enrolment, &p.binding.Attempt, &p.retained); err != nil {
		return AssignmentDownload{}, sentProfile{}, false, err
	}
	p.name = item.DisplayName
	if p.retained {
		return item, p, store.retainedDispatchCandidate(p), nil
	}
	return item, p, p.matchesCommand() && p.matchesIdentifier(p.raw), nil
}

// AssignmentDownloads lists only bytes the delivery history does not already offer.
func (service *Service) AssignmentDownloads(ctx context.Context, session auth.Session, enrolmentID string, deliveries []Delivery) ([]AssignmentDownload, error) {
	store, ok := service.store.(*PostgresStore)
	if !ok || !canonicalid.Valid(enrolmentID) {
		return nil, ErrInvalidDelivery
	}
	enrolment := mustUUID(enrolmentID)
	deliveredProfiles := make([]string, 0)
	deliveredCommands := map[string]bool{}
	for _, delivery := range deliveries {
		if delivery.DownloadAvailable {
			deliveredProfiles = append(deliveredProfiles, delivery.ProfileID)
			deliveredCommands[delivery.CommandUUID] = true
		}
	}
	var entries []AssignmentDownload
	err := storepkg.WithTx(ctx, store.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		admin, err := dispatchAccess(ctx, tx, session, enrolment, false)
		if err != nil || !admin {
			return err
		}
		rows, err := tx.Query(ctx, assignmentDispatchSQL+` AND (f.queue_id IS NOT NULL OR p.id::text<>ALL($3::text[]))`+assignmentDispatchOrder, enrolment, service.validator.maxProfileBytes, deliveredProfiles)
		if err != nil {
			return err
		}
		defer rows.Close()
		seen := map[AssignmentDownload]bool{}
		for rows.Next() {
			item, record, valid, err := store.assignmentDownloadCandidate(rows)
			if err != nil {
				return err
			}
			if !valid || seen[item] {
				continue
			}
			seen[item] = true
			// Identical authoring bytes need no duplicate link. Personalised
			// retries can differ even though the profile revision is the same.
			if record.retained && deliveredCommands[record.commandUUID] {
				continue
			}
			entries = append(entries, item)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		fetched, err := listFetchedAssignments(ctx, tx, enrolment, service.validator.maxProfileBytes, deliveredProfiles)
		if err != nil {
			return err
		}
		for _, item := range fetched {
			if !seen[item] {
				entries = append(entries, item)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return entries, nil
}

// DownloadAssignment rechecks current device scope, disclosure authority and
// the stored dispatch or fetch evidence. Only a committed audit permits returning bytes.
func (service *Service) DownloadAssignment(ctx context.Context, session auth.Session, enrolmentID, assignmentID string, revision int64, profileID string) (Download, error) {
	store, ok := service.store.(*PostgresStore)
	if !ok || !canonicalid.Valid(enrolmentID) || !canonicalid.Valid(assignmentID) || !canonicalid.Valid(profileID) || revision < 1 {
		return Download{}, ErrInvalidDelivery
	}
	enrolment := mustUUID(enrolmentID)
	var download Download
	err := storepkg.WithTx(ctx, store.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead}, func(tx pgx.Tx) error {
		admin, err := dispatchAccess(ctx, tx, session, enrolment, true)
		if err != nil {
			return err
		}
		if !admin {
			return ErrNotFound
		}
		args := []any{enrolment, service.validator.maxProfileBytes, mustUUID(assignmentID), revision, mustUUID(profileID)}
		var item AssignmentDownload
		item, download, err = store.readAssignmentDispatch(ctx, tx, args)
		if errors.Is(err, pgx.ErrNoRows) {
			item, download, err = scanFetchedAssignment(tx.QueryRow(ctx, fetchedAssignmentDownloadSQL+` AND s.id=$3 AND a.generation=$4 AND p.id=$5`, args...))
		}
		if err != nil {
			return err
		}
		fact := audit.ProfileAssignmentDownload{Actor: mustUUID(session.UserID), Profile: item.ProfileID, Assignment: item.AssignmentID, Revision: item.Revision}
		if grant := session.AgentGrant; grant != nil {
			fact.AgentCredential, fact.AgentUse = grant.TokenID, grant.UseID
		} else {
			fact.Session = mustUUID(session.ID)
		}
		entry, err := audit.NewProfileAssignmentDownload(fact)
		if err != nil {
			return err
		}
		return store.appender.Append(ctx, tx, entry)
	})
	if err != nil {
		clear(download.Bytes)
		return Download{}, err
	}
	return download, nil
}

func (store *PostgresStore) readAssignmentDispatch(ctx context.Context, tx pgx.Tx, args []any) (AssignmentDownload, Download, error) {
	rows, err := tx.Query(ctx, assignmentDispatchSQL+` AND o.assignment_id=$3 AND o.generation=$4 AND p.id=$5`+assignmentDispatchOrder, args...)
	if err != nil {
		return AssignmentDownload{}, Download{}, err
	}
	defer rows.Close()
	for rows.Next() {
		item, record, valid, err := store.assignmentDownloadCandidate(rows)
		if err != nil {
			return AssignmentDownload{}, Download{}, err
		}
		if !valid {
			continue
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return AssignmentDownload{}, Download{}, err
		}
		download, err := store.readDispatch(ctx, tx, record)
		return item, download, err
	}
	if err := rows.Err(); err != nil {
		return AssignmentDownload{}, Download{}, err
	}
	return AssignmentDownload{}, Download{}, pgx.ErrNoRows
}
