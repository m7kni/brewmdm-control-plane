package profiles

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/configvariable"
)

// Use the apply and revision that owned the fetch, not the current desired
// profile or declaration. A new authentication generation cannot inherit it.
const fetchedProfileBindingSQL = `
FROM mdm_profile_fetch_receipts f
JOIN mdm_profiles p ON p.id=f.profile_id AND p.raw_sha256=f.raw_sha256
JOIN mdm_profile_route_actions a ON a.id=f.action_id AND a.action='declarative_apply' AND a.profile_id=p.id
JOIN mdm_profile_assignments s ON s.id=a.assignment_id AND s.enrolment_id=f.enrolment_id AND s.profile_identifier=p.profile_identifier
JOIN mdm_declaration_revisions r ON r.id=f.declaration_revision_id AND r.declaration_id=a.declaration_id AND r.server_token=a.declaration_server_token
JOIN mdm_enrolments e ON e.id=f.enrolment_id
JOIN mdm_devices device ON device.device_channel_id=e.device_channel_id AND device.authentication_generation=f.authentication_generation`

const fetchedProfileDownloadSQL = `SELECT d.id,p.id,d.source,p.source,p.profile_identifier,p.display_name,p.payload_types,
 p.raw_profile,f.raw_sha256,certificate.payload_uuid,certificate.certificate_der` + fetchedProfileBindingSQL + `
JOIN mdm_profile_deliveries d ON d.enrolment_id=f.enrolment_id AND d.profile_id=f.profile_id
 AND d.assignment_generation=a.generation AND d.profile_declaration_id=a.declaration_id` + profileDownloadCertificateSQL + `
WHERE f.enrolment_id=$1 AND d.selected_route='declarative' AND ` + profileDownloadBoundsSQL

const fetchedAssignmentDownloadSQL = `SELECT s.id,a.generation,p.id,p.display_name,p.profile_identifier,p.raw_profile,f.raw_sha256` + fetchedProfileBindingSQL + `
WHERE f.enrolment_id=$1 AND ` + profileDownloadBoundsSQL

func scanFetchedProfile(row pgx.Row) (sentProfile, error) {
	var p sentProfile
	err := row.Scan(&p.delivery, &p.profile, &p.deliverySource, &p.storedSource, &p.identifier, &p.name, &p.payloadTypes,
		&p.raw, &p.digest, &p.certificate, &p.certificateDER)
	return p, err
}

func (p sentProfile) matchesFetch() bool {
	return matchesProfileDigest(p.raw, p.digest) && !configvariable.HasXMLMarker(p.raw)
}

func (p sentProfile) fetchedDownloadable(validator *Validator, admin bool) bool {
	return p.matchesFetch() && p.downloadableContent(validator, admin)
}

func readFetchedProfileDownload(ctx context.Context, tx pgx.Tx, enrolment, delivery uuid.UUID, validator *Validator, admin bool) (sentProfile, Download, error) {
	record, err := scanFetchedProfile(tx.QueryRow(ctx, fetchedProfileDownloadSQL+` AND d.id=$3`, enrolment, validator.maxProfileBytes, delivery))
	if errors.Is(err, pgx.ErrNoRows) {
		return sentProfile{}, Download{}, ErrNotFound
	}
	if err != nil {
		return sentProfile{}, Download{}, err
	}
	if !record.fetchedDownloadable(validator, admin) {
		return sentProfile{}, Download{}, ErrNotFound
	}
	return record, Download{Bytes: record.raw, DisplayName: record.name}, nil
}

func collectFetchedProfileDownloads(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, validator *Validator, admin bool, available map[uuid.UUID]string) error {
	rows, err := tx.Query(ctx, fetchedProfileDownloadSQL, enrolment, validator.maxProfileBytes)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		record, err := scanFetchedProfile(rows)
		if err != nil {
			return err
		}
		if available[record.delivery] == "" && record.fetchedDownloadable(validator, admin) {
			available[record.delivery] = downloadEvidenceFetch
		}
	}
	return rows.Err()
}

func scanFetchedAssignment(row pgx.Row) (AssignmentDownload, Download, error) {
	var item AssignmentDownload
	var p sentProfile
	err := row.Scan(&item.AssignmentID, &item.Revision, &item.ProfileID, &item.DisplayName, &p.identifier, &p.raw, &p.digest)
	if errors.Is(err, pgx.ErrNoRows) {
		return AssignmentDownload{}, Download{}, ErrNotFound
	}
	if err != nil {
		return AssignmentDownload{}, Download{}, err
	}
	// The assignment entry point already requires device-secrets authority.
	if !p.matchesFetch() || !p.matchesIdentifier(p.raw) {
		return AssignmentDownload{}, Download{}, ErrNotFound
	}
	return item, Download{Bytes: p.raw, DisplayName: item.DisplayName}, nil
}

func listFetchedAssignments(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, maxBytes int, deliveredProfiles []string) ([]AssignmentDownload, error) {
	rows, err := tx.Query(ctx, fetchedAssignmentDownloadSQL+` AND p.id::text<>ALL($3::text[]) ORDER BY f.fetched_at DESC,a.id`, enrolment, maxBytes, deliveredProfiles)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var entries []AssignmentDownload
	for rows.Next() {
		item, file, err := scanFetchedAssignment(rows)
		clear(file.Bytes)
		if errors.Is(err, ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		entries = append(entries, item)
	}
	return entries, rows.Err()
}
