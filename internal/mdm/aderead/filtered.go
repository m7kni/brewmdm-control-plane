package aderead

import (
	"context"
	"strings"
	"unicode/utf8"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
)

// Filters are AND predicates on the registered server's local observations.
// An empty field leaves that predicate unapplied.
type Filters struct {
	Serial, Assignment, Profile, Enrolment, Model string
}

// FilteredPage includes a count independent of the predicates and cursor. A nil
// count means there is no registered server, not that zero devices lack profiles.
type FilteredPage struct {
	Page
	FleetNoProfileCount *uint64 `json:"fleetNoProfileCount"`
}

// FilteredList applies predicates before pagination and counts profile absence in
// the same authorised snapshot as the returned device rows.
func (s *Service) FilteredList(ctx context.Context, session auth.Session, cursor string, filters Filters) (FilteredPage, error) {
	if s == nil {
		return FilteredPage{}, ErrForbidden
	}
	after := ""
	if cursor != "" {
		var err error
		after, err = Serial(cursor)
		if err != nil || uint64(len(cursor)) > s.limits.CursorUTF8Bytes {
			return FilteredPage{}, ErrInvalid
		}
	}
	if !s.validFilters(filters) {
		return FilteredPage{}, ErrInvalid
	}
	out := FilteredPage{Page: Page{Status: "no-token", Sync: Sync{Status: "unknown"}, Devices: []Device{}}}
	err := s.snapshot(ctx, session, func(snap *snapshot) error {
		out.AsOf, out.Sync = snap.at, snap.sync
		if snap.server != "" {
			out.Status = "observed"
			count, candidates, err := s.filterCandidates(ctx, snap, after, filters)
			if err != nil {
				return err
			}
			out.FleetNoProfileCount = &count
			if err := s.collectFiltered(ctx, snap, &out.Page, candidates, filters.Enrolment); err != nil {
				return err
			}
		}
		return s.boundPage(&out.Page, false, &out)
	})
	return out, err
}

func (s *Service) validFilters(f Filters) bool {
	for _, value := range []string{f.Serial, f.Model, f.Profile} {
		if uint64(len(value)) > s.limits.CursorUTF8Bytes || !utf8.ValidString(value) || strings.ContainsRune(value, 0) {
			return false
		}
	}
	if f.Serial != "" && strings.TrimSpace(f.Serial) == "" {
		return false
	}
	switch f.Assignment {
	case "", "assigned", "no-longer-assigned", "unknown":
	default:
		return false
	}
	switch f.Enrolment {
	case "", "enrolled", "awaiting":
	default:
		return false
	}
	return f.Profile == "" || f.Profile == "none" || (strings.HasPrefix(f.Profile, "profile:") && strings.TrimSpace(strings.TrimPrefix(f.Profile, "profile:")) != "")
}

type filterCandidate struct {
	serial        string
	hasProvenance bool
}

func (s *Service) filterCandidates(ctx context.Context, snap *snapshot, after string, f Filters) (uint64, []filterCandidate, error) {
	// Use the same provider precedence as deviceProvider: a retained device
	// row, otherwise the latest operation, otherwise no provider document.
	// Do not substitute an old operation's fields for nulls on a current row.
	// The aggregate is independent of cursor and predicates. Read only the
	// metadata needed here; full qualified lineage is projected for candidates.
	rows, err := snap.tx.Query(ctx, `WITH records AS (
 SELECT serial_number FROM (`+adeRecordSerials+`) all_records
 ORDER BY serial_number COLLATE "C" LIMIT $2
 ), provider AS (
 SELECT r.serial_number,
        CASE WHEN d.serial_number IS NULL THEN op.document ELSE d.document END AS document,
        CASE WHEN d.deleted OR (d.serial_number IS NULL AND op.op_type='deleted') THEN 'no-longer-assigned'
             WHEN d.serial_number IS NOT NULL THEN 'assigned' ELSE 'unknown' END AS assignment,
        EXISTS(SELECT 1 FROM mdm_ade_device_operations peer
               WHERE peer.server_id=$1 AND peer.serial_number=r.serial_number AND peer.op_date=op.op_date AND peer.op_type<>op.op_type) AS ambiguous
 FROM records r
 LEFT JOIN mdm_ade_devices d ON d.server_id=$1 AND d.serial_number=r.serial_number
 LEFT JOIN LATERAL (
   SELECT o.document,o.op_type,o.op_date FROM mdm_ade_device_operations o
   WHERE o.server_id=$1 AND o.serial_number=r.serial_number AND d.serial_number IS NULL
   ORDER BY rtrim(o.op_date, 'Z') COLLATE "C" DESC, o.op_type LIMIT 1
 ) op ON true
 ), projected AS (
 SELECT serial_number,assignment,document->>'model' AS model,
        NOT ambiguous AND (document IS NULL OR (
          document->>'serial_number' IS NOT DISTINCT FROM serial_number
          AND COALESCE(document->>'profile_status' IN ('empty','removed','assigned','pushed'),true)
          AND COALESCE(jsonb_typeof(document->'profile_uuid') IN ('string','null'),true)
          AND COALESCE(jsonb_typeof(document->'model') IN ('string','null'),true))) AS valid,
        CASE WHEN document->>'profile_status' IN ('empty','removed') THEN NULL
             ELSE NULLIF(document->>'profile_uuid','') END AS profile
 FROM provider
 )
 SELECT serial_number, valid, profile IS NULL,
        serial_number COLLATE "C">$3 COLLATE "C"
        AND ($4::text='' OR strpos(lower(serial_number),lower($4))>0)
        AND ($5::text='' OR assignment=$5)
        AND CASE WHEN $6::text='' THEN true WHEN $6='none' THEN profile IS NULL
                 ELSE COALESCE(profile=substr($6,length('profile:')+1),false) END
        AND ($7::text='' OR COALESCE(model=$7,false))
        AND ($8::text<>'awaiting' OR assignment='assigned'),
        $8<>'' AND EXISTS(SELECT 1 FROM mdm_ade_profile_provenance p WHERE p.server_id=$1 AND p.serial_number=projected.serial_number)
 FROM projected ORDER BY serial_number COLLATE "C"`, snap.server, s.maximumItems+1, after, strings.TrimSpace(f.Serial), f.Assignment, f.Profile, f.Model, f.Enrolment)
	if err != nil {
		return 0, nil, ErrUnavailable
	}
	defer rows.Close()
	var total, absent uint64
	var candidates []filterCandidate
	for rows.Next() {
		var candidate filterCandidate
		var valid, noProfile, match bool
		total++
		if total > s.maximumItems || rows.Scan(&candidate.serial, &valid, &noProfile, &match, &candidate.hasProvenance) != nil || !valid {
			return 0, nil, ErrUnavailable
		}
		if noProfile {
			absent++
		}
		if match {
			candidates = append(candidates, candidate)
		}
	}
	if rows.Err() != nil {
		return 0, nil, ErrUnavailable
	}
	return absent, candidates, nil
}

// enrolmentChunk bounds the candidates that an enrolment filter reads together.
// The chunks grow up to it, so a filter with few matches makes few round trips.
const enrolmentChunk = 500

func (s *Service) collectFiltered(ctx context.Context, snap *snapshot, out *Page, candidates []filterCandidate, enrolment string) error {
	serials, matches := []string{}, []projection{}
	for size := min(s.limits.PageItems+1, enrolmentChunk); len(candidates) > 0 && uint64(len(serials)) <= s.limits.PageItems; size = min(size*2, enrolmentChunk) {
		chunk := candidates[:min(size, uint64(len(candidates)))]
		candidates = candidates[len(chunk):]
		wanted := []string{}
		for _, candidate := range chunk {
			// Without provenance a serial cannot have its own qualified lineage.
			if enrolment != "enrolled" || candidate.hasProvenance {
				wanted = append(wanted, candidate.serial)
			}
		}
		if enrolment == "" {
			serials = append(serials, wanted...)
			continue
		}
		// Use the full existing projection, not a state-only join.
		enrolments, err := s.enrollments(ctx, snap, wanted)
		if err != nil {
			return err
		}
		for i, e := range enrolments {
			if uint64(len(serials)) > s.limits.PageItems {
				break
			}
			if e.err != nil {
				return e.err
			}
			if (enrolment == "enrolled" && e.State != "active") || (enrolment == "awaiting" && e.State != "unknown" && e.State != "pending") {
				continue
			}
			serials, matches = append(serials, wanted[i]), append(matches, e)
		}
	}
	if uint64(len(serials)) > s.limits.PageItems {
		serials = serials[:s.limits.PageItems]
		id := RecordID(serials[len(serials)-1])
		out.NextCursor = &id
	}
	var err error
	if enrolment == "" {
		out.Devices, err = s.devices(ctx, snap, serials)
		return err
	}
	// The candidates already carry the assignment state that awaiting needs.
	matches = matches[:len(serials)]
	if err = s.attachAgents(ctx, snap, matches); err != nil {
		return err
	}
	if out.Devices, err = s.providers(ctx, snap, serials); err != nil {
		return err
	}
	for i := range out.Devices {
		out.Devices[i].Enrollment = matches[i].Enrollment
	}
	return nil
}
