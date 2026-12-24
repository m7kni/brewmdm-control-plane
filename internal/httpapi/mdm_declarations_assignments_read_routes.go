package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// MDMDeclarationAssignmentsPage is one keyset page of the enrolments one
// declaration is assigned to. It is value-free: enrolment identifiers, the
// assignment time and who owns the assignment. No payload, asset, credential,
// device name or channel report is returned. NextCursor is null on the last
// page; it is the last returned enrolment identifier otherwise.
type MDMDeclarationAssignmentsPage struct {
	DeclarationID string                         `json:"declarationId"`
	ReadAt        time.Time                      `json:"readAt"`
	Items         []MDMDeclarationAssignmentRead `json:"items"`
	NextCursor    *string                        `json:"nextCursor"`
}

// MDMDeclarationAssignmentRead is one assignment row. Ownership is "direct" for an
// operator assignment, "cohort" when a cohort workload holds it and
// "all-devices" when a fleet-wide assignment holds it.
type MDMDeclarationAssignmentRead struct {
	EnrolmentID string    `json:"enrolmentId"`
	AssignedAt  time.Time `json:"assignedAt"`
	Ownership   string    `json:"ownership"`
}

var errMDMDeclarationAssignmentsNotFound = errors.New("MDM declaration not found")

// assignments serves GET /api/v1/mdm/declarations/{declarationId}/assignments.
// The only accepted query member is one optional canonical lowercase UUID
// cursor; there is no page-size input, the page size is pageItems in
// api/admin-api-limits.v1.json.
func (routes mdmDeclarationsReadRoutes) assignments(w http.ResponseWriter, r *http.Request) {
	origins := r.Header.Values("Origin")
	if len(origins) > 1 || (len(origins) == 1 && origins[0] != routes.config.ExpectedOrigin) || r.URL.ForceQuery || r.ContentLength != 0 || len(r.TransferEncoding) != 0 || !emptyBody(r) || headerPresent(r, "Content-Type") || headerPresent(r, "Content-Encoding") || headerPresent(r, "Idempotency-Key") || !ownerTransportHeader(r, "Sec-Fetch-Site", "same-origin") || !ownerTransportHeader(r, "Sec-Fetch-Mode", "cors") {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	declarationID, idOK := canonicalDeclarationAssignmentsUUID(chi.URLParam(r, "declarationId"))
	cursor, cursorOK := routes.assignmentsCursor(r)
	if !idOK || !cursorOK {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	page, err := routes.readAssignments(r.Context(), session, declarationID, cursor)
	if err != nil {
		switch {
		case errors.Is(err, errMDMDeclarationsReadForbidden):
			writeFailure(w, FailureSet{Authorization: err})
		case errors.Is(err, errMDMDeclarationAssignmentsNotFound):
			writeNoStoreJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
		default:
			writeFailure(w, FailureSet{Dependency: errors.New("MDM declaration assignments unavailable")})
		}
		return
	}
	body, err := json.Marshal(page)
	if err != nil || uint64(len(body)) > routes.config.Limits.ResponseBytes {
		writeFailure(w, FailureSet{Dependency: errors.New("MDM declaration assignments exceed response bound")})
		return
	}
	writeNoStoreJSON(w, http.StatusOK, json.RawMessage(body))
}

func canonicalDeclarationAssignmentsUUID(value string) (uuid.UUID, bool) {
	parsed, err := canonicalid.Read(value)
	if err != nil {
		return uuid.Nil, false
	}
	return parsed, true
}

// assignmentsCursor returns the cursor (uuid.Nil when absent) and whether the
// query is acceptable: nothing, or exactly one non-empty cursor.
func (routes mdmDeclarationsReadRoutes) assignmentsCursor(r *http.Request) (uuid.UUID, bool) {
	if r.URL.RawQuery == "" {
		return uuid.Nil, true
	}
	if uint64(len(r.URL.RawQuery)) > 3*routes.config.Limits.CursorUTF8Bytes+uint64(len("cursor=")) {
		return uuid.Nil, false
	}
	values, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(values) != 1 {
		return uuid.Nil, false
	}
	entries, present := values["cursor"]
	if !present || len(entries) != 1 || !utf8.ValidString(entries[0]) || uint64(len(entries[0])) > routes.config.Limits.CursorUTF8Bytes {
		return uuid.Nil, false
	}
	return canonicalDeclarationAssignmentsUUID(entries[0])
}

func (routes mdmDeclarationsReadRoutes) readAssignments(ctx context.Context, session auth.Session, declarationID, cursor uuid.UUID) (MDMDeclarationAssignmentsPage, error) {
	page := MDMDeclarationAssignmentsPage{DeclarationID: declarationID.String(), Items: []MDMDeclarationAssignmentRead{}}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	err := store.WithTx(ctx, routes.config.Pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		// The same FleetRead gate as the collection read; no new capability.
		if err := auth.RequireActorCapabilityRead(ctx, tx, session, now, authz.FleetRead); err != nil {
			return errMDMDeclarationsReadForbidden
		}
		page.ReadAt = now.UTC()
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM mdm_declarations WHERE id = $1)`, declarationID).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return errMDMDeclarationAssignmentsNotFound
		}
		// Keyset on the unique (declaration_id, enrolment_id) index. pageItems+1
		// rows say whether another page follows without a second query.
		const columns = `SELECT assignment.enrolment_id::text, assignment.created_at,
    CASE WHEN assignment.cohort_workload_id IS NOT NULL THEN 'cohort' WHEN assignment.standing_assignment_id IS NOT NULL THEN 'all-devices' ELSE 'direct' END
    FROM mdm_declaration_assignments assignment WHERE assignment.declaration_id = $1`
		var rows pgx.Rows
		limit := routes.config.Limits.PageItems + 1
		if cursor == uuid.Nil {
			rows, err = tx.Query(ctx, columns+` ORDER BY assignment.enrolment_id LIMIT $2`, declarationID, limit)
		} else {
			rows, err = tx.Query(ctx, columns+` AND assignment.enrolment_id > $2 ORDER BY assignment.enrolment_id LIMIT $3`, declarationID, cursor, limit)
		}
		if err != nil {
			return err
		}
		for rows.Next() {
			item := MDMDeclarationAssignmentRead{}
			if err := rows.Scan(&item.EnrolmentID, &item.AssignedAt, &item.Ownership); err != nil {
				rows.Close()
				return err
			}
			page.Items = append(page.Items, item)
		}
		err = rows.Err()
		rows.Close()
		return err
	})
	if err != nil {
		return MDMDeclarationAssignmentsPage{DeclarationID: page.DeclarationID, Items: []MDMDeclarationAssignmentRead{}}, err
	}
	if uint64(len(page.Items)) > routes.config.Limits.PageItems {
		page.Items = page.Items[:routes.config.Limits.PageItems]
		last := page.Items[len(page.Items)-1].EnrolmentID
		page.NextCursor = &last
	}
	return page, nil
}
