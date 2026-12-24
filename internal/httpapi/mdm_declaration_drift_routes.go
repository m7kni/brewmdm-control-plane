package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// MDMDeclarationDriftPage is one keyset page of declaration-drift verdicts, one
// per active macOS enrolment. It is value-free: no declaration identifier,
// server token, payload or device name. The per-declaration states stay on the
// device evidence read, whose drift word each verdict is computed from.
type MDMDeclarationDriftPage struct {
	ReadAt     time.Time                      `json:"readAt"`
	Items      []deviceread.MacOSDriftVerdict `json:"items"`
	NextCursor *string                        `json:"nextCursor"`
}

// driftVerdicts serves GET /api/v1/mdm/declaration-drift. The only accepted
// query member is one optional canonical lowercase UUID cursor; the page size is
// pageItems in api/admin-api-limits.v1.json, never a caller input.
func (routes mdmDeclarationsReadRoutes) driftVerdicts(w http.ResponseWriter, r *http.Request) {
	origins := r.Header.Values("Origin")
	if len(origins) > 1 || (len(origins) == 1 && origins[0] != routes.config.ExpectedOrigin) || r.URL.ForceQuery || r.ContentLength != 0 || len(r.TransferEncoding) != 0 || !emptyBody(r) || headerPresent(r, "Content-Type") || headerPresent(r, "Content-Encoding") || headerPresent(r, "Idempotency-Key") || !ownerTransportHeader(r, "Sec-Fetch-Site", "same-origin") || !ownerTransportHeader(r, "Sec-Fetch-Mode", "cors") {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	cursor, cursorOK := routes.assignmentsCursor(r)
	if !cursorOK {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	page, err := routes.readDriftVerdicts(r.Context(), session, cursor)
	if err != nil {
		if errors.Is(err, errMDMDeclarationsReadForbidden) {
			writeFailure(w, FailureSet{Authorization: err})
		} else {
			writeFailure(w, FailureSet{Dependency: errors.New("MDM declaration drift unavailable")})
		}
		return
	}
	body, err := json.Marshal(page)
	if err != nil || uint64(len(body)) > routes.config.Limits.ResponseBytes {
		writeFailure(w, FailureSet{Dependency: errors.New("MDM declaration drift exceeds response bound")})
		return
	}
	writeNoStoreJSON(w, http.StatusOK, json.RawMessage(body))
}

func (routes mdmDeclarationsReadRoutes) readDriftVerdicts(ctx context.Context, session auth.Session, cursor uuid.UUID) (MDMDeclarationDriftPage, error) {
	var page MDMDeclarationDriftPage
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	err := store.WithTx(ctx, routes.config.Pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		// The same FleetRead gate as the other declaration reads; no new capability.
		if err := auth.RequireActorCapabilityRead(ctx, tx, session, now, authz.FleetRead); err != nil {
			return errMDMDeclarationsReadForbidden
		}
		verdicts, err := deviceread.ReadMacOSDriftVerdicts(ctx, tx, cursor, routes.config.Limits.PageItems)
		if err != nil {
			return err
		}
		page = MDMDeclarationDriftPage{ReadAt: now.UTC(), Items: verdicts.Items, NextCursor: verdicts.NextCursor}
		return nil
	})
	if err != nil {
		return MDMDeclarationDriftPage{Items: []deviceread.MacOSDriftVerdict{}}, err
	}
	return page, nil
}
