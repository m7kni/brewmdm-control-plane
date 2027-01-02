package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/builderread"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// MDMProfileTargetsPage is one keyset page of the enrolments a profile has been
// delivered to, one row per enrolment, each showing its latest delivery. The
// profile identity spans the revisions of one PayloadIdentifier, so a row can
// name a revision other than the one the page was asked about. It carries no
// payload, command body, server token or raw device result. NextCursor is the
// last returned enrolment identifier, or null on the last page.
type MDMProfileTargetsPage = profileTargetPage[MDMProfileTargetRead]

type profileTargetPage[T any] struct {
	ProfileID         string    `json:"profileId"`
	ProfileIdentifier string    `json:"profileIdentifier"`
	ReadAt            time.Time `json:"readAt"`
	Items             []T       `json:"items"`
	NextCursor        *string   `json:"nextCursor"`
}

// MDMProfileTargetRead is the latest delivery of the profile to one enrolment.
// RequestedAt is when BrewMDM queued it, SentAt when the queue dispatched it,
// and ResultStatus and ResultReceivedAt are the device's own command result.
// Each is null until it has happened; none is inferred from another.
type MDMProfileTargetRead struct {
	EnrolmentID      string     `json:"enrolmentId"`
	Platform         *string    `json:"platform"`
	ModelFamily      *string    `json:"modelFamily"`
	DeviceName       *string    `json:"deviceName"`
	DeliveryID       string     `json:"deliveryId"`
	RevisionID       string     `json:"revisionId"`
	RequestedAt      time.Time  `json:"requestedAt"`
	QueueState       *string    `json:"queueState"`
	SentAt           *time.Time `json:"sentAt"`
	ResultStatus     *string    `json:"resultStatus"`
	ResultReceivedAt *time.Time `json:"resultReceivedAt"`
	TransitionState  *string    `json:"transitionState"`
}

var errMDMProfileTargetsNotFound = errors.New("MDM profile not found")

// profileTargets serves GET /api/v1/mdm/profile-targets/{profileId}. A state filter
// selects the current library workflow instead of historical receipt evidence.
func (routes mdmDeclarationsReadRoutes) profileTargets(w http.ResponseWriter, r *http.Request) {
	origins := r.Header.Values("Origin")
	if len(origins) > 1 || (len(origins) == 1 && origins[0] != routes.config.ExpectedOrigin) || r.URL.ForceQuery || r.ContentLength != 0 || len(r.TransferEncoding) != 0 || !emptyBody(r) || headerPresent(r, "Content-Type") || headerPresent(r, "Content-Encoding") || headerPresent(r, "Idempotency-Key") || !ownerTransportHeader(r, "Sec-Fetch-Site", "same-origin") || !ownerTransportHeader(r, "Sec-Fetch-Mode", "cors") {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	profileID, idOK := canonicalid.Parse(chi.URLParam(r, "profileId"))
	if uint64(len(r.URL.RawQuery)) > 3*routes.config.Limits.CursorUTF8Bytes+uint64(len("cursor=&state=withdrawing")) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	query, valid := closedQuery(r, nil, "cursor", "state")
	state := query.Get("state")
	switch state {
	case "", "all", "pending", "failed", "deployed", "withdrawing":
	default:
		valid = false
	}
	cursor := uuid.Nil
	if raw := query.Get("cursor"); raw != "" {
		var ok bool
		cursor, ok = canonicalid.Parse(raw)
		valid = valid && ok && uint64(len(raw)) <= routes.config.Limits.CursorUTF8Bytes
	}
	if !idOK || !valid {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	page, err := routes.readProfileTargets(r.Context(), session, profileID, cursor, state)
	if err != nil {
		switch {
		case errors.Is(err, errMDMDeclarationsReadForbidden):
			writeFailure(w, FailureSet{Authorization: err})
		case errors.Is(err, errMDMProfileTargetsNotFound):
			writeNoStoreJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
		default:
			writeFailure(w, FailureSet{Dependency: errors.New("MDM profile targets unavailable")})
		}
		return
	}
	body, err := json.Marshal(page)
	if err != nil || uint64(len(body)) > routes.config.Limits.ResponseBytes {
		writeFailure(w, FailureSet{Dependency: errors.New("MDM profile targets exceed response bound")})
		return
	}
	writeNoStoreJSON(w, http.StatusOK, json.RawMessage(body))
}

func (routes mdmDeclarationsReadRoutes) readProfileTargets(ctx context.Context, session auth.Session, profileID, cursor uuid.UUID, state string) (any, error) {
	page := MDMProfileTargetsPage{ProfileID: profileID.String(), Items: []MDMProfileTargetRead{}}
	var current profileTargetPage[builderread.CurrentProfileTarget]
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	err := store.WithTx(ctx, routes.config.Pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		// The profile delivery history is operations.read, as for one enrolment.
		actor, err := auth.ResolveActorForSession(ctx, tx, session, now, authz.OperationsRead, auth.LockNone)
		if err != nil {
			return errMDMDeclarationsReadForbidden
		}
		op := auth.OperationFor("mdm.profile-targets.read", authz.OperationsRead)
		if state != "" {
			// One live assignment must cover both the library and delivery
			// reads. Do not borrow a broader scope from a separate role.
			if err := auth.RequireActorSecondaryRead(ctx, tx, session, now, authz.OperationsRead, authz.FleetRead, false); err != nil {
				return errMDMDeclarationsReadForbidden
			}
			op = auth.OperationFor("mdm.profile-targets.read", authz.OperationsRead, authz.FleetRead)
		}
		qualified, err := auth.QualifyForList(ctx, tx, actor, op)
		if err != nil {
			return errMDMDeclarationsReadForbidden
		}
		restricted, err := auth.AccessRestricted(ctx, tx, actor, qualified)
		if err != nil {
			return err
		}
		page.ReadAt = now.UTC()
		err = tx.QueryRow(ctx, `SELECT profile_identifier FROM mdm_profiles WHERE id = $1`, profileID).Scan(&page.ProfileIdentifier)
		if errors.Is(err, pgx.ErrNoRows) {
			return errMDMProfileTargetsNotFound
		}
		if err != nil {
			return err
		}
		if restricted {
			visible, err := profiles.ProfileVisibleTx(ctx, tx, actor.Principal.UserID, qualified, profileID)
			if err != nil {
				return err
			}
			if !visible {
				return errMDMProfileTargetsNotFound
			}
		}
		limit := routes.config.Limits.PageItems + 1
		if state != "" {
			scope := builderread.Scope{Restricted: restricted, UserID: actor.Principal.UserID, Qualified: qualified}
			current.ProfileID, current.ProfileIdentifier, current.ReadAt = page.ProfileID, page.ProfileIdentifier, page.ReadAt
			current.Items, err = builderread.ReadCurrentProfileTargets(ctx, tx, scope, profileID, cursor, state, limit)
			return err
		}
		// One row per enrolment: its latest delivery of any revision of this
		// profile identity. Keyset on enrolment_id; pageItems+1 rows say whether
		// another page follows.
		const columns = `SELECT DISTINCT ON (delivery.enrolment_id)
    delivery.enrolment_id::text, target.platform, target.model_family, ` + builderread.DeliveryDeviceNameSQL + `, delivery.id::text, delivery.profile_id::text,
    delivery.requested_at, queue_entry.state, queue_entry.sent_at, result.status, result.received_at, assignment.transition_state
  FROM mdm_profile_deliveries delivery
  JOIN mdm_enrolments enrolment ON enrolment.id = delivery.enrolment_id` + builderread.DeliveryDeviceNameJoinsSQL + `
  JOIN mdm_profiles profile ON profile.id = delivery.profile_id AND profile.profile_identifier = $1
  LEFT JOIN mdm_enrolment_validation_target target ON target.enrolment_id = delivery.enrolment_id
  LEFT JOIN mdm_profile_assignments assignment ON assignment.enrolment_id = delivery.enrolment_id AND assignment.profile_identifier = profile.profile_identifier
  LEFT JOIN mdm_commands command ON command.command_uuid = delivery.command_uuid
  LEFT JOIN mdm_enrolment_queue queue_entry ON queue_entry.command_id = command.id AND queue_entry.enrolment_id = delivery.enrolment_id
  LEFT JOIN mdm_command_results result ON result.queue_id = queue_entry.id`
		const order = ` ORDER BY delivery.enrolment_id, delivery.requested_at DESC, delivery.id DESC, result.received_at DESC NULLS LAST`
		var rows pgx.Rows
		if !restricted {
			if cursor == uuid.Nil {
				rows, err = tx.Query(ctx, columns+order+` LIMIT $2`, page.ProfileIdentifier, limit)
			} else {
				rows, err = tx.Query(ctx, columns+` WHERE delivery.enrolment_id > $2`+order+` LIMIT $3`, page.ProfileIdentifier, cursor, limit)
			}
		} else {
			const scopedPrefix = `WITH access_scope AS MATERIALIZED (
  SELECT fleet, group_id FROM public.access_rows($2::uuid, $3::uuid[], false, NULL::uuid[])
) `
			const scopePredicate = `(
  EXISTS (SELECT 1 FROM access_scope WHERE fleet)
  OR EXISTS (SELECT 1 FROM access_scope sc JOIN device_groups dg ON dg.id=sc.group_id JOIN device_group_enrolment_memberships dm ON dm.group_id=dg.id AND dm.revision=dg.current_revision WHERE dm.enrolment_id=delivery.enrolment_id)
  OR EXISTS (SELECT 1 FROM mdm_agent_device_correlations corr JOIN access_scope sc ON NOT sc.fleet JOIN device_groups dg ON dg.id=sc.group_id JOIN device_group_memberships dm ON dm.group_id=dg.id AND dm.revision=dg.current_revision WHERE corr.device_channel_id=enrolment.device_channel_id AND corr.status='verified' AND dm.endpoint_id=corr.agent_device_id)
)`
			if cursor == uuid.Nil {
				rows, err = tx.Query(ctx, scopedPrefix+columns+` WHERE `+scopePredicate+order+` LIMIT $4`, page.ProfileIdentifier, actor.Principal.UserID, qualified, limit)
			} else {
				rows, err = tx.Query(ctx, scopedPrefix+columns+` WHERE delivery.enrolment_id > $4 AND `+scopePredicate+order+` LIMIT $5`, page.ProfileIdentifier, actor.Principal.UserID, qualified, cursor, limit)
			}
		}
		if err != nil {
			return err
		}
		for rows.Next() {
			item := MDMProfileTargetRead{}
			if err := rows.Scan(&item.EnrolmentID, &item.Platform, &item.ModelFamily, &item.DeviceName, &item.DeliveryID, &item.RevisionID, &item.RequestedAt, &item.QueueState, &item.SentAt, &item.ResultStatus, &item.ResultReceivedAt, &item.TransitionState); err != nil {
				rows.Close()
				return err
			}
			item.RequestedAt = item.RequestedAt.UTC()
			page.Items = append(page.Items, item)
		}
		err = rows.Err()
		rows.Close()
		return err
	})
	if err != nil {
		return nil, err
	}
	if state != "" {
		if uint64(len(current.Items)) > routes.config.Limits.PageItems {
			current.Items = current.Items[:routes.config.Limits.PageItems]
			current.NextCursor = &current.Items[len(current.Items)-1].EnrolmentID
		}
		return current, nil
	}
	if uint64(len(page.Items)) > routes.config.Limits.PageItems {
		page.Items = page.Items[:routes.config.Limits.PageItems]
		last := page.Items[len(page.Items)-1].EnrolmentID
		page.NextCursor = &last
	}
	return page, nil
}
