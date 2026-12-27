package cohort

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

func (s *Service) PublicationPage(ctx context.Context, session auth.Session, id, cursor string) (Page, error) {
	if !canonicalid.Valid(id) || uint64(len(cursor)) > s.limits.CursorUTF8Bytes {
		return Page{}, ErrInvalid
	}
	start := 0
	if cursor != "" {
		decoded, err := base64.RawURLEncoding.DecodeString(cursor)
		if err != nil {
			return Page{}, ErrInvalid
		}
		parts := strings.Split(string(decoded), "/")
		if len(parts) != 2 || parts[0] != id {
			return Page{}, ErrInvalid
		}
		start, err = strconv.Atoi(parts[1])
		if err != nil || start < 0 {
			return Page{}, ErrInvalid
		}
	}
	ctx, cancel := s.operationContext(ctx)
	defer cancel()
	result := Page{Items: []Decision{}}
	err := store.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead}, func(tx pgx.Tx) error {
		if err := s.readAuthority(ctx, tx, session); err != nil {
			return err
		}
		var publicationID string
		if err := tx.QueryRow(ctx, `SELECT id::text FROM mdm_cohort_publications WHERE id=$1`, id).Scan(&publicationID); err != nil {
			return err
		}
		var err error
		result.AsOf, err = store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		if err = tx.QueryRow(ctx, `SELECT count(*) FROM mdm_cohort_publication_decisions WHERE publication_id=$1`, id).Scan(&result.Total); err != nil {
			return err
		}
		if start > 0 && start >= result.Total {
			return ErrInvalid
		}
		rows, err := tx.Query(ctx, `SELECT decision.explanation,r.body,o.state,o.native_id,o.desired_present,o.updated_at,o.authentication_generation::text,EXISTS(SELECT 1 FROM mdm_cohort_target_heads h WHERE h.authority_outbox_id=o.id) FROM mdm_cohort_publication_decisions decision LEFT JOIN mdm_cohort_desired_revisions r ON r.id=decision.effective_revision_id LEFT JOIN mdm_cohort_outbox o ON o.id=decision.authority_outbox_id WHERE decision.publication_id=$1 ORDER BY decision.device_id,decision.workload_id OFFSET $2 LIMIT $3`, id, start, signedBound(s.limits.PageItems))
		if err != nil {
			return err
		}
		type item struct {
			decision   Decision
			body       Body
			state      *string
			native     *uuid.UUID
			present    *bool
			after      *time.Time
			generation *string
			current    bool
		}
		items := []item{}
		for rows.Next() {
			var item item
			var raw, body []byte
			if err = rows.Scan(&raw, &body, &item.state, &item.native, &item.present, &item.after, &item.generation, &item.current); err != nil {
				rows.Close()
				return err
			}
			if json.Unmarshal(raw, &item.decision) != nil || len(body) > 0 && json.Unmarshal(body, &item.body) != nil {
				rows.Close()
				return ErrUnavailable
			}
			items = append(items, item)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return err
		}
		for _, item := range items {
			d := item.decision
			d.AuthorityCurrent = item.current
			d.MaterialisationState = "unchanged"
			if item.state != nil {
				d.MaterialisationState = *item.state
			}
			if item.native != nil {
				d.NativeID = item.native.String()
			}
			if item.state != nil && *item.state == "materialised" && item.after != nil && item.present != nil && canonicalid.Valid(d.EnrolmentID) && item.generation != nil && canonicalid.Valid(*item.generation) {
				observation, err := s.observeTx(ctx, tx, uuid.MustParse(d.EnrolmentID), uuid.MustParse(*item.generation), item.body, *item.present, *item.after)
				if err != nil {
					return err
				}
				d.Delivery, err = s.deliveryTx(ctx, tx, uuid.MustParse(d.EnrolmentID), uuid.MustParse(*item.generation), item.body, item.native, observation, *item.present)
				if err != nil {
					return err
				}
				d.Observation = observation.State
				d.ObservationReason = observation.Reason
				d.ObservationReportID = observation.ReportID
			}
			result.Items = append(result.Items, d)
		}
		result.Complete = start+len(result.Items) >= result.Total
		if !result.Complete {
			result.NextCursor = base64.RawURLEncoding.EncodeToString([]byte(id + "/" + strconv.Itoa(start+len(result.Items))))
		}
		return nil
	})
	return result, err
}
