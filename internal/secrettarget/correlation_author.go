package secrettarget

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/actorname"
)

// CorrelationAuthor identifies a person or names an agent credential without
// exposing any credential identifier or material. A link that automatic agent
// rollout made has the kind automatic-enrolment and no name: nobody confirmed
// that pair, so the person who saved the setting is not shown as its author.
type CorrelationAuthor struct {
	Kind   string  `json:"kind"`
	Name   *string `json:"name"`
	UserID *string `json:"userId,omitempty"`
}

// ReadCorrelationAuthor names the latest manual binding of the already
// authorised device channel, if it binds the device being read.
func ReadCorrelationAuthor(ctx context.Context, tx pgx.Tx, channel string, device uuid.UUID) (*CorrelationAuthor, error) {
	return projectCorrelationAuthor(ctx, tx, tx.QueryRow(ctx, `SELECT latest.agent_use_id IS NOT NULL, latest.managed_delivery_id IS NOT NULL, latest.actor_user_id::text, token.name
		FROM (
			SELECT resolution, agent_device_id, agent_use_id, managed_delivery_id, actor_user_id FROM mdm_correlation_resolutions
			WHERE device_channel_id=$1 ORDER BY created_at DESC, id DESC LIMIT 1
		) AS latest
		LEFT JOIN api_token_audit_events AS event ON event.id=latest.agent_use_id
		LEFT JOIN api_tokens AS token ON token.id=event.actor_token_id
		WHERE latest.resolution='bind' AND latest.agent_device_id=$2`, channel, device))
}

// ReadEnrolmentCorrelationAuthor names the latest manual binding of the stored
// enrolment. The caller must first check that the enrolment is the current
// approval target in the same snapshot.
func ReadEnrolmentCorrelationAuthor(ctx context.Context, tx pgx.Tx, enrolment, device uuid.UUID) (*CorrelationAuthor, error) {
	var channel string
	if err := tx.QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, enrolment).Scan(&channel); err != nil {
		return nil, err
	}
	return ReadCorrelationAuthor(ctx, tx, channel, device)
}

func projectCorrelationAuthor(ctx context.Context, tx pgx.Tx, row pgx.Row) (*CorrelationAuthor, error) {
	var delegated, automatic bool
	var userID string
	var name *string
	if err := row.Scan(&delegated, &automatic, &userID, &name); errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	if automatic {
		return &CorrelationAuthor{Kind: "automatic-enrolment"}, nil
	}
	if delegated {
		return &CorrelationAuthor{Kind: "agent-credential", Name: name}, nil
	}
	name, err := actorname.Resolve(ctx, tx, &userID)
	if err != nil {
		return nil, err
	}
	return &CorrelationAuthor{Kind: "user", Name: name, UserID: &userID}, nil
}
