// Package commandorigin binds delivery authority at command creation.
package commandorigin

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

// Origin is deliberately invalid until a writer identifies the requester
// or names the system duty or published assignment that owns the work.
type Origin struct {
	user   uuid.UUID
	use    uuid.NullUUID
	right  authz.Capability
	system string
}

func Personal(user uuid.UUID, use uuid.NullUUID, right authz.Capability) Origin {
	return Origin{user: user, use: use, right: right}
}

// Automatic calls are reviewed individually in TestDeliveryWritersDeclareAuthority.
func Automatic(reason string) Origin { return Origin{system: reason} }

func Insert(ctx context.Context, tx pgx.Tx, origin Origin, id uuid.UUID, wire, kind string, raw []byte, expiry time.Time) error {
	if origin.system != "" {
		_, err := tx.Exec(ctx, `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,$3,$4,$5)`, id, wire, kind, raw, expiry)
		return err
	}
	if origin.user == uuid.Nil || origin.right == "" || (origin.use.Valid && origin.use.UUID == uuid.Nil) {
		return errors.New("missing command requester")
	}
	_, err := tx.Exec(ctx, `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at,requested_by_user_id,request_authority,agent_use_id) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, id, wire, kind, raw, expiry, origin.user, origin.right, origin.use)
	return err
}
