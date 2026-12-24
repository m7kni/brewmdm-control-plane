package runtimesettings

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/endpointsecret"
)

// A connection is a private row beside the registered settings: a two-element
// array of its sealed input and an optional test outcome. The row refers to its
// credential only through the instance's key custody, and record fixes the
// sealed value's scope. The generic Settings API can neither read nor edit it.

// readConnection returns a revision of zero when nothing was ever saved, and a
// nil input when nothing is configured.
func readConnection[Input any](ctx context.Context, pool *pgxpool.Pool, cipher endpointsecret.Cipher, key, record string) (int64, *bool, *Input, error) {
	var revision int64
	var sealed []byte
	var tested *bool
	err := pool.QueryRow(ctx, `SELECT revision, NULLIF(value->0,'null'::jsonb), (value->>1)::boolean FROM runtime_settings WHERE key=$1`, key).Scan(&revision, &sealed, &tested)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil, nil, nil
	}
	if err != nil {
		return 0, nil, nil, ErrUnavailable
	}
	if sealed == nil {
		return revision, tested, nil, nil
	}
	var material endpointsecret.SealedValue
	if json.Unmarshal(sealed, &material) != nil {
		return 0, nil, nil, ErrUnavailable
	}
	plain, err := cipher.Open(ctx, record, material)
	if err != nil {
		return 0, nil, nil, ErrUnavailable
	}
	defer clear(plain)
	input := new(Input)
	if json.Unmarshal(plain, input) != nil {
		return 0, nil, nil, ErrUnavailable
	}
	return revision, tested, input, nil
}

// saveConnection seals input, or disconnects when it is nil, and returns the
// new revision.
func saveConnection[Input any](ctx context.Context, pool *pgxpool.Pool, cipher endpointsecret.Cipher, session auth.Session, key, record string, expected int64, input *Input) (int64, error) {
	var sealed []byte
	if input != nil {
		plain, err := json.Marshal(input)
		if err != nil {
			return 0, ErrUnavailable
		}
		defer clear(plain)
		value, err := cipher.Seal(ctx, record, plain)
		if err != nil {
			return 0, ErrUnavailable
		}
		if sealed, err = json.Marshal(value); err != nil {
			return 0, ErrUnavailable
		}
	}
	return replaceSealed(ctx, pool, session, key, expected, sealed)
}

// authorizeConnectionWrite needs a recently confirmed browser session, or an
// agent credential admitted for this exact operation.
func authorizeConnectionWrite(ctx context.Context, tx pgx.Tx, session auth.Session) error {
	if session.AgentGrant == nil {
		return authorizeMail(ctx, tx, session, true, true)
	}
	err := auth.RequireAgentGrant(ctx, tx, session, WriteCapability, true)
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return ErrForbidden
	}
	if err != nil {
		return ErrUnavailable
	}
	return nil
}
