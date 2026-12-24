package profiles

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"strings"
)

func TestEffectObservationPropagatesTargetValidationFailures(t *testing.T) {
	t.Parallel()
	// Real transaction-prefix custody uses the harness's isolated Docker config.
	databaseErr := errors.New("target query failed")
	for _, test := range []struct {
		name     string
		queryErr error
		wantErr  error
	}{
		{name: "database failure", queryErr: databaseErr, wantErr: databaseErr},
		{name: "missing authorised target", queryErr: pgx.ErrNoRows},
		{name: "wrapped forbidden", queryErr: fmt.Errorf("target refused: %w", ErrForbidden)},
	} {
		t.Run(test.name, func(t *testing.T) {
			h := startProfileSchema(t)
			ctx := context.Background()
			id := seedProfileDeliveryTarget(ctx, t, h)
			realTx, err := h.ApplicationPool().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = realTx.Rollback(ctx) }()
			tx := &effectObservationValidationTx{Tx: realTx, queryErr: test.queryErr}
			scope, err := mdm.LockTargetMutationScope(ctx, tx, mdm.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{id}})
			if err != nil {
				t.Fatal(err)
			}
			err = (&PostgresStore{}).ObserveCommandResult(ctx, tx, scope, id, mdmcommand.Result{
				Status: "Acknowledged", CommandUUID: uuid.NewString(),
			})
			if !errors.Is(err, test.wantErr) {
				t.Fatalf("observation error=%v, want %v", err, test.wantErr)
			}
		})
	}
}

type effectObservationValidationTx struct {
	pgx.Tx
	queries  int
	queryErr error
}

func (tx *effectObservationValidationTx) QueryRow(ctx context.Context, query string, args ...any) pgx.Row {
	if !strings.Contains(query, "FROM mdm_profile_command_ownership ownership") && !strings.Contains(query, "SELECT rights.rights_mask") {
		return tx.Tx.QueryRow(ctx, query, args...)
	}
	tx.queries++
	if tx.queries == 1 {
		return effectObservationRow(func(dest ...any) error {
			*dest[0].(*uuid.UUID) = uuid.New()
			*dest[1].(*uuid.UUID) = uuid.New()
			*dest[2].(*uuid.UUID) = uuid.New()
			*dest[4].(*int64) = 1
			*dest[5].(*string) = "install_observation"
			*dest[9].(*bool) = true
			return nil
		})
	}
	return effectObservationRow(func(...any) error { return tx.queryErr })
}

type effectObservationRow func(...any) error

func (row effectObservationRow) Scan(dest ...any) error { return row(dest...) }
