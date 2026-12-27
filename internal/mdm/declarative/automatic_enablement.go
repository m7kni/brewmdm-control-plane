package declarative

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// AutomaticEnablementActor records server-initiated activation rather than attributing it to an operator.
const AutomaticEnablementActor = "automatic-enablement"

// EnableAutomatically runs after a signed command poll has processed its reply,
// so the first DeviceInformation can supply the OS and enrolment facts. The
// exact active target is already locked. An enabled channel is left alone.
func (engine *PostgresEngine) EnableAutomatically(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, enrolment uuid.UUID, enabled func(context.Context, pgx.Tx) (bool, error)) error {
	if err := scope.Require(tx, []uuid.UUID{enrolment}); err != nil {
		return err
	}
	queries := mdmdb.New(tx)
	id := pgconv.ZeroToNullUUID(enrolment)
	if _, err := queries.GetMDMEnrolmentDeclarativeState(ctx, id); !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	target, err := validationtarget.Read(ctx, queries, enrolment)
	if err != nil {
		return err
	}
	if (target.Enrollment != "user" && !target.SupervisionKnown) ||
		schema.Validate(schema.FamilyCommand, "DeclarativeManagement", target) != nil ||
		schema.ValidateKey(schema.FamilyCommand, "DeclarativeManagement", "Data", target) != nil {
		return nil
	}
	// An unavailable setting or a refused manifest must not block ordinary MDM
	// commands or discard inventory the device just reported.
	if _, err := tx.Exec(ctx, `SAVEPOINT automatic_declarative_enablement`); err != nil {
		return err
	}
	enableErr := func() error {
		on, err := enabled(ctx, tx)
		if err != nil || !on {
			return err
		}
		if err := engine.storeEnabledManifest(ctx, tx, enrolment, AutomaticEnablementActor, scope); err != nil {
			return err
		}
		return queueManifestSync(ctx, queries, id, true)
	}()
	if enableErr != nil {
		if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT automatic_declarative_enablement`); err != nil {
			return errors.Join(enableErr, err)
		}
	}
	if _, err := tx.Exec(ctx, `RELEASE SAVEPOINT automatic_declarative_enablement`); err != nil {
		return errors.Join(enableErr, err)
	}
	if enableErr != nil {
		obs.Logger(ctx).WarnContext(ctx, "automatic declarative enablement was deferred")
	}
	return nil
}
